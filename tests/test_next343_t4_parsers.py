"""NEXT 343 T4 (FRAGILE-TIERS-1N, spec v6 §1.4): the pure parsers of scanengine/lightjudge.py.

- cert_facts: a stdlib-only DER walker over X.509. Real certificates come from the openssl CLI in tmp_path (RSA 1024 and
  2048, EC P-256, P-384, P-521 and an unnamed curve, Ed25519, an expired one with backdated dates, a GeneralizedTime
  notAfter, a CA-signed leaf whose issuer is not its subject), checked field by field. Hostile input (truncated, wrong
  lengths, indefinite length, trailing bytes, deep nesting, high tag numbers, oversize, random bytes, the empty input)
  gives None and never raises.
- ssh_product and server_products: the software part of an SSH identification line and the tokens of a Server header.
- The import pin (stdlib re, datetime, dataclasses, typing and scanengine.tiers only; no socket, ssl, subprocess, os, clock
  or lightwire), the importer pin (only the guard), every regex bounded with no repeated group, and the CPU test (the T3
  r0 MUST-1 lesson): hostile inputs at the caps are held to the load-robust bound of tests/cpu_bound.py (0.1 s floor,
  linear-growth ratio, 5 x absolute ceiling), not a fixed 0.1 s.
Addresses and names: example.com only."""
import ast
import random
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from scanengine import lightjudge
from scanengine.lightjudge import CertFacts, cert_facts, server_products, ssh_product
from test_next343_tiers import READS_ONLY_REFUSALS, _reads_only_problems   # T10 r2: the T12 pin, parameterised
from tests.cpu_bound import within_linear_bound

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scanengine" / "lightjudge.py"
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI for test certificates")
UTC = timezone.utc


# --- a tiny DER encoder for hand-built structures ------------------------------------------------------------------------

def length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + length(len(content)) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(raw: bytes) -> bytes:
    return tlv(0x06, raw)


CN, O, OU, C = bytes.fromhex("550403"), bytes.fromhex("55040a"), bytes.fromhex("55040b"), bytes.fromhex("550406")
RSA_OID = bytes.fromhex("2a864886f70d010101")
EC_OID = bytes.fromhex("2a8648ce3d0201")
P256 = bytes.fromhex("2a8648ce3d030107")
SHA256_RSA = bytes.fromhex("2a864886f70d01010b")


def name(*attrs: tuple[bytes, int, bytes]) -> bytes:
    return seq(*(tlv(0x31, seq(oid(a), tlv(tag, value))) for a, tag, value in attrs))


def rsa_spki(modulus: bytes, exponent: bytes = b"\x01\x00\x01") -> bytes:
    key = seq(tlv(0x02, modulus), tlv(0x02, exponent))
    return seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"\x00" + key))


def ec_spki(curve: bytes) -> bytes:
    return seq(seq(oid(EC_OID), oid(curve)), tlv(0x03, b"\x00\x04" + b"\x11" * 64))


def validity(nb: bytes = tlv(0x17, b"240101000000Z"), na: bytes = tlv(0x17, b"250101000000Z")) -> bytes:
    return seq(nb, na)


def tbs(*, version=tlv(0xA0, tlv(0x02, b"\x02")), issuer=None, valid=None, subject=None, spki=None, tail=b"") -> bytes:
    issuer = name((CN, 0x0C, b"ca.example.com")) if issuer is None else issuer
    subject = name((CN, 0x0C, b"host.example.com")) if subject is None else subject
    spki = rsa_spki(b"\x00" + b"\xc1" * 256) if spki is None else spki
    return seq(version, tlv(0x02, b"\x01"), seq(oid(SHA256_RSA), b"\x05\x00"), issuer,
               validity() if valid is None else valid, subject, spki, tail)


def cert(body: bytes | None = None, *, extra: bytes = b"") -> bytes:
    body = tbs() if body is None else body
    return seq(body, seq(oid(SHA256_RSA), b"\x05\x00"), tlv(0x03, b"\x00" + b"\x5a" * 64)) + extra


GOOD = cert()
assert GOOD[1] == 0x82                       # a two-byte long-form length: the header-edit fixtures below rely on it
GOOD_LEN = int.from_bytes(GOOD[2:4], "big")


def relen(delta: int) -> bytes:
    """GOOD with its outer length changed by `delta` (the content unchanged)."""
    return GOOD[:2] + (GOOD_LEN + delta).to_bytes(2, "big") + GOOD[4:]


def test_a_hand_built_certificate_reads_field_by_field():
    facts = cert_facts(GOOD)
    assert isinstance(facts, CertFacts)
    assert facts.not_before == datetime(2024, 1, 1, tzinfo=UTC)
    assert facts.not_after == datetime(2025, 1, 1, tzinfo=UTC)
    assert facts.not_before.tzinfo is not None and facts.not_before.utcoffset().total_seconds() == 0
    assert (facts.key_type, facts.key_bits, facts.curve) == ("rsa", 2048, None)
    assert facts.subject == "CN=host.example.com"
    assert facts.issuer == "CN=ca.example.com"


def test_facts_are_frozen():
    facts = cert_facts(GOOD)
    with pytest.raises(Exception):
        facts.key_bits = 4096


# --- real certificates from the openssl CLI ---------------------------------------------------------------------------

def _openssl(tmp: Path, tag: str, key: list[str], subj: str, nb: str, na: str) -> bytes:
    out = tmp / f"{tag}.der"
    subprocess.run(["openssl", "req", "-x509", *key, "-nodes", "-keyout", str(tmp / f"{tag}.key"), "-out", str(out),
                    "-outform", "DER", "-utf8", "-subj", subj, "-not_before", nb, "-not_after", na],
                   check=True, capture_output=True, timeout=120)
    return out.read_bytes()


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("needs the openssl CLI for test certificates")
    tmp = tmp_path_factory.mktemp("t4certs")
    ec = ["-newkey", "ec", "-pkeyopt"]
    certs = {
        "rsa1024": _openssl(tmp, "rsa1024", ["-newkey", "rsa:1024"], "/C=US/O=Example Org/OU=Unit A/CN=device.example.com",
                            "20250101000000Z", "20270101000000Z"),
        "rsa2048": _openssl(tmp, "rsa2048", ["-newkey", "rsa:2048"], "/CN=www.example.com", "20250601120000Z",
                            "20260601120000Z"),
        "p256": _openssl(tmp, "p256", [*ec, "ec_paramgen_curve:P-256"], "/CN=p256.example.com", "20200101000000Z",
                         "20600101000000Z"),
        "p384": _openssl(tmp, "p384", [*ec, "ec_paramgen_curve:P-384"], "/CN=p384.example.com", "20240229235959Z",
                         "20250301000000Z"),
        "p521": _openssl(tmp, "p521", [*ec, "ec_paramgen_curve:P-521"], "/CN=p521.example.com", "20240101000000Z",
                         "20250101000000Z"),
        "k1": _openssl(tmp, "k1", [*ec, "ec_paramgen_curve:secp256k1"], "/CN=k1.example.com", "20240101000000Z",
                       "20250101000000Z"),
        "ed25519": _openssl(tmp, "ed25519", ["-newkey", "ed25519"], "/CN=ed.example.com", "20240101000000Z",
                            "20250101000000Z"),
        "expired": _openssl(tmp, "expired", ["-newkey", "rsa:2048"], "/CN=old.example.com", "20100101000000Z",
                            "20110102030405Z"),
    }
    # a CA-signed leaf: the issuer is the CA's subject, not the leaf's own
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "ca.key"), "-out",
                    str(tmp / "ca.crt"), "-utf8", "-subj", "/O=Siemens AG/CN=SIMATIC Root CA", "-days", "10"],
                   check=True, capture_output=True, timeout=120)
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "leaf.key"), "-out",
                    str(tmp / "leaf.csr"), "-utf8", "-subj", "/O=Dräger/OU=Ward 3/CN=leaf.example.com"],
                   check=True, capture_output=True, timeout=120)
    subprocess.run(["openssl", "x509", "-req", "-in", str(tmp / "leaf.csr"), "-CA", str(tmp / "ca.crt"), "-CAkey",
                    str(tmp / "ca.key"), "-CAcreateserial", "-out", str(tmp / "leaf.der"), "-outform", "DER",
                    "-not_before", "20240101000000Z", "-not_after", "20240301000000Z"],
                   check=True, capture_output=True, timeout=120)
    certs["leaf"] = (tmp / "leaf.der").read_bytes()
    return certs


@needs_openssl
@pytest.mark.parametrize("tag, key_type, bits, curve", [
    ("rsa1024", "rsa", 1024, None), ("rsa2048", "rsa", 2048, None), ("p256", "ec", None, "P-256"),
    ("p384", "ec", None, "P-384"), ("p521", "ec", None, "P-521"), ("k1", "ec", None, "1.3.132.0.10"),
    ("ed25519", "other", None, None), ("expired", "rsa", 2048, None), ("leaf", "rsa", 2048, None)])
def test_openssl_certificates_give_their_key(made, tag, key_type, bits, curve):
    facts = cert_facts(made[tag])
    assert facts is not None, tag
    assert (facts.key_type, facts.key_bits, facts.curve) == (key_type, bits, curve)


@needs_openssl
@pytest.mark.parametrize("tag, nb, na", [
    ("rsa1024", datetime(2025, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC)),
    ("rsa2048", datetime(2025, 6, 1, 12, tzinfo=UTC), datetime(2026, 6, 1, 12, tzinfo=UTC)),
    ("p256", datetime(2020, 1, 1, tzinfo=UTC), datetime(2060, 1, 1, tzinfo=UTC)),       # 2060: GeneralizedTime
    ("p384", datetime(2024, 2, 29, 23, 59, 59, tzinfo=UTC), datetime(2025, 3, 1, tzinfo=UTC)),
    ("expired", datetime(2010, 1, 1, tzinfo=UTC), datetime(2011, 1, 2, 3, 4, 5, tzinfo=UTC)),
    ("leaf", datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 3, 1, tzinfo=UTC))])
def test_openssl_certificates_give_their_dates_in_utc(made, tag, nb, na):
    facts = cert_facts(made[tag])
    assert (facts.not_before, facts.not_after) == (nb, na)
    assert facts.not_after.utcoffset().total_seconds() == 0


@needs_openssl
def test_an_expired_certificate_reads_as_expired(made):
    """NEXT 407's expiry comes from here (the finding itself is T10)."""
    facts = cert_facts(made["expired"])
    assert facts.not_after < datetime(2026, 12, 2, tzinfo=UTC)
    assert cert_facts(made["p256"]).not_after > datetime(2026, 12, 2, tzinfo=UTC)


@needs_openssl
def test_openssl_certificates_give_subject_and_issuer_text(made):
    one = cert_facts(made["rsa1024"])
    assert one.subject == one.issuer == "CN=device.example.com, O=Example Org, OU=Unit A"     # C is not kept
    leaf = cert_facts(made["leaf"])
    assert leaf.subject == "CN=leaf.example.com, O=Dräger, OU=Ward 3"
    assert leaf.issuer == "CN=SIMATIC Root CA, O=Siemens AG"


@needs_openssl
@pytest.mark.parametrize("tag", ["rsa1024", "p256", "leaf"])
def test_every_truncation_of_a_real_certificate_is_none(made, tag):
    der = made[tag]
    for cut in range(len(der)):
        assert cert_facts(der[:cut]) is None, cut


@needs_openssl
@pytest.mark.parametrize("tag", ["rsa2048", "p384"])
def test_a_real_certificate_with_bytes_after_it_is_none(made, tag):
    for extra in (b"\x00", b"\x30\x00", made[tag]):
        assert cert_facts(made[tag] + extra) is None


# --- names and strings -------------------------------------------------------------------------------------------------

def test_subject_text_keeps_cn_then_o_then_ou_in_certificate_order_and_drops_the_rest():
    subject = name((C, 0x13, b"DE"), (O, 0x13, b"Org One"), (OU, 0x0C, b"Unit"), (CN, 0x0C, b"a.example.com"),
                   (O, 0x0C, b"Org Two"))
    assert cert_facts(cert(tbs(subject=subject))).subject == "CN=a.example.com, O=Org One, O=Org Two, OU=Unit"


@pytest.mark.parametrize("tag, raw, text", [
    (0x0C, "Dräger".encode(), "Dräger"), (0x13, b"Printable", "Printable"), (0x16, b"ia5", "ia5"),
    (0x14, "Dr\xe4ger".encode("latin-1"), "Dräger"), (0x1A, b"visible", "visible"),
    (0x1E, "BMP Ω".encode("utf-16-be"), "BMP Ω"), (0x1C, "Univ".encode("utf-32-be"), "Univ")])
def test_each_directory_string_type_is_decoded(tag, raw, text):
    assert cert_facts(cert(tbs(subject=name((CN, tag, raw))))).subject == f"CN={text}"


def test_an_unknown_string_type_on_a_kept_attribute_is_read_as_latin1_and_not_whole():
    """T7a-2 (decisions-log 343-T4-PICKS (3), NIT-A (a)): a CN, O or OU of no known string type no longer drops both
    Names; it is read as Latin-1, as an attribute not kept always was, and marks the Names not whole (no promotion)."""
    facts = cert_facts(cert(tbs(subject=name((CN, 0x04, b"octets")))))
    assert facts is not None and facts.subject == "CN=octets"
    assert lightjudge.cert_names(cert(tbs(subject=name((CN, 0x04, b"octets"))))) == (
        "octets / ca.example.com", False)
    assert cert_facts(cert(tbs(subject=name((C, 0x04, b"x"))))) is not None     # an attribute not kept is read too


def test_control_characters_are_cleaned_and_text_is_capped_at_256():
    facts = cert_facts(cert(tbs(subject=name((CN, 0x0C, b"a\x00b\x1b[31mc\x7fd\r\ne")))))
    assert facts.subject == "CN=a b [31mc d e"
    assert not re.search(r"[\x00-\x1f\x7f-\x9f]", facts.subject)
    long = cert_facts(cert(tbs(subject=name((CN, 0x0C, b"x" * 5000), (O, 0x0C, b"y" * 5000)))))
    assert len(long.subject) == 256 and long.subject.startswith("CN=xxx")
    many = cert_facts(cert(tbs(issuer=name(*[(OU, 0x0C, b"unit")] * 300))))
    assert many is not None and len(many.issuer) <= 256


def test_every_attribute_value_of_both_names_is_kept_for_the_ot_search():
    """r1 S2: names_text holds every attribute value of the subject then the issuer (not only CN, O and OU), each up to
    VALUE_CAP bytes, joined, up to SEARCH_CAP characters; names_whole says all of it was read."""
    subject = name((C, 0x13, b"DE"), (O, 0x13, b"Org One"), (OU, 0x0C, b"Unit"), (CN, 0x0C, b"a.example.com"),
                   (OU, 0x0C, b"Second\x00Unit"), (bytes.fromhex("550407"), 0x0C, b"Plant  3"),
                   (bytes.fromhex("2a864886f70d010902"), 0x16, b"unstructured"))
    facts = cert_facts(cert(tbs(subject=subject)))
    assert facts.subject == "CN=a.example.com, O=Org One, OU=Unit, OU=Second Unit"
    assert facts.names_text == "DE / Org One / Unit / a.example.com / Second Unit / Plant 3 / unstructured / ca.example.com"
    assert facts.names_whole is True
    odd = cert_facts(cert(tbs(subject=name((CN, 0x0C, b"a"), (C, 0x04, b"\x00raw\xe4")))))
    assert odd.names_text == "a / raw\xe4 / ca.example.com" and odd.names_whole is False      # not a string type
    cut = cert_facts(cert(tbs(subject=name((CN, 0x0C, b"a"), (C, 0x0C, b"y" * 1025)))))
    assert cut.names_text == "a / " + "y" * 1024 + " / ca.example.com" and cut.names_whole is False
    many = cert_facts(cert(tbs(issuer=name(*[(OU, 0x0C, b"u" * 60)] * 70))))
    assert len(many.names_text) == lightjudge.SEARCH_CAP and many.names_whole is False


def test_an_empty_name_is_empty_text():
    facts = cert_facts(cert(tbs(subject=seq())))
    assert facts.subject == ""


@pytest.mark.parametrize("bad", [
    seq(tlv(0x30, seq(oid(CN), tlv(0x0C, b"x")))),                 # an RDN that is not a SET
    seq(tlv(0x31, seq(oid(CN)))),                                   # an attribute with no value
    seq(tlv(0x31, seq(oid(CN), tlv(0x0C, b"x"), tlv(0x0C, b"y")))),  # an attribute with two values
    seq(tlv(0x31, seq(tlv(0x0C, b"cn"), tlv(0x0C, b"x")))),          # an attribute type that is not an OID
    seq(tlv(0x31, tlv(0x0C, b"x"))),                                # a SET holding a string
], ids=["rdn-not-set", "no-value", "two-values", "type-not-oid", "set-of-string"])
def test_a_malformed_name_is_none(bad):
    assert cert_facts(cert(tbs(subject=bad))) is None
    assert cert_facts(cert(tbs(issuer=bad))) is None


# --- times -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("nb, want", [
    (tlv(0x17, b"491231235959Z"), datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC)),
    (tlv(0x17, b"500101000000Z"), datetime(1950, 1, 1, tzinfo=UTC)),                 # RFC 5280: YY >= 50 is 19YY
    (tlv(0x18, b"20500101000000Z"), datetime(2050, 1, 1, tzinfo=UTC)),
    (tlv(0x18, b"19991231235959Z"), datetime(1999, 12, 31, 23, 59, 59, tzinfo=UTC))])
def test_utctime_and_generalizedtime_per_rfc5280(nb, want):
    assert cert_facts(cert(tbs(valid=validity(nb=nb)))).not_before == want


@pytest.mark.parametrize("bad", [
    tlv(0x17, b"2401010000Z"),          # no seconds
    tlv(0x17, b"240101000000"),         # no Z
    tlv(0x17, b"240101000000+0000"),    # an offset
    tlv(0x17, b"241301000000Z"),        # month 13
    tlv(0x17, b"240230000000Z"),        # 30 February
    tlv(0x17, b"240101250000Z"),        # hour 25
    tlv(0x17, b"240101000060Z"),        # second 60
    tlv(0x17, "２40101000000Z".encode()),  # a non-ASCII digit
    tlv(0x18, b"20240101000000.5Z"),    # a fraction
    tlv(0x18, b"240101000000Z"),        # a UTCTime body in a GeneralizedTime
    tlv(0x17, b"20240101000000Z"),      # a GeneralizedTime body in a UTCTime
    tlv(0x0C, b"240101000000Z"),        # not a time type
    tlv(0x17, b"")], ids=lambda b: b.hex())
def test_a_bad_time_is_none(bad):
    assert cert_facts(cert(tbs(valid=validity(nb=bad)))) is None
    assert cert_facts(cert(tbs(valid=validity(na=bad)))) is None


def test_a_validity_without_exactly_two_times_is_none():
    t = tlv(0x17, b"240101000000Z")
    assert cert_facts(cert(tbs(valid=seq(t)))) is None
    assert cert_facts(cert(tbs(valid=seq(t, t, t)))) is None


# --- keys -------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("modulus, bits", [
    (b"\x00" + b"\x80" + b"\x00" * 127, 1024), (b"\x00\xff" + b"\x00" * 255, 2048), (b"\x01" + b"\x00" * 127, 1017),
    (b"\x7f" * 64, 511), (b"\x00", 0)])
def test_the_rsa_key_size_is_the_modulus_bit_length(modulus, bits):
    facts = cert_facts(cert(tbs(spki=rsa_spki(modulus))))
    assert (facts.key_type, facts.key_bits) == ("rsa", bits)


@pytest.mark.parametrize("spki", [
    rsa_spki(b"\x80" + b"\x00" * 127),                                         # a negative modulus
    rsa_spki(b"\x00\x01" + b"\x00" * 127),                                      # a non-minimal integer
    rsa_spki(b""),                                                              # an empty integer
    seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"\x01" + seq(tlv(0x02, b"\x01"), tlv(0x02, b"\x03")))),  # unused bits
    seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x01")))),     # no exponent
    seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x01"), tlv(0x02, b"\x03")) + b"\x00")),
    seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"\x00\x02\x01")),             # not a SEQUENCE
    seq(seq(oid(RSA_OID), b"\x05\x00"), tlv(0x03, b"")),                         # an empty BIT STRING
    seq(seq(oid(RSA_OID), tlv(0x02, b"\x00")), tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x01"), tlv(0x02, b"\x03")))),
    seq(seq(oid(RSA_OID), b"\x05\x00")),                                       # no key
    seq(seq(oid(EC_OID), oid(b"")), tlv(0x03, b"\x00\x04")),                   # an empty curve OID
    seq(seq(oid(EC_OID), oid(b"\x2b\x81")), tlv(0x03, b"\x00\x04")),           # an OID that stops mid-arc
    seq(seq(oid(EC_OID), oid(b"\x2b\x80\x01")), tlv(0x03, b"\x00\x04")),       # a non-minimal arc
    seq(seq(oid(EC_OID), oid(b"\x2b" + b"\x81" * 40 + b"\x01")), tlv(0x03, b"\x00\x04")),  # an oversize OID
    seq(seq(tlv(0x02, b"\x01")), tlv(0x03, b"\x00")),                          # an algorithm that is not an OID
    seq(seq(oid(b"")), tlv(0x03, b"\x00\x01")),                                 # r1 N5: an empty algorithm OID
    seq(seq(oid(b"\x2b\x65\x80")), tlv(0x03, b"\x00\x01")),                     # an algorithm OID cut mid-arc
    seq(seq(oid(b"\x2b\x80\x65")), tlv(0x03, b"\x00\x01")),                     # a padded arc
    seq(seq(oid(b"\x2b" + b"\x81" * 40 + b"\x01")), tlv(0x03, b"\x00\x01")),      # an oversize algorithm OID
    seq(seq(oid(EC_OID), b"\x05\x00"), tlv(0x03, b"\x00\x04")),                 # ec with NULL parameters
    seq(seq(oid(EC_OID), tlv(0x02, b"\x01")), tlv(0x03, b"\x00\x04")),           # ec parameters an INTEGER
    seq(seq(oid(EC_OID), tlv(0x0C, b"P-256")), tlv(0x03, b"\x00\x04")),           # ec parameters a string
], ids=["negative", "non-minimal", "empty-int", "unused-bits", "no-exponent", "trailing", "not-seq", "empty-bits",
        "rsa-params", "no-key", "empty-curve", "cut-curve", "padded-arc", "long-curve", "alg-not-oid", "alg-empty-oid",
        "alg-cut-oid", "alg-padded-arc", "alg-long-oid", "ec-null", "ec-int", "ec-string"])
def test_a_key_that_cannot_be_read_is_none(spki):
    assert cert_facts(cert(tbs(spki=spki))) is None


def test_ec_keys_name_the_three_nist_curves_and_dot_any_other():
    assert cert_facts(cert(tbs(spki=ec_spki(P256)))).curve == "P-256"
    assert cert_facts(cert(tbs(spki=ec_spki(bytes.fromhex("2b81040022"))))).curve == "P-384"
    assert cert_facts(cert(tbs(spki=ec_spki(bytes.fromhex("2b81040023"))))).curve == "P-521"
    assert cert_facts(cert(tbs(spki=ec_spki(bytes.fromhex("2b8104000a"))))).curve == "1.3.132.0.10"
    assert cert_facts(cert(tbs(spki=ec_spki(bytes.fromhex("883703"))))).curve == "2.999.3"
    explicit = seq(seq(oid(EC_OID), seq(tlv(0x02, b"\x01"))), tlv(0x03, b"\x00\x04"))
    facts = cert_facts(cert(tbs(spki=explicit)))
    assert (facts.key_type, facts.key_bits, facts.curve) == ("ec", None, None)     # explicit parameters: no name


def test_an_unknown_key_algorithm_is_other():
    spki = seq(seq(oid(bytes.fromhex("2b6570"))), tlv(0x03, b"\x00" + b"\x01" * 32))      # Ed25519
    facts = cert_facts(cert(tbs(spki=spki)))
    assert (facts.key_type, facts.key_bits, facts.curve) == ("other", None, None)
    spki = seq(seq(oid(bytes.fromhex("2a864886f70d01010a")), seq()), tlv(0x03, b"\x00\x01"))  # RSASSA-PSS, params
    assert cert_facts(cert(tbs(spki=spki))).key_type == "other"


def test_n5_only_a_well_formed_algorithm_oid_and_named_or_explicit_ec_parameters_are_read():
    """r1 N5 [J]: a key whose algorithm OID is malformed, or an ec key whose parameters are neither a named curve (OID)
    nor explicit (SEQUENCE), is unreadable: cert_facts gives None, like every other key it cannot read, so the
    certificate's answer blocks promotion and T10 reports no key facts it did not read."""
    explicit = seq(seq(oid(EC_OID), seq(tlv(0x02, b"\x01"))), tlv(0x03, b"\x00\x04"))
    assert (cert_facts(cert(tbs(spki=explicit))).key_type, cert_facts(cert(tbs(spki=explicit))).curve) == ("ec", None)
    for bad in (seq(seq(oid(EC_OID), b"\x05\x00"), tlv(0x03, b"\x00\x04")),
                seq(seq(oid(b"\x2b\x65\x80")), tlv(0x03, b"\x00\x01"))):
        assert cert_facts(cert(tbs(spki=bad))) is None


def test_r2_cert_names_reads_the_names_when_the_key_or_validity_cannot_be_read():
    """r2 SHOULD-2: cert_names gives (names_text, names_whole) for any certificate whose structure and Names it can
    read, whether or not its key and validity are readable; cert_facts keeps its None for those (T10 gets nothing it
    did not read)."""
    subj = name((CN, 0x0C, b"SIMATIC S7-1500"), (O, 0x0C, b"Siemens"))
    good = cert(tbs(subject=subj))
    assert lightjudge.cert_names(good) == (cert_facts(good).names_text, True) == ("SIMATIC S7-1500 / Siemens / "
                                                                                  "ca.example.com", True)
    for part in ({"spki": seq(seq(oid(EC_OID), b"\x05\x00"), tlv(0x03, b"\x00\x04"))},
                 {"spki": seq(seq(oid(b"\x2b\x65\x80")), tlv(0x03, b"\x00\x01"))},
                 {"spki": rsa_spki(b"")},
                 {"valid": validity(na=tlv(0x17, b"2501010000Z"))},
                 {"valid": seq(tlv(0x17, b"240101000000Z"))}):
        der = cert(tbs(subject=subj, **part))
        assert cert_facts(der) is None, part
        assert lightjudge.cert_names(der) == ("SIMATIC S7-1500 / Siemens / ca.example.com", True), part
    cut = cert(tbs(subject=name((CN, 0x0C, b"a"), (C, 0x0C, b"y" * 1025)), valid=seq()))
    assert lightjudge.cert_names(cut) == ("a / " + "y" * 1024 + " / ca.example.com", False)
    issuer_cut = cert(tbs(issuer=name((CN, 0x0C, b"ca"), (C, 0x04, b"z")), valid=seq()))
    assert lightjudge.cert_names(issuer_cut) == ("host.example.com / ca / z", False)


@pytest.mark.parametrize("der", [
    cert(tbs(subject=seq(tlv(0x30, seq(oid(CN), tlv(0x0C, b"x")))), valid=seq())),        # a malformed subject
    cert(tbs(issuer=seq(tlv(0x31, seq(oid(CN)))), valid=seq())),                          # a malformed issuer
    cert(tbs(version=tlv(0xA0, tlv(0x02, b"\x03")), valid=seq())),                         # version 4
    cert(tbs(tail=tlv(0x02, b"\x01"), valid=seq())),                                       # an unknown TBS tail
    cert(tbs(valid=seq()))[:-1], cert(tbs(valid=seq()), extra=b"\x00"), b"", None, "30", b"\x30\x00"],
    ids=["bad-subject", "bad-issuer", "version-4", "bad-tail", "cut", "trailing", "empty", "none",
         "str", "empty-seq"])
def test_r2_cert_names_is_none_for_anything_else(der):
    assert lightjudge.cert_names(der) is None


def test_r2_cert_names_never_raises(monkeypatch):
    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(lightjudge, "_name", boom)
    assert lightjudge.cert_names(GOOD) is None


@pytest.mark.parametrize("text, want", [
    ("4.07-beta", (4, 7)), ("0.94.14rc21", (0, 94, 14)), ("4.07", (4, 7)), ("4", (4,)), ("1.2.3.4", (1, 2, 3, 4)),
    ("2.25b", (2, 25)), ("4.07.x", (4, 7)), ("10.0-rc1", (10, 0)), ("4.", (4,)), ("1.2a.3", (1, 2)),
    ("1.2.3.4.5", (1, 2, 3, 4))])
def test_r2_version_reads_the_leading_numbers(text, want):
    """r2 NIT-2: a version is its leading dot-separated numbers (at most four), up to the first part that is not all
    digits, whose leading digits count too."""
    assert lightjudge._version(text) == want


@pytest.mark.parametrize("text", ["", "beta", "-4.07", ".5", "1234567", "1234567.1", "x4.07", "\u0664.07", None, 4,
                                  "1" * 65])
def test_r2_version_refuses_text_with_no_leading_number(text):
    assert lightjudge._version(text) is None


# --- structure ----------------------------------------------------------------------------------------------------------

def test_the_optional_tbs_parts_are_taken_in_order_and_nothing_else():
    ext = tlv(0xA3, seq(seq(oid(bytes.fromhex("551d13")), tlv(0x04, seq()))))
    assert cert_facts(cert(tbs(tail=ext))) is not None
    assert cert_facts(cert(tbs(tail=tlv(0x81, b"\x00\x01") + tlv(0x82, b"\x00\x02") + ext))) is not None
    assert cert_facts(cert(tbs(version=b""))) is not None                        # v1: no version field
    for bad in (ext + ext, ext + tlv(0x81, b"\x00"), tlv(0x02, b"\x01"), tlv(0xA4, seq())):
        assert cert_facts(cert(tbs(tail=bad))) is None, bad.hex()
    assert cert_facts(cert(tbs(version=tlv(0xA0, tlv(0x02, b"\x03"))))) is None   # no version 4
    assert cert_facts(cert(tbs(version=tlv(0xA0, tlv(0x02, b"\x02") + tlv(0x02, b"\x02"))))) is None


def test_a_certificate_must_be_three_parts():
    body, alg, sig = tbs(), seq(oid(SHA256_RSA), b"\x05\x00"), tlv(0x03, b"\x00\x01")
    assert cert_facts(seq(body, alg, sig)) is not None
    assert body[1] == 0x82
    for bad in (seq(body, alg), seq(body, alg, sig, sig), seq(body, sig, alg), tlv(0x31, body + alg + sig),
                seq(tlv(0x31, body[4:]), alg, sig)):
        assert cert_facts(bad) is None


def _hdr(tag: int, raw_len: bytes) -> bytes:
    return bytes([tag]) + raw_len


@pytest.mark.parametrize("der", [
    b"", b"\x30", b"\x30\x00", b"\x30\x80" + GOOD[4:] + b"\x00\x00",              # empty, cut, empty SEQUENCE, indefinite
    _hdr(0x30, b"\x81\x05") + b"\x02\x01\x01\x05\x00",                             # long form for a short length
    _hdr(0x30, b"\x82\x00\x05") + b"\x02\x01\x01\x05\x00",                         # a leading zero length byte
    _hdr(0x30, b"\x84\xff\xff\xff\xff") + b"\x00" * 16,                             # a 4 GiB length
    _hdr(0x30, b"\x85\x00\x00\x00\x00\x05") + b"\x00" * 5,                          # five length bytes
    _hdr(0x30, b"\xff") + b"\x00" * 16,                                             # the reserved length byte
    _hdr(0x3F, b"\x81\x01\x00"),                                                    # a high tag number
    relen(+1),                                                                      # one byte too long
    relen(-1),                                                                      # one byte too short
    GOOD + b"\x00",                                                                 # a trailing byte
    GOOD + b"\x30\x00",                                                             # a whole TLV after it (r1 N1)
    GOOD + GOOD,                                                                    # a second certificate after it
], ids=["empty", "one-byte", "empty-seq", "indefinite", "nonminimal-81", "nonminimal-82", "4gib", "five-bytes",
        "reserved", "high-tag", "too-long", "too-short", "trailing", "trailing-tlv", "two-certs"])
def test_bad_der_is_none(der):
    assert cert_facts(der) is None


def test_an_inner_length_that_runs_past_its_parent_is_none():
    at = GOOD.find(b"\x31")                       # the issuer's first SET
    bad = GOOD[:at + 1] + bytes([GOOD[at + 1] + 1]) + GOOD[at + 2:]
    assert cert_facts(bad) is None


@pytest.mark.parametrize("raw, ok", [
    (b"\x0c\x05hello", True),                     # the same value, minimal
    (b"\x0c\x81\x05hello", False),                # long form for a short length
    (b"\x0c\x82\x00\x05hello", False),            # a leading zero length byte
    (b"\x0c\x80hello\x00\x00", False),            # indefinite
], ids=["minimal", "nonminimal-81", "nonminimal-82", "indefinite"])
def test_a_length_encoding_inside_a_valid_certificate_must_be_minimal_and_definite(raw, ok):
    subject = seq(tlv(0x31, seq(oid(CN), raw)))
    assert (cert_facts(cert(tbs(subject=subject))) is not None) is ok


def test_a_high_tag_number_anywhere_is_none():
    assert cert_facts(cert(tbs(tail=tlv(0xA3, seq(b"\x04\x01\x00"))))) is not None
    assert cert_facts(cert(tbs(tail=tlv(0xA3, seq(b"\x9f\x02\x01\x00"))))) is None


def test_more_elements_than_max_tlvs_is_none():
    """A real certificate has a few hundred elements; past MAX_TLVS the walk stops (each OU adds four)."""
    assert lightjudge.MAX_TLVS == 4096
    assert cert_facts(cert(tbs(issuer=name(*[(OU, 0x0C, b"u")] * 1000)))) is not None
    assert cert_facts(cert(tbs(issuer=name(*[(OU, 0x0C, b"u")] * 1030)))) is None


def test_deep_nesting_is_none():
    deep = b"\x05\x00"
    for _ in range(40):
        deep = seq(deep)
    assert cert_facts(cert(tbs(tail=tlv(0xA3, deep)))) is None
    shallow = b"\x05\x00"
    for _ in range(3):
        shallow = seq(shallow)
    assert cert_facts(cert(tbs(tail=tlv(0xA3, shallow)))) is not None


def test_oversize_input_is_none_and_not_bytes_is_none():
    assert len(GOOD) < lightjudge.DER_CAP == 64 * 1024
    big = cert(tbs(subject=name((CN, 0x0C, b"x" * (64 * 1024)))))
    assert len(big) > 64 * 1024 and cert_facts(big) is None
    for bad in (None, "text", bytearray(GOOD), memoryview(GOOD), 7, [GOOD]):
        assert cert_facts(bad) is None

    class Lying(bytes):
        pass
    assert cert_facts(Lying(GOOD)) is None


def test_a_certificate_near_the_cap_still_reads():
    pad = b"x" * (60 * 1024)
    facts = cert_facts(cert(tbs(subject=name((CN, 0x0C, b"big.example.com"), (C, 0x0C, pad)))))
    assert facts is not None and facts.subject == "CN=big.example.com"


@settings(max_examples=400, deadline=None, database=None, suppress_health_check=list(HealthCheck))
@given(st.binary(max_size=2048))
def test_random_bytes_never_raise(raw):
    got = cert_facts(raw)
    assert got is None or isinstance(got, CertFacts)


@settings(max_examples=300, deadline=None, database=None, suppress_health_check=list(HealthCheck))
@given(st.integers(min_value=0, max_value=len(GOOD) - 1), st.integers(min_value=0, max_value=255))
def test_any_one_byte_change_never_raises(at, value):
    got = cert_facts(GOOD[:at] + bytes([value]) + GOOD[at + 1:])
    assert got is None or isinstance(got, CertFacts)


def test_a_raising_inner_step_is_none(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(lightjudge, "_header", boom)
    assert cert_facts(GOOD) is None


# --- ssh_product ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("banner, want", [
    (b"SSH-2.0-dropbear_2014.63\r\n", ("dropbear", "2014.63")),
    (b"SSH-2.0-dropbear_2012.55", ("dropbear", "2012.55")),
    (b"SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n", ("OpenSSH", "7.4p1")),
    (b"SSH-1.99-Cisco-1.25\r\n", ("Cisco", "1.25")),
    (b"SSH-2.0-ROSSSH\r\n", ("ROSSSH", None)),
    (b"SSH-2.0-dropbear\n", ("dropbear", None)),
    (b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", ("OpenSSH", "for_Windows_8.1")),
    (b"SSH-2.0-dropbear_2014.63-ubnt\r\n", ("dropbear", "2014.63-ubnt")),
    # r1 N7: the banner is cleaned as for promotion first (control characters made spaces, white space collapsed)
    (b"\x00SSH-2.0-dropbear_2012.55\r\n", ("dropbear", "2012.55")),
    (b" SSH-2.0-dropbear_2014.63", ("dropbear", "2014.63")),
    (b"SSH-2.0-dropbear_2014.63\x00x", ("dropbear", "2014.63")),
    (b"SSH-2.0-dropbear_2012.55\t\r\n", ("dropbear", "2012.55"))])
def test_ssh_product_reads_the_software_part(banner, want):
    assert ssh_product(banner) == want


@pytest.mark.parametrize("banner", [
    b"", b"SSH-1.5-OpenSSH_1.2\r\n", b"SSH-2.0-\r\n", b"SSH-2.0- dropbear_2014.63\r\n", b"ssh-2.0-dropbear_2014.63\r\n",
    b"HTTP/1.1 400 Bad Request\r\n", b"SSH-2.0-Foo/1.2\r\n", b"SSH-2.0-dropbear_\r\n", b"x SSH-2.0-dropbear_2014.63",
    b"SSH-2.0-" + b"a" * 200 + b"\r\n", "SSH-2.0-dröpbear_2014.63".encode(), b"SSH-2.0-dropbear_2014.63\xffx",
    None, "SSH-2.0-dropbear_2014.63", bytearray(b"SSH-2.0-dropbear_2014.63")])
def test_ssh_product_refuses_anything_else(banner):
    assert ssh_product(banner) is None


# --- server_products --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("header, want", [
    ("lighttpd/1.4.35", [("lighttpd", "1.4.35")]),
    ("Boa/0.94.14rc21", [("Boa", "0.94.14rc21")]),
    ("RomPager/4.07 UPnP/1.0", [("RomPager", "4.07"), ("UPnP", "1.0")]),
    ("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f", [("Apache", "2.4.41"), ("OpenSSL", "1.1.1f")]),
    ("GoAhead-Webs", [("GoAhead-Webs", None)]),
    ("Microsoft-IIS/10.0", [("Microsoft-IIS", "10.0")]),
    ("  thttpd/2.25b  ", [("thttpd", "2.25b")]),
    ("a/1 (nested (comment) here) b/2", [("a", "1"), ("b", "2")]),
    ("a/1(unclosed b/2", [("a", "1"), ("unclosed", None), ("b", "2")]),       # r2 NIT-2: an open comment is read
    ("a/1 (c/3) (open d/4", [("a", "1"), ("open", None), ("d", "4")]),          # only the comment left open
    ("x/1 (Boa/0.94 (c) d/4", [("x", "1"), ("Boa", "0.94"), ("c", None), ("d", "4")]),   # from the outer open "("
    ("Boa/0.94.14rc21,", [("Boa", "0.94.14rc21")]), ("Boa/0.94.14rc21;", [("Boa", "0.94.14rc21")]),
    ("nginx, Boa/0.94;x/1", [("nginx", None), ("Boa", "0.94"), ("x", "1")]),
    ("bad/ ok/1 /x a//b c/1/2", [("ok", "1")]),
    ("", []), ("()", [])])
def test_server_products_reads_the_tokens(header, want):
    assert server_products(header) == want


def test_server_products_takes_text_only_and_caps_it():
    for bad in (None, b"Boa/0.94", 7, ["Boa/0.94"]):
        assert server_products(bad) == []
    assert server_products("x" * 300 + " Boa/0.94") == [("Boa", "0.94")]      # r1 S1: read up to SEARCH_CAP
    assert server_products("x" * 4096 + " Boa/0.94") == []                       # past SEARCH_CAP: never seen
    assert server_products("Boa/0.94 " + "x" * 300) == [("Boa", "0.94")]
    assert server_products("nginx\x00Boa/0.94") == [("nginx", None), ("Boa", "0.94")]   # cleaned first


# --- purity, importers, regexes and CPU ---------------------------------------------------------------------------------

ALLOWED_IMPORTS = {"re", "html", "datetime", "dataclasses", "typing", "scanengine.tiers"}   # html: unescape (r1 S3)
BANNED_NAMES = {"socket", "ssl", "subprocess", "os", "sys", "lightwire", "importlib", "builtins", "__import__", "exec",
                "eval", "compile", "open", "Path", "globals", "locals", "vars", "print", "input", "breakpoint", "time"}
BANNED_ATTRS = {"today", "now", "utcnow", "monotonic", "sleep", "system", "popen", "connect", "read_text", "read_bytes",
                "open", "import_module", "__import__", "socket", "subprocess", "lightwire", "getpeercert"}


def _module_imports(path: Path, root: Path = REPO) -> set[str]:
    tree = ast.parse(path.read_text())
    package = list(path.relative_to(root).parent.parts)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package[:len(package) - (node.level - 1)] if node.level else []
            module = ".".join([*base, *(node.module.split(".") if node.module else [])])
            if module == "scanengine":
                out |= {f"scanengine.{a.name}" for a in node.names}
            else:
                out.add(module)
    return out


def test_lightjudge_imports_only_stdlib_text_and_time_types_and_tiers():
    assert _module_imports(SOURCE) <= ALLOWED_IMPORTS, _module_imports(SOURCE)
    tree = ast.parse(SOURCE.read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & BANNED_NAMES, names & BANNED_NAMES
    assert not attrs & BANNED_ATTRS, attrs & BANNED_ATTRS
    for node in ast.walk(tree):          # re.compile is the one compile allowed: on a constant pattern
        if isinstance(node, ast.Attribute) and node.attr == "compile":
            assert isinstance(node.value, ast.Name) and node.value.id == "re"


def test_the_import_pin_sees_a_banned_import(tmp_path):
    for source, module in (("import socket\n", "socket"), ("from scanengine import lightwire\n", "scanengine.lightwire"),
                           ("from . import lightwire\n", "scanengine.lightwire"), ("import os.path\n", "os.path"),
                           ("from datetime import datetime\n", "datetime")):
        where = tmp_path / "scanengine" / "probe.py"
        where.parent.mkdir(exist_ok=True)
        where.write_text(source)
        assert module in _module_imports(where, root=tmp_path), source


def test_only_the_guard_may_import_lightjudge():
    """T7a wires the judge into the guard; nothing else (no stage, the pipeline, the app or the CLI) may call it. T10 r2
    (pen ruling T10-PIN-4D): tierfind.py too, for server_products, ssh_product and is_old alone (pinned below)."""
    importers = []
    for root in ("scanengine", "app"):
        for path in sorted((REPO / root).rglob("*.py")):
            if path == SOURCE:
                continue
            tree = ast.parse(path.read_text())
            hit = any(isinstance(n, ast.Attribute) and n.attr == "lightjudge" for n in ast.walk(tree))
            hit = hit or any(isinstance(n, ast.Constant) and isinstance(n.value, str) and "lightjudge" in n.value
                             and not isinstance(p, ast.Expr) for p in ast.walk(tree) for n in ast.iter_child_nodes(p))
            if hit or any(m.endswith("lightjudge") for m in _module_imports(path)) or any(
                    isinstance(n, ast.ImportFrom) and any(a.name == "lightjudge" for a in n.names) for n in ast.walk(tree)):
                importers.append(path.relative_to(REPO).as_posix())
    assert set(importers) <= {"scanengine/guard.py", "scanengine/tierfind.py"}, importers


# T10 r2 (pen ruling T10-PIN-4D, 4 Dec): tierfind.py (report side: finding rules from run.json, sends nothing) may import
# lightjudge ONLY to call server_products, ssh_product and is_old, pure text parsers on recorded reads. The pin is T12's
# tierfilter pin, parameterised (tests/test_next343_tiers.py _reads_only_problems; that file also pins tierfind's tiers
# reads and its exact import set, TIERFIND_IMPORTS): one `from scanengine import lightjudge`, no alias, each use a call of
# one of the three, no getattr, no string naming the module outside a docstring, no dynamic way round.
TIERFIND = REPO / "scanengine" / "tierfind.py"
TIERFIND_LIGHTJUDGE_CALLS = frozenset({"server_products", "ssh_product", "is_old"})


def _tierfind_lightjudge_problems(source: str) -> list[str]:
    return _reads_only_problems(source, "lightjudge", TIERFIND_LIGHTJUDGE_CALLS, getattr_ok=False, calls_only=True,
                                prose_ok=False)


def test_tierfind_calls_only_the_three_text_parsers_of_lightjudge():
    assert _tierfind_lightjudge_problems(TIERFIND.read_text()) == []
    assert "scanengine.lightjudge" in _module_imports(TIERFIND)          # the call the allowance is for


_TIERFIND_GOOD = ("from scanengine import certs, lightjudge, tiers\n"
                  "def f(r, d):\n    \"\"\"Prose may name lightjudge in a docstring.\"\"\"\n"
                  "    return lightjudge.server_products(r), lightjudge.ssh_product(r), lightjudge.is_old('boa', None, d)\n")


def test_the_tierfind_lightjudge_pin_allows_the_three_calls():
    assert _tierfind_lightjudge_problems(_TIERFIND_GOOD) == []


@pytest.mark.parametrize("source,words", [(s.replace("tiers", "lightjudge"), w.replace("tiers", "lightjudge"))
                                          for s, w in READS_ONLY_REFUSALS])
def test_the_tierfind_lightjudge_pin_refuses_each_way_round_it(source, words):
    got = _tierfind_lightjudge_problems(source)
    assert any(words in p for p in got), (source, got)


@pytest.mark.parametrize("source,words", [
    ("from scanengine import lightjudge\nlightjudge.judge({}, None)\n", "lightjudge used at line 2 other than to call"),
    ("from scanengine import lightjudge\nlightjudge.cert_facts(b'')\n", "lightjudge used at line 2"),
    ("from scanengine import lightjudge\nlightjudge.OLD_SOFTWARE\n", "lightjudge used at line 2"),
    ("from scanengine import lightjudge\nf = lightjudge.is_old\n", "lightjudge used at line 2"),       # not called
    ("from scanengine import lightjudge\nmap(lightjudge.ssh_product, [])\n", "lightjudge used at line 2"),
    ("from scanengine import lightjudge\nlightjudge.is_old.__globals__\n", "__globals__: a way round the pin"),
    ("from scanengine import lightjudge\ngetattr(lightjudge, 'is_old')('boa', None, d)\n", "getattr: a way round the pin"),
    ("x = 'scanengine/lightjudge.py OLD_SOFTWARE, the settled rows only'\n", "a string naming the module"),
    ("x = ('see the lightjudge table',)\n", "a string naming the module"),
    ("from scanengine import tiers\ntiers.lightjudge\n", "an attribute named lightjudge"),
])
def test_the_tierfind_lightjudge_pin_refuses_every_other_name_and_use(source, words):
    got = _tierfind_lightjudge_problems(source)
    assert any(words in p for p in got), (source, got)


# T10-PIN-4D item 3 [J]: the three functions tierfind calls stay pure: no process, socket, file or clock other than the
# run_date passed in. The cheapest honest check: each is lightjudge.py's own top-level def (not re-bound, not imported from
# elsewhere), and the code it can reach inside lightjudge.py (its body plus every top-level def, class or constant it
# names, followed to the end) imports nothing, names no banned attribute, and uses only its own names, lightjudge.py's
# top-level names, the allow-listed imports and the builtins below. Covers: an import of subprocess/socket/os/http (or any
# module) inside that code, open() or any builtin not listed, a clock or I/O attribute, a call into tiers. Does not cover:
# lightjudge.py's import-time code (test_lightjudge_imports_only_stdlib_text_and_time_types_and_tiers pins the module).
PURE_IMPORTED = {"re", "html", "date", "datetime", "timezone", "dataclass"}
PURE_BUILTINS = {"type", "bytes", "str", "int", "bool", "tuple", "list", "dict", "set", "frozenset", "len", "range",
                 "enumerate", "isinstance", "any", "all", "min", "max", "sorted", "zip", "reversed", "ord", "chr",
                 "ValueError", "TypeError", "IndexError", "KeyError", "UnicodeDecodeError", "OverflowError", "None",
                 "True", "False"}
PURE_BANNED_ATTRS = {"now", "today", "utcnow", "time", "monotonic", "sleep", "system", "popen", "run", "connect", "urlopen",
                     "read_text", "read_bytes", "write_text", "write_bytes", "open", "import_module", "__import__",
                     "environ", "getenv", "socket", "subprocess", "getpeercert", "__globals__", "__dict__", "modules"}


def _pure_problems(source: str, name: str, path: Path = SOURCE) -> list[str]:
    tree = ast.parse(source)
    top = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top.setdefault(node.name, []).append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                for t in ast.walk(target):
                    if isinstance(t, ast.Name):
                        top.setdefault(t.id, []).append(node)
    imported = {a.asname or a.name.split(".")[0] for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in n.names}
    defs = top.get(name, [])
    if len(defs) != 1 or not isinstance(defs[0], ast.FunctionDef) or defs[0].decorator_list:
        return [f"{name}: not exactly one undecorated top-level def"]
    problems, seen, todo, reach = [], {name}, [defs[0]], []
    while todo:
        node = todo.pop()
        reach.append(node)
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in top and n.id not in seen:
                seen.add(n.id)
                todo.extend(top[n.id])
    local = {n.id for r in reach for n in ast.walk(r) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    local |= {n.arg for r in reach for n in ast.walk(r) if isinstance(n, ast.arg)}
    local |= {n.name for r in reach for n in ast.walk(r) if isinstance(n, ast.ExceptHandler) and n.name}
    for r in reach:
        for n in ast.walk(r):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                problems.append(f"{name}: an import at line {n.lineno}")
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                problems.append(f"{name}: global/nonlocal at line {n.lineno}")
            elif isinstance(n, ast.Attribute) and n.attr in PURE_BANNED_ATTRS:
                problems.append(f"{name}: .{n.attr} at line {n.lineno}")
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in top and n.id not in local and not (
                    n.id in imported and n.id in PURE_IMPORTED or n.id not in imported and n.id in PURE_BUILTINS):
                problems.append(f"{name}: names {n.id} at line {n.lineno}")
    return problems


@pytest.mark.parametrize("name", sorted(TIERFIND_LIGHTJUDGE_CALLS))
def test_the_three_lightjudge_functions_tierfind_calls_are_pure(name):
    import types
    fn = getattr(lightjudge, name)
    assert type(fn) is types.FunctionType and fn.__module__ == "scanengine.lightjudge"
    assert Path(fn.__code__.co_filename).resolve() == SOURCE.resolve()
    assert _pure_problems(SOURCE.read_text(), name) == []
    assert not {"os", "socket", "subprocess", "http", "sys", "io", "pathlib"} & {m.split(".")[0] for m in ALLOWED_IMPORTS}


_PURE_BASE = ("import re\nfrom datetime import date\n_R = re.compile('x')\n"
              "def _helper(t):\n    return _R.match(t)\n"
              "def is_old(product, version, run_date):\n    return isinstance(run_date, date) and _helper(product) is not None\n")


@pytest.mark.parametrize("planted,words", [
    ("    import subprocess\n", "an import at line"),
    ("    import socket\n", "an import at line"),
    ("    import os\n", "an import at line"),
    ("    import http.client\n", "an import at line"),
    ("    from os import path\n", "an import at line"),
    ("    open('x')\n", "names open"),
    ("    __import__('os')\n", "names __import__"),
    ("    eval('1')\n", "names eval"),
    ("    print(1)\n", "names print"),
    ("    date.today()\n", "is_old: .today at line"),
    ("    run_date.now()\n", "is_old: .now at line"),
    ("    tiers.decide(1)\n", "names tiers"),
    ("    re.sys.modules\n", "is_old: .modules at line"),
    ("    global _R\n", "global/nonlocal"),
])
def test_the_purity_pin_refuses_each_planted_change(planted, words):
    """Each change planted in the function itself and, separately, in a helper it calls (reached by the closure)."""
    for at in ("def is_old(product, version, run_date):\n", "def _helper(t):\n"):
        source = _PURE_BASE.replace(at, at + planted)
        got = _pure_problems(source, "is_old")
        assert any(words in p for p in got), (source, got)


def test_the_purity_pin_refuses_a_rebound_or_imported_function():
    for source in (_PURE_BASE + "is_old = _helper\n", "from somewhere import is_old\n",
                   _PURE_BASE + "def is_old(a, b, c):\n    return False\n",
                   _PURE_BASE.replace("def is_old", "@staticmethod\ndef is_old")):
        assert _pure_problems(source, "is_old"), source


def test_the_purity_pin_allows_the_plain_base():
    assert _pure_problems(_PURE_BASE, "is_old") == []


def _patterns():
    out = [v for v in vars(lightjudge).values() if isinstance(v, re.Pattern)]
    for table in (lightjudge.OT_MEDICAL_TEXT, lightjudge.PROMOTION_PATTERNS):
        out += [row.regex for row in table]
    out += [regex for _row, regex in lightjudge._HOLD_PATTERNS]      # NEXT 459: the hold's IGNORECASE compiles
    return out


def test_every_regex_is_bounded_with_no_repeated_group():
    """Linear by construction: no * or + anywhere, every {m,n} bounded, and no group repeated by a quantifier (a group may
    only be optional), so no nested quantifier exists. Inputs are capped before matching (CPU test below)."""
    pats = _patterns()
    assert len(pats) >= 20
    for p in pats:
        src = re.sub(r"\\.", "", p.pattern)                    # escaped characters are literals
        src = re.sub(r"\[[^\]]*\]", "C", src)                  # a class is one character
        assert "*" not in src and "+" not in src, p.pattern
        assert not re.search(r"\{[0-9]*,\}", src), p.pattern
        assert not re.search(r"\)[{]", src), p.pattern
        assert not re.search(r"\)\?\?|\)\?\{", src), p.pattern


def _within_bound(fn, *args) -> bool:
    """NEXT 539: the last argument is the text; measure fn(*fixed, text) with the load-robust
    bound (absolute floor plus linear-growth ratio plus the D1 5 x ceiling), not a fixed < 0.1.
    For the DER ids the quarter input is truncated, invalid DER rejected at once, so there the
    "growth" is meaningless and the check reduces to best-of-3 full cost <= budget (fail closed:
    a linear 0.15 s DER parser is False)."""
    return within_linear_bound(lambda text: fn(*args[:-1], text), args[-1])


def _nested(n_bytes: int) -> bytes:
    """A SEQUENCE nested as deep as the bytes allow, every length exact (built outward in one pass)."""
    headers, total = [], 2
    while True:
        head = b"\x30" + length(total)
        if total + len(head) > n_bytes:
            break
        headers.append(head)
        total += len(head)
    return b"".join(reversed(headers)) + b"\x05\x00"


HOSTILE_DER = {
    "nested": _nested(lightjudge.DER_CAP),
    "flat-many": seq(b"\x05\x00" * ((lightjudge.DER_CAP - 8) // 2)),
    "long-length": _hdr(0x30, b"\x84\x00\x00\xff\xf8") + (b"\x30\x84\x00\x00\xff\xf0" * 10920)[:65528],
    "chained-sets": cert(tbs(issuer=name(*[(OU, 0x0C, b"u")] * 4500))),
    "big-modulus": cert(tbs(spki=rsa_spki(b"\x00" + b"\xff" * 60000))),
    "random": random.Random(343).randbytes(lightjudge.DER_CAP),
}


@pytest.mark.parametrize("tag", sorted(HOSTILE_DER))
def test_cpu_hostile_der_at_the_cap(tag):
    der = HOSTILE_DER[tag]
    assert len(der) <= lightjudge.DER_CAP
    assert _within_bound(cert_facts, der)


HOSTILE_TEXT = {
    "s7": "S7-" * 85, "simatic": "SIMATI" * 42, "dicom": "dicomdicom " * 23, "b-braun": "B. B. B. " * 28,
    "phoenix": "Phoenix " * 32, "allen": "Allen-Allen-" * 21, "hp": "HP Color LaserJet Pro MFP Enterprise " * 7,
    "axis": "AXIS M3045-V " * 19, "proxmox": "a" * 200 + " - Proxmox Virtual", "dots": "." * 256, "spaces": " " * 256,
    "digits": "1" * 256, "parens": "(" * 256, "slashes": "a/" * 128, "dahua": "IPC-H" * 51,
    "zw-simatic": "SIMA\u200b" * 51, "shy-s7": "S7\xad\u2010" * 64, "dashes": "\u2010\u2212" * 128,
    "ge-joiners": "GE_ GE- GE\u2011" * 18, "commas": "Boa/0.94," * 28, "open-comments": "(a/1 " * 51,
    "versions": "RomPager/4.07-beta " * 13,
}


@pytest.mark.parametrize("tag", sorted(HOSTILE_TEXT))
def test_cpu_hostile_text_at_the_search_cap(tag):
    """r1 S1/S3: the OT/medical search and server_products read up to SEARCH_CAP characters, unescaped too."""
    text = (HOSTILE_TEXT[tag] * 20)[:lightjudge.SEARCH_CAP]
    assert _within_bound(lightjudge.ot_medical_ids, text)
    assert _within_bound(lightjudge.ot_medical_ids, ("&auml;" + text)[:lightjudge.SEARCH_CAP])
    assert _within_bound(server_products, text)


@pytest.mark.parametrize("tag", sorted(HOSTILE_TEXT))
def test_cpu_hostile_titles_headers_and_banners_at_the_cap(tag):
    text = HOSTILE_TEXT[tag][:256]
    banner = ("SSH-2.0-" + text)[:255].encode("latin-1", "replace")
    assert _within_bound(server_products, text)
    assert _within_bound(ssh_product, banner)
    assert _within_bound(lightjudge.ot_medical_ids, text)
    for field in ("title", "server", "banner"):
        assert _within_bound(lightjudge.promotion_ids, field, text)
