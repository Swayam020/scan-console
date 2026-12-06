"""NEXT 343 T4 (FRAGILE-TIERS-1N, spec v6 §1.3 rule 5, §1.4, I7): the built-in tables of scanengine/lightjudge.py and
`judge`, which turns the guard's light reads for one device into tiers.Reads.

- OT_MEDICAL_TEXT, PROMOTION_PATTERNS and OLD_SOFTWARE: every row has an id, a hit and a near-miss here (a row added
  without both fails the coverage tests). The pen's rule: bare "ABB", "Siemens" and "Philips" never count alone; a vendor
  name alone never promotes (pen Q2).
- judge: OT/medical text and old software count from any answer with readable text, whatever its error; promotion only
  from answers whose error is None (a truncated http answer too) (343-T4 Q1). An entry it cannot read counts for nothing
  and blocks promotion; input it cannot read at all (not a dict, or an internal error) is lightjudge.UNREADABLE, which
  tiers.after_reads turns into leave_alone (343-T4 Q2). Two tiers named means no promotion; the run date is passed in;
  never raises.
- I7 through judge then tiers.after_reads, with the real built-in ruleset's decisions: OT text blocks promotion, old
  software beats a promotion pattern, and only a rule-4 decision is promoted.
Addresses 192.0.2.x / 198.51.100.x and names example.com only."""
from datetime import date, datetime, timezone
from pathlib import Path
from types import MappingProxyType

import pytest

from scanengine import lightjudge, tiers
from scanengine.lightjudge import (OLD_SOFTWARE, OT_MEDICAL_TEXT, PROMOTION_PATTERNS, is_old, judge, ot_medical_ids,
                                   promotion_ids)
from scanengine.lightwire import LightAnswer
from scanengine.rules import fragile_hit, load
from scanengine.tiers import EMBEDDED, INFRASTRUCTURE, LEAVE_ALONE, TRULY_FRAGILE, Decision, Reads

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
IP, IP2 = "192.0.2.10", "198.51.100.20"
RUN = date(2026, 12, 2)


# --- answers as the wire gives them ----------------------------------------------------------------------------------

def http(title=None, server=None, *, port=80, error=None, truncated=False, ip=IP) -> dict:
    return {(ip, port, "http"): LightAnswer(kind="http", error=error, answered=True, scheme="http", status=200,
                                            server=server, title=title, truncated=truncated)}


def ssh(banner: bytes, *, port=22, error=None, ip=IP) -> dict:
    return {(ip, port, "ssh"): LightAnswer(kind="ssh", error=error, answered=True, banner=banner)}


def tls(der, *, port=443, error=None, ip=IP) -> dict:
    return {(ip, port, "tls"): LightAnswer(kind="tls", error=error, answered=True, protocol="TLSv1.2",
                                           cipher=("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128), cert_der=der)}


# a minimal DER certificate builder (the parser tests check the walker itself)
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _name(cn: str, o: str = "") -> bytes:
    rdn = [(bytes.fromhex("550403"), cn)] + ([(bytes.fromhex("55040a"), o)] if o else [])
    return _seq(*(_tlv(0x31, _seq(_tlv(0x06, a), _tlv(0x0C, v.encode()))) for a, v in rdn))


def make_cert(subject_cn="host.example.com", subject_o="", issuer_cn="ca.example.com", issuer_o="", *,
              subject: bytes | None = None, issuer: bytes | None = None) -> bytes:
    alg = _seq(_tlv(0x06, bytes.fromhex("2a864886f70d01010b")), b"\x05\x00")
    key = _seq(_tlv(0x02, b"\x00" + b"\xc1" * 256), _tlv(0x02, b"\x01\x00\x01"))
    spki = _seq(_seq(_tlv(0x06, bytes.fromhex("2a864886f70d010101")), b"\x05\x00"), _tlv(0x03, b"\x00" + key))
    issuer = _name(issuer_cn, issuer_o) if issuer is None else issuer
    subject = _name(subject_cn, subject_o) if subject is None else subject
    body = _seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x01"), alg, issuer,
                _seq(_tlv(0x17, b"240101000000Z"), _tlv(0x17, b"280101000000Z")), subject, spki)
    return _seq(body, alg, _tlv(0x03, b"\x00" + b"\x5a" * 32))


def _attrs(*pairs: tuple[bytes, int, bytes]) -> bytes:
    return _seq(*(_tlv(0x31, _seq(_tlv(0x06, a), _tlv(tag, v))) for a, tag, v in pairs))


def make_cert_attrs(subject: bytes, issuer: bytes | None = None) -> bytes:
    """A certificate whose subject (and issuer) Names are given as built by _attrs."""
    return make_cert(subject=subject, issuer=issuer)


ATTR = {"CN": bytes.fromhex("550403"), "O": bytes.fromhex("55040a"), "OU": bytes.fromhex("55040b"),
        "L": bytes.fromhex("550407"), "title": bytes.fromhex("55040c"), "description": bytes.fromhex("55040d"),
        "serialNumber": bytes.fromhex("550405"), "unstructuredName": bytes.fromhex("2a864886f70d010902")}
UTF8, IA5 = 0x0C, 0x16


def test_the_builder_makes_a_certificate_the_parser_reads():
    facts = lightjudge.cert_facts(make_cert("a.example.com", "Org"))
    assert facts is not None and facts.subject == "CN=a.example.com, O=Org"


# --- the tables: shape -------------------------------------------------------------------------------------------------

def test_every_row_has_a_unique_id_and_the_tables_are_tuples():
    ids = [r.id for r in OT_MEDICAL_TEXT] + [r.id for r in PROMOTION_PATTERNS] + [r.id for r in OLD_SOFTWARE]
    assert len(ids) == len(set(ids))
    assert all(isinstance(i, str) and i.strip() == i and i for i in ids)
    for table in (OT_MEDICAL_TEXT, PROMOTION_PATTERNS, OLD_SOFTWARE):
        assert isinstance(table, tuple) and table


def test_promotion_patterns_name_a_known_field_and_a_promotion_tier():
    for row in PROMOTION_PATTERNS:
        assert row.field in ("title", "server", "banner"), row.id
        assert row.tier in tiers.PROMOTION_TIERS, row.id


def test_promotion_groups_follow_the_ruling():
    """Network and hypervisor products promote to infrastructure; printers and cameras to embedded."""
    for row in PROMOTION_PATTERNS:
        group = row.id.split("-")[0]
        assert {"net": INFRASTRUCTURE, "hv": INFRASTRUCTURE, "prn": EMBEDDED, "cam": EMBEDDED}[group] == row.tier, row.id


def test_the_tables_are_frozen():
    with pytest.raises(Exception):
        PROMOTION_PATTERNS[0].tier = INFRASTRUCTURE
    with pytest.raises(Exception):
        OT_MEDICAL_TEXT[0].id = "x"
    with pytest.raises(Exception):
        OLD_SOFTWARE[0].product = "x"


def test_no_site_key_reaches_the_tables():
    """:128 of the spec: the promotion patterns, old-software table and OT/medical list are built in, with no site key.
    The module reads no file, so nothing a site writes can add a row."""
    text = (REPO / "scanengine" / "lightjudge.py").read_text()
    for word in ("load(", "rules.yml", "site.yml", "yaml", "json", "environ"):
        assert word not in text, word


# --- OT/medical text: every row a hit and a near-miss ------------------------------------------------------------------

OT_HIT = {
    "ot-siemens-simatic": "SIMATIC S7 web server",
    "ot-siemens-s7": "Siemens S7-1500 PLC",
    "ot-siemens-wincc": "WinCC WebNavigator",
    "ot-rockwell": "Rockwell Automation",
    "ot-allen-bradley": "Allen-Bradley 1756-EN2T",
    "ot-factorytalk": "FactoryTalk View SE",
    "ot-schneider-modicon": "Modicon M580",
    "ot-schneider-ecostruxure": "EcoStruxure Control Expert",
    "ot-honeywell-experion": "Honeywell Experion",
    "ot-abb-controller": "ABB AC500 web server",
    "ot-abb-800xa": "System 800xA",
    "ot-emerson-deltav": "DeltaV Operate",
    "ot-yokogawa": "Yokogawa CENTUM",
    "ot-mitsubishi-melsec": "MELSEC iQ-R",
    "ot-omron": "OMRON NJ501",
    "ot-beckhoff": "Beckhoff CX9020",
    "ot-beckhoff-twincat": "TwinCAT 3 runtime",
    "ot-wago": "WAGO 750-8202",
    "ot-phoenix-contact": "Phoenix Contact AXC F 2152",
    "ot-moxa": "Moxa NPort 5110",
    "med-ge-healthcare": "GE Healthcare CARESCAPE",
    "med-philips-intellispace": "Philips IntelliSpace Portal",
    "med-philips-intellivue": "IntelliVue MX450",
    "med-dicom": "DICOM gateway",
    "med-pacs": "Radiology PACS login",
    "med-pacs-picture-archiving": "Picture Archiving and Communication System",
    "med-draeger": "Draeger Infinity Gateway",
    "med-baxter": "Baxter Sigma Spectrum",
    "med-b-braun": "B. Braun Space",
}
OT_NEAR = {
    "ot-siemens-simatic": "Simaticx demo",
    "ot-siemens-s7": "Galaxy S7-edge review",
    "ot-siemens-wincc": "WinCCX",
    "ot-rockwell": "Rockwellian architecture",
    "ot-allen-bradley": "Allen Bradleys",
    "ot-factorytalk": "Factory Talk podcast",
    "ot-schneider-modicon": "Modiconnect",
    "ot-schneider-ecostruxure": "Eco Struxure",
    "ot-honeywell-experion": "Experion Technologies careers",
    "ot-abb-controller": "ABB Ltd careers",
    "ot-abb-800xa": "800xAB",
    "ot-emerson-deltav": "Delta Vision",
    "ot-yokogawa": "Yokogawara",
    "ot-mitsubishi-melsec": "Melsecure",
    "ot-omron": "Omronet",
    "ot-beckhoff": "Beckhoffer",
    "ot-beckhoff-twincat": "TwinCats",
    "ot-wago": "wagon wheel",
    "ot-phoenix-contact": "Phoenix Contacts list",
    "ot-moxa": "Kamoxa tea house",
    "med-ge-healthcare": "GE Appliances",
    "med-philips-intellispace": "IntelliSpaces",
    "med-philips-intellivue": "IntelliVuer",
    "med-dicom": "Medicom",
    "med-pacs": "Impacs Solutions",
    "med-pacs-picture-archiving": "Picture Archive",
    "med-draeger": "Dreger",
    "med-baxter": "Baxterville",
    "med-b-braun": "B. Braunstein",
}
# the pen's named near-misses: none of these is OT/medical text
PEN_NEAR = [
    "Philips 276E8V Monitor", "Philips Ambilight TV", "Philips Hue Bridge", "Siemens Gigaset N510 IP PRO",
    "Siemens OpenStage 40 SIP", "Gigaset", "OpenStage 60", "Siemens", "Philips", "ABB", "ABB Robotics careers",
    "Abbott Laboratories", "abbey road studios", "Abbey", "Moxanet", "pacsun store", "impacs", "Rockwell" + "er",
]


def test_every_ot_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in OT_MEDICAL_TEXT}
    assert set(OT_HIT) == ids
    assert set(OT_NEAR) == ids


@pytest.mark.parametrize("row_id", sorted(OT_HIT))
def test_an_ot_row_hits_its_text_in_any_case(row_id):
    text = OT_HIT[row_id]
    for variant in (text, text.upper(), text.lower(), f"[{text}]", f"Login - {text}"):
        assert row_id in ot_medical_ids(variant), variant


@pytest.mark.parametrize("row_id", sorted(OT_NEAR))
def test_an_ot_row_misses_its_near_miss(row_id):
    assert ot_medical_ids(OT_NEAR[row_id]) == (), (row_id, ot_medical_ids(OT_NEAR[row_id]))


@pytest.mark.parametrize("text", PEN_NEAR)
def test_the_pens_near_misses_are_not_ot(text):
    assert ot_medical_ids(text) == ()
    assert judge(http(title=text, server=text), RUN).ot_text is False


def test_bare_abb_siemens_and_philips_count_only_next_to_a_product_word():
    for bare in ("ABB", "Siemens", "Philips", "ABB Ltd", "Siemens AG", "Philips Healthcare"):
        assert ot_medical_ids(bare) == (), bare
    assert ot_medical_ids("Siemens SIMATIC HMI") == ("ot-siemens-simatic",)
    assert ot_medical_ids("Philips IntelliVue MX800") == ("med-philips-intellivue",)
    assert ot_medical_ids("ABB AC 800M") == ("ot-abb-controller",)
    assert ot_medical_ids("Dräger Delta") == ("med-draeger",)
    assert ot_medical_ids("DRÄGER") == ("med-draeger",)


@pytest.mark.parametrize("text, row_id", [
    ("Drager Infinity", "med-draeger"), ("DRAGER", "med-draeger"), ("Dr\ufffdger Delta", "med-draeger"),
    ("Drägerwerk AG", "med-draeger"), ("Draegerwerk AG", "med-draeger"), ("DICOMweb viewer", "med-dicom"),
    ("dicomserver", "med-dicom"), ("WADO DICOMweb", "med-dicom")])
def test_n4_drager_spellings_and_dicom_compounds_are_medical(text, row_id):
    """r1 N4 (cautious direction): Drager without the umlaut or the e, the wire's U+FFFD for a Latin-1 a-umlaut, the
    company name Drägerwerk [J], and DICOM inside a compound word (DICOMweb) all count."""
    assert row_id in ot_medical_ids(text), text
    assert judge({**http(title="EdgeOS"), **http(title=text, port=8080)}, RUN).ot_text is True


@pytest.mark.parametrize("text", ["S7-12345", "Galaxy S7-12345", "Dreger", "Dregerwerk", "Medicom", "Pedicom"])
def test_more_ot_near_misses(text):
    """r1 N1 (the S7 row's digit tail) and the near-misses kept after N4 widened Dräger and DICOM."""
    assert ot_medical_ids(text) == (), text


@pytest.mark.parametrize("title, row_id", [
    ("Allen&nbsp;Bradley", "ot-allen-bradley"), ("GE&nbsp;Healthcare", "med-ge-healthcare"),
    ("Dr&auml;ger", "med-draeger"), ("Dr&#228;ger", "med-draeger"), ("Dr&#xE4;ger", "med-draeger"),
    ("Phoenix&nbsp;Contact", "ot-phoenix-contact"), ("B.&nbsp;Braun", "med-b-braun"),
    ("Picture&#32;Archiving", "med-pacs-picture-archiving"), ("S7&#45;1200", "ot-siemens-s7"),
    ("SIMATIC&auml;", "ot-siemens-simatic"), ("Allen&#45;Bradley", "ot-allen-bradley")])
def test_s3_html_character_references_are_unescaped_for_the_ot_search(title, row_id):
    """r1 S3: the wire keeps a title's raw text; the OT/medical search reads it unescaped too (and as it is, so an
    entity that turns into a letter cannot hide a word: "SIMATIC&auml;")."""
    assert row_id in ot_medical_ids(title), title
    reads = judge({**http(title="EdgeOS"), **http(title=title, port=8080)}, RUN)
    assert reads.ot_text is True
    assert tiers.after_reads(decide(ROUTER), reads).tier == LEAVE_ALONE


def test_s3_promotion_text_is_not_unescaped():
    """r1 S3: unescaping is for the OT search only; a title that spells a product with references does not promote."""
    for title in ("Edge&#79;S", "EdgeOS&nbsp;", "&#69;dgeOS", "Login&#32;|&#32;OPNsense"):
        assert promotion_ids("title", title) == (), title
        assert judge(http(title=title), RUN) == Reads(), title


@pytest.mark.parametrize("row_id", sorted(OT_HIT))
def test_ot_text_is_found_in_every_field(row_id):
    text = OT_HIT[row_id]
    assert judge(http(title=text), RUN).ot_text is True
    assert judge(http(server=text), RUN).ot_text is True
    assert judge(ssh(b"SSH-2.0-OpenSSH_8.4 " + text.encode()), RUN).ot_text is True
    assert judge(tls(make_cert(subject_o=text)), RUN).ot_text is True
    assert judge(tls(make_cert(issuer_cn=text)), RUN).ot_text is True


@pytest.mark.parametrize("row_id", sorted(OT_NEAR))
def test_ot_near_misses_are_not_found_in_any_field(row_id):
    text = OT_NEAR[row_id]
    reads = {**http(title=text, server=text), **ssh(b"SSH-2.0-OpenSSH_8.4 " + text.encode()),
             **tls(make_cert(subject_o=text, issuer_o=text))}
    assert judge(reads, RUN).ot_text is False


# --- promotion patterns: every row a hit and a near-miss -----------------------------------------------------------------

PROMO_HIT = {
    "net-mikrotik-webfig": ("title", "RouterOS router configuration page"),
    "net-mikrotik-swos": ("title", "MikroTik SwOS"),
    "net-mikrotik-ssh": ("banner", "SSH-2.0-ROSSSH"),
    "net-juniper-jweb": ("title", "Log In - Juniper Web Device Manager"),
    "net-fortigate": ("title", "FortiGate 60E"),
    "net-cisco-ios-ssh": ("banner", "SSH-1.99-Cisco-1.25"),
    "net-cisco-ios-server": ("server", "cisco-IOS/12.1 HTTP-server/1.0(1)"),
    "net-ubiquiti-edgeos": ("title", "EdgeOS"),
    "net-ubiquiti-edgeswitch": ("title", "Ubiquiti EdgeSwitch"),
    "net-ubiquiti-unifi": ("title", "UniFi Network"),
    "net-ubiquiti-usg": ("title", "UniFi Security Gateway"),
    "net-pfsense": ("title", "pfSense - Login"),
    "net-pfsense-plus": ("title", "Netgate pfSense Plus - Login"),
    "net-opnsense": ("title", "Login | OPNsense"),
    "net-opnsense-short": ("title", "| OPNsense"),
    "hv-esxi": ("title", '" + ID_EESX_Welcome + "'),
    "hv-vcenter": ("title", '" + ID_VC_Welcome + "'),
    "hv-proxmox": ("title", "pve1.example.com - Proxmox Virtual Environment"),
    "hv-proxmox-api": ("server", "pve-api-daemon/3.0"),
    "prn-hp-ews": ("title", "HP LaserJet M1536dnf MFP\xa0\xa0\xa0192.0.2.1"),
    "prn-brother-ews": ("title", "Brother HL-L2350DW series"),
    "cam-hikvision-server": ("server", "Hikvision-Webs"),
    "cam-axis": ("title", "AXIS M3045-V Network Camera"),
}
# NEXT 527 r1 (safety MF1): no capture, so no promotion, but R21 only approved dropping them as PROMOTION rows. These
# keep their 65597a00 forms in HOLD_ONLY_PATTERNS: they hold (embedded_hits) and veto, never promote.
HOLD_ONLY_HIT = {
    "cam-hikvision-model": ("title", "DS-2CD2143G0-I"),
    "cam-dahua-model": ("title", "IPC-HDW2431T-AS"),
}
HOLD_ONLY_NEAR = {
    "cam-hikvision-model": ("title", "Hikvision"),
    "cam-dahua-model": ("title", "Dahua"),
}
PROMO_NEAR = {
    "net-mikrotik-webfig": ("title", "MikroTik tips and tricks blog"),
    "net-mikrotik-swos": ("title", "MikroTik SwOS guide"),
    "net-mikrotik-ssh": ("banner", "SSH-2.0-ROSSSHX"),
    "net-juniper-jweb": ("title", "Juniper Berry Farm"),
    "net-fortigate": ("title", "FortiGate firewall review"),
    "net-cisco-ios-ssh": ("banner", "SSH-2.0-Cisco_Systems"),
    "net-cisco-ios-server": ("server", "cisco-IOS-XE-fan"),
    "net-ubiquiti-edgeos": ("title", "EdgeOS tutorial"),
    "net-ubiquiti-edgeswitch": ("title", "Ubiquiti EdgeSwitch user guide"),
    "net-ubiquiti-unifi": ("title", "UniFi Protect"),
    "net-ubiquiti-usg": ("title", "UniFi Security Gateway review"),
    "net-pfsense": ("title", "pfSense documentation"),
    "net-pfsense-plus": ("title", "pfSense Plus - Login"),
    "net-opnsense": ("title", "OPNsense forum"),
    "net-opnsense-short": ("title", "| OPNsense forum"),
    "hv-esxi": ("title", "VMware ESXi download"),
    "hv-vcenter": ("title", "vSphere Client download"),
    "hv-proxmox": ("title", "Proxmox Virtual Environment documentation"),
    "hv-proxmox-api": ("server", "pve-api-daemon"),
    "prn-hp-ews": ("title", "HP LaserJet drivers download"),
    "prn-brother-ews": ("title", "Brother Bear"),
    "cam-hikvision-server": ("server", "Hikvision"),
    "cam-axis": ("title", "Axis Bank"),
}
VENDORS = ["MikroTik", "Juniper", "Juniper Networks", "Fortinet", "Cisco", "Cisco Systems", "Ubiquiti", "Netgate",
           "Deciso", "VMware", "Proxmox", "HP", "Hewlett-Packard", "Brother", "Hikvision", "HIKVISION", "Axis", "AXIS",
           "Axis Communications", "Dahua", "Siemens"]


def test_every_promotion_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in PROMOTION_PATTERNS}
    assert set(PROMO_HIT) == ids
    assert set(PROMO_NEAR) == ids


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_hits_its_product_form(row_id):
    field, text = PROMO_HIT[row_id]
    assert promotion_ids(field, text) == (row_id,)
    row = next(r for r in PROMOTION_PATTERNS if r.id == row_id)
    reads = {"title": http(title=text), "server": http(server=text), "banner": ssh(text.encode() + b"\r\n")}[field]
    assert judge(reads, RUN) == Reads(product_tier=row.tier, product_pattern=row_id)


@pytest.mark.parametrize("row_id", sorted(PROMO_NEAR))
def test_a_promotion_row_misses_its_near_miss(row_id):
    field, text = PROMO_NEAR[row_id]
    assert promotion_ids(field, text) == ()
    for f in ("title", "server", "banner"):
        assert promotion_ids(f, text) == (), (f, text)


@pytest.mark.parametrize("row_id", sorted(PROMO_HIT))
def test_a_promotion_row_is_anchored_and_bound_to_its_field(row_id):
    field, text = PROMO_HIT[row_id]
    for other in {"title", "server", "banner"} - {field}:
        assert row_id not in promotion_ids(other, text)
    for wrapped in (f"x {text}", f"{text} x", f"{text}!", f"!{text}", f"{text}\n{text}"):
        assert row_id not in promotion_ids(field, wrapped), wrapped


@pytest.mark.parametrize("vendor", VENDORS)
def test_a_vendor_name_alone_never_promotes(vendor):
    """Pen Q2."""
    for field in ("title", "server", "banner"):
        for text in (vendor, vendor.upper(), vendor.lower(), f"{vendor} login", f"Welcome to {vendor}"):
            assert promotion_ids(field, text) == (), (field, text)
    assert judge({**http(title=vendor, server=vendor), **ssh(f"SSH-2.0-{vendor}".encode())}, RUN).product_tier is None


def test_an_unknown_field_matches_nothing():
    for field in ("Title", "cert", "", None, 1):
        assert promotion_ids(field, "EdgeOS") == ()


def test_promotion_text_is_cleaned_like_the_wire():
    assert promotion_ids("title", "  EdgeOS \t") == ("net-ubiquiti-edgeos",)
    assert promotion_ids("title", "Login |\x00OPNsense") == ("net-opnsense",)
    assert promotion_ids("title", "Login  |  OPNsense") == ("net-opnsense",)


def test_s1_clean_collapses_then_cuts_as_the_wire_does():
    """r1 S1: lightwire.py:174 collapses white space and then cuts at TEXT_CAP; _clean does the same."""
    assert lightjudge._clean("a" + " " * 300 + "b") == "a b"
    assert lightjudge._clean("a" + "\x00" * 300 + "b") == "a b"
    assert lightjudge._clean("x" * 300) == "x" * 256


@pytest.mark.parametrize("field, text", [
    ("title", "FortiGate" + " " * 300 + "x"), ("title", "EdgeOS" + " " * 300), ("title", "EdgeOS" + "\x00" * 251),
    ("title", " " * 251 + "EdgeOS"), ("server", "cisco-IOS" + " " * 300), ("server", "Hikvision-Webs" + "\t" * 243),
    ("banner", "SSH-2.0-ROSSSH" + " " * 242)])
def test_s1_text_longer_than_its_cap_never_promotes(field, text):
    """r1 S1: a title or Server header longer than TEXT_CAP, or a banner longer than BANNER_CAP, before cleaning,
    never promotes (the wire never gives one; a caller that does is not trusted)."""
    assert len(text) > (lightjudge.BANNER_CAP if field == "banner" else lightjudge.TEXT_CAP)
    assert promotion_ids(field, text) == ()
    reads = {"title": http(title=text), "server": http(server=text),
             "banner": ssh(text.encode("latin-1") + b"\n")}[field]
    assert judge(reads, RUN).product_tier is None
    assert tiers.after_reads(decide(ROUTER), judge(reads, RUN)) == decide(ROUTER)


def test_s1_text_at_its_cap_still_promotes():
    title = "EdgeOS" + " " * 250
    assert len(title) == lightjudge.TEXT_CAP and promotion_ids("title", title) == ("net-ubiquiti-edgeos",)
    banner = b"SSH-2.0-ROSSSH" + b" " * 240 + b"\n"
    assert len(banner) == lightjudge.BANNER_CAP
    assert judge(ssh(banner), RUN).product_tier == INFRASTRUCTURE


@pytest.mark.parametrize("reads", [
    http(title="EdgeOS" + "\x00" * 300 + " SIMATIC"), http(title="x" * 300 + " SIMATIC"),
    http(title=" " * 4000 + "WinCC"), http(server="nginx" + " " * 300 + "Moxa"),
    ssh(b"SSH-2.0-OpenSSH_8.4 " + b"x" * 300 + b" Moxa\r\n"), ssh(b"SSH-2.0-OpenSSH_8.4 Dr\xc3\xa4ger\r\n"),
    ssh(b"SSH-2.0-OpenSSH_8.4 Dr\xe4ger\r\n")], ids=["nul-run", "x-run", "space-run", "server", "banner",
                                                       "banner-utf8", "banner-latin1"])
def test_s1_ot_text_past_the_cap_is_still_found(reads):
    """r1 S1: the OT/medical search reads up to SEARCH_CAP characters of each text (bytes of a banner, read as Latin-1
    and as UTF-8), not only the first TEXT_CAP."""
    assert lightjudge.SEARCH_CAP == 4096
    got = judge({**reads, **http(title="EdgeOS", ip=IP, port=8443)}, RUN)
    assert got.ot_text is True
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE


@pytest.mark.parametrize("reads", [
    http(title="x" * 4097), http(server="x" * 4097), ssh(b"SSH-2.0-OpenSSH_8.4 " + b"x" * 4100 + b"\r\n")],
    ids=["title", "server", "banner"])
def test_s1_text_past_the_search_cap_blocks_promotion(reads):
    """r1 S1: text longer than SEARCH_CAP cannot be searched in full for OT/medical text, so the device is not
    promoted (it keeps the tier it earned)."""
    got = judge({**reads, **http(title="EdgeOS", ip=IP, port=8443)}, RUN)
    assert got == Reads()
    assert tiers.after_reads(decide(ROUTER), got) == decide(ROUTER)


def test_s1_text_of_exactly_the_search_cap_is_searched_in_full_and_does_not_block():
    """The boundary: SEARCH_CAP characters are searched in full (no block); one more blocks promotion."""
    # r2 SHOULD-1: a clean banner past BANNER_CAP is refused and blocks, so the banner boundary is an errored answer
    for reads in (http(title="x" * 4096, error="incomplete"), http(server="x" * 4096, error="incomplete"),
                  ssh(b"x" * 4096, error="incomplete")):
        assert judge({**reads, **http(title="EdgeOS", port=8443)}, RUN).product_tier == INFRASTRUCTURE
    assert judge(http(title="x" * 4089 + " WinCC"), RUN).ot_text is True                  # 4095 characters


def test_s1_old_software_past_the_cap_is_still_found():
    assert judge(http(server="x" * 300 + " Boa/0.94"), RUN).old_software is True
    assert judge(http(server="nginx\x00RomPager/4.07"), RUN).old_software is True


def test_n3_the_pattern_source_note_says_what_a_wrong_pattern_can_do():
    """r1 N3: a typo can only miss a promotion; a pattern too broad can cause one, so the laptop checks every pattern
    against real devices before T11. NEXT 527 r1 nit 7: R21 checked the PROMOTION_PATTERNS strings against real
    captures. NEXT 527 r2 N2: per row, not as a blanket: six rows keep the memory warning for the forms R21 did not
    see (ESXi/vCenter alternatives, FortiGate model/VM64 suffixes, Axis, HP EWS, bare UniFi); the two HOLD_ONLY rows have no capture."""
    note, partial = lightjudge.MEMORY, lightjudge.PARTIAL_MEMORY
    assert "never fires" not in note
    assert "typo" in note and "too broad" in note and "real devices before T11" in note
    assert "R21" in note and "real captures" in note
    partial_rows = {"net-fortigate", "hv-esxi", "hv-vcenter", "cam-axis", "prn-hp-ews", "net-ubiquiti-unifi"}
    assert {row.id for row in PROMOTION_PATTERNS if partial in row.source} == partial_rows
    assert {row.id for row in PROMOTION_PATTERNS if note in row.source} == {
        row.id for row in PROMOTION_PATTERNS} - partial_rows
    assert "from memory" in partial and "not checked against a capture" in partial
    assert all("not from R21" in row.source for row in PROMOTION_PATTERNS if row.id in partial_rows)
    assert all(lightjudge.HOLD_MEMORY in row.source for row in lightjudge.HOLD_ONLY_PATTERNS)
    assert all("not checked against a capture" in row.source for row in lightjudge.HOLD_ONLY_PATTERNS)


# --- old software: every row a hit and a near-miss ---------------------------------------------------------------------

AGE_HIT = {
    "age-dropbear": [("dropbear", "2012.55"), ("dropbear", "2016.74"), ("Dropbear", "2014.63"),
                     ("dropbear", "2014.63-ubnt"), ("dropbear", "2014.63.1"), ("dropbear", "2016.74x"),
                     ("dropbear", "0.52"), ("Dropbear", "0.49")],
    "age-boa": [("Boa", "0.94.14rc21"), ("Boa", "0.94.13"), ("boa", None), ("BOA", "1.0")],
    "age-rompager": [("RomPager", "4.07"), ("RomPager", "4.51"), ("RomPager", "4.99"), ("RomPager", "2.10"),
                     ("rompager", "4"), ("Allegro-RomPager", "4.07"), ("Allegro-Software-RomPager", "4.06")],
    # NEXT 527 r1 MF2: 4.34-4.99 is old again (settled option (a) row, decisions-log 343-T4-TRAIN)
    "age-lighttpd": [("lighttpd", "1.4.16"), ("lighttpd", "1.4.35"), ("lighttpd", "1.4.43"),
                     ("lighttpd", "1.4.44"), ("lighttpd", "1.4.0"), ("lighttpd", "1.4.15")],
    "age-thttpd": [("thttpd", "2.20c"), ("thttpd", "2.25b"), ("thttpd", "2.26"), ("thttpd", "2.27")],
    "age-mini-httpd": [("mini_httpd", "1.19"), ("mini_httpd", "1.25")],
    "age-goahead": [("GoAhead", "2.1"), ("goahead", "2.5")],
    "age-goahead-webs": [("GoAhead-Webs", "2.1"), ("goahead-webs", "2.5")],
}
AGE_NEAR = {
    "age-dropbear": [("dropbear", "2017.75"), ("dropbear", "2022.83"), ("dropbear", None),
                     ("dropbear", "2014.12345"), ("dropbear", "x2014.63"), ("dropbear", "12014.63"),
                     ("dropbear", "2027.01"), ("dropbear", "1989.01"), ("dropbear", "2017.75-ubnt"),
                     ("dropbear", "14.63"), ("dropbearx", "2012.55"), ("vendor-dropbearx", "2012.55")],
    "age-boa": [("Boater", "1.0"), ("boa-constrictor", "1.0"), ("Boas", "0.94"), ("Boa_x", "1.0")],
    # NEXT 527 r1 MF2: 4.34 and 4.51 are old again (option (a)); they are hits, not near-misses
    "age-rompager": [("RomPager", "5.40"), ("RomPager", "10.0"), ("RomPager", "abc"), ("RomPager", None),
                     ("RomPager", ""), ("RomPagerX", "4.07"), ("Allegro-RomPagerX", "4.07"),
                     ("RomPager-Allegro", "4.07"), ("Allegro-Software-RomPager", "5.40")],
    "age-lighttpd": [("lighttpd", "1.4.45"), ("lighttpd", "1.4.85"),
                     ("lighttpd", "1.5.0"), ("lighttpd", "2.0"), ("lighttpd", None), ("lighttpd", "junk"),
                     ("lighttpdX", "1.4.35")],
    "age-thttpd": [("thttpd", "2.28"), ("thttpd", "2.29"), ("thttpd", "2.30"), ("thttpd", None),
                   ("thttpd", "junk"), ("thttpdX", "2.25b")],
    "age-mini-httpd": [("mini_httpd", "1.27"), ("mini_httpd", "1.30"), ("mini_httpd", "1.31"),
                      ("mini_httpd", None), ("mini_httpd", "junk"), ("mini_httpdX", "1.25")],
    "age-goahead": [("GoAhead", "3.6.4"), ("GoAhead", "4.0"), ("GoAhead", "5.0.1"), ("GoAhead", "1.9"),
                   ("GoAhead", None), ("GoAhead", "junk"), ("GoAheadX", "2.1")],
    "age-goahead-webs": [("GoAhead-Webs", "3.6.4"), ("GoAhead-Webs", "4.0"), ("GoAhead-Webs", None),
                        ("GoAhead-Webs", "junk"), ("GoAhead-WebsX", "2.1")],
}


def test_every_age_row_has_a_hit_and_a_near_miss():
    ids = {r.id for r in OLD_SOFTWARE}
    assert set(AGE_HIT) == ids == set(AGE_NEAR)


def test_the_r21_rows_only():
    """R21 (4 Dec 2026): VERIFIED/PARTIAL rows only; UNVERIFIED rows (GoAhead 3.x before 3.6.5, RomPager 5.x) get no
    R21 row, so they keep the unknown-age answer unless a settled [J] row already covers them: RomPager 4.34-4.99 is
    Swayam's settled option (a) (decisions-log 343-T4-TRAIN), which R21's UNVERIFIED tag must not narrow (Q1: caution
    never starts later)."""
    assert {r.product for r in OLD_SOFTWARE} == {"dropbear", "boa", "rompager", "lighttpd", "thttpd",
                                                 "mini_httpd", "goahead", "goahead-webs"}
    for product in ("GoAhead", "GoAhead-Webs"):
        assert not is_old(product, "3.6.4", RUN), product
    assert not is_old("RomPager", "5.40", RUN) and not is_old("Allegro-Software-RomPager", "5.40", RUN)
    # NEXT 527 r1 MF2: the settled option (a) row (4.34 <= v < 5) is still in the table, old for every run year
    rompager = next(r for r in OLD_SOFTWARE if r.product == "rompager")
    assert any(span.holds((4, 34)) and span.holds((4, 51)) and span.old for span in rompager.ranges)
    assert is_old("RomPager", "4.51", date(2020, 1, 1)) is True
    assert is_old("RomPager", "4.51", RUN) is True
    for product in ("OpenSSH", "Apache", "nginx"):
        assert not is_old(product, "1.0", RUN), product


@pytest.mark.parametrize("row_id", sorted(AGE_HIT))
def test_an_age_row_hits(row_id):
    for product, version in AGE_HIT[row_id]:
        assert is_old(product, version, RUN) is True, (product, version)


@pytest.mark.parametrize("row_id", sorted(AGE_NEAR))
def test_an_age_row_misses(row_id):
    for product, version in AGE_NEAR[row_id]:
        assert is_old(product, version, RUN) is False, (product, version)


def test_old_is_ten_years_before_the_run_year():
    assert is_old("dropbear", "2016.74", date(2026, 1, 1)) is True
    assert is_old("dropbear", "2017.75", date(2026, 12, 31)) is False
    assert is_old("dropbear", "2014.63", date(2023, 6, 1)) is False
    assert is_old("dropbear", "2014.63", date(2024, 6, 1)) is True
    assert is_old("dropbear", "2014.63", datetime(2024, 6, 1, tzinfo=timezone.utc)) is True


@pytest.mark.parametrize("bad", [None, "2026-12-02", 2026, object()])
def test_an_unreadable_run_date_ages_nothing(bad):
    assert is_old("dropbear", "2012.55", bad) is False
    assert is_old("boa", "0.94", bad) is False


def test_the_table_shape_maps_version_ranges_to_years():
    """A later commit adds the R21 rows as version ranges with a release year; the shape takes them today."""
    row = lightjudge.AgeRow(id="age-test", product="testd",
                            ranges=(lightjudge.VersionRange(low=(1,), below=(1, 4), year=2008),
                                    lightjudge.VersionRange(low=(1, 4), below=(2,), year=2020)))
    assert row.verdict("1.3.9", 2026) is True
    assert row.verdict("1.4", 2026) is False
    assert row.verdict("1.4", 2031) is True
    assert row.verdict("2.0", 2026) is False
    assert row.verdict("0.9", 2026) is False
    assert row.verdict("junk", 2026) is False


@pytest.mark.parametrize("banner, server, old", [
    (b"SSH-2.0-dropbear_2012.55\r\n", None, True), (b"SSH-2.0-dropbear_2019.78\r\n", None, False),
    (None, "Boa/0.94.14rc21", True), (None, "RomPager/4.07 UPnP/1.0", True), (None, "RomPager/5.40", False),
    (None, "lighttpd/1.4.35", True), (None, "lighttpd/1.4.44", True), (None, "lighttpd/1.4.45", False),
    (None, "GoAhead-Webs/2.1", True),
    (None, "Apache/2.2.3 (CentOS) Boa/0.94", True)])
def test_judge_finds_old_software_in_banners_and_server_headers(banner, server, old):
    reads = {**(ssh(banner) if banner else {}), **(http(server=server) if server else {})}
    assert judge(reads, RUN).old_software is old


def test_judge_takes_the_run_date_it_is_given():
    reads = ssh(b"SSH-2.0-dropbear_2014.63\r\n")
    assert judge(reads, date(2024, 1, 1)).old_software is True
    assert judge(reads, date(2023, 1, 1)).old_software is False


@pytest.mark.parametrize("reads", [
    ssh(b"SSH-2.0-dropbear_2014.63-ubnt\r\n"), ssh(b"SSH-2.0-dropbear_2012.55-vendor_build\r\n"),
    http(server="Allegro-Software-RomPager/4.06"), http(server="Allegro-RomPager/4.51 UPnP/1.0")])
def test_s4_suffixed_dropbear_and_vendor_prefixed_rompager_are_old(reads):
    """r1 S4 (the pen's cautious reading; settled rows only): a Dropbear version is judged on its leading YYYY.nn, and
    a product token on its last "-" part, so a vendor suffix or prefix cannot hide old software."""
    got = judge({**reads, **http(title="EdgeOS", port=8443)}, RUN)
    assert got.old_software is True
    assert tiers.after_reads(decide(ROUTER), got).tier == TRULY_FRAGILE


@pytest.mark.parametrize("banner", [
    b"\x00SSH-2.0-dropbear_2012.55\r\n", b"SSH-2.0-dropbear_2012.55\t\r\n", b" SSH-2.0-dropbear_2012.55\r\n",
    b"SSH-2.0-dropbear_2012.55\x00x\r\n", b"\x00\x1b\x7fSSH-2.0-dropbear_2012.55\r\n"])
def test_n7_old_software_is_read_from_the_cleaned_banner(banner):
    """r1 N7: ssh_product reads the same cleaned banner as promotion and the OT search, so a control character or white
    space around the identification cannot hide an old Dropbear while a title promotes."""
    got = judge({**ssh(banner), **http(title="EdgeOS")}, RUN)
    assert got.old_software is True, banner
    assert tiers.after_reads(decide(ROUTER), got).tier == TRULY_FRAGILE


@pytest.mark.parametrize("banner", [
    b"SSH-2.0-ROSSSH" + b" " * 241, b"SSH-2.0-ROSSSH" + b"\t" * 241, b"SSH-2.0-ROSSSH", b"SSH-2.0-ROSSSH\r",
    b"SSH-2.0-ROSSSH\r\n" + b"x"])
def test_n6_a_banner_without_its_line_ending_never_promotes(banner):
    """r1 N6: the wire keeps a line up to and with its LF; a line of BANNER_CAP bytes with no LF was cut, so it does not
    promote, even with no error. Only a whole line ending in LF may promote."""
    assert judge(ssh(banner), RUN) == Reads()
    assert judge(ssh(b"SSH-2.0-ROSSSH\n"), RUN).product_tier == INFRASTRUCTURE


# --- judge: what counts ------------------------------------------------------------------------------------------------

def test_no_reads_is_no_verdict():
    assert judge({}, RUN) == Reads()


def test_the_unreadable_verdict_is_not_a_reads_so_after_reads_leaves_the_device_alone():
    """343-T4 Q2 (pen): judge's answer for input it cannot read at all is lightjudge.UNREADABLE, a frozen value that is
    not a tiers.Reads, so tiers._reads_ok fails and after_reads (unchanged) gives leave_alone."""
    u = lightjudge.UNREADABLE
    assert not isinstance(u, Reads) and tiers._reads_ok(u) is False
    assert isinstance(u.why, str) and u.why
    with pytest.raises(Exception):
        u.why = "x"
    for d in (decide(ROUTER), decide(CAMERA), decide(INFRA_BOX)):
        assert tiers.after_reads(d, u).tier == LEAVE_ALONE


@pytest.mark.parametrize("bad", [None, [], "x", 7, [((IP, 80, "http"), None)], MappingProxyType(http(title="EdgeOS"))])
def test_light_reads_that_are_not_a_dict_are_unreadable_and_leave_the_device_alone(bad):
    got = judge(bad, RUN)
    assert got is lightjudge.UNREADABLE
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(INFRA_BOX), got).tier == LEAVE_ALONE


def test_an_internal_exception_is_unreadable_and_leaves_the_device_alone(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("judge broke")
    monkeypatch.setattr(lightjudge, "_judge", boom)
    got = judge(http(title="EdgeOS"), RUN)
    assert got is lightjudge.UNREADABLE
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(CAMERA), got).tier == LEAVE_ALONE


def test_no_reads_made_changes_nothing():
    """None (the caller made no light read) and judge on an empty dict both leave the decision as it was."""
    assert judge({}, RUN) == Reads()
    for d in (decide(ROUTER), decide(CAMERA), decide(INFRA_BOX)):
        assert tiers.after_reads(d, None) == d
        assert tiers.after_reads(d, judge({}, RUN)) == d


ERRORS = ["timeout", "closed", "incomplete", "garbage", "stopped", "tls", "error", "no_banner", "too_large"]


@pytest.mark.parametrize("error", ERRORS)
def test_an_errored_answer_counts_for_ot_text_and_old_software_but_never_promotes(error):
    """343-T4 Q1 (pen): caution counts from any answer with readable text, whatever its error; promotion only from an
    answer whose error is None."""
    reads = {**http(title="SIMATIC S7-1500", server="Boa/0.94", error=error),
             **ssh(b"SSH-2.0-dropbear_2012.55\r\n", error=error), **tls(make_cert(subject_o="Moxa"), error=error)}
    assert judge(reads, RUN) == Reads(ot_text=True, old_software=True)
    assert judge(http(title="EdgeOS", error=error), RUN) == Reads()
    assert judge(ssh(b"SSH-2.0-ROSSSH\r\n", error=error), RUN) == Reads()
    assert judge(tls(make_cert(subject_o="Moxa"), error=error), RUN) == Reads(ot_text=True)
    assert judge(http(server="RomPager/4.07", error=error), RUN) == Reads(old_software=True)


def test_an_incomplete_simatic_title_leaves_the_device_alone():
    reads = judge(http(title="SIMATIC S7-1500", error="incomplete"), RUN)
    assert reads.ot_text is True
    assert tiers.after_reads(decide(ROUTER), reads).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(ROUTER, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE


def test_an_errored_promotion_title_does_not_promote():
    reads = judge(http(title="RouterOS router configuration page", error="incomplete"), RUN)
    assert reads == Reads()
    assert tiers.after_reads(decide(ROUTER), reads) == decide(ROUTER)
    mixed = judge({**http(title="AXIS M3045-V Network Camera", error="timeout", port=8080), **http(title="EdgeOS")}, RUN)
    assert mixed == Reads(product_tier=INFRASTRUCTURE, product_pattern="net-ubiquiti-edgeos")   # only clean ones name


def test_an_errored_partial_dropbear_banner_is_old_software():
    for banner in (b"SSH-2.0-dropbear_2012.55", b"SSH-2.0-dropbear_2012.55 partial comm"):
        reads = judge(ssh(banner, error="incomplete"), RUN)
        assert reads.old_software is True
        assert tiers.after_reads(decide(INFRA_BOX), reads).tier == TRULY_FRAGILE


def test_an_errored_answer_with_unreadable_fields_or_certificate_blocks_promotion():
    for key, answer in (((IP2, 80, "http"), Odd(**{**GOOD_HTTP, "error": "incomplete", "title": b"SIMATIC"})),
                        ((IP2, 443, "tls"), Odd(kind="tls", error="timeout", cert_der=b"\x30\x03\x02\x01")),
                        ((IP2, 22, "ssh"), Odd(kind="ssh", error="incomplete", banner="SSH-2.0-dropbear_2012.55"))):
        assert judge({**http(title="EdgeOS"), key: answer}, RUN) == Reads()


def test_a_truncated_http_answer_still_counts():
    assert judge(http(title="EdgeOS", truncated=True), RUN).product_tier == INFRASTRUCTURE
    assert judge(http(title="WinCC", truncated=True), RUN).ot_text is True


def test_an_errored_read_does_not_block_another_reads_promotion():
    reads = {**http(title="EdgeOS"), **tls(None, error="timeout"), **ssh(b"", error="no_banner")}
    assert judge(reads, RUN) == Reads(product_tier=INFRASTRUCTURE, product_pattern="net-ubiquiti-edgeos")


class Odd:
    """An answer the judge cannot trust: any attribute set as given."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class Raising:
    def __getattr__(self, name):
        raise RuntimeError(name)


class Sub(str):
    """A str subclass: a lying value the judge does not read."""


GOOD_HTTP = dict(kind="http", error=None, answered=True, title=None, server=None)
BAD_ENTRIES = {
    "kind-mismatch": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "kind": "ssh"})),
    "unknown-kind": ((IP, 80, "gopher"), Odd(**{**GOOD_HTTP, "kind": "gopher"})),
    "title-bytes": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "title": b"SIMATIC"})),
    "server-int": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "server": 7})),
    "error-int": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "error": 0})),
    "no-error": ((IP, 80, "http"), Odd(kind="http", title=None, server=None)),
    "banner-str": ((IP, 22, "ssh"), Odd(kind="ssh", error=None, banner="SSH-2.0-dropbear_2012.55")),
    "cert-str": ((IP, 443, "tls"), Odd(kind="tls", error=None, cert_der="30")),
    "cert-garbage": ((IP, 443, "tls"), Odd(kind="tls", error=None, cert_der=b"\x30\x03\x02\x01")),
    "raising": ((IP, 80, "http"), Raising()),
    "none": ((IP, 80, "http"), None),
    "key-short": ((IP, 80), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-str": ((IP, "80", "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-bool": ((IP, True, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-ip-int": ((3221225994, 80, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-str": ("192.0.2.10:80:http", LightAnswer(kind="http", error=None, answered=True)),
    "key-port-0": ((IP, 0, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-65536": ((IP, 65536, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "key-port-neg": ((IP, -1, "http"), LightAnswer(kind="http", error=None, answered=True)),
    "title-str-subclass": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "title": Sub("SIMATIC")})),
    "server-str-subclass": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "server": Sub("Boa/0.94")})),
    "error-str-subclass": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "error": Sub("timeout")})),
    "kind-str-subclass": ((IP, 80, "http"), Odd(**{**GOOD_HTTP, "kind": Sub("http")})),
}


@pytest.mark.parametrize("tag", sorted(BAD_ENTRIES))
def test_an_unreadable_answer_counts_for_nothing_and_blocks_promotion(tag):
    """343-T4 Q2: one bad entry only blocks promotion; it never forces leave_alone. The tier stays as earned."""
    key, answer = BAD_ENTRIES[tag]
    reads = {**http(title="EdgeOS", ip=IP2, port=8080), key: answer}
    got = judge(reads, RUN)
    assert got == Reads() and tiers._reads_ok(got)
    assert tiers.after_reads(decide(ROUTER), got) == decide(ROUTER)          # rule 4: not promoted, not left alone
    assert tiers.after_reads(decide(CAMERA), got) == decide(CAMERA)          # rule 3: embedded, as earned
    assert tiers.after_reads(decide(INFRA_BOX), got) == decide(INFRA_BOX)    # rule 3: infrastructure, as earned


def test_an_unreadable_answer_does_not_hide_other_answers_caution():
    key, answer = BAD_ENTRIES["raising"]
    reads = {key: answer, **http(title="SIMATIC", server="Boa/0.94", ip=IP2, port=8080)}
    assert judge(reads, RUN) == Reads(ot_text=True, old_software=True)


def test_no_certificate_is_not_unreadable():
    for der in (None, b""):
        assert judge({**tls(der), **http(title="EdgeOS")}, RUN).product_tier == INFRASTRUCTURE


def test_an_unreadable_run_date_blocks_promotion_but_not_ot_text():
    """Old software cannot be judged without a run date, and it must beat a promotion: no promotion (fail closed)."""
    for bad in (None, "2026-12-02", 2026):
        assert judge(http(title="EdgeOS"), bad) == Reads()
        assert judge(http(title="WinCC"), bad) == Reads(ot_text=True)


def test_two_tiers_named_is_no_promotion():
    """[J, pen agreed]: a device that looks like a router and a camera at once is not promoted."""
    reads = {**http(title="EdgeOS"), **http(title="AXIS M3045-V Network Camera", port=8080)}
    assert judge(reads, RUN) == Reads()


def test_one_tier_named_by_several_patterns_records_every_id_in_table_order():
    a = {**http(title="vSphere Client", port=8080), **http(title="EdgeOS", port=443), **ssh(b"SSH-2.0-ROSSSH\r\n")}
    b = dict(reversed(list(a.items())))
    want = Reads(product_tier=INFRASTRUCTURE,
                 product_pattern="net-mikrotik-ssh,net-ubiquiti-edgeos,hv-vcenter")
    assert [r.id for r in PROMOTION_PATTERNS].index("net-mikrotik-ssh") < \
        [r.id for r in PROMOTION_PATTERNS].index("net-ubiquiti-edgeos") < \
        [r.id for r in PROMOTION_PATTERNS].index("hv-vcenter")
    assert judge(a, RUN) == judge(b, RUN) == want


def test_judge_never_raises_and_gives_a_readable_reads_or_the_unreadable_verdict():
    class BadDict(dict):
        def items(self):
            raise RuntimeError("items")

        def __iter__(self):
            raise RuntimeError("iter")

    cases = [None, {}, BadDict(http(title="EdgeOS")), *({k: v} for k, v in BAD_ENTRIES.values()),
             http(title="x" * 100000), http(server="Boa/" + "1." * 50000), ssh(b"SSH-2.0-" + b"\xff" * 100000),
             tls(b"\x30\x84\xff\xff\xff\xff"), {(IP, 80, "http"): LightAnswer(kind="http", error=None, answered=True,
                                                                           title="EdgeOS", server="Boa/0.9")}]
    for case in cases:
        got = judge(case, RUN)
        if type(case) is dict:
            assert tiers._reads_ok(got), case                   # a dict is judged entry by entry
        else:
            assert got is lightjudge.UNREADABLE, case            # None, a dict subclass: not judged at all


def test_judge_searches_long_text_up_to_the_search_cap():
    """r1 S1: a title past TEXT_CAP is still searched for OT text, up to SEARCH_CAP characters (was: the first 256)."""
    assert judge(http(title="x" * 300 + " SIMATIC"), RUN).ot_text is True
    assert judge(http(title="SIMATIC " + "x" * 300), RUN).ot_text is True
    assert judge(http(title="x" * 4096 + " SIMATIC"), RUN).ot_text is False      # past the bound: not seen ...
    unsearched = {**http(title="x" * 4096 + " SIMATIC"), **http(title="EdgeOS", port=8080)}
    assert judge(unsearched, RUN) == Reads()                                     # ... so no promotion


# --- certificates: every subject and issuer attribute is searched (r1 S2) ----------------------------------------------

@pytest.mark.parametrize("attr, tag, value", [
    ("L", UTF8, b"SIMATIC Plant 3"), ("title", UTF8, b"WinCC Runtime"), ("description", UTF8, b"IntelliVue MX450"),
    ("unstructuredName", IA5, b"Modicon M580"), ("serialNumber", 0x13, b"S7-1500"), ("OU", UTF8, b"Moxa NPort")])
@pytest.mark.parametrize("where", ["subject", "issuer"])
def test_s2_ot_text_in_any_certificate_attribute_is_found(attr, tag, value, where):
    plain = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["OU"], UTF8, b"Unit One"))
    name = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["OU"], UTF8, b"Unit One"), (ATTR[attr], tag, value))
    der = make_cert_attrs(name, plain) if where == "subject" else make_cert_attrs(plain, name)
    assert lightjudge.cert_facts(der) is not None
    got = judge({**http(title="EdgeOS"), **tls(der)}, RUN)
    assert got.ot_text is True, (attr, where)
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE


def test_s2_ot_text_after_long_kept_values_is_found():
    """The reviewer's p11 case: CN, O and OU of 64 characters each (X.520's bounds), then a second OU with SIMATIC; and
    p1 P2a: a CN of 250 characters then O=SIMATIC."""
    long = _attrs((ATTR["CN"], UTF8, b"c" * 64), (ATTR["O"], UTF8, b"o" * 64), (ATTR["OU"], UTF8, b"u" * 64),
                  (ATTR["OU"], UTF8, b"Plant SIMATIC"))
    assert judge({**http(title="EdgeOS"), **tls(make_cert_attrs(long))}, RUN).ot_text is True
    assert judge({**http(title="EdgeOS"), **tls(make_cert(subject_cn="d" * 250, subject_o="SIMATIC"))}, RUN).ot_text
    facts = lightjudge.cert_facts(make_cert_attrs(long))
    assert facts.subject.startswith("CN=" + "c" * 64) and len(facts.subject) <= 256        # the display is unchanged


def test_s2_an_attribute_value_of_an_unknown_string_type_is_searched_and_blocks_promotion():
    """An attribute outside CN/O/OU whose value is not a known string type is still searched (its bytes read as
    Latin-1), and, as it could not be decoded, it blocks promotion [J]."""
    odd = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["description"], 0x04, b"SIMATIC"))
    assert judge(tls(make_cert_attrs(odd)), RUN).ot_text is True
    quiet = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["description"], 0x04, b"plain"))
    assert judge({**http(title="EdgeOS"), **tls(make_cert_attrs(quiet))}, RUN) == Reads()


def test_s2_a_name_past_the_value_or_total_cap_blocks_promotion():
    """Each value is searched up to VALUE_CAP bytes and both Names together up to SEARCH_CAP characters; a certificate
    with more than that cannot be searched in full, so it blocks promotion (and still gives the OT text it holds)."""
    over_value = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["description"], UTF8, b"x" * 1025))
    at_value = _attrs((ATTR["CN"], UTF8, b"d.example.com"), (ATTR["description"], UTF8, b"x" * 1024))
    many = _attrs(*[(ATTR["OU"], UTF8, b"u" * 60)] * 70)                                 # 70 x 63 > 4096
    assert judge({**http(title="EdgeOS"), **tls(make_cert_attrs(at_value))}, RUN).product_tier == INFRASTRUCTURE
    assert judge({**http(title="EdgeOS"), **tls(make_cert_attrs(over_value))}, RUN) == Reads()
    assert judge({**http(title="EdgeOS"), **tls(make_cert_attrs(many))}, RUN) == Reads()
    late = _attrs((ATTR["description"], UTF8, b"x" * 1000 + b" SIMATIC"))
    assert judge(tls(make_cert_attrs(late)), RUN).ot_text is True


# --- I7: through judge, then tiers.after_reads, with the real built-in decisions ---------------------------------------

MAC = "00:10:00:00:00:01"


def dev(ports, vendor) -> dict:
    return {"id": IP, "ips": [IP], "macs": [MAC], "vendor": vendor, "os_family_guess": None, "ttl_families": [],
            "names": {"netbios": None, "rdp": None, "tls": []}, "hypervisor": None, "role": None,
            "ports": [{"port": p, "proto": "tcp", "product": ""} for p in ports]}


def decide(device, **kw) -> Decision:
    sigs = tuple(s.id for s in RS.fragile if fragile_hit(device, s.when) is not None)
    return tiers.decide(device, sigs, RS, **kw)


ROUTER = dev([22, 80], "TP-LINK TECHNOLOGIES CO.,LTD.")         # nothing earned: rule 4 (I16)
CAMERA = dev([80, 554], "Hangzhou Hikvision Digital Technology Co.,Ltd.")    # earned embedded: rule 3
OT_BOX = dev([502, 80], "Acme Widgets Ltd")                    # forced OT: rule 1, or rule 2 under fragile_ot_light
INFRA_BOX = dev([22, 443], "NETGEAR")                          # earned infrastructure: rule 3 (Ruling 4)


def test_the_fixture_decisions():
    assert (decide(ROUTER).tier, decide(ROUTER).rule, decide(ROUTER).promotable) == (TRULY_FRAGILE, 4, True)
    assert (decide(CAMERA).tier, decide(CAMERA).rule) == (EMBEDDED, 3)
    assert (decide(INFRA_BOX).tier, decide(INFRA_BOX).rule) == (INFRASTRUCTURE, 3)
    assert (decide(OT_BOX).tier, decide(OT_BOX, ot_light=True).tier, decide(OT_BOX, ot_light=True).rule) == \
        (LEAVE_ALONE, TRULY_FRAGILE, 2)


def test_i7_a_promotion_pattern_alone_promotes_a_rule_4_device():
    reads = judge(http(title="RouterOS router configuration page"), RUN)
    got = tiers.after_reads(decide(ROUTER), reads)
    assert (got.tier, got.rule) == (INFRASTRUCTURE, 5) and "net-mikrotik-webfig" in got.why


def test_i7_ot_text_blocks_promotion():
    """A device with a MikroTik title AND a SIMATIC certificate subject: leave_alone, or truly_fragile under ot_light."""
    reads = judge({**http(title="RouterOS router configuration page"),
                   **tls(make_cert(subject_cn="SIMATIC S7-1500", subject_o="Siemens AG"))}, RUN)
    assert reads.ot_text is True and reads.product_tier == INFRASTRUCTURE      # judged faithfully; the order is tiers'
    assert tiers.after_reads(decide(ROUTER), reads).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(ROUTER, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE
    assert tiers.after_reads(decide(CAMERA), reads).tier == LEAVE_ALONE


def test_i7_ot_text_in_a_banner_or_server_header_blocks_promotion_too():
    for reads in ({**http(title="EdgeOS"), **ssh(b"SSH-2.0-OpenSSH_8.4 Moxa\r\n")},
                  {**http(title="EdgeOS", server="WAGO-Webserver")}):
        assert tiers.after_reads(decide(ROUTER), judge(reads, RUN)).tier == LEAVE_ALONE


def test_i7_old_software_beats_a_promotion_pattern():
    """A dropbear 2012 banner and a run in 2026: truly_fragile, not promoted."""
    reads = judge({**http(title="RouterOS router configuration page"), **ssh(b"SSH-2.0-dropbear_2012.55\r\n")}, RUN)
    assert reads.old_software is True and reads.product_tier == INFRASTRUCTURE
    got = tiers.after_reads(decide(ROUTER), reads)
    assert (got.tier, got.rule) == (TRULY_FRAGILE, 5) and "old" in got.why
    assert tiers.after_reads(decide(CAMERA), reads).tier == TRULY_FRAGILE        # an earned tier is demoted too


def test_i7_promotion_happens_only_for_a_rule_4_decision():
    reads = judge(http(title="RouterOS router configuration page"), RUN)
    assert tiers.after_reads(decide(CAMERA), reads).tier == EMBEDDED                # rule 3: unchanged
    assert tiers.after_reads(decide(OT_BOX), reads).tier == LEAVE_ALONE             # rule 1: unchanged
    assert tiers.after_reads(decide(OT_BOX, ot_light=True), reads, ot_light=True).tier == TRULY_FRAGILE   # rule 2
    camera_reads = judge(http(title="AXIS M3045-V Network Camera"), RUN)
    assert tiers.after_reads(decide(ROUTER), camera_reads).tier == EMBEDDED


def test_i7_two_tiers_leave_a_rule_4_device_truly_fragile():
    reads = judge({**http(title="EdgeOS"), **http(title="AXIS M3045-V Network Camera", port=8080)}, RUN)
    assert tiers.after_reads(decide(ROUTER), reads).tier == TRULY_FRAGILE


# --- r2: refused clean text vetoes, unreadable-key certificates still searched, issuer flag, Server tokens, OT views -----

CISCO_255 = b"SSH-2.0-Cisco-1.25" + b" " * 237                          # the wire's cut line: 255 bytes, no LF, error None


@pytest.mark.parametrize("refused, other", [
    (ssh(CISCO_255), http(title="HP LaserJet M404")),                                     # reviewer veto.py, wire-shaped
    (http(title="EdgeOS" + " " * 300), http(server="Hikvision-Webs", port=8080)),       # reviewer veto.py, non-wire
    (http(title="x" * 257), http(title="EdgeOS", port=8080)),                             # title over TEXT_CAP
    (http(server="x" * 257), http(title="EdgeOS", port=8080)),                            # Server over TEXT_CAP
    (ssh(b"SSH-2.0-OpenSSH_8.4 " + b"x" * 240 + b"\n"), http(title="EdgeOS")),          # banner over BANNER_CAP
    (ssh(b"SSH-2.0-OpenSSH_8.4"), http(title="EdgeOS")),                                  # banner with no LF
], ids=["veto-cisco-255-no-lf", "veto-edgeos-300", "title-over-cap", "server-over-cap", "banner-over-cap",
        "banner-no-lf"])
def test_r2_should1_a_clean_answer_whose_text_is_refused_blocks_promotion(refused, other):
    """r2 SHOULD-1 (pen's cautious call): a clean answer whose title, Server header or banner promotion_ids refuses
    (over its cap, or a banner without its LF) blocks promotion for the device, as an unsearched text does: the refused
    text could have named another tier."""
    assert judge(other, RUN).product_tier is not None                       # alone, the other answer promotes
    got = judge({**refused, **other}, RUN)
    assert got == Reads()
    assert tiers.after_reads(decide(ROUTER), got) == decide(ROUTER)          # rule 4: stays truly_fragile


@pytest.mark.parametrize("refused", [
    ssh(CISCO_255, error="incomplete"), http(title="x" * 257, error="incomplete"),
    ssh(b"SSH-2.0-OpenSSH_8.4", error="incomplete")], ids=["banner", "title", "banner-no-lf"])
def test_r2_should1_an_errored_answer_keeps_todays_behaviour(refused):
    """Pen ruling Q1 unchanged: an errored answer never promotes and (today) does not veto another answer's promotion;
    whether it should veto is the pen's open question, not changed here."""
    got = judge({**refused, **http(title="EdgeOS", port=8080)}, RUN)
    assert got == Reads(product_tier=INFRASTRUCTURE, product_pattern="net-ubiquiti-edgeos")


def test_r2_should1_a_whole_line_at_the_caps_still_promotes():
    """The boundary: a banner of BANNER_CAP bytes ending in LF and a title of TEXT_CAP characters are not refused."""
    banner = b"SSH-2.0-ROSSSH" + b" " * 240 + b"\n"
    title = "EdgeOS" + " " * 250
    assert judge({**ssh(banner), **http(title=title)}, RUN).product_tier == INFRASTRUCTURE
    assert judge({**ssh(b"SSH-2.0-OpenSSH_8.4\r\n"), **http(server="x" * 256), **http(title="EdgeOS", port=8080)},
                 RUN).product_tier == INFRASTRUCTURE


SIMATIC_SUBJECT = _attrs((ATTR["CN"], UTF8, b"SIMATIC S7-1500"), (ATTR["O"], UTF8, b"Siemens"))
QUIET_SUBJECT = _attrs((ATTR["CN"], UTF8, b"d.example.com"))
EC_OID_RAW = bytes.fromhex("2a8648ce3d0201")
_EC_POINT = _tlv(0x03, b"\x00\x04" + b"\x11" * 64)
BAD_SPKI = {
    "ec-null-params": _seq(_seq(_tlv(0x06, EC_OID_RAW), b"\x05\x00"), _EC_POINT),
    "ec-int-params": _seq(_seq(_tlv(0x06, EC_OID_RAW), _tlv(0x02, b"\x01")), _EC_POINT),
    "alg-padded-arc": _seq(_seq(_tlv(0x06, b"\x2a\x80\x48"), b"\x05\x00"), _tlv(0x03, b"\x00" + b"\x01" * 8)),
    "alg-empty-oid": _seq(_seq(_tlv(0x06, b""), b"\x05\x00"), _tlv(0x03, b"\x00" + b"\x01" * 8)),
    "alg-cut-oid": _seq(_seq(_tlv(0x06, b"\x2a\x86"), b"\x05\x00"), _tlv(0x03, b"\x00" + b"\x01" * 8)),
    "rsa-negative": _seq(_seq(_tlv(0x06, bytes.fromhex("2a864886f70d010101")), b"\x05\x00"),
                         _tlv(0x03, b"\x00" + _seq(_tlv(0x02, b"\x80" + b"\x00" * 127), _tlv(0x02, b"\x01\x00\x01")))),
}
BAD_VALIDITY = {
    "utctime-no-seconds-after": _seq(_tlv(0x17, b"240101000000Z"), _tlv(0x17, b"2501010000Z")),
    "utctime-no-seconds-before": _seq(_tlv(0x17, b"2401010000Z"), _tlv(0x17, b"250101000000Z")),
    "one-time": _seq(_tlv(0x17, b"240101000000Z")),
    "not-a-time": _seq(_tlv(0x0C, b"240101000000Z"), _tlv(0x17, b"250101000000Z")),
}


def _cert_with(subject: bytes, *, spki: bytes | None = None, validity: bytes | None = None) -> bytes:
    alg = _seq(_tlv(0x06, bytes.fromhex("2a864886f70d01010b")), b"\x05\x00")
    key = _seq(_tlv(0x02, b"\x00" + b"\xc1" * 256), _tlv(0x02, b"\x01\x00\x01"))
    spki = _seq(_seq(_tlv(0x06, bytes.fromhex("2a864886f70d010101")), b"\x05\x00"),
                _tlv(0x03, b"\x00" + key)) if spki is None else spki
    validity = _seq(_tlv(0x17, b"240101000000Z"), _tlv(0x17, b"280101000000Z")) if validity is None else validity
    body = _seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x01"), alg, _name("ca.example.com"), validity, subject,
                spki)
    return _seq(body, alg, _tlv(0x03, b"\x00" + b"\x5a" * 32))


UNREADABLE_PARTS = {**{k: {"spki": v} for k, v in BAD_SPKI.items()}, **{k: {"validity": v} for k, v in BAD_VALIDITY.items()}}


def test_r2_the_certificate_builder_reads_when_every_part_is_good():
    assert lightjudge.cert_facts(_cert_with(SIMATIC_SUBJECT)) is not None


@pytest.mark.parametrize("tag", sorted(UNREADABLE_PARTS))
def test_r2_should2_a_certificate_with_an_unreadable_key_or_validity_is_still_searched_for_ot_text(tag):
    """r2 SHOULD-2: the subject and issuer are searched for OT/medical text even when the key or the validity cannot be
    read (reviewer n5/n5b): CN "SIMATIC S7-1500" gives ot_text, so a rule-4 device and an earned tier are left alone.
    cert_facts still gives None, so T10 gets no key or validity facts it did not read."""
    der = _cert_with(SIMATIC_SUBJECT, **UNREADABLE_PARTS[tag])
    assert lightjudge.cert_facts(der) is None
    alone = judge(tls(der), RUN)
    assert alone == Reads(ot_text=True)
    with_title = judge({**tls(der), **http(title="EdgeOS")}, RUN)
    assert with_title.ot_text is True
    for device in (ROUTER, INFRA_BOX, CAMERA):
        assert tiers.after_reads(decide(device), alone).tier == LEAVE_ALONE
    assert tiers.after_reads(decide(ROUTER), with_title).tier == LEAVE_ALONE


@pytest.mark.parametrize("tag", sorted(UNREADABLE_PARTS))
def test_r2_should2_such_a_certificate_still_blocks_promotion(tag):
    der = _cert_with(QUIET_SUBJECT, **UNREADABLE_PARTS[tag])
    assert judge({**tls(der), **http(title="EdgeOS")}, RUN) == Reads()
    assert judge(tls(der), RUN) == Reads()


def test_r2_should2_a_certificate_it_cannot_walk_gives_no_names():
    """Only the key and the validity may be unreadable: a malformed Name, or DER it cannot walk, still counts for
    nothing (and blocks promotion)."""
    bad_name = _seq(_tlv(0x30, _seq(_tlv(0x06, ATTR["CN"]), _tlv(0x0C, b"SIMATIC"))))
    for der in (_cert_with(bad_name, spki=BAD_SPKI["ec-null-params"]),
                _cert_with(SIMATIC_SUBJECT, spki=BAD_SPKI["ec-null-params"])[:-1]):
        assert lightjudge.cert_names(der) is None
        assert judge({**tls(der), **http(title="EdgeOS")}, RUN) == Reads()


def test_r2_nit1_the_issuers_whole_flag_blocks_promotion():
    """r2 NIT-1 (reviewer mutant B): an issuer value past VALUE_CAP, or of no known string type, cannot be searched in
    full, so it blocks promotion as the subject's does."""
    subject = _attrs((ATTR["CN"], UTF8, b"d.example.com"))
    for issuer in (_attrs((ATTR["CN"], UTF8, b"ca.example.com"), (ATTR["description"], UTF8, b"x" * 1025)),
                   _attrs((ATTR["CN"], UTF8, b"ca.example.com"), (ATTR["description"], 0x04, b"plain"))):
        der = make_cert_attrs(subject, issuer)
        assert lightjudge.cert_facts(der).names_whole is False
        assert judge({**tls(der), **http(title="EdgeOS")}, RUN) == Reads()
    ok = make_cert_attrs(subject, _attrs((ATTR["CN"], UTF8, b"ca.example.com"), (ATTR["description"], UTF8, b"x" * 1024)))
    assert judge({**tls(ok), **http(title="EdgeOS")}, RUN).product_tier == INFRASTRUCTURE


@pytest.mark.parametrize("server", [
    "Boa/0.94.14rc21,", "Boa/0.94.14rc21;", "nginx,Boa/0.94", "nginx; Boa/0.94", "RomPager/4.07-beta",
    "Allegro-Software-RomPager/4.07-beta UPnP/1.0", "(Boa/0.94", "nginx (Boa/0.94", "x/1 (y) (RomPager/4.07"])
def test_r2_nit2_old_software_behind_a_separator_a_suffix_or_an_open_comment(server):
    """r2 NIT-2 (cautious; no new rows, no years): Server products are split on "," and ";" too (http.client joins two
    Server headers with ", "), a version is read by its leading numbers (4.07-beta is 4.07), and the words of a comment
    left open are read as products too."""
    got = judge({**http(server=server), **http(title="EdgeOS", port=8080)}, RUN)
    assert got.old_software is True, server
    assert tiers.after_reads(decide(ROUTER), got).tier == TRULY_FRAGILE


@pytest.mark.parametrize("product, version", [("RomPager", "5.40-beta"), ("RomPager", "beta-4.07"),
                                              ("RomPager", "1234567.1"), ("RomPager", "-4.07")])
def test_r2_nit2_leading_numbers_only(product, version):
    assert is_old(product, version, RUN) is False, version


@pytest.mark.parametrize("title, row_id", [
    ("Allen‐Bradley", "ot-allen-bradley"), ("S7&#8209;1200", "ot-siemens-s7"), ("S7‑1200", "ot-siemens-s7"),
    ("S7−1200", "ot-siemens-s7"), ("S7–1500", "ot-siemens-s7"), ("S7&minus;1500", "ot-siemens-s7"),
    ("SIMA​TIC", "ot-siemens-simatic"), ("SIMA\xadTIC", "ot-siemens-simatic"),
    ("SIMA&shy;TIC", "ot-siemens-simatic"), ("Win﻿CC", "ot-siemens-wincc"), ("Mo⁠xa", "ot-moxa"),
    ("GE_Healthcare", "med-ge-healthcare"), ("GE-Healthcare", "med-ge-healthcare"),
    ("GE‐Healthcare", "med-ge-healthcare"), ("Picture_Archiving", "med-pacs-picture-archiving"),
    ("Picture-Archiving", "med-pacs-picture-archiving"), ("Honeywell_Experion", "ot-honeywell-experion"),
    ("Experion-PKS", "ot-honeywell-experion"), ("ABB_AC500", "ot-abb-controller"), ("ABB-AC-800M", "ot-abb-controller"),
    ("System_800xA", "ot-abb-800xa"), ("System800xA", "ot-abb-800xa"), ("B._Braun", "med-b-braun"), ("Phoenix_Contact", "ot-phoenix-contact"),
    ("Allen_Bradley", "ot-allen-bradley")])
def test_r2_nit3_format_characters_dashes_and_joiners_do_not_hide_ot_text(title, row_id):
    """r2 NIT-3 (OT search only): invisible format characters (Unicode Cf) dropped, Unicode dashes made "-", and the
    multi-word rows take a space, "_", "-" or nothing between their words."""
    assert row_id in ot_medical_ids(title), title
    got = judge({**http(title=title), **http(title="EdgeOS", port=8080)}, RUN)
    assert got.ot_text is True
    assert tiers.after_reads(decide(ROUTER), got).tier == LEAVE_ALONE


def test_r2_nit3_a_format_character_next_to_a_word_is_still_a_boundary():
    """Dropping format characters is an extra view: the text as given is searched too, so "SIMATIC​plant" (whose
    joined form has no boundary) is still found."""
    assert "ot-siemens-simatic" in ot_medical_ids("SIMATIC​plant")
    assert "ot-moxa" in ot_medical_ids("x​Moxa­NPort")


@pytest.mark.parametrize("title", ["Edge​OS", "Edge\xadOS", "FortiGate VM64‐KVM", "UniFi‐OS",
                                   "Login ‐ Juniper Web Device Manager"])
def test_r2_nit3_promotion_text_is_not_normalised(title):
    assert promotion_ids("title", title) == (), title
    assert judge(http(title=title), RUN) == Reads(), title


def test_r2_nit3_the_format_class_is_exactly_unicode_cf():
    """The module drops format characters with a fixed class (no unicodedata import); it must be exactly category Cf
    for this Python's Unicode, and the dash map exactly the dashes named."""
    import sys
    import unicodedata
    every = "".join(chr(c) for c in range(sys.maxunicode + 1))
    cf = {ch for ch in every if unicodedata.category(ch) == "Cf"}
    assert set(lightjudge._FORMAT.findall(every)) == cf
    assert set(lightjudge._DASHES) == {chr(c) for c in (*range(0x2010, 0x2016), 0x2212, 0xFE58, 0xFE63, 0xFF0D)}
