"""NEXT 343 T4 (FRAGILE-TIERS-1N, spec v6 §1.3 rule 5, §1.4): the guard's judgement of its own light reads. Pure: it
imports only re, html (unescape), datetime, dataclasses and scanengine.tiers (a static test pins it); no socket, TLS,
process, file or
clock, and it reads the wire's answers duck-typed, so it never imports the wire module. Only the guard may import it
(T7a wires it in; a static test pins the importers). The tables are built in, with no site key (spec :128).

Parsers (each never raises; anything it cannot read gives None, or an empty list):
- cert_facts(der): a DER TLV walker over one X.509 certificate. Every length is checked against its parent; definite,
  minimal lengths and one-byte tags only; at most DER_CAP bytes, MAX_DEPTH levels and MAX_TLVS elements, the whole tree
  walked before any field is read, and nothing after the certificate. Gives the validity (aware UTC datetimes; UTCTime
  and GeneralizedTime as RFC 5280 section 4.1.2.5 writes them), the key (rsa with the modulus bit length, ec with the
  curve's name or dotted OID, or other; a malformed algorithm OID, or ec parameters that are neither a named curve nor
  explicit, give None), and the subject and issuer as short text (CN, O, OU in that order, each value cleaned, the whole
  capped at TEXT_CAP characters). For the OT search it also gives names_text: every attribute value of the subject then
  the issuer (each up to VALUE_CAP bytes; a value of no known string type read as Latin-1), up to SEARCH_CAP
  characters, and names_whole: False when any of that was cut or not decoded (r1 S2). NEXT 407's expiry comes from
  here; the finding itself is T10. A certificate whose validity or key it cannot read gives None.
- cert_names(der): (names_text, names_whole) of a certificate whose structure and Names it can read, even when its
  validity or key cannot be read (r2 SHOULD-2: such names are still searched for OT text); None otherwise.
- ssh_product(banner): the software part of an `SSH-2.0-<softwareversion> <comments>` line, read from the banner
  cleaned as for promotion (r1 N7), split at its first "_" or "-" into (product, version or None).
- server_products(header): the product[/version] tokens of a Server header's first SEARCH_CAP characters, cleaned,
  comments dropped (a comment left open is read), split on white space, "," and ";" (r2 NIT-2).
Every regex is linear by construction: no * or +, every repeat bounded, no repeated group (a static test pins it), and
every input is capped before matching (a CPU test pins the hostile cases).

Tables (each row has an id; tests hold a hit and a near-miss for every row):
- OT_MEDICAL_TEXT: vendor and product words, case-insensitive and word-bounded, searched in a title, a Server header,
  every attribute of a certificate's subject and issuer, and an SSH banner (as Latin-1 and as UTF-8): the first
  SEARCH_CAP characters of each, as given and with HTML character references unescaped (r1 S1, S3), each also with
  Unicode dashes made "-" and format characters dropped (r2 NIT-3); multi-word rows take " ", "_", "-" or nothing
  between their words. Bare "ABB",
  "Siemens" and "Philips" are no row: they count only through a product word (pen rule).
- PROMOTION_PATTERNS: (id, field, regex, tier), each matched against the whole field (anchored at both ends) and case-
  sensitive: specific product forms only, never a vendor name alone (pen Q2). Network and hypervisor products give
  infrastructure; printers and cameras give embedded. Only text the wire could have kept whole is matched: a title or
  Server header of at most TEXT_CAP characters, a banner of at most BANNER_CAP bytes ending in its LF (r1 S1, N6).
  The embedded rows are also searched by the hold (embedded_hits), never to promote: case-insensitively and through
  the OT search's dash/entity/format views (NEXT 459).
- HOLD_ONLY_PATTERNS: embedded product forms R21 found no capture for (the Hikvision DS-2CD and Dahua IPC-H model
  titles). They are in the hold tables only (EMBEDDED_PATTERNS, hence embedded_hits, the errored veto and the judge's
  two-tier block), never in PROMOTION_PATTERNS: they hold, they never promote (NEXT 527 r1, safety MF1).
- OLD_SOFTWARE: product -> its release year from the version (or always old); old = release year <= run year - 10. The
  settled rows plus R21's VERIFIED/PARTIAL rows (UNVERIFIED stays out); a range with uncertain years takes its earliest
  year, so caution starts sooner and never later (pen Q1).
  A product token is looked up whole and by its last "-" part (Allegro-Software-RomPager is RomPager), and a self-dated
  version by its leading YYYY.nn (2014.63-ubnt is 2014) (r1 S4, the cautious reading); any other version by its
  leading numbers (4.07-beta is 4.07) (r2 NIT-2).

judge(light_reads, run_date) -> tiers.Reads or UNREADABLE, for ONE device's {(ip, port, kind): answer}.
- Caution counts from every answer with readable text, whatever its error (pen 343-T4 Q1): ot_text is any OT/medical word
  in a title, Server header, banner or readable certificate; old_software is any banner or Server product the table says
  is old on the run date given (never today's date).
- Promotion counts only from answers whose error is None (an http answer cut at the wire's cap too): every matched
  pattern names the same tier -> that tier and the ids in table order; two tiers -> none.
- Fail closed: an entry whose key, answer or certificate it cannot read counts for nothing and blocks promotion, never
  more (the tier stays as earned); a run date it cannot read blocks promotion too (old software must be judged first);
  so does an answer whose text could not be searched in full for OT text (past SEARCH_CAP, a certificate name value
  past VALUE_CAP or of no known string type) (r1 S1, S2), a clean answer whose text promotion refuses (over its cap,
  a banner without its LF: it could have named another tier) (r2 SHOULD-1), and a certificate whose validity or key
  it cannot read (its names still count for OT text) (r2 SHOULD-2).
- Input it cannot read at all (light_reads not exactly a dict, or any internal error) gives UNREADABLE (pen 343-T4 Q2):
  a frozen value that is not a tiers.Reads, so tiers.after_reads, unchanged, finds it unreadable and gives leave_alone.
  No light read made is the caller's None, and an empty dict gives Reads(): both change nothing.
Never raises. The order of rule 5 (OT text, then old software, then promotion) is tiers.after_reads'; this records each
verdict faithfully."""
import html
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone

from scanengine import tiers

DER_CAP = 64 * 1024        # bytes of one certificate
MAX_DEPTH = 10             # nested constructed elements (a real certificate uses 6)
MAX_TLVS = 4096            # elements in one certificate (a real one has a few hundred)
TEXT_CAP = 256             # characters kept of a title, a Server header, a subject or an issuer
BANNER_CAP = 255           # bytes of an SSH identification line
VALUE_CAP = 1024           # bytes of one name attribute decoded
SEARCH_CAP = 4096          # characters of one text searched for OT text and Server products (16 x TEXT_CAP; r1 S1)
OID_CAP = 32               # bytes of an OID spelled out as dotted text
ARC_CAP = 9                # bytes of one OID arc
OLD_YEARS = 10             # old = released this many years or more before the run
FIRST_YEAR = 1990          # a self-dated year before this is not read as a year

SEQ, SET, INTEGER, BIT_STRING, NULL, OID = 0x30, 0x31, 0x02, 0x03, 0x05, 0x06
UTC_TIME, GENERALIZED_TIME = 0x17, 0x18
RSA_OID = bytes.fromhex("2a864886f70d010101")          # rsaEncryption 1.2.840.113549.1.1.1
EC_OID = bytes.fromhex("2a8648ce3d0201")               # id-ecPublicKey 1.2.840.10045.2.1
CURVES = {bytes.fromhex("2a8648ce3d030107"): "P-256",  # 1.2.840.10045.3.1.7
          bytes.fromhex("2b81040022"): "P-384",        # 1.3.132.0.34
          bytes.fromhex("2b81040023"): "P-521"}        # 1.3.132.0.35
NAME_ATTRS = {bytes.fromhex("550403"): "CN", bytes.fromhex("55040a"): "O", bytes.fromhex("55040b"): "OU"}
NAME_ORDER = ("CN", "O", "OU")
STRING_CODECS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x1A: "ascii", 0x14: "latin-1", 0x1E: "utf-16-be",
                 0x1C: "utf-32-be"}                    # UTF8, Printable, IA5, Visible, Teletex, BMP, Universal
TBS_TAIL = (0x81, 0x82, 0xA3)                           # issuerUniqueID, subjectUniqueID, extensions: in this order

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_UTC_TIME = re.compile(r"[0-9]{12}Z")
_GENERALIZED_TIME = re.compile(r"[0-9]{14}Z")
_SSH_ID = re.compile(r"SSH-(?:2\.0|1\.99)-([A-Za-z][A-Za-z0-9.+]{0,63})(?:[_-]([0-9A-Za-z][0-9A-Za-z.+_-]{0,63}))?"
                     r"(?=[ \r\n]|\Z)")
_PRODUCT = re.compile(r"([A-Za-z0-9!#$%&'*.^_`|~+-]{1,64})(?:/([A-Za-z0-9!#$%&'*.^_`|~+-]{1,64}))?")
_NUMBER = re.compile(r"[0-9]{1,6}(?![0-9])")
_SELF_DATED = re.compile(r"([0-9]{4})\.[0-9]{1,4}(?![0-9])")
# Unicode category Cf (format characters: zero-width, soft hyphen, BOM, bidi marks), Unicode 15.1 as Python 3.13 has
# it; a test pins it to unicodedata's Cf, so the module needs no unicodedata import (r2 NIT-3)
_FORMAT = re.compile("[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e"
                     "\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f"
                     "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]")
# hyphen, non-breaking hyphen (&#8209;), figure dash, en and em dash, horizontal bar, minus, small and full-width
# hyphen-minus: read as "-" by the OT search only (r2 NIT-3)
_DASHES = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d"
_DASH_MAP = str.maketrans(_DASHES, "-" * len(_DASHES))
_SEPARATORS = str.maketrans(",;()", "    ")


def _clean(text: str, cap: int = TEXT_CAP) -> str:
    """`text` as the wire keeps it (lightwire.py:174): control characters made spaces, white space collapsed, then at
    most `cap` characters. Only the first SEARCH_CAP characters are read."""
    return " ".join(_CONTROL.sub(" ", text[:SEARCH_CAP]).split())[:cap]


# --- the DER walker ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class CertFacts:
    not_before: datetime
    not_after: datetime
    key_type: str               # "rsa", "ec" or "other"
    key_bits: int | None        # rsa: the modulus bit length
    curve: str | None           # ec: P-256, P-384, P-521 or the dotted OID (None for explicit parameters)
    subject: str
    issuer: str
    names_text: str = ""        # every attribute value of the subject then the issuer, for the OT search (r1 S2)
    names_whole: bool = True    # False: a value was cut at VALUE_CAP or not decoded, or the text cut at SEARCH_CAP


def _header(buf: bytes, pos: int, end: int):
    """(tag, start, stop) of the element at `pos`, which must end by `end`; None for a high tag number, an indefinite,
    reserved, non-minimal or over-long length, or a length past `end`."""
    if end - pos < 2:
        return None
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        return None
    first = buf[pos + 1]
    pos += 2
    if first < 0x80:
        size = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or end - pos < count or buf[pos] == 0:
            return None
        size = int.from_bytes(buf[pos:pos + count], "big")
        if size < 0x80:
            return None
        pos += count
    if size > end - pos:
        return None
    return tag, pos, pos + size


def _children(buf: bytes, start: int, stop: int, limit: int | None = None):
    """The elements filling [start, stop) exactly, or None (more than `limit` of them is None too)."""
    out = []
    pos = start
    while pos < stop:
        head = _header(buf, pos, stop)
        if head is None or (limit is not None and len(out) >= limit):
            return None
        out.append(head)
        pos = head[2]
    return out


def _well_formed(buf: bytes) -> bool:
    """Every element of the tree, constructed ones opened, within its parent, MAX_DEPTH and MAX_TLVS."""
    count = 0
    stack = [(0, len(buf), 0)]
    while stack:
        pos, end, depth = stack.pop()
        while pos < end:
            head = _header(buf, pos, end)
            count += 1
            if head is None or count > MAX_TLVS:
                return False
            tag, start, stop = head
            if tag & 0x20:
                if depth + 1 > MAX_DEPTH:
                    return False
                stack.append((start, stop, depth + 1))
            pos = stop
    return True


def _time(buf: bytes, head) -> datetime | None:
    tag, start, stop = head
    if stop - start > 15:
        return None
    try:
        text = buf[start:stop].decode("ascii")
    except UnicodeDecodeError:
        return None
    if tag == UTC_TIME and _UTC_TIME.fullmatch(text):
        yy = int(text[:2])
        year, rest = (1900 + yy if yy >= 50 else 2000 + yy), text[2:12]
    elif tag == GENERALIZED_TIME and _GENERALIZED_TIME.fullmatch(text):
        year, rest = int(text[:4]), text[4:14]
    else:
        return None
    try:
        return datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), int(rest[8:10]),
                        tzinfo=timezone.utc)
    except ValueError:
        return None


def _name(buf: bytes, head):
    """(CN, O and OU of a Name as short text, every attribute value cleaned, whole); None when any part of the Name
    cannot be read. `whole` is False when a value was cut at VALUE_CAP bytes or is of no known string type, a CN, O or
    OU included (its bytes are then read as Latin-1; T7a-2, T4 NIT-A: its Names' OT text is still searched, and
    promotion stays blocked)."""
    found = {label: [] for label in NAME_ORDER}
    values, whole = [], True
    rdns = _children(buf, head[1], head[2])
    if rdns is None:
        return None
    for rdn in rdns:
        atvs = _children(buf, rdn[1], rdn[2]) if rdn[0] == SET else None
        if not atvs:
            return None
        for atv in atvs:
            pair = _children(buf, atv[1], atv[2], 2) if atv[0] == SEQ else None
            if pair is None or len(pair) != 2 or pair[0][0] != OID:
                return None
            label = NAME_ATTRS.get(buf[pair[0][1]:pair[0][2]])
            tag, start, stop = pair[1]
            codec = STRING_CODECS.get(tag)
            if codec is None or stop - start > VALUE_CAP:     # T7a-2 (T4 NIT-A): a CN, O or OU of no codec too
                whole = False
            value = _clean(buf[start:min(stop, start + VALUE_CAP)].decode(codec or "latin-1", "replace"), VALUE_CAP)
            values.append(value)
            if label is not None:
                found[label].append(value)
    text = ", ".join(f"{label}={value}" for label in NAME_ORDER for value in found[label])[:TEXT_CAP]
    return text, values, whole


def _positive_int(raw: bytes) -> bool:
    """A DER INTEGER body that is minimal and not negative."""
    return bool(raw) and not raw[0] & 0x80 and not (len(raw) > 1 and raw[0] == 0 and not raw[1] & 0x80)


def _rsa_bits(blob: bytes) -> int | None:
    head = _header(blob, 0, len(blob))
    if head is None or head[0] != SEQ or head[2] != len(blob):
        return None
    ints = _children(blob, head[1], head[2], 2)
    if ints is None or len(ints) != 2 or any(t != INTEGER for t, _, _ in ints):
        return None
    modulus, exponent = (blob[s:e] for _, s, e in ints)
    if not _positive_int(modulus) or not _positive_int(exponent):
        return None
    modulus = modulus[1:] if modulus[0] == 0 else modulus
    return 8 * (len(modulus) - 1) + modulus[0].bit_length() if modulus else 0


def _dotted(raw: bytes) -> str | None:
    if not 1 <= len(raw) <= OID_CAP or raw[-1] & 0x80:
        return None
    arcs, value, size = [], 0, 0
    for byte in raw:
        if size == 0 and byte == 0x80:
            return None
        value, size = (value << 7) | (byte & 0x7F), size + 1
        if size > ARC_CAP:
            return None
        if not byte & 0x80:
            arcs.append(value)
            value, size = 0, 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def _key(buf: bytes, head):
    """(key_type, key_bits, curve) of a SubjectPublicKeyInfo, or None."""
    parts = _children(buf, head[1], head[2], 2)
    if parts is None or len(parts) != 2 or parts[0][0] != SEQ or parts[1][0] != BIT_STRING:
        return None
    alg = _children(buf, parts[0][1], parts[0][2], 2)
    if not alg or alg[0][0] != OID:
        return None
    alg_oid = buf[alg[0][1]:alg[0][2]]
    bits = buf[parts[1][1]:parts[1][2]]
    if not bits or _dotted(alg_oid) is None:          # r1 N5: a malformed algorithm OID is not read as "other"
        return None
    if alg_oid == RSA_OID:
        if len(alg) == 2 and (alg[1][0] != NULL or alg[1][1] != alg[1][2]):
            return None
        size = _rsa_bits(bits[1:]) if bits[0] == 0 else None
        return None if size is None else ("rsa", size, None)
    if alg_oid == EC_OID:
        if len(alg) != 2:
            return None
        tag, start, stop = alg[1]
        if tag == SEQ:                                 # explicit parameters: no name
            return ("ec", None, None)
        if tag != OID:                                 # r1 N5: NULL (implicitlyCA) or anything else is not read
            return None
        raw = buf[start:stop]
        curve = CURVES.get(raw) or _dotted(raw)
        return None if curve is None else ("ec", None, curve)
    return ("other", None, None)


def _cert_read(der):
    """(CertFacts or None, names_text, names_whole) of a certificate whose structure and Names it can read; the facts
    are None when the validity or the key cannot be read (r2 SHOULD-2: the names are still searched). None otherwise."""
    if type(der) is not bytes or not der or len(der) > DER_CAP:
        return None
    top = _header(der, 0, len(der))
    if top is None or top[0] != SEQ or top[2] != len(der) or not _well_formed(der):
        return None
    parts = _children(der, top[1], top[2], 3)
    if parts is None or [t for t, _, _ in parts] != [SEQ, SEQ, BIT_STRING]:
        return None
    tbs = _children(der, parts[0][1], parts[0][2], 10)
    if tbs is None:
        return None
    at = 0
    if tbs and tbs[0][0] == 0xA0:
        version = _children(der, tbs[0][1], tbs[0][2], 1)
        if (not version or version[0][0] != INTEGER
                or der[version[0][1]:version[0][2]] not in (b"\x00", b"\x01", b"\x02")):
            return None
        at = 1
    fixed = tbs[at:at + 6]
    if [t for t, _, _ in fixed] != [INTEGER, SEQ, SEQ, SEQ, SEQ, SEQ]:
        return None
    tail = [TBS_TAIL.index(t) if t in TBS_TAIL else -1 for t, _, _ in tbs[at + 6:]]
    if tail != sorted(set(tail)) or -1 in tail:
        return None
    _, _, issuer_at, validity_at, subject_at, spki_at = fixed
    issuer, subject = _name(der, issuer_at), _name(der, subject_at)
    if issuer is None or subject is None:
        return None
    names = " / ".join(subject[1] + issuer[1])
    whole = subject[2] and issuer[2] and len(names) <= SEARCH_CAP
    names = names[:SEARCH_CAP]
    times = _children(der, validity_at[1], validity_at[2], 2)
    if times is None or len(times) != 2:
        return None, names, whole
    not_before, not_after, key = _time(der, times[0]), _time(der, times[1]), _key(der, spki_at)
    if None in (not_before, not_after, key):
        return None, names, whole
    return CertFacts(not_before, not_after, key[0], key[1], key[2], subject[0], issuer[0], names, whole), names, whole


def cert_facts(der) -> CertFacts | None:
    """The facts of one DER certificate (module doc), or None for anything it cannot read, its validity and key too.
    Never raises."""
    try:
        read = _cert_read(der)
    except Exception:  # broad: an unreadable certificate is None, never a crash
        return None
    return None if read is None else read[0]


def cert_names(der) -> tuple[str, bool] | None:
    """(names_text, names_whole) of one DER certificate whose structure and subject and issuer Names it can read, even
    when its validity or key cannot be read (r2 SHOULD-2); None otherwise. Never raises."""
    try:
        read = _cert_read(der)
    except Exception:  # broad: an unreadable certificate is None, never a crash
        return None
    return None if read is None else (read[1], read[2])


# --- banners and headers -----------------------------------------------------------------------------------------------

def ssh_product(banner) -> tuple[str, str | None] | None:
    """(product, version or None) of an SSH-2.0 (or 1.99) identification line given as bytes, or None. The line is read
    cleaned, as for promotion (r1 N7): a control character or white space around it cannot hide the product."""
    if type(banner) is not bytes:
        return None
    found = _SSH_ID.match(_clean(banner[:BANNER_CAP].decode("latin-1")))
    return None if found is None else (found.group(1), found.group(2))


def server_products(header) -> list[tuple[str, str | None]]:
    """The product[/version] tokens of a Server header's first SEARCH_CAP characters, cleaned, comments dropped, split
    on white space, "," and ";" (r2 NIT-2: http.client joins two Server headers with ", "); the words of a comment left
    open at the end are read as tokens too (r2 NIT-2, cautious). [] otherwise."""
    if type(header) is not str:
        return []
    text = _clean(header, SEARCH_CAP)
    kept, depth, opened = [], 0, 0
    for at, ch in enumerate(text):
        if ch == "(":
            if depth == 0:
                opened = at
            depth += 1
            kept.append(" ")
        elif ch == ")" and depth:
            depth -= 1
            kept.append(" ")
        elif depth == 0:
            kept.append(ch)
    words = "".join(kept) + (" " + text[opened + 1:] if depth else "")
    out = []
    for token in words.translate(_SEPARATORS).split():
        found = _PRODUCT.fullmatch(token)
        if found is not None:
            out.append((found.group(1), found.group(2)))
    return out


def _version(text) -> tuple[int, ...] | None:
    """The leading dot-separated numbers of a version, at most four: each part's leading digits, stopping after the
    first part that is not all digits (r2 NIT-2): 0.94.14rc21 -> (0, 94, 14), 4.07-beta -> (4, 7). None when it does
    not start with a number of at most six digits."""
    if type(text) is not str or not 1 <= len(text) <= 64:
        return None
    out = []
    for part in text.split(".", 4)[:4]:
        found = _NUMBER.match(part)
        if found is None:
            break
        out.append(int(found.group()))
        if found.end() != len(part):
            break
    return tuple(out) or None


# --- OLD_SOFTWARE ------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class VersionRange:
    """Versions from `low` (inclusive) to `below` (exclusive; None = no end): released in `year`, or always `old`."""
    low: tuple[int, ...]
    below: tuple[int, ...] | None = None
    year: int | None = None
    old: bool = False

    def holds(self, version: tuple[int, ...]) -> bool:
        return self.low <= version and (self.below is None or version < self.below)


@dataclass(frozen=True)
class AgeRow:
    id: str
    product: str                            # the product token, lower case; matched case-insensitively and whole
    self_dating: bool = False               # the YYYY of a YYYY.nn version is its release year
    any_version_old: bool = False           # every release is old, a header with no version too
    ranges: tuple[VersionRange, ...] = ()
    source: str = ""

    def verdict(self, version, run_year: int) -> bool:
        if self.any_version_old:
            return True
        if self.self_dating:                # the leading YYYY.nn, then a non-digit or the end (r1 S4)
            found = _SELF_DATED.match(version) if type(version) is str else None
            if found is not None:
                year = int(found.group(1))
                return FIRST_YEAR <= year <= run_year - OLD_YEARS
            # no YYYY.nn: fall through to the row's ranges (Dropbear 0.xx, R21 PARTIAL)
        parsed = _version(version)
        if parsed is None:
            return False
        for span in self.ranges:
            if span.holds(parsed):
                return span.old or (span.year is not None and span.year <= run_year - OLD_YEARS)
        return False


OLD_SOFTWARE = (
    # R21 (research/notes/R21-old-server-release-years.md, 4 Dec 2026): VERIFIED/PARTIAL rows only; UNVERIFIED stays out.
    # [J] settled (pen, 343-T4): Dropbear versions since the YYYY.nn scheme are self-dating; R21 adds 0.xx (PARTIAL)
    AgeRow("age-dropbear", "dropbear", self_dating=True,
           ranges=(VersionRange((0,), (1,), old=True),),
           source="R21 VERIFIED self-dating + PARTIAL 0.xx (pre-2011); pen 343-T4"),
    # [J] settled (pen, 343-T4): no Boa release after 0.94.14rc21 (about 2005), so every Boa is old
    AgeRow("age-boa", "boa", any_version_old=True, source="[J] no release after 0.94.14rc21, about 2005 (pen 343-T4)"),
    # R21: RomPager < 4.34 (PARTIAL). R21 marks 4.34+ and 5.x UNVERIFIED (unknown, not new), so it gets no R21 row;
    # the settled option (a) row ([J], decisions-log 343-T4-TRAIN: "RomPager below 5 old") stays for 4.34-4.99, so
    # caution never starts later than the source allows (pen Q1); R21's row covers < 4.34 with its 2005 year
    AgeRow("age-rompager", "rompager",
           ranges=(VersionRange((0,), (4, 34), year=2005), VersionRange((4, 34), (5,), old=True)),
           source="R21 PARTIAL: < 4.34 (2005) + settled option (a): < 5 old"),
    # R21: lighttpd 1.4.16-1.4.43 (VERIFIED) and 1.4.0-1.4.15 (PARTIAL) take the earliest year of the VERIFIED part,
    # 2007 (1.4.11/1.4.13/1.4.15 and 1.4.16 are listed in 2007; the PARTIAL part is older still, pen Q1: caution
    # starts sooner, never later). 1.4.44 (2016-12-24) keeps its true year 2016: old for every 2026 run, at most
    # 3 weeks early (pen Q1)
    AgeRow("age-lighttpd", "lighttpd",
           ranges=(VersionRange((1, 4, 0), (1, 4, 44), year=2007), VersionRange((1, 4, 44), (1, 4, 45), year=2016)),
           source="R21 VERIFIED 1.4.16-1.4.44 + PARTIAL 1.4.0-1.4.15; earliest year 2007, 1.4.44 keeps 2016 (Q1)"),
    # R21: thttpd through 2.27 (PARTIAL); 2.28/2.29 (2018) are not old, 2.30+ UNVERIFIED. <=2.25b takes the
    # earliest year of its 2001-2005 range (pen Q1: caution from 2011)
    AgeRow("age-thttpd", "thttpd",
           ranges=(VersionRange((0,), (2, 26), year=2001), VersionRange((2, 26), (2, 28), year=2015)),
           source="R21 PARTIAL: thttpd <=2.25b (2001-2005), 2.26/2.27 (2015)"),
    # R21: mini_httpd through 1.25 (PARTIAL, 2005 - 2016-07-07): the earliest year of the range, 2005 (pen Q1:
    # caution from 2015); 1.27-1.30 (2017-2018) are not old
    AgeRow("age-mini-httpd", "mini_httpd",
           ranges=(VersionRange((0,), (1, 26), year=2005),),
           source="R21 PARTIAL: mini_httpd <=1.25 (2005-2016); earliest year 2005 (Q1)"),
    # R21: GoAhead 2.x (PARTIAL); 3.x before 3.6.5 UNVERIFIED, 4.x/5.x too new
    AgeRow("age-goahead", "goahead",
           ranges=(VersionRange((2,), (3,), year=2002),),
           source="R21 PARTIAL: GoAhead 2.x (2.1 by 2002)"),
    AgeRow("age-goahead-webs", "goahead-webs",
           ranges=(VersionRange((2,), (3,), year=2002),),
           source="R21 PARTIAL: GoAhead Webs 2.x (2.1 by 2002)"),
)
_AGE_BY_PRODUCT = {row.product: row for row in OLD_SOFTWARE}


def _run_year(run_date) -> int | None:
    return run_date.year if isinstance(run_date, date) and type(run_date.year) is int else None


def is_old(product, version, run_date) -> bool:
    """Whether OLD_SOFTWARE says this product and version were released OLD_YEARS or more before `run_date` (a date or
    a datetime). An unknown product, an unknown or unreadable version, or a run date it cannot read: False."""
    year = _run_year(run_date)
    if year is None or type(product) is not str:
        return False
    name = product.lower()
    row = _AGE_BY_PRODUCT.get(name) or _AGE_BY_PRODUCT.get(name.rsplit("-", 1)[-1])
    return row is not None and row.verdict(version, year) is True


# --- OT_MEDICAL_TEXT ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class TextRow:
    id: str
    regex: re.Pattern
    source: str


def _words(body: str, tail: bool = True) -> re.Pattern:
    """`body` with no letter or digit (of any script) just before it, nor just after it when `tail`."""
    return re.compile(r"(?<![^\W_])" + body + (r"(?![^\W_])" if tail else ""), re.IGNORECASE)


OT_MEDICAL_TEXT = (
    TextRow("ot-siemens-simatic", _words("SIMATIC"), "Siemens PLC/HMI family (brief)"),
    TextRow("ot-siemens-s7", _words("S7-[0-9]{3,4}(?![0-9])", tail=False),
            "Siemens S7-200/300/400/1200/1500 (brief: S7-); digits required so a phone's S7-edge is no hit [J]"),
    TextRow("ot-siemens-wincc", _words("WinCC"), "Siemens SCADA (brief)"),
    TextRow("ot-rockwell", _words("Rockwell"), "Rockwell Automation (brief); a bare word, cautious direction [J]"),
    TextRow("ot-allen-bradley", _words("Allen[ _-]?Bradley"), "Rockwell brand (brief)"),
    TextRow("ot-factorytalk", _words("FactoryTalk"), "Rockwell software (brief)"),
    TextRow("ot-schneider-modicon", _words("Modicon"), "Schneider PLC family (brief)"),
    TextRow("ot-schneider-ecostruxure", _words("EcoStruxure"), "Schneider platform (brief)"),
    TextRow("ot-honeywell-experion", _words("(?:Honeywell[ _-]?Experion|Experion[ _-]?(?:PKS|LX|HS))"),
            "Honeywell DCS (brief); bare Experion is also an IT firm's name, so only with Honeywell or PKS/LX/HS [J]"),
    TextRow("ot-abb-controller", _words("ABB[ _-]?(?:AC500|AC[ _-]?800M|(?:System[ _-]?)?800xA)"),
            "pen rule: ABB only next to an ABB automation product: AC500 and AC 800M controllers, System 800xA [J]"),
    TextRow("ot-abb-800xa", _words("(?:System[ _-]?)?800xA"), "ABB's DCS name, used by no one else [J]"),
    TextRow("ot-emerson-deltav", _words("DeltaV"), "Emerson DCS (brief)"),
    TextRow("ot-yokogawa", _words("Yokogawa"), "industrial maker (brief)"),
    TextRow("ot-mitsubishi-melsec", _words("MELSEC"), "Mitsubishi PLC family (brief)"),
    TextRow("ot-omron", _words("Omron"), "industrial and medical maker (brief)"),
    TextRow("ot-beckhoff", _words("Beckhoff"), "automation-only maker (brief: Beckhoff TwinCAT) [J]"),
    TextRow("ot-beckhoff-twincat", _words("TwinCAT"), "Beckhoff runtime (brief)"),
    TextRow("ot-wago", _words("WAGO"), "automation maker (brief)"),
    TextRow("ot-phoenix-contact", _words("Phoenix[ _-]?Contact"), "automation maker (brief)"),
    TextRow("ot-moxa", _words("Moxa"), "industrial networking maker (brief)"),
    TextRow("med-ge-healthcare", _words("GE[ _-]?Healthcare"), "medical maker (brief)"),
    TextRow("med-philips-intellispace", _words("IntelliSpace"), "Philips medical product (brief; pen rule)"),
    TextRow("med-philips-intellivue", _words("IntelliVue"), "Philips patient monitors (brief; pen rule)"),
    TextRow("med-dicom", _words("DICOM", tail=False),
            "medical imaging protocol (brief); compounds such as DICOMweb count too (r1 N4) [J]"),
    TextRow("med-pacs", _words("PACS"), "picture archiving system (brief); also building access control [J]"),
    TextRow("med-pacs-picture-archiving", _words("Picture[ _-]?Archiving"), "PACS spelled out (brief: PACS words)"),
    TextRow("med-draeger", _words("Dr(?:ae|ä|a|\ufffd)ger", tail=False),
            "medical maker: Draeger, Dräger, Drager, and the wire's U+FFFD for a Latin-1 a-umlaut; Drägerwerk too "
            "(r1 N4) [J]"),
    TextRow("med-baxter", _words("Baxter"), "medical maker (brief); a bare word, cautious direction [J]"),
    TextRow("med-b-braun", _words("B\\.[ _-]?Braun"), "medical maker (brief)"),
)


def ot_medical_ids(text) -> tuple[str, ...]:
    """The ids of every OT_MEDICAL_TEXT row found in the first SEARCH_CAP characters of `text`, cleaned, in table order.
    Read as given and with HTML character references unescaped (r1 S3: a title keeps its raw text; both are read, so an
    entity that turns into a letter cannot hide a word), each also with Unicode dashes made "-" and format characters
    (Cf) dropped (r2 NIT-3; kept as a view of its own, so a dropped character cannot remove a word boundary). The OT
    search only: promotion reads the text as given."""
    if type(text) is not str:
        return ()
    text = text[:SEARCH_CAP]
    views = set()
    for given in (text, html.unescape(text)):
        dashed = given.translate(_DASH_MAP)
        views.update((_clean(dashed, SEARCH_CAP), _clean(_FORMAT.sub("", dashed), SEARCH_CAP)))
    return tuple(row.id for row in OT_MEDICAL_TEXT if any(row.regex.search(view) for view in views))


# --- PROMOTION_PATTERNS ------------------------------------------------------------------------------------------------

FIELDS = ("title", "server", "banner")
INFRA, EMBED = tiers.INFRASTRUCTURE, tiers.EMBEDDED


@dataclass(frozen=True)
class Pattern:
    id: str
    field: str                  # title, server (the Server header) or banner (the SSH identification line)
    regex: re.Pattern           # matched against the whole field: fullmatch
    tier: str
    source: str


def _p(row_id: str, field: str, body: str, tier: str, source: str) -> Pattern:
    return Pattern(row_id, field, re.compile(body), tier, source)


MEMORY = ("product string checked by R21 (4 Dec 2026) against real captures (Rapid7 recog + the pinned nuclei"
          " templates), not from memory: a typo can only miss a promotion, but a pattern too broad can cause one, so the"
          " laptop checks every pattern against real devices before T11 [J]")
# NEXT 527 r2 (N2): a row whose R21 capture covers only the named form(s); the other alternatives are from memory, so
# the note must keep the laptop warning for exactly those forms (r1's blanket note was false for them).
PARTIAL_MEMORY = ("product string partly checked by R21 (4 Dec 2026) against real captures (Rapid7 recog + the pinned"
                  " nuclei templates): only the forms its note names were seen; the other alternatives are from memory,"
                  " not checked against a capture, and the laptop checks every pattern against real devices before T11"
                  " [J]")
# NEXT 527 r1 (nit 7): R21 found no capture for the two hold-only model forms; their note stays the old memory warning,
# and they are hold-only, so a too-broad form can only hold (the cautious direction), never promote.
HOLD_MEMORY = ("product string from memory, not checked against a capture offline (R21 found no capture): hold only,"
               " never promotion, so a typo can only miss a hold and a form too broad can only hold [J]")
PROMOTION_PATTERNS = (
    _p("net-mikrotik-webfig", "title", "RouterOS router configuration page", INFRA, f"MikroTik WebFig; {MEMORY}"),
    _p("net-mikrotik-swos", "title", "MikroTik SwOS", INFRA, f"MikroTik SwOS switch; {MEMORY}"),
    _p("net-mikrotik-ssh", "banner", r"SSH-2\.0-ROSSSH", INFRA, f"MikroTik RouterOS's own SSH server; {MEMORY}"),
    _p("net-juniper-jweb", "title", "(?:Log In - )?Juniper Web Device Manager", INFRA,
       f"Juniper JUNOS J-Web; {MEMORY}"),
    _p("net-fortigate", "title", "FortiGate(?: [0-9]{2,4}[A-Z]{0,2}| VM64(?:-[A-Z]{2,8})?)?", INFRA,
       f"FortiGate admin page (R21: \"FortiGate\" alone); the model/VM64 suffixes are not from R21; {PARTIAL_MEMORY}"),
    _p("net-cisco-ios-ssh", "banner", r"SSH-(?:2\.0|1\.99)-Cisco-[0-9]{1,2}\.[0-9]{1,3}", INFRA,
       f"Cisco IOS's SSH server (Cisco-1.25); {MEMORY}"),
    _p("net-cisco-ios-server", "server", r"cisco-IOS(?:/[0-9]{1,3}(?:\.[0-9]{1,3}(?:\.[0-9]{1,3})?)?)?"
       r"(?: HTTP-server/[0-9]{1,3}(?:\.[0-9]{1,3})?(?:\([0-9]{1,3}\))?)?",
       INFRA, f"Cisco IOS HTTP server; R21 versioned form; {MEMORY}"),
    _p("net-ubiquiti-edgeos", "title", "EdgeOS", INFRA, f"Ubiquiti EdgeRouter; {MEMORY}"),
    _p("net-ubiquiti-edgeswitch", "title", "Ubiquiti EdgeSwitch", INFRA, f"Ubiquiti EdgeSwitch; {MEMORY}"),
    _p("net-ubiquiti-unifi", "title", "UniFi(?: OS| Network)?", INFRA,
       f"Ubiquiti UniFi console (not UniFi Protect or Video: cameras); R21 (unifi: 3 of 8 related strings) saw"
       f" \"UniFi Network\" and \"UniFi OS\" only; the bare \"UniFi\" form is not from R21; {PARTIAL_MEMORY}"),
    _p("net-ubiquiti-usg", "title", "UniFi Security Gateway", INFRA, f"Ubiquiti UniFi Security Gateway; {MEMORY}"),
    _p("net-pfsense", "title", "pfSense(?: - Login)?", INFRA, f"pfSense login; {MEMORY}"),
    _p("net-pfsense-plus", "title", "Netgate pfSense Plus - Login", INFRA, f"Netgate pfSense Plus login; {MEMORY}"),
    _p("net-opnsense", "title", r"Login \| OPNsense", INFRA, f"OPNsense login; {MEMORY}"),
    _p("net-opnsense-short", "title", r"\| OPNsense", INFRA, f"OPNsense login (short title); {MEMORY}"),
    _p("hv-esxi", "title", r'VMware ESXi(?: [0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?|VMware Host Client'
       r'|" [+] ID_EESX_Welcome [+] "', INFRA,
       f"VMware ESXi (R21: the raw JS-literal welcome title); the \"VMware ESXi x.y\" and \"VMware Host Client\""
       f" forms are not from R21; {PARTIAL_MEMORY}"),
    _p("hv-vcenter", "title", '(?:VMware )?vSphere Client|VMware vCenter Server(?: Appliance)?|'
       r'" [+] ID_VC_Welcome [+] "', INFRA,
       f"VMware vCenter (R21: the raw JS-literal welcome title); the \"vSphere Client\" and \"VMware vCenter Server\""
       f" forms are not from R21; {PARTIAL_MEMORY}"),
    _p("hv-proxmox", "title", "(?:[A-Za-z0-9][A-Za-z0-9.-]{0,62} - )?Proxmox Virtual Environment", INFRA,
       f"Proxmox VE, '<node> - Proxmox Virtual Environment'; {MEMORY}"),
    _p("hv-proxmox-api", "server", r"pve-api-daemon/[0-9]{1,2}\.[0-9]{1,2}", INFRA, f"Proxmox VE API; {MEMORY}"),
    _p("prn-hp-ews", "title", "HP (?:Color )?(?:LaserJet|OfficeJet|DeskJet|PageWide|DesignJet)(?: Pro)?(?: MFP)?"
       "(?: Enterprise)?(?: Flow)? [A-Z]{0,3}[0-9]{3,5}[a-z]{0,5}(?: series)?(?: MFP)?"
       r"(?: [0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"
       r"|(?:&nbsp;)(?:&nbsp;)?(?:&nbsp;)?(?:&nbsp;)?(?:&nbsp;)?(?:&nbsp;)?(?:&nbsp;)?(?:&nbsp;)?"
       r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})?",
       EMBED, f"HP embedded web server: product line and model; R21 model-then-MFP and IP tail;"
       f" R21 (prn-hp-ews: matched 0 of 2 related real strings) found the real title only as a model-then-MFP form with"
       f" an IP tail; the product-line and model alternatives are not from R21; {PARTIAL_MEMORY}"),
    _p("prn-brother-ews", "title", "Brother (?:HL|MFC|DCP)-[A-Z0-9]{3,12}(?: series)?", EMBED,
       f"Brother embedded web server: model; {MEMORY}"),
    _p("cam-hikvision-server", "server", "Hikvision-Webs|DNVRS-Webs", EMBED,
       f"Hikvision camera and recorder web servers; {MEMORY}"),
    _p("cam-axis", "title", "AXIS [A-Z]{0,2}[0-9]{2,4}(?:-[A-Z0-9]{1,4})?(?: Mk II)? "
       "(?:PTZ |Dome |PTZ Dome |Fixed Dome |Bullet |Thermal |Box )?Network Camera", EMBED,
       f"Axis camera page: R21 found \"AXIS <model> Network Camera\" on the live-view page only (root title is bare"
       f" \"AXIS\"); model suffixes are from memory, not from R21; {PARTIAL_MEMORY}"),
)
_PATTERN_BY_ID = {row.id: row for row in PROMOTION_PATTERNS}

# NEXT 527 r1 (safety MF1): R21 found no capture for the Hikvision DS-2CD and Dahua IPC-H model titles, so they are
# not PROMOTION_PATTERNS (no promotion, no product id). They stay in the hold tables exactly as on 65597a00: the
# hold may hold more (NEXT 459), and a camera model title on another port must keep a device held (I-CEIL-12/-13).
HOLD_ONLY_PATTERNS = (
    _p("cam-hikvision-model", "title", "(?:HIKVISION )?DS-2CD[0-9]{4}[A-Z0-9-]{0,16}", EMBED,
       f"Hikvision network camera model DS-2CD...: hold only, no capture (R21); {HOLD_MEMORY}"),
    _p("cam-dahua-model", "title", "(?:Dahua |DAHUA )?IPC-H[A-Z]{1,4}[0-9]{4}[A-Z0-9-]{0,16}", EMBED,
       f"Dahua network camera model IPC-H...: hold only, no capture (R21); {HOLD_MEMORY}"),
)


def _too_long(field: str, text: str) -> bool:
    """Longer than the wire keeps: TEXT_CAP characters, BANNER_CAP for a banner (r1 S1)."""
    return len(text) > (BANNER_CAP if field == "banner" else TEXT_CAP)


def _refused(field: str, text: str) -> bool:
    """A clean answer's text that may not promote: too long, or a banner without its LF (cut at BANNER_CAP, r1 N6).
    judge blocks promotion for it (r2 SHOULD-1): the text it refuses could have named another tier."""
    return _too_long(field, text) or (field == "banner" and not text.endswith("\n"))


def promotion_ids(field, text) -> tuple[str, ...]:
    """The ids of every PROMOTION_PATTERNS row for `field` whose regex matches all of `text` (cleaned first), in table
    order; () for a field that is not title, server or banner, or a text longer than the wire keeps (r1 S1: TEXT_CAP
    characters, BANNER_CAP for a banner)."""
    if type(field) is not str or field not in FIELDS or type(text) is not str or _too_long(field, text):
        return ()
    text = _clean(text)
    return tuple(row.id for row in PROMOTION_PATTERNS if row.field == field and row.regex.fullmatch(text))


def _hold_only_ids(field, text) -> tuple[str, ...]:
    """NEXT 527 r1 (MF1): the HOLD_ONLY_PATTERNS rows that fullmatch `text` exactly as promotion_ids matches (same
    fields, caps and cleaning), for the places a hold-only form still counts: the judge's two-tier block, its
    no-promotion block for a clean hold-only hit (r2 MF-A) and the errored veto (errored_tiers). Never a promotion:
    promotion_ids and the judge's product_pattern never see them."""
    if type(field) is not str or field not in FIELDS or type(text) is not str or _too_long(field, text):
        return ()
    text = _clean(text)
    return tuple(row.id for row in HOLD_ONLY_PATTERNS if row.field == field and row.regex.fullmatch(text))


_HOLD_ONLY_BY_ID = {row.id: row for row in HOLD_ONLY_PATTERNS}


# --- judge -------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Unreadable:
    """judge's verdict on input it cannot read at all. Deliberately not a tiers.Reads: tiers._reads_ok fails on it, so
    tiers.after_reads gives leave_alone (pen 343-T4 Q2)."""
    why: str


UNREADABLE = Unreadable("the light reads could not be judged")
_MISSING = object()


def _seen(key, answer):
    """(texts for the OT search, products, texts by field that may promote, whole) of one answer. The first two count
    whatever its error; a text may promote only from an answer whose error is None (Q1); judge refuses (and blocks on)
    a clean text past its cap or a banner without its LF (r1 S1, N6; r2 SHOULD-1). `whole`: every text was searched in
    full for OT text, and a certificate's validity and key were read. None when the key, the answer, its error or its
    certificate's structure or names cannot be read."""
    if type(key) is not tuple or len(key) != 3:
        return None
    ip, port, kind = key
    if (type(ip) is not str or type(port) is not int or not 1 <= port <= 65535 or type(kind) is not str
            or kind not in tiers.READ_KINDS):
        return None
    said = getattr(answer, "kind", _MISSING)
    if type(said) is not str or said != kind:
        return None
    error = getattr(answer, "error", _MISSING)
    if error is not None and type(error) is not str:
        return None
    clean = error is None
    if kind == tiers.SSH:
        banner = getattr(answer, "banner", _MISSING)
        if type(banner) is not bytes:
            return None
        head = banner[:SEARCH_CAP]
        product = ssh_product(banner)
        promote = {"banner": banner.decode("latin-1")} if clean else {}     # judge refuses a cut line (N6, r2)
        return ([head.decode("latin-1"), head.decode("utf-8", "replace")], [product] if product else [], promote,
                len(banner) <= SEARCH_CAP)
    if kind == tiers.TLS:
        der = getattr(answer, "cert_der", _MISSING)
        if der is None or (type(der) is bytes and not der):
            return [], [], {}, True
        read = _cert_read(der)
        if read is None:
            return None
        facts, names, whole = read                  # facts None: the names are searched, promotion blocked (SHOULD-2)
        return [names], [], {}, whole and facts is not None
    title, server = getattr(answer, "title", _MISSING), getattr(answer, "server", _MISSING)
    if any(value is not None and type(value) is not str for value in (title, server)):
        return None
    texts = {field: value for field, value in (("title", title), ("server", server)) if value}
    promote = texts if clean else {}
    return (list(texts.values()), server_products(server), promote,
            all(len(value) <= SEARCH_CAP for value in texts.values()))


def _judge(light_reads, run_date):
    if type(light_reads) is not dict:
        return UNREADABLE
    blocked = _run_year(run_date) is None          # old software cannot be judged: no promotion
    ot = old = False
    hits = set()
    hold_hits = set()                                # NEXT 527 r2 MF-A: clean hold-only model forms (below)
    for key, answer in list(light_reads.items()):
        try:
            seen = _seen(key, answer)
        except Exception:  # broad: an unreadable model answer blocks the device, never a crash
            seen = None
        if seen is None:
            blocked = True
            continue
        texts, products, promote, whole = seen
        ot = ot or any(ot_medical_ids(text) for text in texts)
        old = old or any(is_old(product, version, run_date) for product, version in products)
        blocked = blocked or not whole              # OT text could hide past what was searched (r1 S1, S2)
        for field in FIELDS:                        # empty for an answer with an error (Q1)
            if field not in promote:
                continue
            if _refused(field, promote[field]):     # r2 SHOULD-1: a refused clean text vetoes, as an unsearched one
                blocked = True
            else:
                hits.update(promotion_ids(field, promote[field]))
                # NEXT 527 r1 (MF1): a clean hold-only model form counts as a tier for the two-tier block (pre-527
                # behaviour), never as a promotion. NEXT 527 r2 (MF-A): it also blocks any other promotion, as the
                # two earning classes did before 527 (printer/Brother title + camera model title -> no templates).
                hold_hits.update(_hold_only_ids(field, promote[field]))
                hits.update(hold_hits)  # kept backup (NEXT 546): hold_hits alone already return no promotion below
    named = {(_PATTERN_BY_ID.get(i) or _HOLD_ONLY_BY_ID[i]).tier for i in hits}
    promote_named = {_PATTERN_BY_ID[i].tier for i in hits if i in _PATTERN_BY_ID}
    # NEXT 546: `or not promote_named` is a kept backup too: a hold-only id is never in _PATTERN_BY_ID, and any hold_hits
    # already returns above, so it should never fire alone; it keeps a hold-only-only hit set from promoting if the
    # hold_hits clause is ever changed.
    if blocked or hold_hits or len(named) != 1 or not named <= set(tiers.PROMOTION_TIERS) or not promote_named:
        # no promotion: a hold-only row alone never promotes (NEXT 527 r1), a clean hold-only hit blocks one (r2 MF-A),
        # and two tiers cancel as before
        return tiers.Reads(ot_text=ot, old_software=old)
    return tiers.Reads(ot_text=ot, old_software=old, product_tier=named.pop(),
                       product_pattern=",".join(row.id for row in PROMOTION_PATTERNS if row.id in hits))


def judge(light_reads, run_date) -> "tiers.Reads | Unreadable":
    """The guard's verdicts on one device's light reads (module doc). Never raises: input it cannot read at all gives
    UNREADABLE, which tiers.after_reads turns into leave_alone."""
    try:
        return _judge(light_reads, run_date)
    except Exception:  # broad: never raises: input it cannot read gives UNREADABLE
        return UNREADABLE


# --- NEXT 343 T7a-2: what the guard's after-read re-judge also needs (v6.1 §A.2; decisions-log 343-T4-PICKS (1)) ------
# NEXT 527 r1 (safety MF1): the hold table is the embedded PROMOTION rows plus the HOLD_ONLY rows (no capture, so no
# promotion): a camera model title on another port must still hold the device (I-CEIL-12/-13, NEXT 459's "the hold
# may hold more"). Order keeps the promotion rows in their table order; the hold-only rows follow.
EMBEDDED_PATTERNS = tuple(row for row in PROMOTION_PATTERNS if row.tier == EMBED) + HOLD_ONLY_PATTERNS
# NEXT 459: the hold's own compiles, case-insensitive, the pattern source untouched (folding a source would corrupt a
# future row that uses \W or \D). The hold may hold more; the promotion search (promotion_ids, judge) stays exact.
_HOLD_PATTERNS = tuple((row, re.compile(row.regex.pattern, re.IGNORECASE)) for row in EMBEDDED_PATTERNS)


def embedded_hits(light_reads) -> "tuple[str, ...] | None":
    """v6.1 A.2 (only to hold, never to promote): the ids, in table order, of every embedded-tier row of
    EMBEDDED_PATTERNS (the embedded PROMOTION_PATTERNS rows plus the HOLD_ONLY rows, NEXT 527 r1) whose regex is FOUND
    (search, J1) in any text of any answer, whatever its error: a title, a Server header, an SSH
    line (as Latin-1 and as UTF-8), a certificate's names; each text cleaned and cut at SEARCH_CAP characters, every
    field searched with every embedded row. NEXT 459: the hold reads views of each text, so a product form written in
    another case or with another dash still holds — the text as given and as the OT search reads it (HTML character
    references unescaped, Unicode dashes made "-" by _DASH_MAP, format characters (Cf) dropped), each also casefolded;
    the rows are the IGNORECASE compiles (_HOLD_PATTERNS). Every view can only add a hold; promotion stays exact. None
    when light_reads, a key, an answer or a certificate cannot be read, or on any internal error: the guard then holds
    the device ("embedded"). Never raises."""
    try:
        if type(light_reads) is not dict:
            return None
        hits = set()
        for key, answer in list(light_reads.items()):
            seen = _seen(key, answer)
            if seen is None:
                return None
            for text in seen[0]:
                if type(text) is not str:
                    return None
                views = set()
                for given in (text[:SEARCH_CAP], html.unescape(text[:SEARCH_CAP])):
                    dashed = given.translate(_DASH_MAP)
                    views.update((_clean(given, SEARCH_CAP), _clean(dashed, SEARCH_CAP),
                                  _clean(_FORMAT.sub("", given), SEARCH_CAP),
                                  _clean(_FORMAT.sub("", dashed), SEARCH_CAP)))
                views |= {view.casefold() for view in views}
                hits.update(row.id for row, regex in _HOLD_PATTERNS if any(regex.search(view) for view in views))
        return tuple(row.id for row in EMBEDDED_PATTERNS if row.id in hits)
    except Exception:  # broad: an unreadable promotion answer gives no ids, never a crash
        return None


def _errored_fields(kind: str, answer) -> list:
    if kind == tiers.SSH:
        return [("banner", answer.banner.decode("latin-1"))]
    if kind == tiers.HTTP:
        return [(field, value) for field, value in (("title", answer.title), ("server", answer.server)) if value]
    return []


def errored_tiers(light_reads) -> "frozenset[str] | None":
    """343-T4-PICKS (1): the tiers of the PROMOTION_PATTERNS rows that FULLMATCH (promotion_ids, as the clean hits are
    matched) a title, Server header or SSH line of an answer whose error is not None, and (NEXT 527 r1 MF1) the tiers
    of the HOLD_ONLY rows that fullmatch one: before 527 those model forms were promotion rows, so an errored one
    vetoed a promotion of another tier, and that caution must not be lost. A promotion to tier T is vetoed when this
    holds a tier other than T; an errored text that matches nothing vetoes nothing (D1). None when anything
    cannot be read (the guard reads None as a veto). Never raises."""
    try:
        if type(light_reads) is not dict:
            return None
        found = set()
        for key, answer in list(light_reads.items()):
            if _seen(key, answer) is None:
                return None
            if answer.error is None:
                continue
            for field, text in _errored_fields(key[2], answer):
                found.update(_PATTERN_BY_ID[i].tier for i in promotion_ids(field, text))
                found.update(_HOLD_ONLY_BY_ID[i].tier for i in _hold_only_ids(field, text))
        return frozenset(found)
    except Exception:  # broad: an unreadable error field gives no tiers, never a crash
        return None
