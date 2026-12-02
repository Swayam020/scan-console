"""NEXT 343 T4 (FRAGILE-TIERS-1N, spec v6 §1.3 rule 5, §1.4): the guard's judgement of its own light reads. Pure: it
imports only re, datetime, dataclasses and scanengine.tiers (a static test pins it); no socket, TLS, process, file or
clock, and it reads the wire's answers duck-typed, so it never imports the wire module. Only the guard may import it
(T7a wires it in; a static test pins the importers). The tables are built in, with no site key (spec :128).

Parsers (each never raises; anything it cannot read gives None, or an empty list):
- cert_facts(der): a DER TLV walker over one X.509 certificate. Every length is checked against its parent; definite,
  minimal lengths and one-byte tags only; at most DER_CAP bytes, MAX_DEPTH levels and MAX_TLVS elements, the whole tree
  walked before any field is read, and nothing after the certificate. Gives the validity (aware UTC datetimes; UTCTime
  and GeneralizedTime as RFC 5280 section 4.1.2.5 writes them), the key (rsa with the modulus bit length, ec with the
  curve's name or dotted OID, or other), and the subject and issuer as short text (CN, O, OU in that order, each value
  cleaned, the whole capped at TEXT_CAP characters). NEXT 407's expiry comes from here; the finding itself is T10.
- ssh_product(banner): the software part of an `SSH-2.0-<softwareversion> <comments>` line, split at its first "_" or
  "-" into (product, version or None).
- server_products(header): the product[/version] tokens of a Server header, comments dropped.
Every regex is linear by construction: no * or +, every repeat bounded, no repeated group (a static test pins it), and
every input is capped before matching (a CPU test pins the hostile cases).

Tables (each row has an id; tests hold a hit and a near-miss for every row):
- OT_MEDICAL_TEXT: vendor and product words, case-insensitive and word-bounded, searched in a title, a Server header, a
  certificate's subject and issuer, and an SSH banner. Bare "ABB", "Siemens" and "Philips" are no row: they count only
  through a product word (pen rule).
- PROMOTION_PATTERNS: (id, field, regex, tier), each matched against the whole field (anchored at both ends) and case-
  sensitive: specific product forms only, never a vendor name alone (pen Q2). Network and hypervisor products give
  infrastructure; printers and cameras give embedded.
- OLD_SOFTWARE: product -> its release year from the version (or always old); old = release year <= run year - 10. Only
  the settled rows (pen Q1: no release year from memory); a later commit adds R21's rows as version ranges with years.

judge(light_reads, run_date) -> tiers.Reads or UNREADABLE, for ONE device's {(ip, port, kind): answer}.
- Caution counts from every answer with readable text, whatever its error (pen 343-T4 Q1): ot_text is any OT/medical word
  in a title, Server header, banner or readable certificate; old_software is any banner or Server product the table says
  is old on the run date given (never today's date).
- Promotion counts only from answers whose error is None (an http answer cut at the wire's cap too): every matched
  pattern names the same tier -> that tier and the ids in table order; two tiers -> none.
- Fail closed: an entry whose key, answer or certificate it cannot read counts for nothing and blocks promotion, never
  more (the tier stays as earned); a run date it cannot read blocks promotion too (old software must be judged first).
- Input it cannot read at all (light_reads not exactly a dict, or any internal error) gives UNREADABLE (pen 343-T4 Q2):
  a frozen value that is not a tiers.Reads, so tiers.after_reads, unchanged, finds it unreadable and gives leave_alone.
  No light read made is the caller's None, and an empty dict gives Reads(): both change nothing.
Never raises. The order of rule 5 (OT text, then old software, then promotion) is tiers.after_reads'; this records each
verdict faithfully."""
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
_NUMBER = re.compile(r"[0-9]{1,6}")
_NUMBER_SUFFIX = re.compile(r"([0-9]{1,6})[A-Za-z][A-Za-z0-9]{0,15}")
_SELF_DATED = re.compile(r"([0-9]{4})\.[0-9]{1,4}")


def _clean(text: str) -> str:
    """At most TEXT_CAP characters of `text`, control characters made spaces, white space collapsed (as the wire)."""
    return " ".join(_CONTROL.sub(" ", text[:TEXT_CAP]).split())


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


def _name(buf: bytes, head) -> str | None:
    """CN, O and OU of a Name as short text; None when any part of the Name cannot be read."""
    found = {label: [] for label in NAME_ORDER}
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
            if label is None:
                continue
            tag, start, stop = pair[1]
            codec = STRING_CODECS.get(tag)
            if codec is None:
                return None
            found[label].append(_clean(buf[start:min(stop, start + VALUE_CAP)].decode(codec, "replace")))
    return ", ".join(f"{label}={value}" for label in NAME_ORDER for value in found[label])[:TEXT_CAP]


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
    if not bits:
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
        if tag != OID:
            return ("ec", None, None)
        raw = buf[start:stop]
        curve = CURVES.get(raw) or _dotted(raw)
        return None if curve is None else ("ec", None, curve)
    return ("other", None, None)


def _cert_facts(der) -> CertFacts | None:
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
    times = _children(der, validity_at[1], validity_at[2], 2)
    if times is None or len(times) != 2:
        return None
    not_before, not_after = _time(der, times[0]), _time(der, times[1])
    issuer, subject, key = _name(der, issuer_at), _name(der, subject_at), _key(der, spki_at)
    if None in (not_before, not_after, issuer, subject, key):
        return None
    return CertFacts(not_before, not_after, key[0], key[1], key[2], subject, issuer)


def cert_facts(der) -> CertFacts | None:
    """The facts of one DER certificate (module doc), or None for anything it cannot read. Never raises."""
    try:
        return _cert_facts(der)
    except Exception:
        return None


# --- banners and headers -----------------------------------------------------------------------------------------------

def ssh_product(banner) -> tuple[str, str | None] | None:
    """(product, version or None) of an SSH-2.0 (or 1.99) identification line given as bytes, or None."""
    if type(banner) is not bytes:
        return None
    found = _SSH_ID.match(banner[:BANNER_CAP].decode("latin-1"))
    return None if found is None else (found.group(1), found.group(2))


def server_products(header) -> list[tuple[str, str | None]]:
    """The product[/version] tokens of a Server header's first TEXT_CAP characters, comments dropped; [] otherwise."""
    if type(header) is not str:
        return []
    kept, depth = [], 0
    for ch in header[:TEXT_CAP]:
        if ch == "(":
            depth += 1
            kept.append(" ")
        elif ch == ")" and depth:
            depth -= 1
            kept.append(" ")
        elif depth == 0:
            kept.append(ch)
    out = []
    for token in "".join(kept).split():
        found = _PRODUCT.fullmatch(token)
        if found is not None:
            out.append((found.group(1), found.group(2)))
    return out


def _version(text) -> tuple[int, ...] | None:
    """1 to 4 dot-separated numbers, the last of which may carry a letter suffix (dropped): 0.94.14rc21 -> (0, 94, 14)."""
    if type(text) is not str or not 1 <= len(text) <= 64:
        return None
    parts = text.split(".")
    if len(parts) > 4:
        return None
    out = []
    for i, part in enumerate(parts):
        whole = _NUMBER.fullmatch(part)
        cut = _NUMBER_SUFFIX.fullmatch(part) if whole is None and i == len(parts) - 1 else None
        if whole is None and cut is None:
            return None
        out.append(int(part if whole is not None else cut.group(1)))
    return tuple(out)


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
        if self.self_dating:
            found = _SELF_DATED.fullmatch(version) if type(version) is str else None
            year = int(found.group(1)) if found else None
            return year is not None and FIRST_YEAR <= year <= run_year - OLD_YEARS
        parsed = _version(version)
        if parsed is None:
            return False
        for span in self.ranges:
            if span.holds(parsed):
                return span.old or (span.year is not None and span.year <= run_year - OLD_YEARS)
        return False


OLD_SOFTWARE = (
    # [J] settled (pen, 343-T4): Dropbear versions since the YYYY.nn scheme are self-dating; 0.xx versions have no year
    AgeRow("age-dropbear", "dropbear", self_dating=True, source="[J] self-dating YYYY.nn (pen 343-T4)"),
    # [J] settled (pen, 343-T4): no Boa release after 0.94.14rc21 (about 2005), so every Boa is old
    AgeRow("age-boa", "boa", any_version_old=True, source="[J] no release after 0.94.14rc21, about 2005 (pen 343-T4)"),
    # [J] settled (pen, 343-T4): a RomPager major version below 5 is old
    AgeRow("age-rompager", "rompager", ranges=(VersionRange((0,), (5,), old=True),),
           source="[J] major version below 5 is old (pen 343-T4)"),
    # lighttpd, thttpd, mini_httpd and GoAhead wait for research request R21 (their years); they come as ranges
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
    row = _AGE_BY_PRODUCT.get(product.lower())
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
    TextRow("ot-allen-bradley", _words("Allen[ -]?Bradley"), "Rockwell brand (brief)"),
    TextRow("ot-factorytalk", _words("FactoryTalk"), "Rockwell software (brief)"),
    TextRow("ot-schneider-modicon", _words("Modicon"), "Schneider PLC family (brief)"),
    TextRow("ot-schneider-ecostruxure", _words("EcoStruxure"), "Schneider platform (brief)"),
    TextRow("ot-honeywell-experion", _words("(?:Honeywell[ ]Experion|Experion[ ](?:PKS|LX|HS))"),
            "Honeywell DCS (brief); bare Experion is also an IT firm's name, so only with Honeywell or PKS/LX/HS [J]"),
    TextRow("ot-abb-controller", _words("ABB[ ](?:AC500|AC[ ]?800M|(?:System[ ])?800xA)"),
            "pen rule: ABB only next to an ABB automation product: AC500 and AC 800M controllers, System 800xA [J]"),
    TextRow("ot-abb-800xa", _words("(?:System[ ])?800xA"), "ABB's DCS name, used by no one else [J]"),
    TextRow("ot-emerson-deltav", _words("DeltaV"), "Emerson DCS (brief)"),
    TextRow("ot-yokogawa", _words("Yokogawa"), "industrial maker (brief)"),
    TextRow("ot-mitsubishi-melsec", _words("MELSEC"), "Mitsubishi PLC family (brief)"),
    TextRow("ot-omron", _words("Omron"), "industrial and medical maker (brief)"),
    TextRow("ot-beckhoff", _words("Beckhoff"), "automation-only maker (brief: Beckhoff TwinCAT) [J]"),
    TextRow("ot-beckhoff-twincat", _words("TwinCAT"), "Beckhoff runtime (brief)"),
    TextRow("ot-wago", _words("WAGO"), "automation maker (brief)"),
    TextRow("ot-phoenix-contact", _words("Phoenix[ -]?Contact"), "automation maker (brief)"),
    TextRow("ot-moxa", _words("Moxa"), "industrial networking maker (brief)"),
    TextRow("med-ge-healthcare", _words("GE[ ]Healthcare"), "medical maker (brief)"),
    TextRow("med-philips-intellispace", _words("IntelliSpace"), "Philips medical product (brief; pen rule)"),
    TextRow("med-philips-intellivue", _words("IntelliVue"), "Philips patient monitors (brief; pen rule)"),
    TextRow("med-dicom", _words("DICOM"), "medical imaging protocol (brief)"),
    TextRow("med-pacs", _words("PACS"), "picture archiving system (brief); also building access control [J]"),
    TextRow("med-pacs-picture-archiving", _words("Picture[ ]Archiving"), "PACS spelled out (brief: PACS words)"),
    TextRow("med-draeger", _words("Dr(?:ae|ä)ger"), "medical maker, Draeger and Dräger (brief)"),
    TextRow("med-baxter", _words("Baxter"), "medical maker (brief); a bare word, cautious direction [J]"),
    TextRow("med-b-braun", _words("B\\.[ ]?Braun"), "medical maker (brief)"),
)


def ot_medical_ids(text) -> tuple[str, ...]:
    """The ids of every OT_MEDICAL_TEXT row found in `text` (cleaned and capped first), in table order."""
    if type(text) is not str:
        return ()
    text = _clean(text)
    return tuple(row.id for row in OT_MEDICAL_TEXT if row.regex.search(text))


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


MEMORY = "product string from memory, not checked against a capture offline: a wrong one never fires [J]"
PROMOTION_PATTERNS = (
    _p("net-mikrotik-webfig", "title", "RouterOS router configuration page", INFRA, f"MikroTik WebFig; {MEMORY}"),
    _p("net-mikrotik-ssh", "banner", r"SSH-2\.0-ROSSSH", INFRA, f"MikroTik RouterOS's own SSH server; {MEMORY}"),
    _p("net-juniper-jweb", "title", "(?:Log In - )?Juniper Networks Web Management", INFRA,
       f"Juniper JUNOS J-Web; {MEMORY}"),
    _p("net-fortigate", "title", "FortiGate(?: [0-9]{2,4}[A-Z]{0,2}| VM64(?:-[A-Z]{2,8})?)?", INFRA,
       f"FortiGate admin page, alone or with a model; {MEMORY}"),
    _p("net-cisco-ios-ssh", "banner", r"SSH-(?:2\.0|1\.99)-Cisco-[0-9]{1,2}\.[0-9]{1,3}", INFRA,
       f"Cisco IOS's SSH server (Cisco-1.25); {MEMORY}"),
    _p("net-cisco-ios-server", "server", "cisco-IOS", INFRA, f"Cisco IOS HTTP server; {MEMORY}"),
    _p("net-cisco-nxos", "title", "Cisco NX-OS", INFRA, f"Cisco NX-OS web page; {MEMORY}"),
    _p("net-ubiquiti-edgeos", "title", "EdgeOS", INFRA, f"Ubiquiti EdgeRouter; {MEMORY}"),
    _p("net-ubiquiti-unifi", "title", "UniFi(?: OS| Network)?", INFRA,
       f"Ubiquiti UniFi console (not UniFi Protect or Video: cameras); {MEMORY}"),
    _p("net-pfsense", "title", "pfSense(?: - Login)?", INFRA, f"pfSense login; {MEMORY}"),
    _p("net-opnsense", "title", r"Login \| OPNsense", INFRA, f"OPNsense login; {MEMORY}"),
    _p("hv-esxi", "title", r"VMware ESXi(?: [0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?|VMware Host Client", INFRA,
       f"VMware ESXi welcome page or host client; {MEMORY}"),
    _p("hv-vcenter", "title", "(?:VMware )?vSphere Client|VMware vCenter Server(?: Appliance)?|ID_VC_Welcome", INFRA,
       f"VMware vCenter; {MEMORY}"),
    _p("hv-proxmox", "title", "(?:[A-Za-z0-9][A-Za-z0-9.-]{0,62} - )?Proxmox Virtual Environment", INFRA,
       f"Proxmox VE, '<node> - Proxmox Virtual Environment'; {MEMORY}"),
    _p("hv-proxmox-api", "server", r"pve-api-daemon/[0-9]{1,2}\.[0-9]{1,2}", INFRA, f"Proxmox VE API; {MEMORY}"),
    _p("prn-hp-ews", "title", "HP (?:Color )?(?:LaserJet|OfficeJet|DeskJet|PageWide|DesignJet)(?: Pro)?(?: MFP)?"
       "(?: Enterprise)?(?: Flow)? [A-Z]{0,3}[0-9]{3,5}[a-z]{0,5}(?: series)?", EMBED,
       f"HP embedded web server: product line and model; {MEMORY}"),
    _p("prn-brother-ews", "title", "Brother (?:HL|MFC|DCP)-[A-Z0-9]{3,12}(?: series)?", EMBED,
       f"Brother embedded web server: model; {MEMORY}"),
    _p("cam-hikvision-model", "title", "(?:HIKVISION )?DS-2CD[0-9]{4}[A-Z0-9-]{0,16}", EMBED,
       f"Hikvision network camera model DS-2CD...; {MEMORY}"),
    _p("cam-hikvision-server", "server", "Hikvision-Webs|DNVRS-Webs", EMBED,
       f"Hikvision camera and recorder web servers; {MEMORY}"),
    _p("cam-axis", "title", "AXIS [A-Z]{0,2}[0-9]{2,4}(?:-[A-Z0-9]{1,4})?(?: Mk II)? "
       "(?:PTZ |Dome |PTZ Dome |Fixed Dome |Bullet |Thermal |Box )?Network Camera", EMBED,
       f"Axis camera page: model and 'Network Camera'; {MEMORY}"),
    _p("cam-dahua-model", "title", "(?:Dahua |DAHUA )?IPC-H[A-Z]{1,4}[0-9]{4}[A-Z0-9-]{0,16}", EMBED,
       f"Dahua network camera model IPC-H...; {MEMORY}"),
)
_PATTERN_BY_ID = {row.id: row for row in PROMOTION_PATTERNS}


def promotion_ids(field, text) -> tuple[str, ...]:
    """The ids of every PROMOTION_PATTERNS row for `field` whose regex matches all of `text` (cleaned and capped
    first), in table order; () for a field that is not title, server or banner."""
    if type(field) is not str or field not in FIELDS or type(text) is not str:
        return ()
    text = _clean(text)
    return tuple(row.id for row in PROMOTION_PATTERNS if row.field == field and row.regex.fullmatch(text))


# --- judge -------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Unreadable:
    """judge's verdict on input it cannot read at all. Deliberately not a tiers.Reads: tiers._reads_ok fails on it, so
    tiers.after_reads gives leave_alone (pen 343-T4 Q2)."""
    why: str


UNREADABLE = Unreadable("the light reads could not be judged")
_MISSING = object()


def _seen(key, answer):
    """(texts by field, products, clean) of one answer, whatever its error (`clean`: its error is None, so it may
    promote); None when the key, the answer, its error or its certificate cannot be read."""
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
        banner = banner[:BANNER_CAP]
        product = ssh_product(banner)
        return {"banner": _clean(banner.decode("latin-1"))}, ([product] if product else []), clean
    if kind == tiers.TLS:
        der = getattr(answer, "cert_der", _MISSING)
        if der is None or (type(der) is bytes and not der):
            return {}, [], clean
        facts = cert_facts(der)
        if facts is None:
            return None
        return {"subject": facts.subject, "issuer": facts.issuer}, [], clean
    title, server = getattr(answer, "title", _MISSING), getattr(answer, "server", _MISSING)
    if any(value is not None and type(value) is not str for value in (title, server)):
        return None
    texts = {field: _clean(value) for field, value in (("title", title), ("server", server)) if value}
    return texts, server_products(texts.get("server")), clean


def _judge(light_reads, run_date):
    if type(light_reads) is not dict:
        return UNREADABLE
    blocked = _run_year(run_date) is None          # old software cannot be judged: no promotion
    ot = old = False
    hits = set()
    for key, answer in list(light_reads.items()):
        try:
            seen = _seen(key, answer)
        except Exception:
            seen = None
        if seen is None:
            blocked = True
            continue
        texts, products, clean = seen
        ot = ot or any(ot_medical_ids(text) for text in texts.values())
        old = old or any(is_old(product, version, run_date) for product, version in products)
        if not clean:                               # an answer with an error never promotes (Q1)
            continue
        for field in FIELDS:
            if field in texts:
                hits.update(promotion_ids(field, texts[field]))
    named = {_PATTERN_BY_ID[i].tier for i in hits}
    if blocked or len(named) != 1 or not named <= set(tiers.PROMOTION_TIERS):
        return tiers.Reads(ot_text=ot, old_software=old)
    return tiers.Reads(ot_text=ot, old_software=old, product_tier=named.pop(),
                       product_pattern=",".join(row.id for row in PROMOTION_PATTERNS if row.id in hits))


def judge(light_reads, run_date) -> "tiers.Reads | Unreadable":
    """The guard's verdicts on one device's light reads (module doc). Never raises: input it cannot read at all gives
    UNREADABLE, which tiers.after_reads turns into leave_alone."""
    try:
        return _judge(light_reads, run_date)
    except Exception:
        return UNREADABLE
