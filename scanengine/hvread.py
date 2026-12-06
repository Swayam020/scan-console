"""HYPERVISOR-CHECK-30N (plan v4, /data/agentic/briefs/hypervisor-check-plan.md §2/§3/§10; Swayam "Yes, all 4", 30 Nov):
the one safe version read on a device fragile only by hypervisor signatures: the request it sends and how its answer is
judged. Pure: this module never opens a connection. The guard (`Guard.hvread`) is the only door: it vets the read, sends
exactly `request_bytes(...)` once through `scanengine/hvwire.py` (imported by the guard alone), and hands the answer here.

Verdicts:
- `confirmed`: the product's own answer (a VMware `<about>` with apiType HostAgent or VirtualCenter and a productLineId, or
  Proxmox's pvemanagerlib.js script tag). It stays fragile, now named.
- `cleared`: §3's clear negative, every rule holding: a complete HTTP/1.0 or 1.1 answer with a listed status, an empty or
  text body that decodes, a certificate whose text was read, and no marker anywhere (status line, header names and values,
  body, certificate). Only this verdict lets a device be probed normally.
- `kept`: anything else. It stays fragile, exactly as today.
"""
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from ipaddress import AddressValueError, IPv4Address

# the built-in signature ids (config/rules.yml) and the kind of read each allows; a test pins this against the rules file
HYPERVISOR_SIGNATURES = {"hypervisor-esxi-auth": "vmware", "hypervisor-esxi-slp": "vmware",
                         "hypervisor-vcenter": "vmware", "hypervisor-proxmox": "proxmox"}
KIND_PORT = {"vmware": 443, "proxmox": 8006}


def signature_record(ruleset) -> dict:
    """NEXT 168 R4 Q4: the built-in hypervisor signatures of `ruleset` as run.json records them, {id: a copy of its
    `when`}, in HYPERVISOR_SIGNATURES order (site rules cannot add one: guard.hv_plan checks the built-in list)."""
    by_id = {s.id: s for s in ruleset.fragile if s.builtin}
    return {i: json_copy(by_id[i].when) for i in HYPERVISOR_SIGNATURES if i in by_id}


def json_copy(value):
    """A plain copy of a signature's `when` (dicts and lists), so the record never shares the ruleset's objects."""
    if isinstance(value, dict):
        return {k: json_copy(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_copy(v) for v in value]
    return value
USER_AGENT = "SecureWatchScan-hvread/1"
# nmap's scripts/vmware-version.nse `req=`, byte for byte: the request -sV already sends to every non-fragile web port
SDK_BODY = (b'<soap:Envelope xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            b'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><operationID>00000001-00000001'
            b'</operationID></soap:Header><soap:Body><RetrieveServiceContent xmlns="urn:internalvim25">'
            b'<_this xsi:type="ManagedObjectReference" type="ServiceInstance">ServiceInstance</_this>'
            b'</RetrieveServiceContent></soap:Body></soap:Envelope>')

CLEAR_STATUS = frozenset({200, 204, 301, 302, 303, 307, 308, 401, 403, 404, 405})     # 400 and every 5xx: never
TEXT_TYPES = frozenset({"text/html", "text/plain", "text/xml", "application/xml", "application/json"})
CHARSETS = {"utf-8": "utf-8", "utf8": "utf-8", "iso-8859-1": "latin-1", "latin-1": "latin-1", "latin1": "latin-1"}
MARKERS = ("vmware", "vsphere", "vcenter", "esxi", "esx ", "vim25", "urn:vim", "internalvim", "serviceinstance",
           "hostd", "vpxd", "proxmox", "pve-", "pvemanager", "pve cluster")
VMWARE_EXTRA_MARKERS = ("envoy",)               # VMware-wide (ESXi 8 fronts with envoy too): every VMware read (round 4 A6)
# signatures that never make a device readable on their own (round 4 A2, UNKNOWN-ENV-30N): SLP 427 + HTTPS 443 also fits
# printers, NAS boxes and other gear, and on a routed network no maker rule (they need a MAC) takes such a box first
NEVER_ALONE = frozenset({"hypervisor-esxi-slp"})
VMWARE_API = frozenset({"HostAgent", "VirtualCenter"})
PVE_TAG = re.compile(r"pvemanagerlib\.js(?:\?ver=(\d+(?:\.\d+){0,3})?)?", re.I)
EVIDENCE_CAP = 300


def slp_only(signatures) -> bool:
    """True when every one of a device's recorded signatures is in NEVER_ALONE: it stays fragile and is never read."""
    sigs = set(signatures or ())
    return bool(sigs) and sigs <= NEVER_ALONE


def read_kinds(signatures) -> set:
    """The kinds a device may be read as (round 5 S1): each hypervisor signature's kind, except a kind whose only
    signatures here are in NEVER_ALONE (SLP is the only VMware evidence: no /sdk POST; Proxmox on 8006 is still read)."""
    sigs = [s for s in (signatures or ()) if s in HYPERVISOR_SIGNATURES]
    return {HYPERVISOR_SIGNATURES[s] for s in sigs
            if any(HYPERVISOR_SIGNATURES[t] == HYPERVISOR_SIGNATURES[s] and t not in NEVER_ALONE for t in sigs)}


def dropped_kinds(signatures) -> set:
    """The kinds a device's hypervisor signatures name that read_kinds leaves out: never read, so never ruled out. A
    device with any is never cleared (round 5b): its other reads can confirm it, not clear it."""
    named = {HYPERVISOR_SIGNATURES[s] for s in (signatures or ()) if s in HYPERVISOR_SIGNATURES}
    return named - read_kinds(signatures)


def unread_kinds(signatures, reads) -> set:
    """The kinds a device's hypervisor signatures name with no read among `reads` ((ip, port, kind) triples): dropped by
    read_kinds, or its port not confirmed open. A device with any is never cleared (round 5c)."""
    named = {HYPERVISOR_SIGNATURES[s] for s in (signatures or ()) if s in HYPERVISOR_SIGNATURES}
    return named - {r[2] for r in (reads or ()) if isinstance(r, tuple) and len(r) == 3}


def markers_for(kinds) -> tuple:
    """The backstop's marker list (round 5 S2; round 5d, the pen's ruling on review 56ba5213 [J]): every marker, the
    VMware-wide ones (envoy) included, whatever `kinds` the device was read as. A marker can only keep a device, so the
    wider list costs coverage at most, never a wrong clear. `kinds` stays for the callers."""
    return MARKERS + VMWARE_EXTRA_MARKERS
C0 = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
DTD = re.compile(r"<!\s*(doctype|entity)", re.I)


@dataclass(frozen=True)
class Answer:
    """What the wire read got. `error` names where it stopped (refused, reset, timeout, tls, no_http, incomplete,
    too_large, garbage, stopped) or is None for a complete HTTP answer. `cert_der`: the peer's DER certificate, or
    None/b"" when none was read."""
    error: str | None
    version: int | None = None
    status: int | None = None
    reason: str = ""
    headers: tuple = ()
    body: bytes | None = None
    cert_der: bytes | None = None
    bytes_read: int = 0
    writes: int = 0
    seconds: float = 0.0


@dataclass(frozen=True)
class Verdict:
    verdict: str                                  # confirmed | cleared | kept
    why: str                                      # a short code: what decided it
    evidence: dict = field(default_factory=dict)
    product: dict = field(default_factory=dict)


def request_bytes(kind: str, ip: str, port: int) -> bytes:
    """The one request a read sends: VMware's /sdk RetrieveServiceContent POST on 443, Proxmox's GET / on 8006. nmap's
    http header set (Host, Connection: close, User-Agent, and Content-Length on the POST; no Content-Type, no
    SOAPAction), our own User-Agent. ValueError for any other (kind, port) or a target that is not an IPv4 literal."""
    if KIND_PORT.get(kind) != port or type(port) is not int:
        raise ValueError(f"no hypervisor read is {kind!r} on port {port!r}")
    try:
        if str(IPv4Address(ip)) != ip:
            raise ValueError(ip)
    except (AddressValueError, ValueError, TypeError):
        raise ValueError(f"a hypervisor read takes an IPv4 literal, not {ip!r}") from None
    if kind == "vmware":            # https on its default port: nmap's Host is the address alone
        return (f"POST /sdk HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\nUser-Agent: {USER_AGENT}\r\n"
                f"Content-Length: {len(SDK_BODY)}\r\n\r\n").encode() + SDK_BODY
    return f"GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\nUser-Agent: {USER_AGENT}\r\n\r\n".encode()


def _header(answer: Answer, name: str) -> str | None:
    return next((v for k, v in answer.headers if str(k).lower() == name), None)


def _cert_text(der: bytes | None) -> str:
    runs = re.findall(rb"[\x20-\x7e]{4,}", der or b"")
    return " | ".join(r.decode("ascii").strip() for r in runs)[:EVIDENCE_CAP]


def _text(answer: Answer) -> str | None:
    """The body as text, or None when it is not text (binary, undeclared, an undecodable or unlisted charset)."""
    body = answer.body
    if body is None:
        return None
    if body == b"":
        return ""
    ctype = _header(answer, "content-type")
    if not ctype:
        return None
    parts = [p.strip() for p in ctype.split(";")]
    if parts[0].lower() not in TEXT_TYPES:
        return None
    declared = next((p.split("=", 1)[1].strip().strip('"').lower() for p in parts[1:] if p.lower().startswith("charset=")),
                    None)
    codec = "utf-8" if declared is None else CHARSETS.get(declared)
    if codec is None:
        return None
    try:
        text = body.decode(codec)
    except UnicodeDecodeError:
        return None
    # review 7d987276 N2: a C0 control byte other than tab, CR and LF is binary (a gzip body declared latin-1 always
    # decodes): garbage, never an answer that can clear
    return None if C0.search(text) else text


def _vmware_about(text: str) -> dict | None:
    """The `<about>` fields of a parsed RetrieveServiceContent answer, or None (not XML, no about)."""
    if DTD.search(text):              # never parsed: XXE and entity expansion both need a DTD (no defusedxml here)
        raise ET.ParseError("a DOCTYPE or ENTITY is never parsed")
    root = ET.fromstring(text)        # the size is capped by the wire read (64 KiB)
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == "about":
            return {c.tag.rsplit("}", 1)[-1]: (c.text or "").strip() for c in el}
    return None


def _confirm(kind: str, answer: Answer, text: str) -> Verdict | None:
    if answer.status != 200:
        return None
    if kind == "vmware":
        try:
            about = _vmware_about(text)
        except ET.ParseError:
            return None
        if not about or about.get("apiType") not in VMWARE_API or not about.get("productLineId"):
            return None
        product = {"full_name": about.get("fullName") or about.get("name") or "", "name": about.get("name", ""),
                   "vendor": about.get("vendor", ""), "version": about.get("version", ""), "build": about.get("build", ""),
                   "api_type": about["apiType"], "product_line": about["productLineId"],
                   "patch_level": about.get("patchLevel", ""), "os_type": about.get("osType", "")}
        product = {k: v[:EVIDENCE_CAP] for k, v in product.items()}     # review 7d987276 N3: the device's own text
        return Verdict("confirmed", "about", {"status": 200}, product)
    m = PVE_TAG.search(text)
    if m is None:
        return None
    return Verdict("confirmed", "pve_tag", {"status": 200}, {"name": "Proxmox VE", "version": m.group(1) and m.group(1)[:EVIDENCE_CAP]})


def judge(kind: str, answer: Answer, signatures) -> Verdict:
    """The verdict on one read of `kind` (§3). `signatures`: the device's recorded signature ids (the vcenter one never
    clears on a bare 404/403; its markers count on every VMware read since round 4 A6). Never raises: anything it cannot read is `kept`."""
    try:
        return _judge(kind, answer, tuple(signatures))
    except Exception as exc:                       # fail closed: an answer this code cannot read keeps the device; broad: fail closed: an answer this code cannot read keeps the device
        return Verdict("kept", "unreadable", {"error": f"{type(exc).__name__}"[:EVIDENCE_CAP]})


def _judge(kind: str, answer: Answer, signatures: tuple) -> Verdict:
    if answer.error is not None:
        return Verdict("kept", answer.error, {"error": answer.error})
    server = _header(answer, "server")
    server = server[:EVIDENCE_CAP] if isinstance(server, str) else server     # review 7d987276 N3
    cert = _cert_text(answer.cert_der)
    evidence = {"status": answer.status, "server": server, "cert": cert}
    if answer.version not in (10, 11) or answer.status not in CLEAR_STATUS:
        return Verdict("kept", "status", evidence)
    # review de5fe250 M2: a body sent encoded (gzip, br, ...) or framed other than plain chunked is read as raw bytes here,
    # so a marker inside it could never be seen: garbage, never a negative
    # every header of each name, not the first (review 9db41eb5 SHOULD-1): at most one Transfer-Encoding, exactly chunked
    cencs = [str(v).strip().lower() for k, v in answer.headers if str(k).lower() == "content-encoding"]
    tencs = [str(v).lower() for k, v in answer.headers if str(k).lower() == "transfer-encoding"]   # exact, as http.client
    if any(c not in ("identity", "") for c in cencs) or len(tencs) > 1 or (tencs and tencs[0] != "chunked"):
        return Verdict("kept", "garbage", evidence)
    text = _text(answer)
    if text is None:
        return Verdict("kept", "garbage", evidence)
    ctype = (_header(answer, "content-type") or "").split(";")[0].strip().lower()
    xml = ctype in ("text/xml", "application/xml")
    if xml and DTD.search(text):                    # an XML answer with a DTD is never parsed, so never read
        return Verdict("kept", "doctype", evidence)
    confirmed = _confirm(kind, answer, text)
    if confirmed is not None:
        return Verdict(confirmed.verdict, confirmed.why, {**confirmed.evidence, **evidence}, confirmed.product)
    if text and xml:                                # XML that does not parse is garbage, not an answer
        try:
            ET.fromstring(text)
        except ET.ParseError:
            return Verdict("kept", "garbage", evidence)
    markers = MARKERS + (VMWARE_EXTRA_MARKERS if kind == "vmware" or "hypervisor-vcenter" in signatures else ())
    der = answer.cert_der or b""
    # the DER as ASCII/latin-1 and as UTF-16BE at both alignments (a BMPString name; review de5fe250 N1)
    seen = " ".join([str(answer.status), answer.reason or "", *(f"{k} {v}" for k, v in answer.headers), text,
                     der.decode("latin-1"), der.decode("utf-16-be", "ignore"),
                     der[1:].decode("utf-16-be", "ignore")]).lower()
    hit = next((m for m in markers if m in seen), None)
    if hit is not None:
        return Verdict("kept", "marker", {**evidence, "marker": hit.strip()})
    if not answer.cert_der:                         # review v3 MUST: no certificate text read is no clear negative
        return Verdict("kept", "no_cert", evidence)
    if "hypervisor-vcenter" in signatures and answer.status in (403, 404) and not text.strip():
        return Verdict("kept", "vcenter_bare", evidence)
    return Verdict("cleared", "negative", evidence)


def combine(verdicts) -> str:
    """A device's verdict over all its reads: confirmed if any read confirmed, cleared only when there was at least one
    read and every one cleared, else kept."""
    vs = [v.verdict for v in verdicts]
    if "confirmed" in vs:
        return "confirmed"
    return "cleared" if vs and all(v == "cleared" for v in vs) else "kept"
