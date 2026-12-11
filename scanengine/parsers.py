"""Tool output -> plain dicts. Pure functions; nothing here runs a tool."""
import ipaddress
import json
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from scanengine.grammar import NAME_SPEC
from scanengine import textscrub

RUN_ID_TEXT = re.compile(r"\d{8}_\d{6}(-\d+)?")   # run.RUN_ID_RE's shape, for carried tags
CVE_ID_TEXT = re.compile(r"CVE-[0-9]{4}-[0-9]{4,9}")      # NEXT 354: a template's classification cve-id, upper-cased, else dropped
TAG_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,39}")
TAGS_MAX, CVES_MAX = 20, 10                        # the template's own text: bounded, never a free sentence. tags have no decision reader (the KB is the authority, never the tag): kept for the audit record only

NEIGH_LIVE = {"REACHABLE", "STALE", "DELAY", "PROBE"}
MAC_RE = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")


def _template_tags(info: dict) -> list[str]:
    raw = info.get("tags")
    raw = raw.split(",") if isinstance(raw, str) else raw if isinstance(raw, list) else []
    return [t for t in (x.strip() for x in raw if isinstance(x, str)) if TAG_TEXT.fullmatch(t)][:TAGS_MAX]


def _template_cves(info: dict) -> list[str]:
    cls = info.get("classification")
    raw = cls.get("cve-id") if isinstance(cls, dict) else None
    raw = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
    got = {x.strip().upper() for x in raw if isinstance(x, str)}
    return sorted(c for c in got if CVE_ID_TEXT.fullmatch(c))[:CVES_MAX]


def _ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


# NEXT 353 step 2 (pen 353-DESIGN-3D, option A): the ssl-cert table nmap's -sV already writes (a `default` script, so no
# probe and no argv change) kept as a small cert object: the dates as nmap wrote them (datetime.format_timestamp: ISO, UTC
# when there is no offset), an allow-listed key type, the key bits as an int, and self-signed as subject == issuer. No
# subject, issuer or extension text is kept, so nothing new from the remote reaches a report.
CERT_KEY_TYPES = frozenset({"rsa", "dsa", "ec", "ed25519", "ed448", "dh"})
CERT_NAME_ELEMS_MAX = 64
# ASCII digits only ([0-9], not \d: \d also matches other scripts' digits, which int() would read)
_CERT_DATE = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                        r"(Z|[+-][0-9]{2}:[0-9]{2})?")
_CERT_BITS = re.compile(r"[1-9][0-9]{0,4}")


def _elem(table, key: str) -> str | None:
    if table is None:
        return None
    e = next((x for x in table.findall("elem") if x.get("key") == key), None)
    return e.text.strip() if e is not None and isinstance(e.text, str) else None


def _cert_date(value: str | None) -> str | None:
    return value if isinstance(value, str) and _CERT_DATE.fullmatch(value) else None


def _cert_name(table) -> tuple | None:
    """A subject or issuer table as a comparable tuple; None when absent, empty or too big to be a certificate name."""
    if table is None:
        return None
    items = [(e.get("key") or "", e.text or "") for e in table.iter("elem")]
    return tuple(sorted(items)) if 0 < len(items) <= CERT_NAME_ELEMS_MAX else None


def _cert(script: ET.Element) -> dict:
    tables = {}
    for t in script.findall("table"):
        tables.setdefault(t.get("key"), t)
    pub, validity = tables.get("pubkey"), tables.get("validity")
    ktype = (_elem(pub, "type") or "").lower()
    raw_bits = _elem(pub, "bits")
    bits = int(raw_bits) if raw_bits is not None and _CERT_BITS.fullmatch(raw_bits) and int(raw_bits) <= 65536 else None
    subject, issuer = _cert_name(tables.get("subject")), _cert_name(tables.get("issuer"))
    return {"not_before": _cert_date(_elem(validity, "notBefore")), "not_after": _cert_date(_elem(validity, "notAfter")),
            "key_type": ktype if ktype in CERT_KEY_TYPES else "", "key_bits": bits,
            "self_signed": subject is not None and subject == issuer}


def _service_fields(svc: ET.Element | None) -> dict:
    """The service name, product line, version and cpes of one <port>'s <service> (None: no
    <service>, all empty), shared by the open and the filtered row (NEXT 552) so the two never drift:
    web_compare and diff compare products across them. The product line is product, version and
    extrainfo joined by spaces, empty parts left out. cpes: every non-empty <cpe> under <service>,
    in document order and un-normalised (nmap writes CPE 2.2, often an application and an OS one);
    the vulns banner layer picks the application CPE."""
    attrs = svc.attrib if svc is not None else {}
    return {"service": attrs.get("name", ""),
            "product": " ".join(filter(None, (attrs.get(k) for k in ("product", "version", "extrainfo")))),
            "version": attrs.get("version", ""),
            "cpes": [c.text.strip() for c in (svc.findall("cpe") if svc is not None else [])
                     if c.text and c.text.strip()]}


def _port(port: ET.Element) -> dict:
    svc = port.find("service")
    attrs = svc.attrib if svc is not None else {}
    scripts = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
    sha1 = next((e.text for s in port.findall("script") if s.get("id") == "ssl-cert"
                 for e in s.iter("elem") if e.get("key") == "sha1"), None)
    return {"port": int(port.get("portid")), "proto": port.get("protocol", "tcp"),
            **_service_fields(svc),
            "scripts": scripts, "cert_sha1": sha1,
            # NEXT 353 r1: nmap writes an SSL-wrapped service as name="http" tunnel="ssl"; kept only as that one value
            **({"tunnel": "ssl"} if attrs.get("tunnel") == "ssl" else {}),
            # NEXT 353: present only when nmap ran ssl-cert on the port, so every other row reads as before
            **({"cert": _cert(cs)} if (cs := next((s for s in port.findall("script") if s.get("id") == "ssl-cert"),
                                                  None)) is not None else {})}


def _filtered_port(port: ET.Element) -> dict | None:
    """NEXT 512: one filtered <port> row, or None for anything that is not one.

    Base read only open rows, so a filtered row with a missing or junk portid was ignored; the
    filtered capture must not make a well-formed file that parsed on base fail. Only an integer
    portid in 1..65535 is a port: "abc", no portid, -5 and 99999999 are skipped (safety MINOR 1)."""
    state = port.find("state")
    if state is None or state.get("state") != "filtered":
        return None
    try:
        number = int(port.get("portid"))
    except (TypeError, ValueError):
        return None
    if not 1 <= number <= 65535:
        return None
    # r3 NIT 2: a filtered port is never probed, so only the fields inventory/diff/compare read
    # are kept (port, proto, service name/product/version, cpes). The _port row's scripts,
    # cert_sha1, cert and tunnel are for open ports (NEXT 353); parsing and storing them for a
    # filtered row is the measured scan-time residual (+0.23 ms/host for full rows).
    return {"port": number, "proto": port.get("protocol", "tcp"),
            **_service_fields(port.find("service"))}


def parse_nmap(path: Path) -> dict[str, dict]:
    hosts = {}
    for host in ET.parse(path).getroot().iter("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        ip = addr.get("addr")
        if not isinstance(ip, str) or not _ipv4(ip):
            # a hostile or tampered XML must not reach hosts.json with an address the next guard
            # call would only refuse and fail the stage on (audit 12), like every other parser here
            continue
        status = host.find("status")
        ports = [_port(p) for p in host.iter("port")
                 if p.find("state") is not None and p.find("state").get("state") == "open"]
        # NEXT 512: a filtered port is an answer ("no reply through the filter"), not an open port and
        # not a missing one. Keep it apart so the ports stage can record it without any deep stage
        # treating it as a target, and so the diff can say "no longer answers (filtered)".
        # Safety MINOR 1: only a well-formed portid 1..65535 becomes a row. Base ignored a filtered
        # <port> entirely, so a junk portid must stay ignored (no crash, no invented port) rather
        # than failing a parse that succeeded on base.
        filtered = [row for row in (_filtered_port(p) for p in host.iter("port"))
                    if row is not None]
        hostscripts = {s.get("id"): (s.get("output") or "").strip()
                       for s in host.findall("hostscript/script")}
        hosts[ip] = {"state": status.get("state") if status is not None else "unknown",
                     "ports": ports, "filtered": filtered, "hostscripts": hostscripts}
    return hosts


def nmap_check(path: Path, expected=()) -> tuple[str | None, str | None]:
    """(kind, why) for an nmap -oX file that came with exit 0 (NEXT 231, review 462af543 N2); (None, None) when it is
    a whole result. A 0 exit is a parse or collect problem, never "no host", when the file is missing or unreadable
    ("unreadable"), ends in nmap's own error ("error"), lists fewer live hosts than its runstats counted ("short"), or
    (under -Pn, `expected`) has no entry for an address it was asked about ("missing"). A file without runstats is
    judged on the rest: a well-formed file is whole. "unreadable" and "error" mean no part of it can be trusted;
    "short" and "missing" leave the listed hosts standing."""
    if not path.exists():
        return "unreadable", "nmap exited 0 but wrote no output"
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return "unreadable", "nmap exited 0 but its output could not be read"
    finished = root.find("runstats/finished")
    if finished is not None and finished.get("exit") == "error":
        return "error", f"nmap reported an error: {(finished.get('errormsg') or '').strip() or 'no message'}"
    hosts = root.findall("host")
    counted = root.find("runstats/hosts")
    up = counted.get("up") if counted is not None else None
    listed = sum(1 for h in hosts if h.find("status") is not None and h.find("status").get("state") == "up")
    if isinstance(up, str) and up.isdigit() and int(up) > listed:
        return "short", f"nmap counted {int(up)} live host(s) but its output lists {listed}"
    if expected:
        got = {a.get("addr") for h in hosts for a in h.findall("address") if a.get("addrtype") == "ipv4"}
        missing = [ip for ip in expected if ip not in got]
        if missing:
            return "missing", ("nmap exited 0 but its output has no entry for this host" if len(expected) == 1 else
                               f"nmap exited 0 but its output has no entry for {', '.join(missing)}")
    return None, None


def nmap_problem(path: Path, expected=()) -> str | None:
    """Why that file holds no whole result (nmap_check's words), or None."""
    return nmap_check(path, expected)[1]


def parse_ip_neigh(text: str, wanted: set[str]) -> dict[str, str]:
    return {ip: mac for ip, (mac, _state) in parse_ip_neigh_states(text, wanted).items()}


# NEXT 433: `ip route get`'s first line, `[TYPE] DST [KEY VALUE]...`: the route types it may lead with and the keys
# it prints as pairs (iproute2's print_route); `via` may carry a family word (`via inet6 fe80::1`)
ROUTE_TYPES = frozenset({"unicast", "local", "broadcast", "multicast", "anycast", "blackhole", "unreachable",
                         "prohibit", "throw", "nat", "xresolve"})
ROUTE_PAIRS = frozenset({"from", "via", "dev", "table", "src", "uid", "mark", "iif", "oif", "proto", "scope",
                         "metric", "tos", "dsfield", "expires", "mtu", "advmss", "hoplimit", "realms", "error", "pref",
                         "nhid", "realm", "rtt", "rttvar", "cwnd", "initcwnd", "initrwnd", "window", "ssthresh", "reordering",
                         "features", "quickack", "congctl", "rto_min", "ttl-propagate", "vrf"})
ROUTE_FAMILIES = frozenset({"inet", "inet6"})


@dataclass(frozen=True)
class RouteGet:
    kind: str | None          # the route type it led with (local, broadcast, ...), None for a plain unicast route
    dst: str
    via: str | None           # the next hop as printed, whatever its family or form: any via is a via
    dev: str | None
    src: str | None


def parse_route_get(text: str) -> RouteGet | None:
    """`ip -4 route get ADDRESS` read by field position (NEXT 433): the type word if any, the destination, then
    KEY VALUE pairs; `via` takes a family word before its address (an IPv4 route through an IPv6 next hop prints
    `via inet6 fe80::1`, which a dotted-quad search read as no gateway: the leak check's fail-open). The walk stops
    at the first word that is no pair key, so a later `dev` is never read (no interface: the callers refuse); a `via`
    word anywhere after that point, or on a later line, still makes a via (`?` when its value cannot be placed), so
    an unfamiliar answer never reads as on the link. None for an empty answer. The callers: the leak check and the
    scanner's own route refuse an answer with no interface; the scope proposal records it as unread (NG_UNREAD),
    which cannot be acknowledged (safety r0 MINOR-1)."""
    lines = text.split("\n")
    f = lines[0].split()
    if not f:
        return None
    i, kind = (1, f[0]) if f[0] in ROUTE_TYPES else (0, None)
    if i >= len(f):
        return None
    dst, i = f[i], i + 1
    found: dict[str, str] = {}
    while i + 1 < len(f) and f[i] in ROUTE_PAIRS:
        key, i = f[i], i + 1
        if key == "via" and f[i] in ROUTE_FAMILIES and i + 1 < len(f):
            i += 1
        found.setdefault(key, f[i])
        i += 1
    via = found.get("via")
    if via is None and ("via" in f[i:] or any("via" in line.split() for line in lines[1:])):
        via = "?"
    return RouteGet(kind, dst, via, found.get("dev"), found.get("src"))


def neigh_entry(line: str) -> tuple[str, str, str | None, str] | None:
    """One `ip -4 neigh` line read by field position, as (address, interface, MAC or None, state):
    `<address> dev <interface> [lladdr <MAC> [flags...]] <state>`. NEXT 431: never by searching the line for a keyword,
    because root may name an interface `lladdr`, `dev` or any other word the table prints; a line not in that shape
    (no "dev" second) is None, and an entry with no "lladdr <MAC>" at its own place has no MAC."""
    f = line.split()
    if len(f) >= 6 and f[-2] == "proto":      # a learned entry: `... STATE proto NAME` (NEXT 433 O2)
        f = f[:-2]
    if len(f) < 4 or f[1] != "dev":
        return None
    return f[0], f[2], (f[4] if len(f) >= 6 and f[3] == "lladdr" else None), f[-1]


def parse_ip_neigh_states(text: str, wanted: set[str]) -> dict[str, tuple[str, str]]:
    """NEXT 301: each wanted address's (MAC, kernel state) for the NEIGH_LIVE states. A STALE entry is only the kernel's
    memory of an old answer, so discover needs the state to tell it from a fresh one (REACHABLE)."""
    live = {}
    for line in text.splitlines():
        entry = neigh_entry(line)
        if entry and entry[0] in wanted and entry[2] is not None and entry[3] in NEIGH_LIVE:
            live[entry[0]] = (entry[2], entry[3])
    return live


def parse_nuclei(path: Path) -> list[dict]:
    """The findings a nuclei JSONL holds, whatever became of the rest of its lines: a run stopped
    while nuclei was writing can leave a half-written last line, and the web stage must still
    produce records from what is there. A reader that also has to say how much of the file it could
    NOT read asks `nuclei_lines`, which is this with the dropped-line count."""
    return nuclei_lines(path)[0]


def nuclei_line_ip(f) -> str | None:
    """NEXT 423: the address one nuclei line names (its ip, else its host URL's host name, else ""), or None when the line is
    unreadable: not an object, a template-id that is not text, no info object, an ip or host that is not text (a list, an
    object, a number), or a host that will not split. A list ip took inventory.build down (unhashable); the web stage's
    carry read the same line. null reads as missing, as a key nuclei left out. nuclei_lines and webcarry's baseline both
    read lines through this, so the two never disagree on which lines count."""
    if not isinstance(f, dict) or not isinstance(f.get("template-id"), str) or not isinstance(f.get("info"), dict):
        return None
    return nuclei_line_address(f)


def nuclei_line_address(f: dict) -> str | None:
    """The address part of nuclei_line_ip alone (any object, whatever its template-id): its ip, else its host URL's host name,
    else ""; None when the ip or host is not text or null, or the host will not split. webcarry.finding_address reads every
    raw line through this (safety r0 MUST-1: the B3 shared copy read a bad line there and took the web stage down)."""
    raw_ip, raw_host = f.get("ip"), f.get("host")
    if not isinstance(raw_ip, (str, type(None))) or not isinstance(raw_host, (str, type(None))):
        return None
    try:
        return raw_ip or urlsplit(raw_host or "").hostname or ""
    except ValueError:                                    # a host that will not split ("http://[192.0.2.5")
        return None


def nuclei_port(port) -> int | None:
    """The port a nuclei line names: ASCII digits only (pen 2 Dec, NEXT 423: "²" passed str.isdigit() and raised in int(), and
    "٣" read as 3), at most 5 of them (a longer string is no port, and past 4300 digits int() raises); anything else is no
    port, as a missing one."""
    text = str(port or "")
    return int(text) if len(text) <= 5 and text.isascii() and text.isdigit() else None


def nuclei_lines(path: Path) -> tuple[list[dict], int]:
    """The findings, and the number of lines that held none: nine results read off twelve lines is a
    different fact from nine results, and `jsonl` below counts the same thing the same way (audit
    item 5: the web stage used to report `findings: 9` and nothing else)."""
    if not path.exists():
        return [], 0
    results, dropped = [], 0
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            f = json.loads(line)
        except (ValueError, RecursionError):              # safety r0 NIT-1: a line nested past Python's limit, too
            dropped += 1
            continue                                      # torn line, the writer was killed
        ip = nuclei_line_ip(f)                            # NEXT 423: None = a line that holds no usable finding
        if ip is None:
            dropped += 1
            continue
        port = f.get("port")
        results.append({"template": f["template-id"], "severity": f["info"].get("severity", "unknown"),
                        "name": f["info"].get("name", ""), "ip": ip,
                        "port": nuclei_port(port),
                        "matched": f.get("matched-at", f.get("host", "")),
                        "extracted": f.get("extracted-results", []),
                        # NEXT 354: additive; the template's tags and the CVE ids its classification names
                        "tags": _template_tags(f["info"]), "cve_ids": _template_cves(f["info"])}
                       # incremental web: a finding copied from an earlier run says so
                       | {k: f[k] for k in ("carried_from", "checked_in")
                          if isinstance(f.get(k), str) and RUN_ID_TEXT.fullmatch(f[k])})
    return results, dropped


def jsonl(path: Path) -> tuple[list[dict], int]:
    """The JSON objects of a one-object-per-line file, and how many non-blank lines were not one.
    A run stopped mid-write leaves a torn last line; a missing file (the ProjectDiscovery tools
    write no -o file when they find nothing) is no objects and nothing unparsed."""
    if not path.exists():
        return [], 0
    objs, bad = [], 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):              # NEXT 423 safety r0 NIT-1: nested past Python's limit, too
            bad += 1
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        else:
            bad += 1
    return objs, bad


def _port_number(value) -> int | None:
    """A TCP port from a tool's JSON (naabu writes an int, httpx a string); None if it is not one."""
    if type(value) is int or (isinstance(value, str) and value.isdigit()):
        port = int(value)
        return port if 1 <= port <= 65535 else None
    return None


def parse_naabu(path: Path) -> dict[str, list[int]]:
    """naabu -json: ip -> sorted unique open ports. Objects without a usable ip/port are dropped."""
    found: dict[str, set[int]] = {}
    for obj in jsonl(path)[0]:
        ip, port = obj.get("ip"), _port_number(obj.get("port"))
        if isinstance(ip, str) and ip and port is not None:
            found.setdefault(ip, set()).add(port)
    return {ip: sorted(ps) for ip, ps in found.items()}


def parse_arp_scan(text: str) -> dict[str, str]:
    """arp-scan --plain --quiet: "<ip>\t<mac>" per reply -> ip -> mac. The first reply wins (a
    "(DUP: n)" line is a second answer for the same address); anything else is ignored."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and _ipv4(fields[0]) and MAC_RE.fullmatch(fields[1]):
            found.setdefault(fields[0], fields[1].lower())
    return found


def parse_ip_subnets(text: str) -> list[ipaddress.IPv4Network]:
    """`ip -4 -o addr show` -> the subnet of EVERY inet line, in order (NEXT 434 safety r0 Minor 2): parse_ip_addr keys
    by address, so the same address on two interfaces (lo /32 and eth0 /24) kept only the first one's subnet."""
    found = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "inet":
            try:
                found.append(ipaddress.IPv4Interface(fields[3]).network)
            except ValueError:
                continue
    return found


def parse_ip_addr(text: str) -> dict[str, tuple[str, ipaddress.IPv4Network]]:
    """`ip -4 -o addr show` -> address -> (interface, the subnet it is on)."""
    found = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "inet":
            try:
                addr = ipaddress.IPv4Interface(fields[3])
            except ValueError:
                continue
            found.setdefault(str(addr.ip), (fields[1], addr.network))
    return found


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
NXC_FIELD_RE = re.compile(r"\(([A-Za-z][A-Za-z0-9 ]*):([^()]*)\)")
_log = logging.getLogger(__name__)     # csec-f6: a refused nxc line is named by its address only


def parse_nxc_smb(text: str) -> dict[str, dict]:
    """nxc smb host lines -> ip -> {name, domain, os, signing, smbv1, null_auth, dc}.
    `SMB <ip> <port> <NAME> [*] <os> (name:N) (domain:D) (signing:True) (SMBv1:False) ...`;
    only a line carrying a complete (signing:…) field is a host record (a torn line, the [+]
    null-session line and the progress bar are not).
    csec-f6: the OS, name and domain are the server's own text, so a separator in one could print a
    record line for another host. Lines split on "\\n" only (nxc's own); a line that repeats a tag
    carries a forged tail and is no record; an address whose record lines disagree gets none (no
    record = not answered, never a verdict); the server's text is CTRL-scrubbed and bounded.
    Residual (pinned by a test): a target that prints no line of its own still takes a clean forged line."""
    hosts: dict[str, dict] = {}
    conflicted: set[str] = set()
    for raw in text.split("\n"):
        line = ANSI_RE.sub("", raw.removesuffix("\r"))
        fields = line.split()
        if len(fields) < 6 or fields[0] != "SMB" or not _ipv4(fields[1]) or "[*]" not in fields:
            continue
        ip = fields[1]
        pairs = [(k.strip().lower(), v.strip()) for k, v in NXC_FIELD_RE.findall(line)]
        tags = dict(pairs)
        if len(tags) != len(pairs):
            _log.warning("nxc smb: a line for %s repeats a field tag; not a host record", ip)
            continue
        if tags.get("signing") not in ("True", "False"):
            continue
        detail = line.split("[*]", 1)[1]
        os_name = detail.split(" (", 1)[0].strip()
        record = {"name": _scanned(tags.get("name") or fields[3]), "domain": _scanned(tags.get("domain", "")),
                  "os": _scanned(os_name), "signing": tags["signing"] == "True",
                  "smbv1": tags.get("smbv1") == "True",
                  "null_auth": tags.get("null auth") == "True",
                  "dc": tags.get("dc") == "True"}
        if ip in conflicted:
            continue
        if hosts.get(ip, record) != record:
            del hosts[ip]
            conflicted.add(ip)
            _log.warning("nxc smb: %s has host lines that disagree; no record kept", ip)
            continue
        hosts[ip] = record
    return hosts


def _scanned(value: str) -> str:
    """A device's own text (nxc's name, domain, OS): control characters made spaces, bounded."""
    return _text(textscrub.CTRL.sub(" ", value).strip())


SCANNED_TEXT_MAX = 200     # a page title or Server header is the target's to choose: bounded


def _text(value) -> str:
    return value[:SCANNED_TEXT_MAX] if isinstance(value, str) else ""


# a name a merged web row may carry (the web stage's _merge_httpx writes `name` for a probe made
# as that name): a plain lowercase multi-label hostname, nothing that could smuggle a path, a
# port or an uppercase surprise into a URL a later consumer rebuilds from the row. The grammar's
# own pattern, not a copy: a name the guard pins (`a.example.com`) must keep its name here too
NAMEISH = NAME_SPEC
NAME_MAX = 253


TLS_TEXT_KEYS = ("not_before", "not_after", "subject_dn", "subject_cn", "issuer_dn", "issuer_cn")
TLS_FLAG_KEYS = ("mismatched", "self_signed")


def _tls_object(raw) -> dict | None:
    """NEXT 353: the certificate fields httpx -tls-grab already wrote, and nothing else of that object: six strings (control
    characters out, length-bounded like a title; rendered escaped) and two flags that are exactly True/False. None when
    nothing usable is there, so a row without it means the scanner was shown no certificate."""
    if not isinstance(raw, dict):
        return None
    out = {k: _text(textscrub.CTRL.sub(" ", raw[k])) for k in TLS_TEXT_KEYS if isinstance(raw.get(k), str) and raw[k]}
    out |= {k: raw[k] for k in TLS_FLAG_KEYS if type(raw.get(k)) is bool}
    return out or None


def parse_httpx(path: Path) -> list[dict]:
    """httpx -json: one row per answered URL, {ip, port: int, scheme, url, status, title,
    webserver, tech}, plus `name` (the hostname, or None) on a row the web stage merged in from a
    name's own httpx call. `failed: true` rows and rows without a usable address or port are dropped;
    title/webserver/tech, absent when the server sends none, are "" / []. Every string is the
    scanned host's own text, so it is length-bounded and only ever rendered escaped. A reader that
    also has to say how much of the file it could NOT use asks `httpx_pairs`, which is this with the
    dropped-row count."""
    return [row for row, _raw in httpx_pairs(path)[0]]


def httpx_pairs(path: Path) -> tuple[list[tuple[dict, dict]], int]:
    """parse_httpx's rows, each with the raw object it came from (the incremental web check
    fingerprints fields parse_httpx does not keep, such as hash.body_sha256), and how many rows
    came to nothing: a row httpx wrote that no consumer of these rows will ever see (a failed
    probe, no usable address, port or scheme) counted together with the lines that were not JSON
    objects at all, because to the run's reader both say the same thing — that web service is not
    in httpx.json, and the next run will meet it as if it were new (audit item 14)."""
    rows, dropped = [], 0
    objs, bad_lines = jsonl(path)
    for obj in objs:
        url = obj.get("url") if isinstance(obj.get("url"), str) else ""
        try:
            parts = urlsplit(url)
        except ValueError:
            dropped += 1
            continue
        host = obj.get("host") if isinstance(obj.get("host"), str) else ""
        ip = host if _ipv4(host) else parts.hostname or ""
        port = _port_number(obj.get("port"))
        scheme = obj.get("scheme") if obj.get("scheme") in ("http", "https") else parts.scheme
        if obj.get("failed") is True or not _ipv4(ip) or port is None \
                or scheme not in ("http", "https"):
            dropped += 1
            continue
        status = obj.get("status_code")
        tech = obj.get("tech") if isinstance(obj.get("tech"), list) else []
        row = {"ip": ip, "port": port, "scheme": scheme, "url": _text(url),
               "status": status if type(status) is int else None,
               "title": _text(obj.get("title")), "webserver": _text(obj.get("webserver")),
               "tech": [_text(t) for t in tech if isinstance(t, str)]}
        if _tls_object(obj.get("tls")):      # NEXT 353: additive; only the certificate fields, bounded
            row["tls"] = _tls_object(obj["tls"])
        if "name" in obj:      # a merged name row keeps the vetted IP as its ip (a device is
            raw_name = obj["name"]    # still a device) and gains the name it served under
            row["name"] = raw_name if isinstance(raw_name, str) \
                and len(raw_name) <= NAME_MAX and NAMEISH.fullmatch(raw_name) else None
        rows.append((row, obj))
    return rows, dropped + bad_lines


# testssl.sh ids we act on. Certificate trust, the grade, DNS CAA, HSTS and header rows are never
# findings here: every internal self-signed device fails them (measured 13 Nov), and cmdline_*
# rows describe the command, not the target.
TESTSSL_LEGACY = ("SSLv2", "SSLv3", "TLS1", "TLS1_1")
TESTSSL_VULNS = {"heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego",
                 "secure_client_renego", "CRIME_TLS", "BREACH", "POODLE_SSL", "SWEET32", "FREAK",
                 "DROWN", "LOGJAM", "BEAST", "RC4", "LUCKY13", "winshock", "opossum"}
TESTSSL_NEVER = ("cert_", "overall_grade", "DNS_CAArecord", "HSTS", "security_headers", "cmdline_")
TESTSSL_ACT_SEVERITIES = ("MEDIUM", "HIGH", "CRITICAL")
_TESTSSL_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# NEXT 396 (pen ruling 396-Q, 2 Dec; research request R19): ids whose testssl.sh severity overstates the risk, capped (only
# ever lowered) with a plain reason; the row keeps testssl's own severity as `tool_severity`. Client-initiated
# renegotiation (CVE-2011-1473): NVD CVSS v2 5.0 MEDIUM.
TESTSSL_SEVERITY_CAP = {"secure_client_renego": "MEDIUM"}
TESTSSL_CAP_WHY = {"secure_client_renego": (
    "a client may start renegotiation, a denial-of-service concern (CVE-2011-1473) disputed by the OpenSSL project, "
    "not a break of the encryption; rated medium here")}


def testssl_capped(row: dict) -> dict:
    """NEXT 396: a vulnerability row of a capped id above its cap, at the cap, with `tool_severity` (testssl's own) and
    `why`; any other row as it is. Also applied to a tls.json an older run wrote (inventory), so it is idempotent."""
    rid, sev = row.get("id"), row.get("severity")
    cap = TESTSSL_SEVERITY_CAP.get(rid) if isinstance(rid, str) else None
    if cap is None or row.get("kind") != "vulnerability" or _TESTSSL_RANK.get(sev, 0) <= _TESTSSL_RANK[cap]:
        return row
    return {**row, "severity": cap, "tool_severity": sev, "why": TESTSSL_CAP_WHY[rid]}


def read_testssl_json(path: Path):
    """A testssl --jsonfile parsed, or None when it cannot be read: missing, torn, or nested past json's recursion limit
    (RecursionError, not ValueError: remote certificate text can reach the file unescaped through testssl's printf %b,
    353-S2 r1). The one loader every testssl JSON reader uses (here and in stages/tls.py); fail closed: unreadable."""
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return None


def parse_testssl(path: Path) -> list[dict]:
    """testssl.sh --jsonfile (a JSON list) -> the rows we act on: a legacy protocol that is
    offered (kind "protocol", any severity), or a known vulnerability at MEDIUM or above (kind
    "vulnerability"). A file that is missing, torn, too deeply nested or not a list is no rows."""
    data = read_testssl_json(path)
    rows = []
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        rid, sev, finding = row.get("id"), row.get("severity"), row.get("finding")
        if not all(isinstance(x, str) for x in (rid, sev, finding)) or rid.startswith(TESTSSL_NEVER):
            continue
        if rid in TESTSSL_LEGACY and finding.startswith("offered"):
            kind = "protocol"
        elif (rid in TESTSSL_VULNS or "cve" in row) and sev in TESTSSL_ACT_SEVERITIES:
            kind = "vulnerability"
        else:
            continue
        cve = row.get("cve")
        rows.append(testssl_capped({"port": _port_number(row.get("port")), "id": rid, "kind": kind,
                                    "severity": sev, "finding": _text(finding),
                                    "cve": cve if isinstance(cve, str) else ""}))
    return rows


# SPEC 353-S2 v2: the certificate testssl --server-defaults read, in parsers._cert's shape, so certs.apply reads it as it reads
# nmap's. Only the server's default certificate: the bare ids, or " <hostCert#1>" when testssl saw several. Closed forms only,
# from testssl.sh 3.2.5: dates "%F %H:%M" in UTC (determine_dates_certificate); key "<RSA|EC|DSA|DH> <n> bits", then " (Odd)"
# past 4096 (RSA, DSA, DH), then one suffix per type (testssl.sh:9466-9510): RSA " (exponent is <n>)", EC " (curve <name>)",
# DH " (<named prime>)", DSA none; "EdDSA Ed25519"/"EdDSA Ed448" (no size). Self-signed when cert_caIssuers is "selfsigned":
# testssl's test is issuer CN == subject CN, or an empty issuer (testssl.sh:10161-10165), no signature check, so weaker than
# nmap's whole-name equality (a private CA whose CN equals the leaf's reads as self-signed; annex information only). Never
# from cert_chain_of_trust, whose "(self signed CA in chain)" is a private root. Anything else reads as not checked.
# No name-mismatch field: an IP target never matches a certificate's names. Never an issue row (parse_testssl skips cert_*).
CERT_FIELDS = ("not_before", "not_after", "key_type", "key_bits", "self_signed")
TESTSSL_CERT_IDS = {"cert_notBefore": "not_before", "cert_notAfter": "not_after", "cert_keySize": "key",
                    "cert_caIssuers": "issuer"}
TESTSSL_HOSTCERT_1 = " <hostCert#1>"
_TESTSSL_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2})")
_TESTSSL_KEY = re.compile(r"(RSA|EC|DSA|DH) (\S+) bits( \(Odd\))?(?: \(([^()]*)\))?")
TESTSSL_KEY_TYPES = {"RSA": "rsa", "EC": "ec", "DSA": "dsa", "DH": "dh"}
TESTSSL_KEY_ODD = frozenset({"RSA", "DSA", "DH"})      # testssl's " (Odd)" branch (> 4096 bits); EC past 533 is another form
# the one suffix each type may carry, closed: an RSA exponent in decimal (openssl prints a huge one in hex: not read), an EC
# curve name (openssl's ASN1 OID or NIST CURVE word), a DH prime's name exactly as testssl 3.2.5's etc/common-primes.txt
# gives it (the 36 names of its 101 primes); DSA none
TESTSSL_KEY_SUFFIX = {"RSA": re.compile(r"exponent is [0-9]{1,20}"), "EC": re.compile(r"curve [A-Za-z0-9_.-]{1,40}")}
TESTSSL_DH_PRIMES = frozenset({
    "HAProxy",
    "IronPort SMTPD builtin",
    "LibTomCrypt",
    "mod_ssl 2.0.x/512-bit MODP group with safe prime modulus",
    "mod_ssl 2.2.x/1024-bit MODP group with safe prime modulus",
    "mod_ssl 2.2.x/512-bit MODP group with safe prime modulus",
    "nginx/1024-bit MODP group with safe prime modulus",
    "openssl/1024-bit MODP group with safe prime modulus",
    "openssl/2048-bit MODP group with safe prime modulus",
    "openssl/4096-bit MODP group with safe prime modulus",
    "openssl/512-bit MODP group with safe prime modulus",
    "Postfix",
    "ProFTPD",
    "RFC2409/Oakley Group 1",
    "RFC2409/Oakley Group 2",
    "RFC3526/Oakley Group 14",
    "RFC3526/Oakley Group 15",
    "RFC3526/Oakley Group 16",
    "RFC3526/Oakley Group 17",
    "RFC3526/Oakley Group 18",
    "RFC3526/Oakley Group 5",
    "RFC5114/1024-bit DSA group with 160-bit prime order subgroup",
    "RFC5114/2048-bit DSA group with 224-bit prime order subgroup",
    "RFC5114/2048-bit DSA group with 256-bit prime order subgroup",
    "RFC7919/ffdhe2048",
    "RFC7919/ffdhe3072",
    "RFC7919/ffdhe4096",
    "RFC7919/ffdhe6144",
    "RFC7919/ffdhe8192",
    "SKIP",
    "Socat",
    "sun.security.provider/1024-bit DSA group with 160-bit prime order subgroup",
    "sun.security.provider/512-bit DSA group with 160-bit prime order subgroup",
    "sun.security.provider/768-bit DSA group with 160-bit prime order subgroup",
    "weakdh.org/1024-bit MODP group with non-safe prime modulus",
    "weakdh.org/1024-bit MODP group with safe prime modulus",
})
# testssl writes "EdDSA Ed25519" (cert_key_algo is set to "Ed25519"); the spec wrote "ED25519": both, exactly
TESTSSL_EDDSA = {"EdDSA Ed25519": "ed25519", "EdDSA Ed448": "ed448", "EdDSA ED25519": "ed25519", "EdDSA ED448": "ed448"}


def _bits(raw: str) -> int | None:
    return int(raw) if _CERT_BITS.fullmatch(raw) and int(raw) <= 65536 else None


def _testssl_date(value: str | None) -> str | None:
    m = _TESTSSL_DATE.fullmatch(value) if isinstance(value, str) else None
    return _cert_date(f"{m.group(1)}T{m.group(2)}:00Z") if m else None


def _key_suffix_ok(algo: str, suffix: str) -> bool:
    if algo == "DH":
        return suffix in TESTSSL_DH_PRIMES
    rx = TESTSSL_KEY_SUFFIX.get(algo)
    return rx is not None and rx.fullmatch(suffix) is not None


def _testssl_key(value: str | None) -> tuple[str, int | None]:
    """(key type, bits) from cert_keySize's finding; ("", None) for any form but the closed ones above."""
    if isinstance(value, str) and value in TESTSSL_EDDSA:
        return TESTSSL_EDDSA[value], None
    m = _TESTSSL_KEY.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return "", None
    algo, odd, suffix = m.group(1), m.group(3), m.group(4)
    if odd and algo not in TESTSSL_KEY_ODD:
        return "", None
    if suffix is not None and not _key_suffix_ok(algo, suffix):
        return "", None
    return TESTSSL_KEY_TYPES[algo], _bits(m.group(2))


def _testssl_cert_values(data: list) -> dict[str, str | None]:
    """{field: its one finding} for hostCert#1's rows; a field given twice with two values (or a non-string) is None."""
    seen: dict[str, list] = {}
    for row in data:
        rid = row.get("id") if isinstance(row, dict) else None
        if not isinstance(rid, str):
            continue
        field = TESTSSL_CERT_IDS.get(rid.removesuffix(TESTSSL_HOSTCERT_1))
        if field is not None:
            finding = row.get("finding")
            seen.setdefault(field, []).append(finding if isinstance(finding, str) else None)
    return {f: v[0] if len(set(v)) == 1 else None for f, v in seen.items()}


def parse_testssl_cert(path: Path) -> dict | None:
    """testssl.sh --jsonfile -> the default certificate as parsers._cert's dict, or None when the file holds no certificate
    row (missing, torn, too deeply nested, not a list, or no --server-defaults on that call)."""
    data = read_testssl_json(path)
    values = _testssl_cert_values(data) if isinstance(data, list) else {}
    if not values:
        return None
    key_type, key_bits = _testssl_key(values.get("key"))
    return {"not_before": _testssl_date(values.get("not_before")), "not_after": _testssl_date(values.get("not_after")),
            "key_type": key_type, "key_bits": key_bits, "self_signed": values.get("issuer") == "selfsigned"}


def clean_cert(c) -> dict | None:
    """A cert object read back from a file (tls.json "certs"), re-checked: exactly parsers._cert's five keys, else None;
    each value bounded as _cert bounds it, anything else read as not checked (None, "" or False), never kept raw."""
    if not isinstance(c, dict) or set(c) != set(CERT_FIELDS):
        return None
    ktype, bits = c["key_type"], c["key_bits"]
    return {"not_before": _cert_date(c["not_before"]), "not_after": _cert_date(c["not_after"]),
            "key_type": ktype if isinstance(ktype, str) and ktype in CERT_KEY_TYPES else "",
            "key_bits": bits if type(bits) is int and 0 < bits <= 65536 else None,
            "self_signed": c["self_signed"] is True}


SSH_ALGORITHM_KINDS = ("kex", "key", "enc", "mac")
# NEXT 401: the host-key fingerprints ssh-audit -j already prints (public hashes of the server's public keys, no new probe):
# the SHA256 ones only, as "<key type> SHA256:<base64>", bounded; samehost reads them to see one machine on two addresses
SSH_FINGERPRINTS_MAX = 16
_SSH_HASH = re.compile(r"[A-Za-z0-9+/]{43}=?")
_SSH_KEYTYPE = re.compile(r"[a-z0-9][a-z0-9@.-]{0,63}")


def _ssh_fingerprints(items) -> list[str]:
    out = set()
    for f in items if isinstance(items, list) else []:
        if (isinstance(f, dict) and f.get("hash_alg") == "SHA256" and isinstance(f.get("hash"), str)
                and isinstance(f.get("hostkey"), str) and _SSH_HASH.fullmatch(f["hash"])
                and _SSH_KEYTYPE.fullmatch(f["hostkey"])):
            out.add(f"{f['hostkey']} SHA256:{f['hash']}")
    return sorted(out)[:SSH_FINGERPRINTS_MAX]


def parse_ssh_audit(text: str) -> dict | None:
    """ssh-audit -j -> {software, fail: [algorithm names with a fail note], warn: how many
    algorithms carry a warn note, cves: [ids], fingerprints: [SHA256 host-key fingerprints] (NEXT 401)}, from the last line that parses as a JSON object
    (stderr noise can precede it); None when there is no report at all."""
    obj = None
    for line in reversed(text.splitlines()):
        try:
            candidate = json.loads(line)
        except ValueError:
            continue
        if isinstance(candidate, dict):
            obj = candidate
            break
    if obj is None:
        return None
    fail, warn = [], 0
    for kind in SSH_ALGORITHM_KINDS:
        for alg in obj.get(kind) or []:
            if not isinstance(alg, dict) or not isinstance(alg.get("algorithm"), str):
                continue
            notes = alg.get("notes") if isinstance(alg.get("notes"), dict) else {}
            if notes.get("fail") and alg["algorithm"] not in fail:
                fail.append(_text(alg["algorithm"]))
            warn += bool(notes.get("warn"))
    banner = obj.get("banner") if isinstance(obj.get("banner"), dict) else {}
    cves = [c.get("name") if isinstance(c, dict) else c for c in obj.get("cves") or []]
    return {"software": _text(banner.get("software")) or _text(banner.get("raw")),
            "fail": fail, "warn": warn,
            "cves": [_text(c) for c in cves if isinstance(c, str) and c],
            "fingerprints": _ssh_fingerprints(obj.get("fingerprints"))}
