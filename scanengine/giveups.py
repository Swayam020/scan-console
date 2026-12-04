"""GIVEUP-1: what the scan tools say when they stop testing something on their own (spec §2).

Pure: reads text the guard already wrote, starts nothing. Each regex records the tool version it
was taken from (REGEX_VERSIONS); a run that used another version of the tool is "not checked for
this version", never a count of zero. A line that names no target of the stage is `unattributed`,
never assigned to one.
"""
import re
from urllib.parse import urlsplit

# the tool versions each pattern below was checked against (the binary's own strings, 25 Nov): a LIST per
# tool. A version is added only after its binary is checked for the exact string (nmap 7.92 checked by the laptop, 25 Nov)
REGEX_VERSIONS = {"nuclei": ("3.11.1",), "nmap": ("7.92", "7.993")}

# EVERY pattern is anchored to the start of a line (re.M): nmap's VERSION column and a web page's title carry
# text a scanned device sent, and a device must not be able to hide a give-up (a fake banner) or invent one
# (a fake warning). `Skipped <host>:<port> from target list as found unresponsive <n> times` and the
# "permanently" variant: the text after the first token repeats address= and URLs, so only that token counts.
# "from target list" is required: the binary also prints "Skipped %s from parameter ... uninteresting".
NUCLEI_GIVEUP = re.compile(
    r"^(?:\[\w+\]\s+)?Skipped\s+(\S+)\s+from target list as found unresponsive\s*(?:(\d+)\s+times|(permanently))?",
    re.M)
NMAP_ADDRESS = re.compile(
    r"^Warning:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+giving up on port because retransmission cap hit\s*\((\d+)\)", re.M)
NMAP_BANNER = re.compile(r"^Starting Nmap\b", re.M)


def _host_port(token: str) -> tuple[str, int] | None:
    try:            # NEXT 440 critical r1 NIT-1: an unbalanced "[" in the token is no host:port, never an error
        parts = urlsplit(token if "://" in token else f"//{token}")
        port = parts.port
    except ValueError:
        return None
    return (parts.hostname, port) if parts.hostname and port is not None else None


def parse_nuclei_rows(text: str) -> list[tuple[str, int, int | str | None]]:
    """(ip, port, times) for every web service nuclei says it stopped testing, in log order; `times` is
    the error count, "permanent" for the one-permanent-error variant, None when the line has neither."""
    out = []
    for m in NUCLEI_GIVEUP.finditer(text):
        try:        # NEXT 440 critical r1 NIT-1: a count past int's digit limit is no count, never an error
            times = int(m.group(2)) if m.group(2) else "permanent" if m.group(3) else None
        except ValueError:
            times = None
        hp = _host_port(m.group(1))
        # a token with no port, or one that does not parse, is kept with port None: it can name no
        # target, so the stage counts it as unattributed and never drops it silently
        out.append((*hp, times) if hp else (m.group(1), None, times))
    return out


def parse_nuclei(text: str) -> list[tuple[str, int]]:
    """(ip, port) of every web service nuclei says it stopped testing, in log order."""
    return [(ip, port) for ip, port, _ in parse_nuclei_rows(text)]


def parse_nmap_rows(text: str) -> list[tuple[str, int]]:
    """(ip, retransmission cap) for every address nmap says it stopped retrying probes to."""
    return [(m.group(1), int(m.group(2))) for m in NMAP_ADDRESS.finditer(text)]


def parse_nmap(text: str) -> list[str]:
    """The addresses nmap says it stopped retrying probes to, in log order."""
    return [ip for ip, _ in parse_nmap_rows(text)]


def last_attempt(text: str) -> str:
    """An nmap log a retry appended to holds one `Starting Nmap` banner line per attempt; only the last
    attempt's lines count (a give-up in a failed first try that the retry then got past is no gap).
    No banner line: the whole text. Only a banner at the start of a line counts (M1)."""
    last = None
    for last in NMAP_BANNER.finditer(text):
        pass
    return text[last.start():] if last else text


def attribute(found: list, targets: set) -> tuple[list, int]:
    """(found rows that are targets of the stage, each once; how many found rows were not)."""
    rows, seen, unattributed = [], set(), 0
    for item in found:
        if item in targets:
            if item not in seen:
                seen.add(item)
                rows.append(item)
        else:
            unattributed += 1
    return rows, unattributed


def version_check(tool: str, recorded: str | None) -> str | None:
    """None when the run's recorded tool version is the one the regex was taken from, else the
    words the counts and the report carry instead of a number."""
    if recorded in REGEX_VERSIONS[tool]:
        return None
    return f"not checked for this version ({tool} {recorded or 'unknown'})"


# the stage's logs (spec §2 table), relative to the run folder: file names and one-level globs
_STAGE_LOGS = {
    "web": ("nuclei", ("web-pass-*.log", "nuclei/*.log")),
    "ports": ("nmap", ("ports.log", "ports-fragile.log", "ports/*.log", "ports-extra*.log")),
    "versions": ("nmap", ("versions.log", "versions/*.log")),
}


def _json(path) -> object:
    import json
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _url_targets(table) -> set:
    out = set()
    for url in table if isinstance(table, dict) else ():
        parts = urlsplit(url)
        try:
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except ValueError:
            continue
        if parts.hostname and port:
            out.add((parts.hostname, port))
    return out


def _web_targets(run_dir) -> set | None:
    """(host, port) of the web services this run's nuclei could have been given: web-services.json (plain and
    name URLs; written only when httpx ran) or, in a nuclei-only run, the candidate ports of ports.json (every
    URL nuclei got came from one). None = no readable list: the caller says "not checked", never 0."""
    table = _json(run_dir / "web-services.json")
    if isinstance(table, dict):
        return _url_targets(table)
    ports = _json(run_dir / "ports.json")
    if isinstance(ports, dict):
        return {(ip, p["port"]) for ip, ps in ports.items() if isinstance(ps, list)
                for p in ps if isinstance(p, dict) and type(p.get("port")) is int}
    return None


def _host_ips(run_dir, name: str) -> set | None:
    data = _json(run_dir / name)
    if name == "hosts.json":
        return {h["ip"] for h in data if isinstance(h, dict) and isinstance(h.get("ip"), str)} \
            if isinstance(data, list) else None
    return set(data) if isinstance(data, dict) else None


_PLAIN_LOG = re.compile(r"^web-pass-[ab](?:-(?P<name>.+))?\.log$")
_DEVICE_LOG = re.compile(r"^nuclei/(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:-(?P<name>.+))?-[ab]\.log$")


def _log_scope(run_dir, path) -> tuple[str | None, str | None]:
    """(address, site name) a nuclei log belongs to, from its file name: web-pass-[ab].log = every plain
    address in one call; web-pass-[ab]-<name>.log = that name's call; nuclei/<ip>[-<name>]-[ab].log = one device
    (and name). A name job passes `-u <ip url>` + `-H Host: name`, so the Skipped token is the ADDRESS even
    though the service is keyed by the name's URL: the log name is what ties them."""
    rel = path.relative_to(run_dir).as_posix()
    m = _PLAIN_LOG.match(rel)
    if m:
        return None, m.group("name")
    m = _DEVICE_LOG.match(rel)
    return (m.group("ip"), m.group("name")) if m else (None, None)


def _budget_rows(stopped, targets: set) -> list[tuple[tuple, dict]]:
    """NEXT 440: ((key host, port), gave_up_hosts row) for every service the web stage's give-up budget struck from a later
    call (its `give_up_stopped` rows, each with the service URLs it struck): those services were not fully tested either.
    Only a service of this run's own web targets counts; an odd row or URL gives nothing."""
    out = []
    for row in stopped if isinstance(stopped, list) else ():
        if not (isinstance(row, dict) and isinstance(row.get("ip"), str) and type(row.get("port")) is int
                and isinstance(row.get("skipped"), list)):
            continue
        after = row.get("after") if isinstance(row.get("after"), str) else None
        for url in row["skipped"]:
            if not isinstance(url, str):
                continue
            try:                                # 440 r0 NIT-2: an odd URL gives nothing, never an error
                key = (urlsplit(url).hostname, _url_port(url))
            except ValueError:
                continue
            if key not in targets or key[1] != row["port"]:
                continue
            out.append((key, {"ip": row["ip"], "port": row["port"], "tool": "nuclei"}
                        | ({"name": key[0]} if key[0] != row["ip"] else {})
                        | ({"skipped_after": after} if after else {})))
    return out


def _stage_counts(run_dir, stage: str, tools: dict | None, stopped=None) -> dict | None:
    """The stage's give-up counts, read from its logs after it ended; None when none of its logs is
    there (the tool did not run: no claim either way). `tools` is run.json's `tools` (name ->
    {"version": ...}). A tool version other than the regexes' gives `give_up_check` and no number.
    `gave_up` is the number of services (web) or devices (ports, versions), 0 when the check ran and
    found none; `gave_up_hosts` the rows (hidden count); `unattributed` only when non-zero.
    NEXT 512: a ports-stage cap-1 row is a filtered answer, not a give-up: it goes to
    `not_rechecked` / `not_rechecked_hosts` and is left out of `gave_up`."""
    tool, patterns = _STAGE_LOGS[stage]
    logs = sorted({p for pat in patterns for p in run_dir.glob(pat) if p.is_file()})
    carried = _carried_counts(run_dir) if stage == "web" else None
    if not logs:
        # the tool did not run: no claim either way; carried gaps still stand
        return carried[0] | {"gave_up_hosts": carried[1]} if carried else None
    recorded = ((tools or {}).get(tool) or {}).get("version")
    said = version_check(tool, recorded)
    not_checked: list[dict] = []          # NEXT 512: web rows are always give-ups
    if said:
        return {"give_up_check": said} | (carried[0] | {"gave_up_hosts": carried[1]} if carried else {})
    carried_rows = carried[1] if carried else []
    texts = [p.read_text(encoding="utf-8", errors="replace") for p in logs]
    if tool == "nuclei":
        services = _services(run_dir)
        if services:
            targets = {(urlsplit(u).hostname, _url_port(u)) for u in services} - {(None, None)}
        else:
            targets = _web_targets(run_dir)
        if targets is None:
            return {"give_up_check": "not checked: no readable list of the web targets"} \
                | ({"gave_up_hosts": carried_rows} if carried_rows else {}) | (carried[0] if carried else {})
        found = []        # (key host, port, address, name, times): key host is the NAME for a name job
        for path, text in zip(logs, texts):
            _, name = _log_scope(run_dir, path)
            for host, port, n in parse_nuclei_rows(text):
                found.append((name or host, port, host, name, n))
        rows, unattributed = attribute([(k, port) for k, port, *_ in found], targets)
        first = {}
        for k, port, host, name, n in found:
            first.setdefault((k, port), (host, name, n))
        hosts = []
        for k, port in rows:
            host, name, n = first[(k, port)]
            hosts.append({"ip": host, "port": port, "tool": tool}
                         | ({"name": name} if name else {}) | ({"times": n} if n is not None else {}))
        for key, row in _budget_rows(stopped, targets):     # NEXT 440: struck from a later call: a gap, never "tested"
            if key not in rows:
                rows.append(key)
                hosts.append(row)
        _record_scanned(run_dir, set(rows), logs, run_dir)
    else:
        # ports: the stage's INPUT (hosts.json, always there); versions: ports.json (its input)
        known = _host_ips(run_dir, "hosts.json" if stage == "ports" else "ports.json")
        if known is None:
            return {"give_up_check": "not checked: no readable list of the scanned devices"}
        found = [row for t in texts for row in parse_nmap_rows(last_attempt(t))]
        rows, unattributed = attribute([ip for ip, _ in found], known)
        caps = {}
        for ip, cap in found:
            # NEXT 512: the highest cap for the address: one cap-2 line makes it a give-up even if
            # another line (or an earlier attempt) reported cap 1.
            caps[ip] = max(caps.get(ip, 0), cap)
        hosts, not_checked = _nmap_rows(rows, caps, tool, cap1_is_filtered=stage == "ports")
    counts = {"gave_up": len(rows) - len(not_checked), "gave_up_hosts": hosts}
    if not_checked:
        # NEXT 512: a cap-1 hit in the ports stage (--max-retries 1) is a filtered answer, not a
        # failed check: it is not in gave_up / gave_up_hosts but listed apart, so the report says
        # "did not re-check ... (filtered)" instead of "stopped retrying ... may be missing".
        counts["not_rechecked"] = len(not_checked)
        counts["not_rechecked_hosts"] = not_checked
    if unattributed:
        counts["unattributed"] = unattributed
    if tool == "nuclei":
        c = _carried_counts(run_dir)        # after _record_scanned, so the scanned answers are in
        if c:
            counts |= c[0]
            counts["gave_up_hosts"] = hosts + c[1]
            if not_checked:
                counts["not_rechecked_hosts"] = not_checked
    return counts


def _nmap_rows(rows: list[str], caps: dict, tool: str,
               cap1_is_filtered: bool = False) -> tuple[list[dict], list[dict]]:
    """(gave_up_hosts, not_rechecked_hosts) for the found addresses. NEXT 512: in the ports stage
    (which runs nmap with --max-retries 1) a retransmission cap of 1 is nmap's normal "this port is
    filtered" answer, not a give-up: the device was re-checked. cap > 1 (or a cap-1 row for a
    device that also hit a higher cap) stays a give-up. The versions stage passes nmap no
    --max-retries (its default is 10), so there a cap of 1 stays a give-up as before."""
    hosts = [{"ip": ip, "tool": tool, "cap": caps[ip]} for ip in rows]
    if not cap1_is_filtered:
        return hosts, []
    strong = {ip for ip in rows if caps.get(ip, 1) > 1}
    hosts = [{"ip": ip, "tool": tool, "cap": caps[ip]} for ip in rows if ip in strong]
    not_checked = [{"ip": ip, "tool": tool, "cap": caps[ip], "reason": "filtered"}
                   for ip in rows if ip not in strong]
    return hosts, not_checked


def _services(run_dir) -> dict:
    table = _json(run_dir / "web-services.json")
    return {u: r for u, r in table.items() if isinstance(r, dict)} if isinstance(table, dict) else {}


def _url_port(url: str) -> int | None:
    parts = urlsplit(url)
    try:
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


def _record_scanned(run_dir, gave_up: set, logs, base) -> None:
    """Fill `gave_up` in this run's web-services.json for the services this run scanned (carried_from null;
    a carried service keeps the value service_records copied from its baseline). True: nuclei said it gave
    up on it. False: a log of the call that covered it exists and says nothing. None (not known): no log
    ties to it (a name or device whose call left none), never False.
    NEXT 476: a B3 shared copy (the web stage records its representative as `shared_from`) had no call of
    its own. It is True when its own (host, port) is in the give-up set (another call gave up on its
    socket), else its representative's answer from this pass, True or False; it stays None when the
    representative got no answer here (no record, a carried one, a key that does not parse) or its own
    URL does not parse. A copy is never False without its representative's False from this pass."""
    table = _json(run_dir / "web-services.json")
    if not isinstance(table, dict):
        return
    import json
    scopes = [_log_scope(base, p) for p in logs]
    plain_all = any(ip is None and name is None for ip, name in scopes)
    names = {name for _, name in scopes if name}
    addresses = {ip for ip, name in scopes if ip and not name}
    changed = False
    answers = {}                          # url -> this pass's answer for a URL that had a call of its own
    copies = []
    for url, rec in table.items():
        if not isinstance(rec, dict) or rec.get("carried_from") is not None:
            continue
        if "shared_from" in rec:          # a copy has no call of its own: fill it after the representatives
            copies.append((url, rec))
            continue
        host, port = urlsplit(url).hostname, _url_port(url)
        if host is None or port is None:
            continue
        is_ip = re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) is not None
        covered = (plain_all or host in addresses) if is_ip else host in names
        rec["gave_up"] = answers[url] = True if (host, port) in gave_up else (False if covered else None)
        changed = True
    for url, rec in copies:
        host, port = urlsplit(url).hostname, _url_port(url)
        rep = rec.get("shared_from")
        value = answers.get(rep) if isinstance(rep, str) else None
        if host is None or port is None:
            rec["gave_up"] = None          # its own socket cannot be checked: no claim
        elif (host, port) in gave_up:
            rec["gave_up"] = True          # another call gave up on the copy's own socket
        else:
            rec["gave_up"] = value if isinstance(value, bool) else None
        changed = True
    if changed:
        _write_atomic(run_dir / "web-services.json", json.dumps(table, indent=1))


def _carried_counts(run_dir) -> tuple[dict, list] | None:
    """(counts, gave_up_hosts rows) for the carried services: the gap the baseline recorded, or not
    known where it did not. None when the run carried nothing."""
    carried = {u: r for u, r in _services(run_dir).items() if r.get("carried_from")}
    if not carried:
        return None
    rows, unknown = [], 0
    for url, rec in sorted(carried.items()):
        if rec.get("gave_up") is True:
            parts = urlsplit(url)
            try:
                port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            except ValueError:
                continue
            rows.append({"ip": parts.hostname, "port": port, "tool": "nuclei",
                         "carried_from": rec["carried_from"]})
        elif rec.get("gave_up") is None:
            unknown += 1
    return {"gave_up_carried": len(rows), "gave_up_unknown_carried": unknown}, rows


def stage_counts(run_dir, stage: str, tools: dict | None, stopped=None) -> dict | None:
    """The stage's give-up counts (see _stage_counts). The web stage also says httpx's give-ups are
    not visible: under our flags it never printed its skip line, with or without -silent (the
    25 Nov loopback check, plan Task 0), so the report must not read "none" for them. `stopped`: the web stage's own
    give_up_stopped rows (NEXT 440), whose struck services count as given up too."""
    counts = _stage_counts(run_dir, stage, tools, stopped if stage == "web" else None)
    # only when httpx got as far as nuclei (its services file or a pass log): a failed httpx stays without counts
    got_to_nuclei = counts is not None or (run_dir / "web-services.json").exists()
    if stage == "web" and got_to_nuclei and any(run_dir.glob("httpx*.log")):
        counts = (counts or {}) | {"httpx_give_ups": "not visible"}
    return counts


def _write_atomic(path, text: str) -> None:
    """tmp + fsync + os.replace beside the file; the original is left intact on any error (the next run's
    carry baseline reads this file), and no tmp is left behind. Never raises: a failed write only leaves
    the services' `gave_up` as they were (not known)."""
    import os
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
