"""web: httpx confirms which candidate URLs really serve HTTP(S), then two nuclei passes run on
those alone (the guard enforces tags, rate and no callbacks).

Pass A is the versioned A-recommended generic exposures/misconfig set plus the AI-service
checks (scanengine.nuclei_pass_a.PASS_A_AI, which is what the AI ports AI1/AI2 are looked for with) and the
monitoring-API checks (PASS_A_MONITORING; NEXT 346/416) and the Kubernetes API version check (PASS_A_PLATFORM;
NEXT 564b): all run on every confirmed service, any port,
with -stats so the
up-front estimate (total_requests and requests/service) comes from this pass. Pass B is
the templates for the tech httpx saw (scanengine.nuclei_pass_b, rule B-tech/v3, no -as but for PASSB-3): a call
whose URLs' tech gives no template (mapped, or its own name as a tag) gets no Pass B call; its estimate is recorded as not available,
and services whose tech gives no path are counted, as are the unmapped names. Both passes use the same
guard-injected rate limits. Findings are merged into nuclei.jsonl.

Incremental (speed option A, scanengine.webcarry): on a repeat same-profile, same-range run, a
confirmed service whose httpx fingerprint (body SHA-256 included) equals the previous run's and
whose last full check is at most 7 days old is left out of BOTH passes, and the previous run's
findings on it are copied into nuclei-carried.jsonl tagged carried_from/checked_in, then merged.
`scan run --full-web` (ctx.full_web) scans every service. A first run, a new network, a run without
httpx or any doubt about the baseline scans everything, as before. web-services.json records each
service's fingerprint and last full check for the next run, plus `shared_from` on a B3 shared copy
(its representative's URL); the giveups pass then fills each service's `gave_up`, and a copy takes
its own socket's give-up, else its representative's answer from that pass (NEXT 476).

Candidates come from versions.json when the versions stage ran (service names and ssl-cert tell
http from https), else from ports.json by port number, so the quick profile (no versions stage)
still gets httpx. Without httpx, nuclei runs on the candidates as in M1. Fragile hosts get no
web probe of any kind.

NEXT 345 (spec 345 v2): httpx also asks, in a call of its own after today's (`probe_only`, httpx-probe.json under
PROBE_TIMEOUT; cut into more calls, httpx-probe-2.json ..., only past PROBE_ARGV_BYTES of -u arguments), every open,
confirmed tcp port of a host -sV answered for that today's rule did not pick, nmap did not identify as a listed
non-web protocol (NON_WEB_SERVICES with a product), and no never-read list names (NO_HTTP_PORTS, NEVER_SERVICES);
a host with an unconfirmed port, or reached only through a name, gets none. An answer is matched by (address, port),
so nuclei gets the scheme httpx answered on, and its row joins httpx.json for every later reader. That call timing
out or exiting non-zero never fails the stage: the counts say so and today's answers stand.
Without httpx the probe-only URLs are dropped, never handed to nuclei.

A run that named hosts (its scope carries the addresses those names resolved to) probes each of
them as the NAME, pinned to the address it resolved to: one httpx call and one pair of nuclei calls
per name, each carrying its own `-H "Host: NAME" -sni NAME`, because the guard lets one call name
one host. Such an address gets no bare-address probe at all — a request naming no host reaches the
CDN's default page, not this service — while an address the site owns outright keeps today's
bare-address probe beside its name's. Every call writes its own file, and `_merge_httpx` plus
`_rename_lines` give the run back its one httpx.json and nuclei.jsonl, with a name service under
its name url and the vetted address as its ip.

With more than one nuclei slot (scan-speed spec 6.5, the `scale` preset) every nuclei call is one
device: per IP, its plain call over its own URLs and one call per (name, that IP), files under
nuclei/. A device's calls run one after another in one pool task and the devices run side by side,
as many as the slots; a device whose call timed out is named and the others go on. With one slot
(`today`) the stage makes exactly the calls above, in the same order.

NEXT 440 (440-DESIGN-3D): the give-up budget. nuclei stops testing an (address, port) inside one call after too many
errors there and says so in that call's own log (giveups.NUCLEI_GIVEUP). After each call returns, the stage reads that
call's own log; every socket it gave up on that the call itself asked is struck from every LATER call of this pass
(Pass B, the name calls pinned to the same address and port), and a call left with no -u is not made. It only narrows:
a later argv is the planned one minus some `-u` pairs. Applied only under a nuclei version the give-up regex was taken
from (giveups.REGEX_VERSIONS); any other version makes the calls exactly as before. Recorded in the web counts:
give_up_budget, give_up_stopped (one row per socket, with the call it stopped in), give_up_skipped_calls/_urls.
"""
import contextlib
import ipaddress
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import json

from scanengine import giveups, webcarry, webgroup
from scanengine.estimate import PROBE_BILL_MAX_S, estimate as stage_estimate
from scanengine.grammar import NUCLEI_RAW_KEYS
from scanengine.guard import QuietRefused, Stopped
from scanengine.intensity import slots_of

from scanengine.nuclei_pass_a import (
    PASS_A_DETECT,
    PASS_A_RULE,
    first_nuclei_stats,
    list_pass_a,
    parse_services_without_tags,
    pass_a_template_paths,
    requests_per_service,
)
from scanengine.nuclei_pass_b import (
    PASS_B_AS_RULE,
    PASS_B_FALLBACK_RULE,
    PASS_B_RULE,
    PASS_B_TAG_MAX,
    PASS_B_TAGS_FILE,
    PassB,
    load_tag_map,
    select_pass_b,
    tag_index,
    tag_map_sha256,
    unmapped_names,
)
from scanengine.parsers import httpx_pairs, jsonl, nuclei_line_ip, nuclei_lines
from scanengine.run import private_mkdir
from scanengine.scope import ip_key
from scanengine.stages import (QUIET, RECALL_FLOOR, StageContext, StageResult, confirmed_only,
                              no_time_rows, note_not_checked, quiet_snapshot, recall_items,
                              recall_left, recall_timeout, second_refusal_rows, timeout_reason,
                              unusable_reason, usable, without_quiet)

# 11434 Ollama, 7860 Gradio/Langflow, 8188 ComfyUI, 6274 MCP Inspector, 6333 Qdrant: the AI
# services AI1 scans for by name, so a port number alone is enough to try HTTP on them (AI2).
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 11434, 7860, 8188, 6274, 6333}
TLS_FIRST_PORTS = {443, 8443}          # by number alone: try https, then plain http
HTTPX_FLAGS = ("-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code", "-tls-grab",
               "-web-server", "-irh", "-hash", "sha256")
HTTPX_JSON, HTTPX_LOG = "httpx.json", "httpx.log"
PASS_A_JSONL, PASS_B_JSONL = "nuclei-pass-a.jsonl", "nuclei-pass-b.jsonl"
SHARED_JSONL = "nuclei-shared.jsonl"   # B3: a scanned page's lines, copied to the URLs sharing it
PASS_A_LOG, PASS_B_LOG = "web-pass-a.log", "web-pass-b.log"
MERGED_JSONL = "nuclei.jsonl"
# what each tool may take before this stage gives up on it (audit 8): httpx answers every candidate
# in minutes, a nuclei pass over a whole range is the slow half of the run, and neither may sit on
# the pipeline forever. The guard kills the whole group past the ceiling.
HTTPX_TIMEOUT = 30 * 60
NUCLEI_TIMEOUT = 120 * 60
# NEXT 345: the probe-only call's own ceiling (spec 345 rule 4, PEN: Q 20 min DEFAULT, P11 measures) and its files
PROBE_TIMEOUT = PROBE_BILL_MAX_S      # 20 min; the estimate owns the number (it may not import this module)
PROBE_JSON, PROBE_LOG = "httpx-probe.json", "httpx-probe.log"
# 345 r1 (safety minor 1): httpx takes its targets as -u arguments only (the grammar has no list file), so the probe
# list is cut into calls whose -u argv stays under this many bytes: Linux's ARG_MAX (2 MiB on a default 8 MiB stack)
# also holds the environment and the guard's flags. ~12,000 URLs a call; an all-ports host needs six calls.
PROBE_ARGV_BYTES = 512 * 1024
# NEXT 345 (review MF-1): the ports a probe-only URL never asks. A frozen copy, because this module may not import the
# tiers module (tests/test_next343_tiers.py pins who may): its FIXED_NEVER_PORTS and OT_MEDICAL_PORTS, 5357 (today's own
# skip) and every port of the built-in printer, camera, OT/ICS and medical port signatures of config/rules.yml (37777).
# tests/test_stages.py pins it as a superset of those, so a port added there and not here goes red.
NO_HTTP_PORTS = frozenset({9100, 9101, 9102, 9103, 515, 631, 21, 23, 69, 161, 162, 554, 5060, 8291, 4786,
                           502, 102, 44818, 20000, 2404, 1911, 4911, 9600, 789, 18245, 18246, 4840, 1962, 2455, 1217,
                           20547, 5094, 5006, 5007, 104, 2575, 11112, 2761, 2762,
                           5357, 37777})
# the tiers module's never-read service names, copied the same way (pinned equal): on any row of the host, any proto
NEVER_SERVICES = frozenset({"jetdirect", "ipp", "printer", "pdl-datastream"})
# NEXT 345 (review MF-6): protocols nmap identified by a probe match; such a row WITH a product is not asked (spec 2g).
# An empty product (a table name such as cslistener, or "unknown") or a name off this list is asked.
NON_WEB_SERVICES = frozenset({"ssh", "microsoft-ds", "netbios-ssn", "msrpc", "ms-wbt-server", "mysql", "postgresql",
                              "ms-sql-s", "oracle-tns", "ldap", "kerberos-sec", "domain", "smtp", "imap", "pop3", "ftp",
                              "telnet", "vnc", "rdp", "redis", "mongodb", "amqp", "mqtt", "sip", "snmp", "ntp",
                              "rpcbind", "nfs", "x11"})
# a pass is now several calls (one per name), so the merged file and the Pass B tag count are read
# over every call's own file, in sorted order
PASS_A_GLOB, PASS_B_GLOB = "nuclei-pass-a*.jsonl", "nuclei-pass-b*.jsonl"
PASS_B_LOG_GLOB = "web-pass-b*.log"
# with more than one nuclei slot every call is one device (scan-speed spec 6.5): its files and logs
# are nuclei/<ip>-a.jsonl, nuclei/<ip>-<name>-a.jsonl (and -b, and .log), read by these globs too
DEVICE_DIR = "nuclei"
DEVICE_A_GLOB, DEVICE_B_GLOB = f"{DEVICE_DIR}/*-a.jsonl", f"{DEVICE_DIR}/*-b.jsonl"
DEVICE_B_LOG_GLOB = f"{DEVICE_DIR}/*-b.log"


def _candidates(versions: dict | None, ports: dict) -> list[tuple[str, str]]:
    """The candidate URLs with the address each was built from, in web_urls/port_urls order:
    a name's address has to be findable again in the table to know which of its ports to probe."""
    out: list[tuple[str, str]] = []
    if versions is not None:
        for ip in sorted(versions, key=ip_key):
            for p in versions[ip]["ports"]:
                svc, scripts = p["service"], p["scripts"]
                if p["port"] == 5357 or not ("http" in svc or "http-title" in scripts or p["port"] in WEB_PORTS):
                    continue
                tls = "ssl-cert" in scripts or "https" in svc or svc.startswith("ssl")
                out.append((ip, f"{'https' if tls else 'http'}://{ip}:{p['port']}"))
    # a host with open ports but no versions entry (its -sV call failed or timed out) keeps the
    # port-number candidates a run without versions.json gets: no host loses its web probe silently
    for ip in sorted(ports or {}, key=ip_key):
        if versions is not None and ip in versions:
            continue
        for p in ports[ip]:
            if p["port"] in WEB_PORTS:
                schemes = ("https", "http") if p["port"] in TLS_FIRST_PORTS else ("http",)
                out += [(ip, f"{s}://{ip}:{p['port']}") for s in schemes]
    return sorted(out, key=lambda t: ip_key(t[0])) if versions is not None and ports else out


def _port_ok(value) -> bool:
    return type(value) is int and 0 < value < 65536


def _text_or_missing(row: dict, key: str) -> bool:
    return key not in row or isinstance(row[key], str)


def _ports_rows(rows) -> list[dict] | None:
    """A host's ports.json rows when every one can be read (a dict, an int port, text proto and service when
    given), else None: a host this cannot read gets no probe-only URL (fail closed)."""
    if not isinstance(rows, list):
        return None
    ok = all(isinstance(r, dict) and _port_ok(r.get("port")) and _text_or_missing(r, "proto")
             and _text_or_missing(r, "service") for r in rows)
    return rows if ok else None


def _versions_rows(entry) -> list[dict] | None:
    """A host's versions.json rows when the entry and every row can be read as parsers._port writes them (an int
    port, text service and product, a scripts mapping), else None (no versions entry at all is None too)."""
    rows = entry.get("ports") if isinstance(entry, dict) else None
    if not isinstance(rows, list):
        return None
    ok = all(isinstance(r, dict) and _port_ok(r.get("port")) and isinstance(r.get("service"), str)
             and isinstance(r.get("product"), str) and isinstance(r.get("scripts"), dict)
             and _text_or_missing(r, "proto") for r in rows)
    return rows if ok else None


def _name(row: dict) -> str:
    return row.get("service", "").strip().lower()


def _tcp(row: dict) -> bool:
    return row.get("proto", "tcp") == "tcp"


def _not_web(vrow: dict | None) -> bool:
    """Spec 2g: nmap identified a listed non-web protocol here by a probe match (it wrote a product)."""
    return vrow is not None and _name(vrow) in NON_WEB_SERVICES and bool(vrow["product"].strip())


def _host_probe_urls(ip: str, entry, rows) -> list[str]:
    """One host's probe-only URLs (spec 345 rule 2), in ports.json order; [] for a host with no readable versions
    entry (its -sV failed, or no versions stage: 2b), any unconfirmed port (2c), or a row this cannot read."""
    vrows, prows = _versions_rows(entry), _ports_rows(rows)
    if vrows is None or prows is None or any(r.get("unconfirmed") for r in prows):
        return []
    picked = {urlsplit(url).port for _ip, url in _candidates({ip: {"ports": vrows}}, None)}   # 2d: today's
    never = NO_HTTP_PORTS | {r["port"] for r in prows + vrows if _name(r) in NEVER_SERVICES}    # 2e, 2f
    by_port: dict[int, dict] = {}
    for r in vrows:
        if _tcp(r):
            by_port.setdefault(r["port"], r)
    urls: dict[str, None] = {}       # 345 r1 (safety minor 1): ordered set, one URL per port in ports.json order
    for r in prows:
        port = r["port"]
        if not _tcp(r) or port in picked or port in never or _not_web(by_port.get(port)):
            continue
        v = by_port.get(port)        # 2h: no row for a port -sV answered the host for: asked, http
        svc, scripts = (_name(v), v["scripts"]) if v is not None else ("", {})
        tls = "ssl-cert" in scripts or "https" in svc or svc.startswith("ssl")      # today's scheme test
        urls.setdefault(f"{'https' if tls else 'http'}://{ip}:{port}")
    return list(urls)


def probe_only(versions: dict | None, ports: dict | None) -> list[tuple[str, str]]:
    """NEXT 345: the probe-only URLs (address, url) httpx asks in its own call: every open, confirmed tcp port of a
    host -sV answered for that today's rule (_candidates) did not pick and no never-read list names, unless nmap
    identified it as a listed non-web protocol (spec 345 rule 2). The caller passes the tables with fragile hosts
    left out, as for _candidates, but ports.json WITH its unconfirmed rows: a host holding one gets nothing (2c).
    No versions table (the quick profile) gives nothing; an address that is no IPv4 gives nothing (fail closed)."""
    if not isinstance(versions, dict) or not isinstance(ports, dict):
        return []
    hosts = sorted((ip for ip in ports if isinstance(ip, str) and _ipv4_text(ip)), key=ip_key)
    return [(ip, url) for ip in hosts for url in _host_probe_urls(ip, versions.get(ip), ports[ip])]


def _ipv4_text(ip: str) -> bool:
    try:
        return str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


def bare_side(scope, ip: str) -> bool:
    """An address web.run probes bare (no name pinned): the site owns it, or no name points at it (spec 345 rule 3:
    probe-only URLs are made for these alone)."""
    return scope.in_site(ip) or not scope.name_addresses.names_for(ip)


def web_urls(versions: dict) -> list[str]:
    return [url for _ip, url in _candidates(versions, None)]


def port_urls(ports: dict) -> list[str]:
    """Candidates by port number only (no service names without the versions stage)."""
    return [url for _ip, url in _candidates(None, ports)]


def candidate_urls(versions: dict | None, ports: dict) -> list[str]:
    return web_urls(versions) if versions is not None else port_urls(ports)


@dataclass(frozen=True)
class _NameProbe:
    """One name service: the address it is pinned to, the URL the tools are asked for (that
    address, so the guard can pin the call), and the name URL the run's files and reports know
    this service by."""
    ip: str
    ip_url: str
    name_url: str


def _name_url_ips(confirmed: dict[str, list[_NameProbe]]) -> dict[str, str]:
    """{name url: the one address behind it} for the carry plan's MAC test. A name url whose probes
    answered on more than one address has no single device to vouch for — either edge could have
    answered, and a vouch for one of them chosen arbitrarily would be no vouch — so it stays out of
    the map: the plan finds no MAC for a hostname and scans it, because any doubt scans it."""
    ips: dict[str, set[str]] = {}
    for probes in confirmed.values():
        for p in probes:
            ips.setdefault(p.name_url, set()).add(p.ip)
    return {url: next(iter(found)) for url, found in ips.items() if len(found) == 1}


@dataclass
class _Job:
    """One nuclei pair: a plain call (name None) or one name's call, its own out files and logs.
    ask holds the -u URLs (the name call asks its pinned addresses, not the name: the guard
    resolves nothing); pin is the -H/-sni pair, empty for the plain call. ip is the one device
    the call is for, or None for today's call over every address (one nuclei slot)."""
    ip: str | None
    name: str | None
    ask: list[str]
    pin: list[str]
    out_a: str
    out_b: str
    log_a: str
    log_b: str
    probes: list[_NameProbe] = field(default_factory=list)

    @property
    def label(self) -> str:
        """Who a failure names: the device (`ip`, `ip/name`), or today's `addresses` / name."""
        if self.ip is None:
            return "addresses" if self.name is None else self.name
        return self.ip if self.name is None else f"{self.ip}/{self.name}"


def _name_pin(nm: str) -> list[str]:
    return ["-H", f"Host: {nm}", "-sni", nm]


def _today_jobs(plain_urls: list[str], names_order: list[str],
                confirmed: dict[str, list[_NameProbe]], scanned: set[str]) -> list[list[_Job]]:
    """One nuclei slot: main's calls, as one unit run in order. The plain call over every address
    the site owns, then one call per name over every address it resolved to."""
    jobs: list[_Job] = []
    plain_ask = [u for u in plain_urls if u in scanned]
    if plain_ask:
        jobs.append(_Job(None, None, plain_ask, [], PASS_A_JSONL, PASS_B_JSONL,
                         PASS_A_LOG, PASS_B_LOG))
    for nm in names_order:
        probes = [p for p in confirmed.get(nm, ()) if p.name_url in scanned]
        if probes:
            jobs.append(_Job(None, nm, [p.ip_url for p in probes], _name_pin(nm),
                             f"nuclei-pass-a-{nm}.jsonl", f"nuclei-pass-b-{nm}.jsonl",
                             f"web-pass-a-{nm}.log", f"web-pass-b-{nm}.log", probes))
    return [jobs] if jobs else []


def _device_jobs(plain_urls: list[str], names_order: list[str],
                 confirmed: dict[str, list[_NameProbe]], scanned: set[str]) -> list[list[_Job]]:
    """More than one nuclei slot: one unit per device (IP), in address order. A unit holds the
    device's plain call over its own URLs, then one call per (name, this address) in the run's
    name order, so its calls can run one after another and the device sees one call at a time."""
    plain: dict[str, list[str]] = {}
    for url in plain_urls:
        if url in scanned:
            plain.setdefault(urlsplit(url).hostname, []).append(url)
    named: dict[str, list[tuple[str, list[_NameProbe]]]] = {}
    for nm in names_order:
        by_ip: dict[str, list[_NameProbe]] = {}
        for p in confirmed.get(nm, ()):
            if p.name_url in scanned:
                by_ip.setdefault(p.ip, []).append(p)
        for ip, probes in by_ip.items():
            named.setdefault(ip, []).append((nm, probes))

    def job(ip: str, nm: str | None, ask: list[str], probes: list[_NameProbe]) -> _Job:
        stem = f"{DEVICE_DIR}/{ip}" + ("" if nm is None else f"-{nm}")
        return _Job(ip, nm, ask, [] if nm is None else _name_pin(nm),
                    f"{stem}-a.jsonl", f"{stem}-b.jsonl", f"{stem}-a.log", f"{stem}-b.log",
                    probes)

    units = []
    for ip in sorted(set(plain) | set(named), key=ip_key):
        unit = [job(ip, None, plain[ip], [])] if ip in plain else []
        unit += [job(ip, nm, [p.ip_url for p in probes], probes)
                 for nm, probes in named.get(ip, ())]
        units.append(unit)
    return units


def _obj_port(obj: dict, parts) -> int | None:
    try:
        n = int(obj.get("port"))
        return n if 0 < n < 65536 else parts.port
    except (TypeError, ValueError):
        return parts.port


def _match_probe(obj: dict, nm: str, probes: list[_NameProbe]) -> _NameProbe | None:
    """Which of a name call's inputs a row httpx wrote came from: the row's URL names the pinned
    address (httpx echoes what it was handed) or, when httpx wrote the Host header's name there,
    the row's scheme and port pick it out."""
    url = obj.get("url") if isinstance(obj.get("url"), str) else ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = parts.hostname or ""
    port = _obj_port(obj, parts)
    scheme = obj.get("scheme") if obj.get("scheme") in ("http", "https") else parts.scheme
    for p in probes:
        np = urlsplit(p.name_url)
        if host in (p.ip, nm) and np.port == port and np.scheme == scheme:
            return p
    return None


def _merge_httpx(run_dir: Path, name_calls: list[tuple[str, Path, list[_NameProbe]]]) -> int:
    """One httpx.json again, from every call's own file: the plain rows as httpx wrote them, then
    each name call's rows carrying `"name": NAME` and its name URL in `url` — and its host set to
    the address that call pinned, because httpx_pairs takes the ip from `host` first and drops a
    row with no IPv4, so a host left as the name would lose the service in silence. The raw fields
    the fingerprint is built from (header, hash, tls, status_code) are untouched. Returns how many
    lines of any call's file were no object at all."""
    plain_objs, bad = jsonl(run_dir / HTTPX_JSON)
    parts = [json.dumps(o) + "\n" for o in plain_objs]
    for nm, path, probes in name_calls:
        objs, file_bad = jsonl(path)
        bad += file_bad
        for obj in objs:
            probe = _match_probe(obj, nm, probes)
            if probe is not None:
                obj["name"] = nm
                obj["url"] = probe.name_url
                obj["host"] = probe.ip
            parts.append(json.dumps(obj) + "\n")
    # 383 safety NIT-3: no cookie rule here: each name call's file was scrubbed after its own call (a failed scrub raises
    # and fails the stage before this merge), so every row merged here is already reduced; the run-end sweep (sweep_listed)
    # reaches httpx.json only when the plain call listed it, not in a name-only run
    (run_dir / HTTPX_JSON).write_text("".join(parts))
    return bad


def _name_answered(path: Path, probes: list[_NameProbe]) -> list[_NameProbe]:
    """This name's own call answered this probe: the call's own file has a row with that scheme
    and port, so two names on one address do not answer for each other."""
    objs, _bad = jsonl(path)
    got = set()
    for obj in objs:
        if obj.get("failed") is True:
            continue
        url = obj.get("url") if isinstance(obj.get("url"), str) else ""
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        scheme = obj.get("scheme") if obj.get("scheme") in ("http", "https") else parts.scheme
        got.add((scheme, _obj_port(obj, parts)))
    return [p for p in probes if (s := urlsplit(p.name_url)) and (s.scheme, s.port) in got]


def _rename_held(guard, path: Path, probes: list[_NameProbe]) -> None:
    """NEXT 392 (361 r2 critical N-c): _rename_lines under the guard's scrub lock: the in-place rewrite and a retry of
    the same file (its own scrub failed under a timeout) never interleave. A guard without the lock (a test double)
    renames as before."""
    with getattr(guard, "scrub_lock", None) or contextlib.nullcontext():
        _rename_lines(path, probes)


def _rename_lines(path: Path, probes: list[_NameProbe]) -> None:
    """A name call's nuclei lines were written against the pinned IP URL; the merged file meets
    them under the name: matched-at, host and url swap their scheme://IP:port prefix for the
    scheme://NAME:port it really served. `ip` stays the address, so webcarry.finding_address and
    line_service_url keep working and now answer with the name URL. Anything deeper in the line
    (extracted-results, reference) is the template's own text and is copied as-is."""
    if not path.exists():
        return
    objs, _bad = jsonl(path)
    for obj in objs:
        for key in ("matched-at", "host", "url"):
            value = obj.get(key)
            if not isinstance(value, str):
                continue
            for p in probes:
                if value == p.ip_url or value.startswith(p.ip_url + "/"):
                    obj[key] = p.name_url + value[len(p.ip_url):]
                    break
    path.write_text("".join(json.dumps(o) + "\n" for o in objs))


def dedupe_by_fingerprint(urls: list[str], fingerprints: dict[str, str | None],
                          url_ips: dict[str, str] | None = None
                          ) -> tuple[list[str], dict[str, list[str]]]:
    """B3: (the URLs to scan, scanned URL -> the URLs that share its page). Only URLs on the same
    device and port with an equal, known fingerprint share; a None (or missing) fingerprint never
    does, and the scanned URL is the first of them in `urls` order. `url_ips` gives the address a
    name URL is pinned to (webcarry's MAC test uses the same map); a URL with no entry is keyed
    by its own host, so it shares with nothing but itself. Nothing is ever added to `urls`."""
    first: dict[tuple, str] = {}
    to_scan: list[str] = []
    shared: dict[str, list[str]] = {}
    for url in urls:
        fp = fingerprints.get(url)
        parts = urlsplit(url)
        key = (fp, (url_ips or {}).get(url) or parts.hostname, parts.port)
        if fp is None or key not in first:
            to_scan.append(url)
            if fp is not None:
                first[key] = url
        elif url == first[key] or url in shared.get(first[key], ()):
            continue                   # a name on several addresses repeats in `urls`: one copy
        else:
            shared.setdefault(first[key], []).append(url)
    return to_scan, shared


def _rehome(value, scanned: str, sharing: str):
    """`value` (a nuclei line's matched-at, host or url) with the scanned service's scheme and
    address swapped for the sharing URL's, the path kept; any other value as it was."""
    if not isinstance(value, str) or "://" not in value:
        return value
    try:
        old, want, new = urlsplit(value), urlsplit(scanned), urlsplit(sharing)
        same = (old.scheme, old.hostname, old.port or webcarry._DEFAULT_PORT.get(old.scheme)) == (
            want.scheme, want.hostname, want.port)
    except ValueError:
        return value
    return old._replace(scheme=new.scheme, netloc=new.netloc).geturl() if same else value


def _copy_shared(run_dir: Path, shared: dict[str, list[str]]) -> None:
    """B3: every line a pass wrote on a scanned URL, once more for each URL sharing its page,
    matched on the sharing URL and tagged `shared_from` (the scanned URL). `ip` stays the device's."""
    out = []
    for pattern in (PASS_A_GLOB, DEVICE_A_GLOB, PASS_B_GLOB, DEVICE_B_GLOB):
        for path in sorted(run_dir.glob(pattern)):
            for obj in jsonl(path)[0]:
                if nuclei_line_ip(obj) is None:          # NEXT 423 safety r0: a line the reader drops is counted once, never copied
                    continue
                url = webcarry.line_service_url(obj)
                for sharing in shared.get(url, ()):          # NEXT 361 final MIN-3: no raw exchange in a copy
                    out.append({k: _rehome(v, url, sharing) if k in ("matched-at", "host", "url")
                                else v for k, v in obj.items() if k not in NUCLEI_RAW_KEYS} | {"shared_from": url})
    (run_dir / SHARED_JSONL).write_text("".join(json.dumps(o) + "\n" for o in out))


def _read(ctx: StageContext, name: str) -> dict | None:
    path = ctx.run_dir / name
    return json.loads(path.read_text()) if path.exists() else None


def _watch_stats(log_path: Path, on_stats: Callable[[int], None], stop: threading.Event):
    while not stop.wait(0.05):
        if not log_path.exists():
            continue
        got = first_nuclei_stats(log_path.read_text(errors="replace"), complete_lines_only=True)
        if got is not None:
            on_stats(got[1])
            return


def _text(path: Path) -> str:
    """A call's log as text, "" when the call wrote none."""
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _record_pass_a_stats(counts: dict, total: int, n_services: int,
                         report: Callable[[dict], None]) -> None:
    counts["pass_a_total_requests"] = total
    counts["pass_a_requests_per_service"] = requests_per_service(total, n_services)
    report(dict(counts))


def listed_reached(paths, excluded) -> set[str]:
    """NEXT 352: the listed template files a -t list reaches: a listed file it names, or one inside a directory it names
    (nuclei expands a directory; the list's -et removes them there)."""
    out: set[str] = set()
    for p in paths:
        if p in excluded:
            out.add(p)
        elif not p.endswith((".yaml", ".yml")):
            prefix = p.rstrip("/") + "/"
            out.update(e for e in excluded if e.startswith(prefix))
    return out


def _no_raw(text: str) -> str:
    """guard.drop_nuclei_raw on text read from a nuclei file (imported here: the guard module imports the stages
    package)."""
    from scanengine.guard import drop_nuclei_raw
    return drop_nuclei_raw(text.encode()).decode()


def _line_key(obj: dict) -> tuple | None:
    """(template-id, matched-at) of one raw nuclei line, the key fresh-beats-carried compares by; None when either is not
    text or null (NEXT 423: a list or object there made the key unhashable and took the web stage down). The line itself
    is left to nuclei_lines, which counts it as unreadable or reads it."""
    key = (obj.get("template-id"), obj.get("matched-at"))
    return key if all(isinstance(k, (str, type(None))) for k in key) else None


def _merge_findings_counted(run_dir: Path) -> tuple[int, int]:
    """Pass A + Pass B + the carried lines into nuclei.jsonl, as (findings, dropped lines): a
    carried line whose (template, matched-at) a pass found afresh this run is dropped — fresh beats
    carried, never twice — and a line the reader cannot use is counted, not silently lost (audit
    item 5: nine findings off twelve lines used to report `findings: 9` and nothing else)."""
    parts, fresh = [], set()
    # a pass is now several calls (one per name, or per device): every call's own file, in sorted
    # order, Pass A's before Pass B's
    for pattern in (PASS_A_GLOB, DEVICE_A_GLOB, PASS_B_GLOB, DEVICE_B_GLOB):
        for path in sorted(run_dir.glob(pattern)):
            # NEXT 361 final MIN-3: a call file whose own scrub failed still gives the merged file no raw exchange
            text = _no_raw(path.read_text())
            parts.append(text if not text or text.endswith("\n") else text + "\n")
            fresh |= {_line_key(o) for o in jsonl(path)[0] if nuclei_line_ip(o) is not None} - {None}   # r1 NEW-2
    shared = run_dir / SHARED_JSONL      # B3 copies are this run's own findings: fresh as well
    if shared.exists():
        parts.append(_no_raw(shared.read_text()))
        fresh |= {_line_key(o) for o in jsonl(shared)[0] if nuclei_line_ip(o) is not None} - {None}   # r1 NEW-2
    for obj in jsonl(run_dir / webcarry.CARRIED_JSONL)[0]:
        if _line_key(obj) not in fresh:             # None (no key to compare by) is never in fresh: the line stays
            parts.append(json.dumps(obj) + "\n")
    (run_dir / MERGED_JSONL).write_text("".join(parts))
    results, dropped = nuclei_lines(run_dir / MERGED_JSONL)
    return len(results), dropped


def _merge_findings(run_dir: Path) -> int:
    """The same merge, read for the one number a caller that does not report the dropped lines
    wants: how many findings the merged file holds."""
    return _merge_findings_counted(run_dir)[0]


def _publish_findings(counts: dict, run_dir: Path) -> None:
    """What the merged file says, into the stage's own counts: the number of findings and the number
    of lines that held none, side by side, so a partial answer cannot read as a whole one."""
    counts["findings"], counts["nuclei_lines_dropped"] = _merge_findings_counted(run_dir)
    # NEXT 335: one per device, port and check (a check writes a line per missing header per URL); `findings` stays the lines
    counts["checks"] = webgroup.checks(nuclei_lines(run_dir / MERGED_JSONL)[0])


ALL_CARRIED = "not run (all carried)"
NOT_RUN = "not run"               # pass B never ran, so its counts are no count at all (audit 11)


def _nuclei_version(ctx: StageContext) -> str | None:
    info = ctx.tools.get("nuclei")
    return info.version if info is not None else None


def _plan_carry(ctx: StageContext, urls: list[str], templates: dict,
                url_ips: dict[str, str] | None = None, pass_b_rule: str = PASS_B_AS_RULE,
                pass_b_map_sha256: str | None = None, pass_a_rule: str = PASS_A_RULE,
                pass_a_map_sha256: str | None = None):
    """(plan, baseline or None, why there is none, this run's fingerprints). `url_ips` maps the
    name urls to the address each was pinned to, so the MAC test sees the device."""
    fps = webcarry.current_fingerprints(ctx.run_dir / "httpx.json")
    baseline, why = (None, None) if ctx.full_web else webcarry.load_baseline(
        ctx.run_dir, ctx.label, ctx.profile_name, _nuclei_version(ctx), templates,
        scope_sha256=ctx.scope_sha256,
        pass_b_rule=pass_b_rule, pass_b_map_sha256=pass_b_map_sha256,
        pass_a_rule=pass_a_rule, pass_a_map_sha256=pass_a_map_sha256)
    try:
        now = datetime.fromisoformat(ctx.started)
    except (TypeError, ValueError):
        baseline, why = None, "run start time unreadable"
        now = datetime.now().astimezone()
    return (webcarry.plan_carry(urls, fps, baseline, now, full=ctx.full_web,
                                current_macs=webcarry.host_macs(ctx.run_dir),
                                url_ips=url_ips),
            baseline, why, fps)


def _socket(url: str) -> tuple[str, int] | None:
    """NEXT 440: the (address, port) a -u URL asks; None for one that names no port this stage can read."""
    try:
        parts = urlsplit(url)
        port = parts.port or webcarry._DEFAULT_PORT.get(parts.scheme)
    except ValueError:
        return None
    return (parts.hostname, port) if parts.hostname and port else None


def _url_ip(url: str) -> str:
    """NEXT 624b: the address a -u URL asks, "" when it names none (never quiet)."""
    sock = _socket(url)
    return sock[0] if sock else ""


def _quiet_url(url: str, quiet) -> bool:
    """NEXT 624b: is this -u URL's address quiet? An unreadable set (None) counts as quiet (fail closed), even for a
    URL with no readable socket: review r1 nit 7."""
    ip = _url_ip(url)
    return quiet is None or (bool(ip) and ip in quiet)


def _sort_key(host: str) -> tuple[int, ...]:
    """Address order for the stop rows; never raises (a -u always names an address, but a row must not fail the stage)."""
    return tuple(int(x) if x.isdigit() else -1 for x in host.split("."))


def _gave_up_on(log_text: str, ask: list[str]) -> list[tuple[tuple[str, int], int | str | None]]:
    """NEXT 440: (socket, times) for every socket a call's own log says nuclei gave up on, in log order, kept only
    when the call itself asked that socket: a line naming any other socket, or no port, strikes nothing. Read one
    "\n"-ended line at a time, the only line start giveups' pattern (re.M) knows (440 critical r1 SHOULD-1: str.splitlines
    also splits at "\v", "\f", "\x1c", "\x85", "\u2028" and others, which would let text after one count as a line start);
    a line the parser cannot read (440 r0 SHOULD-1) strikes nothing and never fails the stage. Stricter than giveups'
    file read (440 critical r2 NIT): that read turns a lone "\r" into a newline, so it counts a give-up after one while
    the raw bytes read here strike nothing; the only cost is a lost time saving."""
    asked = {_socket(u) for u in ask} - {None}
    out = []
    for line in log_text.split("\n"):
        if "Skipped" not in line:
            continue
        try:
            rows = giveups.parse_nuclei_rows(line)
        except ValueError:
            continue
        out += [((host, port), times) for host, port, times in rows if port is not None and (host, port) in asked]
    return out


def _appended(path: Path, start: int) -> str:
    """NEXT 440 r0 NIT-1: the text a call appended to its log (the guard opens it in append mode), from byte `start`;
    "" when there is none."""
    try:
        with open(path, "rb") as handle:
            handle.seek(start)
            return handle.read().decode(errors="replace")
    except OSError:
        return ""


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _pass_b_skips(run_dir: Path) -> int:
    """Tag-less services over every Pass B call's own log (one per name, plus the plain one, or
    one per device call)."""
    return sum(parse_services_without_tags(path.read_text(errors="replace"))
               for pattern in (PASS_B_LOG_GLOB, DEVICE_B_LOG_GLOB)
               for path in sorted(run_dir.glob(pattern)))


def _recall_after(guard, tool: str, items, ip_of, args_of, log: str, started: float, timeout: float,
                  rows_sink):
    """624d1's QuietRefused race (§4.3), after a list call's FIRST refusal: re-read the quiet set, drop
    those items (each row sent to `rows_sink`) and call ONCE more; a second QuietRefused sends its items
    (quiet / quiet_refused) and makes no third call. Under RECALL_FLOOR seconds left of the original's
    deadline the re-call is not started (items why no_time). Returns (rc, items, made): rc None when the
    guard killed the re-call at its timeout; `made` False when no call was made at all, and `items` is
    then empty."""
    kept, rows = recall_items(guard, items, ip_of)
    rows_sink(rows)
    if not kept:                              # the race left nothing to call (n4)
        return None, [], False
    left = recall_left(started, timeout)
    if left < RECALL_FLOOR:
        rows_sink(no_time_rows(kept, ip_of))
        return None, [], False
    try:
        return guard.call(tool, args_of(kept), log,
                          timeout=recall_timeout(timeout, left)), kept, True
    except QuietRefused:
        rows_sink(second_refusal_rows(guard, kept, ip_of))
        return None, [], False
    except subprocess.TimeoutExpired:
        return None, kept, True


def _argv_bytes(args: list[str]) -> int:
    """What these arguments take of ARG_MAX: each string, its NUL and its argv pointer."""
    return sum(len(a.encode()) + 1 + 8 for a in args)


def _probe_chunks(urls: list[str]) -> list[list[str]]:
    """345 r1 (safety minor 1): the probe list cut, in order, into lists whose -u argv fits PROBE_ARGV_BYTES."""
    chunks: list[list[str]] = []
    size = PROBE_ARGV_BYTES          # a full "previous chunk": the first URL starts one
    for url in urls:
        need = _argv_bytes(["-u", url])
        if size + need > PROBE_ARGV_BYTES:
            chunks.append([])
            size = 0
        chunks[-1].append(url)
        size += need
    return chunks


def _probe_files(k: int) -> tuple[str, str]:
    """The k-th probe call's own -o file and log (k from 0): the first keeps PROBE_JSON / PROBE_LOG."""
    if k == 0:
        return PROBE_JSON, PROBE_LOG
    return f"httpx-probe-{k + 1}.json", f"httpx-probe-{k + 1}.log"


def _probe_once(ctx: StageContext, urls: list[str], counts: dict, out: str, log: str,
                timeout: float) -> tuple[int | None, list[str], bool]:
    """One probe call, and its ONE re-call after the quiet race (624d1, as today's calls). (rc, sent, made): rc None
    when the guard killed it at `timeout`; `sent` the URLs the call that ran was handed (the re-call's own list after
    a race); made False when the race left nothing to ask. A refusal (other than the race) and a Stop propagate to
    the caller."""
    def args_of(items: list[str]) -> list[str]:
        return [a for url in items for a in ("-u", url)] + [*HTTPX_FLAGS, "-o", out]
    started = time.monotonic()
    try:
        return ctx.guard.call("httpx", args_of(urls), log, timeout=timeout), urls, True
    except QuietRefused:
        return _recall_after(ctx.guard, "httpx", urls, _url_ip, args_of, log, started, timeout,
                             lambda rows: note_not_checked(counts, rows))
    except subprocess.TimeoutExpired:
        return None, urls, True


def _probe_httpx(ctx: StageContext, probe: list[tuple[str, str]],
                 counts: dict) -> tuple[list[tuple[str, dict]], int]:
    """NEXT 345 (spec rule 4, review MF-3): the probe-only URLs' own httpx call(s), after today's, all under the one
    PROBE_TIMEOUT; returns (the URL nuclei gets, the row as httpx wrote it) for each asked socket that answered, and
    how many lines of the probe files came to nothing (unreadable, or a row that answers no asked socket). A timeout
    or a non-zero exit never fails the stage: counts get `probe_only_failed` (fixed words), no row of that call's
    file is used and no later call is made. `probe_only` counts the URLs really handed to httpx (after the quiet
    filter and the race); the URLs a stop of the loop leaves unasked are `probe_only_not_asked` (and, when the one
    deadline is spent, not_checked no_time, as _recall_after records a re-call it could not start). A Stop, and a
    guard refusal other than the quiet race, propagate as at today's calls."""
    counts |= {"probe_only": 0, "probe_only_answered": 0}
    got: list[tuple[str, dict]] = []
    dropped = 0
    started = time.monotonic()
    chunks = _probe_chunks([url for _ip, url in probe])

    def not_asked(rest: list[str], no_time: bool) -> None:     # 345 r2 (critical nit 2, hunter L1)
        # 345 r3 (critical nit 1): the rest is read against the quiet set first, as a chunk is before its call, so an
        # address that went quiet meanwhile is recorded quiet only, never counted or recorded as not asked too
        rest, rows = without_quiet(ctx.guard, rest, ip_of=_url_ip)
        note_not_checked(counts, rows)
        if rest:
            counts["probe_only_not_asked"] = len(rest)
            if no_time:
                note_not_checked(counts, no_time_rows(rest, _url_ip))
    for k, chunk in enumerate(chunks):
        out, log = _probe_files(k)
        left = PROBE_TIMEOUT if k == 0 else recall_left(started, PROBE_TIMEOUT)
        if left < RECALL_FLOOR:        # the one deadline is (nearly) spent: the rest is not asked
            counts["probe_only_failed"] = timeout_reason(PROBE_TIMEOUT)
            not_asked([u for c in chunks[k:] for u in c], no_time=True)
            break
        # 345 r2 MUST-FIX (critical #1; 624b r1 must-fix 4): the quiet set is read again just before each call is
        # built, as before each name call, so a mark that landed while an earlier chunk ran never reaches this one;
        # a chunk it empties makes no call
        chunk, rows = without_quiet(ctx.guard, chunk, ip_of=_url_ip)
        note_not_checked(counts, rows)
        if not chunk:
            continue
        # 345 r1 (hunter #8): httpx writes no -o file when nothing answers, so a file left by an earlier attempt
        # must never be read as this call's answers
        (ctx.run_dir / out).unlink(missing_ok=True)
        # a refusal other than the quiet race propagates, as at today's calls (tests/test_selffix_wiring.py pins the
        # stage's refusal handlers: no new broad one)
        rc, sent, made = _probe_once(ctx, chunk, counts, out, log, left)
        if not made:
            continue
        counts["probe_only"] += len(sent)
        if rc is None or rc != 0:
            counts["probe_only_failed"] = timeout_reason(PROBE_TIMEOUT) if rc is None else f"httpx exited {rc}"
            not_asked([u for c in chunks[k + 1:] for u in c], no_time=rc is None)
            break
        answers, lost = _probe_answers(ctx.run_dir / out, sent)
        got += answers
        dropped += lost
    counts["probe_only_answered"] = len(got)
    return got, dropped


def _probe_answers(path: Path, asked: list[str]) -> tuple[list[tuple[str, dict]], int]:
    """Spec 345 rule 5 (review MF-2): the rows of the probe file that answer an asked socket, matched by (address,
    port), not by URL: httpx tries https, then http, and writes the scheme that answered, which is the scheme of the
    URL nuclei gets (<scheme>://<ip>:<port>). One row per socket (the first), as httpx wrote it; a row whose url does
    not name that same socket and scheme is not used (fail closed). Also returns how many lines came to nothing:
    httpx_pairs' unreadable lines and dropped rows, and every row not used here (345 r1, hunter #1 and #2)."""
    want = {sock for url in asked if (sock := _socket(url)) is not None}
    out, seen = [], set()
    pairs, dropped = httpx_pairs(path)
    for row, raw in pairs:
        sock = (row["ip"], row["port"])
        if sock in want and sock not in seen and _url_names(raw.get("url"), row):
            seen.add(sock)
            out.append((f"{row['scheme']}://{row['ip']}:{row['port']}", raw))
        else:
            dropped += 1
    return out, dropped


def _url_names(url, row: dict) -> bool:
    """The row's own url names the socket and scheme httpx_pairs read from it; a url with no port names its scheme's
    default one, as _socket reads a URL (345 r1, hunter #2: https://ip for an answer on 443)."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        return parts is not None and (parts.scheme, parts.hostname,
                                      parts.port or webcarry._DEFAULT_PORT.get(parts.scheme)) == (
            row["scheme"], row["ip"], row["port"])
    except ValueError:
        return False


def _append_probe_rows(run_dir: Path, objs: list[dict]) -> None:
    """The answered probe rows appended to httpx.json (after _merge_httpx), so TLS, login, the report and the carry
    read them as any other row. Nothing answered: the file is left as it was."""
    if not objs:
        return
    path = run_dir / HTTPX_JSON
    head = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    sep = "\n" if head and not head.endswith("\n") else ""     # never glue a row onto a torn last line
    with path.open("a", encoding="utf-8") as f:
        f.write(sep + "".join(json.dumps(o) + "\n" for o in objs))


def run(ctx: StageContext) -> StageResult:
    nuclei = bool(ctx.profile.get("nuclei", False))
    httpx = usable(ctx, "httpx") is not None
    if not httpx and not nuclei:
        return StageResult("skipped", reason=f"{unusable_reason(ctx, 'httpx')}; "
                                             "this profile does not run nuclei")
    stage_t0 = time.monotonic()  # NEXT 641b: track elapsed for web estimate revision
    # fragile hosts get discovery and port listing only, never a web probe
    keep = lambda table: {ip: v for ip, v in (table or {}).items()  # noqa: E731
                          if not ctx.scope.is_fragile(ip)}
    versions = _read(ctx, "versions.json")
    raw_ports = _read(ctx, "ports.json")
    cands = _candidates(keep(versions) if versions is not None else None,
                        keep(confirmed_only(raw_ports)))    # R29
    # an address the site owns outright keeps today's bare-address URL; an address that is in
    # scope only through a name gets that name's URL and no bare-address probe at all (it would
    # reach the CDN's default page); an address that is both gets both, seen from each side
    plain_urls = [url for ip, url in cands if ctx.scope.in_site(ip)
                  or not ctx.scope.name_addresses.names_for(ip)]
    # NEXT 345: the probe-only URLs, bare-address side only (rule 3), and only when httpx can answer for them (rule 4)
    probe = [(ip, url) for ip, url in probe_only(keep(versions) if versions is not None else None, keep(raw_ports))
             if bare_side(ctx.scope, ip)] if httpx else []
    name_groups: dict[str, list[_NameProbe]] = {}
    for ip, url in cands:
        parts = urlsplit(url)
        for nm in ctx.scope.name_addresses.names_for(ip):
            name_groups.setdefault(nm, []).append(
                _NameProbe(ip, url, f"{parts.scheme}://{nm}:{parts.port}"))
    # NEXT 624b (§4.5): the httpx plain and name `-u` lists leave quiet addresses out (an unreadable set leaves every
    # address out: no call). A name group left empty makes no call (n4). The nuclei `-u` lists are filtered in
    # `still_asked` below, which both presets go through.
    plain_urls, quiet_rows = without_quiet(ctx.guard, plain_urls, ip_of=_url_ip)
    for nm in list(name_groups):
        kept, rows = without_quiet(ctx.guard, name_groups[nm], ip_of=lambda p: p.ip)
        quiet_rows += rows
        if kept:
            name_groups[nm] = kept
        else:
            del name_groups[nm]
    names_order = [nm for nm, _addrs in ctx.scope.name_addresses.pairs if nm in name_groups]
    name_run = bool(ctx.scope.name_addresses.pairs)
    tech_of: dict[str, set[str]] = {}      # scheme://ip:port -> httpx tech names (Pass B's input)
    # B1 (Pass B from httpx's tech, no -as) is the scale preset's: under today (one nuclei slot) the
    # web stage keeps main's -as exactly (ruling R2); the same condition splits the calls per device
    per_device = slots_of(ctx.intensity, "nuclei") > 1
    tag_map: dict[str, list[str]] = {}
    fallback: str | None = None      # R18: why Pass B is main's -as under scale, when it must be
    if per_device:
        tag_map, map_error = load_tag_map(PASS_B_TAGS_FILE)
        tree_ok = ctx.templates_dir is not None and Path(ctx.templates_dir).is_dir()
        fallback = ("httpx unusable" if not httpx else "no templates dir" if not tree_ok
                    else f"tag map unreadable: {map_error}" if map_error else None)
    # (the rule, tag-map digest) this run's Pass B is recorded and carried under
    pb_rule = (PASS_B_AS_RULE if not per_device else
               PASS_B_FALLBACK_RULE if fallback else PASS_B_RULE)
    pb_sha = tag_map_sha256(tag_map) if pb_rule == PASS_B_RULE else None
    # Pass A likewise (R21): main's list under today and the fallback (v2), split by tech under scale (v4)
    split_a = per_device and not fallback
    pa_rule = webcarry.PASS_A_SPLIT_RULE if split_a else PASS_A_RULE
    pa_sha = tag_map_sha256(tag_map) if split_a else None
    counts: dict = {"urls": len(plain_urls) + sum(len(g) for g in name_groups.values())}
    note_not_checked(counts, quiet_rows)            # NEXT 624b: the httpx lists' left-out addresses
    confirmed: dict[str, list[_NameProbe]] = {}     # name -> probes httpx answered (or, with no
    def httpx_rows(rows) -> None:                   # 624d1: the race's rows into the stage's counts
        note_not_checked(counts, rows)
    if httpx and (plain_urls or names_order or probe):    # httpx, all of this name's candidates)
        name_files: list[tuple[str, Path, list[_NameProbe]]] = []
        if plain_urls:
            def plain_args(urls):
                return [a for url in urls for a in ("-u", url)] + [*HTTPX_FLAGS, "-o", "httpx.json"]
            started = time.monotonic()
            try:
                rc = ctx.guard.call("httpx", plain_args(plain_urls), "httpx.log",
                                    timeout=HTTPX_TIMEOUT)
                made = True
            except QuietRefused:            # the race: drop the quiet URLs, ONE re-call
                rc, plain_urls, made = _recall_after(ctx.guard, "httpx", plain_urls, _url_ip,
                                                     plain_args, "httpx.log", started,
                                                     HTTPX_TIMEOUT, httpx_rows)
            except subprocess.TimeoutExpired:
                rc, made = None, True
            if made and rc is None:
                return StageResult("failed", reason=timeout_reason(HTTPX_TIMEOUT), counts=counts)
            if made and rc != 0:
                return StageResult("failed", reason=f"httpx exited {rc}", counts=counts)
        for nm in names_order:      # one call per name: the guard lets a call name one host
            # NEXT 624b (§4.5, review r1 must-fix 4): re-read before each name call too: the stage's first read
            # was before the plain httpx call, so a mark that lands after it must never reach this one. An empty
            # group makes no call (n4); its rows are recorded (r1 nit 12: before this call's own returns).
            probes, rows = without_quiet(ctx.guard, name_groups[nm], ip_of=lambda p: p.ip)
            note_not_checked(counts, rows)
            if not probes:
                continue
            def name_args(items, nm=nm):
                args = [a for p in items for a in ("-u", p.ip_url)]
                return args + ["-H", f"Host: {nm}", "-sni", nm, *HTTPX_FLAGS,
                               "-o", f"httpx-{nm}.json"]
            started = time.monotonic()
            try:
                rc = ctx.guard.call("httpx", name_args(probes), f"httpx-{nm}.log",
                                    timeout=HTTPX_TIMEOUT)
                made = True
            except QuietRefused:            # the race: drop the quiet probes, ONE re-call
                rc, probes, made = _recall_after(ctx.guard, "httpx", probes, lambda p: p.ip,
                                                 name_args, f"httpx-{nm}.log", started,
                                                 HTTPX_TIMEOUT, httpx_rows)
            except subprocess.TimeoutExpired:
                rc, made = None, True
            if not made:            # the race left nothing to ask for this name: no file, no call
                continue
            if rc is None:
                return StageResult("failed", reason=timeout_reason(HTTPX_TIMEOUT), counts=counts)
            if rc != 0:
                return StageResult("failed", reason=f"httpx exited {rc}", counts=counts)
            name_files.append((nm, ctx.run_dir / f"httpx-{nm}.json", probes))
        probe_got, probe_lost = _probe_httpx(ctx, probe, counts) if probe else ([], 0)   # NEXT 345: after today's
        unparsed = (_merge_httpx(ctx.run_dir, name_files) if name_files
                    else jsonl(ctx.run_dir / "httpx.json")[1])
        _append_probe_rows(ctx.run_dir, [raw for _url, raw in probe_got])
        rows, dropped = httpx_pairs(ctx.run_dir / "httpx.json")
        answered = {f"{r['scheme']}://{r['ip']}:{r['port']}"
                    for r, _raw in rows if not r.get("name")}
        for r, _raw in rows:
            tech_of.setdefault(f"{r['scheme']}://{r['ip']}:{r['port']}", set()).update(r["tech"])
        plain_urls = [u for u in plain_urls if u in answered]  # nuclei only where httpx got a reply
        have = set(plain_urls)       # NEXT 345: at httpx's scheme (a set: r1 safety minor 1)
        for url, _raw in probe_got:
            if url not in have:
                have.add(url)
                plain_urls.append(url)
        for nm, path, probes in name_files:   # a name's call answers for its own URLs only
            got = _name_answered(path, probes)
            if got:
                confirmed[nm] = got
        name_services = sum(len(v) for v in confirmed.values())
        counts |= {"confirmed": len(plain_urls) + name_services, "unparsed": unparsed + probe_lost}
        if dropped:      # a line httpx wrote that is no web service to the rest of the run
            counts["httpx_rows_dropped"] = dropped  # only when non-zero, like agents_lines_dropped
        if name_run:
            counts["name_targets"] = len(name_groups)
            counts["name_services"] = name_services
    elif httpx:
        counts |= {"confirmed": 0, "unparsed": 0}
        if name_run:
            counts |= {"name_targets": 0, "name_services": 0}
    elif name_run:
        # no httpx to confirm with: the candidates are as service-y as this run knows
        confirmed = {nm: name_groups[nm] for nm in names_order}
        counts["name_targets"] = len(name_groups)
        counts["name_services"] = sum(len(v) for v in confirmed.values())
    if not nuclei:
        return StageResult("done", counts=counts)
    # a name service is the NAME url to every later reader; url_ips tells the carry plan which
    # device stands behind each of them
    urls = plain_urls + [p.name_url for nm in names_order for p in confirmed.get(nm, ())]
    url_ips = _name_url_ips(confirmed)
    if not urls:
        return StageResult("done", counts=counts | {"findings": 0, "checks": 0})

    selected = list_pass_a(ctx.templates_dir)
    templates = webcarry.templates_identity(ctx.templates_dir, len(selected))
    # incremental: only with httpx (no fingerprints without it)
    carry = _plan_carry(ctx, urls, templates, url_ips, pb_rule, pb_sha, pa_rule, pa_sha) \
        if httpx else None
    shared: dict[str, list[str]] = {}
    if carry is not None:
        plan, baseline, why, fps = carry
        lines = webcarry.carry_findings(baseline, plan, webcarry.host_ports(ctx.run_dir)) \
            if baseline is not None and plan.carried else []
        (ctx.run_dir / webcarry.CARRIED_JSONL).write_text(
            "".join(json.dumps(o) + "\n" for o in lines))
        records = webcarry.service_records(ctx.run_dir.name, ctx.started, fps, plan, baseline)
        counts |= {"carried": len(plan.carried), "scanned": len(plan.scan),
                   "carried_from": baseline.run_id if plan.carried else None,
                   "carried_findings": len(lines),
                   # item 8: a line on a carried web service vs one carried by the Pass B host rule
                   "carried_web_findings": sum(1 for o in lines
                                               if webcarry.line_service_url(o) in plan.carried),
                   "carried_other_findings": sum(1 for o in lines
                                                 if webcarry.line_service_url(o) not in plan.carried)}
        # NEXT 641b: revise web estimate once carry planning shows how many services to really scan
        if plan.carried:  # only revise when some were carried (plan.scan is fewer than original)
            try:
                elapsed = int(time.monotonic() - stage_t0)
                # Compute the same device_urls shape as the stage-start estimate (pipeline._exact_inputs).
                # url_ips maps only NAME urls; plain urls (scheme://<ip>:<port>) need hostname extraction.
                scan_device_urls: dict[str, int] = {}
                device_urls_valid = True
                for url in plan.scan:
                    ip = (url_ips or {}).get(url)  # name url -> ip
                    if ip is None:
                        # plain url: extract hostname (must be a valid IP address, IPv6 included)
                        try:
                            parts = urlsplit(url)
                            host = parts.hostname
                            # F4a: accept valid IP address only (ipaddress.ip_address validates)
                            # multi-address NAME urls are not IPs -> falls back to services formula
                            if host:
                                ipaddress.ip_address(host)  # raises ValueError if not an IP
                                ip = host
                        except (ValueError, TypeError):
                            # F4b: malformed URL, non-IP hostname, or urlsplit raised -> fallback
                            ip = None
                    if ip:
                        scan_device_urls[ip] = scan_device_urls.get(ip, 0) + 1
                    else:
                        # Cannot map this url to a device -> fall back to services formula
                        device_urls_valid = False
                        break
                revised = stage_estimate("web",
                                         {"services": len(plan.scan),
                                          "device_urls": list(scan_device_urls.values()) if device_urls_valid else None,
                                          "nuclei": nuclei,
                                          "web_split": per_device},
                                         ctx.intensity)
                if revised is not None:
                    ctx.revise_estimate(elapsed + revised)
            except Stopped:  # NEXT 641b N-a: a Stop inside the revision block still ends the run
                raise
            except Exception:  # broad: an estimate never stops a stage (pipeline.py rule)
                pass
        if ctx.full_web:
            counts["full_web"] = True
        elif not plan.carried and why:
            counts["carry_note"] = why
        urls = plan.scan
        if per_device:       # B3: one scan per identical page; the others get copies of its findings
            urls, shared = dedupe_by_fingerprint(urls, fps, url_ips)
            if shared:
                counts["shared"] = sum(len(v) for v in shared.values())
        for rep, copies in shared.items():   # NEXT 476: giveups gives a copy its representative's gave_up
            for copy in copies:
                if copy in records:          # a copy is always in plan.scan; never fail the stage on bookkeeping
                    records[copy]["shared_from"] = rep
        (ctx.run_dir / webcarry.SERVICES_JSON).write_text(json.dumps(records, indent=1))

    counts |= {
        "pass_a_rule": pa_rule,
        "pass_a_map_sha256": pa_sha,
        "pass_a_templates_selected": len(selected),
        "templates_sha256": templates["templates_sha256"],
        "template_filter": templates["template_filter"],       # NEXT 352: a later run carries only under the same one
        # NEXT 355: the set's version + install date, for the report's method section (never a carry key)
        **webcarry.templates_stamp(ctx.templates_dir),
        "pass_b_rule": pb_rule,
        "pass_b_map_sha256": pb_sha,
        "pass_b_templates_selected": "not available",
        "pass_b_total_requests": "not available",
        # until pass B has run these are its own words, not a count of nothing
        "pass_b_services_without_tags": NOT_RUN,
    }
    if per_device and not fallback:      # PASSB-2: same words as pass_b_services_without_tags
        counts |= {"pass_b_unmapped_tech": NOT_RUN, "pass_b_unmapped_templates": NOT_RUN,
                   "pass_b_as_fallback": NOT_RUN}
    if fallback:
        counts["pass_b_fallback"] = fallback
    ctx.report_counts(dict(counts))
    if not urls:                                   # every service unchanged: no nuclei call at all
        counts |= {"pass_a_total_requests": ALL_CARRIED, "pass_a_requests_per_service": ALL_CARRIED,
                   "pass_b_templates_selected": ALL_CARRIED, "pass_b_total_requests": ALL_CARRIED,
                   "pass_b_services_without_tags": ALL_CARRIED}
        if per_device and not fallback:
            counts |= {"pass_b_unmapped_tech": ALL_CARRIED, "pass_b_unmapped_templates": ALL_CARRIED,
                       "pass_b_as_fallback": ALL_CARRIED}
        _publish_findings(counts, ctx.run_dir)
        return StageResult("done", counts=counts)

    # NEXT 110 F1: build or check the outside-fetch list once, here, so no nuclei slot sits waiting on a cold build; a
    # refusal (no list, no nuclei) ends the stage like a refused call, before any call or thread exists. A FakeGuard has
    # none. NEXT 352: built before the -t lists, so they leave out every template FILE the list holds (the guard's -t
    # belt would refuse one); a -t directory stays and the list's -et filters inside it.
    prewarm = getattr(ctx.guard, "prewarm_outside_fetch", None)
    if prewarm is not None:
        counts["outside_fetch_prewarm_s"] = prewarm()
        counts.update(getattr(ctx.guard, "outside_fetch_counts", dict)())      # NEXT 130 (1): the list's size is visible
        ctx.report_counts(dict(counts))
    excluded = getattr(ctx.guard, "excluded_templates", frozenset)()

    # -t only for paths the site's tree really holds: nuclei loads the paths it has and says
    # nothing about the ones it does not (measured 17 Nov with the x-powered-by path), so the
    # stage checks the tree, drops what is missing where the run can count it, and a tree with
    # nothing to check against (no dir at all) hands every path over as before
    check_tree = ctx.templates_dir is not None and Path(ctx.templates_dir).is_dir()
    scanned = set(urls)
    units = (_device_jobs if per_device else _today_jobs)(plain_urls, names_order, confirmed,
                                                          scanned)
    jobs = [job for unit in units for job in unit]
    if per_device:
        private_mkdir(ctx.run_dir / DEVICE_DIR, exist_ok=True)

    # Pass A's paths: one global list (today, and the scale fallback: main's full set), or under
    # the split (webcarry.PASS_A_SPLIT_RULE) one list per call from the tech httpx saw on its URLs
    full_paths = pass_a_template_paths()
    if split_a:     # a call is never left with no -t: an empty selection is main's full set
        paths_of = {id(job): pass_a_template_paths(
            sorted(set().union(*(tech_of.get(u, set()) for u in job.ask))), ctx.templates_dir,
            tag_map=tag_map) or full_paths for job in jobs}
    else:
        paths_of = {id(job): full_paths for job in jobs}
    union = sorted({p for paths in paths_of.values() for p in paths})
    present = [p for p in union if not check_tree or (Path(ctx.templates_dir) / p).exists()]
    counts["pass_a_missing"] = len(union) - len(present)      # each missing path once per stage
    if split_a:
        counts["pass_a_tree_selected"] = counts["pass_a_templates_selected"]
        counts["pass_a_templates_selected"] = len(union)
    have = set(present)
    args_of = {key: [a for p in paths if p in have and p not in excluded for a in ("-t", p)]
               for key, paths in paths_of.items()}
    # NEXT 352: listed = on the run's one exclusion list, outside fetch or template safety (r0 NIT-3: not "safety_")
    counts["listed_removed_pass_a"] = len(listed_reached(present, excluded))
    # the calls that had a template until the list took them all: no Pass A call (the grammar needs a -t)
    safety_cut = {key for key, paths in paths_of.items() if any(p in have and p in excluded for p in paths)}

    # Pass B under scale (B-tech/v3): per call, the templates for the tech httpx saw on that call's
    # URLs; a call whose tech gives no template path (mapped, or its own name as a tag: PASSB-2) gets no
    # Pass B call at all (there is no -as).
    # Under today every call keeps main's -as.
    pass_b: dict[int, PassB] = {}
    without_tags = 0
    unmapped_tech: dict[str, int] = {}
    unmapped_templates: dict[str, int] = {}
    as_jobs: set[int] = set()                  # PASSB-3: calls that run main's -as, not a -t list
    as_devices: dict[str, set[str | None]] = {}     # unrecognised over-cap name -> devices
    removed_b: set[str] = set()                     # NEXT 352: listed files a Pass B -t list would have named
    selected_b = 0
    if per_device and not fallback:
        index: dict[str, list[str]] | None = None
        dropped_tags: dict[str, int] = {}

        def pick(names) -> PassB:
            nonlocal index
            if index is None:
                index = tag_index(ctx.templates_dir)
            return select_pass_b(sorted(names), ctx.templates_dir, tag_map=tag_map, index=index)

        for job in jobs:
            tech = set().union(*(tech_of.get(u, set()) for u in job.ask))
            if not tech:
                continue
            picked = pick(tech)
            dropped_tags |= picked.dropped_tags
            unmapped_templates |= picked.unmapped
            broad = [n for n, found in picked.unmapped.items() if found > PASS_B_TAG_MAX]
            if broad:           # PASSB-3: an unrecognised name whose tag is too broad for -t
                as_jobs.add(id(job))
                for n in broad:
                    as_devices.setdefault(n, set()).add(job.ip)
            elif picked.paths:
                selected_b += len(picked.paths)
                safe = [p for p in picked.paths if p not in excluded]
                removed_b |= set(picked.paths) - set(safe)
                if safe:        # every one listed: no Pass B call, as for a tech with no template
                    pass_b[id(job)] = replace(picked, paths=safe)
        # TECHWAF-1: a PASSB-3 -as call already runs the detect templates, so its Pass A drops them
        for key in as_jobs:
            args_of[key] = [a for p in args_of[key][1::2] if p not in PASS_A_DETECT
                            for a in ("-t", p)]
        counts["pass_b_templates_selected"] = selected_b
        counts["pass_b_dropped_tags"] = dict(sorted(dropped_tags.items()))
        # a service is one -u of one call (a name service asks its pinned address, which is httpx's key)
        for job in jobs:
            for u in job.ask:
                names = tech_of.get(u, set())
                if id(job) in as_jobs:      # its -as call is its Pass B, not a service without tags
                    for name in unmapped_names(names, tag_map):
                        unmapped_tech[name] = unmapped_tech.get(name, 0) + 1
                    continue
                for name in unmapped_names(names, tag_map):
                    unmapped_tech[name] = unmapped_tech.get(name, 0) + 1
                if not names or not pick(names).paths:
                    without_tags += 1
        ctx.report_counts(dict(counts))
    counts["listed_removed_pass_b"] = len(removed_b)
    emptied_a = {key for key in safety_cut if not args_of[key]}
    counts["listed_emptied_pass_a"] = len(emptied_a)

    # one estimate for the stage, not one per call: each call's total is read from its own log once
    # it returns (a lone call also has the live watcher), and n_services is the total over every
    # call. The pool's threads report here, so the sum and the report are taken under one lock.
    lock = threading.Lock()
    totals: dict[str, int] = {}                  # a call's Pass A log -> its total requests

    def note_total(log_a: str, total: int) -> None:
        with lock:
            if log_a in totals:     # the watcher and the read after the call can both get here
                return
            totals[log_a] = total
            _record_pass_a_stats(counts, sum(totals.values()), len(urls), ctx.report_counts)

    def read_total(job: _Job) -> None:
        log = ctx.run_dir / job.log_a
        if log.exists():
            got = first_nuclei_stats(log.read_text(errors="replace"))
            if got is not None:
                note_total(job.log_a, got[1])

    stop = threading.Event()
    lone = jobs[0] if len(jobs) == 1 else None
    watcher = threading.Thread(target=_watch_stats,
                               args=(ctx.run_dir / lone.log_a,
                                     lambda total: note_total(lone.log_a, total), stop),
                               daemon=True, name="nuclei-pass-a-stats") if lone else None
    if watcher is not None:
        watcher.start()

    def pass_a_args(job: _Job, ask: list[str]) -> list[str]:
        args = [a for url in ask for a in ("-u", url)]
        return (args + job.pin + args_of[id(job)]
                + ["-jle", job.out_a, "-stats", "-si", "30", "-nc"])

    def pass_b_args(job: _Job, ask: list[str]) -> list[str]:
        split = per_device and not fallback and id(job) not in as_jobs
        return ([a for url in ask for a in ("-u", url)] + job.pin
                + ([a for path in pass_b[id(job)].paths for a in ("-t", path)] if split else ["-as"])
                # a -t list call (B1) also asks for -stats, which only prints: nuclei writes its request
                # total at the interval and once more as it exits, so a short call is counted too
                # (NEXT 58 e). An -as call (today, R18, PASSB-3) keeps main's argv exactly (R2).
                + ["-jle", job.out_b] + (["-stats", "-si", "30"] if split else []) + ["-nc"])

    def nuclei_rows(rows) -> None:
        """624d1: the race's not-checked rows into the stage's counts (threads report under the lock)."""
        if not rows:
            return
        with lock:
            note_not_checked(counts, rows)
            ctx.report_counts(dict(counts))

    def call(args_of, items, log: str) -> tuple[int | None, list, bool]:
        """One nuclei call over `items` (rc, items asked, made). 624d1: its own `except QuietRefused`
        drops the quiet items and re-calls ONCE (`_recall_after`). A None rc is the guard's kill at
        NUCLEI_TIMEOUT; `made` False means no call was made (the quiet race left nothing, or a second
        refusal), never a timeout."""
        started = time.monotonic()
        try:
            rc = ctx.guard.call("nuclei", args_of(items), log, timeout=NUCLEI_TIMEOUT)
            return rc, items, True
        except QuietRefused:                # the race: drop the quiet URLs, ONE re-call
            return _recall_after(ctx.guard, "nuclei", items, _url_ip, args_of, log, started,
                                 NUCLEI_TIMEOUT, nuclei_rows)
        except subprocess.TimeoutExpired:
            return None, items, True

    # a failing call is that job's verdict, not a stop order for the rest of the run: every job of
    # the device runs whatever the earlier ones did, a failed name's partial lines are still renamed
    # to it (they are that name's answer too), and the refusals are collected to say at the end who
    # actually failed. A device whose Pass A failed gets no Pass B (as a failed Pass A always did).
    # A call the guard killed at NUCLEI_TIMEOUT ends its device's turn and keeps what it got through
    # (its partial lines renamed too); the other devices go on.
    failures_a: list[tuple[_Job, int]] = []
    failures_b: list[tuple[_Job, int]] = []
    timeouts_a: list[_Job] = []
    timeouts_b: list[_Job] = []
    ran_b = threading.Event()
    ran_b_logs: list[str] = []      # every Pass B call's log, for the stage's request total
    abort = threading.Event()        # a call raised (a refusal, a stop): no device calls again
    # NEXT 440: the give-up budget, None = applied; else the words why not (another nuclei version: the calls as before)
    budget_off = giveups.version_check("nuclei", _nuclei_version(ctx))
    stopped: dict[tuple[str, int], dict] = {}     # (address, port) -> its row; under `lock`
    budget = {"calls": 0, "urls": 0}             # calls not made, -u pairs struck from calls made; under `lock`

    def publish_budget() -> None:
        """The budget's record into the stage's own counts (call under `lock`). 440 r0 SHOULD-2: kept live, so a Stop, a
        closed window or a refusal (the pipeline keeps the last reported counts) still hands the rows to giveups."""
        if budget_off is not None:
            counts["give_up_budget"] = f"not applied: {budget_off}"
            return
        counts.update({"give_up_budget": "applied",
                       "give_up_stopped": [row | {"skipped": sorted(row["skipped"])} for _sock, row in
                                           sorted(stopped.items(), key=lambda kv: (_sort_key(kv[0][0]), kv[0]))],
                       "give_up_skipped_calls": budget["calls"], "give_up_skipped_urls": budget["urls"]})

    with lock:
        publish_budget()

    def still_asked(job: _Job) -> list[str]:
        """The job's -u list minus every quiet address (NEXT 624b: each copied into the stage's not-checked rows, so a
        mark landing mid-stage never reaches a call; scale and today both come through here) and every socket an
        earlier call gave up on (each struck service noted on its row)."""
        quiet = quiet_snapshot(ctx.guard)
        base = [u for u in job.ask if not _quiet_url(u, quiet)]
        rows = []
        for u in job.ask:
            ip = _url_ip(u)
            if ip and _quiet_url(u, quiet):     # r1 nit 7: a row always names an address
                rows.append({"item": ip, "why": QUIET})
        if rows:
            with lock:
                note_not_checked(counts, rows)
                ctx.report_counts(dict(counts))
        if budget_off is not None:
            return list(base)
        if not base:
            return []                 # every URL it would ask is quiet: no call and no give-up-budget entry
        service = {p.ip_url: p.name_url for p in job.probes}
        with lock:
            ask = [u for u in base if _socket(u) not in stopped]
            for u in base:
                if _socket(u) in stopped:
                    stopped[_socket(u)]["skipped"].add(service.get(u, u))
            if not ask:
                budget["calls"] += 1
            else:
                budget["urls"] += len(base) - len(ask)
            if len(ask) < len(base):
                publish_budget()
                ctx.report_counts(dict(counts))
        return ask

    def note_stops(job: _Job, ask: list[str], log: str, start: int, which: str) -> None:
        """Every socket this call's own log (what it appended from byte `start`) says nuclei gave up on, and the call
        itself asked, is stopped from now on."""
        if budget_off is not None:
            return
        found = _gave_up_on(_appended(ctx.run_dir / log, start), ask)
        with lock:
            new = False
            for sock, times in found:
                if sock not in stopped:
                    stopped[sock] = {"ip": sock[0], "port": sock[1], "after": f"{job.label} pass {which}",
                                     "times": times, "skipped": set()}
                    new = True
            if new:
                publish_budget()
                ctx.report_counts(dict(counts))

    def run_device(unit: list[_Job]) -> None:
        """One device's calls, one after another: every job's Pass A, then every job's Pass B."""
        failed = False
        # MINOR-3 (624d1): under today a job whose Pass A was not run (the quiet race: no_time, quiet,
        # quiet_refused) gets NO Pass B over the same unchecked URLs; on main a failed Pass A never got
        # one either. Scale ends the whole device's turn below instead.
        no_pass_b: set[int] = set()
        for job in unit:
            if abort.is_set():
                return
            if id(job) in emptied_a:        # NEXT 352: every template it had is on the list
                continue
            ask = still_asked(job)
            if not ask:                     # NEXT 440: every socket it asks was given up on: no call at all
                continue
            start = _size(ctx.run_dir / job.log_a)
            rc, asked, made = call(lambda items, job=job: pass_a_args(job, items), ask, job.log_a)
            if not made:                    # 624d1: the quiet race ended this device's turn
                if per_device:
                    return
                no_pass_b.add(id(job))      # MINOR-3: this job's Pass A was not made: no Pass B
                continue
            note_stops(job, asked, job.log_a, start, "A")
            if job.name is not None:
                _rename_held(ctx.guard, ctx.run_dir / job.out_a, job.probes)
            read_total(job)
            with lock:
                if rc is None:
                    timeouts_a.append(job)
                    return
                if rc != 0:
                    failures_a.append((job, rc))
                    failed = True
        if failed:
            return
        for job in unit:
            if abort.is_set():
                return
            if id(job) in no_pass_b:        # MINOR-3: Pass A was not made for this job: no Pass B
                continue
            if per_device and not fallback and id(job) not in pass_b and id(job) not in as_jobs:
                continue
            ask = still_asked(job)
            if not ask:                     # NEXT 440: every socket it asks was given up on: no call at all
                continue
            ran_b.set()
            if per_device and not fallback and id(job) not in as_jobs:
                with lock:
                    ran_b_logs.append(job.log_b)
            start = _size(ctx.run_dir / job.log_b)
            rc, asked, made = call(lambda items, job=job: pass_b_args(job, items), ask, job.log_b)
            if not made:                    # 624d1: the quiet race ended this device's turn
                if per_device:
                    return
                continue
            note_stops(job, asked, job.log_b, start, "B")
            if job.name is not None:
                _rename_held(ctx.guard, ctx.run_dir / job.out_b, job.probes)
            with lock:
                if rc is None:
                    timeouts_b.append(job)
                    return
                if rc != 0:
                    failures_b.append((job, rc))

    try:
        if per_device:      # one pool task per device, as many at once as the run's nuclei slots
            with ThreadPoolExecutor(max_workers=slots_of(ctx.intensity, "nuclei"),
                                    thread_name_prefix="nuclei-device") as pool:
                futures = [pool.submit(run_device, unit) for unit in units]
                try:
                    for future in as_completed(futures):
                        future.result()
                except BaseException:   # broad: a refusal or a stop aborts every call, then re-raises
                    abort.set()
                    for future in futures:
                        future.cancel()
                    raise
        else:
            for unit in units:
                run_device(unit)
    finally:
        stop.set()
        if watcher is not None:
            watcher.join(timeout=1)

    # the threads finish in any order; every list below is in the jobs' own order
    timed_out = [job for job in jobs if any(job is t for t in timeouts_a + timeouts_b)]

    def said(found: list[tuple[_Job, int]]) -> str:
        rcs = {id(job): rc for job, rc in found}
        return ", ".join(f"{job.label} exited {rcs[id(job)]}" for job in jobs if id(job) in rcs)

    with lock:
        publish_budget()
    if timeouts_b:
        counts["pass_b_timed_out"] = True
    if per_device and timed_out:
        counts["timed_out"] = [job.label for job in timed_out]
    # a Pass A that failed or a kill leaves Pass B's words as they are (not run), never a count of nothing
    b_done = ran_b.is_set() and not timeouts_b
    if per_device:
        b_done = not (failures_a or timeouts_a or timeouts_b or failures_b)
    if b_done:
        # Pass B's request total over its -t list calls, each from its own -stats line. An -as call
        # prints none (R2), so a run with one, or a log without the line, stays "not available"
        # rather than an undercount.
        if per_device and not fallback and not as_jobs:
            b_totals = [first_nuclei_stats(_text(ctx.run_dir / log)) for log in ran_b_logs]
            counts["pass_b_total_requests"] = ("not available" if any(t is None for t in b_totals)
                                               else sum(t[1] for t in b_totals))
        if per_device and not fallback:
            # a PASSB-3 -as call picks its own tags: the services nuclei skipped are in its own log
            skipped = sum(parse_services_without_tags(
                (ctx.run_dir / job.log_b).read_text(errors="replace"))
                for job in jobs if id(job) in as_jobs and (ctx.run_dir / job.log_b).is_file())
            counts["pass_b_services_without_tags"] = without_tags + skipped
        else:   # under a scale fallback every device ran main's -as: its own logs hold the real count
            counts["pass_b_services_without_tags"] = _pass_b_skips(ctx.run_dir)
        if per_device and not fallback:
            counts["pass_b_unmapped_tech"] = dict(sorted(unmapped_tech.items()))
            counts["pass_b_unmapped_templates"] = dict(sorted(unmapped_templates.items()))
            counts["pass_b_as_fallback"] = {n: len(d) for n, d in sorted(as_devices.items())}
    # what the passes got through before a failure or a kill is still worth merging
    if shared:
        _copy_shared(ctx.run_dir, shared)
    _publish_findings(counts, ctx.run_dir)
    if b_done:
        ctx.report_counts(dict(counts))
    if not per_device:      # one call per name over every address: main's verdicts, in its order
        if timed_out:
            return StageResult("failed", reason=timeout_reason(NUCLEI_TIMEOUT), counts=counts)
        if failures_a:
            return StageResult("failed", reason="nuclei pass A failed: " + said(failures_a),
                               counts=counts)
        if failures_b:
            return StageResult("failed", reason=f"nuclei pass B exited {failures_b[-1][1]}",
                               counts=counts)
        return StageResult("done", counts=counts)
    problems = []
    if timed_out:
        problems.append(f"{timeout_reason(NUCLEI_TIMEOUT)}: "
                        + ", ".join(job.label for job in timed_out))
    if failures_a:
        problems.append("nuclei pass A failed: " + said(failures_a))
    if failures_b:
        problems.append("nuclei pass B failed: " + said(failures_b))
    if problems:
        return StageResult("failed", reason="; ".join(problems), counts=counts)
    return StageResult("done", counts=counts)
