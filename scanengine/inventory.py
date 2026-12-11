"""Merge stage outputs into one record per device. Reads run files, returns plain dicts.

Merge rule: same MAC, or same NetBIOS name AND a shared TLS certificate SHA-1 (a two-NIC PC
running AnyDesk: 12 Nov .129/.227). A NetBIOS name alone is not enough, because generic names
such as ADMIN repeat, so a name-only match is only noted as a possible duplicate. Names are
compared case-insensitively and reported as the host sent them.

Wazuh coverage: every device carries `wazuh_checked`, whether this run wrote an agent register at
all. A skipped or failed wazuh stage then reads as "unknown", not as "no agent" on every device.
A device gets the registered agent whose address it answered on, whatever that agent's status, so
"installed but not reporting" is visible; "monitored" means an active agent (agent_active). When
several registrations share an address (DHCP hands it on, a PC is re-enrolled) the active one wins,
then the freshest keepalive, and the rest are kept under `other_agents`, so recent ones show.

Staleness (FM1) is the other half of that rule: an agent that is not active and has not been seen
for STALE_AGENT_DAYS before the run's own start (run.json, through coverage.age_days — an unknown
keepalive on an agent that never reported counts as stale) has lost its address to whatever answers
there now, so it is never assigned. The device has no agent (`absent`) and the registration is kept
under `previous_agents` instead: "this address was last used by that agent". A stale agent whose
address answered is `address_reused` in `fleet`, not `seen_online`, so a camera that took a dark
agent's old DHCP lease stops reading as a host with an agent installed but not reporting.

A CDN's edge: when one of a device's web services answers with the evidence `config/cdn.yml`
names, the device carries `cdn` (that label) and `cdn_names` (the names the edge answered for), so
the report can say the answer is an edge and that its ports describe the edge and not the origin;
its web row carries the name it was answered under next to the label. Nothing labelled, or no
table: `cdn` is None, `cdn_names` is empty, no web row claims an edge, and the device reads as it
did before the table existed.
"""
import json
import re
from collections import defaultdict
from itertools import combinations
from pathlib import Path

from scanengine import cdn, webgroup
from scanengine.oui import vendor
from scanengine.parsers import clean_cert, parse_httpx, parse_nuclei, testssl_capped
from scanengine.run import check_schema, hypervisor_record
from scanengine.scope import Scope, ip_key
from scanengine.wazuh import parse_pipe_register, register_unreadable

AGENTS_JSON = "wazuh_agents.json"     # the wazuh stage writes it; absent means no coverage
AGENTS_TXT = "wazuh_agents.txt"       # M1 runs and import-harness folders hold the raw register
ACTIVE = "active"                     # the one connection status that means "monitored"
STALE_AGENT_DAYS = 7                  # longer than this dark and the address has moved on (FM1)


KNOWN_STATUSES = (ACTIVE, "disconnected", "never_connected", "pending")   # the register's words the scanner reads
UNKNOWN = "unknown"                   # any other word: never monitored (NEXT 429 O2)
SHOWN_WORD = 40                       # the most of an unknown word a page shows


def agent_status(device: dict) -> str:
    """The device's agent state as the rules and pages name it: `absent` with no registered agent,
    else its status. A record without one predates statuses, when only active agents were mapped.
    NEXT 429 O2: a status that is none of KNOWN_STATUSES (a newer Wazuh state, a garbled register,
    an empty word) is `unknown`, which no rule reads as monitored; the record keeps the raw word."""
    agent = device.get("wazuh")
    if not isinstance(agent, dict):
        return "absent"
    if "status" not in agent:
        return ACTIVE
    status = agent["status"]
    return status if status in KNOWN_STATUSES else UNKNOWN


def agent_status_text(device: dict) -> str:
    """agent_status for a page: an unknown status with the register's own word beside it, `unknown (<word>)`,
    the word cut to SHOWN_WORD characters with anything unprintable as `?` (it is free text from the manager)."""
    status = agent_status(device)
    raw = device["wazuh"].get("status") if status == UNKNOWN else None
    if not isinstance(raw, str) or not raw.strip():
        return status
    return f"{UNKNOWN} ({''.join(c if c.isprintable() else '?' for c in raw[:SHOWN_WORD])})"


def agent_active(device: dict) -> bool:
    """Monitored: an agent is registered on the device's address and reporting."""
    return agent_status(device) == ACTIVE


NOT_REPORTING = ("disconnected", "never_connected", "pending")


def agent_not_reporting(device: dict) -> bool:
    """Installed, not reporting: a registered agent in one of the register's own silent states. An `unknown` status is
    not this (NEXT 432 N6): the scanner does not know what that word means, so it is counted and shown apart."""
    return isinstance(device.get("wazuh"), dict) and agent_status(device) in NOT_REPORTING


def agent_status_unknown(device: dict) -> bool:
    """Installed, status unknown: a registered agent whose status is none of KNOWN_STATUSES (NEXT 429 O2, 432 N6)."""
    return isinstance(device.get("wazuh"), dict) and agent_status(device) == UNKNOWN


def _rank(agent: dict) -> tuple:
    """Sort key, best first: the active registration, then the freshest keepalive."""
    keep = agent.get("last_keepalive")
    return (agent.get("status") != ACTIVE, -(keep if isinstance(keep, int) else 0))


def _age(keepalive, reference: int | None) -> int | None:
    """coverage.age_days, the one age helper the engine has. Imported in the function, not at the
    top: coverage reads rules, and rules reads this module, so a top-level import is a cycle."""
    from scanengine.coverage import age_days          # noqa: PLC0415 - the cycle, see above
    return age_days(keepalive, reference)


def is_stale(agent: dict, reference: int | None) -> bool:
    """FM1: an agent that is not active and has not been seen for more than STALE_AGENT_DAYS before
    the run's start no longer stands for the address it registered on. The age is the run's own
    (`_age`, from run.json's `started`, never the wall clock), so a rebuild says the same thing; a
    non-active agent with no keepalive at all has never reported, which is stale by the same rule.
    No run start to measure from (an M1 folder, a hand-built register) says nothing: every agent is
    judged as it was before this rule existed."""
    if agent.get("status") == ACTIVE or reference is None:
        return False
    keep = agent.get("last_keepalive")
    if isinstance(keep, bool) or not isinstance(keep, int):
        return True                                   # never reported: no proof it is still there
    age = _age(keep, reference)
    return age is not None and age > STALE_AGENT_DAYS


def _run_reference(run_dir: Path) -> int | None:
    """run.json's `started` as epoch seconds: the clock staleness is measured to. None when the
    folder holds no run.json or none worth reading."""
    try:
        raw = json.loads((run_dir / "run.json").read_text())
        check_schema(raw, run_dir / "run.json")    # a newer major reads as unreadable (SCH1)
        started = raw.get("started")
    except (OSError, ValueError, AttributeError):
        return None
    from scanengine.coverage import run_epoch         # noqa: PLC0415 - see _age
    return run_epoch(started)


def _hypervisors(run_dir: Path) -> dict:
    """run.json `hypervisor`, read fail-closed (run.hypervisor_record); {} when the folder has none worth reading."""
    try:
        raw = json.loads((run_dir / "run.json").read_text())
        check_schema(raw, run_dir / "run.json")
        value = raw.get("hypervisor")
    except (OSError, ValueError, AttributeError):
        return {}
    return hypervisor_record(value) if value is not None else {}


# the most careful first: a device whose addresses disagree reads the verdict that probes it least
HV_CAREFUL = ("confirmed", "kept", "reading", "cleared")


def hypervisor_of(record: dict, ips) -> dict | None:
    """HYPERVISOR-CHECK-30N: one device's hypervisor read, from the run's record (already read fail-closed): the
    entry of its addresses with the most careful verdict (HV_CAREFUL), as {verdict, kinds, why[, product][, requests]}; None when
    none of its addresses was a candidate."""
    entries = [record[ip] for ip in ips if ip in record]
    if not entries:
        return None
    pick = min(entries, key=lambda e: HV_CAREFUL.index(e["verdict"]))
    out = {"verdict": pick["verdict"], "kinds": pick.get("kinds") if isinstance(pick.get("kinds"), list) else [],
           "why": str(pick.get("why", ""))}
    if pick["verdict"] == "confirmed" and isinstance(pick.get("product"), dict):
        out["product"] = dict(pick["product"])
    # round 5d: the kinds a kind-unread keep could not read, for its words; only a list of words
    if isinstance(pick.get("unread_kinds"), list) and all(isinstance(k, str) for k in pick["unread_kinds"]):
        out["unread_kinds"] = list(pick["unread_kinds"])
    # review 7d987276 M2: the device's requests, summed over its addresses; any count missing or not a plain count: none
    counts = [e.get("requests") for e in entries]
    if all(type(n) is int and n >= 0 for n in counts):
        out["requests"] = sum(counts)
    return out


def _raw_status(agent: dict):
    """The register's own status word, kept as it came (NEXT 429 O2: an empty or unknown word reads `unknown` in
    agent_status, never active). Every register format since statuses carries one, so a row without it is no legacy
    row: it reads unknown too (safety r0 M3, pen 2 Dec). The legacy case is an older inventory's device record, which
    agent_status still reads active."""
    return agent.get("status", "")


def _brief(agent: dict) -> dict:
    """One registration as another device's record of it: enough to say who last used the address."""
    return {"id": agent["id"], "name": agent["name"],
            "status": _raw_status(agent), "last_keepalive": agent.get("last_keepalive")}


def _pick(candidates: list[dict], reference: int | None = None) -> tuple[dict | None, list[dict]]:
    """The registration a device is given and the ones it shares an address with, as
    (wazuh, previous_agents). A stale registration (FM1) is never assigned: it goes to
    previous_agents, which says what the address was last used by, whatever else the device got."""
    stale, fresh = [], []
    for a in candidates:
        (stale if is_stale(a, reference) else fresh).append(a)
    stale.sort(key=_rank)
    wazuh = None
    if fresh:
        best, *rest = sorted(fresh, key=_rank)
        wazuh = {"id": best["id"], "name": best["name"], "os": best.get("os", ""),
                 "status": _raw_status(best),
                 "last_keepalive": best.get("last_keepalive"),
                 "other_agents": [_brief(a) for a in rest]}
    return wazuh, [_brief(a) for a in stale]


def fleet(run_dir: Path, devices: list[dict]) -> dict | None:
    """The register as a whole, beside this scan: how many agents are registered, how many report,
    and every one that does not — with whether its last address answered in this scan (its device
    id, or None). None when the run holds no register: nothing can be claimed either way.

    An address answering is not the agent being seen (FM1): a stale registration's address is
    `address_reused`, not `seen_online`, so a dark agent whose old lease now serves a camera is not
    reported as an agent that was seen online in this scan."""
    agents = _agents(run_dir)
    if agents is None:
        return None
    reference = _run_reference(run_dir)
    owner = {ip: d["id"] for d in devices if isinstance(d, dict)
             for ip in d.get("ips") or [] if isinstance(ip, str)}
    silent = []
    for a in agents:
        if a.get("status") == ACTIVE:
            continue
        answered, stale = a["ip"] in owner, is_stale(a, reference)
        silent.append({"id": a["id"], "name": a["name"], "ip": a["ip"],
                       "status": a.get("status") or "", "last_keepalive": a.get("last_keepalive"),
                       "seen_online": answered and not stale,
                       "address_reused": bool(answered and stale),
                       "device": owner.get(a["ip"])})
    silent.sort(key=lambda a: (not a["seen_online"], str(a["status"] or ""),
                               str(a["name"] or "").lower()))
    return {"registered": len(agents), "active": len(agents) - len(silent),
            "not_reporting": len(silent), "seen_online": sum(a["seen_online"] for a in silent),
            "agents": silent}


def netbios_name(hostscripts: dict) -> str | None:
    m = re.search(r"NetBIOS name: ([^,\s]+)", hostscripts.get("nbstat", ""))
    return m.group(1) if m else None


def _scripts(port: dict) -> dict:
    """A port record's script output; anything but a block of it says nothing, it does not raise.
    Every other optional key of a `ports.json` record is read this way (`_records` takes service,
    product, version and cpes with `.get`), as `scanengine/webcarry.py:134-159` reads the same file:
    a record written without a script block — a port listing that ran no scripts, a hand-edited or
    harness-supplied artefact, one from before a key existed — carries no name, which is an answer,
    not a broken run."""
    scripts = port.get("scripts")
    return scripts if isinstance(scripts, dict) else {}


def rdp_name(ports: list[dict]) -> str | None:
    for p in ports:
        m = re.search(r"Target_Name: (\S+)", _scripts(p).get("rdp-ntlm-info", ""))
        if m:
            return m.group(1)
    return None


def tls_names(ports: list[dict]) -> list[str]:
    names = set()
    for p in ports:
        m = re.search(r"commonName=([^/\n]+)", _scripts(p).get("ssl-cert", ""))
        if m:
            names.add(m.group(1).strip())
    return sorted(names)


def smb_signing(hostscripts: dict, nxc: dict | None = None) -> str | None:
    """NetExec's answer when the smb stage has one (it asks the server directly), else nmap's
    smb2-security-mode script."""
    if nxc is not None and isinstance(nxc.get("signing"), bool):
        return "required" if nxc["signing"] else "not-required"
    out = hostscripts.get("smb2-security-mode", "")
    if "not required" in out:
        return "not-required"
    return "required" if "required" in out else None


def smb_facts(nxc: dict | None) -> dict | None:
    """The smb stage's fingerprint as a device carries it; None = no record (not checked, or no
    answer), which rule conditions treat as neither state."""
    if nxc is None:
        return None
    return {k: nxc.get(k) for k in ("domain", "os", "smbv1", "null_auth", "dc")}


def _load(run_dir: Path, name: str, default):
    path = run_dir / name
    return json.loads(path.read_text()) if path.exists() else default


FILTERED_JSON = "filtered.json"   # NEXT 512: ports nmap saw filtered, never probed (stages/ports.py)


def _filtered_ports(run_dir: Path) -> dict[str, list[dict]]:
    """NEXT 512: {ip: [port record, ...]} a filter gave no reply on. Only a well-formed list of port
    dicts with an int port is read; anything else is no filtered data, never an error.

    Safety MINOR 2: a row whose proto is not a str is not a row (it would break the later sort), and
    cpes is kept only when it is a list (a scalar is corrupt data, not something to iterate)."""
    raw = _load(run_dir, FILTERED_JSON, {})
    if not isinstance(raw, dict):
        return {}
    out = {}
    for ip, rows in raw.items():
        if not isinstance(ip, str) or not isinstance(rows, list):
            continue
        kept = [{**{k: p.get(k, "") for k in ("port", "service", "product", "version")},
                 "proto": p.get("proto") or "tcp",
                 "cpes": [c for c in p["cpes"] if isinstance(c, str)]
                          if isinstance(p.get("cpes"), list) else []}
                for p in rows if isinstance(p, dict) and type(p.get("port")) is int
                and isinstance(p.get("proto", "tcp"), str)]
        if kept:
            out[ip] = kept
    return out


def _agents(run_dir: Path) -> list[dict] | None:
    """The agent register this run holds, newest format first; None when the stage wrote neither
    file, which is the one thing that makes `wazuh_checked` false. The old text format (M1 and
    import-harness folders; no stage read it) is judged here by the stage's own rule (NEXT 432 OD-1): a
    file whose lines are mostly not rows, or that starts with a UTF-16 byte order mark (NIT-1), is no
    register, so None ("not checked") rather than an empty register (every device "no agent", uncounted)."""
    if (run_dir / AGENTS_JSON).exists():
        return json.loads((run_dir / AGENTS_JSON).read_text())
    if (run_dir / AGENTS_TXT).exists():
        # bytes, decoded here: read_text() would turn a lone "\r" in an OS name into a line end (safety r0 M1)
        raw = (run_dir / AGENTS_TXT).read_bytes()
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            return None
        register = parse_pipe_register(raw.decode("utf-8", "replace"))
        return None if register_unreadable(register) else list(register)
    return None


def _merged_ports(versions_entry: dict, seen: list[dict]) -> list[dict]:
    """The versions entries first (they carry service/product/scripts/cert), then every port the
    port-listing stage saw that the version pass did not re-confirm, so no port is lost."""
    detailed = versions_entry.get("ports") or []
    known = {(p["port"], p["proto"]) for p in detailed}
    return detailed + [p for p in seen if (p["port"], p["proto"]) not in known]


def _tls_port(p: dict) -> bool:
    """NEXT 353 r1: a tcp port nmap saw TLS on: an ssl tunnel, a service named https or ssl*, or an ssl-cert table."""
    svc = p.get("service") if isinstance(p.get("service"), str) else ""
    return (p.get("proto", "tcp") == "tcp" and type(p.get("port")) is int
            and (p.get("tunnel") == "ssl" or "https" in svc or svc.startswith("ssl") or isinstance(p.get("cert"), dict)))


TLS_CERTS_KEY = "certs"      # SPEC 353-S2: tls.json's one key that is not an address (stages/tls.py writes it)


def _tls_certs(tls_json) -> dict[str, list[dict]]:
    """SPEC 353-S2: {ip: [{ip, port, cert}]} from tls.json's "certs" list (the tls stage's testssl certificate reads), each
    row re-checked: a dict with a str address, a real port and a cert object parsers.clean_cert accepts whole; anything
    else is dropped, never printed and never an error. An older tls.json (no key) or a value that is not a list: none."""
    rows = tls_json.get(TLS_CERTS_KEY) if isinstance(tls_json, dict) else None
    out: dict[str, list[dict]] = defaultdict(list)
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        ip, port, cert = r.get("ip"), r.get("port"), clean_cert(r.get("cert"))
        if isinstance(ip, str) and type(port) is int and 0 < port < 65536 and cert is not None:
            out[ip].append({"ip": ip, "port": port, "cert": cert})
    return out


def _records(run_dir: Path, oui_table: dict, cdn_table: cdn.Table) -> dict[str, dict]:
    ports = _load(run_dir, "ports.json", {})
    filtered = _filtered_ports(run_dir)          # NEXT 512
    versions = _load(run_dir, "versions.json", {})
    smb = _load(run_dir, "smb.json", {})
    tls_issues = _load(run_dir, "tls.json", {})
    tls_certs = _tls_certs(tls_issues)            # SPEC 353-S2: after nmap's rows, so nmap's fields win (certs._merged)
    ssh = _load(run_dir, "ssh.json", {})
    agents = defaultdict(list)            # every registration, by the address it last used
    for a in _agents(run_dir) or []:
        agents[a["ip"]].append(a)
    web, fresh, carried = defaultdict(set), defaultdict(set), defaultdict(dict)
    nuclei = parse_nuclei(run_dir / "nuclei.jsonl")      # the dropped lines are the stage's news
    web_services = webgroup.services(nuclei)             # NEXT 335: each check's lines on one service as one entry
    for f in nuclei:
        web[f["ip"]].add(f["template"])
        if f.get("carried_from"):           # copied from an earlier run (incremental web)
            carried[f["ip"]][f["template"]] = {"carried_from": f["carried_from"],
                                               "checked_in": f.get("checked_in") or f["carried_from"]}
        else:
            fresh[f["ip"]].add(f["template"])
    http = defaultdict(list)
    edges = cdn.edges(run_dir, cdn_table)      # which answered URLs are a CDN's edge
    for row in parse_httpx(run_dir / "httpx.json"):
        served = {k: row[k] for k in ("port", "url", "status", "title", "webserver", "tech")}
        if row.get("tls"):                     # NEXT 353: the certificate fields httpx already read (bounded by the parser)
            served["tls"] = row["tls"]
        if row.get("name"):                    # a name call: which name this service answered for
            served["name"] = row["name"]
        if row["url"] in edges:                # and, when the table can say, that it is an edge
            served["cdn"] = edges[row["url"]]
        http[row["ip"]].append(served)
    records = {}
    for h in _load(run_dir, "hosts.json", []):
        ip = h["ip"]
        v = versions.get(ip, {})
        vports = _merged_ports(v, ports.get(ip, []))
        hostscripts = v.get("hostscripts", {})
        nxc = smb.get(ip)
        rows = http.get(ip, [])
        labels = [s["cdn"] for s in rows if "cdn" in s]     # labels its own web services were given
        names = sorted({s["name"] for s in rows if "cdn" in s and s.get("name")})
        records[ip] = {"mac": h.get("mac", ""), "vendor": vendor(h.get("mac", ""), oui_table),
                       # the ping reply's family hint (stages/discover.py); a run without ping, or
                       # without a reply, or one saved before the key existed, says nothing
                       "os_family_guess": h.get("os_family_guess"),
                       # nmap's nbstat first (it is the NetBIOS name service); nxc's SMB name next
                       "netbios": netbios_name(hostscripts) or (nxc or {}).get("name") or None,
                       "rdp": rdp_name(vports),
                       "tls": tls_names(vports),
                       "sha1": {p["cert_sha1"] for p in vports if p.get("cert_sha1")},
                       # NEXT 353 step 2: nmap's ssl-cert object per port (parsers._cert), with its address: certs.py
                       # checks it against the run start; build() drops a fragile address's rows
                       "certs": [{"ip": ip, "port": p["port"], "cert": p["cert"]} for p in vports
                                 if isinstance(p.get("cert"), dict) and p.get("proto", "tcp") == "tcp"]
                                + tls_certs.get(ip, []),
                       # r1: every TLS port nmap saw on this address (ssl tunnel, an https/ssl* name or a cert), so the
                       # annex can count the ones with no certificate data per address and port
                       "tls_ports": [{"ip": ip, "port": p["port"]} for p in vports if _tls_port(p)],
                       # version and cpes as nmap gave them (Task 13): the vulns step's input
                       # `unconfirmed` (UNCONF-MARK-1): naabu's port whose nmap group failed, kept
                       # with no version; present only when true, so a confirmed port reads as before
                       "ports": [{**{k: p.get(k, "") for k in ("port", "proto", "service", "product",
                                                              "version")},
                                  "cpes": [c for c in p.get("cpes") or [] if isinstance(c, str)],
                                  **({"unconfirmed": True} if p.get("unconfirmed") is True else {})}
                                 for p in vports],
                       # NEXT 512: ports a filter gave no reply on. Informational only: no rule or
                       # deep stage reads this, so a filtered port stays out of ports[].
                       "filtered_ports": filtered.get(ip, []),
                       "smb_signing": smb_signing(hostscripts, nxc), "smb": smb_facts(nxc),
                       "agents": agents.get(ip, []),
                       "web": web.get(ip, set()), "web_services": web_services.get(ip, {}), "http": rows,
                       "cdn": labels[0] if labels else None, "cdn_names": names,
                       "web_fresh": fresh.get(ip, set()), "web_carried": carried.get(ip, {}),
                       # NEXT 396: a capped testssl id reads at its cap, also from an older run's tls.json
                       "tls_issues": [testssl_capped(i) if isinstance(i, dict) else i for i in tls_issues.get(ip, [])],
                       "ssh": ssh.get(ip, [])}
    return records


def _groups(records: dict[str, dict]) -> list[tuple[list[str], list[str]]]:
    parent = {ip: ip for ip in records}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    links, notes = [], []
    by_mac, by_name = defaultdict(list), defaultdict(list)
    for ip, r in records.items():
        if r["mac"]:
            by_mac[r["mac"].lower()].append(ip)
        if r["netbios"]:
            by_name[r["netbios"].upper()].append(ip)      # NetBIOS names are case-insensitive
    for mac, ips in by_mac.items():
        for a, b in combinations(sorted(ips, key=ip_key), 2):
            links.append((a, b, f"same MAC {mac}"))
    for ips in by_name.values():
        for a, b in combinations(sorted(ips, key=ip_key), 2):
            shared = records[a]["sha1"] & records[b]["sha1"]
            shown = records[a]["netbios"]              # report the name as the host sent it
            if shared:
                links.append((a, b, f"same NetBIOS name {shown} and TLS certificate SHA-1 {sorted(shared)[0][:12]}"))
            else:
                notes.append((a, b, f"same NetBIOS name {shown}, no shared certificate: possible duplicate, not merged"))
    for a, b, _ in links:
        ra, rb = find(a), find(b)
        if ra != rb:
            keep, drop = sorted((ra, rb), key=ip_key)
            parent[drop] = keep
    evidence = defaultdict(list)
    for a, b, why in links:
        evidence[find(a)].append(f"{b} merged with {a}: {why}")
    for a, b, why in notes:
        if find(a) == find(b):
            continue                      # already one device, so the name link is not a note
        for ip in (a, b):
            evidence[find(ip)].append(f"{a} / {b}: {why}")
    members = defaultdict(list)
    for ip in records:
        members[find(ip)].append(ip)
    return [(sorted(ips, key=ip_key), evidence[root]) for root, ips in members.items()]


def _first(values):
    return next((v for v in values if v), None)


def _carried(recs: list[dict]) -> dict:
    fresh = {t for r in recs for t in r["web_fresh"]}
    out = {}
    for r in recs:
        for t, tag in r["web_carried"].items():
            if t not in fresh:
                out.setdefault(t, tag)
    return dict(sorted(out.items()))


def _merge_filtered(lists) -> list[dict]:
    """NEXT 512: one filtered port per (port, proto) across a device's addresses, sorted."""
    by_key: dict[tuple, dict] = {}
    for rows in lists:
        for p in rows or []:
            by_key.setdefault((p["port"], p.get("proto", "tcp")), p)
    return [p for _, p in sorted(by_key.items())]


def build(run_dir: Path, oui_table: dict, scope: Scope,
          cdn_table: cdn.Table | None = None) -> list[dict]:
    """One record per device. `cdn_table` is the run's CDN edge table (scanengine.cdn); None is an
    empty one, so a caller that has no table to read labels nothing and adds no edge to a device."""
    records = _records(run_dir, oui_table, cdn_table if cdn_table is not None else cdn.Table())
    wazuh_checked = _agents(run_dir) is not None   # without a register neither state can be claimed
    reference = _run_reference(run_dir)            # the clock staleness is measured to (FM1)
    hv_record = _hypervisors(run_dir)              # HYPERVISOR-CHECK-30N: each candidate's read, fail-closed
    devices = []
    for ips, evidence in _groups(records):
        recs = [records[ip] for ip in ips]
        by_key: dict[tuple, dict] = {}
        for r in recs:
            for p in r["ports"]:
                held = by_key.get((p["port"], p["proto"]))
                if held is None or (held.get("unconfirmed") and not p.get("unconfirmed")):
                    by_key[(p["port"], p["proto"])] = p     # a confirmed sighting beats a marked one
        ports = list(by_key.values())
        # NEXT 353 step 2: never a fragile address's certificate, even when a versions file names it by mistake
        cert_rows = [c for ip in ips if not scope.is_fragile(ip) for c in records[ip]["certs"]]
        tls_ports = [t for ip in ips if not scope.is_fragile(ip) for t in records[ip]["tls_ports"]]
        wazuh, previous = _pick([a for r in recs for a in r["agents"]], reference)
        devices.append({
            "id": ips[0], "ips": ips, "macs": sorted({r["mac"].lower() for r in recs if r["mac"]}),
            "vendor": _first(r["vendor"] for r in recs) or "",
            # the guess of whichever member's TTL answered: a TTL settles no role (that stays None
            # until a rule or a stage says one)
            "os_family_guess": _first(r["os_family_guess"] for r in recs),
            "names": {"netbios": _first(r["netbios"] for r in recs), "rdp": _first(r["rdp"] for r in recs),
                      "tls": sorted({n for r in recs for n in r["tls"]})},
            "ports": sorted(ports, key=lambda p: (p["proto"], p["port"])),
            # NEXT 512: one entry per (port, proto); an open/unconfirmed sighting wins over filtered
            "filtered_ports": [p for p in _merge_filtered([r["filtered_ports"] for r in recs])
                               if (p["port"], p.get("proto", "tcp")) not in {(q["port"], q.get("proto", "tcp"))
                                                                             for q in ports}],
            "smb_signing": _first(r["smb_signing"] for r in recs),
            "smb": _first(r["smb"] for r in recs),
            "wazuh": wazuh, "wazuh_checked": wazuh_checked,
            # FM1: registrations that were already too dark to assign when this run started: the
            # address answered, but for this device those agents are someone else's history
            "previous_agents": previous,
            "web": sorted({t for r in recs for t in r["web"]}),
            # NEXT 335: {check: [{ip, port, results}]}, each check's nuclei lines on one service folded into one entry (webgroup)
            "web_services": webgroup.merge([r["web_services"] for r in recs]),
            # templates whose every match on this device was carried from an earlier run, not
            # re-checked in this one: {template: {carried_from, checked_in}}
            "web_carried": _carried(recs),
            "http": sorted((h for r in recs for h in r["http"]), key=lambda h: (h["port"], h["url"])),
            # a CDN's edge, said by the response of one of this device's own web services (cdn.py):
            # the label, and the names that edge answered for
            "cdn": _first(r["cdn"] for r in recs),
            "cdn_names": sorted({n for r in recs for n in r["cdn_names"]}),
            "tls_issues": [i for r in recs for i in r["tls_issues"]],
            "ssh": [a for r in recs for a in r["ssh"]],
            "fragile": any(scope.is_fragile(ip) for ip in ips),
            "hypervisor": hypervisor_of(hv_record, ips),
            "role": None, "evidence": evidence,
            # present only when there is one, so a device without certificate data reads as before
            **({"certs": cert_rows} if cert_rows else {}), **({"tls_ports": tls_ports} if tls_ports else {})})
    return sorted(devices, key=lambda d: ip_key(d["id"]))
