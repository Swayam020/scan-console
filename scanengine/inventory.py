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
then the freshest keepalive, and the rest are kept under `other_agents`, so stale ones show.
"""
import json
import re
from collections import defaultdict
from itertools import combinations
from pathlib import Path

from scanengine.oui import vendor
from scanengine.parsers import parse_httpx, parse_nuclei
from scanengine.scope import Scope, ip_key
from scanengine.wazuh import parse_agents

AGENTS_JSON = "wazuh_agents.json"     # the wazuh stage writes it; absent means no coverage
AGENTS_TXT = "wazuh_agents.txt"       # M1 runs and import-harness folders hold the raw register
ACTIVE = "active"                     # the one connection status that means "monitored"


def agent_status(device: dict) -> str:
    """The device's agent state as the rules and pages name it: `absent` with no registered agent,
    else its status. A record without one predates statuses, when only active agents were mapped."""
    agent = device.get("wazuh")
    if not isinstance(agent, dict):
        return "absent"
    status = agent.get("status")
    return status if isinstance(status, str) and status else ACTIVE


def agent_active(device: dict) -> bool:
    """Monitored: an agent is registered on the device's address and reporting."""
    return agent_status(device) == ACTIVE


def _rank(agent: dict) -> tuple:
    """Sort key, best first: the active registration, then the freshest keepalive."""
    keep = agent.get("last_keepalive")
    return (agent.get("status") != ACTIVE, -(keep if isinstance(keep, int) else 0))


def _pick(candidates: list[dict]) -> dict | None:
    """The registration a device is given, with the others it shares an address with."""
    if not candidates:
        return None
    best, *rest = sorted(candidates, key=_rank)
    return {"id": best["id"], "name": best["name"], "os": best.get("os", ""),
            "status": best.get("status") or ACTIVE, "last_keepalive": best.get("last_keepalive"),
            "other_agents": [{"id": a["id"], "name": a["name"], "status": a.get("status") or ACTIVE,
                              "last_keepalive": a.get("last_keepalive")} for a in rest]}


def fleet(run_dir: Path, devices: list[dict]) -> dict | None:
    """The register as a whole, beside this scan: how many agents are registered, how many report,
    and every one that does not — with whether its last address answered in this scan (its device
    id, or None). None when the run holds no register: nothing can be claimed either way."""
    agents = _agents(run_dir)
    if agents is None:
        return None
    owner = {ip: d["id"] for d in devices if isinstance(d, dict)
             for ip in d.get("ips") or [] if isinstance(ip, str)}
    silent = [{"id": a["id"], "name": a["name"], "ip": a["ip"], "status": a.get("status") or "",
               "last_keepalive": a.get("last_keepalive"), "seen_online": a["ip"] in owner,
               "device": owner.get(a["ip"])}
              for a in agents if a.get("status") != ACTIVE]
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


def _agents(run_dir: Path) -> list[dict] | None:
    """The agent register this run holds, newest format first; None when the stage wrote neither
    file, which is the one thing that makes `wazuh_checked` false. The unreadable-line count the old
    text format carries belongs to the stage that read it, not to a device record, so only the rows
    are kept here."""
    if (run_dir / AGENTS_JSON).exists():
        return json.loads((run_dir / AGENTS_JSON).read_text())
    if (run_dir / AGENTS_TXT).exists():
        return list(parse_agents((run_dir / AGENTS_TXT).read_text()))
    return None


def _merged_ports(versions_entry: dict, seen: list[dict]) -> list[dict]:
    """The versions entries first (they carry service/product/scripts/cert), then every port the
    port-listing stage saw that the version pass did not re-confirm, so no port is lost."""
    detailed = versions_entry.get("ports") or []
    known = {(p["port"], p["proto"]) for p in detailed}
    return detailed + [p for p in seen if (p["port"], p["proto"]) not in known]


def _records(run_dir: Path, oui_table: dict) -> dict[str, dict]:
    ports = _load(run_dir, "ports.json", {})
    versions = _load(run_dir, "versions.json", {})
    smb = _load(run_dir, "smb.json", {})
    tls_issues = _load(run_dir, "tls.json", {})
    ssh = _load(run_dir, "ssh.json", {})
    agents = defaultdict(list)            # every registration, by the address it last used
    for a in _agents(run_dir) or []:
        agents[a["ip"]].append(a)
    web, fresh, carried = defaultdict(set), defaultdict(set), defaultdict(dict)
    for f in parse_nuclei(run_dir / "nuclei.jsonl"):     # the dropped lines are the stage's news
        web[f["ip"]].add(f["template"])
        if f.get("carried_from"):           # copied from an earlier run (incremental web)
            carried[f["ip"]][f["template"]] = {"carried_from": f["carried_from"],
                                               "checked_in": f.get("checked_in") or f["carried_from"]}
        else:
            fresh[f["ip"]].add(f["template"])
    http = defaultdict(list)
    for row in parse_httpx(run_dir / "httpx.json"):
        http[row["ip"]].append({k: row[k] for k in ("port", "url", "status", "title", "webserver",
                                                    "tech")})
    records = {}
    for h in _load(run_dir, "hosts.json", []):
        ip = h["ip"]
        v = versions.get(ip, {})
        vports = _merged_ports(v, ports.get(ip, []))
        hostscripts = v.get("hostscripts", {})
        nxc = smb.get(ip)
        records[ip] = {"mac": h.get("mac", ""), "vendor": vendor(h.get("mac", ""), oui_table),
                       # nmap's nbstat first (it is the NetBIOS name service); nxc's SMB name next
                       "netbios": netbios_name(hostscripts) or (nxc or {}).get("name") or None,
                       "rdp": rdp_name(vports),
                       "tls": tls_names(vports),
                       "sha1": {p["cert_sha1"] for p in vports if p.get("cert_sha1")},
                       # version and cpes as nmap gave them (Task 13): the vulns step's input
                       "ports": [{**{k: p.get(k, "") for k in ("port", "proto", "service", "product",
                                                              "version")},
                                  "cpes": [c for c in p.get("cpes") or [] if isinstance(c, str)]}
                                 for p in vports],
                       "smb_signing": smb_signing(hostscripts, nxc), "smb": smb_facts(nxc),
                       "agents": agents.get(ip, []),
                       "web": web.get(ip, set()), "http": http.get(ip, []),
                       "web_fresh": fresh.get(ip, set()), "web_carried": carried.get(ip, {}),
                       "tls_issues": tls_issues.get(ip, []), "ssh": ssh.get(ip, [])}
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


def build(run_dir: Path, oui_table: dict, scope: Scope) -> list[dict]:
    records = _records(run_dir, oui_table)
    wazuh_checked = _agents(run_dir) is not None   # without a register neither state can be claimed
    devices = []
    for ips, evidence in _groups(records):
        recs = [records[ip] for ip in ips]
        ports, seen = [], set()
        for r in recs:
            for p in r["ports"]:
                if (p["port"], p["proto"]) not in seen:
                    seen.add((p["port"], p["proto"]))
                    ports.append(p)
        devices.append({
            "id": ips[0], "ips": ips, "macs": sorted({r["mac"].lower() for r in recs if r["mac"]}),
            "vendor": _first(r["vendor"] for r in recs) or "",
            "names": {"netbios": _first(r["netbios"] for r in recs), "rdp": _first(r["rdp"] for r in recs),
                      "tls": sorted({n for r in recs for n in r["tls"]})},
            "ports": sorted(ports, key=lambda p: (p["proto"], p["port"])),
            "smb_signing": _first(r["smb_signing"] for r in recs),
            "smb": _first(r["smb"] for r in recs),
            "wazuh": _pick([a for r in recs for a in r["agents"]]), "wazuh_checked": wazuh_checked,
            "web": sorted({t for r in recs for t in r["web"]}),
            # templates whose every match on this device was carried from an earlier run, not
            # re-checked in this one: {template: {carried_from, checked_in}}
            "web_carried": _carried(recs),
            "http": sorted((h for r in recs for h in r["http"]), key=lambda h: (h["port"], h["url"])),
            "tls_issues": [i for r in recs for i in r["tls_issues"]],
            "ssh": [a for r in recs for a in r["ssh"]],
            "fragile": any(scope.is_fragile(ip) for ip in ips),
            "role": None, "evidence": evidence})
    return sorted(devices, key=lambda d: ip_key(d["id"]))
