"""NEXT 402 (pen ruling 402-Q, 2 Dec): a web-check (nuclei template) match of low, medium, high or critical severity becomes
a finding at the check's own severity, one per check id, listing every device it matched on; info and unknown matches stay
in Appendix C only. A check whose CVE match is already a web-template-kev finding (webkev) for that device is not repeated.

What a finding keeps (the raw-data rule, NEXT 361/388): the check's id, its name (scrubbed, bounded), its severity, the
device and the port. Never a matcher name, an extracted value, a matched URL, a request, a response or a curl command: the
console (findings.json), the Fix-first plan and the management points read only these fields."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from scanengine import webkev
from scanengine.parsers import nuclei_lines
from scanengine.scope import ip_key
from scanengine.textscrub import scrub

RULE_PREFIX = "web-check:"
LEVELS = ("critical", "high", "medium", "low")
NAME_MAX = 100
PLACES_SHOWN = 6
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
# words other readers find in a rule id: report_plan.KEV / plan.js (/kev/i: known-exploited), report_plan.BANNER (/banner/i:
# possible), services.js (/smb/: the file-sharing card); a check id holding one gets a neutral id (hex has none of them)
MISREAD = re.compile(r"kev|banner|smb", re.IGNORECASE)


def rule_of(template) -> str | None:
    """The finding's rule id for a check id: `web-check:<id>`; a neutral `web-check:id-<sha1[:12]>` when the id holds a word
    another reader acts on; None for anything that is not a plain check id (that match stays in Appendix C)."""
    if not isinstance(template, str) or not ID_RE.fullmatch(template):
        return None
    if MISREAD.search(template):
        return f"{RULE_PREFIX}id-{hashlib.sha1(template.encode()).hexdigest()[:12]}"
    return f"{RULE_PREFIX}{template}"


def _order(device_id: str) -> tuple:
    """Devices by address; an id that is not an IPv4 address (none today: inventory ids are addresses) after them."""
    try:
        return (0, ip_key(device_id), "")
    except (ValueError, AttributeError):
        return (1, (), str(device_id))


def _hits(run_dir: Path) -> list[dict]:
    try:
        got, _ = nuclei_lines(Path(run_dir) / "nuclei.jsonl")
    except OSError:
        return []
    return [h for h in got if isinstance(h.get("ip"), str) and h["ip"]
            and str(h.get("severity") or "").lower() in LEVELS and rule_of(h.get("template"))]


def _finding(template: str, rows: list[dict], devices: dict, names: dict) -> dict:
    sev = max((str(h.get("severity")).lower() for h in rows), key=lambda s: -LEVELS.index(s))
    name = scrub(next((h.get("name") for h in rows if isinstance(h.get("name"), str) and h["name"].strip()), ""),
                 NAME_MAX).strip() or template
    ids: list[str] = []
    places: list[str] = []
    all_carried: dict[str, bool] = {}
    for h in rows:
        for d in devices.get(h["ip"], ()):
            if d not in ids:
                ids.append(d)
            all_carried[d] = all_carried.get(d, True) and bool(h.get("carried_from"))
        where = f"{h['ip']}:{h['port']}" if isinstance(h.get("port"), int) else h["ip"]
        if where not in places:
            places.append(where)
    ids.sort(key=_order)
    shown = ", ".join(places[:PLACES_SHOWN]) + (f", and {len(places) - PLACES_SHOWN} more" if len(places) > PLACES_SHOWN
                                                 else "")
    action = (f"The web check {template} matched on {shown}. Check that this page or service should be reachable on the "
              "network: restrict who can reach it or turn it off, then scan again. The check's details are in Appendix C.")
    old = [i for i in ids if all_carried.get(i)]
    if old:
        where = "every device named here" if len(old) == len(ids) else ", ".join(old[:PLACES_SHOWN])
        action += f" On {where} this was {webkev.CARRIED} (it was not re-checked in this scan)."
    return {"rule": rule_of(template), "severity": sev, "title": f"Web check: {name}", "action": action,
            "devices": [{"id": i, "name": names.get(i, "")} for i in ids]}


def apply(findings, devices: list, run_dir: Path) -> list:
    """findings with one web-check finding per check id any device's non-info match names. Hits on an address no device
    owns are dropped; a hit whose CVE a web-template-kev finding already names for that device is not repeated."""
    if not isinstance(findings, list):
        return findings
    by_ip: dict = {}
    names: dict = {}
    for d in devices if isinstance(devices, list) else []:
        if isinstance(d, dict) and isinstance(d.get("id"), str):
            for ip in d.get("ips") or []:
                by_ip.setdefault(ip, set()).add(d["id"])
            n = d.get("names") if isinstance(d.get("names"), dict) else {}
            names[d["id"]] = next((x for x in (n.get("netbios"), n.get("rdp"), *(n.get("tls") or [])) if x), "")
    kev_pairs = {(dv.get("id"), f.get("cve")) for f in findings if isinstance(f, dict) and f.get("rule") == webkev.RULE
                 for dv in f.get("devices") or [] if isinstance(dv, dict)}
    by_template: dict[str, list] = {}
    for h in _hits(run_dir):
        owners = by_ip.get(h["ip"])
        if not owners:
            continue
        if any((d, c) in kev_pairs for d in owners for c in h.get("cve_ids") or []):
            continue
        by_template.setdefault(h["template"], []).append(h)
    out = [_finding(t, rows, by_ip, names) for t, rows in sorted(by_template.items())]
    return list(findings) + out
