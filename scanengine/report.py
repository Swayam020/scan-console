"""The report context (M4): every figure the PDF will show, counted from one finished run folder.

`build_context` reads `run.json`, `inventory.json` and `findings.json` — a folder that was never
analysed is refused — plus, when this run wrote them, `diff.json` and `wazuh.json`. Nothing is
typed in: the KPIs, the summary sentences, the service counts and the appendices are all counted
from those files, so a number the run never proved cannot appear. Anything a run may be missing
(no `wazuh.json`, no previous run, devices whose agent state was never looked up, an old run.json
with no tool versions) reads here as an explicit "not checked"/"not recorded" value, never as a
zero and never as a crash.
"""
import json
from datetime import datetime
from pathlib import Path

from scanengine.rules import SEVERITIES
from scanengine.run import RunState
from scanengine.scope import ip_key
from scanengine.site import Site

NO_ANALYSIS = "run has no inventory; run analysis first"   # the one refusal message the CLI prints
OTHER_ROLES = ("camera", "printer", "unknown")  # roles coverage lists host by host, not per role
SUMMARY_SEVERITIES = ("critical", "high")       # severities the summary names one finding at a time


class ReportError(Exception):
    pass


def _required_json(run_dir: Path, name: str):
    """A file the report cannot be written without: absent reads as "never analysed", corrupt as
    a refusal naming the file, because half a report is worse than a refused one."""
    path = run_dir / name
    if not path.is_file():
        raise ReportError(NO_ANALYSIS)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise ReportError(f"{path}: unreadable {name} ({exc})") from exc


def _optional_json(run_dir: Path, name: str):
    """A file only this kind of run writes: absent means "not checked", which the caller shows."""
    path = run_dir / name
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise ReportError(f"{path}: unreadable {name} ({exc})") from exc


def _run_state(run_dir: Path) -> RunState:
    path = run_dir / "run.json"
    if not path.is_file():
        raise ReportError(f"{run_dir}: no run.json; not a run folder")
    try:
        return RunState.load(run_dir)
    except (ValueError, TypeError, KeyError, OSError) as exc:
        raise ReportError(f"{path}: unreadable run.json ({exc})") from exc


def _stamp(value, site: Site | None) -> str:
    """A stamp as the report prints it: site runs in the site's own zone with its label, so a
    reader in that office reads their own clock; a run with no site keeps the raw ISO string."""
    if site is None:
        return value
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value                      # a stamp we cannot read is shown as it was written
    local = when.astimezone(site.tz())
    return f"{local.strftime('%Y-%m-%d %H:%M')} {site.tz_label(local)}"


def _device_name(device: dict) -> str:
    """The best name the run has for a device, falling back to the address it is known by."""
    n = device.get("names") or {}
    return n.get("netbios") or n.get("rdp") or (n.get("tls") or [""])[0] or device["id"]


def _kpis(devices: list[dict], findings: list[dict], wazuh: dict | None) -> dict:
    # what the run itself claims, as app.rundata.kpis does: every device must say its agent state
    # was looked up, and a run that found no devices proves nothing either
    checked = bool(devices) and all(d.get("wazuh_checked") for d in devices)
    agented = [d for d in devices if d.get("wazuh")] if checked else []
    by_severity = dict.fromkeys(SEVERITIES, 0)     # all five, always, so the template can loop
    for f in findings:
        by_severity[f["severity"]] += 1
    alerts = wazuh.get("alerts_from_scan") if isinstance(wazuh, dict) else None
    return {"devices": len(devices), "addresses": sum(len(d["ips"]) for d in devices),
            "agents": {"checked": checked, "devices": len(agented),
                       "addresses": sum(len(d["ips"]) for d in agented)},
            "findings_by_severity": by_severity,
            "high_or_critical": by_severity["critical"] + by_severity["high"],
            "alerts_from_scan": alerts if isinstance(alerts, int) and not isinstance(alerts, bool)
            else None}


def _expand_findings(findings: list[dict], devices: list[dict]) -> list[dict]:
    """Worst first, each hit carrying the addresses its device answered on as well as the name."""
    by_id = {d["id"]: d for d in devices}
    expanded = []
    for f in findings:
        hits = [{"id": h["id"], "name": h.get("name") or h["id"],     # a nameless host: the address
                 "ips": by_id.get(h["id"], {}).get("ips", [h["id"]])} for h in f["devices"]]
        expanded.append({**f, "devices": hits})
    return expanded


def _summary_points(findings: list[dict], kpis: dict) -> list[str]:
    """The sentences a reader skims: the worst findings by name, then what the run covered, then
    what the SIEM saw. A device list too long to name in full is cut after three with an ellipsis,
    so a point never runs over; anything the run did not check says so instead of counting zero."""
    points = []
    for f in findings:
        if f["severity"] not in SUMMARY_SEVERITIES:
            continue
        names = [d["name"] for d in f["devices"]]
        shown = ", ".join(names[:3]) + ("…" if len(names) > 3 else "")
        points.append(f"{f['title']}: {len(names)} device(s) ({shown})")
    sev = kpis["findings_by_severity"]
    points.append(f"{sev['medium']} medium, {sev['low']} low, {sev['info']} info findings")
    agents = kpis["agents"]
    points.append(f"{agents['devices']} of {kpis['devices']} devices run a Wazuh agent" if agents["checked"]
                  else "Wazuh agent coverage was not checked in this run")
    points.append(f"Wazuh raised {kpis['alerts_from_scan']} alert(s) about the scan"
                  if kpis["alerts_from_scan"] is not None else "Wazuh alerts were not checked")
    return points


def _services(devices: list[dict]) -> list[dict]:
    """One row per port/proto/service seen on any device, widest spread first, then by port, so
    the table leads with what an attacker would try first; a few example ids per row."""
    seen: dict[tuple, list[str]] = {}
    for d in devices:
        for p in d["ports"]:
            ids = seen.setdefault((p["port"], p["proto"], p.get("service") or ""), [])
            if d["id"] not in ids:
                ids.append(d["id"])
    rows = [{"port": port, "proto": proto, "service": service, "devices": len(ids),
             "examples": sorted(ids, key=ip_key)[:5]} for (port, proto, service), ids in seen.items()]
    rows.sort(key=lambda r: (-r["devices"], r["port"], r["proto"], r["service"]))
    return rows


def _coverage(devices: list[dict], kpis: dict, wazuh: dict | None) -> dict:
    """Who is monitored and who is not. Without a register neither state can be claimed, so the
    lists stay empty and `checked` says why. Hosts whose role no one would ask about — a camera,
    a printer, anything unrecognised — are listed as hosts, not under a role."""
    checked = kpis["agents"]["checked"]
    by_role: dict[str, list[str]] = {}
    other: list[str] = []
    if checked:
        for d in devices:
            if d.get("wazuh"):
                continue
            role = d.get("role") or "unknown"
            if role in OTHER_ROLES:
                other.append(d["id"])
            else:
                by_role.setdefault(role, []).append(d["id"])
    return {"checked": checked,
            "with_agent": [{"id": d["id"], "name": _device_name(d), "agent_name": d["wazuh"]["name"]}
                           for d in devices if checked and d.get("wazuh")],
            "without_agent_by_role": by_role, "without_agent_other": other,
            "alerts": wazuh.get("alerts") if isinstance(wazuh, dict) else None}


def _changes(diff) -> dict | None:
    """The diff as the analyse stage wrote it, or None: no diff.json at all (an M1 run) and a
    first run with nothing to compare against both mean there is nothing to show."""
    if not isinstance(diff, dict) or diff.get("previous") is None:
        return None
    return {k: diff.get(k) for k in ("previous", "new", "gone", "changes", "agents")}


def _site_scope(site: Site) -> dict:
    """The three scope files as the site folder holds them, comments and blank lines dropped."""
    out = {}
    for fname in ("scope.allow", "scope.deny", "scope.fragile"):
        path = site.dir / fname
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ReportError(f"{path}: {exc}") from exc
        out[fname.split(".", 1)[1]] = [line for line in
                                       (l.split("#", 1)[0].strip() for l in text.splitlines()) if line]
    return out


def _method(run: RunState, devices: list[dict], site: Site | None) -> dict:
    """How this run was made: the stages in run.json's own order, the tools it recorded — {} for a
    run whose engine recorded none, which the template states rather than leaves blank — the
    hosts only ever listed, and the site's scope."""
    return {
        "stages": [{"name": name, "state": s.state, "reason": s.reason, "counts": s.counts}
                   for name, s in run.stages.items()],
        "tools": run.tools or {}, "fragile_devices": sum(1 for d in devices if d.get("fragile")),
        "site_scope": _site_scope(site) if site else None}


def _appendices(devices: list[dict]) -> tuple[list, list, list]:
    """A: every device, its names, its agent state and its open ports. B: every port that gave a
    product — a port that answered with nothing is not evidence of anything. C: web results."""
    inventory = [{"id": d["id"], "other_ips": [ip for ip in d["ips"] if ip != d["id"]],
                  "name": _device_name(d), "vendor": d.get("vendor") or "",
                  "role": d.get("role") or "unknown",
                  "agent": ("not checked" if not d.get("wazuh_checked")        # the run cannot say
                            else d["wazuh"]["name"] if d.get("wazuh") else "no"),
                  "ports": ", ".join(f"{p['port']}/{p['proto']}" for p in d["ports"])}
                 for d in devices]
    versions = [{"id": d["id"], "port": p["port"], "proto": p["proto"],
                 "service": p.get("service") or "", "product": p["product"]}
                for d in devices for p in d["ports"] if p.get("product")]
    web = [{"id": d["id"], "name": _device_name(d), "templates": d["web"]}
           for d in devices if d.get("web")]
    return inventory, versions, web


def build_context(run_dir: Path, site: Site | None, now: datetime) -> dict:
    """Everything the report template is filled from, counted from this run folder. `site` may be
    None (an M1 run, or a folder whose site is gone): the report then knows no organisation, has
    no scope to show and prints the stamps exactly as run.json holds them."""
    run = _run_state(run_dir)
    devices = _required_json(run_dir, "inventory.json")
    report = _required_json(run_dir, "findings.json")
    if not isinstance(devices, list) or not isinstance(report, dict):
        raise ReportError(f"{run_dir}: inventory.json or findings.json is not shaped like one")
    diff = _optional_json(run_dir, "diff.json")
    wazuh = _optional_json(run_dir, "wazuh.json")
    wazuh = wazuh if isinstance(wazuh, dict) else None
    findings = sorted(report.get("findings") or [],
                      key=lambda f: SEVERITIES.index(f["severity"]))   # stable: file order stands
    expanded = _expand_findings(findings, devices)
    kpis = _kpis(devices, findings, wazuh)
    appendix_a, appendix_b, appendix_c = _appendices(devices)
    org = site.report_org if site else "Unknown organisation"
    return {
        "meta": {"org": org, "footer": (site.report_footer or org) if site else org,
                 "title": "Internal Network Scan", "site": run.site or None, "run_id": run.id,
                 "range": run.range, "profile": run.profile, "engagement": run.engagement,
                 "scanner_ip": run.scanner_ip, "started": _stamp(run.started, site),
                 "finished": _stamp(run.finished, site), "generated": _stamp(now.isoformat(), site),
                 "privileged": run.privileged},
        "kpis": kpis,
        "summary_points": _summary_points(expanded, kpis),
        "findings": expanded,
        "rule_errors": report.get("rule_errors") or [],
        "services": _services(devices),
        "coverage": _coverage(devices, kpis, wazuh),
        "changes": _changes(diff),
        "actions": [{"severity": f["severity"], "title": f["title"], "action": f["action"],
                     "devices": len(f["devices"])} for f in expanded],
        "method": _method(run, devices, site),
        "appendix_inventory": appendix_a, "appendix_versions": appendix_b, "appendix_web": appendix_c}
