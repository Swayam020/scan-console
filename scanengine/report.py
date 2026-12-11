"""The report (M4): every figure the PDF will show, counted from one finished run folder, then that
context as a printable page and that page as a PDF.

`build_context` reads `run.json`, `inventory.json` and `findings.json` — a folder that was never
analysed is refused — plus, when this run wrote them, `diff.json` and `wazuh.json`. Nothing is
typed in: the KPIs, the summary sentences, the service counts and the appendices are all counted
from those files, so a number the run never proved cannot appear. Anything a run may be missing
(no `wazuh.json`, no previous run, devices whose agent state was never looked up, an old run.json
with no tool versions) reads here as an explicit "not checked"/"not recorded" value, never as a
zero and never as a crash.

A run that recorded a site also reads that site's own `exceptions.yml` (spec §8d), which annotates
section 2 and moves nothing: a finding the site has accepted for a date keeps its card, its severity
count and its action, and gains the date and the decision, while lines of that file the loader could
not read are stated beside the run's own malformed rules. No site, no file, nothing to annotate.

`render_main` (the eight-page main report) and `render_annex` (the technical annex) fill their templates with that context and nothing else — each
page is standalone (the v2 stylesheet is inlined, no script, no external asset), and every value
the run read off the wire is escaped. `render_pdf` prints that page with headless Chrome, in its own
process group and with a throwaway profile inside the run folder, and `generate` does both into the
run folder it read. A missing browser, a Chrome that fails, hangs or leaves no PDF behind is a
`ReportError`: a report that could not be printed is stated, not handed out half-made.
"""
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from scanengine import (acktext, certs, devname, hvwords, exceptions as site_exceptions, loadavg, report_vulns, resolve,
                        roles as role_rules, selffix, textscrub, unclassified, vulns)
from scanengine.diff import gap_text_ok as diff_gap_text_ok
from scanengine.estimate import duration_text, over_twice
from scanengine.guard import _kill_group
from scanengine.hostscope import parse_host_line
from scanengine.intensity import (KEYS, NMAP_HOSTGROUP_MAX, PRESETS, Intensity, clamp_to_ceiling,
                                  nmap_lone_rate, run_speed_line)
from scanengine.inventory import (agent_active, agent_not_reporting, agent_status, agent_status_text,
                                  agent_status_unknown, fleet)
from scanengine.rules import SEVERITIES
from scanengine import auditlog
from scanengine.run import COUNTS_NOT_SHOWN, GROUPED_COUNTS, RunState, check_schema, left_out_labels, run_id_ok
from scanengine.scope import ip_key, parse_ipv4
from scanengine.site import REPORT_TEXT_DEFAULTS, Site, Theme
from scanengine.sitelock import print_lock_fd
from scanengine.tools import scrubbed_environ
from scanengine.text import plural
from scanengine.webcarry import TEMPLATES_MAX_AGE_DAYS, TEMPLATES_VERSION_RE
from scanengine import report_main, report_plan, seenview, tierwords, webgroup
from scanengine.client_words import client_text
from scanengine.area_words import CONFIGURED_OFF, _not_checked_reason, configured_off

NO_ANALYSIS = "run has no inventory; run analysis first"   # the one refusal message the CLI prints
NEW_DEVICES_SHOWN = 8            # NEXT 507 (D7): the main report's cap; the annex lists every new device
OTHER_ROLES = ("camera", "printer", "network-device", "apple-mobile", "esxi-host", "unknown")  # roles coverage lists host by host, not per
# role (308; 332: no one installs a monitoring agent on a phone; 344: nor on an ESXi host. A Mac takes one: listed per role)
SUMMARY_SEVERITIES = ("critical", "high")       # severities the summary names one finding at a time
ANALYST_UNREADABLE = "the analyst's notes could not be read"     # r7c: main's words for analyst_error (raw text: Appendix J)
POST_STAGES = ("analyst", "report")            # pipeline.POST_STAGES: not scan stages (see _method)
# Appendix A's line about a device an edge answers for, and what its ports therefore describe
# (inventory.build puts the label and the names on the record; no rule fires on an edge's ports).
EDGE_NOTE = "These ports describe the CDN's edge, not the origin."


def failed_scan_stages(run: RunState) -> list[str]:
    """The scan stages this run's run.json says failed, in run.json's own order — the stages the
    cover names when the run is `partial`. Read here rather than imported from pipeline, which
    imports this module: the rule is pipeline's (`pipeline.failed_scan_stages`), including the two
    advisory post stages, which are a failed stage and never a failed scan. A stage a time budget left out is not failed:
    the cover names it apart (meta.left_out_stages, run.left_out_labels; review 2cd2bf2c MINOR 2)."""
    return [name for name, stage in run.stages.items()
            if stage.state in ("failed", "partial") and name not in POST_STAGES]


class ReportError(Exception):
    pass


class PrintError(ReportError):
    """The page was written but could not be printed: no browser, or one that failed."""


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
        raw = json.loads(path.read_text(encoding="utf-8"))
        state = RunState.load(run_dir)
    except (ValueError, TypeError, KeyError, OSError) as exc:
        raise ReportError(f"{path}: unreadable run.json ({exc})") from exc
    # A run.json written before M7 never carried `pre_run_gaps`, and `load` defaults an absent key
    # to the same [] a clean host writes. Only the file still knows that nobody checked this host,
    # so the absence is kept here as None: section 7's third answer, beside gaps and no gaps.
    if isinstance(raw, dict) and "pre_run_gaps" not in raw:
        state.pre_run_gaps = None
    return state


def _run_raw(run_dir: Path) -> dict:
    """run.json as written (a dict), or {}: for the keys RunState does not carry yet (`fragile`, NEXT 343 T10). _run_state has
    already read this file, so an unreadable one never reaches here."""
    try:
        raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}
    return raw if isinstance(raw, dict) else {}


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


def _cert_day(site: Site | None):
    """NEXT 353: how annex C words a certificate's end: the site's own zone, the way the cover prints the run's start."""
    def day(epoch: int) -> str:
        return _stamp(datetime.fromtimestamp(epoch, timezone.utc).isoformat(), site)
    return day


def _device_name(device: dict) -> str:
    """The best name the run has for a device, falling back to the address it is known by."""
    return devname.best_name(device) or device["id"]


def _kpis(devices: list[dict], findings: list[dict], wazuh: dict | None, is_fragile=None) -> dict:
    # what the run itself claims: every device must say its agent state
    # was looked up, and a run that found no devices proves nothing either
    checked = bool(devices) and all(d.get("wazuh_checked") for d in devices)
    # monitored = an active agent; one installed but silent is its own count, never "covered"
    agented = [d for d in devices if agent_active(d)] if checked else []
    silent = [d for d in devices if agent_not_reporting(d)] if checked else []
    odd = [d for d in devices if agent_status_unknown(d)] if checked else []     # NEXT 432 N6: apart from silent
    by_severity = dict.fromkeys(SEVERITIES, 0)     # all five, always, so the template can loop
    for f in findings:
        by_severity[f["severity"]] += 1
    alerts = wazuh.get("alerts_from_scan") if isinstance(wazuh, dict) else None
    # B9 items 1-3 (pen 29 Nov): a fragile device is port-listed only, so no count may read as covering it in full.
    # Only the fragile count is known here (review 462af543 M2): a quick profile or a failed versions step probes
    # nothing, so the rest are never called "probed".
    # NEXT 229 (review 141aa470 M2 residual): inventory marks a device fragile when any of its addresses is, but the
    # stages skip per address. `is_fragile(ip)` (the site's list or the run's auto-fragile set) says which: a device
    # with a fragile and a normal address is "partly" fragile and its left-alone address is named; one whose addresses
    # the per-address check cannot place (an older run, no site) keeps the whole-device words.
    whole, partly = [], []
    for d in devices:
        if not d.get("fragile"):
            continue
        ips = d.get("ips") or [d["id"]]
        hit = [ip for ip in ips if is_fragile and is_fragile(ip)]
        (partly if hit and len(hit) < len(ips) else whole).append((d, hit, [ip for ip in ips if ip not in hit]))
    fragile = len(whole)
    probed = len(devices) - fragile
    clauses = [f"{fragile} of {len(devices)} devices {'is' if fragile == 1 else 'are'} fragile: left alone, "
               "port-listed only, never probed for versions, SMB, web, TLS or SSH"] if fragile else []
    partly_clauses = []
    for d, hit, rest in partly:
        partly_clauses.append(f"{_device_name(d)}, {', '.join(hit)} {'is' if len(hit) == 1 else 'are'} fragile and "
                              f"{'was' if len(hit) == 1 else 'were'} left alone (port-listed only); the fragile rule did not "
                              f"hold back its other address{'' if len(rest) == 1 else 'es'} {', '.join(rest)}")
    for clause in partly_clauses:
        clauses.append(("on " if clauses else "On ") + clause)
    note = "; ".join(clauses) or None
    # NEXT 581 (real-report QA SF7): page 2 prints the per-device partly clauses only. The
    # "<n> of <m> devices are fragile ... never probed" share sentence repeated the "Left alone on
    # purpose" figure above it, so it stays in scope_note (summary points, the method page) and is
    # not repeated on page 2; the wholly count is the figure's own value.
    partly_note = "; ".join(("On " if i == 0 else "on ") + c for i, c in enumerate(partly_clauses)) or None
    return {"devices": len(devices), "addresses": sum(len(d["ips"]) for d in devices),
            "probed": probed, "fragile": fragile, "partly_fragile": len(partly),
            "scope_note": note, "partly_note": partly_note,
            # the partly fragile devices themselves, for section 7 and the analyst's gaps (review 09d61ba3 MUST-1)
            "partly_left": sum(len(hit) for _, hit, _ in partly),
            "partly": [{"id": d["id"], "name": _device_name(d), "left": hit, "rest": rest} for d, hit, rest in partly],
            # the devices no role was found for, by the hosts table's own rule, printed in the
            # devices tile's caption: a KPI, so it is here and falls run over run (spec §8d)
            "unknown_role": len(unclassified.unknown(devices)),
            "agents": {"checked": checked, "devices": len(agented),
                       "addresses": sum(len(d["ips"]) for d in agented),
                       "not_reporting": len(silent), "status_unknown": len(odd)},
            "findings_by_severity": by_severity,
            "high_or_critical": by_severity["critical"] + by_severity["high"],
            "alerts_from_scan": alerts if isinstance(alerts, int) and not isinstance(alerts, bool)
            else None}


def _unconfirmed(hit: dict) -> dict:
    """UNCONF-MARK-1: the ports a finding's hit rests on that the port check did not confirm, under
    the key the finding file uses; nothing for a hit that carries none."""
    ports = hit.get("unconfirmed_ports")
    ports = [n for n in ports if type(n) is int] if isinstance(ports, list) else []
    return {"unconfirmed_ports": ports} if ports else {}


def _hit_name(hit: dict, device: dict | None) -> str:
    """NEXT 397: the name a finding file stored for a hit; one that is only a service word of the device's own ports (an older
    file kept a certificate's "jgroups") is read again from the device, else the address. NEXT 505: a stored product name
    (an older file kept a certificate's "AnyDesk Client") is read again the same way, so a rebuilt report does not print it."""
    name = hit.get("name") or ""
    if isinstance(name, str) and name.strip() and (
            devname.is_product_name(name)
            or (device is not None and name.strip().lower() in devname.service_words(device))):
        name = devname.best_name(device) if device is not None else ""
    return name or hit["id"]


def _expand_findings(findings: list[dict], devices: list[dict], items: list,
                     today: date) -> list[dict]:
    """Worst first, each hit carrying the addresses its device answered on as well as the name, and
    every device the SITE has excepted carrying what that exception says of it under `accepted`
    (None for every other device, the finding naming no exception at all included). A finding is
    accepted as a whole only when every device of it is — the one rule `site_exceptions.accepted`
    applies — and then the annotation the report prints is the
    acceptance that lapses first, the date that answer is given by, so the line under the action and
    the dates beside the devices cannot disagree."""
    by_id = {d["id"]: d for d in devices}
    expanded = []
    for f in findings:
        rule = str(f.get("rule") or "")
        hits = [{"id": h["id"], "name": _hit_name(h, by_id.get(h["id"])),     # a nameless host: the address
                 "ips": by_id.get(h["id"], {}).get("ips", [h["id"]]),
                 "accepted": site_exceptions.status(items, rule, h["id"], today)}
                | _unconfirmed(h) for h in f["devices"]]
        got = site_exceptions.accepted(items, f, today)
        accepted = None
        if got is not None and not got["partial"]:
            # every device is covered, so there is one annotation per device to choose from
            accepted = next(a for a in (h["accepted"] for h in hits)
                            if a is not None and a["until"] == got["until"])
        expanded.append({**f, "devices": hits, "accepted": accepted})
    return expanded


def _with_agent_stamps(findings: list[dict], site: Site | None) -> list[dict]:
    """A device-less fleet finding's agents with their last keepalive on the site clock."""
    return [{**f, "agents": [{**a, "last_seen": _keepalive(a.get("last_keepalive"), site)}
                             for a in f["agents"] if isinstance(a, dict)]}
            if not f["devices"] and isinstance(f.get("agents"), list) else f for f in findings]


def _finding_point(f: dict) -> str:
    """One critical/high rule finding as a management point: its title, how many devices (or agents) and up to three names."""
    if not f["devices"] and isinstance(f.get("agents"), list):   # a device-less fleet finding
        names = [str(a.get("name") or a.get("id") or "unknown") for a in f["agents"] if isinstance(a, dict)]
        unit = "agent"
    else:
        # UNCONF-MARK-1: a device whose hit rests only on unconfirmed ports says so here too
        names = [d["name"] + (" (port not confirmed)" if d.get("unconfirmed_ports") else "") for d in f["devices"]]
        unit = "device"
    shown = ", ".join(names[:3]) + ("…" if len(names) > 3 else "")
    return f"{f['title']}: {plural(len(names), unit)} ({shown})"       # NEXT 410: "1 device", never "1 device(s)"


def _vuln_point(it: dict) -> str:
    """NEXT 410: a critical/high known-vulnerability item of the Fix-first plan (report_main.plan_of) as a management point,
    in the plan's own title ("OpenSSH 9.6: 2 known vulnerabilities"); a likely (not confirmed) item says so."""
    names = [str(n) for n in it.get("devices") or []]
    shown = ", ".join(names[:3]) + ("…" if len(names) > 3 else "")
    return (f"{it['title_raw']} on {plural(len(names), 'device')} ({shown})"
            + ("" if it.get("sure") else ", not confirmed"))


def _summary_points(findings: list[dict], kpis: dict, siem_configured: bool = True,
                    plan_items: list | None = None, by_level: dict | None = None,
                    plan_count: int | None = None) -> list[str]:
    """The sentences a reader skims: the worst findings by name, then what the run covered, then
    what the SIEM saw. NEXT 410: with the Fix-first plan's items (`plan_items`, report_main.plan_of) the critical and
    high points come in the plan's order, its known-vulnerability items among them (page 2 prints the first three); a
    critical/high finding the plan does not list (a banner-only one its CVE item covers) follows them. A device list too long to name in full is cut after three with an ellipsis,
    so a point never runs over; anything the run did not check says so instead of counting zero.
    A site that names no SIEM (`siem: {type: none}`) has nothing either of the two SIEM sentences
    could be "not checked" against, so it gets the one line section 4 carries instead — the flag
    comes from `coverage.siem_configured`, and a report with no site keeps today's two sentences."""
    worst = [f for f in findings if f["severity"] in SUMMARY_SEVERITIES]
    points = []
    if plan_items is not None:
        by_key: dict = {}
        for f in worst:                                            # report_plan.build_plan's key for a rule finding
            key = f"f:{report_plan._js(f.get('rule') or f.get('title'))}"
            by_key.setdefault(key + (f":{f['cve']}" if isinstance(f.get("cve"), str) else ""), []).append(f)
        led = []
        for it in plan_items:
            if it.get("level") not in SUMMARY_SEVERITIES:
                continue
            if it.get("kind") == "vuln":
                points.append(_vuln_point(it))
            for f in by_key.get(it.get("key"), []) if it.get("kind") == "finding" else []:
                points.append(_finding_point(f))
                led.append(f)
        worst = [f for f in worst if not any(f is g for g in led)]
    points += [_finding_point(f) for f in worst]
    if by_level is not None:
        # NEXT 581 (defect 7): the same plan items the "Open problems by level" bar counts, so the
        # sentence and the bar beside it cannot disagree again (they read 1 high and 2 high before,
        # a software fix being a plan item and not a finding). The sentence names the unit.
        total = plan_count if plan_count is not None else sum(by_level.values())
        no_score = total - sum(by_level.values())
        unit = "open problem" if total == 1 else "open problems"
        line = (f"{total} {unit}: "
                + ", ".join(f"{by_level.get(level, 0)} {level}"
                            for level in ("critical", "high", "medium", "low")))
        if no_score:
            line += f", and {no_score} with no score yet"
        points.append(line + ".")
    else:
        # NEXT 509 (D6): the line used to name only medium, low and info, so a run with a High read
        # "7 medium, 5 low, 0 info" and looked like it dropped it. Every level, always, in one line.
        sev = kpis["findings_by_severity"]
        points.append(f"{sev.get('critical', 0)} critical, {sev.get('high', 0)} high, "
                      f"{sev.get('medium', 0)} medium, {sev.get('low', 0)} low, {sev.get('info', 0)} info findings")
    if kpis.get("scope_note"):
        points.append(f"These counts leave out what was not probed. {kpis['scope_note']}")
    if not siem_configured:
        points.append("No SIEM is configured for this site")
        return points
    agents = kpis["agents"]
    silent, odd = agents.get("not_reporting", 0), agents.get("status_unknown", 0)
    points.append(f"{agents['devices']} of {kpis['devices']} devices run an active SIEM agent"
                  + (f"; {silent} more {'has' if silent == 1 else 'have'} one installed but not "
                     "reporting" if silent else "")
                  + (f"; {odd} more {'has' if odd == 1 else 'have'} one installed whose status is unknown"
                     if odd else "")
                  if agents["checked"] else "SIEM agent coverage was not checked in this run")
    points.append(f"The SIEM raised {plural(kpis['alerts_from_scan'], 'alert')} about the scan"
                  if kpis["alerts_from_scan"] is not None else "SIEM alerts were not checked")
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


def _keepalive(epoch, site: Site | None) -> str:
    """A register keepalive (epoch seconds) as the report prints a stamp; none is "never"."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        return "never"
    try:
        return _stamp(datetime.fromtimestamp(epoch).astimezone().isoformat(), site)
    except (OverflowError, OSError, ValueError):
        return str(epoch)                 # a stamp we cannot read is shown as it was written


def _coverage(devices: list[dict], kpis: dict, wazuh: dict | None, site: Site | None) -> dict:
    """Who is monitored and who is not, in three states: an active agent, an agent installed but
    not reporting, and no agent registered. Without a register no state can be claimed, so the
    lists stay empty and `checked` says why. Hosts whose role no one would ask about — a camera,
    a printer, network equipment (NEXT 308), an iPhone or iPad (NEXT 332), an ESXi host (NEXT 344), anything
    unrecognised — are listed as hosts, not under a role."""
    checked = kpis["agents"]["checked"]
    by_role: dict[str, list[str]] = {}
    other: list[str] = []
    if checked:
        for d in devices:
            if d.get("wazuh"):
                continue
            role = role_rules.role(d)        # review f6f4c2f7 NIT-5: the one reader of the field (a list or a number reads unknown)
            if role in OTHER_ROLES:
                other.append(d["id"])
            else:
                by_role.setdefault(role, []).append(d["id"])
    return {"checked": checked,
            # Whether this site has a SIEM at all. `siem: {type: none}` means section 4 has no
            # register to talk about, and says so in one line instead of three sentences about
            # agents; the same flag leaves the two SIEM tiles, the agent clause of the quiet line,
            # Appendix A's agent column and the two SIEM summary sentences out too. A report built
            # with no site (its folder is gone) keeps the old wording, because nothing here knows
            # what the site was configured with.
            "siem_configured": site is None or site.siem_type != "none",
            "with_agent": [{"id": d["id"], "name": _device_name(d), "agent_name": d["wazuh"]["name"]}
                           for d in devices if checked and agent_active(d)],
            "not_reporting": [{"id": d["id"], "name": _device_name(d),
                               "agent_name": d["wazuh"]["name"], "status": agent_status_text(d),
                               "last_keepalive": _keepalive(d["wazuh"].get("last_keepalive"), site)}
                              for d in devices if checked and agent_not_reporting(d)],
            # NEXT 432 N6: a status the scanner does not know, shown as `unknown (<word>)`, never under "not reporting"
            "status_unknown": [{"id": d["id"], "name": _device_name(d),
                                "agent_name": d["wazuh"]["name"], "status": agent_status_text(d),
                                "last_keepalive": _keepalive(d["wazuh"].get("last_keepalive"), site)}
                               for d in devices if checked and agent_status_unknown(d)],
            "without_agent_by_role": by_role, "without_agent_other": other,
            # FM1: a device that answered on an address whose only registrations were too dark to
            # assign to it: no agent of its own, and this says whose address it was last.
            "previous_agents": [{"id": d["id"], "name": _device_name(d), "agent_name": a["name"],
                                 "status": a.get("status") or "",
                                 "last_keepalive": _keepalive(a.get("last_keepalive"), site)}
                                for d in devices if checked and not d.get("wazuh")
                                for a in (d.get("previous_agents") or []) if isinstance(a, dict)],
            "alerts": wazuh.get("alerts") if isinstance(wazuh, dict) else None}


def _fleet(run_dir: Path, devices: list[dict], site: Site | None) -> dict | None:
    """The whole register beside this scan (inventory.fleet) with its one-line verdict and every
    silent agent's keepalive on the site clock; None when the run read no register. A stale one
    whose address answered says whose address it now answers for (FM1), instead of "seen online"."""
    f = fleet(run_dir, devices)
    if f is None:
        return None
    seen = f["seen_online"]
    line = (f"{f['not_reporting']} of {f['registered']} registered SIEM agents are not active; "
            f"{seen} of them {'was' if seen == 1 else 'were'} seen online in this scan")
    return {**f, "line": line,
            "agents": [{**a, "last_keepalive": _keepalive(a["last_keepalive"], site),
                        "reused": (f"address last used by agent {a['name']} (last seen "
                                   f"{_keepalive(a['last_keepalive'], site)})")
                                  if a.get("address_reused") else ""}
                       for a in f["agents"]]}


def _changes(diff, run_dir: Path | None = None, devices: int | None = None) -> dict | None:
    """The diff as the analyse stage wrote it, or None: no diff.json at all (an M1 run) and a
    first run with nothing to compare against both mean there is nothing to show.
    NEXT 507 (D7): `previous_devices` is how many devices the baseline run's own inventory held
    (read the way analyse read it; an unreadable one is None, never a guess). `new_cap` is the
    main page's cap for the new-device line; `new_mostly` says the new list is mostly a larger
    run, not a wave of arrivals: at least half this run's devices are new, and the baseline saw
    at most half as many devices as this run."""
    if not isinstance(diff, dict) or diff.get("previous") is None:
        return None
    new = diff.get("new")
    new = [ip for ip in new if isinstance(ip, str)] if isinstance(new, list) else []
    gone = diff.get("gone")
    gone = [ip for ip in gone if isinstance(ip, str)] if isinstance(gone, list) else []
    changed = diff.get("changes")
    changed = [c for c in changed if isinstance(c, dict)] if isinstance(changed, list) else []
    out = {k: diff.get(k) for k in ("previous", "agents", "versions_unchecked",
                                    "versions_baseline_left_out")}
    out["new"], out["gone"], out["changes"] = new, gone, changed
    out["previous_devices"] = _previous_devices(run_dir, diff.get("previous"))
    out["new_cap"] = NEW_DEVICES_SHOWN
    prev = out["previous_devices"]
    out["new_mostly"] = bool(devices is not None and prev is not None and len(new) >= NEW_DEVICES_SHOWN
                             and len(new) <= devices and len(new) * 2 > devices and prev * 2 <= devices)
    return out


def _previous_devices(run_dir: Path | None, previous) -> int | None:
    """The baseline inventory's device count, or None when there is no baseline folder to read
    or it holds no list (an import, a hand-edited run): "most devices are new" then says nothing.
    A `previous` is a run id the engine made (run_id_ok) and the folder must sit beside this one:
    a hand-edited diff.json cannot make the report read outside the run's own folder."""
    if run_dir is None or not isinstance(previous, str) or not run_id_ok(previous):
        return None
    folder = run_dir.parent / previous
    try:
        if folder.is_symlink() or folder.resolve().parent != run_dir.parent.resolve():
            return None
        inv = json.loads((folder / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return len(inv) if isinstance(inv, list) else None


def _changes_gap(diff) -> str | None:
    """Why the previous run was no baseline (diff.json's `previous_why`), only when it is one of the engine's own words.
    NEXT 533: the one such word that names a file reads in client words here too (the same words count_cell uses)."""
    why = diff.get("previous_why") if isinstance(diff, dict) else None
    if not diff_gap_text_ok(why):
        return None
    return why.replace("run.json is unreadable", "run record is unreadable")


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


# A class the site's policy gives no age at all is kept, not kept briefly (site.py:144, the product
# default for records); section 7 says it in these two words rather than an age.
RETENTION_FOREVER = "until purged"


def _retention(site: Site) -> str:
    """This site's retention policy as the one data-handling sentence section 7 prints: the three
    classes with the ages this site's `retention:` block gives them — a class it never purges
    reads "until purged" — what no purge may take, and where the rule itself lives. Nothing else
    is in it: no address, no run id, no client name, so every report of this site says the same
    sentence, and a reader can check it against what the site decided (spec §6a, roadmap §5)."""
    p = site.retention
    def kept(days):
        return f"{days} days" if days is not None else RETENTION_FOREVER
    return (f"Data handling: raw tool output for this run is kept {kept(p.raw_days)}, derived "
            f"{kept(p.derived_days)}, records {kept(p.record_days)}; the newest {p.keep_last} "
            f"complete runs per profile, baselines, carried sources and held runs are "
            f"never purged; this site's audit log is never purged. Retention classes, keep "
            f"rules and scan purge are roadmap §5.")


def _stage_times(run: RunState) -> list[dict]:
    """The appendix's "Stage times": one row per scan stage that recorded an estimate and an actual
    (scanengine.estimate, Z0), flagged when the actual is over twice the estimate. A stage with no
    estimate, and a run.json from before the estimates, give no row."""
    rows = []
    for name, s in run.stages.items():
        counts = s.counts if isinstance(s.counts, dict) else {}
        est, act = counts.get("estimate_s"), counts.get("actual_s")
        if name in POST_STAGES or s.state == "skipped" or not isinstance(est, int) or not isinstance(act, int):
            continue
        rows.append({"name": name, "estimate_s": est, "actual_s": act,
                     "estimate": duration_text(est), "actual": duration_text(act),
                     "flag": over_twice(est, act)})
    return rows


# NEXT 533: the fixed words the engine writes for a stage count, read once for the main report only. The engine's
# own record (run.json / the annex's Appendix J) keeps the exact words; these are the same facts in client words.
# Keyed by the raw engine value; the writer's test reads every one of these from its source.
FIXED_VALUE_WORDS = {
    # pipeline.py HV_OFF / _hand_off (hv_skipped)
    "the hypervisor check is off for this site (site.yml hypervisor_read)":
        "the hypervisor check is off for this site",
    "read once already (run.json hypervisor)":
        "read once already (this run's hypervisor record)",
    "no versions stage in this run to back a clear up":
        "no version check in this run to confirm this host's all-clear",
    # webcarry.load_baseline (carry_note)
    "nuclei template filter not recorded for this run (a template safety list is unreadable)":
        "web check filter not recorded for this run (the web check's exclusion list is unreadable)",
}


def client_fixed_words(value: str) -> str:
    """One fixed-word engine value in client words for the main report: the same fact, with no file name,
    run.json key or module/tool name. A value not in the table is returned unchanged (the caller has
    already proved it is one of the engine's own fixed words)."""
    return FIXED_VALUE_WORDS.get(value, value)


def client_give_up_words(value: str) -> str:
    """`give_up_check` in client words: giveups.version_check's "not checked for this version
    (<tool> <version>)" becomes "not checked for version <version> of <the tool>" (an unrecorded
    version reads "an unrecorded version"); the other fixed reasons (a missing target list) only
    need the tool names in client words."""
    m = re.fullmatch(r"not checked for this version \(([^()]+) ([^()]*)\)", value)
    if m:
        tool = client_text(m.group(1))
        version = m.group(2)
        return (f"not checked for an unrecorded version of {tool}" if version == "unknown"
                else f"not checked for version {version} of {tool}")
    return client_text(value)


def _scanner_load(run: RunState) -> dict | None:
    """NEXT 514: section 7's line for a scan that started a stage while one or more of the scanning
    computer's load averages were above the machine's core count (S2). The load and core count are the ones each stage
    recorded at its start (scanengine.loadavg); a stage whose every average stayed within the cores is not
    named, and a run with no such stage (or one written before the readings existed, or a malformed
    record) gives None: no line, never a guess. The advisory post stages are not scan stages and
    never make one. Only validated numbers reach the sentence."""
    rows = []
    for name, stage in run.stages.items():
        if name in POST_STAGES:
            continue
        counts = stage.counts if isinstance(stage.counts, dict) else {}
        above = loadavg.above_cores(counts)
        if not above:
            continue
        loads, cores = loadavg.recorded(counts)
        rows.append({"name": name, "cores": cores,
                     "loads": [(label, loads[key]) for label, key in loadavg.LABELS if key in loads],
                     "above": [label for label, _ in above]})
    if not rows:
        return None
    parts = []
    for row in rows:
        shown = ", ".join(f"{value:.2f} ({label})" for label, value in row["loads"])
        cores = f"{row['cores']} core" if row["cores"] == 1 else f"{row['cores']} cores"
        parts.append(f"at the start of {row['name']}: {shown} on {cores}")
    return {"rows": rows,
            "sentence": ("Scanner load: one or more of the scanning computer's load averages were above "
                         "its core count " + "; ".join(parts)
                         + ". A stage that ran slowly or timed out may have been slowed by the load "
                           "on the scanning computer as well as by the network.")}


def _give_up_gaps(counts) -> dict:
    """GIVEUP-1: what the tools gave up on, from the stage counts (web: services; ports and versions:
    devices, a device in both counted once). A key that is absent or odd gives nothing; a clean check
    (gave_up 0) gives nothing either. `give_up_not_checked` says a tool version was not checked."""
    def rows(stage: str, key: str = "gave_up_hosts") -> list[dict]:
        got = counts(stage).get(key)
        return [r for r in got if isinstance(r, dict) and isinstance(r.get("ip"), str)] \
            if isinstance(got, list) else []

    def num(stage: str, key: str) -> int:
        v = counts(stage).get(key)
        return v if type(v) is int and v > 0 else 0

    web = [r for r in rows("web") if not r.get("carried_from") and type(r.get("port")) is int]
    carried = [r for r in rows("web") if r.get("carried_from") and type(r.get("port")) is int]
    machines = sorted({r["ip"] for stage in ("ports", "versions") for r in rows(stage)},
                      key=lambda ip: tuple(int(x) if x.isdigit() else 0 for x in ip.split(".")))
    unchecked = [(label, client_give_up_words(counts(stage)["give_up_check"]))
                 for stage, label in (("web", "Web check"), ("ports", "Port check"),
                                      ("versions", "Version check"))
                 if isinstance(counts(stage).get("give_up_check"), str)]
    # NEXT 440 r0 NIT-3: a name service says its name, so it does not read as a second copy of the address's own service
    return {"give_up_services": [f"{r['name'] if isinstance(r.get('name'), str) else r['ip']}:{r['port']}" for r in web],
            "give_up_service_devices": len({r["ip"] for r in web}),
            "give_up_carried": [f"{r['ip']}:{r['port']}" for r in carried],
            "give_up_unknown_carried": num("web", "gave_up_unknown_carried"),
            "give_up_devices": machines,
            "give_up_not_checked": unchecked,
            "give_up_unattributed": sum(num(s, "unattributed") for s in ("web", "ports", "versions")),
            "httpx_blind": counts("web").get("httpx_give_ups") == "not visible",
            # NEXT 440: the budget struck those services from later calls (or dropped a call whole)
            "give_up_skipped": num("web", "give_up_skipped_urls") + num("web", "give_up_skipped_calls") > 0}


def _scan_gaps(run: RunState) -> dict | None:
    """The appendix's "What the scan could not check": version calls that failed (versions counts
    `failed`: ip + reason), port groups whose nmap confirmation failed (ports counts
    `failed_groups`), and what Pass B did not recognise (web counts `pass_b_unmapped_tech`:
    name -> services, `pass_b_unmapped_templates`: name -> templates). A key that is absent, or
    holds anything but the expected list or dict (Pass B's own "not run" word, a run from before the
    key), gives nothing; None when all five are empty, and the template then prints no section.
    `as_fallback`: unrecognised names whose broad tag made Pass B run -as on those devices (PASSB-3)."""
    def counts(stage: str) -> dict:
        s = run.stages.get(stage)
        return s.counts if s is not None and isinstance(s.counts, dict) else {}

    def rows(stage: str, key: str, need: tuple) -> list[dict]:
        got = counts(stage).get(key)
        return [r for r in got if isinstance(r, dict) and all(k in r for k in need)] \
            if isinstance(got, list) else []

    def tally(key: str) -> list[tuple[str, int]]:
        got = counts("web").get(key)
        # NEXT 507: a technology name is the scanned host's own text; the main report prints these,
        # so they go through client_text like every other host-written word (no tool name in client words)
        return sorted(((client_text(str(k)), v) for k, v in got.items() if type(v) is int),
                      key=lambda kv: (-kv[1], kv[0])) if isinstance(got, dict) else []

    # NEXT 391 (385 r0 SHOULD-1): a failed version call's or port group's reason is the tool's own text and can hold an
    # exception naming a path on the scanner; Appendix J prints it with no path (no_paths, as the stage reasons)
    gaps = {"version_hosts": [{**h, "reason": no_paths(h["reason"])} for h in rows("versions", "failed", ("ip", "reason"))],
            "port_groups": [{**g, "reason": no_paths(g["reason"]),
                             "hosts": [h for h in g["hosts"] if isinstance(h, str)] if isinstance(g["hosts"], list) else []}
                            for g in rows("ports", "failed_groups", ("group", "hosts", "reason"))],
            "unmapped_tech": tally("pass_b_unmapped_tech"),
            "unmapped_templates": tally("pass_b_unmapped_templates"),
            "as_fallback": tally("pass_b_as_fallback")}      # PASSB-3: name -> devices that ran -as
    gaps |= _give_up_gaps(counts)
    # NEXT 624c2 (§8): the self-fix sentences and the addresses they say were not checked. Only an acted
    # record ("on") gives any; a record-only run contributes nothing (never in the client report).
    record = run.self_fix if isinstance(run.self_fix, dict) else None
    if record is not None:
        if lines := selffix.gap_lines(record):
            gaps["self_fix"] = lines
        gaps |= {key: value for key, value in selffix.gap_ips(record).items() if value}
    link = run.scan_link if isinstance(run.scan_link, dict) else None
    mode = counts("ports").get("naabu_mode")
    gaps["wireless_syn"] = bool(link and link.get("wireless") is True and mode == "syn")
    # a recorded "could not tell" is said once, here; a run with no scan_link (older, imported) says nothing
    gaps["link_unknown"] = bool(link and link.get("wireless") is None)
    if not any(gaps.values()):
        return None
    from scanengine.nuclei_pass_b import PASS_B_TAG_MAX
    gaps["tag_max"] = PASS_B_TAG_MAX       # a tag over it is too broad for tag selection (tfw4 N1)
    # R33: "automatic scan ran" only for a name this run's -as fallback names (older runs: not run)
    gaps["as_fallback_names"] = [n for n, _ in gaps["as_fallback"]]
    return gaps


def _resolved_intensity(run: RunState) -> Intensity | None:
    """run.json's recorded intensity as an Intensity, or None for a run that recorded none (before
    schema 1.1) or one this reader cannot make sense of."""
    raw = run.intensity
    try:
        if not isinstance(raw, dict) or raw.get("preset") not in PRESETS:
            return None
        values = {k: raw[k] for k in KEYS if raw.get(k) is not None}
        if any(type(v) is not int for v in values.values()):
            return None
        return Intensity(preset=raw["preset"], **values)
    except (TypeError, ValueError):
        return None


def _speed_line(run: RunState) -> str | None:
    """NETLIMIT-2: the speed words the approval used, from the run's own recorded intensity. None
    for a run that recorded none (before schema 1.1) or one this reader cannot make sense of: the
    template then says nothing rather than guess a speed."""
    resolved = _resolved_intensity(run)
    return run_speed_line(resolved) if resolved else None


# --- Z7: the hosts the scanner judged fragile ------------------------------------------------------

NOT_PROBED = ("versions", "SMB", "web", "TLS", "SSH")     # what a fragile host is never sent
SIGNATURE_NAMES = (                                       # id prefix -> the words a reader gets
    ("printer", "printer or multifunction device"), ("camera", "camera or recorder"),
    ("ot-ics", "OT, ICS or building control"), ("ot-maker", "OT, ICS or building control"), ("medical", "medical device"),
    ("hypervisor", "hypervisor host"), ("bmc", "server management controller"),
    ("power", "UPS or power unit"), ("voip", "phone or phone adapter"),
    ("network", "network device"), ("embedded", "embedded device"))
PING_WORDS = {"missing": "missing", "rejected": "rejected", "no reply": "unanswered"}
# NEXT 508 + 494: port 2179 identifies Hyper-V as Windows (config/rules.yml: 135+2179 is the firm Windows computer role;
# config/likely-roles.yml hyperv-host: 2179 alone is the likely label), so it is not a gap in what is detected. Neither is a
# safety judgement: the host is probed like Windows unless it is listed as fragile.
HYPERV_LIMIT = ("A device with Hyper-V's connection port (2179) open is identified as Windows: as a Windows computer when "
                "135 is open too, else labelled a likely Windows Hyper-V host. That is only a type read from the ports, "
                "not protection: "
                "the host is probed like Windows unless its address is on the site's fragile list.")
KNOWN_GAPS = ("Not detected yet: devices seen only over UDP (BACnet, IPMI), Nutanix hosts (Prism, "
              "9440), and switches and firewalls with Dell, HPE or Intel network cards that do not answer ping.")
# the two signatures that are not a device kind: the check itself could not finish
FALLBACKS = {"classification-failed": ("the check that judges hosts could not run",
                                       "classification failed"),
             "ports-fallback": ("the extra port listing the check needs did not finish",
                                "port listing incomplete")}


def _signature_name(signature) -> str:
    sig = signature if isinstance(signature, str) else ""
    if sig in FALLBACKS:
        return FALLBACKS[sig][1]
    return next((words for prefix, words in SIGNATURE_NAMES if sig.startswith(prefix)),
                sig.replace("-", " ") or "unrecorded")


def _rate_sentence(run: RunState) -> str | None:
    """How hard port listing pressed on one device, by the scanner the ports stage recorded; None
    when it recorded none or the run recorded no intensity (nothing is guessed)."""
    resolved = _resolved_intensity(run)
    scanner = (run.stages["ports"].counts or {}).get("scanner") if "ports" in run.stages else None
    if resolved is None or scanner not in ("naabu+nmap", "nmap"):
        return None
    capped, _ = clamp_to_ceiling(resolved)
    if scanner == "naabu+nmap":
        return (f"Port listing ran at about {capped.port_device_rate} packets per second per "
                f"device ({resolved.preset} preset).")
    hosts = (run.stages["discover"].counts or {}).get("live") if "discover" in run.stages else None
    hosts = hosts if type(hosts) is int and hosts > 0 else 1
    return (f"Port listing ran by nmap at up to {nmap_lone_rate(resolved, hosts)} packets per second "
            f"per call, shared by up to {NMAP_HOSTGROUP_MAX} hosts scanned at once, so the last "
            "hosts of a call can get most of it.")


def _site_nets(site: Site | None) -> tuple:
    """The networks the site's own scope.fragile names (() for a run that recorded no site)."""
    return site.scope().fragile if site else ()


def _site_listed(nets: tuple, ip: str) -> bool:
    addr = parse_ipv4(ip)
    return addr is not None and any(addr in net for net in nets)


def auto_only(auto_fragile, nets: tuple) -> frozenset:
    """The addresses a run's auto-fragile set holds that the site's own list (`nets`) does not name:
    the hosts whose advice says they are treated as fragile automatically (report and console
    alike). Anything but a mapping is no set (a run that never classified, or a malformed one)."""
    if not isinstance(auto_fragile, dict):
        return frozenset()
    return frozenset(ip for ip in auto_fragile if isinstance(ip, str) and not _site_listed(nets, ip))


SITE_LISTED_WORDS = "listed fragile by this site (scope.fragile)"


# NEXT 511: the client-facing wording of the facts _fragile_facts records. The engine keeps its own
# exact words in run.json; the report and the console render these plain ones, each fact once.
_PORT_LIST = r"[0-9][0-9, +]*"
_PORT_FACTS = (
    (re.compile(rf"^only TCP ({_PORT_LIST}) (confirmed open|open)$"), True),
    (re.compile(rf"^TCP ({_PORT_LIST}) (confirmed open|open)$"), False),
)
_NO_ANSWER = (
    re.compile(rf"^the port check did not confirm TCP ({_PORT_LIST}) open$"),
    re.compile(rf"^no confirmed TCP ({_PORT_LIST}) open$"),       # runs before NEXT 511
)
_SUFFIXES = (re.compile(r" \(an unconfirmed port counts\)$"),
             # NEXT 347 r1 nit 6: the NodePort range is named once, with its count (autofragile.stripped_words)
             re.compile(r" \(judged without the extra-call ports ((?:[0-9, ]+ and )?\d+ NodePorts? in 30000-32767|[0-9, ]+)\)$"))


def _ports_of(text: str) -> list[int]:
    return [int(p) for p in re.split(r"[, +]+", text.strip()) if p]


def plain_fragile_reason(why) -> str:
    """One recorded `why` in client words (NEXT 511): the facts a client needs, each once. The
    engine's rule wording of any run (old or new) parses; an unknown fact is kept as written. Port facts merge (a
    ports_only and a ports_any naming the same ports are one fact), a confirmed sighting beats an
    unconfirmed one, and "the port check did not confirm ... open" is said about the port check, not
    about the rule's confirmed set. Suffixes about the two passes stay at the end."""
    if not isinstance(why, str) or not why.strip():
        return ""
    # NEXT 511 r1: the engine can stack both suffixes (" (an unconfirmed port counts) (judged
    # without the extra-call ports ...)"), so one is no longer at the end when the other is read.
    # Strip whichever known suffix is last, again and again, then restore the original order.
    tail = []
    while True:
        for rx in _SUFFIXES:
            m = rx.search(why)
            if m:
                tail.append(m.group(0).strip())
                why = why[:m.start()]
                break
        else:
            break
    tail.reverse()
    ports: list | None = None          # [only, confirmed, plus, [ports in first-seen order]]
    no_answer: list[int] | None = None
    order: list = []                   # "ports" / "no_answer" slot, or the other fact itself

    def add(dst: list[int], text: str) -> None:
        for port in _ports_of(text):
            if port not in dst:
                dst.append(port)

    for fact in why.split("; "):
        if fact in ("no TCP port confirmed open", "no TCP port open"):
            if ports is None:
                ports = [False, False, False, []]
                order.append("ports")
            ports[0] = True
            ports[1] = ports[1] or fact == "no TCP port confirmed open"
            continue
        hit = next(((rx, only) for rx, only in _PORT_FACTS if rx.match(fact)), None)
        if hit:
            (rx, only), m = hit, hit[0].match(fact)
            if ports is None:
                ports = [False, False, False, []]
                order.append("ports")
            ports[0] = ports[0] or only
            ports[1] = ports[1] or m.group(2) == "confirmed open"
            ports[2] = ports[2] or "+" in rx.pattern
            add(ports[3], m.group(1))
            continue
        none = next((rx for rx in _NO_ANSWER if rx.match(fact)), None)
        if none:
            if no_answer is None:
                no_answer = []
                order.append("no_answer")
            add(no_answer, none.match(fact).group(1))
            continue
        if fact not in order:
            order.append(fact)
    words = []
    for slot in order:
        if slot == "ports":
            names = (" + " if ports[2] else ", ").join(map(str, ports[3]))
            words.append(("no TCP port confirmed open" if ports[1] else "no TCP port open") if not names
                         else f"{'only ' if ports[0] else ''}TCP {names} "
                              f"{'confirmed open' if ports[1] else 'open'}")
        elif slot == "no_answer":
            words.append(f"the port check did not confirm TCP {', '.join(map(str, no_answer))} open")
        else:
            words.append(slot)
    return "; ".join(words) + (" " + " ".join(tail) if tail else "")


def fragile_reason(auto_fragile, nets: tuple, ips) -> str | None:
    """Why a fragile device is fragile, in the words the report shows (DQ2,
    PEN-RECS-24N-2). The site's own scope.fragile (`nets`) wins: a device with any site-listed
    address is the site's, as section 7 counts it (`_auto_method`). Otherwise the scanner's
    signature and its why, for the first of the device's addresses (in its own order) the run's
    auto set holds (a real signature on any address before a fallback one); a fallback alone
    says what could not finish. None when neither list explains it: a run older than auto-fragile,
    a malformed set, or a site list changed since. Section 7's count is coarser: it counts such a
    device as the site's (every fragile device that is not the scanner's own find)."""
    addrs = [ip for ip in ips or () if isinstance(ip, str)]
    if any(_site_listed(nets, ip) for ip in addrs):
        return SITE_LISTED_WORDS
    got = auto_fragile if isinstance(auto_fragile, dict) else {}
    entries = [got[ip] if isinstance(got[ip], dict) else {} for ip in addrs if ip in got]
    if not entries:
        return None
    # a real signature on any address beats a fallback on an earlier one: the scanner did name it
    real = [e for e in entries if not (isinstance(e.get("signature"), str)
                                      and e["signature"] in FALLBACKS)]
    if not real:
        return f"treated as fragile because {FALLBACKS[entries[0]['signature']][0]}"
    sig, why = real[0].get("signature"), real[0].get("why")
    words = _signature_name(sig) if isinstance(sig, str) and sig else "signature not recorded"
    # NEXT 511: `why` is the engine's raw rule text (run.json keeps it for the record, Appendix J).
    # The client reads the reason in plain words; facts already stated are stated once.
    plain = plain_fragile_reason(why)
    return f"judged fragile by the scanner: {words}" + (f" ({plain})" if plain else "")


def auto_rows(run: RunState, nets: tuple) -> list[dict]:
    """Addresses the scanner judged fragile that the site's own list does not name (an address on
    both is the site's), address order."""
    got = run.auto_fragile if isinstance(run.auto_fragile, dict) else {}
    out = []
    for ip in sorted(got, key=ip_key):
        entry = got[ip] if isinstance(got[ip], dict) else {}
        if not _site_listed(nets, ip):
            raw = entry.get("why") if isinstance(entry.get("why"), str) else ""
            sig = entry.get("signature")
            # r7d (safety review ab12f846 MUST-2): a fallback's `why` is the classifier's own failure text (pipeline.py: the
            # exception, the head of the ports stage's reason); main prints the fixed cause words, Appendix J the raw text
            fallback = isinstance(sig, str) and sig in FALLBACKS
            # NEXT 511: main prints the facts in plain words (raw stays for Appendix J's fallback rows)
            out.append({"ip": ip, "signature": sig, "signature_name": _signature_name(sig),
                        "why": FALLBACKS[sig][0][:1].upper() + FALLBACKS[sig][0][1:] if fallback
                        else plain_fragile_reason(raw),
                        "raw_why": raw if fallback else None})
    return out


def fragile_count_lines(run: RunState, devices: list[dict], kpis: dict) -> list[str]:
    """NEXT 509 (D6): the report's fragile counts, each with its own definition, and the stage
    counts that look like them but count ADDRESSES, not devices. NEXT 581 (real-report QA SF6):
    the label says "found in this run" so it cannot be read as the site's fragile list; SF7: the
    versions step's fragile_skipped count is not repeated here -- the stage table above already
    shows it with its own (now address) label. No new claim: every number is read from the run."""
    whole = kpis.get("fragile", 0)
    partly = kpis.get("partly_fragile", 0)
    if not whole and not partly:
        return []
    out = [f"{whole} fragile devices found in this run with every address left alone"
           + (f"; {partly} more devices with only some addresses left alone "
              f"({kpis.get('partly_left', 0)} addresses)" if partly else "")
           + "."]
    if isinstance(run.auto_fragile, dict):
        out.append(f"{len(run.auto_fragile)} addresses judged fragile by the scanner in this run.")
    out.append("Addresses are not devices: one device can have several addresses.")
    return out


def _auto_method(run: RunState, devices: list[dict], site: Site | None, partly: frozenset = frozenset()) -> dict | None:
    """What section 7 says about auto-fragile hosts; None for a run that never classified (older
    than schema 1.2), which keeps the one-count sentence and makes no new claim."""
    if run.auto_fragile is None:
        return None
    nets = _site_nets(site)
    rows = auto_rows(run, nets)
    auto_only = {r["ip"] for r in rows}
    # a device is the scanner's own find when one of its addresses is and none is the site's
    # NEXT 229 (review 09d61ba3 MUST-1): a partly fragile device (`partly`, its id) had its other addresses probed,
    # so it is in neither "never probed" count; section 7 names it in a clause of its own
    whole = [d for d in devices if d.get("fragile") and d["id"] not in partly]
    n_auto_devices = sum(1 for d in whole if any(ip in auto_only for ip in d.get("ips") or [])
                         and not any(_site_listed(nets, ip) for ip in d.get("ips") or []))
    n_site = len(whole) - n_auto_devices
    ping = (run.stages["discover"].counts or {}).get("ping") if "discover" in run.stages else None
    fell_back = []
    for sig, (cause, _) in FALLBACKS.items():
        n = sum(1 for r in rows if r["signature"] == sig)
        if n:
            fell_back.append(f"{n} address(es) were treated as fragile because {cause}; they were not "
                             "probed for that reason, not because they were found to be devices.")
    # both counts are devices (Z0 final review S2); `rows` below still lists every auto address
    if ping in PING_WORDS:
        ping_note = f"Ping was {PING_WORDS[ping]}, so no host was judged by its TTL."
    elif ping == "names only":
        ping_note = ("Ping was not used: every live host is in scope only by name, and names are "
                     "never pinged, so no host was judged by its TTL.")
    else:
        ping_note = None                    # used, no live hosts, or a value this reader cannot name
    return {"n_site": n_site, "n_auto": n_auto_devices, "rate": _rate_sentence(run),
            "ping": ping_note,
            "fallback": fell_back, "gaps": KNOWN_GAPS, "hyperv": HYPERV_LIMIT, "rows": rows,
            "not_probed": list(NOT_PROBED)}


# B9 item 7 (pen 29 Nov): the count each probing stage records for what it reached; a done stage whose
# count is 0 reached no host (every candidate was fragile, or none was there) and never reads as checked
NONE_REACHED = {"smb": "hosts", "tls": "checked", "ssh": "targets", "web": "urls", "versions": "probed"}   # tls: review S2


def _reached_none(name: str, stage) -> bool:
    counts = stage.counts if isinstance(stage.counts, dict) else {}
    key = NONE_REACHED.get(name)
    return stage.state == "done" and key is not None and counts.get(key) == 0


UNVERSIONED_SHOWN = 40         # NEXT 411: Appendix J's list of services no CVE could be matched to, then "and N more"


def _unversioned(devices: list[dict]) -> dict:
    """NEXT 411: each service the vulnerability lookup passed over (vulns._matchable: no product string, no CPE), in device
    then port order, with why: its device was left alone as fragile (no version probe reached it), or the service named no
    product in what it answered. Its nmap service name is nmap's guess from the port number, so the annex says so."""
    rows = []
    for d in devices:
        for p in d.get("ports") or []:
            if not isinstance(p, dict) or vulns._matchable(p):
                continue
            rows.append({"ip": d["id"], "port": p.get("port"), "proto": p.get("proto") or "tcp",
                         "service": p.get("service") if isinstance(p.get("service"), str) else "",
                         "why": ("fragile device: left alone, so its version was not read" if d.get("fragile") is True
                                 else "the service named no product in what it answered")})
    return {"rows": rows[:UNVERSIONED_SHOWN], "total": len(rows), "more": max(0, len(rows) - UNVERSIONED_SHOWN)}


# NEXT 467 r1 (safety r0 MF-1): the resolver's own refusal phrases (scanengine/resolve.py's module constants) and the
# fixed client words the LAN-served main report prints for each, in the one form the resolver writes it (with the
# address parse_ipv4 accepts, or bare). The raw reason is engine text (paths, tool errors) and never prints on main;
# it stays in the loopback annex's Appendix J (method.targets_refused). tests/test_target_names.py reads
# resolve.py's phrase list from its source, so a new resolver reason fails until its words are named here; anything
# else prints TARGET_REFUSAL_UNKNOWN.
TARGET_REFUSAL_WORDS: dict[str, tuple[str | None, str | None]] = {
    # allow-only, in the one form resolve.resolve_targets writes each phrase: (words with its address, bare words);
    # None = the resolver never writes that form, so it is not read
    resolve.NO_A: (None, "no IPv4 address"),
    resolve.V6: (None, "IPv6 is not scanned"),     # filtered out of a name's reason by resolve.py; named for the pin
    resolve.DENIED: ("{addr} is on the site's deny list", None),
    resolve.NOT_PROBED: ("{addr} is a loopback, link-local, multicast or reserved address", None),
    resolve.PRIVATE_OUTSIDE: ("{addr} is a private address outside the approved range", None),
    resolve.SCANNER: ("{addr} is the scanner itself", None),
    resolve.LINK_EDGE: ("{addr} is a broadcast or network address of the scanner's link", None),
}
TARGET_REFUSAL_UNKNOWN = "see the technical annex"
# NEXT 467 r1: a refused name prints on main only when it is a hostname as the engine stores it; anything else is this
TARGET_NAME_UNREADABLE = "a name shown only in the technical annex"


def target_name_words(name: str) -> str:
    """NEXT 467 r1: one refused name as §7 may print it. The engine stores a target name normalised by
    hostscope.parse_host_line (lowercase A-labels, at least two labels, no wildcard, port, path or address), so a
    name is printed only when it parses there back to itself; anything else (a hand-edited run.json, a path, a
    sentinel) prints TARGET_NAME_UNREADABLE: fail closed, the raw name stays in the annex's Appendix J."""
    try:
        pattern = parse_host_line(name)
    except ValueError:                  # UnicodeError included: the IDNA codec's refusals
        return TARGET_NAME_UNREADABLE
    return name if not pattern.wildcard and pattern.text == name else TARGET_NAME_UNREADABLE


def _utf8_string(value) -> str:
    """A run.json string as this page may print it, or "": a value that is not a string, or that does not encode
    as UTF-8 (a lone surrogate), would make the report's own strict UTF-8 write fail (NEXT 467 r1 m1; the feed's
    rows drop the same strings in app/feedview.py)."""
    if not isinstance(value, str):
        return ""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    return value


def target_refusal_words(reason: str) -> str:
    """NEXT 467 r1 (safety r0 MF-1): one refused name's reason as the fixed client words §7 may print. A reason is read
    only when each "; "-separated part is one of resolve.py's fixed phrases in the form the resolver writes it: NO_A
    bare, a per-address phrase followed by ": " and an address parse_ipv4 accepts (resolve_targets' shape). Anything
    else (an empty reason, a tool error, a phrase this report does not name, a bad address) prints
    TARGET_REFUSAL_UNKNOWN: fail closed, never the raw reason, which stays in the annex's Appendix J."""
    words = []
    for part in reason.split("; "):
        phrase, sep, address = part.partition(": ")
        forms = TARGET_REFUSAL_WORDS.get(phrase)
        if forms is None:
            return TARGET_REFUSAL_UNKNOWN
        form = forms[0] if sep else forms[1]
        if form is None or (sep and parse_ipv4(address) is None):
            return TARGET_REFUSAL_UNKNOWN
        words.append(form.replace("{addr}", address) if sep else form)
    return "; ".join(words)


def _refused_targets(run: RunState) -> list[dict]:
    """NEXT 467: the name targets this run refused outright, each with the reason it got no scan — §7 says out
    loud which names were not scanned (run.json `targets_refused`, scanengine.resolve.Targets.refused_names), and
    target_refusal_words maps the reason to fixed client words there; the raw reason is printed only in the annex's
    Appendix J (the loopback technical annex). Strings this server cannot write as UTF-8 are dropped (m1); junk
    records dropped; [] for a range-only run, every run written before name targets, and a run.json that holds
    neither key."""
    rows = []
    values = run.targets_refused
    for refused in values if isinstance(values, list) else []:
        if not isinstance(refused, dict):
            continue
        name = _utf8_string(refused.get("name"))
        if not name:
            continue
        rows.append({"name": name, "reason": _utf8_string(refused.get("reason"))})
    return rows


def _refused_targets_line(rows: list[dict]) -> str | None:
    """NEXT 467: §7's one sentence — "N target name(s) got no scan: name (fixed words), ..."; None when no name was
    refused, which prints nothing. Built here, not in the template: the r7d lint keeps the main template from
    reading run-file fields, and the template prints this one string through autoescape. A name prints only as a
    hostname the engine could have stored (target_name_words) and a reason only as fixed words (MF-1)."""
    if not rows:
        return None
    labels = [f"{target_name_words(r['name'])} ({target_refusal_words(r['reason'])})" for r in rows]
    return f"{plural(len(rows), 'target name')} got no scan: {', '.join(labels)}."


def _method(run: RunState, devices: list[dict], site: Site | None, notes: dict | None,
            analyst_error: str | None = None, partly: frozenset = frozenset()) -> dict:
    """How this run was made: the stages in run.json's own order, the tools it recorded — {} for a
    run whose engine recorded none, which the template states rather than leaves blank — the
    hosts only ever listed, the site's scope and the site's retention policy, both of which a run
    that recorded no site cannot state either, and what the pre-run doctor left in
    `pre_run_gaps` — each failing check's own detail, which can name a path on the scanner (the
    templates tree it looked in), so the annex prints them through `no_paths` (None when run.json
    carried no such key, a run written before the check existed). The two post-scan stages are not
    scan stages: `report` is this very page (still running while it prints), and `analyst` gets its
    own line saying whether section 8 exists and, if not, why. `analyst_error` is that why when the
    file is there and this reader cannot parse it: a half-written note reads as an unreadable note,
    never as a stage that was done and said nothing."""
    stage = run.stages.get("analyst")
    refused_targets = _refused_targets(run)
    return {
        "pre_run_gaps": run.pre_run_gaps,
        # r7c (pen 1 Dec, "(i)"): `reason` is the stage's own text (tools, exit codes, paths, a SIEM client's exception), for
        # the loopback annex's stage record (Appendix J) only; the LAN-served main report prints `plain`, page 2's sentence for
        # the state (area_words.PLAIN_REASON via _not_checked_reason, which reads only a reason's fixed head), None when done
        # NEXT 336: a configured-off step (area_words.CONFIGURED_OFF) says why with its own sentence and is listed apart
        "stages": [_stage_line(run, name, s) for name, s in run.stages.items() if name not in POST_STAGES],
        "stage_times": _stage_times(run),
        "scanner_load": _scanner_load(run),           # NEXT 514: a stage started above the cores
        "speed": _speed_line(run),
        # NEXT 624c2 (§8): the self-fix sentences after the speed line; [] for a record-only or off run
        "self_fix": selffix.method_lines(run.self_fix),
        "templates": _templates_line(run, site),      # NEXT 355
        "raw_left": _raw_left(run),                   # NEXT 388(b)
        "unversioned": _unversioned(devices),         # NEXT 411
        "possible_counted": any("possible" in (s.counts or {}) for s in run.stages.values()),   # NEXT 411
        "tools": run.tools or {}, "fragile_devices": sum(1 for d in devices if d.get("fragile") and d["id"] not in partly),
        # NEXT 467: the names that got no scan, each with why: the fixed-words sentence §7 prints (None: nothing to
        # say), and the raw reasons the loopback annex's Appendix J prints (MF-1: the main page never reads these)
        "targets_refused": refused_targets,
        "targets_refused_line": _refused_targets_line(refused_targets),
        "auto_fragile": _auto_method(run, devices, site, partly),
        "site_scope": _site_scope(site) if site else None,
        "retention": _retention(site) if site else None,
        "analyst": {"included": notes is not None,
                    "why_not": None if notes is not None else
                    analyst_error or (stage.reason or f"the analyst stage was {stage.state}")
                    if stage or analyst_error else "the analyst was not run on this run",
                    # r7c: the main report's words for it, never the stage's or the parser's own text
                    "why_not_plain": None if notes is not None else _analyst_plain(run.state, stage, analyst_error)}}


def _raw_left(run: RunState) -> int:
    """NEXT 388(b): the web stage's `raw_scrub_failed` (results files whose raw data could not be dropped, the engine's
    count or the console's after a Stop), a positive int only; 0 (no line) for anything else."""
    s = run.stages.get("web")
    n = s.counts.get("raw_scrub_failed") if s is not None and isinstance(s.counts, dict) else None
    return n if type(n) is int and n > 0 else 0


def _moment(value) -> datetime | None:
    """An ISO time with its zone, or None (a time without one cannot be compared or put in the run's zone)."""
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else None


def _templates_line(run: RunState, site: Site | None = None) -> dict | None:
    """NEXT 355: the method section's line for the nuclei template set this run used, from the web stage's counts
    (webcarry.templates_stamp): the version, the install date and how many calendar days before the run's start it was
    installed, both in the site's zone when the run has a site (the zone the report prints the start in, `_stamp`), else
    in the run's own (r1 S2), plus a warning past TEMPLATES_MAX_AGE_DAYS. An install date, never a release date, so
    the words never say released. What is not recorded is said so; never a 0-day age. None when the run used no template
    set (no web stage, or one that never reached nuclei's template pick)."""
    web = run.stages.get("web")
    counts = (web.counts or {}) if web else {}
    if "pass_a_templates_selected" not in counts:
        return None
    tag = counts.get("templates_version")
    version = tag if isinstance(tag, str) and TEMPLATES_VERSION_RE.fullmatch(tag) else None
    installed, started = _moment(counts.get("templates_installed")), _moment(run.started)
    if version is None and installed is None:
        return {"line": "Web check templates: version and install date not recorded for this run.", "warning": None}
    head = f"Web check templates: {version or 'version not recorded'}, "
    if installed is None:
        return {"line": head + "install date not recorded.", "warning": None}
    if site is not None and started is not None:
        started = started.astimezone(site.tz())
    local = installed.astimezone(started.tzinfo) if started else installed
    when = f"installed {local.day} {local:%b %Y}"
    if started is None:
        return {"line": head + when + ".", "warning": None}
    days = (started.date() - local.date()).days       # calendar days in that one zone
    if days <= 0:
        return {"line": head + when + " (the day of this run).", "warning": None}
    warning = None
    if days > TEMPLATES_MAX_AGE_DAYS:
        warning = (f"The web check templates were installed {days} days before this run, so checks for flaws "
                   "published after that date were not included.")
    return {"line": head + when + f" ({plural(days, 'day')} before this run).", "warning": warning}


def _analyst_plain(run_state: str, stage, analyst_error: str | None) -> str:
    """Why section 8 is missing, as the LAN-served main report says it: a fixed sentence, lower-case and without its full
    stop (it follows "No analyst notes in this report: "). The raw why (`why_not`) stays for the annex's stage record."""
    if analyst_error:
        return ANALYST_UNREADABLE
    if not stage:
        return "the analyst was not run on this run"
    if stage.state == "done":
        return "the analyst wrote no notes"
    if stage.state == "running":      # r7d (NIT-3): `scan report` on a live run; area_words reads a running step as stopped
        return "the analyst had not finished when this report was made"
    plain = _not_checked_reason(run_state, stage.state, stage.reason)
    return plain[0].lower() + plain[1:].rstrip(".")


NOTE_KEYS = {"summary": ("text",), "chains": ("title", "text"), "gaps": ("text",)}


def _texts(item: dict, keys: tuple) -> dict:
    return {k: item[k] if isinstance(item.get(k), str) else "" for k in keys}


def _cites(item: dict) -> list[str]:
    cites = item.get("cites")
    return [c for c in cites if isinstance(c, str)] if isinstance(cites, list) else []


def _notes(raw) -> dict | None:
    """analyst.json as section 8 prints it: only the validated sections, each item reduced to the
    text fields and citations the validator kept. The meta (model, time) and the dropped items
    stay in the file as the audit trail, never on the page. A file that is not an object is no
    section; a section that is not a list is an empty one — a damaged note must not cost the
    reader the report."""
    if not isinstance(raw, dict):
        return None
    def items(key):
        value = raw.get(key)
        return [i for i in value if isinstance(i, dict)] if isinstance(value, list) else []
    out = {key: [_texts(i, keys) | {"cites": _cites(i)} for i in items(key)]
           for key, keys in NOTE_KEYS.items()}
    out["priorities"] = [_texts(p, ("title", "why", "first_step", "note"))
                         | {"rank": p.get("rank") if isinstance(p.get("rank"), int) else None,
                            "cites": _cites(p)} for p in items("priorities")]
    out["rule_proposals"] = []
    for r in items("rule_proposals"):
        rule = r.get("rule") if isinstance(r.get("rule"), dict) else {}
        matches = r.get("matches") if isinstance(r.get("matches"), list) else []
        out["rule_proposals"].append({
            "rule": _texts(rule, ("id", "severity", "title", "action"))
                    | {"when": json.dumps(rule.get("when"), sort_keys=True)},
            "matches": [m for m in matches if isinstance(m, str)],
            "why": r["why"] if isinstance(r.get("why"), str) else "", "cites": _cites(r)})
    return out


def _cdn_lines(device: dict) -> dict:
    """What an edge adds to an inventory row: one identity line per name the edge answered for, and
    the sentence that says what such a device's ports describe. Nothing labelled — or an inventory
    written before the edge table — adds nothing at all, so the row is the row it was."""
    named = device.get("cdn_names")
    lines = [f"CDN edge for {n}" for n in named if isinstance(n, str) and n.strip()] \
        if isinstance(named, list) else []
    return {"cdn": lines, "ports_note": EDGE_NOTE} if lines else {}


def _reason_devices(devices: list[dict], partly_fragile: frozenset) -> list[dict]:
    """NEXT 496 r2 (safety review minor 2, same pattern): the unknown-role reason of a partly
    fragile device (one fragile address, one probed, NEXT 229) reads the same per-address fragile
    answer the p6 row and Annex A use. Every per-device reason and per-reason count in the report
    is computed over these, so the p2 caption and the p6 tally cannot call such a device
    "fragile: not probed" while its row says the other address was probed."""
    return [{**d, "fragile": d.get("fragile") is True and d.get("id") not in partly_fragile}
            if isinstance(d, dict) else d for d in devices]


def _appendices(devices: list[dict], not_exact: list | None = None,
                ports_checked: bool = False,
                partly_fragile: frozenset = frozenset()) -> tuple[list, list, list]:
    """A: every device, its names, its agent state and its open ports, an edge saying what it is.
    B: every port that gave a product or a CPE — a port that answered with nothing is not evidence of
    anything; a port the lookup left unmatched because its version named no one version carries
    that version (FIX 2: vulns.json `version_not_exact`, the lookup's own record). C: web results.
    `ports_checked` (NEXT 496 r1): whether this run's ports stage really listed ports, so the
    unknown-role reason never claims "no open ports" on a run that did not.
    `partly_fragile` (NEXT 496 r2, safety review minor 2): the ids of devices with one fragile
    address and one probed one (kpis["partly"], NEXT 229); their reason reads the same per-address
    fragile answer as the p6 row, so the annex cannot call them "fragile: not probed"."""
    # NEXT 274b: keyed (device, port, proto), so an exact tcp port and an inexact udp port with one number are told apart.
    # A row with no proto key (a FIX 2 run written before 274b) marks its (device, port) on any proto, as it read then;
    # a proto that is there but not a word marks nothing.
    unmatched, any_proto = {}, {}
    for r in not_exact or []:
        if not isinstance(r.get("version"), str):
            continue
        if "proto" not in r:
            any_proto[(r.get("device"), r.get("port"))] = r["version"]
        elif isinstance(r["proto"], str) and r["proto"]:
            unmatched[(r.get("device"), r.get("port"), r["proto"])] = r["version"]
    inventory = [{"id": d["id"], "other_ips": [ip for ip in d["ips"] if ip != d["id"]],
                  "name": _device_name(d), "vendor": report_main.maker_words(d),           # NEXT 406: + the brand
                  # a run that decided no role shows the ping TTL's family hint, labelled a guess
                  "role": role_rules.role_or_guess(d), "guess": report_main.type_guess(d),   # R2
                  # NEXT 496 r2: a partly fragile device had its other address probed, so the
                  # whole-device "fragile: not probed" would contradict the row/left-alone note
                  **({"role_why": why} if (why := role_rules.unknown_reason(
                      {**d, "fragile": d.get("fragile") is True and d["id"] not in partly_fragile},
                      ports_checked)) else {}),
                  "agent": ("not checked" if not d.get("wazuh_checked")        # the run cannot say
                            else "no" if not d.get("wazuh")
                            else d["wazuh"]["name"] if agent_active(d)
                            else f"{d['wazuh']['name']} ({agent_status(d)})"),
                  "agent_status": agent_status(d) if d.get("wazuh_checked") else "not checked",
                  "ports": ", ".join(f"{p['port']}/{p['proto']}" + (" (unconfirmed)" if p.get("unconfirmed") else "")
                                     for p in d["ports"])}
                 | _cdn_lines(d)
                 for d in devices]
    # NEXT 168 r3b (review db0d5ee0 SHOULD-1, pen (a)): every port the lookup could match (vulns._matchable: a product or a
    # CPE), as the console counts them; a CPE-only port shows its CPE in the Product cell
    versions = [{"id": d["id"], "port": p["port"], "proto": p["proto"],
                 "service": p.get("service") or "",
                 "product": p.get("product") or ", ".join(c for c in p.get("cpes") or [] if isinstance(c, str) and c),
                 "not_exact": unmatched.get((d["id"], p["port"], p["proto"]), any_proto.get((d["id"], p["port"])))}
                for d in devices for p in d["ports"] if vulns._matchable(p)]
    web = [{"id": d["id"], "name": _device_name(d), "templates": d["web"],
            "carried": {t: tag for t, tag in (d.get("web_carried") or {}).items()
                        if isinstance(tag, dict)},
            # NEXT 335: where each check matched, its lines on one service as one entry (webgroup.where; "" = say nothing)
            "where": web_where(d)}
           for d in devices if d.get("web")]
    return inventory, versions, web


def web_where(device: dict) -> dict[str, str]:
    """{check: "port 80 (2 results), port 443"} from the device's `web_services` (NEXT 335); an inventory from before it, or a
    malformed one, says nothing (the cell reads as before)."""
    raw = device.get("web_services")
    if not isinstance(raw, dict):
        return {}
    got = {t: webgroup.where(entries, device["id"]) for t, entries in raw.items() if isinstance(t, str)}
    return {t: w for t, w in got.items() if w}


# NEXT 473 (pen override, 3 Dec, of the brief's 3x rule; ruling 469-COST-3D: the annex is the full technical record):
# Appendix C lists every web service, no cap. The cost check on 2000 made-up services measured render_annex 8.5 ms with
# the old 200-row cap vs 35.2 ms uncapped (4.15x; repeat 7.8 -> 34.4 ms, 4.43x), annex HTML 843 KB -> 1.15 MB: negligible
# beside a scan, so the rows are not capped (the measurements are pinned in tests/test_next473_appendix_c_full.py).
WEB_TITLE_MAX = 80      # a page title is the host's own words and can be any length: cut at this many characters
_CTRL = textscrub.CTRL      # NEXT 353: one shared scrub (scanengine/textscrub.py); NEXT 385 widened it there
# NEXT 385 (363 review note 7): a stage reason is the engine's own text, but a tool or file problem can name a path on the
# scanner (a rejected binary, an unreadable file); the client's report names none. An absolute or home path, not one inside a
# URL, a port pair (80/443) or a word pair (and/or): the character before it is no letter, digit, slash, colon or dot. A
# segment may start with a dot (~/.config) but never ends with one (a sentence's full stop stays).
PATH_SCRUBBED = "(a path on the scanner)"
_SEG = r"\.?[\w@+-](?:[\w.@+-]*[\w@+-])?"
_PATH = re.compile(rf"(?<![\w/:.~])(?:~|(?=/))(?:/{_SEG})+")


def no_paths(text):
    """`text` with each file path on the scanner put as PATH_SCRUBBED; a non-string is returned as it is."""
    return _PATH.sub(PATH_SCRUBBED, text) if isinstance(text, str) else text


def _web_text(value, limit: int | None = None) -> str:
    """One httpx value as report text (the shared scrub, scanengine/textscrub.py)."""
    return textscrub.scrub(value, limit)


def _web_services(devices: list[dict], run: RunState, is_fragile=None, httpx_missing: bool = False) -> dict:
    """NEXT 363: one row per web service httpx answered (the device record's `http`, the rows the device page shows), by host
    address then URL: host, URL, status, server, technology, title. A row whose URL host is itself a fragile address is
    dropped (no probe reaches one); the device's other addresses keep theirs. Every row is listed: the annex is the full
    record (NEXT 473). `state`/`reason` are the web stage's, so the note says why there is no table (absent = not in this
    run's profile)."""
    rows = []
    for d in devices:
        if not isinstance(d.get("http"), list):
            continue
        for h in d["http"]:
            if not isinstance(h, dict) or not isinstance(h.get("url"), str):
                continue
            try:
                host = urlsplit(h["url"]).hostname or ""
            except ValueError:      # NEXT 385: a hand-edited URL that cannot be split costs its row, not the report
                continue
            if is_fragile and is_fragile(host):
                continue
            status = h.get("status")
            tech = h.get("tech")
            rows.append({"id": d["id"], "name": _device_name(d), "url": _web_text(h["url"], 200),
                         "status": status if isinstance(status, int) and not isinstance(status, bool) else None,
                         "server": _web_text(h.get("webserver"), 60),
                         "tech": _web_text(", ".join(t for t in tech if isinstance(t, str)) if isinstance(tech, list) else "", 120),
                         "title": _web_text(h.get("title"), WEB_TITLE_MAX)})
    rows.sort(key=lambda r: (ip_key(r["id"]), r["url"]))      # stable: host address, then URL
    stage = run.stages.get("web")
    return {"rows": rows,
            "state": stage.state if stage else "absent",
            "reason": client_text(no_paths(stage.reason)) if stage and stage.reason else None,
            "httpx_missing": httpx_missing}


def _stage_line(run: RunState, name: str, s) -> dict:
    """Section 7's record of one scan stage: `plain` is the sentence the main report prints (None when done), `clause` the same
    without its full stop for a list, `configured` whether the site's settings left the stage out (NEXT 336)."""
    configured = configured_off(s.state, s.reason)
    plain = (CONFIGURED_OFF[s.reason] if configured else
             None if s.state == "done" else _not_checked_reason(run.state, s.state, s.reason))
    return {"name": name, "state": s.state, "reason": s.reason, "counts": s.counts, "plain": plain,
            "clause": plain[:-1] if plain and plain.endswith(".") else plain, "configured": configured,
            "no_host": _reached_none(name, s)}


def _web_carry(run: RunState) -> dict | None:
    """Incremental web: how many of this run's web services were not re-checked by nuclei and
    whose findings came from which run. None when none were carried (a full or a first run)."""
    stage = run.stages.get("web")
    counts = (stage.counts or {}) if stage is not None else {}
    carried, scanned = counts.get("carried"), counts.get("scanned")
    if type(carried) is not int or type(scanned) is not int or carried <= 0:
        return None
    return {"carried": carried, "total": carried + scanned,
            "from": str(counts.get("carried_from") or ""),
            "findings": counts.get("carried_findings") if type(counts.get("carried_findings"))
            is int else 0,
            # web vs other-port (Pass B host rule) carried lines; None for a run before the split
            "web_findings": counts.get("carried_web_findings")
            if type(counts.get("carried_web_findings")) is int else None,
            "other_findings": counts.get("carried_other_findings")
            if type(counts.get("carried_other_findings")) is int else None}


def _stage_done(run: RunState, name: str) -> bool:
    """Whether this run's stage ran to the end: anything else means its appendix is "not checked",
    never an empty "nothing found"."""
    stage = run.stages.get(name)
    return stage is not None and stage.state == "done"


def _appendix_smb(run: RunState, devices: list[dict]) -> dict:
    """D: every device the smb stage (NetExec) fingerprinted."""
    rows = [{"id": d["id"], "name": _device_name(d), "domain": d["smb"].get("domain") or "",
             "os": d["smb"].get("os") or "", "signing": d.get("smb_signing") or "not reported",
             "smbv1": "enabled" if d["smb"].get("smbv1") else "disabled",
             "dc": bool(d["smb"].get("dc"))}
            for d in devices if isinstance(d.get("smb"), dict)]
    return {"checked": _stage_done(run, "smb"), "rows": rows}


def _appendix_tls_ssh(run: RunState, devices: list[dict]) -> dict:
    """E: each TLS issue testssl.sh reported, and each SSH service with a failing algorithm or a
    banner CVE (a clean audit says nothing worth a row)."""
    tls = [{"id": d["id"], "name": _device_name(d), "port": i["port"], "issue": i["id"],
            "severity": str(i["severity"]).lower(), "finding": i["finding"], "cve": i["cve"],
            # NEXT 396: a capped row prints testssl's own severity beside ours, and why
            "tool_severity": str(i["tool_severity"]).lower() if i.get("tool_severity") else None,
            "why": i.get("why") if isinstance(i.get("why"), str) else None}
           for d in devices for i in d.get("tls_issues") or []]
    ssh = [{"id": d["id"], "name": _device_name(d), "port": a["port"], "software": a["software"],
            "fail": ", ".join(a["fail"]), "warn": a["warn"], "cves": ", ".join(a["cves"])}
           for d in devices for a in d.get("ssh") or [] if a["fail"] or a["cves"]]
    return {"tls_checked": _stage_done(run, "tls"), "ssh_checked": _stage_done(run, "ssh"),
            "tls": tls, "ssh": ssh}


HV_VERDICT_WORDS = {"confirmed": "Confirmed", "cleared": "Cleared by one safe check", "kept": "Left alone",
                    "reading": "Left alone"}


def _hypervisor_rows(run_dir: Path, devices: list, run: RunState) -> dict | None:
    """Section 7's hypervisor sentence and table (HYPERVISOR-CHECK-30N 5d): from each device's `hypervisor`
    (inventory.json, written from run.json's fail-closed record); the results files add evidence only. None when
    no device was a candidate."""
    stages = run.stages
    rows = []
    for d in devices:
        hv = d.get("hypervisor") if isinstance(d, dict) else None
        if not isinstance(hv, dict):
            continue
        ips = [ip for ip in d.get("ips") if isinstance(ip, str)] if isinstance(d.get("ips"), list) else []
        ports = [p.get("port") for p in d.get("ports") if isinstance(p, dict)] if isinstance(d.get("ports"), list) else []
        ev = next((e for e in (hvwords.evidence(run_dir, ip) for ip in ips) if e is not None), None)
        rows.append({"ips": ips, "verdict": HV_VERDICT_WORDS.get(hv.get("verdict"), "Left alone"),
                     "line": hvwords.device_line(hv, ports, stages, ev, ips)})
    sentence = hvwords.method_sentence(devices, stages)
    return {"sentence": sentence, "rows": rows} if rows else None


def _main_blocks(run: RunState, run_dir: Path, site: Site | None, devices: list, report: dict,
                 rows, vctx, kpis: dict, scan_gaps: dict | None) -> dict:
    """The main report's (v2, NEXT 168) blocks: which areas were checked, the one ranked fix plan
    (report_plan, the console's own plan.js), the network by area with each device's worst problem
    and why a fragile one was left alone, and the at-a-glance figures. Every one is counted from the
    same run files the rest of the context is; nothing here is typed in."""
    nets = _site_nets(site)
    allow = site.scope().allow if site else ()          # read as _site_nets reads it: no second rule
    # NEXT 496 r1: whether the ports stage really listed ports (fail closed otherwise)
    ports_checked = role_rules.ports_were_checked(run.state, run.stages)
    areas = report_main.areas_of(run, run_dir, devices, rows, vctx)
    kb = vulns.load_kb_as_of(run_dir)
    plan = report_main.plan_of(run, devices, report.get("findings") or [], rows, vctx, areas, kb)
    network = report_main.network_of(
        devices, plan, allow, lambda d: fragile_reason(run.auto_fragile, nets, d.get("ips")), run.range,
        report_main.not_reached(scan_gaps), areas["vulns"]["word"], report_main.partly_reached(scan_gaps),
        {p["id"]: p["left"] for p in kpis.get("partly") or []}, ports_checked=ports_checked,
        cut_short=report_main.cut_short(scan_gaps))
    return {"areas": report_main.area_rows(areas, run.state), "plan": plan, "network": network,
            # NEXT 496: the glance caption's per-reason counts ride beside the kpis for glance_of
            "glance": report_main.glance_of(
                {**kpis, "unknown_reason_counts": role_rules.unknown_reason_counts(
                    _reason_devices(devices, frozenset(p["id"] for p in kpis.get("partly") or [])),
                    ports_checked)},
                plan, network),
            "kev_first": report_main.kev_first_of(rows, devices, areas, kb),   # NEXT 465
            "feed_ages": report_main.feed_ages_of(kb, run.started, site)}      # NEXT 439


def build_context(run_dir: Path, site: Site | None, now: datetime) -> dict:
    """Everything the report template is filled from, counted from this run folder. `site` may be
    None (an M1 run, or a folder whose site is gone): the report then knows no organisation, has
    no scope, no retention policy and no site exceptions to show, and prints the stamps exactly as
    run.json holds them."""
    run = _run_state(run_dir)
    devices = _required_json(run_dir, "inventory.json")
    report = _required_json(run_dir, "findings.json")
    if not isinstance(devices, list) or not isinstance(report, dict):
        raise ReportError(f"{run_dir}: inventory.json or findings.json is not shaped like one")
    diff = _optional_json(run_dir, "diff.json")
    wazuh = _optional_json(run_dir, "wazuh.json")
    wazuh = wazuh if isinstance(wazuh, dict) else None
    analyst_error = None
    try:
        notes = _notes(_optional_json(run_dir, "analyst.json"))
    except ReportError as exc:
        # advisory: an unreadable note is no section, not no report — but section 7 has to say the
        # notes could not be read, not that the stage was done and had nothing to say (audit item 10)
        notes, analyst_error = None, f"analyst output unreadable: {exc}"
    # what this site has accepted beside the run, read behind the same guard every other site fact
    # uses: a run with no site has no site file to read, and an unreadable line of that file is a
    # problem to state (`exceptions.for_site` never raises) rather than a reason to refuse the page.
    # The rule ids are the engine's one union, so a page and a report give one unknown id one problem
    # line each and not two readings of one file (`scanengine/exceptions.py`: `known_rule_ids`).
    items, problems = (site_exceptions.for_site(
        site.dir, site_exceptions.known_rule_ids(site.dir)) if site else ([], []))
    try:
        hv_rows = _hypervisor_rows(run_dir, devices, run)     # inside the try: a junk device refuses naming the run
        rows = vulns.load_vulns(run_dir)
        kb = vulns.load_kb_as_of(run_dir)
        vctx = report_vulns.vulns_context(
            rows, devices, run.stages.get("vulns"),
            (kb or {}).get("line"),
            # the CVEs a distro backport rules out, which the tiers count and no
            # table or total shows; None is the run that wrote no such key, which is
            # "not recorded" and never "none ruled out"
            vulns.load_ruled_out(run_dir), kev_unlisted=report_plan.kev_list_missing(kb))   # NEXT 374
        ctx = _context(run, devices, report, diff, wazuh, site, now, notes,
                       _fleet(run_dir, devices, site), vctx,
                       analyst_error, exception_items=items, exception_problems=problems,
                       not_exact=vulns.load_version_not_exact(run_dir), hv_rows=hv_rows,
                       httpx_missing=not (run_dir / "httpx.json").exists(), run_dir=run_dir)
        ctx.update(_main_blocks(run, run_dir, site, devices, report, rows, vctx, ctx["kpis"], ctx["scan_gaps"]))
        # NEXT 343 T10: section 7's words for tier reads (run.json `fragile`), None without a tier record
        ctx["method"]["tier_reads"] = tierwords.block(_run_raw(run_dir))
        # NEXT 509 (D6): one definition per fragile count, with the difference named
        ctx["fragile_counts"] = fragile_count_lines(run, devices, ctx["kpis"])
        # NEXT 410: the management points lead with the plan's critical/high items, in its order
        ctx["summary_points"] = (_summary_points(ctx["findings"], ctx["kpis"], ctx["coverage"]["siem_configured"],
                                                 plan_items=ctx["plan"]["items"],
                                                 by_level=ctx["plan"]["by_level"],
                                                 plan_count=ctx["plan"]["count"])
                                 + [p for p in [report_vulns.summary_point(vctx)] if p])
        from scanengine import ai_cited          # here: ai_cited -> analyst -> report would be an import cycle at the top
        ctx["ai_cited"] = ai_cited.for_report(run_dir, ctx, site)   # NEXT 168 R6: None unless a note survives the checks
        # NEXT 495c (§9.3, §9.5): the devices heard only by listening (a line and annex rows, never a device in the
        # counts) and the method note's fixed words by reason id. Both read listen.json through seenview and run.json's
        # listen summary; a run with no listener gives None for both, and neither ever fails the report. The line and
        # the annex rows show only on a summary that says the listener was on (review NIT-5); the method sentence needs a
        # readable listen.json too (MUST-FIX-2: a missing or corrupt file shows no listener sentence).
        listen_rows = seenview.load(run_dir)
        listens = isinstance(run.listen, dict) and run.listen.get("setting") is True
        ctx["seen_only"] = report_main.seen_only_block(seenview.seen_only(listen_rows, devices)) if listens else None
        ctx["method"]["listener"] = report_main.listener_note(run.listen, seenview.present(run_dir))
        return ctx
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        # a hand-edited or imported folder: refuse naming the run, as for a corrupt file
        raise ReportError(f"{run_dir}: malformed record in the run files "
                          f"({type(exc).__name__}: {exc})") from exc


def _finished(run: RunState) -> str | None:
    """The run's finish stamp; while the report stage prints inside the run there is none yet, so
    the last stage that finished stands in for it (the scan and its analyst are over by then)."""
    if run.finished:
        return run.finished
    stamps = [s.finished for s in run.stages.values() if s.finished]
    return max(stamps, key=lambda t: datetime.fromisoformat(t)) if stamps else None


def _context(run: RunState, devices: list, report: dict, diff, wazuh: dict | None,
             site: Site | None, now: datetime, notes: dict | None = None,
             fleet_ctx: dict | None = None, vulns_ctx: dict | None = None,
             analyst_error: str | None = None, exception_items: list | None = None,
             exception_problems: list | None = None, not_exact: list | None = None,
             hv_rows: dict | None = None, httpx_missing: bool = False,
             run_dir: Path | None = None) -> dict:
    # NEXT 496 r1: one answer per run, passed to every reader of the unknown-role reason
    ports_checked = role_rules.ports_were_checked(run.state, run.stages)
    findings = sorted(report.get("findings") or [],
                      key=lambda f: SEVERITIES.index(f["severity"]))   # stable: file order stands
    # an exception lapses on a calendar date, and the date this report is written on is the site's
    # own: a reader in that office reads an acceptance as lapsed when that site's clock says so
    today = now.astimezone(site.tz()).date() if site else now.date()
    expanded = _with_agent_stamps(
        _expand_findings(findings, devices, exception_items or [], today), site)
    nets, auto = _site_nets(site), run.auto_fragile if isinstance(run.auto_fragile, dict) else {}
    kpis = _kpis(devices, findings, wazuh, lambda ip: _site_listed(nets, ip) or ip in auto)
    coverage = _coverage(devices, kpis, wazuh, site)   # the summary asks it whether there is a SIEM
    partly_ids = frozenset(p["id"] for p in kpis["partly"])
    appendix_a, appendix_b, appendix_c = _appendices(devices, not_exact, ports_checked, partly_ids)
    org = site.report_org if site else "Unknown organisation"
    return {
        "meta": {"org": org, "footer": (site.report_footer or org) if site else org,
                 "title": "Internal Network Scan", "site": run.site or None, "run_id": run.id,
                 "range": run.range, "profile": run.profile, "engagement": run.engagement,
                 # a free run's cover says who acknowledged the scan; None for an engagement run
                 "authorised": None if run.engagement else acktext.sentence(run.authorisation),
                 "scanner_ip": run.scanner_ip, "started": _stamp(run.started, site),
                 "finished": _stamp(_finished(run), site), "generated": _stamp(now.isoformat(), site),
                 "privileged": run.privileged,
                 # the cover's own word on the run: `partial` prints the stages that did not run, so
                 # a report over a half-scanned network never reads as a clean one (audit item 1)
                 "state": run.state, "failed_stages": failed_scan_stages(run),
                 # NEXT 277: the stages a time budget left out, each with why (the full wording is NEXT 168's)
                 "left_out_stages": left_out_labels(run.stages),
                 # a themed cover / running header shows these; site.yml report.* or neutral defaults
                 "marking": site.report_marking if site else REPORT_TEXT_DEFAULTS["marking"],
                 "cover_kicker": (site.report_cover_kicker if site
                                  else REPORT_TEXT_DEFAULTS["cover_kicker"]),
                 "cover_note": site.report_cover_note if site else REPORT_TEXT_DEFAULTS["cover_note"]},
        "kpis": kpis,
        # NEXT 496: why each unknown device is unknown, and the per-reason counts (top-level: the
        # kpis dict keeps its long-pinned shape)
        "unknown_reasons": {d["id"]: why for d in _reason_devices(devices, partly_ids) if isinstance(d, dict)
                            if (why := role_rules.unknown_reason(d, ports_checked))},
        "unknown_reason_counts": role_rules.unknown_reason_counts(
            _reason_devices(devices, partly_ids), ports_checked),
        "summary_points": _summary_points(expanded, kpis, coverage["siem_configured"])
        + [p for p in [report_vulns.summary_point(vulns_ctx)] if p],
        "findings": expanded,
        "rule_errors": report.get("rule_errors") or [],
        "warnings": [w for w in report.get("warnings") or [] if isinstance(w, str)],
        # R2 (test_n1's "168 brings the note back beside the labels"): config/likely-roles.yml entries analyse refused; main
        # prints how many, the loopback annex the entries
        "likely_role_errors": [e for e in (report.get("likely_role_errors") if isinstance(report.get("likely_role_errors"), list)
                                           else []) if isinstance(e, str)],
        # r2c (review e173e520 NIT-2): likely_roles.load refused the whole table (its two whole-file reasons end so)
        "likely_table_unread": any(isinstance(e, str) and _WHOLE_TABLE.fullmatch(e)
                                   for e in (report.get("likely_role_errors") if isinstance(report.get("likely_role_errors"), list) else [])),
        # the site's two answers, beside the run's own two above: how many findings every device of
        # which the site has excepted for a date (annotated, so still listed and still counted under
        # their own severity) and the lines of that file the loader could not read
        "accepted_count": sum(1 for f in expanded if f["accepted"]),
        "exception_problems": list(exception_problems or []),
        "services": _services(devices),
        "coverage": coverage, "fleet": fleet_ctx,
        "changes": _changes(diff, run_dir, len(devices)), "changes_gap": _changes_gap(diff),
        "actions": [{"severity": f["severity"], "title": f["title"], "action": f["action"],
                     "devices": len(f["devices"])}
                    # a device-less fleet finding counts the agents it names instead
                    | ({"agents": len(f["agents"])} if not f["devices"] and "agents" in f else {})
                    for f in expanded],
        "method": {**_method(run, devices, site, notes, analyst_error, frozenset(p["id"] for p in kpis["partly"])),
                   "hypervisor": hv_rows,
                   # NEXT 168 R4: L1/L2 (hvwords.limit_lines), the run's own recorded signatures, fail-closed; r4c (pen
                   # DECIDE-NIGHT-30N item 7): L1 only when ports ended done or partial, where the hand-off runs (pipeline.py:311)
                   "hypervisor_limits": hvwords.limit_lines(
                       devices, run.signatures(),
                       "ports" in run.stages and run.stages["ports"].state in ("done", "partial"))},
        "analyst": notes,
        "appendix_inventory": appendix_a, "appendix_versions": appendix_b, "appendix_web": appendix_c,
        "appendix_web_services": _web_services(devices, run, lambda ip: _site_listed(nets, ip) or ip in auto, httpx_missing),
        "appendix_certs": certs.annex_block(report.get("cert_notes"), _cert_day(site)),     # NEXT 353: annex C only, never a finding or a count
        # NEXT 168 R3 (PLAN §2 FIX 2): page 5's count of the ports the lookup left unmatched because their version named no
        # one version: Annex B's own marked rows, so its pointer finds every port it counts. None when the run recorded no
        # `version_not_exact` key (an older run: no count, never a 0); 0 prints no line either.
        "versions_not_exact": None if not_exact is None else sum(1 for v in appendix_b if v["not_exact"]),
        # NEXT 230: Appendix B's empty line says why (no version step in this profile, or it did not finish)
        # review 09d61ba3 SHOULD-4: worded by the state the run recorded (absent = not in this run's profile)
        "versions_step": _versions_step(run),
        "web_carry": _web_carry(run), "scan_gaps": _scan_gaps(run), "vulns": vulns_ctx,
        "appendix_smb": _appendix_smb(run, devices), "appendix_tls_ssh": _appendix_tls_ssh(run, devices)}



def _versions_step(run: RunState) -> dict:
    """The versions step as Appendix B words it: its state and reason (absent = not in this run's profile), and, NEXT 255
    review ac9e0d6a MUST-2, how many hosts a Stop left finished and not finished (None when the counts hold no such list)."""
    stage = run.stages.get("versions")
    if stage is None:
        return {"state": "absent", "reason": None, "finished": None, "not_finished": None}
    counts = stage.counts if isinstance(stage.counts, dict) else {}
    size = {k: len(v) if isinstance(v, list) else None for k, v in
            ((k, counts.get(k)) for k in ("finished", "not_finished"))}
    return {"state": stage.state, "reason": no_paths(stage.reason), **size}     # NEXT 385: no path on the scanner

# --- the context as a page, the page as a PDF ----------------------------------------------------

TEMPLATES = Path(__file__).resolve().parent / "templates"
CHROME_ENV = "CHROME_PATH"            # a machine whose browser is not on PATH points at it here
# The four names the plan pins, in order: a Debian/Ubuntu box with the Google package, the same
# package's other name, the distro build, and the distro build's other name.
CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
# NEXT 438: the browser a machine keeps outside PATH, named once in config (chrome_path), so neither the console nor
# `scan run` needs CHROME_PATH set by hand. CHROME_PATH still wins; a configured path that is not an executable regular
# file is passed over for the four names, never used.
CHROME_CONFIG = Path(__file__).resolve().parents[1] / "config" / "report.yml"
CHROME_LOCAL_CONFIG = Path(__file__).resolve().parents[1] / "config" / "report.local.yml"
NO_CHROME = ("no Chrome found: install google-chrome or chromium, set chrome_path in config/report.local.yml, "
             "or point CHROME_PATH at one")
# The print flags are pinned by the plan and take no caller input: no GPU (a headless box has no
# useful one), no sandbox (the browser is started by a scan user, not by a desktop session), no
# browser-drawn header or footer (the page numbers come from the CSS `@page` margin boxes), and a
# virtual time budget so a page that never settles still prints instead of hanging the report.
PDF_FLAGS = ("--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer", "--no-proxy-server")
PDF_BUDGET = "--virtual-time-budget=10000"
PDF_TIMEOUT = 120                     # a browser that hangs must not hang the report with it
# one throwaway profile per print, made inside the run folder and deleted again (audit 13): with no
# --user-data-dir Chrome makes one under $HOME, so two runs share a profile, a locked profile fails
# the print, and browser state from a run lands in a home directory
PROFILE_PREFIX = ".chrome-"


def _print_in_group(argv, *, timeout, capture_output: bool = False, **kwargs):
    """The one print of the report: Chrome in its own process group, and past the timeout the whole
    group goes, the way the guard kills a tool (audit 13). `subprocess.run` kills only the leader,
    which leaves a browser daemon behind holding the profile and the pipe. Everything else — the
    captured output, the text mode, the closed stdin — is handed to `Popen` as the caller asks;
    `capture_output` is a `run` word, so it becomes the two pipes `Popen` does take."""
    if capture_output:
        kwargs.setdefault("stdout", subprocess.PIPE)
        kwargs.setdefault("stderr", subprocess.PIPE)
    proc = subprocess.Popen(argv, start_new_session=True, **kwargs)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)                     # the daemon and its children, not the leader alone
        proc.communicate()                    # close the pipes the killed browser left open
        raise
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


CSS_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:;_()/'·-")


def _css_string(value) -> Markup:
    """A context value as the inside of a CSS string literal, the way a `@page` box wants one.
    Inside a `<style>` block an HTML entity is printed as its characters, so anything but plain
    text becomes a CSS hex escape: a quote cannot end the string, a newline cannot break it, and
    a `<` cannot close the style element (the value comes from site.yml, which is hand-edited)."""
    return Markup("".join(ch if ch in CSS_PLAIN else f"\\{ord(ch):x} " for ch in str(value)))


# One environment for the whole process: the autoescape of a template is decided by its extension,
# so the stylesheet this file fills in is escaped on the way out too. The block tags are trimmed so
# the template can be laid out readably without the page inheriting the layout's whitespace.
# r7d (safety review ab12f846 MUST-1, SHOULD-2; pen 1 Dec): what section 7's "What it recorded" prints for one stage count, on the
# LAN-served main report. Fail closed: a number, a bool or None as it is; a mapping of whole numbers as their sum (tls `errors`:
# code -> count); any other list or mapping as how many; a string only when it is one of the engine's fixed words for that key
# (COUNT_WORDS), or its fixed head ("failed", "not checked") when the rest is the tool's own text; anything else the fixed word
# COUNT_RECORDED. The raw value is in the loopback annex's Appendix J. A new string count prints COUNT_RECORDED until it is named
# here (tests/test_next168_r7d_counts.py pins every key below against the engine's own words).
COUNT_RECORDED = "recorded (Appendix J)"
_PASS_WORDS = frozenset({"not available", "not run", "not run (all carried)"})
COUNT_WORDS: dict[str, frozenset] = {
    "arp_scan": frozenset({"missing", "rejected", "not privileged", "off-link", "used"}),
    "ping": frozenset({"missing", "rejected", "no live hosts", "names only", "used", "no reply"}),
    "scanner": frozenset({"nmap", "naabu+nmap"}),
    "naabu_mode": frozenset({"syn", "connect"}),
    "alerts_from_scan": frozenset({"not checked"}),
    "give_up_check": frozenset({"not checked: no readable list of the web targets",
                                "not checked: no readable list of the scanned devices"}),
    # r7e (safety delta b718a1f9 MINOR-1): the words every default run records
    "mode": frozenset({"parallel"}),                                                       # tls.py: the mass run
    "parallel_source": frozenset({"engagement cap", "site", "default", "scale preset"}),  # intensity.tls_parallel_source
    "httpx_give_ups": frozenset({"not visible"}),                                          # giveups.py
    # r7f (review a38f1a11 SHOULD-1): web.py's carry_note is load_baseline's reason (or web.py's own); the run-naming ones
    # are CARRY_NOTE_RUN below
    "carry_note": frozenset({"no profile name for this run", "no previous same-profile, same-range run",
                             "run start time unreadable",
                             "nuclei template filter not recorded for this run (a template safety list is unreadable)"}),  # 412
}
# webcarry.load_baseline's reasons that name the earlier run: matched whole, the run id checked by run.run_id_ok
CARRY_NOTE_RUN = ("run {run}: unreadable run.json", "approved scope not recorded for run {run} or this run",
                  "run {run} ran under another approved scope", "run {run} did not run nuclei",
                  "run {run} used another Pass A rule", "run {run} used another Pass A tag map",
                  "run {run} used another Pass B rule", "run {run} used another Pass B tag map",
                  "nuclei version not recorded for run {run} or this run", "run {run} used another nuclei version",
                  "nuclei template set not recorded for run {run} or this run",
                  "run {run} used another nuclei template set",
                  "nuclei template filter not recorded for run {run}; this run records it, so the next run can carry",  # 352, 412
                  "run {run} used another nuclei template filter", "run {run} has no nuclei.jsonl",
                  "run {run}: unreadable web-services.json", "run {run} has no httpx.json",
                  "run {run} has unreadable nuclei lines")                                                   # NEXT 423
# reasons an earlier engine wrote into run.json that today's load_baseline no longer writes: a re-rendered report of such a run
# still prints them whole (product r0 nit 1: 1 Dec runs, NEXT 352 to 412)
CARRY_NOTE_RUN_BEFORE = ("nuclei template filter not recorded for run {run} or this run",)
HV_SKIPPED_WORDS = ("the deep stages were already blocked", "read once already (run.json hypervisor)",
                    "no versions stage in this run to back a clear up")      # pipeline.py, beside HV_OFF
# r7e (MINOR-2): the maps whose values are counts of the same thing as the key's name (tls errors: code -> errors); any other
# map (a name -> services, templates or devices) prints how many names it holds
COUNT_SUM_KEYS = frozenset({"errors"})
COUNT_HEADS = ("failed", "not checked")        # "failed: arp-scan exited 1" -> "failed"; "not checked for this version (…)"


def _count_words() -> dict[str, frozenset]:
    """COUNT_WORDS plus the words the engine names in constants (read here, so a changed constant is still its own word)."""
    from scanengine.nuclei_pass_a import PASS_A_RULE
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE, PASS_B_FALLBACK_RULE, PASS_B_RULE
    from scanengine.pipeline import HV_OFF
    from scanengine.stages import timeout_reason
    from scanengine.stages.ports import CAPPED
    from scanengine.stages.web import PROBE_TIMEOUT
    from scanengine.webcarry import PASS_A_SPLIT_RULE
    return COUNT_WORDS | {"capped": frozenset({CAPPED}),
                          "probe_only_failed": frozenset({timeout_reason(PROBE_TIMEOUT)}),       # NEXT 345 r1
                          "pass_a_rule": frozenset({PASS_A_RULE, PASS_A_SPLIT_RULE}),
                          "hv_skipped": frozenset({HV_OFF, *HV_SKIPPED_WORDS}),
                          "pass_b_rule": frozenset({PASS_B_RULE, PASS_B_AS_RULE, PASS_B_FALLBACK_RULE})}


_SHA = re.compile(r"[0-9a-f]{64}")
# r2d (review 929f7620 NIT-A): likely_roles.load's two whole-file reasons, matched whole (a per-entry reason ends with config text)
_WHOLE_TABLE = re.compile(r"[^\s:]+: (?:not valid YAML \(\w+\)|no `likely:` list); no likely roles")
_CARRY_RUN = [re.compile(re.escape(t).replace(re.escape("{run}"), r"(?P<run>\S+)")) for t in CARRY_NOTE_RUN + CARRY_NOTE_RUN_BEFORE]


def _carry_run_note(value: str) -> bool:
    """One of load_baseline's run-naming reasons, whole, its run id one the engine made."""
    for pat in _CARRY_RUN:
        m = pat.fullmatch(value)
        if m and run_id_ok(m.group("run")):
            return True
    return False


ANNEX_COUNT_CAP = 20      # r7d (NIT-5): Appendix J prints a long list or mapping's first items and how many more


def annex_count(value):
    """One count as Appendix J prints it: word for word, a long list or mapping cut at ANNEX_COUNT_CAP items, with no path
    on the scanner (NEXT 391: the versions `failed` and ports `failed_groups` lists carry the tool's own reasons; a value
    holding no path is returned as it was)."""
    if isinstance(value, dict) and len(value) > ANNEX_COUNT_CAP:
        head = dict(list(value.items())[:ANNEX_COUNT_CAP])
        return no_paths(f"{head} … and {len(value) - ANNEX_COUNT_CAP} more")
    if isinstance(value, (list, tuple)) and len(value) > ANNEX_COUNT_CAP:
        return no_paths(f"{list(value[:ANNEX_COUNT_CAP])} … and {len(value) - ANNEX_COUNT_CAP} more")
    text = str(value) if isinstance(value, (dict, list, tuple)) else value
    clean = no_paths(text)
    return value if clean == text else clean          # pen 391: no path, the value itself (type kept)


def count_word(key, value):
    """One count as the main report prints it (see COUNT_RECORDED above)."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        nums = list(value.values())
        return sum(nums) if key in COUNT_SUM_KEYS and nums and all(type(n) is int for n in nums) else len(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return len(value)
    if isinstance(value, str):
        if value in _count_words().get(key, ()):
            return value
        if isinstance(key, str) and key.startswith("pass_") and value in _PASS_WORDS:
            return value
        if isinstance(key, str) and key.endswith("_sha256") and _SHA.fullmatch(value):
            return value
        if key == "carried_from" and run_id_ok(value):                  # r7e/r7f (NIT-3): a run id the engine made
            return value
        if key == "carry_note" and (_carry_run_note(value) or diff_gap_text_ok(value)):
            return value
        for head in COUNT_HEADS:
            if value == head or value.startswith(head + ":") or value.startswith(head + " "):
                return head
    return COUNT_RECORDED


# NEXT 507 (D4): a stage count as the client reads it, not its run.json key. `count_word` still decides the VALUE (fail
# closed, r7d); this table decides whether the count has a plain label at all. A key with no true client label is left to
# the loopback annex's Appendix J instead of being given invented words, and a value that is a hash or a tool's own text
# is only ever "recorded (Appendix J)" here. The raw key=value counters are all in Appendix J (report-annex.html).
# key -> (one, many): the noun phrase after the number; for a word value, `one` is the label before the colon.
COUNT_LABELS = {
    # discover
    "targets": ("target", "targets"),
    "live": ("device found", "devices found"),
    "tcp": ("device answering the port probe", "devices answering the port probe"),
    "arp_only": ("device found only by its network card", "devices found only by their network card"),
    "via_names": ("device known by name", "devices known by name"),
    "arp_scan": ("network card scan", "network card scans"),
    "ping": ("ping", "pings"),
    # ports
    "hosts": ("device checked", "devices checked"),
    "with_open": ("device with an open port", "devices with an open port"),
    "open_ports": ("open port", "open ports"),
    "open": ("open port", "open ports"),          # an older run.json's word for open_ports
    "checked": ("check completed", "checks completed"),
    "scanner": ("port scanner", "port scanners"),
    "naabu_mode": ("port scan mode", "port scan modes"),
    "capped": ("port range limit", "port range limits"),
    "unparsed": ("line not parsed", "lines not parsed"),
    "extra_ports": ("extra port checked", "extra ports checked"),
    "extra_retry": ("extra port check first failure", "extra port check first failures"),
    "extra_unparsed": ("extra port line not parsed", "extra port lines not parsed"),
    "extra_ports_fragile": ("extra port checked on a fragile device", "extra ports checked on fragile devices"),
    "extra_fragile_retry": ("fragile extra port check first failure", "fragile extra port check first failures"),
    "extra_fragile_unparsed": ("fragile extra port line not parsed", "fragile extra port lines not parsed"),
    # NEXT 347: the Kubernetes NodePort call (30000-32767, only on a device showing 6443 or 10250)
    "nodeport_ports": ("Kubernetes NodePort found open", "Kubernetes NodePorts found open"),
    "nodeport_hosts": ("device given the Kubernetes NodePort check", "devices given the Kubernetes NodePort check"),
    "nodeport_retry": ("Kubernetes NodePort check first failure", "Kubernetes NodePort check first failures"),
    "nodeport_unparsed": ("Kubernetes NodePort line not parsed", "Kubernetes NodePort lines not parsed"),
    "nodeport_stray": ("Kubernetes NodePort check answer not asked for, left out",
                       "Kubernetes NodePort check answers not asked for, left out"),
    "failed_groups": ("port group not confirmed", "port groups not confirmed"),
    "signature_ports": ("signature port check", "signature port checks"),
    "auto_fragile_count": ("device treated as fragile automatically", "devices treated as fragile automatically"),
    "auto_fragile_s": ("second spent judging fragile devices", "seconds spent judging fragile devices"),
    "auto_fragile_fallback_count": ("device treated as fragile after a failed check",
                                     "devices treated as fragile after a failed check"),
    # versions
    "probed": ("device checked for versions", "devices checked for versions"),
    # NEXT 581 (SF6): the versions step skips fragile ADDRESSES (its own comment says so); the
    # old "fragile devices skipped" read beside "N fragile devices" as the same unit.
    "fragile_skipped": ("fragile address skipped", "fragile addresses skipped"),
    "unconfirmed_skipped": ("device with an unconfirmed port skipped", "devices with unconfirmed ports skipped"),
    "failed": ("check failed", "checks failed"),
    "failed_hosts": ("device whose check failed", "devices whose check failed"),
    "cleanup_failed": ("cleanup problem", "cleanup problems"),
    "derive_failed": ("results problem", "results problems"),
    "versions_not_exact": ("port with no exact version", "ports with no exact version"),
    # smb
    "fingerprinted": ("device fingerprinted", "devices fingerprinted"),
    # web
    "urls": ("web page found", "web pages found"),
    "confirmed": ("web page answered", "web pages answered"),
    "httpx_rows_dropped": ("web page line dropped", "web page lines dropped"),
    # NEXT 345 r1 (hunter #4): the web stage's own look at the open ports no rule named as web, so a timed-out
    # probe is seen on the main report, not only in Appendix J
    "probe_only": ("other open port asked for a web page", "other open ports asked for a web page"),
    "probe_only_answered": ("other open port answering as a web page", "other open ports answering as a web page"),
    "probe_only_not_asked": ("other open port not asked for a web page", "other open ports not asked for a web page"),
    "probe_only_failed": ("web check of the other open ports not finished",
                          "web checks of the other open ports not finished"),
    "name_targets": ("name checked", "names checked"),
    "name_services": ("web service found by name", "web services found by name"),
    "findings": ("web check match", "web check matches"),
    "checks": ("web check", "web checks"),
    "nuclei_lines_dropped": ("web check result line dropped", "web check result lines dropped"),
    "carried": ("web service carried over", "web services carried over"),
    "scanned": ("web service checked", "web services checked"),
    "carry_note": ("earlier web results not reused", "earlier web results not reused"),
    "shared": ("duplicate web page shared", "duplicate web pages shared"),
    "full_web": ("full web check", "full web checks"),
    "pass_a_rule": ("first web check rule", "first web check rules"),
    "pass_a_map_sha256": ("first web check list fingerprint", "first web check list fingerprints"),
    "pass_a_templates_selected": ("first web check selected", "first web checks selected"),
    "templates_sha256": ("web check set fingerprint", "web check set fingerprints"),
    "template_filter": ("web check filter", "web check filters"),
    "templates_version": ("web check set version", "web check set versions"),
    "pass_b_rule": ("second web check rule", "second web check rules"),
    "pass_b_map_sha256": ("second web check list fingerprint", "second web check list fingerprints"),
    "pass_b_templates_selected": ("second web check selected", "second web checks selected"),
    "pass_b_total_requests": ("second web check request", "second web check requests"),
    "pass_b_services_without_tags": ("web service with no matching second check",
                                      "web services with no matching second check"),
    "pass_b_fallback": ("second web check fallback", "second web check fallbacks"),
    "pass_b_dropped_tags": ("technology name with a dropped check", "technology names with dropped checks"),
    "pass_b_timed_out": ("second web check timed out", "second web checks timed out"),
    "timed_out": ("check timed out", "checks timed out"),
    "pass_b_unmapped_tech": ("unrecognised technology name", "unrecognised technology names"),
    "pass_b_unmapped_templates": ("unrecognised name with a check count", "unrecognised names with a check count"),
    "pass_b_as_fallback": ("name that used the automatic web check", "names that used the automatic web check"),
    "pass_a_total_requests": ("web check request", "web check requests"),
    "pass_a_requests_per_service": ("request per web page", "requests per web page"),
    "pass_a_missing": ("web check file missing", "web check files missing"),
    "pass_a_tree_selected": ("web check in the tree", "web checks in the tree"),
    "listed_removed_pass_a": ("first web check removed by the exclusion list",
                               "first web checks removed by the exclusion list"),
    "listed_removed_pass_b": ("second web check removed by the exclusion list",
                               "second web checks removed by the exclusion list"),
    "listed_emptied_pass_a": ("first web check left empty by the exclusion list",
                               "first web checks left empty by the exclusion list"),
    "outside_fetch_prewarm_s": ("second spent preparing the exclusion list",
                                 "seconds spent preparing the exclusion list"),
    "give_up_budget": ("web check give-up budget", "web check give-up budgets"),
    "gave_up": ("service the check stopped testing", "services the check stopped testing"),
    "gave_up_unknown_carried": ("carried web service whose give-up state is unknown",
                                 "carried web services whose give-up state is unknown"),
    "give_up_skipped_urls": ("web service skipped to save time", "web services skipped to save time"),
    "give_up_skipped_calls": ("web check call skipped to save time", "web check calls skipped to save time"),
    "unattributed": ("give-up message with no device", "give-up messages with no device"),
    "httpx_give_ups": ("web page check give-ups", "web page check give-ups"),
    # tls
    "issues": ("encryption issue", "encryption issues"),
    "errors": ("encryption check error", "encryption check errors"),
    "skip_reasons": ("reason an encryption check was skipped", "reasons encryption checks were skipped"),
    "parallel_source": ("encryption check parallelism", "encryption check parallelism"),
    "mode": ("encryption check mode", "encryption check modes"),
    "parallel_fallback": ("encryption check parallelism fallback", "encryption check parallelism fallbacks"),
    # ssh
    "with_failures": ("device with weak SSH settings", "devices with weak SSH settings"),
    # login
    "candidates": ("login check", "login checks"),
    "tried": ("login check tried", "login checks tried"),
    "works": ("login that worked", "logins that worked"),
    "skipped": ("check skipped", "checks skipped"),
    "refused": ("login check refused", "login checks refused"),
    "table_errors": ("login table error", "login table errors"),
    # wazuh
    "agents_active": ("active monitoring agent", "active monitoring agents"),
    "agents_lines_dropped": ("monitoring agent line dropped", "monitoring agent lines dropped"),
    "alerts_from_scan": ("monitoring alert about this scan", "monitoring alerts about this scan"),
    # vulns
    "services": ("service matched", "services matched"),
    "services_from_headers": ("product read from web headers", "products read from web headers"),
    "services_without_product": ("service with no product", "services with no product"),
    "matches": ("known vulnerability matched", "known vulnerabilities matched"),
    "kev": ("known-exploited vulnerability", "known-exploited vulnerabilities"),
    "likely": ("likely vulnerability", "likely vulnerabilities"),
    "possible": ("possible vulnerability", "possible vulnerabilities"),
    "ruled_out": ("vulnerability ruled out", "vulnerabilities ruled out"),
    "vmsa_rows": ("vendor advisory matched", "vendor advisories matched"),
    "vmsa_likely": ("likely vendor advisory", "likely vendor advisories"),
    # analyse
    "devices": ("device found", "devices found"),
    "addresses": ("address found", "addresses found"),
    "rule_errors": ("rule that could not be read", "rules that could not be read"),
    "cdn_errors": ("edge table error", "edge table errors"),
    # hypervisor hand-off
    "hv_devices": ("device checked for a hypervisor", "devices checked for a hypervisor"),
    "hv_cleared": ("device cleared by the hypervisor check", "devices cleared by the hypervisor check"),
    "hv_confirmed": ("hypervisor confirmed", "hypervisors confirmed"),
    "hv_error": ("hypervisor check problem", "hypervisor check problems"),
    "hv_skipped": ("hypervisor check skipped", "hypervisor checks skipped"),
    # NEXT 533: a number is a quantity of time; "1 second estimated for ..." reads as one,
    # where "1 estimated hypervisor check second" reads as a count of a thing called a second
    "hv_estimate_s": ("second estimated for the hypervisor check", "seconds estimated for the hypervisor check"),
    "hv_reads_s": ("second spent reading hypervisor data", "seconds spent reading hypervisor data"),
    "carried_from": ("earlier run used", "earlier runs used"),
    "carried_findings": ("web check match carried over", "web check matches carried over"),
    "carried_web_findings": ("web check match carried over", "web check matches carried over"),
    "carried_other_findings": ("other check match carried over", "other check matches carried over"),
}

# the same key means different things on different stages (web `findings` = its check matches, analyse `findings` =
# the rules' findings), so a stage can override a label; anything not named here keeps COUNT_LABELS' generic words
# NEXT 347 r1 F7: a count whose label states a finding ("NodePorts found open") reads, with a word value ("failed",
# "not checked", "not recorded"), as the check it counts, so "found open: failed" is never printed
COUNT_WORD_LABELS = {"nodeport_ports": "Kubernetes NodePort check"}
COUNT_LABELS_BY_STAGE = {
    ("web", "findings"): ("web check match", "web check matches"),
    ("analyse", "findings"): ("finding from the scan's rules", "findings from the scan's rules"),
    ("versions", "failed"): ("device whose version check failed", "devices whose version check failed"),
    ("tls", "failed"): ("encryption check that failed", "encryption checks that failed"),
    ("ssh", "failed"): ("SSH check that failed", "SSH checks that failed"),
    ("smb", "hosts"): ("device with Windows file sharing", "devices with Windows file sharing"),
    ("tls", "skipped"): ("encryption check skipped", "encryption checks skipped"),
    ("login", "skipped"): ("login check skipped", "login checks skipped"),
    ("vulns", "services"): ("service matched to a known vulnerability", "services matched to known vulnerabilities"),
    ("tls", "checked"): ("encryption check completed", "encryption checks completed"),
    ("ssh", "checked"): ("SSH check completed", "SSH checks completed"),
    ("versions", "failed_hosts"): ("device whose version check failed", "devices whose version check failed"),
}

# values that name a tool or an engine part: the client's words, as client_words does for the rest of the report
COUNT_VALUE_WORDS = {
    "scanner": {"nmap": "the scan", "naabu+nmap": "the port scan + the scan"},
    "naabu_mode": {"syn": "SYN", "connect": "connect"},
    "capped": {f"full range needs naabu; nmap scanned the top {1000}":
                "the full range needs the port scan; the scan covered the top 1000 ports"},
}


def _client_count_value(key, value: str) -> str:
    """A fixed-word count value in client words (tool names -> what they check). A value count_word did not already
    reduce to a fixed word is never passed here: count_cell keeps COUNT_RECORDED for it."""
    if key == "capped":
        from scanengine.stages.ports import CAPPED
        return COUNT_VALUE_WORDS[key].get(value, client_text(CAPPED) if value == CAPPED else value)
    if key in COUNT_VALUE_WORDS:
        return COUNT_VALUE_WORDS[key].get(value, value)
    out = client_fixed_words(value)
    # fixed engine phrases before the generic tool-name substitution, so "Pass A tag map" does not read "the first web
    # check check list" and "nuclei.jsonl" does not become "the web check.jsonl"
    for old, new in (("Pass A tag map", "first web check list"), ("Pass B tag map", "second web check list"),
                     ("Pass A rule", "first web check rule"), ("Pass B rule", "second web check rule"),
                     ("nuclei template set", "web check set"), ("nuclei template filter", "web check filter"),
                     ("nuclei version", "web check version"), ("nuclei.jsonl", "web check results"),
                     ("httpx.json", "web page results"), ("web-services.json", "web services results"),
                     ("nuclei lines", "web check lines"),
                     # NEXT 533: the one run-naming carry_note value that names a file
                     ("unreadable run.json", "unreadable run record"),
                     ("run.json is unreadable", "run record is unreadable"),
                     ("ran nuclei", "ran the web check"), ("run nuclei", "run the web check"),
                     ("did not run nuclei", "did not run the web check"),
                     ("has no nuclei", "has no web check"), ("no nuclei", "no web check"),
                     ("tag map", "check list"), ("tag selection", "check selection")):
        out = out.replace(old, new)
    out = client_text(out)
    # the two web passes are the report's "first"/"second" web check, not Pass A/B
    out = re.sub(r"\bPass A\b", "the first web check", out)
    out = re.sub(r"\bPass B\b", "the second web check", out)
    return out


def count_cell(key, value, stage: str | None = None):
    """One stage count for the main report: "<n> <client words>" for a number, "<label>: <fixed words>" for a word,
    "" for a key with no client label (the caller points to Appendix J), and never a hash or a tool's own text."""
    label = COUNT_LABELS_BY_STAGE.get((stage, key)) or COUNT_LABELS.get(key)
    if label is None:
        return ""
    shown = count_word(key, value)
    if not isinstance(shown, (int, float)) or isinstance(shown, bool):
        label = (COUNT_WORD_LABELS.get(key, label[0]), label[1])
    if isinstance(shown, bool):
        return f"{label[0]}: {'yes' if shown else 'no'}"
    if shown is None:
        return f"{label[0]}: not recorded"
    if isinstance(shown, (int, float)):
        return plural(shown, label[0], label[1])
    if shown == COUNT_RECORDED:
        return f"{label[0]}: {COUNT_RECORDED}"
    # a hash, a versioned rule id or a template filter is an engine fingerprint, not a client fact: Appendix J keeps it,
    # main only says it is there
    if isinstance(key, str) and (key.endswith("_sha256") or key in ("pass_a_rule", "pass_b_rule", "template_filter")):
        return f"{label[0]}: {COUNT_RECORDED}"
    return f"{label[0]}: {_client_count_value(key, shown)}"


_ENV = Environment(loader=FileSystemLoader(str(TEMPLATES)),
                   autoescape=select_autoescape(("html", "htm", "css", "xml")),
                   trim_blocks=True, lstrip_blocks=True)
_ENV.filters["css"] = _css_string
_ENV.filters["count_word"] = lambda kv: count_word(*kv)   # r7d: (key, value) -> what main prints
_ENV.filters["count_cell"] = lambda kv: count_cell(*kv)   # NEXT 507: (key, value) -> client words; "" = no label (annex J)
_ENV.filters["annex_count"] = annex_count
_ENV.globals["grouped_counts"] = GROUPED_COUNTS   # NEXT 335: section 7 leaves the raw count out, the annex labels it
_ENV.filters["no_paths"] = no_paths              # NEXT 391: Appendix J's stage reasons
_ENV.filters["role_word"] = report_main.role_word       # pen 1 Dec: "unknown" prints as the console's "Not identified yet"
_ENV.filters["plural"] = plural          # every count in the page agrees its noun through this
_ENV.filters["client"] = client_text     # the main report's titles and actions (S3: the LAN console's words)
_ENV.filters["capitalize_first"] = lambda t: (t[:1].upper() + t[1:]) if isinstance(t, str) else t   # not str.capitalize: keeps "SIEM"


FONT_URL = re.compile(r"url\(fonts/([A-Za-z0-9_.-]+\.(woff2|ttf))\)")
FONT_MIME = {"woff2": "font/woff2", "ttf": "font/ttf"}
FONTS = TEMPLATES / "themes" / "fonts"


def _inline_fonts(css: str) -> str:
    """Every `url(fonts/X.woff2|ttf)` in a stylesheet becomes the font itself as a data: URI, so the
    page prints with nothing fetched. The fonts are files of this package (themes/fonts, OFL)."""
    def inline(m: re.Match) -> str:
        data = base64.b64encode((FONTS / m.group(1)).read_bytes()).decode("ascii")
        return f"url(data:{FONT_MIME[m.group(2)]};base64,{data})"
    return FONT_URL.sub(inline, css)


# NEXT 168 R2: the one switch for the likely-role guess on the LAN-served main report (Swayam LIKELY-IN-REPORT-30N "Yes, client
# report"); off, the main report is byte-identical to the same run without role_likely. The annex shows the guess either way.
SHOW_LIKELY_ON_MAIN = True
GUESS_HEADING, GUESS_CAPTION, GUESS_NAMES = report_main.GUESS_HEADING, report_main.GUESS_CAPTION, report_main.GUESS_NAMES
guess_one = report_main.guess_one

# Report v2 (NEXT 168). One switch for what a site theme still changes in the v2 look (M7, Swayam's
# call, after the demo; the pen's default 29 Nov): False = the one approved look, and a theme keeps
# its logo and its accent (its `--navy` band colour becomes the v2 band); True = the theme's whole
# stylesheet goes in after the v2 one, its own fonts and page boxes winning, as on report v1.
V2_THEME_FULL = False
CSS_COMMENT = re.compile(r"/\*.*?\*/", re.S)
THEME_ACCENT = re.compile(r"--navy:\s*(#(?:[0-9A-Fa-f]{6}|[0-9A-Fa-f]{3}))\s*;")   # opaque only: no alpha digits


def _theme_accent(name: str) -> str | None:
    """The theme's band colour (`--navy` in its :root), or None when it names none."""
    m = THEME_ACCENT.search((TEMPLATES / "themes" / f"{name}.css").read_text(encoding="utf-8"))
    return m.group(1) if m else None


def v2_css(meta: dict, theme: Theme | None = None) -> str:
    """The v2 stylesheet for one report, fonts inlined: report-v2.css filled with the run's own
    running header and footer (every string through the `css` filter), then the theme as
    V2_THEME_FULL says."""
    head = " · ".join(x for x in (meta.get("site") and f"site {meta['site']}", meta.get("title"),
                                  meta.get("started")) if x)
    foot = " · ".join(x for x in (meta.get("marking"), meta.get("run_id") and f"Run {meta['run_id']}",
                                  "every figure is counted from this run") if x)   # a missing value is left out, never "None"
    # R1 A3: the site's own report.footer (site.yml) ends the running footer; the default footer is the org, already top left
    footer = meta.get("footer") if meta.get("footer") and meta.get("footer") != meta.get("org") else None
    css = _ENV.get_template("report-v2.css").render(org=meta.get("org") or "", running_head=head, running_foot=foot,
                                                    footer=footer)
    if theme is not None:
        if V2_THEME_FULL:
            theme_css = (TEMPLATES / "themes" / f"{theme.name}.css").read_text(encoding="utf-8")
            css += "\n" + CSS_COMMENT.sub("", theme_css)          # a theme's notes never reach the page either
        else:
            accent = _theme_accent(theme.name)
            if accent:
                css += "\n:root{--band:" + accent + "}"
    return _inline_fonts(css)


def render_main(ctx: dict, theme: Theme | None = None) -> str:
    """The main report (v2, eight pages, the approved design) as one standalone printable page: the
    v2 stylesheet with its fonts inlined, the same device id -> name map, and nothing fetched."""
    names = {row["id"]: row["name"] for row in ctx["appendix_inventory"]}
    return _ENV.get_template("report-main.html").render(
        ctx, names=names, counts_not_shown=COUNTS_NOT_SHOWN,
        finding_means=report_main.finding_means, likely_words=report_main.LIKELY_WORDS,
        confirmed_words=report_main.CONFIRMED_WORDS, confirmed_short=report_main.CONFIRMED_SHORT,   # NEXT 317
        show_guess=SHOW_LIKELY_ON_MAIN, guess_heading=GUESS_HEADING, guess_caption=GUESS_CAPTION,
        v2_css=v2_css(ctx["meta"], theme),
        theme=theme.name if theme else None,
        theme_logo=_logo_or_none(theme))


# NEXT 168 step 4: the technical annex, the second file of a report. Its order is SPEC "Annex" (report-v2-plan.md section 7:
# "the annex's table of contents follows SPEC"): A inventory, B service versions, C web results, D SMB, E TLS/SSH, F SIEM
# agents not active (NEXT 432 r1: an unknown status counts there), then the CVE detail: today's section 2b tables, then G-I. Every title is today's appendix heading and
# every table under it is today's report section, moved with its words (Appendix A-I, section 2b, section 3's services).
ANNEX_SECTIONS = (("A", "Inventory"), ("B", "Service versions"), ("C", "Web results"), ("D", "SMB fingerprint"),
                  ("E", "TLS and SSH weaknesses"), ("F", "SIEM agents not active"),
                  ("CVE", "Known vulnerabilities (CVEs)"), ("G", "Ubuntu CVEs with no fix released"),
                  ("H", "Possible CVE matches, listed apart and not counted (with the reason)"),
                  ("I", "CVEs the operating system vendor's own security data rules out"),
                  ("J", "Stage record, in each step's own words"))


def _listed(block) -> int:
    """The rows one capped appendix block stands for: those printed plus the `more` it left out."""
    return len(block.get("rows") or []) + int(block.get("more") or 0)


def _looked(ctx: dict, stage: str, rows: int) -> int | str:
    """A count for a section filled by one stage: its rows, or "not checked" when the stage did not run to the end and left
    no row. A row is evidence the run looked; an empty section from a stage that never finished is not a 0."""
    done = any(s["name"] == stage and s["state"] == "done" for s in ctx["method"]["stages"])
    return rows if done or rows else "not checked"


def _vulns_for_annex(vulns: dict | None) -> dict:
    """The tables the annex prints and counts: the uncapped `annex` copy when `vulns_context`
    built one, otherwise the same dict the main pages read (an older or failed context)."""
    if isinstance(vulns, dict) and isinstance(vulns.get("annex"), dict):
        return {**vulns, **vulns["annex"]}
    return vulns or {}


def annex_index(ctx: dict) -> list[dict]:
    """The annex's first page: one line per section, with what its section holds, or the word that says why it holds
    none (SPEC honesty rules: a missing input reads "not checked" / "not recorded", never 0):
      - "not checked": the step that fills it did not run to the end (one of TLS/SSH alone: the count, and a note);
      - "not set up": F on a site with no SIEM (SIEM is optional: a choice, never a gap);
      - "no agents registered": F when the SIEM's register is empty (no agent to be not active);
      - "unreadable": the vulnerability results are there and cannot be read;
      - "nothing to match": no service had a product or CPE, so no CVE could be looked up (not a clean network);
      - "not recorded": I on a run written before ruled-out CVEs were recorded.
    A count of 0 prints "none found" (the pen, 29 Nov): it only arises when the section's step ran to the end.
    The CVE detail counts hosts (its per-host view lists every tier); B counts its service-version rows (its title), not
    the exposed-services table it also prints; every other section counts the rows it prints, a capped block its printed
    rows plus the `more` it left out."""
    vulns, smb, tls_ssh, fleet = _vulns_for_annex(ctx.get("vulns")), ctx["appendix_smb"], ctx["appendix_tls_ssh"], ctx.get("fleet")
    vdone = bool(vulns) and not vulns.get("unreadable") and vulns.get("status") == "done"
    vword = "unreadable" if vulns and vulns.get("unreadable") else "not checked"
    tls, ssh = tls_ssh["tls_checked"], tls_ssh["ssh_checked"]
    counts = {
        "A": _looked(ctx, "discover", len(ctx["appendix_inventory"])),
        "B": _looked(ctx, "versions", len(ctx["appendix_versions"])),
        "C": _looked(ctx, "web", len(ctx["appendix_web"])),
        "D": len(smb["rows"]) if smb["checked"] else "not checked",
        "E": (len(tls_ssh["tls"]) + len(tls_ssh["ssh"])) if tls or ssh else "not checked",
        "F": ("not set up" if not ctx["coverage"].get("siem_configured") else
              "not checked" if not fleet or fleet.get("agents") is None else
              "no agents registered" if not fleet.get("registered") else len(fleet["agents"])),
        "CVE": (vword if not vdone else "nothing to match" if vulns.get("nothing_to_match") and not vulns.get("shown")
                else _listed(vulns.get("hosts") or {})),
        "G": _listed(vulns.get("appendix_nofix") or {}) if vdone else vword,
        "H": _listed(vulns.get("appendix_unverified") or {}) if vdone else vword,
        "I": (vword if not vdone else _listed(vulns.get("appendix_ruled") or {}) if vulns.get("ruled_out_recorded")
              else "not recorded"),
        "J": len(ctx["method"]["stages"]),
    }
    notes = {"E": "SSH not checked" if tls and not ssh else "TLS not checked" if ssh and not tls else None}
    return [{"letter": k, "title": t, "count": counts[k] if isinstance(counts[k], int) else None,
             "unit": "host" if k == "CVE" else "row", "word": None if isinstance(counts[k], int) else counts[k],
             "note": notes.get(k)} for k, t in ANNEX_SECTIONS]


def render_annex(ctx: dict, theme: Theme | None = None) -> str:
    """The technical annex (annex.html): the same context as the main report, every table behind it, one standalone
    printable page in the v2 look (`v2_css`, report-parts.html), with the same escaping as `render_main`. When
    `vulns_context` built an uncapped `annex` copy (NEXT 469), the annex prints and counts that copy; the main
    pages keep the capped keys. No figure is counted here that the annex view did not count."""
    page = ctx
    v = ctx.get("vulns")
    if isinstance(v, dict) and isinstance(v.get("annex"), dict):
        page = {**ctx, "vulns": _vulns_for_annex(v)}
    names = {row["id"]: row["name"] for row in page["appendix_inventory"]}
    annex = annex_index(page)
    return _ENV.get_template("report-annex.html").render(
        page, names=names, annex=annex, sec={row["letter"]: row for row in annex}, v2_css=v2_css(page["meta"], theme),
        guess_heading=GUESS_HEADING, guess_caption=GUESS_CAPTION,
        counts_not_shown=COUNTS_NOT_SHOWN,          # r7e (NIT-9): no reader prints these keys (run.py), Appendix J neither
        confirmed_words=report_main.CONFIRMED_WORDS,   # NEXT 317: the annex prints "Confirmed" too, so it says what it means
        likely_words=report_main.LIKELY_WORDS,      # r1b NIT-2: the annex prints "Likely", so it says what it means
        theme=theme.name if theme else None, theme_logo=_logo_or_none(theme))


def _logo_or_none(theme: Theme | None) -> str | None:
    """The theme's logo as a data: URI, or None: a logo deleted, swapped for a symlink or for a
    non-image since the site loaded prints the report without it rather than failing it."""
    if theme is None:
        return None
    try:
        return theme.logo_uri()
    except OSError:
        return None


def _chrome_path_in(config: Path) -> str | None:
    """The raw `chrome_path` string from one YAML file, or None when the file is missing, unreadable,
    or the key is blank or not a string."""
    try:
        doc = yaml.safe_load(config.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError):
        return None
    path = doc.get("chrome_path") if isinstance(doc, dict) else None
    if not isinstance(path, str) or not path.strip():
        return None
    return path.strip()


def configured_chrome(config: Path | None = None, local: Path | None = None) -> str | None:
    """`chrome_path` when it names an executable regular file, else None (NEXT 438 / 443): no file, a
    file that is not YAML, no key, a key that is not a string, or a path that is gone or not executable are all the same
    nothing, so the lookup goes on to the four names and a print with none says NO_CHROME.

    With no arguments, `config/report.yml` is read first and `config/report.local.yml` (git-ignored)
    overlays it when present. An explicit `config` (tests) is that file alone, unless `local` is also
    given. Only an absolute path is used (r0 #6): the console and the engine run from different folders."""
    if config is None and local is None:
        files = (CHROME_CONFIG, CHROME_LOCAL_CONFIG)
    else:
        files = tuple(p for p in (config, local) if p is not None)
    path = None
    for src in files:
        value = _chrome_path_in(src)
        if value is not None:
            path = value
    if path is None or not os.path.isabs(path):
        return None
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def find_chrome() -> str | None:
    """The browser to print with, or None: `CHROME_PATH` wins — a blank one is no path, so it means
    the same as an unset one — then `chrome_path` from config/report.yml overlaid by
    config/report.local.yml (NEXT 443), and otherwise the four names are
    looked for in order. None is an answer, not a failure: the caller says in words that this machine cannot print."""
    path = os.environ.get(CHROME_ENV)
    if path:
        return path
    if (configured := configured_chrome()) is not None:
        return configured
    for name in CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


def is_plain_file(path: Path) -> bool:
    """A regular file, judged without following a link: the console's read routes use this too (NEXT 127 N4)."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _refuse_unless_plain(path: Path, error: type[ReportError] = PrintError) -> None:
    """`path` is absent or a regular file, judged without following a link: a symlinked or non-file report file is a
    refusal that names it (NEXT 115), because writing it would write wherever the link points. `error` is what is raised:
    the page is a `ReportError` (the console answers 409), the PDF a `PrintError` (503)."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return
    except OSError as exc:
        raise error(f"{path}: cannot be checked ({exc})") from exc
    if not stat.S_ISREG(mode):
        raise error(f"{path}: not a plain file (a link or a folder is there); remove it and run the report again")


def _write_text_atomic(path: Path, text: str) -> None:
    """`path` holds `text` whole or not at all: a private temp file in the same folder, then os.replace onto the name. A
    rename replaces a planted link instead of following it, and a reader never sees half a page (NEXT 127 N2)."""
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".report-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:  # broad: remove the temp file on any failure, then re-raise
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _clear_stale_profiles(folder: Path) -> None:
    """Delete the `.chrome-*` profiles a killed engine left in `folder` (NEXT 116). Only called by a print that holds the
    folder's print lock (`acquire_print`): a live browser started by a print that took the lock holds it too, through
    the inherited descriptor. A print that took no lock (only tests do) gives its browser none, and a later locked print
    may delete that browser's profile. A link is unlinked, never followed."""
    try:
        names = [p for p in folder.iterdir() if p.name.startswith(PROFILE_PREFIX)]
    except OSError:
        return
    for p in names:
        try:
            if p.is_symlink() or not p.is_dir():
                p.unlink()
            else:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def render_pdf(html_path: Path, pdf_path: Path, chrome: str | None = None,
               timeout: int = PDF_TIMEOUT, run=_print_in_group) -> Path:
    """Print an already-written page to `pdf_path` and hand the path back. Every way the print can
    fail is a `ReportError` naming the file: no browser to ask, a browser that could not be started
    or that hung past its timeout, a browser that said it failed, and — the one a caller would
    otherwise never notice — a browser that exited 0 and left no PDF, or an empty one, behind.

    The browser gets a profile of its own, made in the folder the PDF lands in and deleted again
    either way (`PROFILE_PREFIX`), and it runs in its own process group so a timeout takes its
    children with it; see `_print_in_group`. It prints INTO that profile (`<pdf name>.part`: report.pdf.part, annex.pdf.part) and the engine renames the
    file onto the report name after checking it, so an engine killed mid-print leaves the finished page in
    `.chrome-*/<pdf name>.part` (raw: a purge or the next locked print removes it) and no `report.pdf` at all."""
    chrome = chrome or find_chrome()
    if not chrome:
        raise PrintError(NO_CHROME)
    target = pdf_path.parent.resolve() / pdf_path.name     # the FOLDER is resolved, never the file: a link is not followed
    _refuse_unless_plain(target)                           # NEXT 115: a planted report.pdf link is a refusal, not a write elsewhere
    held = print_lock_fd(pdf_path.parent)          # the browser keeps the run's print lock if the engine dies (NEXT 109)
    if held is not None:
        _clear_stale_profiles(target.parent)       # NEXT 116: this print holds the lock, so no live browser owns one
    target.unlink(missing_ok=True)       # an earlier print must not pass for this one
    profile = tempfile.mkdtemp(prefix=PROFILE_PREFIX, dir=str(target.parent))
    out = Path(profile) / f"{target.name}.part"   # the browser prints INTO its private profile (0700, random name)...
    argv = [chrome, *PDF_FLAGS, f"--user-data-dir={profile}", f"--print-to-pdf={out}",
            PDF_BUDGET, html_path.resolve().as_uri()]
    extra = {"pass_fds": (held,)} if held is not None else {}
    try:
        # NEXT 427: UTF-8 whatever the locale, errors="replace": bytes that are not UTF-8 on the browser's stdout/stderr
        # (also read after a timeout's group kill) never raise; only the exit code and the file decide
        printed = run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                      stdin=subprocess.DEVNULL, env=scrubbed_environ(), **extra)   # no shell proxy (NEXT 105)
    except subprocess.TimeoutExpired as exc:
        raise PrintError(f"{target}: Chrome did not finish in {timeout} s") from exc
    except OSError as exc:
        raise PrintError(f"{target}: cannot run {chrome} ({exc})") from exc
    else:
        if printed.returncode != 0:
            raise PrintError(f"{target}: Chrome exited {printed.returncode}")
        if os.path.lexists(out) and not is_plain_file(out):     # what the browser left must be a plain file, not a link
            raise PrintError(f"{target}: Chrome's output was not a plain file")
        if not out.is_file() or out.stat().st_size == 0:
            raise PrintError(f"{target}: Chrome left no PDF behind")
        try:
            os.replace(out, target)                    # ...and the engine renames it into place: a link at the name is replaced
        except OSError as exc:                         # a folder planted at the name mid-print (NEXT 132 S-1): a PrintError, not a 500
            raise PrintError(f"{target}: the printed PDF cannot be put in place ({exc})") from exc
    finally:
        shutil.rmtree(profile, ignore_errors=True)     # no browser state outlives the print
    return pdf_path


ANNEX_HTML, ANNEX_PDF = "annex.html", "annex.pdf"


def annex_paths(run_dir: Path) -> tuple[Path, Path]:
    """Where a run's technical annex is: fixed names in the run folder, beside report.html and report.pdf (plan C3)."""
    return run_dir / ANNEX_HTML, run_dir / ANNEX_PDF


REMADE_EVENT = "report_remade"
REMADE_RESULT = "REPORT-REMADE"          # r0 #7: the scope page's audit tail reads result/tool/reason
REMADE_REASON = "the report was made again; the report stage had failed: "


def record_remade(run_dir: Path, site: str, now: datetime) -> bool:
    """NEXT 438 / 443: after a print that made the PDFs (`scan report`, the console's re-print), a finished run whose report
    stage says `failed` now says `done`. The audit line comes first, keeping the failure's own words, so run.json never
    says done without the log saying when and why. Only `stages.report` in the raw run.json is patched (a JSON load, that
    one key changed, an atomic write): keys a newer minor wrote are kept. A run that is still running is left alone.
    What keeps a writer off run.json here is the caller's per-run print lock (held
    across the print and this call) and the `running` check on run.json read again here: the site lock the callers also
    hold is shared and only keeps a purge out, and an engine does not write run.json after its final save. An audit or
    run.json that cannot be written raises OSError, and run.json then still says failed. An audit
    line written before a run.json save that failed is kept: a second try writes a second line (r0 #5, accepted). True when
    it changed. False, with nothing written, for every run.json this cannot or will not patch: missing, unreadable, not an
    object, or refused by `check_schema` (a newer major or a malformed schema_version, as every other reader refuses it)."""
    path = run_dir / "run.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            check_schema(raw, path)         # SchemaError is a ValueError: a newer major reads as unreadable (NEXT 483)
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    if not isinstance(raw, dict) or raw.get("state") == "running":
        return False
    stages = raw.get("stages")
    if not isinstance(stages, dict):
        return False
    stage = stages.get("report")
    if not isinstance(stage, dict) or stage.get("state") != "failed":
        return False
    auditlog.append(run_dir.parent / auditlog.AUDIT, {     # `run` is the folder name, as the guard writes it (r0 #3)
        "ts": now.astimezone(timezone.utc).isoformat(timespec="seconds"), "event": REMADE_EVENT,
        "result": REMADE_RESULT, "tool": "report", "site": site, "run": run_dir.name, "was": "failed",
        "reason": f"{REMADE_REASON}{stage.get('reason')}"})
    updated = dict(stage)
    updated["state"] = "done"
    updated["reason"] = None
    stages = dict(stages)
    stages["report"] = updated
    raw["stages"] = stages
    _write_text_atomic(path, json.dumps(raw, indent=1))
    return True


def generate(run_dir: Path, site: Site | None, now: datetime,
             chrome: str | None = None) -> tuple[Path, Path]:
    """The report of one finished run, written beside the files it was counted from: the main
    report and its technical annex (NEXT 168), both from one context, so the annex carries the
    main report's generated stamp. The two pages first, so a machine with no browser still leaves a
    reader something to open, then the two PDFs. Returns report.html and report.pdf, as it always
    has; the annex is at `annex_paths(run_dir)` (plan C3). The main report is the v2 eight pages
    (`render_main`).

    Both pages are rendered before either is written, so a render that fails leaves the old pair
    as it was rather than a new report beside an old annex. Both page names are refused unless
    each is a plain file or absent, before either is written (ReportError, as the page always was);
    each PDF name is refused by its own print (PrintError). An earlier annex.pdf goes before the
    first print, so a print that fails part-way never leaves an old annex PDF beside a new annex
    page; render_pdf removes an earlier report.pdf itself."""
    html_path = run_dir / "report.html"
    annex_path, annex_pdf = annex_paths(run_dir)
    for page in (html_path, annex_path):
        _refuse_unless_plain(page, ReportError)
    ctx, theme = build_context(run_dir, site, now), site.theme if site else None
    main_page, annex_page = render_main(ctx, theme=theme), render_annex(ctx, theme=theme)
    _write_text_atomic(html_path, main_page)
    _write_text_atomic(annex_path, annex_page)
    _refuse_unless_plain(annex_pdf)                # a planted annex.pdf link is a refusal, never unlinked as if it were ours
    annex_pdf.unlink(missing_ok=True)
    pdf_path = render_pdf(html_path, run_dir / "report.pdf", chrome=chrome)
    render_pdf(annex_path, annex_pdf, chrome=chrome)
    return html_path, pdf_path
