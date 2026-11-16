"""web: httpx confirms which candidate URLs really serve HTTP(S), then two nuclei passes run on
those alone (the guard enforces tags, rate and no callbacks).

Pass A is the versioned A-recommended generic exposures/misconfig set plus the AI-service
checks (scanengine.nuclei_pass_a.PASS_A_AI, which is what the AI ports AI1/AI2 are looked for with),
with -stats so the
up-front estimate (total_requests and requests/service) comes from this pass. Pass B is
nuclei's automatic scan (-as) for tech-targeted checks; its estimate is recorded as not
available, and services that yielded no tech tags are counted. Both passes use the same
guard-injected rate limits. Findings are merged into nuclei.jsonl.

Incremental (speed option A, scanengine.webcarry): on a repeat same-profile, same-range run, a
confirmed service whose httpx fingerprint (body SHA-256 included) equals the previous run's and
whose last full check is at most 7 days old is left out of BOTH passes, and the previous run's
findings on it are copied into nuclei-carried.jsonl tagged carried_from/checked_in, then merged.
`scan run --full-web` (ctx.full_web) scans every service. A first run, a new network, a run without
httpx or any doubt about the baseline scans everything, as before. web-services.json records each
service's fingerprint and last full check for the next run.

Candidates come from versions.json when the versions stage ran (service names and ssl-cert tell
http from https), else from ports.json by port number, so the quick profile (no versions stage)
still gets httpx. Without httpx, nuclei runs on the candidates as in M1. Fragile hosts get no
web probe of any kind.
"""
import subprocess
import threading
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import json

from scanengine import webcarry

from scanengine.nuclei_pass_a import (
    PASS_A_RULE,
    first_nuclei_stats,
    list_pass_a,
    parse_services_without_tags,
    pass_a_template_paths,
    requests_per_service,
)
from scanengine.parsers import httpx_pairs, jsonl, nuclei_lines
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, timeout_reason, unusable_reason, usable

# 11434 Ollama, 7860 Gradio/Langflow, 8188 ComfyUI, 6274 MCP Inspector, 6333 Qdrant: the AI
# services AI1 scans for by name, so a port number alone is enough to try HTTP on them (AI2).
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 11434, 7860, 8188, 6274, 6333}
TLS_FIRST_PORTS = {443, 8443}          # by number alone: try https, then plain http
HTTPX_FLAGS = ("-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code", "-tls-grab",
               "-web-server", "-irh", "-hash", "sha256")
PASS_A_JSONL, PASS_B_JSONL = "nuclei-pass-a.jsonl", "nuclei-pass-b.jsonl"
PASS_A_LOG, PASS_B_LOG = "web-pass-a.log", "web-pass-b.log"
MERGED_JSONL = "nuclei.jsonl"
# what each tool may take before this stage gives up on it (audit 8): httpx answers every candidate
# in minutes, a nuclei pass over a whole range is the slow half of the run, and neither may sit on
# the pipeline forever. The guard kills the whole group past the ceiling.
HTTPX_TIMEOUT = 30 * 60
NUCLEI_TIMEOUT = 120 * 60


def web_urls(versions: dict) -> list[str]:
    urls = []
    for ip in sorted(versions, key=ip_key):
        for p in versions[ip]["ports"]:
            svc, scripts = p["service"], p["scripts"]
            if p["port"] == 5357 or not ("http" in svc or "http-title" in scripts or p["port"] in WEB_PORTS):
                continue
            tls = "ssl-cert" in scripts or "https" in svc or svc.startswith("ssl")
            urls.append(f"{'https' if tls else 'http'}://{ip}:{p['port']}")
    return urls


def port_urls(ports: dict) -> list[str]:
    """Candidates by port number only (no service names without the versions stage)."""
    urls = []
    for ip in sorted(ports, key=ip_key):
        for p in ports[ip]:
            if p["port"] in WEB_PORTS:
                schemes = ("https", "http") if p["port"] in TLS_FIRST_PORTS else ("http",)
                urls += [f"{s}://{ip}:{p['port']}" for s in schemes]
    return urls


def candidate_urls(versions: dict | None, ports: dict) -> list[str]:
    return web_urls(versions) if versions is not None else port_urls(ports)


def _read(ctx: StageContext, name: str) -> dict | None:
    path = ctx.run_dir / name
    return json.loads(path.read_text()) if path.exists() else None


def _watch_stats(log_path: Path, counts: dict, n_services: int,
                 report: Callable[[dict], None], stop: threading.Event):
    while not stop.wait(0.05):
        if not log_path.exists():
            continue
        got = first_nuclei_stats(log_path.read_text(errors="replace"), complete_lines_only=True)
        if got is not None:
            _record_pass_a_stats(counts, got[1], n_services, report)
            return


def _record_pass_a_stats(counts: dict, total: int, n_services: int,
                         report: Callable[[dict], None]) -> None:
    counts["pass_a_total_requests"] = total
    counts["pass_a_requests_per_service"] = requests_per_service(total, n_services)
    report(dict(counts))


def _merge_findings_counted(run_dir: Path) -> tuple[int, int]:
    """Pass A + Pass B + the carried lines into nuclei.jsonl, as (findings, dropped lines): a
    carried line whose (template, matched-at) a pass found afresh this run is dropped — fresh beats
    carried, never twice — and a line the reader cannot use is counted, not silently lost (audit
    item 5: nine findings off twelve lines used to report `findings: 9` and nothing else)."""
    parts, fresh = [], set()
    for name in (PASS_A_JSONL, PASS_B_JSONL):
        path = run_dir / name
        if path.exists():
            text = path.read_text()
            parts.append(text if not text or text.endswith("\n") else text + "\n")
            fresh |= {(o.get("template-id"), o.get("matched-at")) for o in jsonl(path)[0]}
    for obj in jsonl(run_dir / webcarry.CARRIED_JSONL)[0]:
        if (obj.get("template-id"), obj.get("matched-at")) not in fresh:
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


ALL_CARRIED = "not run (all carried)"
NOT_RUN = "not run"               # pass B never ran, so its counts are no count at all (audit 11)


def _nuclei_version(ctx: StageContext) -> str | None:
    info = ctx.tools.get("nuclei")
    return info.version if info is not None else None


def _plan_carry(ctx: StageContext, urls: list[str], templates: dict):
    """(plan, baseline or None, why there is none, this run's fingerprints)."""
    fps = webcarry.current_fingerprints(ctx.run_dir / "httpx.json")
    baseline, why = (None, None) if ctx.full_web else webcarry.load_baseline(
        ctx.run_dir, ctx.target_range, ctx.profile_name, _nuclei_version(ctx), templates,
        scope_sha256=ctx.scope_sha256)
    try:
        now = datetime.fromisoformat(ctx.started)
    except (TypeError, ValueError):
        baseline, why = None, "run start time unreadable"
        now = datetime.now().astimezone()
    return (webcarry.plan_carry(urls, fps, baseline, now, full=ctx.full_web,
                                current_macs=webcarry.host_macs(ctx.run_dir)),
            baseline, why, fps)


def _pass_b_skips(run_dir: Path) -> int:
    path = run_dir / PASS_B_LOG
    if not path.exists():
        return 0
    return parse_services_without_tags(path.read_text(errors="replace"))


def run(ctx: StageContext) -> StageResult:
    nuclei = bool(ctx.profile.get("nuclei", False))
    httpx = usable(ctx, "httpx") is not None
    if not httpx and not nuclei:
        return StageResult("skipped", reason=f"{unusable_reason(ctx, 'httpx')}; "
                                             "this profile does not run nuclei")
    # fragile hosts get discovery and port listing only, never a web probe
    keep = lambda table: {ip: v for ip, v in (table or {}).items()  # noqa: E731
                          if not ctx.scope.is_fragile(ip)}
    versions = _read(ctx, "versions.json")
    urls = candidate_urls(keep(versions) if versions is not None else None,
                          keep(_read(ctx, "ports.json")))
    counts: dict = {"urls": len(urls)}
    if httpx and urls:
        args = [a for url in urls for a in ("-u", url)] + [*HTTPX_FLAGS, "-o", "httpx.json"]
        try:
            rc = ctx.guard.call("httpx", args, "httpx.log", timeout=HTTPX_TIMEOUT)
        except subprocess.TimeoutExpired:
            return StageResult("failed", reason=timeout_reason(HTTPX_TIMEOUT), counts=counts)
        if rc != 0:
            return StageResult("failed", reason=f"httpx exited {rc}")
        asked = set(urls)
        rows, dropped = httpx_pairs(ctx.run_dir / "httpx.json")
        answered = {f"{r['scheme']}://{r['ip']}:{r['port']}" for r, _raw in rows}
        urls = [u for u in urls if u in answered & asked]   # nuclei only where httpx got a reply
        counts |= {"confirmed": len(urls), "unparsed": jsonl(ctx.run_dir / "httpx.json")[1]}
        if dropped:          # a line httpx wrote that is no web service to the rest of the run
            counts["httpx_rows_dropped"] = dropped   # only when non-zero, like agents_lines_dropped
    elif httpx:
        counts |= {"confirmed": 0, "unparsed": 0}
    if not nuclei:
        return StageResult("done", counts=counts)
    if not urls:
        return StageResult("done", counts=counts | {"findings": 0})

    selected = list_pass_a(ctx.templates_dir)
    templates = webcarry.templates_identity(ctx.templates_dir, len(selected))
    # incremental: only with httpx (no fingerprints without it)
    carry = _plan_carry(ctx, urls, templates) if httpx else None
    if carry is not None:
        plan, baseline, why, fps = carry
        lines = webcarry.carry_findings(baseline, plan, webcarry.host_ports(ctx.run_dir)) \
            if baseline is not None and plan.carried else []
        (ctx.run_dir / webcarry.CARRIED_JSONL).write_text(
            "".join(json.dumps(o) + "\n" for o in lines))
        (ctx.run_dir / webcarry.SERVICES_JSON).write_text(json.dumps(
            webcarry.service_records(ctx.run_dir.name, ctx.started, fps, plan, baseline),
            indent=1))
        counts |= {"carried": len(plan.carried), "scanned": len(plan.scan),
                   "carried_from": baseline.run_id if plan.carried else None,
                   "carried_findings": len(lines),
                   # item 8: a line on a carried web service vs one carried by the Pass B host rule
                   "carried_web_findings": sum(1 for o in lines
                                               if webcarry.line_service_url(o) in plan.carried),
                   "carried_other_findings": sum(1 for o in lines
                                                 if webcarry.line_service_url(o) not in plan.carried)}
        if ctx.full_web:
            counts["full_web"] = True
        elif not plan.carried and why:
            counts["carry_note"] = why
        urls = plan.scan

    counts |= {
        "pass_a_rule": PASS_A_RULE,
        "pass_a_templates_selected": len(selected),
        "templates_sha256": templates["templates_sha256"],
        "pass_b_templates_selected": "not available",
        "pass_b_total_requests": "not available",
        # until pass B has run these are its own words, not a count of nothing
        "pass_b_services_without_tags": NOT_RUN,
    }
    ctx.report_counts(dict(counts))
    if not urls:                                   # every service unchanged: no nuclei call at all
        counts |= {"pass_a_total_requests": ALL_CARRIED, "pass_a_requests_per_service": ALL_CARRIED,
                   "pass_b_templates_selected": ALL_CARRIED, "pass_b_total_requests": ALL_CARRIED,
                   "pass_b_services_without_tags": ALL_CARRIED}
        _publish_findings(counts, ctx.run_dir)
        return StageResult("done", counts=counts)

    url_args = [a for url in urls for a in ("-u", url)]
    args_a = list(url_args)
    for path in pass_a_template_paths():
        args_a += ["-t", path]
    args_a += ["-jle", PASS_A_JSONL, "-stats", "-si", "30", "-nc"]

    stop = threading.Event()
    watcher = threading.Thread(target=_watch_stats,
                               args=(ctx.run_dir / PASS_A_LOG, counts, len(urls),
                                     ctx.report_counts, stop),
                               daemon=True, name="nuclei-pass-a-stats")
    watcher.start()
    pass_a_timed_out = False
    try:
        rc_a = ctx.guard.call("nuclei", args_a, PASS_A_LOG, timeout=NUCLEI_TIMEOUT)
    except subprocess.TimeoutExpired:
        pass_a_timed_out = True
    finally:
        stop.set()
        watcher.join(timeout=1)
    if "pass_a_total_requests" not in counts and (ctx.run_dir / PASS_A_LOG).exists():
        got = first_nuclei_stats((ctx.run_dir / PASS_A_LOG).read_text(errors="replace"))
        if got is not None:
            _record_pass_a_stats(counts, got[1], len(urls), ctx.report_counts)
    if pass_a_timed_out:
        # what pass A got through before the guard killed the group is still worth merging
        _publish_findings(counts, ctx.run_dir)
        return StageResult("failed", reason=timeout_reason(NUCLEI_TIMEOUT), counts=counts)
    if rc_a != 0:
        _publish_findings(counts, ctx.run_dir)
        return StageResult("failed", reason=f"nuclei pass A exited {rc_a}", counts=counts)

    args_b = [*url_args, "-as", "-jle", PASS_B_JSONL, "-nc"]
    try:
        rc_b = ctx.guard.call("nuclei", args_b, PASS_B_LOG, timeout=NUCLEI_TIMEOUT)
    except subprocess.TimeoutExpired:
        counts["pass_b_timed_out"] = True
        _publish_findings(counts, ctx.run_dir)
        return StageResult("failed", reason=timeout_reason(NUCLEI_TIMEOUT), counts=counts)
    counts["pass_b_services_without_tags"] = _pass_b_skips(ctx.run_dir)
    _publish_findings(counts, ctx.run_dir)
    ctx.report_counts(dict(counts))
    if rc_b != 0:
        return StageResult("failed", reason=f"nuclei pass B exited {rc_b}", counts=counts)
    return StageResult("done", counts=counts)
