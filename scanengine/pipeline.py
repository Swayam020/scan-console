"""Run the selected stages in order, honour dependencies and Stop, and keep run.json current.

After the deterministic `analyse`, two post-scan stages run inside the same engine process, so the
run page shows them live and Stop works between them: `analyst` (advisory notes from the site's
model) and `report` (report.html + report.pdf). Neither can fail the run: the findings written by
`analyse` are the record, and a model that is down or a machine without Chrome is a failed stage
with its reason, never a failed scan. A run.json that does not list them (an older caller) runs
neither.

Auto-fragile hand-off (Z0.2, RZ-1): right after `ports` is saved done or partial, the live hosts are
classified (scanengine/autofragile.py, the ruleset loaded as the ports stage loads it), joined with
the ports stage's own fallback (`counts.auto_fragile_fallback`), recorded in run.json
(`auto_fragile`), put into `ctx.scope` and, through `Guard.widen_scope`, into the guard. Every later
stage filter, tls's own Ctx, the guard's #10 check, inventory and the report read one of the two.
It fails closed. If classify raises, every address with an open port is auto-fragile
("classification failed: <reason>") and `ports` is partial. Any other error in the hand-off (a
widen_scope refusal included) skips every stage after `ports` but wazuh (versions, smb, web, tls,
ssh, and any probe stage added later) with that reason, and the run is partial. A set already recorded in run.json is applied the same way before the first stage (a
future resume), and one that cannot be applied skips the same stages."""
import json
import threading
import time
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path

from scanengine import analyst, autofragile, cdn, giveups, exceptions as site_exceptions, inventory, report, \
    rules, vulns
from scanengine.analyse import analyse
from scanengine.analyst_validate import AnalystError
from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.estimate import estimate
from scanengine.intensity import clamp_to_ceiling, slots_of
from scanengine.run import BUDGET_REASON, PROBLEM_STATES, WINDOW_FIRST, RunState, budget_skipped, now_iso
from scanengine.site import SiteError, scope_sha256
from scanengine.sitelock import LockHeld, acquire_print
from scanengine.stages import StageContext, confirmed_only, usable

STAGE_ORDER = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh")
# web needs ports only: it takes candidates from versions.json when that stage ran, else from
# ports.json, so the quick profile (no versions) still runs httpx
DEPENDS = {"ports": "discover", "versions": "ports", "smb": "ports", "web": "ports",
           "tls": "ports", "ssh": "ports"}


def default_registry() -> dict:
    from scanengine.stages import discover, ports, smb, ssh, tls, versions, web, wazuh
    return {"discover": discover.run, "ports": ports.run, "versions": versions.run,
            "smb": smb.run, "web": web.run, "tls": tls.run, "ssh": ssh.run,
            "wazuh": wazuh.run}


POST_STAGES = ("analyst", "report")     # after analyse, in this order; both need analyse done
# When the auto-fragile set cannot be put in place, every stage after `ports` is skipped, so no
# deep probe can reach a host the scanner could not judge: by construction, so a probe stage added
# to STAGE_ORDER later is skipped too. Only these send nothing to a scanned host (wazuh reads the
# SIEM) and still run.
NO_PROBE_STAGES = ("wazuh",)
CLASSIFY_FAILED = "classification-failed"   # the `signature` of a host the classifier never judged
PORTS_FALLBACK = "ports-fallback"           # ... of one the ports stage's fallback named (Z3)
NOTE_SECTIONS = ("summary", "chains", "gaps", "rule_proposals")
# NEXT 277 (TIME-BUDGET-S-30N, BUDGET-NO-AI-CUT-30N): a site's time budget leaves out, at a stage's boundary and never mid-stage,
# a probe stage whose estimate does not fit in what is left of min(budget, authorised window). Only these may be left out;
# discover and ports are never left out but count; wazuh, vulns, analyse and the post stages (the AI notes, the report) are
# neither left out nor counted. The budget never sets guard.stopped, never kills a stage and changes no rate or timeout.
BUDGET_STAGES = ("versions", "smb", "web", "tls", "ssh")
BUDGET_COUNTED = ("discover", "ports") + BUDGET_STAGES
_monotonic = time.monotonic                 # the budget's clock: a wall-clock jump never skips or admits a stage
POLL_S = 0.2                            # how often a post stage looks at Stop while it waits


def _attempt(stage, func) -> None:
    try:
        result = func()
        stage.state, stage.reason, stage.counts = result.state, result.reason, result.counts
    except Stopped as exc:
        stage.state, stage.reason = "stopped", exc.stage_reason   # a user's Stop, or a closed window
    except Refused as exc:
        stage.state, stage.reason = "failed", f"guard refused: {exc}"
    except Exception as exc:  # a stage bug must not kill the run or lose run.json
        stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"


def _counts_in(name: str, state: RunState, ctx: StageContext) -> dict:
    """What `estimate` needs, from the upstream stages' recorded counts (discover `live`, ports
    `with_open`) and the run's own inputs; {} when an upstream count is not there, which is no
    estimate (scanengine.estimate)."""
    def up(stage: str, key: str):          # what DEPENDS accepts: an upstream done or partial
        s = state.stages.get(stage)
        return (s.counts or {}).get(key) if s is not None and s.state in ("done", "partial") \
            else None

    if name == "discover":
        from scanengine.stages import discover
        try:
            return {"targets": len(discover._sweep_list(ctx))}
        except Exception:                   # a context that cannot list its sweep has no estimate
            return {}
    if name == "ports":
        live = up("discover", "live")
        if live is None:
            return {}
        naabu = usable(ctx, "naabu") is not None
        out = {"hosts": live, "naabu": naabu, "ports": ctx.profile.get("top_ports", 100)}
        # the extra call's ports from the helper the ports stage calls, with the stage's own inputs
        # (Z4); a broken ruleset bills what the stage then scans and records why. Billed on every
        # live host: an upper bound on probes, not strictly on time (DQ1: the site-fragile hosts'
        # own call runs after it at its per-device rate, plus one tool start; small, not billed)
        extra, why = autofragile.extra_ports_or_why(ctx.profile, ctx.ports_extra, ctx.config_dir,
                                                    ctx.site_rules, naabu)
        out["extra"] = len(extra)
        if why:
            out["basis"], out["extra_error"] = "signature_ports_failed", why
        return out
    with_open = up("ports", "with_open")
    if with_open is not None and state.stages["ports"].state == "partial":
        # R29: a failed confirmation group's hosts get no deep probe, so the share counts only the
        # hosts with a confirmed port (ports' own with_open counts them all)
        try:
            table = confirmed_only(_read_json(ctx, "ports.json"))
            with_open = with_open if table is None else sum(1 for ps in table.values() if ps)
        except Exception:                   # an unreadable file keeps the recorded count
            pass
    if with_open is None:
        return {}
    out = {"with_open": with_open, "basis": "share"}     # the spec 4 shares, unless exact below
    exact = _exact_inputs(name, ctx)
    if exact is not None:
        out |= {**exact, "basis": "exact"}
    if name == "web":
        out["nuclei"] = bool(ctx.profile.get("nuclei", False))   # quick: httpx only
        # B2's split runs only with more than one nuclei slot and a usable httpx and templates dir
        # (web.py: R18 falls back to -as otherwise); a tag map that cannot be read is not known here
        tree = ctx.templates_dir is not None and Path(ctx.templates_dir).is_dir()
        out["web_split"] = (slots_of(ctx.intensity, "nuclei") > 1
                            and usable(ctx, "httpx") is not None and tree)
    return out


def _read_json(ctx: StageContext, name: str):
    path = ctx.run_dir / name
    return json.loads(path.read_text()) if path.exists() else None


def _exact_inputs(name: str, ctx: StageContext) -> dict | None:
    """The stage's own input count as it will select it, read-only from the run files and the
    stages' own helpers (the versions stage's host filter, web._candidates, tls.targets); ports.json
    is read through confirmed_only (R29), so a port whose confirmation failed is not counted, as the
    stages do not probe it. None when a file is missing or unreadable, which falls back to the
    spec 4 shares."""
    try:
        ports = confirmed_only(_read_json(ctx, "ports.json"))     # R29: what the stages probe
        if name == "versions" and ports is not None:
            return {"hosts": sum(1 for ip, ps in ports.items()
                                 if ps and not ctx.scope.is_fragile(ip))}
        if name == "web" and ports is not None:
            from scanengine.stages import web
            keep = lambda t: {ip: v for ip, v in t.items()   # noqa: E731
                              if not ctx.scope.is_fragile(ip)}
            versions = _read_json(ctx, "versions.json")
            # what web.run selects (web._candidates, read only)
            cands = web._candidates(keep(versions) if versions is not None else None, keep(ports))
            # the URLs each device's unit probes, in address order (web.run's per-device units),
            # ints only: web.run probes an address's URLs bare when the site owns it or no name
            # points at it, and once more for each name that resolved to it (NEXT 72 a). Every name
            # URL is billed as if httpx confirms it; one it does not confirm is never called.
            per_device: dict[str, int] = {}
            for ip, _url in cands:
                names = len(ctx.scope.name_addresses.names_for(ip))
                bare = 1 if ctx.scope.in_site(ip) or not names else 0
                per_device[ip] = per_device.get(ip, 0) + bare + names
            return {"services": len(cands), "device_urls": list(per_device.values())}
        if name == "tls":
            from scanengine.stages import tls
            todo = tls.targets(ctx)
            if todo is None:
                return None
            # the calls tls.run makes (ints only): an unknown STARTTLS service is skipped before any
            # call (tls._plan); plain targets join a mass call, by host per call under `scale` and
            # one call otherwise; each name target is a testssl of its own
            run = [t for t in todo if tls.classify_tls(t[2], t[1]) != "skip"]
            plain = [t for t in run if t[3] is None]
            sizes = ([len(r) for r in tls.rounds_by_host(plain)]
                     if ctx.intensity.preset == "scale" else [len(plain)])
            return {"targets": len(todo), "round_sizes": sizes, "named": len(run) - len(plain)}
    except Exception:
        return None
    return None


def _seconds(stage) -> int | None:
    """finished - started in whole seconds, None when either stamp is missing or unreadable."""
    try:
        return max(0, int((datetime.fromisoformat(stage.finished)
                           - datetime.fromisoformat(stage.started)).total_seconds()))
    except (TypeError, ValueError):
        return None


def run_pipeline(state: RunState, ctx: StageContext, oui_table: dict,
                 registry: dict | None = None) -> RunState:
    registry = registry or default_registry()
    state.intensity = asdict(clamp_to_ceiling(ctx.intensity)[0])   # the first save below records it
    blocked = _apply_recorded(state, ctx)   # why the deep stages may not run, or None
    budget_s = getattr(ctx, "time_budget_s", None)
    used = 0.0                              # the counted stages' own monotonic durations (BUDGET_COUNTED)
    for name in STAGE_ORDER:
        stage = state.stages.get(name)
        if stage is None:
            continue
        if ctx.guard.stopped:
            stage.state, stage.reason = "stopped", "run stopped before this stage"
            state.save(ctx.run_dir)
            continue
        if blocked is not None and _blocks(name):
            stage.state, stage.reason = "skipped", blocked
            state.save(ctx.run_dir)
            continue
        dep = DEPENDS.get(name)
        if dep and (dep not in state.stages or state.stages[dep].state not in ("done", "partial")):
            stage.state, stage.reason = "skipped", f"needs {dep}"
            state.save(ctx.run_dir)
            continue
        # Z0: the estimate goes in at start, from the upstream counts, and is merged back into every
        # replacement of stage.counts below (a stage's own report, its result, a stop or a failure)
        basis = None
        try:
            cin = _counts_in(name, state, ctx)
            basis = cin.get("basis")
            est = estimate(name, cin, ctx.intensity)
        except Exception:                   # an estimate must never stop a scan stage
            est = None
        extra = {} if est is None else {"estimate_s": est}
        if est is not None and basis:
            extra["estimate_basis"] = basis
            if cin.get("extra_error"):
                extra["estimate_extra_error"] = cin["extra_error"]
        if budget_s is not None and name in BUDGET_STAGES:
            # NEXT 277: after the Stop check, the auto-fragile block and DEPENDS, so it never overrides them
            skip = _over_budget(est, budget_s, used, ctx.guard)
            if skip is not None:
                stage.state, stage.reason = "skipped", skip
                state.save(ctx.run_dir)
                continue
            if est is None:                 # pen ruling (b): an unknown is no evidence of an overrun; it runs
                extra["time_budget"] = "not judged"
        stage.state, stage.started = "running", now_iso()
        stage.counts = dict(extra)
        state.save(ctx.run_dir)

        def report_counts(counts, _stage=stage, _state=state, _dir=ctx.run_dir, _extra=extra):
            _stage.counts = dict(counts) | _extra
            _state.save(_dir)

        ctx.report_counts = report_counts
        t0 = _monotonic()
        _attempt(stage, lambda: registry[name](ctx))
        if name in BUDGET_COUNTED:
            used += max(0.0, _monotonic() - t0)
        stage.finished = now_iso()
        stage.counts = dict(stage.counts or {}) | extra
        if name == "ports" and (stage.counts or {}).get("scanner") == "naabu+nmap":
            # GIVEUP-1: the sweep mode naabu ran in (the guard passes -s s when it is privileged)
            stage.counts["naabu_mode"] = \
                "syn" if (state.tools.get("naabu") or {}).get("privileged") else "connect"
        if name in ("web", "ports", "versions"):    # GIVEUP-1: what the tools said they gave up on
            try:
                stage.counts |= giveups.stage_counts(ctx.run_dir, name, state.tools) or {}
            except Exception:                       # best effort: never fails or changes a stage
                pass
        if (actual := _seconds(stage)) is not None:
            stage.counts["actual_s"] = actual
        state.save(ctx.run_dir)
        if name == "ports" and stage.state in ("done", "partial"):
            handed = _hand_off(state, ctx, oui_table, stage)
            blocked = blocked if blocked is not None else handed   # the first reason stands

    if "vulns" in state.stages:
        _vulns_stage(state, ctx, oui_table)
    final = state.stages["analyse"]
    final.state, final.started = "running", now_iso()
    state.save(ctx.run_dir)
    try:
        final.counts = analyse(ctx.run_dir, ctx.config_dir, ctx.scope, oui_table,
                               state.range, state.profile, site_rules=ctx.site_rules,
                               coverage=getattr(ctx.site, "coverage", None),
                               scope_sha256=_scope_now(ctx.site),
                               exceptions=_site_exceptions(ctx.site), today=date.today())
        final.state = "done"
    except Exception as exc:
        final.state, final.reason = "failed", f"{type(exc).__name__}: {exc}"
    final.finished = now_iso()
    state.save(ctx.run_dir)
    for name in POST_STAGES:
        if name in state.stages:
            _post_stage(state, ctx, name)
    state.state = "stopped" if ctx.guard.stopped else (
        "partial" if failed_scan_stages(state) or budget_skipped(state) or blocked is not None else "done")
    state.finished = now_iso()
    state.save(ctx.run_dir)
    return state


def _over_budget(est, budget_s: int, used: float, guard) -> str | None:
    """NEXT 277: the skip reason when a stage estimated at `est` s would not finish inside what is left of the budget or of the
    authorised window (guard.window_left), whichever ends first; None when it fits or its time is not known. A window end nearer
    than the budget's, or at the same time, names itself (NEXT 281 change request): the window is the hard cut."""
    if est is None:
        return None
    left = budget_s - used
    try:
        window = guard.window_left() if callable(getattr(guard, "window_left", None)) else None
    except Exception:
        window = None
    if window is not None and window <= left:
        if est <= window:
            return None
        return f"{WINDOW_FIRST}: about {_dur(est)} needed, {_dur(window)} left"
    if est <= left:
        return None
    return f"{BUDGET_REASON}: about {_dur(est)} needed, {_dur(left)} left of {_dur(budget_s)}"


def _dur(seconds) -> str:
    from scanengine.estimate import duration_text
    return duration_text(max(0, round(seconds)))


def _blocks(name: str) -> bool:
    """Whether `name` is skipped while the auto-fragile set is not in place: every stage after
    `ports` in STAGE_ORDER except NO_PROBE_STAGES (fail closed for any stage added later)."""
    after = STAGE_ORDER[STAGE_ORDER.index("ports") + 1:]
    return name in after and name not in NO_PROBE_STAGES


def _widen(ctx: StageContext, ips) -> None:
    """The scope with `ips` added as auto-fragile, into the stages' context and then the guard
    (`Guard.widen_scope`, which refuses anything but a superset). Raises on any failure."""
    if not isinstance(ips, dict):
        raise TypeError(f"an auto-fragile set is a mapping of addresses, not {type(ips).__name__}")
    ctx.scope = ctx.scope.with_auto_fragile(list(ips))      # a non-IPv4 entry raises ValueError
    ctx.guard.widen_scope(ctx.scope)


def _apply_recorded(state: RunState, ctx: StageContext) -> str | None:
    """A set run.json already holds (a future resume, RZ-1 reload b), put in place before the
    first stage; None when there is none or it applied, else why the deep stages may not run."""
    if state.auto_fragile is None or state.auto_fragile == {}:
        return None
    try:
        _widen(ctx, state.auto_fragile)
    except Exception as exc:                # fail closed: no deep stage without the recorded set
        return (f"recorded auto-fragile set could not be applied ({type(exc).__name__}: {exc}): "
                "not run, so no deep probe can reach a host the scanner judged fragile")
    return None


def _classified(ctx: StageContext, oui_table: dict) -> tuple[dict, str | None]:
    """(the classifier's {ip: {signature, why}}, None), or, when loading the ruleset (as
    autofragile.extra_ports_or_why loads it) or classifying raises, (every address with an open
    port in ports.json, unconfirmed ports included, as CLASSIFY_FAILED, the reason). A ports.json
    that cannot be read then raises: the hand-off fails closed on it."""
    try:
        ruleset = rules.load_layers(Path(ctx.config_dir) / "rules.yml", ctx.site_rules)
        return autofragile.classify(ctx.run_dir, oui_table, ctx.scope, ruleset), None
    except Exception as exc:
        why = f"classification failed: {type(exc).__name__}: {exc}"
    # the whole table, not confirmed_only: a host whose only open port is unconfirmed is still a
    # host nobody judged, and when unsure, a host is fragile
    table = json.loads((ctx.run_dir / "ports.json").read_text())
    if not isinstance(table, dict):
        raise ValueError(f"ports.json is not a mapping of addresses ({why})")
    return {ip: {"signature": CLASSIFY_FAILED, "why": why} for ip, ps in table.items() if ps}, why


def _hand_off(state: RunState, ctx: StageContext, oui_table: dict, stage) -> str | None:
    """The auto-fragile hand-off after `ports` (module doc): None when the widened scope is in
    place, else why the deep stages may not run (and `ports` is partial). Records the set in
    run.json and `auto_fragile_count` / `auto_fragile_s` (classification seconds) in ports' counts."""
    started = time.monotonic()
    blocked = None
    stage.counts = dict(stage.counts or {})      # written below on every path, the failure's too
    try:
        found, why = _classified(ctx, oui_table)
        if why is not None:
            _partial(stage, f"{why}: {len(found)} address(es) with an open port are treated as "
                            "fragile")
        for item in stage.counts.get("auto_fragile_fallback") or []:
            found.setdefault(item["ip"], {"signature": PORTS_FALLBACK, "why": item["reason"]})
        merged = dict(state.auto_fragile or {})            # a recorded set only grows
        for ip, entry in found.items():
            merged.setdefault(ip, entry)
        state.auto_fragile = merged
        stage.counts["auto_fragile_count"] = len(merged)
        _widen(ctx, merged)
    except Exception as exc:                # fail closed: nothing deep runs on an unjudged scope
        reason = f"auto-fragile hand-off failed ({type(exc).__name__}: {exc})"
        _partial(stage, f"{reason}; no probe stage after ports runs (versions, SMB, web, TLS, "
                        "SSH)")
        blocked = (f"{reason}: not run, so no deep probe can reach a host the scanner could not "
                   "judge")
    stage.counts["auto_fragile_s"] = round(time.monotonic() - started, 3)
    state.save(ctx.run_dir)
    return blocked


def _partial(stage, reason: str) -> None:
    stage.state = "partial"
    stage.reason = f"{stage.reason}; {reason}" if stage.reason else reason


def failed_scan_stages(state: RunState) -> list[str]:
    """The stages that failed and were not one of the two advisory post stages, in run.json's own
    order: a run that has any is `partial`, because part of the network was never looked at.
    `analyst` and `report` are excluded for the reason this module's own docstring gives — a model
    that is down or a machine without Chrome is a failed stage, never a failed scan."""
    return [name for name, stage in state.stages.items()
            if stage.state in PROBLEM_STATES and name not in POST_STAGES]


def _vulns_stage(state: RunState, ctx: StageContext, oui_table: dict) -> None:
    """The local KB lookup between the scan stages and analyse (scanengine.vulns): done, skipped
    (no KB, an empty KB) or failed with a reason, never raised; analyse runs whatever it says."""
    stage = state.stages["vulns"]
    stage.state, stage.started = "running", now_iso()
    state.save(ctx.run_dir)
    try:
        devices = inventory.build(ctx.run_dir, oui_table, ctx.scope,
                                  cdn.load(ctx.config_dir / "cdn.yml"))
        res = vulns.run_vulns(ctx.run_dir, devices, ctx.vulnkb)
        stage.state, stage.reason, stage.counts = res.state, res.reason, res.counts
    except Exception as exc:
        stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"
    stage.finished = now_iso()
    state.save(ctx.run_dir)


def _scope_now(site) -> str | None:
    """The site's scope files hashed as analyse reads them; None without a site (or its files)."""
    site_dir = getattr(site, "dir", None)
    if site_dir is None:
        return None
    try:
        return scope_sha256(site_dir)
    except (SiteError, OSError):
        return None


def _site_exceptions(site) -> list:
    """The site's exception items, as analyse counts them into `rule-stats.json`. What its file
    complained about is the pages' business — they read the same file with the problems to print
    (`app/rundata.py:147-154`) — so this takes the items and says nothing of the rest: an exception
    annotates a run and can never fail one. No site, no site folder, no `exceptions.yml` and a file
    that is not YAML are all the same nothing, because every site starts without one. No rule-id
    check: nothing here is dropped on an id, and the ids this site can fire are not to hand."""
    site_dir = getattr(site, "dir", None)
    if site_dir is None:
        return []
    items, _problems = site_exceptions.for_site(site_dir)
    return items


def _print_report(ctx: StageContext, now):
    """The engine's own report stage, under the run's print lock like the console and `scan report` (NEXT 108): a print of
    this run already under way is a failed stage saying so (LockHeld, `PRINT_BUSY`), never a second Chrome on one folder."""
    printing = acquire_print(ctx.run_dir)
    try:
        return report.generate(ctx.run_dir, ctx.site, now)
    finally:
        printing.release()


def _post_stage(state: RunState, ctx: StageContext, name: str) -> None:
    """One of POST_STAGES: skipped, stopped, done or failed with a reason, never raised."""
    stage = state.stages[name]
    if ctx.guard.stopped:
        stage.state, stage.reason = "stopped", "run stopped before this stage"
    elif state.stages["analyse"].state != "done":
        stage.state, stage.reason = "skipped", "needs analyse"   # nothing to explain or print
    elif name == "analyst" and not ctx.analyst:
        stage.state, stage.reason = "skipped", "turned off for this run (--no-analyst)"
    elif name == "analyst" and getattr(ctx.site, "analyst", None) is None:
        stage.state, stage.reason = "skipped", "no analyst configured for this site"
    else:
        stage.state, stage.started = "running", now_iso()
        state.save(ctx.run_dir)
        now = datetime.now().astimezone()
        # looked up at call time (module attributes), so a test can stand in for the model/printer
        work = (lambda: analyst.run_analyst(ctx.run_dir, ctx.site, now)) if name == "analyst" \
            else (lambda: _print_report(ctx, now))
        try:
            result = _until_stopped(work, ctx.guard)
            stage.state = "done"
            if name == "analyst":
                stage.counts = _note_counts(result)
        except Stopped:
            stage.state, stage.reason = "stopped", "stopped by user"
        except (AnalystError, report.ReportError, LockHeld) as exc:
            stage.state, stage.reason = "failed", str(exc)   # its own words: model down, no Chrome
        except Exception as exc:              # a bug here must not lose the run or its findings
            stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"
        stage.finished = now_iso()
        if name == "analyst" and stage.state in ("done", "failed"):
            # the run page's analyst panel (and its Ask again button) reads this file; the engine
            # never writes `running` here, so a console restart can never mistake a live engine's
            # analyst for one it abandoned (web_analyst.recover_analyst)
            (ctx.run_dir / "analyst.status").write_text(
                "done" if stage.state == "done" else f"failed: {stage.reason}", encoding="utf-8")
    state.save(ctx.run_dir)


def _until_stopped(work, guard):
    """Run `work` in a worker thread and wait for it, but give up the moment Stop is pressed: a
    model call can take minutes and a Stop must not wait for it. The worker is a daemon, so the
    abandoned call dies with the engine, which exits right after a stopped run."""
    box: dict = {}

    def target():
        try:
            box["result"] = work()
        except BaseException as exc:          # handed to the waiting thread, raised there
            box["error"] = exc

    worker = threading.Thread(target=target, name="post-stage", daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(POLL_S)
        if guard.stopped and worker.is_alive():
            raise Stopped("run was stopped")
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _note_counts(result) -> dict:
    """How many notes the analyst kept (ranked priorities included) and how many it dropped."""
    if not isinstance(result, dict):
        return {}
    kept = sum(len(result.get(k) or []) for k in NOTE_SECTIONS)
    kept += sum(1 for p in result.get("priorities") or [] if p.get("rank") is not None)
    return {"notes": kept, "dropped": len(result.get("dropped") or [])}
