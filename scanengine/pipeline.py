"""Run the selected stages in order, honour dependencies and Stop, and keep run.json current.

After the deterministic `analyse`, two post-scan stages run inside the same engine process, so the
run page shows them live and Stop works between them: `analyst` (advisory notes from the site's
model) and `report` (report.html + report.pdf). Neither can fail the run: the findings written by
`analyse` are the record, and a model that is down or a machine without Chrome is a failed stage
with its reason, never a failed scan. A run.json that does not list them (an older caller) runs
neither."""
import json
import threading
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path

from scanengine import analyst, autofragile, cdn, rules, exceptions as site_exceptions, inventory, report, vulns
from scanengine.analyse import analyse
from scanengine.analyst_validate import AnalystError
from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.estimate import FALLBACK_EXTRA_PORTS, estimate
from scanengine.intensity import clamp_to_ceiling, slots_of
from scanengine.run import PROBLEM_STATES, RunState, now_iso
from scanengine.site import SiteError, scope_sha256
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
NOTE_SECTIONS = ("summary", "chains", "gaps", "rule_proposals")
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
        # the extra call's port count from the helper the ports stage uses (Z4); a broken ruleset
        # must not stop the estimate: bill the 27 and record it as the basis
        try:
            ruleset = rules.load_layers(Path(ctx.config_dir) / "rules.yml", ctx.site_rules)
            out["extra"] = len(autofragile.extra_ports(ctx.profile, ctx.ports_extra, ruleset, naabu))
        except Exception:
            full = ctx.profile.get("top_ports", 100) == "full"
            out["extra"] = 0 if full and naabu else FALLBACK_EXTRA_PORTS
            out["basis"] = "fallback_27"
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
            # what web.run selects (web._candidates, read only), name-run URLs not counted (deferred)
            cands = web._candidates(keep(versions) if versions is not None else None, keep(ports))
            return {"services": len(cands)}
        if name == "tls":
            from scanengine.stages import tls
            todo = tls.targets(ctx)
            return None if todo is None else {"targets": len(todo)}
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
    for name in STAGE_ORDER:
        stage = state.stages.get(name)
        if stage is None:
            continue
        if ctx.guard.stopped:
            stage.state, stage.reason = "stopped", "run stopped before this stage"
            state.save(ctx.run_dir)
            continue
        dep = DEPENDS.get(name)
        if dep and (dep not in state.stages or state.stages[dep].state not in ("done", "partial")):
            stage.state, stage.reason = "skipped", f"needs {dep}"
            state.save(ctx.run_dir)
            continue
        stage.state, stage.started = "running", now_iso()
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
        stage.counts = dict(extra)
        state.save(ctx.run_dir)

        def report_counts(counts, _stage=stage, _state=state, _dir=ctx.run_dir, _extra=extra):
            _stage.counts = dict(counts) | _extra
            _state.save(_dir)

        ctx.report_counts = report_counts
        _attempt(stage, lambda: registry[name](ctx))
        stage.finished = now_iso()
        stage.counts = dict(stage.counts or {}) | extra
        if (actual := _seconds(stage)) is not None:
            stage.counts["actual_s"] = actual
        state.save(ctx.run_dir)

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
        "partial" if failed_scan_stages(state) else "done")
    state.finished = now_iso()
    state.save(ctx.run_dir)
    return state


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
            else (lambda: report.generate(ctx.run_dir, ctx.site, now))
        try:
            result = _until_stopped(work, ctx.guard)
            stage.state = "done"
            if name == "analyst":
                stage.counts = _note_counts(result)
        except Stopped:
            stage.state, stage.reason = "stopped", "stopped by user"
        except (AnalystError, report.ReportError) as exc:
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
