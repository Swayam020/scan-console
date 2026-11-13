"""Run the selected stages in order, honour dependencies and Stop, and keep run.json current."""
from scanengine.analyse import analyse
from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.run import RunState, now_iso
from scanengine.stages import StageContext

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


def _attempt(stage, func) -> None:
    try:
        result = func()
        stage.state, stage.reason, stage.counts = result.state, result.reason, result.counts
    except Stopped:
        stage.state, stage.reason = "stopped", "stopped by user"
    except Refused as exc:
        stage.state, stage.reason = "failed", f"guard refused: {exc}"
    except Exception as exc:  # a stage bug must not kill the run or lose run.json
        stage.state, stage.reason = "failed", f"{type(exc).__name__}: {exc}"


def run_pipeline(state: RunState, ctx: StageContext, oui_table: dict,
                 registry: dict | None = None) -> RunState:
    registry = registry or default_registry()
    for name in STAGE_ORDER:
        stage = state.stages.get(name)
        if stage is None:
            continue
        if ctx.guard.stopped:
            stage.state, stage.reason = "stopped", "run stopped before this stage"
            state.save(ctx.run_dir)
            continue
        dep = DEPENDS.get(name)
        if dep and (dep not in state.stages or state.stages[dep].state != "done"):
            stage.state, stage.reason = "skipped", f"needs {dep}"
            state.save(ctx.run_dir)
            continue
        stage.state, stage.started = "running", now_iso()
        state.save(ctx.run_dir)
        _attempt(stage, lambda: registry[name](ctx))
        stage.finished = now_iso()
        state.save(ctx.run_dir)

    final = state.stages["analyse"]
    final.state, final.started = "running", now_iso()
    state.save(ctx.run_dir)
    try:
        final.counts = analyse(ctx.run_dir, ctx.config_dir, ctx.scope, oui_table,
                               state.range, state.profile, site_rules=ctx.site_rules)
        final.state = "done"
    except Exception as exc:
        final.state, final.reason = "failed", f"{type(exc).__name__}: {exc}"
    final.finished = now_iso()
    state.state = "stopped" if ctx.guard.stopped else "done"
    state.finished = now_iso()
    state.save(ctx.run_dir)
    return state
