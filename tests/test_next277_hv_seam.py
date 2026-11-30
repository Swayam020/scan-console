"""Whole-branch final a28277d5 MUST-1 (critical-reviewer, 30 Nov): the 277 x hv5e seam. A versions stage the time budget (or the
authorised window, WINDOW_FIRST) leaves out must still run hv5e's backstop: a hypervisor "clear" needs versions to back it, so
with versions skipped every cleared device is widened back to fragile (HV_BACKSTOP) before smb, web, tls and ssh, and the
guard then refuses a deep probe on it. Built on the step-4 harness: the real hand-off, a real read plan, FakeGuard's widen."""
import json
from dataclasses import replace

import pytest

from helpers import make_ctx, make_scope
from scanengine import pipeline
from scanengine.run import BLOCKED_MARK, BUDGET_REASON, WINDOW_FIRST, RunState, StageState
from scanengine.stages import StageResult
from test_autofragile import OUI, write_run
from test_hvcheck_step3_handoff import ESXI, HOSTS, PLAN, PORTS, PVE, ROOT, TWO_A, TWO_B, HvGuard, runs

DEEP = ("smb", "web", "tls", "ssh")
EST = {"discover": 60, "ports": 60, "versions": 3000, "smb": 60, "web": 60, "tls": 60, "ssh": 60}


def _run(tmp_path, monkeypatch, budget_s, window_left=None, versions_out=None):
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: EST.get(name))
    seen, ran = [], []
    g = HvGuard(runs(tmp_path), PLAN)
    if window_left is not None:
        g.window_left = lambda: window_left

    def ports(ctx):
        write_run(ctx.run_dir, HOSTS, PORTS)
        return StageResult("done", counts={"hosts": len(HOSTS)})

    def versions(ctx):
        ran.append("versions")
        if versions_out is not None:
            (ctx.run_dir / "versions.json").write_text(json.dumps(versions_out))
        return StageResult("done")

    def deep(name):
        def go(ctx):
            ran.append(name)
            seen.append((name, set(ctx.scope.auto_fragile), ctx.guard.vet_scope.is_fragile(ESXI)))
            return StageResult("done")
        return go
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": 6}), "ports": ports, "versions": versions,
           **{n: deep(n) for n in DEEP}}
    ctx = replace(make_ctx(g.run_dir, guard=g, scope=make_scope(["192.0.2.0/24"])), config_dir=ROOT / "config")
    ctx.time_budget_s = budget_s
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "versions", *DEEP, "analyse")})
    state = pipeline.run_pipeline(state, ctx, OUI, reg)
    return state, seen, ran


def _entry(text, port=443):
    return {"ports": [{"port": port, "service": "https", "product": text, "scripts": {}}], "hostscripts": {}}


def test_control_versions_runs_and_backs_the_clear(tmp_path, monkeypatch):
    # the same harness with room for versions: the hand-off clears ESXI and a plain -sV record keeps it clear
    out = {ESXI: _entry("nginx 1.24.0"), PVE: _entry("nginx", port=8006), TWO_A: _entry("x"), TWO_B: _entry("x")}
    state, seen, ran = _run(tmp_path, monkeypatch, 86400, versions_out=out)
    assert "versions" in ran and state.hypervisor[ESXI]["verdict"] == "cleared" and ESXI not in state.auto_fragile
    assert all(not fragile for name, _, fragile in seen if name in DEEP)


@pytest.mark.parametrize("budget_s, window_left, head", [(1800, None, BUDGET_REASON), (86400, 1200, WINDOW_FIRST)])
def test_a_versions_stage_left_out_for_time_widens_every_cleared_device_before_the_deep_stages(tmp_path, monkeypatch,
                                                                                            budget_s, window_left, head):
    state, seen, ran = _run(tmp_path, monkeypatch, budget_s, window_left)
    v = state.stages["versions"]
    assert v.state == "skipped" and v.reason.startswith(f"{head}:") and "versions" not in ran
    assert ESXI in state.auto_fragile and state.auto_fragile[ESXI]["signature"] == pipeline.HV_BACKSTOP
    assert state.hypervisor[ESXI]["verdict"] == "kept" and state.hypervisor[ESXI]["why"] == "backstop-unbacked"
    assert not any(r.get("verdict") == "cleared" for r in state.hypervisor.values() if isinstance(r, dict))
    assert {n for n, _, _ in seen} >= set(DEEP)                      # the deep stages still run, on the rest
    assert all(ESXI in scope and fragile for name, scope, fragile in seen if name in DEEP)   # the guard refuses ESXI there
    assert v.counts.get("hv_backstop", 0) >= 1
    assert pipeline.budget_skipped(state) == ["versions"] and state.state == "partial"


def test_a_backstop_that_fails_on_a_versions_left_out_blocks_the_deep_stages(tmp_path, monkeypatch):
    # the first block reason stands, as after a versions that ran: an unreadable record fails closed, nothing deep runs
    def handoff(state, ctx, oui, stage, read=True):
        state.hypervisor = ["not a mapping"]
        return None
    monkeypatch.setattr(pipeline, "_hand_off", handoff)
    state, seen, ran = _run(tmp_path, monkeypatch, 1800)
    assert state.stages["versions"].state == "skipped" and not set(DEEP) & set(ran)
    for n in DEEP:
        assert state.stages[n].state == "skipped" and state.stages[n].reason.startswith("hypervisor backstop failed (TypeError")
        assert BLOCKED_MARK in state.stages[n].reason


def test_a_backed_clear_survives_a_later_stage_left_out_for_time(tmp_path, monkeypatch):
    # review f89a9de0 SHOULD-1 (its probe p1): only a versions skip runs the backstop; versions ran and backed the clear, smb
    # is then left out for time: the clear stands and smb's counts carry no hv_backstop
    out = {ESXI: _entry("nginx 1.24.0"), PVE: _entry("nginx", port=8006), TWO_A: _entry("x"), TWO_B: _entry("x")}
    monkeypatch.setitem(EST, "versions", 60)
    monkeypatch.setitem(EST, "smb", 99999)
    state, seen, ran = _run(tmp_path, monkeypatch, 1800, versions_out=out)
    assert "versions" in ran and state.stages["smb"].state == "skipped" and "smb" not in ran
    assert state.hypervisor[ESXI]["verdict"] == "cleared" and ESXI not in state.auto_fragile
    assert "hv_backstop" not in (state.stages["smb"].counts or {})
