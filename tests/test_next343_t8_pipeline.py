"""NEXT 343 T8 (spec v6 §5.1, §5.3, §5.4; I5, I17): the `fragile` stage in the pipeline, on the real Guard (T7a's world)
with fake stages before it. STAGE_ORDER after ssh and before wazuh, depending on ports; standard and full, not quick; in
BUDGET_STAGES and so BUDGET_COUNTED. While FRAGILE_TIERS_ON is not True the stage is skipped with SHADOW before any
budget check and nothing is touched (no door, no cap, the shadow record as built). A site time budget with less left
than fragile_budget_minutes*60 + 100 s skips it through `_over_budget` (the run partial, left_out_labels naming it) and
caps the guard's plan to leave_alone; a budget setting it cannot read skips and caps too. The stage's device record goes
to run.json `fragile.devices` and run.json's `fragile_tiers` is the guard's live plan after it. Documentation addresses
only."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import make_ctx
from scanengine import pipeline, run as run_mod, tiers
from scanengine.engagement import load_profiles
from scanengine.run import RunState, StageState, budget_skipped, left_out_labels
from scanengine.stages import StageResult, fragile
from test_next343_t7a_guard import DEVICES, NET, PFX, TPL, TWO_A, TWO_B, V, audit, make_guard, write_world
from test_next343_t7b_door import wire  # noqa: F401 (fixture)

REPO = Path(__file__).resolve().parents[1]
OUI_TABLE = {PFX[k]: v for k, v in V.items()}
LIVE = [ip for ip, _, _ in DEVICES] + [TWO_A, TWO_B]


def run(tmp_path, guard, *, budget_s=None, site=None, fragile_stage=None, ssh_stage=None):
    seen = []

    def ports(ctx):
        write_world(tmp_path)
        return StageResult("done", counts={"hosts": len(LIVE)})

    def rec(name):
        return lambda ctx: (seen.append(name), StageResult("done"))[1]
    reg = {"discover": lambda ctx: StageResult("done", counts={"live": len(LIVE)}), "ports": ports,
           **{n: rec(n) for n in ("versions", "smb", "web", "login", "tls", "ssh", "wazuh")},
           "fragile": fragile_stage or (lambda ctx: (seen.append("fragile"), fragile.run(ctx))[1])}
    if ssh_stage is not None:
        reg["ssh"] = ssh_stage
    ctx = replace(make_ctx(guard.ctx.run_dir, guard=guard, scope=guard.ctx.scope), config_dir=REPO / "config",
                  time_budget_s=budget_s, site=site)
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-12-04T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={s: StageState() for s in ("discover", "ports", "ssh", "fragile", "wazuh", "analyse")})
    return pipeline.run_pipeline(state, ctx, OUI_TABLE, reg), seen


def doors(tmp_path):
    return [x for x in audit(tmp_path) if x.get("tool") in ("lightread", "health", "tiernuclei")
            or x.get("result") == "CAPPED"]


# --- where it sits ---------------------------------------------------------------------------------------------------------
def test_the_stage_sits_after_ssh_before_wazuh_and_needs_ports():
    order = pipeline.STAGE_ORDER
    assert order.index("fragile") == order.index("ssh") + 1 and order.index("wazuh") == order.index("fragile") + 1
    assert pipeline.DEPENDS["fragile"] == "ports"
    assert pipeline.default_registry()["fragile"] is fragile.run
    assert "fragile" in pipeline.BUDGET_STAGES and "fragile" in pipeline.BUDGET_COUNTED
    assert pipeline._blocks("fragile")                       # skipped when the auto-fragile set is not in place


def test_standard_and_full_run_it_quick_does_not():
    profiles = load_profiles(REPO / "config" / "profiles.yml")
    for name in ("standard", "full"):
        stages = profiles[name]["stages"]
        assert stages.index("fragile") == stages.index("ssh") + 1, name
    assert "fragile" not in profiles["quick"]["stages"]


def test_run_json_carries_the_fragile_record():
    assert run_mod.RUN_SCHEMA == "1.8"
    assert {"fragile", "fragile_settings"} <= {f.name for f in run_mod.dataclass_fields(RunState)}
    assert RunState.__dataclass_fields__["fragile_settings"].default is None
    src = (REPO / "scanengine" / "run.py").read_text().splitlines()
    assert "fragile" in src[17] and "BUDGET_STAGES" in src[17]               # N6: the comment names the stage


# --- shadow mode (I5) ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [False, 1, None])
def test_tiers_off_skips_with_a_clear_reason_and_touches_nothing(tmp_path, monkeypatch, value):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g, budget_s=1)                   # a budget that fits nothing: still no budget check
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", fragile.SHADOW)
    assert "fragile" not in seen and doors(tmp_path) == []
    assert state.fragile is None and state.fragile_tiers == g.tier_record() and "devices" in state.fragile_tiers
    assert "fragile" not in budget_skipped(state)


def test_tiers_off_by_default_today():
    assert tiers.FRAGILE_TIERS_ON is False and tiers.EMBEDDED_LIVE is False


def test_no_tier_sources_is_the_recorded_skip(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path, tier=False)
    state, _ = run(tmp_path, g)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason == state.fragile_tiers["error"]
    assert "no tier sources" in st.reason and doors(tmp_path) == []


def test_a_stop_before_the_stage_marks_it_stopped_and_touches_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def ssh_stops(ctx):
        g.stop()
        return StageResult("done")
    state, seen = run(tmp_path, g, ssh_stage=ssh_stops)
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("stopped", "run stopped before this stage") and "fragile" not in seen
    assert state.state == "stopped" and state.fragile is None and doors(tmp_path) == []


def test_blocked_deep_stages_skip_it_with_the_block(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def refuse(scope):
        raise pipeline.Refused("scope change refused")
    monkeypatch.setattr(g, "widen_scope", refuse)
    state, seen = run(tmp_path, g)
    st = state.stages["fragile"]
    assert st.state == "skipped" and "hand-off failed" in st.reason and "fragile" not in seen


# --- the phase budget against the site's time budget (R3-MF-2, I17) ------------------------------------------------------
def test_a_site_budget_too_short_skips_through_over_budget_and_caps_the_plan(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g, budget_s=399)                  # 5 min * 60 + 100 = 400 needed
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason.startswith("time budget:") and "fragile" not in seen
    assert "fragile" in budget_skipped(state) and "fragile (time budget)" in left_out_labels(state.stages)
    assert state.state == "partial"
    capped = [x for x in audit(tmp_path) if x.get("result") == "CAPPED"]
    assert [x["max_tier"] for x in capped] == ["leave_alone"]
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert state.fragile_tiers == g.tier_record()
    assert all(r["reason"] == fragile.TIME for d in state.fragile["devices"] for r in d["steps_skipped"])
    assert state.fragile["budget_minutes"] == 5 and all(d["steps_run"] == [] for d in state.fragile["devices"])
    assert not [x for x in audit(tmp_path) if x.get("tool") in ("lightread", "health", "tiernuclei")]


def test_the_bound_comes_from_the_site_key(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    got = []
    state, _ = run(tmp_path, g, budget_s=219, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes=2)),
                   fragile_stage=lambda ctx: got.append(1) or StageResult("done"))
    assert state.stages["fragile"].reason.startswith("time budget:") and got == []      # 2 * 60 + 100 = 220
    g2 = make_guard(tmp_path / "b")
    state, _ = run(tmp_path / "b", g2, budget_s=230, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes=2)),
                   fragile_stage=lambda ctx: got.append(1) or StageResult("done"))
    assert state.stages["fragile"].state == "done" and got == [1]


def test_the_window_nearer_than_the_bound_skips_and_names_the_window(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    monkeypatch.setattr(g, "window_left", lambda: 300.0)
    state, _ = run(tmp_path, g, budget_s=10_000)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason.startswith("authorised time ends first:")
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])


def test_a_budget_setting_it_cannot_read_skips_and_caps(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes="5")))
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", fragile.BAD_BUDGET) and "fragile" not in seen
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert all(r["reason"] == fragile.BAD_BUDGET for d in state.fragile["devices"] for r in d["steps_skipped"])


def test_a_tiers_on_that_raises_is_off(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    class Odd(type(g)):
        @property
        def tiers_on(self):
            raise RuntimeError("flag bug")
    g.__class__ = Odd
    state, seen = run(tmp_path, g, budget_s=1)
    assert (state.stages["fragile"].state, state.stages["fragile"].reason) == ("skipped", fragile.SHADOW)
    assert "fragile" not in seen and doors(tmp_path) == [] and state.stages["wazuh"].state == "done"


def test_a_record_that_cannot_be_made_on_a_skip_is_an_error_record(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    real = g.tier_record
    calls = []

    def record():
        calls.append(1)
        if len(calls) > 1:                      # the build's own copy reads; the skip's does not
            raise RuntimeError("record bug")
        return real()
    monkeypatch.setattr(g, "tier_record", record)
    state, _ = run(tmp_path, g, budget_s=399)
    assert state.stages["fragile"].state == "skipped"
    assert "error" in state.fragile and "error" in state.fragile_tiers


def test_a_failed_cap_changes_nothing_else(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def boom(max_tier):
        raise RuntimeError("cap bug")
    monkeypatch.setattr(g, "cap_tiers", boom)
    state, _ = run(tmp_path, g, budget_s=399)
    assert state.stages["fragile"].state == "skipped" and state.stages["wazuh"].state == "done"


# --- the stage live (fake wire), its record ---------------------------------------------------------------------------------
def test_live_the_record_goes_to_run_json_and_the_plan_copy_is_refreshed(tmp_path, wire, monkeypatch):
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g)
    st = state.stages["fragile"]
    assert st.state == "done", st.reason
    assert fragile.RECORD not in st.counts and st.counts["light_reads"] > 0
    devices = state.fragile["devices"]
    assert {ip for d in devices for ip in d["ips"]} == {ip for d in g.tier_record()["devices"] for ip in d["ips"]}
    assert state.fragile_tiers == g.tier_record()
    assert RunState.load(g.ctx.run_dir).fragile == state.fragile
    net = next(d for d in devices if NET in d["ips"])
    assert "light reads" in net["steps_run"] and state.fragile["budget_minutes"] == fragile.DEFAULT_BUDGET_MIN
    tpl = next(d for d in devices if TPL in d["ips"])
    assert tpl["steps_run"] == ["light reads"] and {r["kind"] for r in tpl["reads"]} <= {"ssh", "http"}
    assert seen.index("ssh") < seen.index("fragile") < seen.index("wazuh")


def test_live_a_stage_stopped_keeps_its_record(tmp_path, wire, monkeypatch):
    g = make_guard(tmp_path)

    def stops(ctx):
        g.stop()
        return fragile.run(ctx)
    state, _ = run(tmp_path, g, fragile_stage=stops)
    assert state.stages["fragile"].state == "stopped" and state.state == "stopped"
    assert fragile.RECORD not in state.stages["fragile"].counts
    assert all(r["reason"] == fragile.STOPPED for d in state.fragile["devices"] for r in d["steps_skipped"]
               if r["step"] != "every probe")


def test_a_budget_it_cannot_judge_starts_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def boom(*a):
        raise RuntimeError("budget bug")
    monkeypatch.setattr(fragile, "phase_bound_s", boom)
    state, seen = run(tmp_path, g, budget_s=10_000)
    st = state.stages["fragile"]
    assert st.state == "skipped" and "could not be judged (RuntimeError)" in st.reason and "fragile" not in seen
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert state.stages["wazuh"].state == "done"
