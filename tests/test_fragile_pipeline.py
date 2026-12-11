"""NEXT 343 T8 (spec v6 §5.1, §5.3, §5.4; I5, I17): the `fragile` stage in the pipeline, on the real Guard (T7a's world)
with fake stages before it. STAGE_ORDER after ssh and before wazuh, depending on ports; standard and full, not quick; in
BUDGET_STAGES and so BUDGET_COUNTED. While FRAGILE_TIERS_ON is not True there is no fragile stage at all: a state that
planned one loses it before the first save (review r0 MF-2), so no run.json row, no report or console row, and nothing is
touched (no door, no cap, no record). A site time budget with less left than fragile_budget_minutes*60 + the derived
overhead skips it through `_over_budget` (the run partial, left_out_labels naming it) and caps the guard's plan to
leave_alone; a budget setting it cannot read skips and caps too. The stage's device record goes to run.json
`fragile.devices` and run.json's `fragile_tiers` is the guard's live plan after it. Documentation addresses only."""
import json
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
    assert run_mod.RUN_SCHEMA == "1.10"   # NEXT 343 T8: 1.9 (1.8 is NEXT 495's listen); 1.10 is NEXT 624c2's self_fix
    assert {"fragile", "fragile_settings"} <= {f.name for f in run_mod.dataclass_fields(RunState)}
    assert RunState.__dataclass_fields__["fragile_settings"].default is None
    src = (REPO / "scanengine" / "run.py").read_text().splitlines()
    assert "fragile" in src[17] and "BUDGET_STAGES" in src[17]               # N6: the comment names the stage


# --- shadow mode (I5) ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [False, 1, None])
def test_tiers_off_plans_no_fragile_stage_and_touches_nothing(tmp_path, monkeypatch, value):
    """MF-2: while the tiers are off the state does not keep a fragile StageState (no run.json row, so no report or console
    row either), even though this caller built one; nothing of the stage runs and nothing is capped or recorded."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", value)
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g, budget_s=1)                   # a budget that fits nothing: still no budget check
    assert "fragile" not in state.stages
    assert "fragile" not in seen and doors(tmp_path) == []
    assert state.fragile is None and state.fragile_tiers == g.tier_record() and "devices" in state.fragile_tiers
    assert "fragile" not in budget_skipped(state)
    saved = json.loads((g.ctx.run_dir / "run.json").read_text())
    assert "fragile" not in saved["stages"] and saved["fragile"] is None


def test_tiers_on_since_t11_and_the_embedded_ceiling_holds():
    assert tiers.FRAGILE_TIERS_ON is True and tiers.EMBEDDED_LIVE is False


def test_the_shadow_belt_behind_the_pop_answers_shadow_on_a_direct_call():
    """n3: `_fragile_gate` itself reads the tiers as off and answers SHADOW, touching nothing (no cap, no budget, no
    record), even when a caller reaches it with the row still planned. The pop is the first belt; this pins the second,
    which the review's mutant P deleted without a test noticing."""
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-12-04T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"fragile": StageState()})
    ctx = SimpleNamespace(guard=SimpleNamespace(tiers_on=False))
    assert pipeline._fragile_gate(state, ctx, 1, 0.0) == ("skipped", fragile.SHADOW)
    assert state.fragile is None and state.fragile_tiers is None and state.stages["fragile"].state == "queued"


def test_no_tier_sources_is_the_recorded_skip(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path, tier=False)
    state, _ = run(tmp_path, g)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason == state.fragile_tiers["error"]
    assert "no tier sources" in st.reason and doors(tmp_path) == []


QUIET = {"mode": "leave-alone", "said": {"site": "leave-alone", "engagement": None, "cli": None}, "fragile_deep": [],
         "fragile_ot_light": False, "fragile_budget_minutes": 5, "error": None}
SITE_ERR = "site.yml: fragile_mode must be one of slow-deep, light-only, leave-alone; fragile checks are off for this site"
BUILD_ERR = "fragile tier sources could not be built (RuntimeError): fragile checks are off for this run"


@pytest.mark.parametrize("settings, want_state, want_reason, partial", [
    pytest.param(QUIET, "skipped", "chosen", False, id="leave-alone-by-choice"),
    pytest.param({**QUIET, "said": {"site": "leave-alone", "engagement": "slow-deep", "cli": "slow-deep"}},
                 "skipped", "chosen", False, id="leave-alone-site-others-asked-deeper"),
    # C3: engagement or --fragile lowered the mode (not the site's choice)
    pytest.param({**QUIET, "said": {"site": "light-only", "engagement": "leave-alone", "cli": None}},
                 "skipped", "engagement-lowered", False, id="engagement-lowered-to-leave-alone"),
    pytest.param({**QUIET, "said": {"site": "slow-deep", "engagement": None, "cli": "leave-alone"}},
                 "skipped", "cli-lowered", False, id="cli-lowered-to-leave-alone"),
    pytest.param({**QUIET, "error": SITE_ERR}, "failed", f"unread: {SITE_ERR}", True, id="a-setting-that-did-not-read"),
    pytest.param({**QUIET, "mode": "slow-deep", "tier_sources_error": BUILD_ERR}, "failed", f"unbuilt: {BUILD_ERR}",
                 True, id="the-sources-build-raised"),
    pytest.param({**QUIET, "mode": "slow-deep"}, "failed", "unexplained", True, id="slow-deep-and-no-sources"),
    pytest.param({k: v for k, v in QUIET.items() if k != "error"}, "failed", "unexplained", True, id="no-error-key"),
    pytest.param({**QUIET, "error": 7}, "failed", "unexplained", True, id="an-error-that-is-no-text"),
    pytest.param({**QUIET, "error": ""}, "failed", "unexplained", True, id="an-empty-error"),
    pytest.param({**QUIET, "tier_sources_error": 5}, "failed", "unexplained", True, id="a-build-error-that-is-no-text"),
    pytest.param({**QUIET, "mode": "Leave-Alone"}, "failed", "unexplained", True, id="a-mode-off-the-list"),
    pytest.param("leave-alone", "failed", "unexplained", True, id="not-a-dict"),
    pytest.param(None, "skipped", "none", False, id="no-settings-recorded")])
def test_no_tier_sources_says_why_from_the_runs_settings(tmp_path, monkeypatch, settings, want_state, want_reason,
                                                        partial):
    """Lane r1 sfh MINOR-3 (and safety final MINOR-3): with no tier sources the stage's reason says why, from run.json
    fragile_settings (the CLI records it before the guard is built). Allow-only: exactly a leave-alone record that read
    (error None, no build error) is the site's own choice, a step "not part of this scan" (area_words.CONFIGURED_OFF;
    the run not partial). A setting that did not read, a sources build that raised (MINOR-2), and any record it cannot
    read are a gap: the stage failed with why, run.json `fragile` the error record, the run partial. No settings record
    at all (a caller that resolved none) keeps today's NO_SOURCES skip. Never a cap, never a door."""
    from scanengine import area_words
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path, tier=False)
    capped = []
    monkeypatch.setattr(g, "cap_tiers", lambda max_tier: capped.append(max_tier))
    real = pipeline._fragile_gate

    def gate(state, ctx, budget_s, used):
        state.fragile_settings = settings
        return real(state, ctx, budget_s, used)
    monkeypatch.setattr(pipeline, "_fragile_gate", gate)
    state, seen = run(tmp_path, g)
    st = state.stages["fragile"]
    # C3: engagement/cli lowered the mode - want_reason is "engagement-lowered" or "cli-lowered"
    if want_reason.endswith("-lowered"):
        who = want_reason.split("-")[0]
        want = f"fragile mode leave-alone: {who} set leave-alone"
    else:
        want = {"chosen": area_words.FRAGILE_LEFT_ALONE, "none": fragile.NO_SOURCES, "unexplained": fragile.UNEXPLAINED,
                "unread": fragile.SETTINGS_UNREAD, "unbuilt": fragile.NO_PLAN_BUILD}[want_reason.split(":")[0]]
        if ":" in want_reason:
            want = f"{want}:{want_reason.split(':', 1)[1]}"
    assert (st.state, st.reason) == (want_state, want) and "fragile" not in seen
    assert area_words.configured_off(st.state, st.reason) is (want_reason == "chosen")
    assert (state.state == "partial") is partial and "fragile" not in budget_skipped(state)
    assert state.fragile == ({"error": want} if want_state == "failed" else None)
    assert capped == [] and doors(tmp_path) == [] and state.stages["wazuh"].state == "done"


# every way the gate caps: each is a budget path the no-sources skip must not hide when a plan exists
BUDGET_CASES = [
    pytest.param(415, None, None, id="site-time-budget-short"),           # 415.5 s needed
    pytest.param(10_000, None, 300.0, id="authorised-window-nearer"),
    pytest.param(None, SimpleNamespace(fragile=SimpleNamespace(budget_minutes="5")), None, id="budget-setting-unread"),
    pytest.param(1, None, None, id="nothing-left")]


@pytest.mark.parametrize("budget_s, site, window", BUDGET_CASES)
def test_no_tier_sources_skips_before_any_budget_check(tmp_path, monkeypatch, budget_s, site, window):
    """T11 spec review SHOULD-4: a guard with no tier sources (a site with no fragile mode, or leave-alone) gets the stage's
    own no-sources skip before the gate asks any budget: no cap, no left-out record, no budget prefix, so the run is not
    made partial and the report cover names nothing, for a stage that would touch nothing anyway."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path, tier=False)
    if window is not None:
        monkeypatch.setattr(g, "window_left", lambda: window)
    capped = []
    monkeypatch.setattr(g, "cap_tiers", lambda max_tier: capped.append(max_tier))
    state, _ = run(tmp_path, g, budget_s=budget_s, site=site)
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", fragile.NO_SOURCES)
    assert "fragile" not in budget_skipped(state) and left_out_labels(state.stages) == []
    assert state.state == "done" and state.fragile is None and capped == []
    assert doors(tmp_path) == [] and state.stages["wazuh"].state == "done"


def test_tier_sources_that_cannot_be_read_are_not_none_and_the_budget_still_caps(tmp_path, monkeypatch):
    """SHOULD-4's early skip is for sources that are exactly None; a guard whose `tier_sources` raises is not known to
    have none: the read that raises is a budget the gate cannot judge, so the plan is capped to leave_alone and the run
    is partial (fail closed: narrow, never the quiet skip)."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    real = type(g)
    ts = g.tier_sources
    state_box = {"raise": False}

    class Odd(real):
        @property
        def tier_sources(self):
            if state_box["raise"]:
                raise RuntimeError("sources bug")
            return ts

        @tier_sources.setter
        def tier_sources(self, value):
            pass
    g.__class__ = Odd

    def ssh_arms(ctx):                          # the plan is built at the hand-off; the read breaks after it
        state_box["raise"] = True
        return StageResult("done")
    state, seen = run(tmp_path, g, budget_s=415, ssh_stage=ssh_arms)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason.startswith("time budget:") and "fragile" not in seen
    assert "the guard's tier plan could not be judged (RuntimeError)" in st.reason       # lane r1 sfh NIT-2
    assert "fragile" in budget_skipped(state) and state.state == "partial"
    assert [x["max_tier"] for x in audit(tmp_path) if x.get("result") == "CAPPED"] == ["leave_alone"]


def test_a_guard_with_no_tier_sources_attribute_is_not_none_and_the_budget_still_caps(tmp_path, monkeypatch):
    """Tests review r1 NIT-1: a guard object with no `tier_sources` attribute at all (gone after the hand-off) is not
    "no sources": the gate's default is not None, so the budget checks follow: under a budget that fits nothing the plan
    is capped to leave_alone and the stage is the budget skip (the run partial), never the quiet NO_SOURCES skip."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    real = type(g)
    ts = g.tier_sources
    box = {"gone": False}

    class Missing(real):
        @property
        def tier_sources(self):
            if box["gone"]:
                raise AttributeError("tier_sources")
            return ts

        @tier_sources.setter
        def tier_sources(self, value):
            pass
    g.__class__ = Missing

    def ssh_drops(ctx):
        box["gone"] = True
        assert not hasattr(ctx.guard, "tier_sources")
        return StageResult("done")
    state, seen = run(tmp_path, g, budget_s=399, ssh_stage=ssh_drops)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason.startswith("time budget:") and st.reason != fragile.NO_SOURCES
    assert "could not be judged" not in st.reason and "fragile" not in seen
    assert "fragile" in budget_skipped(state) and state.state == "partial" and state.fragile["devices"]
    assert [x["max_tier"] for x in audit(tmp_path) if x.get("result") == "CAPPED"] == ["leave_alone"]


def test_no_tier_sources_attr_and_no_plan_catches_unread_mutant(tmp_path, monkeypatch):
    """Review r3 C1: a guard whose tier_sources raises AttributeError AND has no plan (tier_record has no devices key)
    must NOT take the no-sources skip. Under a budget, it caps (fail closed). This test goes red if _UNREAD is set
    to None, because getattr(..., _UNREAD) would return None for an AttributeError instead of the sentinel."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    real = type(g)

    class MissingAndNoPlan(real):
        @property
        def tier_sources(self):
            raise AttributeError("tier_sources")

        @tier_sources.setter
        def tier_sources(self, value):
            pass

        def tier_record(self):
            return {"error": "no plan"}  # dict without "devices" key = _no_plan() is True
    g.__class__ = MissingAndNoPlan

    # _UNREAD sentinel means getattr returns the sentinel, not None, so is None is False
    # even though tier_sources raises. Budget checks follow -> time budget skip, NOT NO_SOURCES
    state, _ = run(tmp_path, g, budget_s=399)
    st = state.stages["fragile"]
    assert st.state == "skipped" and st.reason.startswith("time budget:") and st.reason != fragile.NO_SOURCES
    assert "fragile" in budget_skipped(state) and state.state == "partial"


@pytest.mark.parametrize("budget_s, site, window", BUDGET_CASES)
def test_sources_gone_after_the_plan_was_built_still_get_the_cap(tmp_path, monkeypatch, budget_s, site, window):
    """Safety review r1 nit 2: the no-sources skip is for a guard that has no plan. A guard whose plan was built at the
    hand-off and whose `tier_sources` is None by the time the gate runs still has devices to narrow, so every budget
    path caps the plan to leave_alone and the run is partial, never the quiet NO_SOURCES skip that would leave the
    plan's devices uncapped in run.json and the run "done"."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    if window is not None:
        monkeypatch.setattr(g, "window_left", lambda: window)

    def ssh_drops(ctx):                         # the plan is built at the hand-off; the sources go after it
        g.tier_sources = None
        return StageResult("done")
    state, seen = run(tmp_path, g, budget_s=budget_s, site=site, ssh_stage=ssh_drops)
    st = state.stages["fragile"]
    assert g.tier_sources is None and "fragile" not in seen
    assert st.state == "skipped" and st.reason != fragile.NO_SOURCES
    assert st.reason.startswith((pipeline.BUDGET_REASON, pipeline.WINDOW_FIRST)), st.reason
    assert "fragile" in budget_skipped(state) and state.state == "partial"
    assert [x["max_tier"] for x in audit(tmp_path) if x.get("result") == "CAPPED"] == ["leave_alone"]
    assert state.fragile_tiers["devices"] and {d["tier"] for d in state.fragile_tiers["devices"]} == {tiers.LEAVE_ALONE}
    assert len(state.fragile["devices"]) == len(state.fragile_tiers["devices"])


@pytest.mark.parametrize("record", [
    pytest.param(RuntimeError("record bug"), id="record-raises"),
    pytest.param(None, id="record-none"),
    pytest.param([], id="record-a-list"),
    pytest.param("no tier plan", id="record-a-string"),
    pytest.param({"devices": None}, id="record-devices-key-not-a-list")])
def test_no_sources_with_a_plan_record_it_cannot_read_is_capped_not_skipped(tmp_path, monkeypatch, record):
    """Fail closed: with `tier_sources` None the skip is taken only when the guard's record is a dict with no `devices`
    key (no plan). A record that raises, is not a dict, or has a `devices` key of any value is not known to be no plan:
    the gate caps the guard (narrow-only) and the run is partial."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def odd():
        if isinstance(record, Exception):
            raise record
        return record

    def ssh_drops(ctx):
        g.tier_sources = None
        monkeypatch.setattr(g, "tier_record", odd)
        return StageResult("done")
    state, seen = run(tmp_path, g, budget_s=415, ssh_stage=ssh_drops)
    st = state.stages["fragile"]
    assert "fragile" not in seen and st.state == "skipped" and st.reason != fragile.NO_SOURCES
    assert st.reason.startswith(pipeline.BUDGET_REASON)
    if isinstance(record, Exception):                # lane r1 sfh NIT-2: worded as the plan, not the budget
        assert "the guard's tier plan could not be judged (RuntimeError)" in st.reason
    assert "fragile" in budget_skipped(state) and state.state == "partial"
    assert [x["max_tier"] for x in audit(tmp_path) if x.get("result") == "CAPPED"] == ["leave_alone"]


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
    state, seen = run(tmp_path, g, budget_s=415)                  # 5 min * 60 + the derived 115.5 s overhead = 415.5 needed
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
    state, _ = run(tmp_path, g, budget_s=234, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes=2)),
                   fragile_stage=lambda ctx: got.append(1) or StageResult("done"))
    assert state.stages["fragile"].reason.startswith("time budget:") and got == []      # 2 * 60 + 115.5 = 235.5
    g2 = make_guard(tmp_path / "b")
    state, _ = run(tmp_path / "b", g2, budget_s=236, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes=2)),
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


@pytest.mark.parametrize("window, starts", [
    pytest.param(30.0, False, id="30s-left"),
    pytest.param(415.0, False, id="just-under-the-bound"),
    pytest.param(-5.0, False, id="already-closed"),
    pytest.param(415.5, True, id="exactly-the-bound"),
    pytest.param(None, True, id="no-window-known")])
def test_with_no_site_budget_the_window_still_judges_the_phase(tmp_path, monkeypatch, window, starts):
    """Lane r1 sfh MUST-1: a site with no time budget (the default) still has the authorised window asked against the
    phase bound (5 min * 60 + the derived 115.5 s): a window that ends sooner skips the stage with the window's reason,
    caps the plan to leave_alone, records every device left out and makes the run partial, so no tier call starts whose
    final check the window would cut. A window that fits, or none known, starts it."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    monkeypatch.setattr(g, "window_left", lambda: window)
    got = []
    state, _ = run(tmp_path, g, budget_s=None, fragile_stage=lambda ctx: got.append(1) or StageResult("done"))
    st = state.stages["fragile"]
    if starts:
        assert st.state == "done" and got == [1] and state.state == "done"
        return
    assert got == [] and st.state == "skipped" and st.reason.startswith(f"{pipeline.WINDOW_FIRST}:"), st.reason
    assert "fragile" in budget_skipped(state) and "fragile (authorised time ends first)" in left_out_labels(state.stages)
    assert state.state == "partial"
    assert [x["max_tier"] for x in audit(tmp_path) if x.get("result") == "CAPPED"] == ["leave_alone"]
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert all(r["reason"] == fragile.TIME for d in state.fragile["devices"] for r in d["steps_skipped"])


def test_a_budget_setting_it_cannot_read_skips_and_caps(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)
    state, seen = run(tmp_path, g, site=SimpleNamespace(fragile=SimpleNamespace(budget_minutes="5")))
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("skipped", f"time budget: {fragile.BAD_BUDGET}") and "fragile" not in seen
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert all(r["reason"] == fragile.BAD_BUDGET for d in state.fragile["devices"] for r in d["steps_skipped"])
    # review r0 nit 2: a setting that did not read leaves the run partial, named on the report cover, like a skip
    assert "fragile" in budget_skipped(state) and "fragile (time budget)" in left_out_labels(state.stages)
    assert state.state == "partial"
    assert "cap_failed" not in state.fragile                     # SFH-9D ST1: a cap that worked records no failure


def test_a_tiers_on_that_raises_is_off(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    class Odd(type(g)):
        @property
        def tiers_on(self):
            raise RuntimeError("flag bug")
    g.__class__ = Odd
    state, seen = run(tmp_path, g, budget_s=1)
    assert "fragile" not in state.stages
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

    class CapBug(RuntimeError):
        pass

    def boom(max_tier):
        raise CapBug("cap bug at /secret/path")
    monkeypatch.setattr(g, "cap_tiers", boom)
    state, _ = run(tmp_path, g, budget_s=399)
    assert state.stages["fragile"].state == "skipped" and state.stages["wazuh"].state == "done"
    # SFH-9D ST1: the left-out record says the cap failed, by the exception's type only (never its text)
    assert state.fragile["cap_failed"] == "CapBug" and isinstance(state.fragile.get("devices"), list)
    assert "secret" not in json.dumps(state.fragile)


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


def test_live_a_stage_cut_by_the_window_end_makes_the_run_partial(tmp_path, wire, monkeypatch):
    """Lane r1 sfh MINOR-5: the authorised window ending during the stage (WindowEnded: nobody pressed Stop, so
    guard.stopped stays False) leaves fragile devices partly checked; the stage is partial with the window's reason and
    keeps its record, and the run is partial, never "done". A user's Stop stays "stopped" (the test above)."""
    from scanengine.guard import WINDOW_ENDED, WindowEnded
    g = make_guard(tmp_path)
    real = g.lightread
    calls = []

    def ends(ip, port, kind):
        calls.append(ip)
        if len(calls) > 1:
            raise WindowEnded("the window closed")
        return real(ip, port, kind)
    monkeypatch.setattr(g, "lightread", ends)
    state, _ = run(tmp_path, g)
    st = state.stages["fragile"]
    assert g.stopped is False and len(calls) == 2
    assert (st.state, st.reason) == ("partial", WINDOW_ENDED) and state.state == "partial"
    assert "fragile" in pipeline.failed_scan_stages(state)
    assert any(r["reason"] == fragile.WINDOW for d in state.fragile["devices"] for r in d["steps_skipped"])


def test_sources_given_and_the_plan_refused_fail_the_stage_and_record_why(tmp_path, monkeypatch):
    """Lane r1 sfh MINOR-1: the site asked for tier checks (the guard has tier sources) and the plan was refused at the
    hand-off: no fragile device is touched, the stage is failed with the guard's why, run.json `fragile` is that error
    record, and the run is partial, never a clean "done"."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def refused(**_kw):
        raise pipeline.Refused("no tier plan: the run date could not be read")
    monkeypatch.setattr(g, "tier_plan_build", refused)
    state, seen = run(tmp_path, g)
    st = state.stages["fragile"]
    why = g.tier_record()["error"]
    assert "fragile" in seen and (st.state, st.reason) == ("failed", why)
    assert state.fragile == {"error": why} and state.state == "partial" and doors(tmp_path) == []
    assert "fragile" in pipeline.failed_scan_stages(state)


@pytest.mark.parametrize("stage_end, want", [
    pytest.param(RuntimeError("stage bug"), "no fragile record: the stage failed: RuntimeError: stage bug", id="raises"),
    pytest.param(StageResult("done", {}), "no fragile record: the stage done: None", id="done-no-record"),
    pytest.param(StageResult("partial", {fragile.RECORD: "junk"}, "x"), "no fragile record: the stage partial: x",
                 id="partial-unreadable-record")])
def test_a_stage_that_ran_and_left_no_record_says_so(tmp_path, monkeypatch, stage_end, want):
    """MINOR-4: a stage that was not skipped and left no device record (it raised, or its record is unreadable) gets
    the error record in run.json `fragile`, never None, which the report would read as no fragile step at all."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def stage(ctx):
        if isinstance(stage_end, Exception):
            raise stage_end
        return stage_end
    state, _ = run(tmp_path, g, fragile_stage=stage)
    assert state.fragile == {"error": want}


def test_live_a_worker_that_cannot_start_keeps_the_record_in_run_json(tmp_path, wire, monkeypatch):
    """MINOR-4 through the pipeline: the stage is failed (the run partial) and run.json `fragile` keeps every device's
    steps so far, with the worker's own why, never "run stopped"."""
    import threading
    g = make_guard(tmp_path)

    class Never(threading.Thread):
        def start(self):
            if self.name == "fragile":
                raise RuntimeError("no thread")
            return super().start()
    monkeypatch.setattr(threading, "Thread", Never)
    state, _ = run(tmp_path, g)
    st = state.stages["fragile"]
    assert (st.state, st.reason) == ("failed", "RuntimeError: no thread") and state.state == "partial"
    reasons = [r["reason"] for d in state.fragile["devices"] for r in d["steps_skipped"]]
    assert fragile.WORKER_FAILED in reasons and fragile.STOPPED not in reasons


def test_a_budget_it_cannot_judge_starts_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    g = make_guard(tmp_path)

    def boom(*a):
        raise RuntimeError("budget bug")
    monkeypatch.setattr(fragile, "phase_bound_s", boom)
    state, seen = run(tmp_path, g, budget_s=10_000)
    st = state.stages["fragile"]
    assert st.state == "skipped" and "the phase budget could not be judged (RuntimeError)" in st.reason
    assert "fragile" not in seen
    assert st.reason.startswith("time budget:")             # review r0 nit 2: the run is partial, not "done"
    assert "fragile" in budget_skipped(state) and "fragile (time budget)" in left_out_labels(state.stages)
    assert state.state == "partial"
    assert all(d["tier"] == "leave_alone" for d in state.fragile_tiers["devices"])
    assert state.stages["wazuh"].state == "done"


# --- MF-2: the report stays the one a run without the stage writes (I5) -----------------------------------------------------
def test_tiers_off_the_standard_report_is_byte_identical_to_a_run_without_the_row(tmp_path, monkeypatch):
    """MF-2, I5 (the pen's pin): a whole standard fake run — the profile names `fragile` and the state starts with the
    StageState — with the tiers off renders the main report the run without that row renders, byte for byte; the row the
    old shadow code wrote is shown to change the page. The console run page lists run.json `stages`, so the same pin
    covers it."""
    from scanengine.report import build_context, render_main
    from test_guard_fragile import run_small
    from test_report_context import NOW
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    seen = {}
    _, state, _ = run_small(tmp_path, monkeypatch, seen=seen)
    run_dir = seen["run_dir"]
    assert "fragile" not in state.stages
    saved = json.loads((run_dir / "run.json").read_text())
    assert "fragile" not in saved["stages"]
    today = render_main(build_context(run_dir, None, NOW))
    bug = RunState.load(run_dir)
    bug.stages["fragile"] = StageState(state="skipped", reason=fragile.SHADOW)
    bug.save(run_dir)
    assert render_main(build_context(run_dir, None, NOW)) != today   # the skipped row would have changed the report
