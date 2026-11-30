"""NEXT 277 (Swayam 30 Nov: "S: skip later checks", TIME-BUDGET-S-30N; "Why cut off the ai", BUDGET-NO-AI-CUT-30N): a per-site
scan time budget. Plan: /data/agentic/briefs/next277/PLAN.md (pen rulings §8-§10). RED tests, written before any code.

The API these tests expect from the build:
- site.yml `time_budget_minutes: <int literal>` (15..1440), strict like hypervisor_read; `Site.time_budget_s` (None = no budget).
- `prestart.budget_words(bound, discover_s, budget_s) -> dict`: {} with no budget, else `time_budget_s` and `time_budget_words`.
- `StageContext.time_budget_s` (default None). The pipeline skips a stage in `pipeline.BUDGET_STAGES` (versions, smb, web, tls,
  ssh) at its boundary when `used + estimate > min(budget, window left)`. `used` is the sum of the counted stages' own durations
  (`pipeline.BUDGET_COUNTED`: discover, ports and the skippable ones) on `pipeline._monotonic`. The skip is state "skipped" with a
  reason starting "time budget:". An unknown estimate runs, with counts["time_budget"] == "not judged".
- A budget skip makes the run partial (`pipeline.budget_skipped(state)`), it is listed by the report's failed_scan_stages, and a run
  whose only problems are budget skips is a ports-diff baseline.
- feedview: a budget-skipped area reads "not checked" with PLAIN_REASON["time budget"] ==
  "Left out to keep to this site's time budget."
Synthetic addresses only (192.0.2.x)."""
import json
from types import SimpleNamespace

import pytest

from helpers import FakeGuard, make_ctx
from scanengine import pipeline
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.site import SiteError, load_site
from scanengine.stages import StageResult
from test_pipeline import new_state, setup
from test_site import make_site, site_config

SKIP_WORDS = "Left out to keep to this site's time budget."


# -- 1-3: the site key -----------------------------------------------------------------------------------------------------
def _site(tmp_path, extra_text=None, **over):
    d = make_site(tmp_path, config=site_config(**over))
    if extra_text is not None:
        (d / "site.yml").write_text((d / "site.yml").read_text() + extra_text)
    return load_site("lab", root=tmp_path)


def test_1_a_number_of_minutes_loads_as_seconds_and_absent_or_null_is_no_budget(tmp_path):
    assert _site(tmp_path / "a", extra_text="time_budget_minutes: 90\n").time_budget_s == 5400
    assert _site(tmp_path / "b").time_budget_s is None
    assert _site(tmp_path / "c", extra_text="time_budget_minutes:\n").time_budget_s is None


@pytest.mark.parametrize("line", [
    "time_budget_minutes: yes", "time_budget_minutes: true", "time_budget_minutes: 90.0", 'time_budget_minutes: "90"',
    "time_budget_minutes: 90m", "time_budget_minutes: -5", "time_budget_minutes: 0", "time_budget_minutes: 14",
    "time_budget_minutes: 1441", "time_budget_minutes: [90]", "time_budget_minutes: 0x5a", "time_budget_minutes: 9_0",
    "time_budget_minutes: 90\ntime_budget_minutes: 90",
], ids=["yes", "true", "float", "string", "unit", "negative", "zero", "below-15", "above-1440", "list", "hex", "underscore",
        "twice"])
def test_2_anything_but_one_plain_number_of_minutes_is_a_load_error_naming_the_file(tmp_path, line):
    with pytest.raises(SiteError, match=r"site\.yml.*time_budget_minutes"):
        _site(tmp_path, extra_text=line + "\n")


def test_2b_the_bounds_15_and_1440_load(tmp_path):
    assert _site(tmp_path / "a", extra_text="time_budget_minutes: 15\n").time_budget_s == 900
    assert _site(tmp_path / "b", extra_text="time_budget_minutes: 1440  # a day\n").time_budget_s == 86400


# -- 4: the words before Start (on 272's figure) ---------------------------------------------------------------------------
def _bound(max_s):
    return {"ports_estimate_max_s": max_s, "ports_estimate_max": "x", "ports_estimate_targets": 254,
            "ports_s_per_device": None if max_s is None else round(max_s / 254, 1), "ports_estimate_profile": "standard",
            "ports_estimate_basis": None}


def test_4_no_budget_gives_no_key():
    from scanengine import prestart
    assert prestart.budget_words(_bound(600), 120, None) == {}


def test_4_over_within_and_unknown_say_so_and_never_say_the_scan_fits():
    from scanengine import prestart
    over = prestart.budget_words(_bound(3000), 900, 3600)         # 15 + 50 min > 60 min
    within = prestart.budget_words(_bound(600), 120, 3600)
    unknown = prestart.budget_words(_bound(None), 120, 3600)
    assert over["time_budget_s"] == within["time_budget_s"] == unknown["time_budget_s"] == 3600
    assert "more than this site's time budget" in over["time_budget_words"]
    assert "not checked: time budget" in over["time_budget_words"]
    assert "Within this site's time budget" in within["time_budget_words"]
    assert "not known" in unknown["time_budget_words"]
    for w in (over, within, unknown):
        assert "fits" not in w["time_budget_words"]
        # BUDGET-NO-AI-CUT-30N: the AI notes are no part of the budget's words
        assert "AI" not in w["time_budget_words"] and "notes" not in w["time_budget_words"].lower()


# -- 6-12, 16: the run ---------------------------------------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _budget_run(tmp_path, monkeypatch, budget_s, estimates, takes, *, guard=None, stages=None):
    """A fake registry: each stage advances the fake monotonic clock by takes[name] seconds; the pipeline's estimate for it is
    estimates[name] (None: unknown)."""
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: estimates.get(name))
    ran = []

    def stage(name):
        def go(ctx):
            ran.append(name)
            clock.now += takes.get(name, 0)
            return StageResult("done")
        return go

    names = stages or ["discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"]
    tmp_path.mkdir(parents=True, exist_ok=True)
    run = setup(tmp_path)
    ctx = make_ctx(run, guard)
    ctx.time_budget_s = budget_s
    state = run_pipeline(new_state(names), ctx, {}, {n: stage(n) for n in names})
    return state, ran, run


def test_6_a_stage_that_does_not_fit_is_skipped_with_the_budget_words_and_one_that_fits_runs(tmp_path, monkeypatch):
    est = {"discover": 60, "ports": 600, "versions": 3000, "smb": 60, "web": 60, "tls": 60, "ssh": 60}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 1800, est, {"discover": 60, "ports": 600})
    assert state.stages["versions"].state == "skipped"
    assert state.stages["versions"].reason.startswith("time budget:")
    assert "versions" not in ran and {"smb", "web", "tls", "ssh", "wazuh"} <= set(ran)
    assert state.state == "partial"
    assert pipeline.budget_skipped(state) == ["versions"]


def test_6b_discover_ports_wazuh_and_analyse_are_never_budget_skipped(tmp_path, monkeypatch):
    huge = {n: 10 ** 6 for n in ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh")}
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, huge, {"discover": 5000, "ports": 5000})
    assert {"discover", "ports", "wazuh"} <= set(ran)
    assert state.stages["analyse"].state == "done"
    assert set(pipeline.budget_skipped(state)) == {"versions", "smb", "web", "tls", "ssh"}
    assert set(pipeline.BUDGET_STAGES) == {"versions", "smb", "web", "tls", "ssh"}


def test_7_a_running_stage_is_never_killed_and_the_next_is_judged_by_what_is_left(tmp_path, monkeypatch):
    est = {"versions": 100, "smb": 10, "web": 10}
    # versions is judged to fit (0 used + 100 < 300), then takes 400: it finishes; smb then has nothing left and is skipped
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 300, est, {"versions": 400}, stages=["discover", "ports", "versions",
                                                                                          "smb", "web"])
    assert state.stages["versions"].state == "done" and "versions" in ran
    assert state.stages["smb"].state == state.stages["web"].state == "skipped"


def test_8_stop_beats_the_budget_and_the_budget_never_stops_the_run(tmp_path, monkeypatch):
    run_guard = FakeGuard(tmp_path / "g")
    clock = Clock()
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)

    def stop(ctx):
        run_guard.stopped = True
        return StageResult("done")

    run = setup(tmp_path)
    ctx = make_ctx(run, run_guard)
    ctx.time_budget_s = 900
    state = run_pipeline(new_state(["discover", "ports", "versions"]), ctx, {},
                         {"discover": lambda c: StageResult("done"), "ports": stop, "versions": lambda c: StageResult("done")})
    assert state.stages["versions"].state == "stopped" and state.stages["versions"].reason == "run stopped before this stage"
    assert state.state == "stopped"
    # the budget alone never sets the guard's stop
    g2 = FakeGuard(tmp_path / "g2")
    _budget_run(tmp_path / "b", monkeypatch, 900, {"versions": 10 ** 6}, {}, guard=g2,
                stages=["discover", "ports", "versions"])
    assert g2.stopped is False


class WindowGuard(FakeGuard):
    def __init__(self, run_dir, left):
        super().__init__(run_dir)
        self.left = left

    def window_left(self):
        return self.left


def test_9_the_window_ends_first_so_the_skip_judges_by_the_window(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 100)                       # 100 s of authorised window left, budget 1 h
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 3600, {"versions": 500, "smb": 50}, {}, guard=g,
                                stages=["discover", "ports", "versions", "smb"])
    assert state.stages["versions"].state == "skipped" and state.stages["versions"].reason.startswith("time budget:")
    assert "smb" in ran


def test_9b_no_budget_ignores_the_window_as_today(tmp_path, monkeypatch):
    g = WindowGuard(tmp_path / "g", 100)
    state, ran, _ = _budget_run(tmp_path, monkeypatch, None, {"versions": 500}, {}, guard=g,
                                stages=["discover", "ports", "versions"])
    assert "versions" in ran and state.stages["versions"].state == "done"     # pin: green on the base too


def test_10_an_unknown_estimate_runs_and_says_the_budget_could_not_judge_it(tmp_path, monkeypatch):
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, {"versions": None}, {"ports": 899},
                                stages=["discover", "ports", "versions"])
    assert "versions" in ran and state.stages["versions"].state == "done"
    assert state.stages["versions"].counts.get("time_budget") == "not judged"


def test_11_the_budget_reads_the_monotonic_clock_never_the_wall_clock(tmp_path, monkeypatch):
    import time as _time
    monkeypatch.setattr(_time, "time", lambda: 10 ** 10)          # a wall clock that jumped years ahead
    state, ran, _ = _budget_run(tmp_path, monkeypatch, 900, {"versions": 10}, {}, stages=["discover", "ports", "versions"])
    assert "versions" in ran


def test_12_the_budget_changes_no_intensity_rate_or_timeout(tmp_path, monkeypatch):
    """Pin (green on the base too): the run's recorded intensity is the same with and without a budget."""
    a, _, run_a = _budget_run(tmp_path / "a", monkeypatch, None, {}, {}, stages=["discover", "ports"])
    b, _, run_b = _budget_run(tmp_path / "b", monkeypatch, 900, {}, {}, stages=["discover", "ports"])
    assert a.intensity == b.intensity


def test_16_the_ai_notes_report_and_analyse_are_outside_the_budget(tmp_path, monkeypatch):
    """BUDGET-NO-AI-CUT-30N: with the budget long used up, analyse, the analyst (AI notes) post-stage and the report all run; the
    analyst's own time is no part of what the budget counts, and neither is in the skippable or counted stages."""
    from scanengine import analyst, report
    took = {}
    clock = Clock()

    def notes(run_dir, site, now):
        took["analyst"] = True
        clock.now += 7200                                       # two hours of AI notes

    monkeypatch.setattr(analyst, "run_analyst", notes)
    monkeypatch.setattr(report, "generate", lambda run_dir, site, now, chrome=None: (run_dir / "report.html",
                                                                                    run_dir / "report.pdf"))
    monkeypatch.setattr(pipeline, "_monotonic", clock, raising=False)
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, i: 10 ** 6)
    run = setup(tmp_path)
    state = new_state(["discover", "ports", "versions"])
    state.stages |= {"analyst": StageState(), "report": StageState()}
    ctx = make_ctx(run)
    ctx.site = SimpleNamespace(analyst=object())
    ctx.time_budget_s = 900

    def ports(c):
        clock.now += 5000                                       # over the budget already
        return StageResult("done")

    final = run_pipeline(state, ctx, {}, {"discover": lambda c: StageResult("done"), "ports": ports,
                                          "versions": lambda c: StageResult("done")})
    assert took.get("analyst") and final.stages["analyst"].state != "skipped"
    assert final.stages["report"].state == "done" and final.stages["analyse"].state == "done"
    for name in ("analyse", "analyst", "report", "wazuh", "vulns"):
        assert name not in pipeline.BUDGET_STAGES and name not in pipeline.BUDGET_COUNTED
    assert not (final.stages["analyst"].reason or "").startswith("time budget")


# -- 13, ruling (c): the record and the diff -------------------------------------------------------------------------------
def _budget_partial_state(ports_state="done"):
    st = RunState(id="20261130_100000", range="192.0.2.0/24", profile="standard", started="2026-11-30T10:00:00+05:30",
                  scanner_ip="192.0.2.6", privileged=False,
                  stages={n: StageState() for n in ("discover", "ports", "versions", "analyse")})
    st.stages["discover"].state = "done"
    st.stages["ports"].state = ports_state
    st.stages["versions"].state, st.stages["versions"].reason = "skipped", "time budget: about 50 min needed, 10 min left of 1 h"
    st.stages["analyse"].state = "done"
    st.state = "partial"
    return st


def test_13_the_report_names_a_budget_skipped_stage_as_a_partial_one():
    from scanengine.report import failed_scan_stages
    assert failed_scan_stages(_budget_partial_state()) == ["versions"]


def test_13b_a_skip_for_any_other_reason_is_not_a_budget_skip():
    st = _budget_partial_state()
    st.stages["versions"].reason = "needs ports"
    assert pipeline.budget_skipped(st) == []


def test_c_a_budget_partial_run_is_a_ports_diff_baseline_and_a_ports_partial_one_still_is_not():
    from scanengine.diff import _comparable
    assert _comparable(_budget_partial_state()) is True
    assert _comparable(_budget_partial_state(ports_state="partial")) is False


def test_13c_the_area_reads_not_checked_with_the_budget_words_never_zero():
    from app import feedview
    assert feedview.PLAIN_REASON["time budget"] == SKIP_WORDS
    cov = feedview.coverage_words("partial", {"versions": {"state": "skipped",
                                                           "reason": "time budget: about 50 min needed, 10 min left of 1 h"}})
    assert cov["services"]["word"] == "not checked"
    lan = feedview._lan_coverage(cov, "partial")
    assert lan["services"]["reason"] == SKIP_WORDS


# -- 15: no budget, nothing changes ----------------------------------------------------------------------------------------
def test_15_no_budget_leaves_the_run_record_as_today(tmp_path, monkeypatch):
    state, ran, run = _budget_run(tmp_path, monkeypatch, None, {"versions": 10 ** 6}, {"ports": 10 ** 6})
    assert ran == ["discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh"]
    saved = json.loads((run / "run.json").read_text())
    assert not any("time_budget" in (s.get("counts") or {}) for s in saved["stages"].values())
    assert "time_budget" not in json.dumps(saved)
