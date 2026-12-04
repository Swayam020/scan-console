"""NEXT 538: the deterministic `finishing_report` phase (app/manager.py `_stop_sequence`).

The phase used to be set only when the stop thread's second loop observed the post-scan "wait"
state; a thread that was descheduled until after the engine exited lost it. It is now set from
the engine's own run.json once the stop_grace wait is over, through the one setter
`_set_stop_phase`, and the second loop never sets it twice. These tests pin the helper's input
shapes (a stage that never started, missing/torn/older/junk run.json, a stage that started and
ended), its failure path, and the no-duplicate property. Synthetic data only; no network."""
import json
import logging
import signal

import pytest

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import StageState
from test_manager import CLOCK, SITE, STARTED, alive, harness, plant_run, runs_root, wait_until  # noqa: F401
from test_manager_stop_own import (KINDS, SLEEP_TOOLS, STUB_ID, FakeClock, GatedStop, Own,  # noqa: F401
                                   StubProc, hand_slot, killpgs, owned, qs, record_phases,
                                   sent, stop_watching)

RUN_ID = "20261112_150000"


def staged(run_dir, stages, state="running"):
    return plant_run(run_dir, RUN_ID, state=state, stages=stages)


# --- the helper's input shapes ---------------------------------------------------------------

@pytest.mark.parametrize("label, stages, state, expected", [
    ("classic-scan-stages-only", {"discover": StageState(state="running", started=STARTED),
                                  "ports": StageState()}, "running", False),
    ("post-scan-stages-queued", {"discover": StageState(state="done", started=STARTED),
                                 "vulns": StageState(), "analyse": StageState()}, "running", False),
    ("vulns-started", {"discover": StageState(state="done", started=STARTED),
                       "vulns": StageState(state="running", started=STARTED),
                       "analyse": StageState()}, "running", True),
    ("between-post-scan-stages", {"discover": StageState(state="done", started=STARTED),
                                  "vulns": StageState(state="done", started=STARTED),
                                  "analyse": StageState()}, "running", True),
    ("analyse-started", {"discover": StageState(state="done", started=STARTED),
                         "vulns": StageState(state="done", started=STARTED),
                         "analyse": StageState(state="running", started=STARTED)}, "running", True),
    ("analyse-started-then-stopped", {"vulns": StageState(state="done", started=STARTED),
                                      "analyse": StageState(state="stopped", reason="interrupted",
                                                            started=STARTED)}, "stopped", True),
    ("run-ended-no-post-scan-started", {"discover": StageState(state="done", started=STARTED),
                                               "vulns": StageState(), "analyse": StageState()}, "stopped", False),
    ("started-is-a-stamp-not-a-state", {"analyse": StageState(state="queued", started=STARTED)},
     "running", True),
    # NEXT 538 r1 (Minor 2): the same truthiness rule as _stoppable_locked: false, 0, [], "" are
    # not started (the engine only writes now_iso() or null, so only junk reaches this).
    ("an-empty-stamp-is-not-started", {"analyse": StageState(state="running", started="")},
     "running", False),
    ("a-false-stamp-is-not-started", {"analyse": StageState(state="running", started=False)},
     "running", False),
    ("a-zero-stamp-is-not-started", {"analyse": StageState(state="running", started=0)},
     "running", False),
    ("an-empty-list-stamp-is-not-started", {"analyse": StageState(state="running", started=[])},
     "running", False),
])
def test_post_scan_started_reads_the_engine_record(runs_root, label, stages, state, expected):
    """One behaviour, one table: the phase is true exactly when a local post-scan stage carries a
    started stamp (the pipeline sets state and started together, before it saves); a queued
    post-scan stage is the prompt engine's shape and is False."""
    m = ScanManager(runs_root, clock=CLOCK)
    run_dir = staged(runs_root, stages, state)
    assert m._post_scan_started(run_dir) is expected


@pytest.mark.parametrize("label, write, expected", [
    ("no-run-json", lambda d: (d / "run.json").unlink(), False),
    ("torn-run-json", lambda d: (d / "run.json").write_text("{"), False),
    ("stages-is-a-list", lambda d: (d / "run.json").write_text(json.dumps({"stages": []})), False),
    ("older-run-json-without-stages", lambda d: (d / "run.json").write_text(json.dumps({"state": "running"})), False),
    ("a-stage-shape-this-engine-cannot-read", lambda d: (d / "run.json").write_text(json.dumps(
        {"stages": {"analyse": {"state": "running", "started": STARTED, "future_key": 1}}})), False),
])
def test_post_scan_started_fails_closed_on_an_unreadable_run_json(runs_root, label, write, expected):
    """Missing, torn, older or unknown shapes are never a reason to invent the phase."""
    m = ScanManager(runs_root, clock=CLOCK)
    run_dir = staged(runs_root, {"analyse": StageState(state="running", started=STARTED)})
    write(run_dir)
    assert m._post_scan_started(run_dir) is expected


def test_post_scan_started_is_false_when_the_read_raises(runs_root, monkeypatch, caplog):
    """The helper is read-only: a read that raises logs and yields False, never an exception into
    the stop sequence (which must go on to its forced path)."""
    m = ScanManager(runs_root, clock=CLOCK)
    run_dir = staged(runs_root, {"analyse": StageState(state="running", started=STARTED)})

    def boom(_run_dir):
        raise RuntimeError("a read that breaks")

    monkeypatch.setattr(m, "_load_quiet", boom)
    with caplog.at_level(logging.ERROR):
        assert m._post_scan_started(run_dir) is False
    assert "post-scan stage check failed" in caplog.text


# --- the phase, set once, from the engine's record --------------------------------------------

@KINDS
def test_the_phase_is_set_once_when_the_second_loop_also_sees_the_wait(kind, qs, runs_root, sent,
                                                                       monkeypatch, tmp_path):
    """The new read after stop_grace sets the phase, and loop 2's `if not finishing` must not set it
    again: the raw calls to the one setter are exactly [signalled, finishing_report]."""
    o = Own(qs, kind, stop_grace=0.5)
    calls = []
    real = o.m._set_stop_phase

    def record(slot, phase):
        calls.append(phase)
        return real(slot, phase)

    monkeypatch.setattr(o.m, "_set_stop_phase", record)
    clock = FakeClock()
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)
    g.saw("wait")
    g.step()
    assert g.end() == "stopped"
    assert calls == ["signalled", "finishing_report"]
    assert killpgs(sent) == []
    o.finished()


@KINDS
def test_an_engine_still_in_a_scan_stage_past_stop_grace_has_no_finishing_report(kind, qs, runs_root,
                                                                                  sent, monkeypatch):
    """stop_grace over is not enough by itself: an engine that never reached its local post-scan
    work (here it ignores SIGINT in a scan stage) is forced with only `signalled`, as before."""
    o = Own(qs, kind, stop_grace=0.2)
    seen = record_phases(o.m, monkeypatch)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})
    assert o.m.stop_own(run.run_id) == "stopped"
    assert ("killpg", run.proc.pid, signal.SIGKILL) in sent
    assert seen == ["signalled"]
    o.finished()


class AdvanceClock(FakeClock):
    """A FakeClock whose sleep moves it: the stop loops run deterministically, with no wall-clock wait."""

    def sleep(self, seconds):
        self.advance(seconds)


FORCE_CASES = [
    # a tool of the run is alive while vulns runs: _post_scan_state is "force" (the tool), and the
    # console is about to SIGKILL the engine and the tool: the page must not say the report is finishing.
    ("a-tool-alive-in-vulns", {"discover": StageState(state="stopped", reason="interrupted",
                                                       started=STARTED),
                               "vulns": StageState(state="running", started=STARTED),
                               "analyse": StageState()}, True),
    # the analyst stage (not a local post-scan stage) is running: "force".
    ("analyst-running", {"discover": StageState(state="stopped", started=STARTED),
                          "vulns": StageState(state="done", started=STARTED),
                          "analyse": StageState(state="done", started=STARTED),
                          "analyst": StageState(state="running", started=STARTED)}, False),
    # the save gap between vulns and analyse: "between", forced once it lasts BETWEEN_GRACE (G6).
    ("the-vulns-to-analyse-save-gap", {"discover": StageState(state="stopped", started=STARTED),
                                       "vulns": StageState(state="done", started=STARTED),
                                       "analyse": StageState()}, False),
]


@KINDS
@pytest.mark.parametrize("label, stages, tool_alive", FORCE_CASES)
def test_a_stop_the_post_scan_wait_does_not_wait_on_shows_only_signalled(
        kind, runs_root, owned, sent, monkeypatch, label, stages, tool_alive):
    """NEXT 538 r1 (Minor 1): post-scan started is not enough. The phase is recorded only when
    `_post_scan_state` is "wait"; these three shapes are forced (a live tool, the analyst stage, the
    vulns->analyse gap), so they show exactly ["signalled"] — the base behaviour, restored. The
    helper is True in every row, so the `== "wait"` clause is what suppresses the phase."""
    run_dir = plant_run(runs_root, STUB_ID, site=SITE, state="running", tools=SLEEP_TOOLS,
                        stages=stages)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.5, post_grace=30)
    proc = StubProc(sleeper.pid, sent, stuck=True)
    slot = hand_slot(m, kind, proc)
    clock = AdvanceClock()
    monkeypatch.setattr(manager_module, "time", clock)
    seen = record_phases(m, monkeypatch)
    kills = []
    monkeypatch.setattr(manager_module, "_kill_group", kills.append)
    monkeypatch.setattr(manager_module, "record_run_raw", lambda *a, **k: None)
    monkeypatch.setattr(m, "_kill_tool_groups", lambda run_dir, report=True: "")
    monkeypatch.setattr(m, "_tools_gone", lambda run_dir: True)
    if tool_alive:
        monkeypatch.setattr(manager_module, "_live_tool_groups", lambda *a, **k: [4242])
    assert m._post_scan_started(run_dir) is True       # the new clause, not the helper, decides
    assert m._stop_sequence(slot, proc, run_dir) is None   # the stub never dies: forced, unconfirmed
    assert seen == ["signalled"]
    assert kills == [sleeper.pid]                      # the force path still ran, once


@KINDS
def test_a_live_tool_in_the_post_scan_wait_shows_only_signalled(kind, qs, runs_root, owned, sent,
                                                                monkeypatch):
    """NEXT 538 r1 (Minor 1, P1-real): test_post_scan_wait's second case on the repo's fakes —
    analyse running with a tool of the run alive. The stop is forced, so its phases are the base
    ones, ["signalled"], never "finishing_report"."""
    o = Own(qs, kind, stop_grace=0.5)
    seen = record_phases(o.m, monkeypatch)
    run = o.start({"FAKE_POST_STAGE": "analyse:30"})
    tool = owned()
    with open(run.run_dir / "tool-pgids", "a") as pgids:
        pgids.write(f"{tool.pid}\n")
    stop = stop_watching(o.m, run.run_id, seen)
    assert stop.result == "stopped"
    assert ("killpg", run.proc.pid, signal.SIGKILL) in sent
    assert stop.phases == ["signalled"]
    assert wait_until(lambda: not alive(tool.pid))
    o.finished()


# --- NEXT 548: a post-scan read that raises is logged once --------------------------------------

VULNS_RUNNING = {"discover": StageState(state="stopped", reason="interrupted", started=STARTED),
                 "vulns": StageState(state="running", started=STARTED), "analyse": StageState()}


def _stuck_stop(kind, runs_root, owned, sent, monkeypatch, raises, live_tool=False):
    """A stub engine that never exits, past stop_grace in vulns (post-scan started); the run's tool
    check raises on the reads `raises(n)` (n counts from 1) picks, and every other read finds a
    live tool when `live_tool`, else none. Returns (phases, kills, pid, result)."""
    run_dir = plant_run(runs_root, STUB_ID, site=SITE, state="running", tools=SLEEP_TOOLS,
                        stages=VULNS_RUNNING)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.5, post_grace=30)
    proc = StubProc(sleeper.pid, sent, stuck=True)
    slot = hand_slot(m, kind, proc)
    monkeypatch.setattr(manager_module, "time", AdvanceClock())
    seen = record_phases(m, monkeypatch)
    kills = []
    monkeypatch.setattr(manager_module, "_kill_group", kills.append)
    monkeypatch.setattr(manager_module, "record_run_raw", lambda *a, **k: None)
    monkeypatch.setattr(m, "_kill_tool_groups", lambda run_dir, report=True: "")
    monkeypatch.setattr(m, "_tools_gone", lambda run_dir: True)
    reads = []

    def live(*_a, **_k):
        reads.append(1)
        if raises(len(reads)):
            raise RuntimeError("a tool check that breaks")
        return [4242] if live_tool else []

    monkeypatch.setattr(manager_module, "_live_tool_groups", live)
    result = m._stop_sequence(slot, proc, run_dir)
    return seen, kills, sleeper.pid, result


@KINDS
def test_a_post_scan_read_that_keeps_raising_logs_forcing_the_stop_once(
        kind, runs_root, owned, sent, monkeypatch, caplog):
    """NEXT 548 (538 critical r1 nit 3): the phase pre-check and loop 2 both read a run whose tool
    check raises. The stop is forced, as before, and "forcing the stop" is logged once, by the read
    that decides the force, not also by the pre-check (which only decides the phase)."""
    with caplog.at_level(logging.DEBUG, logger=manager_module.LOG.name):
        seen, kills, pid, result = _stuck_stop(kind, runs_root, owned, sent, monkeypatch,
                                               raises=lambda n: True)
    assert result is None                              # the stub never dies: forced, unconfirmed
    assert seen == ["signalled"]
    assert kills == [pid]                              # the force path ran, once
    assert caplog.text.count("post-scan check failed; forcing the stop") == 1
    # r1 (safety minor 1): the pre-check's own failure is kept too, at WARNING, in its own words
    failed = [(r.levelno, r.getMessage().split(": ", 1)[1]) for r in caplog.records
              if "post-scan check failed" in r.getMessage()]
    assert failed[0] == (logging.WARNING,
                         "post-scan check failed; no finishing_report phase from this read")
    assert failed[1:] == [(logging.ERROR, "post-scan check failed; forcing the stop")]


@KINDS
def test_a_pre_check_read_that_raises_once_claims_no_phase_and_forces_nothing(
        kind, runs_root, owned, sent, monkeypatch, caplog):
    """NEXT 548: only the pre-check's read raises. It records no phase and says no "forcing the
    stop" (it decides no force); its failure is kept at WARNING (r1, safety minor 1: production
    drops debug). Loop 2's own reads see the post-scan wait and record the phase; the stuck stub
    is forced at post_grace as before."""
    with caplog.at_level(logging.DEBUG, logger=manager_module.LOG.name):
        seen, kills, pid, result = _stuck_stop(kind, runs_root, owned, sent, monkeypatch,
                                               raises=lambda n: n == 1)
    assert result is None
    assert seen == ["signalled", "finishing_report"]   # recorded by loop 2, not the pre-check
    assert kills == [pid]
    assert "forcing the stop" not in caplog.text
    failed = [r for r in caplog.records if "post-scan check failed" in r.getMessage()]
    assert [r.levelno for r in failed] == [logging.WARNING]
    assert "no finishing_report phase" in failed[0].getMessage()
    assert failed[0].exc_info is not None              # the trace is kept


@KINDS
def test_a_pre_check_read_that_raises_then_a_live_tool_leaves_one_warning(
        kind, runs_root, owned, sent, monkeypatch, caplog):
    """NEXT 548 r1 (safety S3): the pre-check's read raises, then loop 2's read finds a live tool
    and forces without raising. The force is as on base, and that failed read leaves exactly one
    line at WARNING or above (base: the ERROR "forcing the stop"; dc0518db: none, debug only)."""
    with caplog.at_level(logging.DEBUG, logger=manager_module.LOG.name):
        seen, kills, pid, result = _stuck_stop(kind, runs_root, owned, sent, monkeypatch,
                                               raises=lambda n: n == 1, live_tool=True)
    assert result is None
    assert seen == ["signalled"]                       # forced on the tool: no finishing_report
    assert kills == [pid]
    loud = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert [(r.levelno, r.getMessage().split(": ", 1)[1]) for r in loud] == [
        (logging.WARNING, "post-scan check failed; no finishing_report phase from this read")]
