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
from test_manager import CLOCK, STARTED, harness, plant_run, runs_root  # noqa: F401
from test_manager_stop_own import (KINDS, FakeClock, GatedStop, Own, killpgs, qs,  # noqa: F401
                                   record_phases, sent)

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
    ("an-empty-stamp-is-not-none", {"analyse": StageState(state="running", started="")},
     "running", True),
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