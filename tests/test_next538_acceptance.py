"""NEXT 538 acceptance (RED first): the `finishing_report` stop phase must not depend on the stop thread being
scheduled inside a window.

The race (app/manager.py `_stop_sequence`): `finishing_report` is set only inside the second loop
(`while proc.poll() is None and monotonic < signalled + post_grace`), and only when a pass of it finds the run in the
"wait" state. The first loop waits stop_grace for the engine. A stop thread that is not scheduled for longer than the
engine's post-scan stage (test_post_scan_wait: stop_grace 0.5 s, `analyse:2`) finds the engine already gone when it
looks again: loop 2 never runs, the phase history is ["signalled"], and the test fails under suite load.

Here the stall is injected, not waited for: the manager's clock is a FakeClock, and the stop thread's first sleep (inside
the stop_grace loop) is held until the engine has finished and the clock then reads "stop_grace has long passed". That is
exactly what a descheduled stop thread sees. The engine was alive in its post-scan stage when stop_grace ended, so the
phase must still be recorded. Interface the builder keeps: `ScanManager._set_stop_phase(slot, phase)` is the single
place every phase is set (record_phases hooks it) and `stop_own` returns the same results; how the phase is made
observable (a phase read from run.json after the first loop, a sample in loop 1, an event) is the builder's choice.
No sleeps, no load. Synthetic data only."""
import signal
import threading

import pytest

from app import manager as manager_module
from scanengine.run import RunState
from test_manager_stop_own import (KINDS, WAIT, FakeClock, GatedStop, Own, alive, in_thread,  # noqa: F401
                                   killpgs, owned, qs, record_phases, runs_root, sent, wait_until)
from test_manager import harness  # noqa: F401  (a fixture the qs fixture needs)


class StallClock(FakeClock):
    """A FakeClock whose first `sleep` made by `thread_id` runs `hook` first: the manager thread not being scheduled."""

    def __init__(self):
        super().__init__()
        self.hook, self.thread_id = None, None

    def sleep(self, seconds):
        if self.hook is not None and threading.get_ident() == self.thread_id:
            hook, self.hook = self.hook, None
            hook()
        super().sleep(seconds)


def stalled_stop(o, monkeypatch, tmp_path, seen):
    """stop_own on an engine holding `analyse` (gate closed); the stop thread is stalled in its stop_grace loop until the
    engine has ended, then the clock reads past stop_grace. Returns (result, phases)."""
    clock = StallClock()
    monkeypatch.setattr(manager_module, "time", clock)
    gate = tmp_path / "post-gate"
    gate.write_text("0")
    run = o.start({"FAKE_POST_STAGE": "analyse:g", "FAKE_POST_GATE": str(gate)})
    seen.clear()

    def stall():
        gate.write_text("1")                                   # the engine finishes its report while the thread is away
        assert wait_until(lambda: run.proc.poll() is not None, WAIT), "the engine never ended"
        clock.advance(o.m.stop_grace + 1.0)                    # and the thread comes back long after stop_grace

    def runner():
        clock.thread_id = threading.get_ident()
        clock.hook = stall
        out.append(o.m.stop_own(run.run_id))
    out: list = []
    t = threading.Thread(target=runner, daemon=True)
    t.start()
    t.join(60)
    assert not t.is_alive(), "stop_own never returned"
    return run, out[0], list(seen)


# --- RED: made green by recording the phase deterministically ----------------------------------------

@KINDS
def test_finishing_report_is_recorded_when_the_stop_thread_is_stalled(kind, qs, runs_root, sent, monkeypatch, tmp_path):
    """RED: the engine was in analyse when stop_grace ended, then finished while the stop thread was stalled."""
    o = Own(qs, kind, stop_grace=0.5)
    seen = record_phases(o.m, monkeypatch)
    run, result, phases = stalled_stop(o, monkeypatch, tmp_path, seen)
    assert result == "stopped"
    assert killpgs(sent) == [], "an engine that finished its report on its own was killed"
    assert phases == ["signalled", "finishing_report"]
    assert RunState.load(run.run_dir).stages["analyse"].reason == "interrupted"
    o.finished()


@KINDS
def test_the_phase_is_set_once_and_after_the_signal(kind, qs, runs_root, sent, monkeypatch, tmp_path):
    """RED: even on the stalled path `signalled` comes first (the SIGINT is already out) and no phase repeats."""
    o = Own(qs, kind, stop_grace=0.5)
    seen = record_phases(o.m, monkeypatch)
    run, result, phases = stalled_stop(o, monkeypatch, tmp_path, seen)
    assert [rec for rec in sent if rec[0] == "send_signal" and rec[2] == signal.SIGINT] == [
        ("send_signal", run.proc.pid, signal.SIGINT)]
    assert phases[0] == "signalled" and phases.count("finishing_report") == 1 and len(phases) == len(set(phases))
    assert "finishing_report" in phases
    o.finished()


# --- GUARD: the real Stop behaviour is unchanged (green now, must stay green) --------------------------

@KINDS
def test_guard_observed_post_scan_wait_keeps_order_and_ends_the_same(kind, qs, runs_root, sent, monkeypatch, tmp_path):
    """GUARD: a stop thread that does see the wait (gated engine, FakeClock): signalled, then finishing_report; the engine
    ends by itself, no kill; the engine's own `interrupted` end is what run.json keeps."""
    o = Own(qs, kind, stop_grace=0.5)
    seen = record_phases(o.m, monkeypatch)
    clock = FakeClock()
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)
    g.saw("wait")
    g.step()
    assert g.end() == "stopped"
    assert seen == ["signalled", "finishing_report"]
    assert killpgs(sent) == []
    assert RunState.load(g.run.run_dir).stages["analyse"].reason == "interrupted"
    o.finished()


@KINDS
def test_guard_post_grace_is_still_honoured(kind, qs, runs_root, sent, monkeypatch, tmp_path):
    """GUARD: an engine that never finishes its report is forced once post_grace has passed, after finishing_report."""
    o = Own(qs, kind, stop_grace=0.5)
    o.m.post_grace = 2
    seen = record_phases(o.m, monkeypatch)
    clock = FakeClock()
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)
    g.saw("wait")
    assert killpgs(sent) == []
    clock.advance(o.m.post_grace + 0.5)
    assert g.end() == "stopped"
    assert ("killpg", g.run.proc.pid, signal.SIGKILL) in sent
    assert seen == ["signalled", "finishing_report"]
    assert RunState.load(g.run.run_dir).stages["analyse"].reason.startswith(manager_module.KILLED_BY_CONSOLE)
    o.finished()


@KINDS
def test_guard_a_prompt_engine_never_shows_finishing_report(kind, qs, runs_root, sent, monkeypatch):
    """GUARD: an engine that stops within stop_grace shows only `signalled` (the phase is not made up)."""
    o = Own(qs, kind, stop_grace=5)
    seen = record_phases(o.m, monkeypatch)
    run = o.start()
    seen.clear()
    assert o.m.stop_own(run.run_id) == "stopped"
    assert seen == ["signalled"]
    assert killpgs(sent) == []
    o.finished()
