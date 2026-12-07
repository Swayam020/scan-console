"""P2 Task 5: Stop and progress end to end (spec §8 E2E), and the render kit's stop knobs. The run page and its /status
went with the old pages (NEXT 458a): Stop's source is now read where /ui reads it (the state route's stop fields, P2b
item 5) and progress where /ui reads it (the state route and the run's feed). The app as `create_app` builds it, over the fake engines of both kinds (tests/fake_engine.py,
tests/fake_quickstart.py), through tests/test_p2_stop_end_to_end.py's `Rig`; signals are counted at
the sender, one layer (tests/test_manager_stop_own.py's `sent`). Synthetic data only (RFC 5737), no
network, no real scan."""
import json
import signal
from contextlib import contextmanager
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app import manager as manager_module
from app.feedview import AREA_STAGE, NOT_CHECKED
from test_manager import runs_root, wait_until  # noqa: F401
from test_manager_stop_own import FakeClock, in_thread, sent, sigints  # noqa: F401
from test_p2_stop_end_to_end import WAIT, rig_of, run_state, stop_click  # noqa: F401

KINDS = ("classic", "quickstart")
STOP_FIELDS = {"kind", "stoppable", "stopping", "stop_failed", "stop_phase"}


def own_of(rig) -> dict:
    """The state route's stop fields: what /ui's Stop reads (uistop.js)."""
    state = rig.state()
    return {k: state[k] for k in STOP_FIELDS}


@contextmanager
def frozen_stop_clock():
    """The manager's own clock (tests/test_manager_stop_own.py's FakeClock, NEXT 375) frozen for the
    stop window only, `patch.object` restoring the real one on every path: a stop's stop_grace and
    post_grace never run out on the wall clock, so the one stop sequence ends when the child itself
    exits - the event - never in a SIGKILL because a loaded machine did not schedule the fake inside
    stop_grace (the 5 Dec suite: killpg SIGKILL of the engine, then state idle, the wait for the
    held answer timed out).
    Two other reads of app.manager.time during the window are harmless: `_slot_flock`'s retry
    deadline (the stop never holds that lock - a start, a prune and the watcher itself take it), and
    the watcher's `_sweep_died_alone` -> `_tools_gone` deadline (manager.py:1142,1173,1688-1692)
    once the child exits. The answered fake saves `stopped` before it exits
    (fake_quickstart.py:513), so the sweep returns at its state check; and a deadline set under the
    freeze is past the moment the clock is restored, so neither read can wait on the freeze."""
    with patch.object(manager_module, "time", FakeClock()):
        yield


def stop_from_the_console(kind, rig_of, sent, *, knobs=None, phase=None):  # noqa: F811
    """Start a run of `kind`, read Stop's source the way /ui does (the state route's stop fields), and POST the stop with
    the run id the state route names. `knobs` go to the fake's start. `phase` is where the console must end: `answered`
    (a quickstart whose child printed its honest `ran` on the SIGINT) or `idle` (a quickstart that printed nothing; a
    classic run idles either way). Every click runs in a thread joined on WAIT, so a stop that never returns fails closed
    with the state it was in, never hanging the suite (NEXT 563). Only `answered` freezes the manager's clock
    (frozen_stop_clock): it ends on the child's own exit; `no-answer` is the console's own forced stop, on the real clock,
    and its click pins the SIGKILL that is its only end."""
    rig = rig_of(kind)
    run = rig.start(knobs)
    own = own_of(rig)
    assert set(own) == STOP_FIELDS
    assert own["kind"] == kind and own["stoppable"] is True
    assert own["stopping"] is False and own["stop_failed"] is False
    assert (rig.state()["site"], rig.state()["run_id"]) == (run.site, run.run_id)
    # every click posts the id the state route named
    if phase == "answered":
        with frozen_stop_clock():
            t, out = in_thread(lambda: rig.post(action="stop", run=run.run_id))
            t.join(WAIT)
    else:
        t, out = in_thread(lambda: rig.post(action="stop", run=run.run_id))
        t.join(WAIT)
    assert not t.is_alive(), f"the stop never came back: state {rig.state()}"
    assert out, f"the stop raised, no reply: {out.error!r}; state {rig.state()}"
    r = out[0]
    assert r.status_code == 202, r.text
    assert r.json() == {"stopped": run.run_id, "status": "stopped"}
    assert len(sigints(sent)) == 1
    if phase == "idle":                    # FAKE_IGNORE_SIGINT: the console's SIGKILL is the only end
        assert ("killpg", rig.qs.procs[-1].pid, signal.SIGKILL) in sent
    assert run_state(run.run_dir) == "stopped"
    # the P1 feed of that run: every area whose step did not finish reads "not checked in this scan"
    feed = rig.client.get(f"/api/runs/{run.site}/{run.run_id}/feed")
    assert feed.status_code == 200, feed.text
    stages = json.loads((run.run_dir / "run.json").read_text())["stages"]
    unfinished = [area for area, stage in AREA_STAGE.items()
                  if stages.get(stage, {}).get("state") != "done"]
    assert unfinished, stages
    coverage = feed.json()["coverage"]
    assert {area: coverage[area]["word"] for area in unfinished} == dict.fromkeys(unfinished, NOT_CHECKED)
    # the console holds no live run again and no stop flag is set. A console whose stop was
    # confirmed holds the child's own answer (`answered`, `ran`: spec S10, R4); one whose call
    # printed nothing ends idle, not answered: no "stopped before answering" screen. A classic
    # run idles either way.
    if phase == "answered":
        assert wait_until(lambda: rig.state()["phase"] == "answered", WAIT), rig.state()
        after = rig.state()
        assert after["answer"]["status"] == "ran" and after["run"]["state"] == "stopped"
    else:
        assert wait_until(lambda: rig.state()["phase"] == "idle", WAIT), rig.state()
        assert rig.state()["here"] is False
        assert rig.state()["answer"] is None                 # ends idle, not answered with nothing
    after = rig.state()
    assert after["kind"] is None and after["stop_phase"] is None
    assert {k: after[k] for k in ("stoppable", "stopping", "stop_failed")} == dict.fromkeys(
        ("stoppable", "stopping", "stop_failed"), False)
    assert own_of(rig)["kind"] is None                       # a finished run has no Stop


def test_stop_a_classic_run_from_the_console(rig_of, sent):  # noqa: F811
    stop_from_the_console("classic", rig_of, sent)


@pytest.mark.parametrize("knobs, phase", [
    ({}, "answered"),                                    # the child prints its honest `ran` on the SIGINT
    ({"FAKE_IGNORE_SIGINT": "1"}, "idle"),               # it prints nothing: the console's forced stop
], ids=["answer-held", "no-answer"])
def test_stop_a_quickstart_run_from_the_console(knobs, phase, rig_of, sent):  # noqa: F811
    """A quickstart run stopped from the console (/ui's Stop reading the state route), at both ends
    spec S10 allows, each proved deterministically: the child's own answer to the SIGINT is held
    (`answered`, `ran`, the run `stopped`; S10, R4), or the call printed nothing and the console
    ends idle, not answered - the stop recorded in run.json either way. `answer-held` freezes the
    manager's clock for the stop (NEXT 563), so stop_grace never force-kills a child the loaded
    machine did not schedule inside it; `no-answer` is the forced stop itself: FAKE_IGNORE_SIGINT
    makes the fake ignore the SIGINT, so only the console's own SIGKILL after stop_grace ends it,
    independent of load (asserted at the sender)."""
    stop_from_the_console("quickstart", rig_of, sent, knobs=knobs, phase=phase)


@pytest.mark.parametrize("kind", KINDS)
def test_progress_on_the_state_route(kind, rig_of, sent, monkeypatch):  # noqa: F811
    """A fake whose running step carries `estimate_s` 100 (FAKE_ESTIMATE_S): the state route's run
    and the run's feed (what /ui's Live reads) give the step's plain name and its percent, rising with the clock,
    capped at 95, then `step_over`. The clock is progress's own, stepped from the stage's start."""
    import app.scanprogress as scanprogress
    rig = rig_of(kind)
    run = rig.start({"FAKE_ESTIMATE_S": "100"})
    stages = json.loads((run.run_dir / "run.json").read_text())["stages"]
    name, stage = next((n, s) for n, s in stages.items() if s["state"] == "running")
    assert stage["counts"]["estimate_s"] == 100
    began = datetime.fromisoformat(stage["started"]).timestamp()
    clock = [began]
    monkeypatch.setattr(scanprogress, "time", SimpleNamespace(time=lambda: clock[0]))
    seen = []
    for elapsed in (10, 40, 99, 100, 500):
        clock[0] = began + elapsed
        card = rig.state()["run"]
        feed = rig.client.get(f"/api/runs/{run.site}/{run.run_id}/feed").json()["progress"]
        assert {k: feed[k] for k in ("step_name", "step_pct", "step_over")} == {k: card[k] for k in ("step_name", "step_pct", "step_over")}
        seen.append((card["step_pct"], card["step_over"]))
    from app.feedview import STAGE_CATALOG
    assert card["step_name"] == STAGE_CATALOG[name]["plain"]
    assert seen == [(10, False), (40, False), (95, False), (95, True), (95, True)]
    clock[0] = began + 20                                      # a clock that steps back lowers nothing
    assert (rig.state()["run"]["step_pct"], rig.state()["run"]["step_over"]) == (95, True)


def test_progress_is_null_for_a_step_with_no_estimate(rig_of, sent):  # noqa: F811
    rig = rig_of("classic")
    rig.start()
    card = rig.state()["run"]
    assert card["step_pct"] is None and card["step_over"] is False
    assert card["step_name"]                                   # the plain word is still shown


# --- the render kit's stop knobs (Task 5: the renders of every stop state run on the kit) ---------

def kit_knobs(*argv) -> dict:
    import render_kit
    return render_kit._knobs(render_kit._parser().parse_args(list(argv)))


def test_the_kit_maps_its_stop_and_progress_flags_to_the_fakes_knobs():
    assert kit_knobs("--ignore-sigint") == {"FAKE_IGNORE_SIGINT": "1"}
    assert kit_knobs("--late-handler", "3") == {"FAKE_LATE_HANDLER": "3"}
    assert kit_knobs("--post-stage", "20") == {"FAKE_POST_STAGE": "vulns:20,between:1,analyse:20"}
    assert kit_knobs("--post-stage", "vulns:5,analyse:2") == {"FAKE_POST_STAGE": "vulns:5,analyse:2"}
    assert kit_knobs("--estimate", "90") == {"FAKE_ESTIMATE_S": "90"}
    assert kit_knobs() == {}
    assert "--stop-fails" in render_kit_help()


def render_kit_help() -> str:
    import render_kit
    return render_kit._parser().format_help()


@pytest.mark.parametrize("bad", [("--late-handler", "-1"), ("--late-handler", "inf"), ("--post-stage", "x"),
                                 ("--estimate", "0"), ("--estimate", "nan"), ("--post-stage", "vulns:"),
                                 ("--post-stage", ":5")])
def test_the_kit_refuses_a_knob_value_the_fakes_cannot_read(bad):
    import render_kit
    with pytest.raises(SystemExit):
        render_kit._knobs(render_kit._parser().parse_args(list(bad)))


@pytest.mark.parametrize("kind", KINDS)
def test_the_kit_stop_fails_gives_not_stopped_and_stop_failed(kind, rig_of, sent):  # noqa: F811
    """`--stop-fails`: at the stop the kit swaps the slot's child for tests/test_manager_stop_own.py's
    StubProc (stuck) over a `sleep` the kit started, so the stop cannot confirm: 409 `not_stopped`
    and `own.stop_failed`, the states the renders need. The fake engine itself is never signalled
    by the stub (the stub records and drops); the kit reaps it."""
    import render_kit
    rig = rig_of(kind)
    rig.manager.stop_grace = 0.2
    held = render_kit.install_stop_fails(rig.manager)
    try:
        run = rig.start()
        engine = rig.manager._active["proc"]
        r = stop_click(rig, run.run_id)
        assert r.status_code == 409 and r.json()["error"] == "not_stopped", r.text
        own = own_of(rig)
        assert own["kind"] == kind and own["stop_failed"] is True and own["stoppable"] is False
        assert held.engines == [engine]                       # the real child, kept for the kit to reap
        assert engine.poll() is None                          # the stub's SIGINT never reached it
        assert all(pid != engine.pid for _, pid, _ in sigints(sent))
    finally:
        held.close()
    assert engine.poll() is not None
