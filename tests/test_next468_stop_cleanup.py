"""NEXT 468 (STOP-CLEANUP-3D, Swayam 3 Dec): the /ui Stop clears a dead engine's leftover tool groups.

When `stop_own` finds the engine already dead ("stale"), the console now runs the tested
`_stop_dead_engine` cleanup the old POST /stop reached through `ScanManager.stop`, and says what it
cleared: a group stopped, a group already gone, a group that would not die. The cleanup is the one
tested kill path, unchanged: only the run's own recorded tool-pgids groups, with its existing checks
(a session leader that still resolves to one of the run's own tools). No pin here starts a real scan.

The run folders are the hand-written ones of tests/test_manager.py (`plant_run`, `plant_pgids`), with
/proc and killpg faked at the manager's own seam (`fake_proc`); the one "would not die" pin uses a
real `sleep` this test starts and kills, with `_kill_group` made a recorder so the group survives.
"""
import os
import shutil
import signal
import subprocess

import pytest

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import RunState, StageState
from test_manager import (OTHER_SITE, RUN_ID, RUN_TOOLS, SITE, STARTED, alive, fake_proc,  # noqa: F401
                          plant_pgids, plant_run, runs_root, wait_until)

REAL_KILLPG = os.killpg                     # bound before any patch: the test's own clean-up
SLEEP_TOOLS = {"sleep": {"path": shutil.which("sleep") or "/bin/sleep", "version": None,
                         "privileged": False}}


def running_folder(runs_root, run_id: str = RUN_ID, **kwargs):
    """A run the engine left mid-scan: run.json `running`, one stage started, engine.pid dead."""
    return plant_run(runs_root, run_id, state="running",
                     stages={"discover": StageState(state="running", started=STARTED),
                             "ports": StageState()}, **kwargs)


def test_the_stale_cleanup_kills_only_the_runs_recorded_groups_and_reports(runs_root, fake_proc):
    """The 12 Nov lesson: an engine killed or OOM'd leaves nmap firing at the client network; its run
    still says running over a dead engine. The cleanup kills the groups the run recorded — and only
    the ones that still lead their own session as one of its tools — then marks the run stopped."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4011, 4012)
    with open(run_dir / "tool-pgids", "a") as pgids:
        pgids.write("12x4\n")                          # a torn line: no group to kill, reported (audit 18)
    seen = fake_proc(leaders={4011, 4012},
                     exes={4011: "/usr/bin/nmap", 4012: "/usr/bin/python3"})
    m = ScanManager(runs_root)
    report = m.stop_stale_run(RUN_ID)
    assert seen.killed == [4011]                       # 4012 is a session leader but no scan tool: left alone
    assert report == {"cleared": 1, "already_gone": 1, "left": 0, "junk": 1}
    state = RunState.load(run_dir)
    assert state.state == "stopped" and state.finished
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason.startswith("engine gone, stopped by console")
    assert "'12x4'" in state.stages["discover"].reason
    assert state.stages["ports"].state == "queued"     # only what was under way changes
    assert m.last_stop_failed is None                  # nothing left: no refusal record
    assert not (run_dir / manager_module.STOP_MARKER).exists()
    assert m.stop_stale_run(RUN_ID) is None            # a second click: nothing to clean, no signal
    assert seen.killed == [4011]


def test_a_group_already_gone_is_reported_and_not_claimed_as_stopped(runs_root, fake_proc):
    """Every recorded group was already dead: the run is marked stopped, and the report says nothing
    was left — it never claims a kill it did not make."""
    run_dir = running_folder(runs_root)
    plant_pgids(run_dir, 4021, 4022)
    seen = fake_proc(leaders=set(), exes={})
    report = ScanManager(runs_root).stop_stale_run(RUN_ID)
    assert report == {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0}
    assert seen.killed == []
    assert RunState.load(run_dir).state == "stopped"


def test_a_run_whose_engine_is_alive_is_never_touched(runs_root, fake_proc):
    """Another console's run, or a live engine: _stop_dead_engine's own gate refuses. No group is
    killed, no run.json rewritten, no failed-stop record."""
    run_dir = running_folder(runs_root, pid=os.getpid())
    plant_pgids(run_dir, 4031)
    seen = fake_proc(leaders={4031}, exes={4031: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert m.stop_stale_run(RUN_ID) is None
    assert seen.killed == []
    assert RunState.load(run_dir).state == "running"
    assert m.last_stop_failed is None


def test_an_absent_ended_or_ambiguous_run_is_not_cleaned(runs_root, fake_proc):
    """No run folder, a run that is over, and a run id that names two sites' folders: nothing is
    done (the caller keeps today's stale answer). A run id is resolved by exact folder name only."""
    seen = fake_proc(leaders=set(), exes={})
    m = ScanManager(runs_root)
    assert m.stop_stale_run(RUN_ID) is None                          # no such run folder
    ended = plant_run(runs_root, RUN_ID, state="done")               # this run is over
    (ended / "tool-pgids").write_text("4041\n")
    assert m.stop_stale_run(RUN_ID) is None
    shutil.rmtree(ended)
    running_folder(runs_root)                                        # the same id under two sites:
    running_folder(runs_root, site=OTHER_SITE)                       # a name is not proof of one run
    assert m.stop_stale_run(RUN_ID) is None
    assert seen.killed == []


def test_a_fifo_run_json_never_blocks_the_stale_cleanup(runs_root):
    """NEXT 187 b S1's hazard on the new path: the cleanup would open run.json. A FIFO there must never block the
    request; it is no regular run.json, so there is nothing to clean (None), at once."""
    import os
    import threading

    run_dir = running_folder(runs_root)
    (run_dir / "run.json").unlink()
    os.mkfifo(run_dir / "run.json")
    out: list = []
    t = threading.Thread(target=lambda: out.append(ScanManager(runs_root).stop_stale_run(RUN_ID)), daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive(), "stop_stale_run blocked on a FIFO run.json"
    assert out == [None]


def test_a_failed_stops_already_marked_run_is_left_to_the_tested_function(runs_root, fake_proc):
    """REUSE-AS-IS: _stop_dead_engine cleans only a run.json that still says `running`. A failed stop
    has already marked its run stopped (its tool may live on and keeps TOOL_LEFT_RUNNING); this item
    does not widen that gate, so the cleanup refuses and the caller keeps the stale answer."""
    run_dir = plant_run(runs_root, RUN_ID, state="stopped",
                        stages={"discover": StageState(state="stopped", started=STARTED)})
    plant_pgids(run_dir, 4051)
    seen = fake_proc(leaders={4051}, exes={4051: "/usr/bin/nmap"})
    assert ScanManager(runs_root).stop_stale_run(RUN_ID) is None
    assert seen.killed == []
    assert RunState.load(run_dir).state == "stopped"


def test_a_group_that_will_not_die_is_reported_and_refuses_the_next_start(runs_root, monkeypatch):
    """A group the kill cannot stop (stuck, or still starting) is named in the report, the run is
    marked stopped, and the existing failed-stop record + marker refuse the next start with
    TOOL_LEFT_RUNNING until that group is gone; once it is, the record clears itself."""
    sleeper = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        run_dir = running_folder(runs_root, tools=SLEEP_TOOLS)
        plant_pgids(run_dir, sleeper.pid)
        killed = []
        monkeypatch.setattr(manager_module, "_kill_group", killed.append)   # the group survives
        m = ScanManager(runs_root)
        report = m.stop_stale_run(RUN_ID)
        assert killed == [sleeper.pid]                 # the tested kill path was run, and only on this group
        assert report == {"cleared": 0, "already_gone": 0, "left": 1, "junk": 0}
        assert m.last_stop_failed == {"site": SITE, "run_id": RUN_ID, "kind": None, "launched": True}
        assert (run_dir / manager_module.STOP_MARKER).is_file()
        phase = m.quickstart_phase()
        assert phase["stop_failed"] is True and phase["stop_note"] == manager_module.TOOL_LEFT_RUNNING
        with m._lock:
            with pytest.raises(manager_module.ToolLeftRunning):
                m._refuse_start_locked()               # a start is refused while the group lives
        REAL_KILLPG(sleeper.pid, signal.SIGKILL)       # the operator stops it by hand
        sleeper.wait(timeout=30)
        assert wait_until(lambda: not alive(sleeper.pid), 5)
        assert m.quickstart_phase()["stop_failed"] is False   # the read clears the record and marker
        assert m.last_stop_failed is None
        assert not (run_dir / manager_module.STOP_MARKER).exists()
        with m._lock:
            m._refuse_start_locked()                   # a start is accepted now: nothing raises
    finally:
        if sleeper.poll() is None:
            REAL_KILLPG(sleeper.pid, signal.SIGKILL)
            sleeper.wait(timeout=30)


def test_the_cleanup_never_reads_another_runs_folder(runs_root, fake_proc):
    """Only the folder named by the clicked run id is touched: another folder's live group (also an
    nmap, also a session leader) survives, whatever its run id or site."""
    other = running_folder(runs_root, "20261101_090000", site=OTHER_SITE, tools=RUN_TOOLS)
    plant_pgids(other, 4062)
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4061)
    seen = fake_proc(leaders={4061, 4062},
                     exes={4061: "/usr/bin/nmap", 4062: "/usr/bin/nmap"})
    assert ScanManager(runs_root).stop_stale_run(RUN_ID) is not None
    assert seen.killed == [4061]
    assert RunState.load(other).state == "running"


# -- 468-BLOCK-3D (Swayam, 3 Dec): a start is refused while a dead engine's recorded groups are alive -----------

def test_a_start_is_refused_while_a_dead_engines_recorded_group_is_alive(runs_root, fake_proc):
    """The same read _stop_dead_engine kills by: the run's own tool-pgids, each leader checked as one of
    the run's own tools. A live recorded group refuses any start; the refusal names the earlier scan and
    the Stop that clears it, and the state route's stop_needed names that same run."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4071)
    seen = fake_proc(leaders={4071}, exes={4071: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    with m._lock:
        with pytest.raises(manager_module.ToolLeftRunning) as refused:
            m._refuse_start_locked()
    assert str(refused.value) == manager_module.DEAD_RUN_LEFT_RUNNING
    assert (refused.value.site, refused.value.run_id) == (SITE, RUN_ID)
    assert "stop the earlier scan" in str(refused.value) and "clear its leftover tools" in str(refused.value)
    assert m.stop_needed() == {"site": SITE, "run_id": RUN_ID}
    seen.leaders.discard(4071)                          # the operator kills the group by hand: the offer drops
    assert m.stop_needed() is None


def test_the_stop_clears_the_block_and_then_a_start_is_allowed(runs_root, fake_proc):
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4081)
    seen = fake_proc(leaders={4081}, exes={4081: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    with m._lock:
        with pytest.raises(manager_module.ToolLeftRunning):
            m._refuse_start_locked()
    assert m.stop_needed() == {"site": SITE, "run_id": RUN_ID}
    report = m.stop_stale_run(RUN_ID)
    assert report == {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0}
    assert seen.killed == [4081]
    assert m.stop_needed() is None                      # the run is stopped: no Stop offered
    with m._lock:
        m._refuse_start_locked()                       # nothing raises: a start is accepted


def test_a_dead_run_with_every_group_gone_does_not_block_a_start(runs_root, fake_proc):
    """No recorded group, and every recorded group already gone: nothing blocks. The console refuses on
    a live group only, never on the run's folder alone."""
    fake_proc(leaders=set(), exes={})
    bare = plant_run(runs_root, "20261101_080000", state="running",
                     stages={"discover": StageState(state="running", started=STARTED)})
    assert (bare / "tool-pgids").exists() is False
    gone = running_folder(runs_root, "20261101_070000", tools=RUN_TOOLS)
    plant_pgids(gone, 4091)                            # recorded, but no process leads it now
    m = ScanManager(runs_root)
    assert m._dead_run_left_locked() is None
    with m._lock:
        m._refuse_start_locked()


def test_a_live_engine_is_not_the_dead_run_case(runs_root, fake_proc):
    """A run whose engine.pid is alive is not blocked by 468-BLOCK-3D (its start refusal, if any, is the
    live-run one, unchanged); no group of it is read as a leftover."""
    run_dir = running_folder(runs_root, pid=os.getpid())
    plant_pgids(run_dir, 4101)
    fake_proc(leaders={4101}, exes={4101: "/usr/bin/nmap"})
    assert ScanManager(runs_root)._dead_run_left_locked() is None


@pytest.mark.parametrize("breaking", ["no-mapping", "pgids-unreadable", "pgids-junk"])
def test_a_dead_runs_unreadable_tool_record_refuses_the_start(breaking, runs_root, fake_proc):
    """Cautious (PEN: CHOICE): when the record cannot be read, a start is refused with the existing
    cannot-be-checked words, never allowed on a guess. run.json's tools not a mapping, tool-pgids
    unreadable, and a line that names no group are the three the failed-stop check already refuses on."""
    import json

    run_dir = running_folder(runs_root)
    plant_pgids(run_dir, 4111)
    if breaking == "no-mapping":
        doc = json.loads((run_dir / "run.json").read_text())
        doc["tools"] = ["x"]
        (run_dir / "run.json").write_text(json.dumps(doc))
    elif breaking == "pgids-unreadable":
        (run_dir / "tool-pgids").unlink()
        (run_dir / "tool-pgids").mkdir()
    else:
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write("12x4\n")
    fake_proc(leaders={4111}, exes={4111: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    with m._lock:
        with pytest.raises(manager_module.ToolLeftRunning) as refused:
            m._refuse_start_locked()
    assert str(refused.value) == manager_module.TOOLS_UNCHECKED
    assert (refused.value.site, refused.value.run_id) == (SITE, RUN_ID)
    assert m.stop_needed() is None                     # cannot be checked: no Stop promised (by hand)
    if (run_dir / "tool-pgids").is_dir():              # teardown reads it as a file
        (run_dir / "tool-pgids").rmdir()
