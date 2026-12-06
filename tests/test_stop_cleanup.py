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
import sys
import threading
import time

import pytest

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import RunState, StageState
from test_manager import (OTHER_SITE, RUN_ID, RUN_TOOLS, SITE, STARTED, alive, fake_proc,  # noqa: F401
                          plant_pgids, plant_run, runs_root, wait_until)

REAL_KILLPG = os.killpg                     # bound before any patch: the test's own clean-up
# m3 (r1): the one engine identity check (_is_engine, as _outside_run reads it): a live pid whose argv is the engine CLI's
ENGINE_ARGV = [sys.executable, "-m", "scanengine.cli", "run", "--site", "lab"]
SLEEP_TOOLS = {"sleep": {"path": shutil.which("sleep") or "/bin/sleep", "version": None,
                         "privileged": False}}


def running_folder(runs_root, run_id: str = RUN_ID, **kwargs):
    """A run the engine left mid-scan: run.json `running`, one stage started, engine.pid dead."""
    return plant_run(runs_root, run_id, state="running",
                     stages={"discover": StageState(state="running", started=STARTED),
                             "ports": StageState()}, **kwargs)


def stale_stop(m, run_id: str = RUN_ID, site: str = SITE):
    """A Stop exactly as the /ui sends it (round 2, nit 5): the refused start's offer armed, and the offer's own
    site sent. Without that site `stop_stale_run` cleans nothing, so every caller here names it."""
    m._stop_needed = {"site": site, "run_id": run_id}
    return m.stop_stale_run(run_id, site=site)


LIVE_PID = 9999                     # stands for a live process of the box, never one this suite shares


def live_foreign_pid(monkeypatch, pid: int = LIVE_PID) -> int:
    """`_pid_alive` says this one pid is alive (round 2, nit 4: never 1, this console's own pid or its parent's — those
    read "cannot tell"), so FakeProc's argv for it decides the identity, as for a live pid on the box."""
    real = manager_module._pid_alive
    monkeypatch.setattr(manager_module, "_pid_alive", lambda p: p == pid or real(p))
    return pid


def test_the_stale_cleanup_kills_only_the_runs_recorded_groups_and_reports(runs_root, fake_proc):
    """The 12 Nov lesson: an engine killed or OOM'd leaves nmap firing at the client network; its run
    still says running over a dead engine. The cleanup kills the groups the run recorded — and only
    the ones that still lead their own session as one of its tools — then marks the run stopped."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4011, 4012)
    seen = fake_proc(leaders={4011, 4012},
                     exes={4011: "/usr/bin/nmap", 4012: "/usr/bin/python3"})
    m = ScanManager(runs_root)
    report = stale_stop(m)
    assert seen.killed == [4011]                       # 4012 is a session leader but no scan tool: left alone
    assert report == {"cleared": 1, "already_gone": 1, "left": 0, "junk": 0, "unchecked": False}
    state = RunState.load(run_dir)
    assert state.state == "stopped" and state.finished
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "engine gone, stopped by console"
    assert state.stages["ports"].state == "queued"     # only what was under way changes
    assert m.last_stop_failed is None                  # nothing left: no refusal record
    assert not (run_dir / manager_module.STOP_MARKER).exists()
    assert stale_stop(m) is None                       # a second click: nothing to clean, no signal
    assert seen.killed == [4011]


def test_a_group_already_gone_is_reported_and_not_claimed_as_stopped(runs_root, fake_proc):
    """Every recorded group was already dead: the run is marked stopped, and the report says nothing
    was left — it never claims a kill it did not make. (r1: the run records its tools, so its groups can be checked; a
    record with no tool to check a group by is unchecked, m2, pinned below.)"""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4021, 4022)
    seen = fake_proc(leaders=set(), exes={})
    report = stale_stop(ScanManager(runs_root))
    assert report == {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0, "unchecked": False}
    assert seen.killed == []
    assert RunState.load(run_dir).state == "stopped"


def test_a_run_whose_engine_is_alive_is_never_touched(runs_root, fake_proc, monkeypatch):
    """Another console's run, or a live engine: _stop_dead_engine's own gate refuses. No group is
    killed, no run.json rewritten, no failed-stop record."""
    pid = live_foreign_pid(monkeypatch)
    run_dir = running_folder(runs_root, pid=pid)
    plant_pgids(run_dir, 4031)
    seen = fake_proc(leaders={4031}, exes={4031: "/usr/bin/nmap"}, argvs={pid: ENGINE_ARGV})
    m = ScanManager(runs_root)
    assert stale_stop(m) is None
    assert seen.killed == []
    assert RunState.load(run_dir).state == "running"
    assert m.last_stop_failed is None


def test_an_absent_ended_or_ambiguous_run_is_not_cleaned(runs_root, fake_proc):
    """No run folder, a run that is over, and a run id two sites' folders share with no offer naming either:
    nothing is done (the caller keeps today's stale answer). A run is resolved only by the exact (site, run id)
    its offer names (round 2, nit 5: never by a folder name alone)."""
    seen = fake_proc(leaders=set(), exes={})
    m = ScanManager(runs_root)
    assert stale_stop(m) is None                                     # no such run folder
    ended = plant_run(runs_root, RUN_ID, state="done")               # this run is over
    (ended / "tool-pgids").write_text("4041\n")
    assert stale_stop(m) is None
    shutil.rmtree(ended)
    running_folder(runs_root)                                        # the same id under two sites:
    running_folder(runs_root, site=OTHER_SITE)                       # a name is not proof of one run
    m._stop_needed = None                                            # the earlier stale_stop's offer is spent
    assert m.stop_stale_run(RUN_ID) is None                          # no site sent: no cleanup (nit 5)
    assert m.stop_stale_run(RUN_ID, site=SITE) is None               # a site but no offer: never guessed
    assert seen.killed == []


def test_a_fifo_run_json_never_blocks_the_stale_cleanup(runs_root):
    """NEXT 187 b S1's hazard on the new path: the cleanup would open run.json. A FIFO there must never block the
    request; it is no regular run.json, so there is nothing to clean (None), at once."""
    import os
    import threading

    run_dir = running_folder(runs_root)
    (run_dir / "run.json").unlink()
    os.mkfifo(run_dir / "run.json")
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    out: list = []
    t = threading.Thread(target=lambda: out.append(m.stop_stale_run(RUN_ID, site=SITE)), daemon=True)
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
    assert stale_stop(ScanManager(runs_root)) is None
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
        report = stale_stop(m)
        assert killed == [sleeper.pid]                 # the tested kill path was run, and only on this group
        assert report == {"cleared": 0, "already_gone": 0, "left": 1, "junk": 0, "unchecked": False}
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
    assert stale_stop(ScanManager(runs_root)) is not None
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
    report = stale_stop(m)
    assert report == {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}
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


def test_a_live_engine_is_not_the_dead_run_case(runs_root, fake_proc, monkeypatch):
    """A run whose engine.pid is alive is not blocked by 468-BLOCK-3D (its start refusal, if any, is the
    live-run one, unchanged); no group of it is read as a leftover."""
    pid = live_foreign_pid(monkeypatch)
    run_dir = running_folder(runs_root, pid=pid)
    plant_pgids(run_dir, 4101)
    fake_proc(leaders={4101}, exes={4101: "/usr/bin/nmap"}, argvs={pid: ENGINE_ARGV})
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
    assert str(refused.value) == manager_module.DEAD_RUN_UNCHECKED
    assert (refused.value.site, refused.value.run_id) == (SITE, RUN_ID)
    assert m._stop_needed is None                      # m1 (M12): never armed, not only masked by stop_needed's re-check
    assert m.stop_needed() is None                     # cannot be checked: no Stop promised (by hand)
    if (run_dir / "tool-pgids").is_dir():              # teardown reads it as a file
        (run_dir / "tool-pgids").rmdir()


# -- r1 (safety review r0 a11a7afb, pen rulings 3 Dec): every refusal path pinned on its own ------------------------

FAST = 5.0                                              # s: a check that blocks on a FIFO never answers inside this


def _in_time(fn):
    """fn() on a daemon thread, joined for FAST s: (finished, its answer or the exception it raised)."""
    out: list = []

    def run():
        try:
            out.append(("ok", fn()))
        except BaseException as exc:                   # noqa: BLE001 — handed back to the test
            out.append(("raised", exc))
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(FAST)
    return (not t.is_alive()), (out[0] if out else None)


def _refusal(m):
    """The start check under the lock, as both start paths call it: the refusal's (class, note, site, run) or None."""
    with m._lock:
        try:
            m._refuse_start_locked()
        except manager_module.RunInProgress as exc:
            return type(exc).__name__, str(exc), exc.site, exc.run_id
    return None


def _release_fifo(path):
    """Unblock any reader of a FIFO a failing build left blocked (so the test process can end)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return
    try:
        os.write(fd, b"1\n")
    finally:
        os.close(fd)


def _engine_pid_kind(run_dir, kind):
    """engine.pid made a FIFO, a link to /dev/zero (an endless read), or a link to a real pid file (never followed)."""
    pid = run_dir / "engine.pid"
    pid.unlink()
    if kind == "fifo":
        os.mkfifo(pid)
    elif kind == "zero":
        pid.symlink_to("/dev/zero")
    else:
        (run_dir / "real.pid").write_text(f"{os.getpid()}\n")
        pid.symlink_to(run_dir / "real.pid")
    return pid


@pytest.mark.parametrize("kind", ["fifo", "zero", "link"])
def test_mf1_an_unreadable_engine_pid_never_blocks_the_start_check_and_refuses_with_no_stop(kind, runs_root, fake_proc):
    """MF1 (SAFETY NEXT 187 b S1 on the new path): engine.pid is read the S1 way (`_read_pid`: no FIFO block, no link
    followed, a size cap), under the start lock. One that is there but cannot be read means the engine cannot be checked:
    with a recorded group alive the start is refused with the cannot-be-read words, and no Stop is offered (cautious)."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4201)
    fake_proc(leaders={4201}, exes={4201: "/usr/bin/nmap"}, argvs={os.getpid(): ENGINE_ARGV})
    pid = _engine_pid_kind(run_dir, kind)
    m = ScanManager(runs_root)
    try:
        done, got = _in_time(lambda: _refusal(m))
        assert done, "the start check blocked on engine.pid"
        assert got[0] == "ok" and got[1] == ("ToolLeftRunning", manager_module.DEAD_RUN_UNCHECKED, SITE, RUN_ID), got
        assert m._stop_needed is None
        done, got = _in_time(m.stop_needed)
        assert done and got == ("ok", None)
        done, got = _in_time(m.quickstart_phase)
        assert done and got[0] == "ok"
    finally:
        if kind == "fifo":
            _release_fifo(pid)


@pytest.mark.parametrize("kind", ["fifo", "zero", "link"])
def test_mf1_an_unreadable_engine_pid_never_blocks_the_stale_cleanup_and_kills_nothing(kind, runs_root, fake_proc):
    """MF1 on stop_stale_run (it reached `_stop_dead_engine`'s plain engine.pid read): it answers at once, kills nothing,
    rewrites nothing and keeps the refusal (an engine that cannot be checked is never taken for a dead one here)."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4211)
    seen = fake_proc(leaders={4211}, exes={4211: "/usr/bin/nmap"}, argvs={os.getpid(): ENGINE_ARGV})
    pid = _engine_pid_kind(run_dir, kind)
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    try:
        done, got = _in_time(lambda: m.stop_stale_run(RUN_ID, site=SITE))
        assert done, "stop_stale_run blocked on engine.pid"
        assert got == ("ok", {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True}), got
        assert seen.killed == []
        assert RunState.load(run_dir).state == "running"
        assert m._stop_running is None and m.last_stop_failed is None
        assert _refusal(m)[1] == manager_module.DEAD_RUN_UNCHECKED       # the block stays
    finally:
        if kind == "fifo":
            _release_fifo(pid)


@pytest.mark.parametrize("kind", ["fifo", "zero", "link"])
def test_mf1_the_dead_engine_stop_itself_never_takes_an_unreadable_engine_pid_for_a_dead_engine(kind, runs_root, fake_proc):
    """MF1, every occurrence: `_stop_dead_engine` (also reached by the direct `stop()` for a run this console is not
    running) answers at once, refuses (False) and kills nothing when engine.pid is there but cannot be read."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4215)
    seen = fake_proc(leaders={4215}, exes={4215: "/usr/bin/nmap"}, argvs={os.getpid(): ENGINE_ARGV})
    pid = _engine_pid_kind(run_dir, kind)
    m = ScanManager(runs_root)
    try:
        for call in (lambda: m._stop_dead_engine(SITE, RUN_ID), lambda: m.stop(SITE, RUN_ID)):
            done, got = _in_time(call)
            assert done, "the dead-engine stop blocked on engine.pid"
            assert got == ("ok", False), got
        assert seen.killed == []
        assert RunState.load(run_dir).state == "running"
    finally:
        if kind == "fifo":
            _release_fifo(pid)


def test_round3_a_site_folder_that_is_a_symlink_is_never_stopped_through(tmp_path, runs_root, fake_proc):
    """Round 3 nit 1 (probe R7b): `_stop_dead_engine` lstat's the run's site folder too, as it lstat's the run folder:
    a site folder swapped for a symlink is refused, so no group is killed and no stop is written through the link."""
    real_root = tmp_path / "real-runs"
    plant_run(real_root, RUN_ID, state="running", tools=RUN_TOOLS)      # a dead engine, behind the link
    site_dir = runs_root / SITE
    site_dir.rmdir()
    site_dir.symlink_to(real_root / SITE, target_is_directory=True)
    run_dir = site_dir / RUN_ID
    seen = fake_proc(leaders=set())
    m = ScanManager(runs_root)
    assert m._stop_dead_engine(SITE, RUN_ID) is False
    assert m.stop(SITE, RUN_ID) is False
    assert seen.killed == []
    assert RunState.load(run_dir).state == "running"                   # nothing written through the link


@pytest.mark.parametrize("line", ["12a"])
def test_mf1_an_engine_pid_that_names_no_pid_is_a_dead_engine_and_its_stop_is_offered(line, runs_root, fake_proc):
    """A regular engine.pid whose line names no pid at all (a torn line) is readable: no engine lives (the rule
    `_pid_alive` and the direct dead-engine stop always had). 0 and -1 are junk, "cannot tell" (round 3 nit 3), pinned by
    `test_round2_nit4_a_junk_engine_pid_is_cannot_tell_never_a_dead_engine` instead. With a recorded group alive the
    refusal offers the Stop, and the Stop cleans."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4217)
    seen = fake_proc(leaders={4217}, exes={4217: "/usr/bin/nmap"})
    (run_dir / "engine.pid").write_text(f"{line}\n")
    m = ScanManager(runs_root)
    assert manager_module.ScanManager._engine_pid_state(run_dir)[1] is False   # nit 6: the real path, not a helper
    assert _refusal(m) == ("ToolLeftRunning", manager_module.DEAD_RUN_LEFT_RUNNING, SITE, RUN_ID)
    assert m.stop_needed() == {"site": SITE, "run_id": RUN_ID}
    assert stale_stop(m) == {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}
    assert seen.killed == [4217]


def test_mf1_an_unreadable_engine_pid_with_no_live_group_refuses_no_start(runs_root, fake_proc):
    """Nothing recorded is alive: an engine.pid that cannot be read refuses no start (as `_outside_run` reads it), and
    answers at once."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4221)                          # recorded, no process leads it now
    fake_proc(leaders=set(), exes={})
    pid = _engine_pid_kind(run_dir, "fifo")
    try:
        done, got = _in_time(lambda: _refusal(ScanManager(runs_root)))
        assert done and got == ("ok", None)
    finally:
        _release_fifo(pid)


@pytest.mark.parametrize("kind", ["fifo", "zero"])
def test_m5_m4_a_fifo_or_endless_run_json_never_blocks_the_start_check(kind, runs_root, fake_proc):
    """m5 (mutant M4): the start path's lstat guard on run.json. A FIFO or a link to /dev/zero there is never opened under
    the start lock: the check answers at once (nothing in it is a run that can be read)."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4231)
    fake_proc(leaders={4231}, exes={4231: "/usr/bin/nmap"})
    (run_dir / "run.json").unlink()
    if kind == "fifo":
        os.mkfifo(run_dir / "run.json")
    else:
        (run_dir / "run.json").symlink_to("/dev/zero")
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    try:
        done, got = _in_time(m._dead_run_left_locked)
        assert done, "the dead-run walk opened run.json"
        assert got == ("ok", None)
        done, got = _in_time(lambda: m.stop_stale_run(RUN_ID, site=SITE))
        assert done and got == ("ok", None)
        for call in (lambda: m._stop_dead_engine(SITE, RUN_ID), lambda: m.stop(SITE, RUN_ID)):   # its own guard too
            done, got = _in_time(call)
            assert done and got == ("ok", False), got
    finally:
        if kind == "fifo":
            _release_fifo(run_dir / "run.json")


def test_mf2_no_start_is_accepted_while_the_cleanup_waits_on_a_group(runs_root, fake_proc, monkeypatch):
    """MF2 (reviewer probe P1): the cleanup marks the run stopped, then waits up to TOOLS_GONE_WAIT on a group the kill
    could not stop. A start in that wait is refused (StopFinishing: `_stop_running` names this run, set under the lock
    before the kill), and after it the failed-stop record refuses (TOOL_LEFT_RUNNING); `_stop_running` is cleared in that
    same locked step."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4241)
    seen = fake_proc(leaders={4241}, exes={4241: "/usr/bin/nmap"})
    monkeypatch.setattr(manager_module, "_kill_group", lambda pgid: seen.killed.append(pgid))   # the group survives
    monkeypatch.setattr(manager_module, "TOOLS_GONE_WAIT", 0.2)
    m = ScanManager(runs_root)
    real_mark, mid = m._mark_stopped, {}

    def mark_then_start(rd, reason):
        out = real_mark(rd, reason)
        mid["refusal"] = _refusal(m)                    # a start lands right after run.json says stopped
        mid["out"] = m.stop_out(SITE, RUN_ID)
        return out
    monkeypatch.setattr(m, "_mark_stopped", mark_then_start)
    report = stale_stop(m)
    assert mid["refusal"] is not None and mid["refusal"][0] == "StopFinishing", mid
    assert mid["refusal"][2:] == (SITE, RUN_ID)
    assert mid["out"] is True                           # the report routes refuse while it is out (NEXT 165 b)
    assert report["left"] == 1 and seen.killed == [4241]
    assert m._stop_running is None
    assert m.last_stop_failed == {"site": SITE, "run_id": RUN_ID, "kind": None, "launched": True}
    assert _refusal(m)[:2] == ("ToolLeftRunning", manager_module.TOOL_LEFT_RUNNING)


def test_mf2_a_cleanup_that_raises_keeps_the_block_and_clears_its_stop_record(runs_root, fake_proc, monkeypatch):
    """Fail closed: the kill path raising mid-way never lifts the refusal. `_stop_running` is cleared and the run is kept
    as a failed stop (record + marker) in one locked step, as `_run_stop_sequence` does, so the start stays refused while
    the group lives."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4251)
    fake_proc(leaders={4251}, exes={4251: "/usr/bin/nmap"})
    m = ScanManager(runs_root)

    def boom(site, run_id):
        raise RuntimeError("mid-kill")
    monkeypatch.setattr(m, "_stop_dead_engine", boom)
    with pytest.raises(RuntimeError):
        stale_stop(m)
    assert m._stop_running is None
    assert m.last_stop_failed == {"site": SITE, "run_id": RUN_ID, "kind": None, "launched": True}
    assert (run_dir / manager_module.STOP_MARKER).is_file()
    assert _refusal(m)[:2] == ("ToolLeftRunning", manager_module.TOOL_LEFT_RUNNING)


def test_mf2_a_cleanup_never_runs_beside_another_stop_of_this_console(runs_root, fake_proc):
    """One stop at a time (n2's second click too): while `_stop_running` names any stop of this console, the cleanup does
    nothing (None: the plain stale answer), kills nothing and leaves that stop's record alone."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4261)
    seen = fake_proc(leaders={4261}, exes={4261: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    other = {"site": SITE, "run_id": RUN_ID, "kind": "classic"}
    m._stop_running = other
    assert stale_stop(m) is None
    assert seen.killed == [] and m._stop_running is other
    assert RunState.load(run_dir).state == "running"


def test_m3_a_recycled_engine_pid_is_no_engine_and_its_groups_refuse_and_are_cleaned(runs_root, fake_proc, monkeypatch):
    """m3 (probe P3): engine.pid names a live process that is no engine (the same identity check `_outside_run` uses,
    `_is_engine`). It is the dead-run case: a live recorded group refuses the start with the Stop offered, and that Stop
    kills only the run's own verified group."""
    pid = live_foreign_pid(monkeypatch)
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=pid)
    plant_pgids(run_dir, 4271)
    seen = fake_proc(leaders={4271}, exes={4271: "/usr/bin/nmap"},
                     argvs={pid: [sys.executable, "-m", "pytest"]})
    m = ScanManager(runs_root)
    with m._lock:
        assert m._outside_run() is None
    assert _refusal(m) == ("ToolLeftRunning", manager_module.DEAD_RUN_LEFT_RUNNING, SITE, RUN_ID)
    assert m.stop_needed() == {"site": SITE, "run_id": RUN_ID}
    assert stale_stop(m)["cleared"] == 1 and seen.killed == [4271]
    assert _refusal(m) is None


def test_m3_a_live_engine_by_argv_is_a_running_scan_never_the_dead_run_case(runs_root, fake_proc):
    """The other side of the same check: a pid whose argv is the engine's is a live run (`_outside_run` refuses the start
    as running), never cleaned here."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=os.getpid())
    plant_pgids(run_dir, 4281)
    seen = fake_proc(leaders={4281}, exes={4281: "/usr/bin/nmap"}, argvs={os.getpid(): ENGINE_ARGV})
    m = ScanManager(runs_root)
    assert _refusal(m)[0] == "RunInProgress"
    assert m._stop_needed is None
    assert m.stop_stale_run(RUN_ID, site=SITE) is None and seen.killed == []


def test_m4_the_offered_stop_resolves_the_run_the_refusal_named_when_two_sites_hold_its_id(runs_root, fake_proc):
    """m4 (probe P7): the dead run is in one site and a finished run of the same id is in another. The refused start arms
    the offer for exactly that site's run (`_stop_needed`), and the offered Stop resolves its folder from it: the group is
    killed and the refusal ends."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4291)
    plant_run(runs_root, RUN_ID, site=OTHER_SITE, state="done")
    seen = fake_proc(leaders={4291}, exes={4291: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert _refusal(m)[1:] == (manager_module.DEAD_RUN_LEFT_RUNNING, SITE, RUN_ID)
    assert m.stop_needed() == {"site": SITE, "run_id": RUN_ID}
    report = stale_stop(m)
    assert report == {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}
    assert seen.killed == [4291]
    assert RunState.load(run_dir).state == "stopped"
    assert RunState.load(runs_root / OTHER_SITE / RUN_ID).state == "done"
    assert _refusal(m) is None


def test_m4_without_an_offer_a_shared_run_id_is_still_never_guessed(runs_root, fake_proc):
    """No refused start armed the offer: a run id two sites hold still resolves to nothing (no kill)."""
    a = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(a, 4301)
    plant_run(runs_root, RUN_ID, site=OTHER_SITE, state="done")
    seen = fake_proc(leaders={4301}, exes={4301: "/usr/bin/nmap"})
    assert ScanManager(runs_root).stop_stale_run(RUN_ID, site=SITE) is None
    assert seen.killed == []


def test_m14_the_refusal_names_the_newest_dead_run(runs_root, fake_proc):
    """m5 (mutant M14): two dead runs with live groups: the refusal and the offer name the newest (run ids are start
    times), whichever order the folders are listed in."""
    old = running_folder(runs_root, "20261101_080000", tools=RUN_TOOLS)
    plant_pgids(old, 4311)
    new = running_folder(runs_root, "20261101_090000", site=OTHER_SITE, tools=RUN_TOOLS)
    plant_pgids(new, 4312)
    fake_proc(leaders={4311, 4312}, exes={4311: "/usr/bin/nmap", 4312: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert _refusal(m)[2:] == (OTHER_SITE, "20261101_090000")
    assert m.stop_needed() == {"site": OTHER_SITE, "run_id": "20261101_090000"}


def _break_record(run_dir, breaking):
    import json
    if breaking == "no-mapping":
        doc = json.loads((run_dir / "run.json").read_text())
        doc["tools"] = ["x"]
        (run_dir / "run.json").write_text(json.dumps(doc))
    elif breaking == "pgids-junk":
        with open(run_dir / "tool-pgids", "a") as pgids:
            pgids.write("40924093x\n")                   # a torn append: names no group
    elif breaking == "pgids-unreadable":
        (run_dir / "tool-pgids").unlink()
        (run_dir / "tool-pgids").mkdir()
    elif breaking == "no-exe":                           # groups recorded, no tool path to check a leader by
        doc = json.loads((run_dir / "run.json").read_text())
        doc["tools"] = {}
        (run_dir / "run.json").write_text(json.dumps(doc))


@pytest.mark.parametrize("breaking", ["no-mapping", "pgids-junk", "pgids-unreadable", "no-exe"])
def test_m2_the_stop_on_an_unreadable_record_refuses_kills_nothing_and_keeps_the_block(breaking, runs_root, fake_proc):
    """m2 (probe r2): the cleanup on a run whose tool record cannot be read never runs the kill and never marks the run
    stopped: it answers `unchecked` (the route's 409), and the next start is still refused with the same words."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4321)
    _break_record(run_dir, breaking)
    seen = fake_proc(leaders={4321}, exes={4321: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert _refusal(m)[1] == manager_module.DEAD_RUN_UNCHECKED
    report = stale_stop(m)
    assert report is not None and report["unchecked"] is True, report
    assert seen.killed == []
    assert RunState.load(run_dir).state == "running"
    assert m.last_stop_failed is None and m._stop_running is None
    assert _refusal(m)[1] == manager_module.DEAD_RUN_UNCHECKED
    if (run_dir / "tool-pgids").is_dir():
        (run_dir / "tool-pgids").rmdir()


@pytest.mark.parametrize("breaking", ["no-mapping", "pgids-junk"])
def test_m1_the_refusal_words_are_true_a_console_restart_clears_it(breaking, runs_root, fake_proc):
    """m1 (probe P8): the words say the tool record cannot be read, to check by hand that no tool runs, and that a console
    restart clears it. After the groups are gone by hand the refusal stays (nothing unchecked is cleared on a guess); a
    restart (`recover`) marks the run interrupted and the next start is accepted."""
    words = manager_module.DEAD_RUN_UNCHECKED
    assert "cannot be checked" in words and "by hand" in words and "restart the console" in words
    assert len(words) < 200                              # the Scan page shows a server line up to 200 characters
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4331)
    _break_record(run_dir, breaking)
    seen = fake_proc(leaders={4331}, exes={4331: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert _refusal(m)[1] == words
    seen.leaders.clear()                                 # the operator stops every group by hand
    assert _refusal(m)[1] == words
    m2 = ScanManager(runs_root)                          # a console restart
    assert m2.recover() == [RUN_ID]
    assert _refusal(m2) is None


def test_m3_recover_and_status_read_a_recycled_engine_pid_as_no_engine(runs_root, fake_proc, monkeypatch):
    """m3's one check reaches every reader of the tri-state engine.pid read (`_engine_pid_state`): after a restart, a run
    left `running` over a pid now held by a process that is no engine is recovered (its own verified groups killed, the
    run interrupted), and the feed's status reads it interrupted, never running."""
    pid = live_foreign_pid(monkeypatch)
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=pid)
    plant_pgids(run_dir, 4341)
    seen = fake_proc(leaders={4341}, exes={4341: "/usr/bin/nmap"},
                     argvs={pid: [sys.executable, "-m", "pytest"]})
    m = ScanManager(runs_root)
    assert m.status(SITE, RUN_ID)["state"] == "interrupted"
    assert m.recover() == [RUN_ID]
    assert seen.killed == [4341]
    assert RunState.load(run_dir).state == "interrupted"


# -- r1 nits and minor A (critical review 0a36ce73) -----------------------------------------------------------

def _count_engine_pid_reads(monkeypatch):
    """Every S1 read of an engine.pid this call makes, recorded at the module's one reader."""
    reads = []
    real = manager_module._read_small

    def counting(path, cap):
        if os.path.basename(path) == "engine.pid":
            reads.append(path)
        return real(path, cap)
    monkeypatch.setattr(manager_module, "_read_small", counting)
    return reads


def test_n3_one_read_decides_each_engine_pid_question(runs_root, fake_proc, monkeypatch):
    """r1 n3: engine.pid is opened once per decision (round 2 nit 6: the separate alive/unreadable helpers are folded
    into the one tri-state read): the dead-run check, the dead-engine stop and the two wrapper answers each make one
    S1 read, so no TOCTOU window sits between them."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4411)
    seen = fake_proc(leaders={4411}, exes={4411: "/usr/bin/nmap"})
    reads = _count_engine_pid_reads(monkeypatch)
    m = ScanManager(runs_root)
    with m._lock:
        assert m._dead_run_locked(run_dir)[:2] == (True, manager_module.DEAD_RUN_LEFT_RUNNING)
    assert len(reads) == 1, reads
    reads.clear()
    assert m._stop_dead_engine(SITE, RUN_ID) is True and seen.killed == [4411]
    assert len(reads) == 1, reads
    reads.clear()
    assert ScanManager._engine_pid_state(run_dir)[0] is False        # the alive answer, one S1 read
    assert len(reads) == 1, reads
    reads.clear()
    assert ScanManager._engine_pid_state(run_dir)[1] is False        # the unreadable answer, the same one read (nit 6)
    assert len(reads) == 1, reads


def test_n3_an_unreadable_engine_pid_is_read_once_for_the_stale_stop(runs_root, fake_proc, monkeypatch):
    """r1 n3: the stale cleanup's own unchecked path reads engine.pid once (`_dead_run_locked`'s tri-state
    read answers both questions; the separate unreadable helper is gone, round 2 nit 6), and kills nothing."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4421)
    seen = fake_proc(leaders={4421}, exes={4421: "/usr/bin/nmap"})
    pid = _engine_pid_kind(run_dir, "fifo")
    reads = _count_engine_pid_reads(monkeypatch)
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    try:
        report = m.stop_stale_run(RUN_ID, site=SITE)
    finally:
        _release_fifo(pid)
    assert report == {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True}, report
    assert len(reads) == 1, reads
    assert seen.killed == [] and RunState.load(run_dir).state == "running"


def test_n2_stop_out_with_no_names_answers_whether_any_stop_is_out(runs_root):
    """r1 n2: the route asks `stop_out()` with no names: any stop of this console still out (a dead
    engine's cleanup included) answers `stopping`; the named form is unchanged."""
    m = ScanManager(runs_root)
    assert m.stop_out() is False
    m._stop_running = {"site": SITE, "run_id": RUN_ID, "kind": None}
    assert m.stop_out() is True
    assert m.stop_out(SITE, RUN_ID) is True and m.stop_out(OTHER_SITE, RUN_ID) is False
    m._stop_running = None
    assert m.stop_out() is False


def test_n4_the_unchecked_words_name_engine_pid_too():
    """r1 n4 + round 2 nit 2: DEAD_RUN_UNCHECKED is said for a tool record that cannot be checked AND for an
    engine.pid that cannot be (MF1); the sentence names what cannot be checked, never "cannot be read" only,
    and stays inside the page's limit."""
    words = manager_module.DEAD_RUN_UNCHECKED
    assert "engine.pid" in words and "tool record" in words and "cannot be checked" in words
    assert len(words) < 200


def test_n6_a_site_carrying_stop_cleans_only_the_run_the_offer_names(runs_root, fake_proc):
    """r1 n6: an offered Stop carries its site, and the cleanup acts only when `_stop_needed` names exactly
    (site, run id). The same id dead in two sites: the offer's site's run is cleaned, the other folder is not
    touched; with no offer, a site-carrying stop cleans nothing (never guessed)."""
    offered = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(offered, 4431)
    other = running_folder(runs_root, site=OTHER_SITE, tools=RUN_TOOLS)
    plant_pgids(other, 4432)
    seen = fake_proc(leaders={4431, 4432}, exes={4431: "/usr/bin/nmap", 4432: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    assert m.stop_stale_run(RUN_ID, site=OTHER_SITE) is None        # no offer: never guessed
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    assert m.stop_stale_run(RUN_ID, site=OTHER_SITE) is None        # the offer names another site
    assert seen.killed == [] and RunState.load(other).state == "running"
    report = m.stop_stale_run(RUN_ID, site=SITE)
    assert report == {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}
    assert seen.killed == [4431]
    assert RunState.load(offered).state == "stopped" and RunState.load(other).state == "running"
    assert m.stop_stale_run(RUN_ID, site="../x") is None            # a name that cannot climb


def test_minor_a_a_live_pid_whose_argv_cannot_be_read_is_unchecked_never_killed(runs_root, fake_proc, monkeypatch):
    """r1 Minor A (fail closed, as SAFETY NEXT 187's `_engine_gone` reads it): engine.pid names a live pid whose
    argv cannot be read, so the engine cannot be told from one: never a dead engine on the kill paths. A live
    recorded group refuses the start as unchecked (round 2, nit 2: with the identity's own words) and offers no
    Stop; the Stop kills and rewrites nothing."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=live_foreign_pid(monkeypatch))
    plant_pgids(run_dir, 4441)
    seen = fake_proc(leaders={4441}, exes={4441: "/usr/bin/nmap"}, argvs={})   # a live pid, no argv readable
    m = ScanManager(runs_root)
    assert _refusal(m) == ("ToolLeftRunning", manager_module.DEAD_RUN_UNIDENTIFIED, SITE, RUN_ID)
    assert m.stop_needed() is None
    assert stale_stop(m) == {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True}
    assert m._stop_dead_engine(SITE, RUN_ID) is False
    assert seen.killed == [] and RunState.load(run_dir).state == "running"


def test_m1_the_runbook_gives_the_same_way_out():
    """The runbook's dead-engine lines say what the refusal says: a tool record, engine.pid or engine identity that
    cannot be checked gets no Stop; check by hand, and a console restart clears the readable cases while an engine
    that cannot be identified is left as it was (round 2: pen ruling 1, option (a))."""
    from pathlib import Path
    book = (Path(__file__).resolve().parents[1] / "docs" / "ops" / "runbook.md").read_text()
    part = book[book.index("If the engine has already died"):]
    part = part[:part.index("\n- Abort the window")]
    flat = " ".join(part.split())
    assert "cannot be checked" in flat and "no Stop" in flat and "restart" in flat and "by hand" in flat
    assert "cannot be identified" in flat                         # round 2: the restart does not clear this case
    # round 3 nit 4: the way out is what the operator does (the probe R5b way), never a clear that cannot happen
    assert "move that run's `engine.pid` aside" in flat and "clears by itself" not in flat
    assert "is stopped by hand" not in flat                       # the r0 words, which named no way out
    assert "that run's page then offers its Stop" not in flat     # r0: the refusal carries that run's Stop itself now


# -- round 2 (pen rulings on next468-final-safety-8896d943, 6 Dec) ---------------------------------------------

def test_round2_minor1_recover_and_status_leave_a_live_pid_whose_argv_cannot_be_read_alone(runs_root, fake_proc, monkeypatch):
    """Pen ruling 1 (Minor 1, option (a), probes P1/P2): "cannot tell" (a live pid whose argv cannot be read) is
    not a dead engine on the restart path either. recover leaves the run exactly as main left a live pid: no kill,
    run.json untouched, not interrupted; status says `running`."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=live_foreign_pid(monkeypatch))
    plant_pgids(run_dir, 4441)
    seen = fake_proc(leaders={4441}, exes={4441: "/usr/bin/nmap"}, argvs={})
    m = ScanManager(runs_root)
    assert m.status(SITE, RUN_ID)["state"] == "running"
    assert m.recover() == []
    assert seen.killed == []
    state = RunState.load(run_dir)
    assert state.state == "running" and state.finished is None


def test_round2_nit2_the_unchecked_words_name_the_identity_case(runs_root, fake_proc):
    """Pen ruling 2 (nit 2, probe P4): the start refusal's words and the route's `unchecked` words name what could
    not be checked — the tool record, engine.pid, or the engine's identity — never "the tool record" alone. The
    identity case has its own way out, which is not a restart."""
    words = manager_module.DEAD_RUN_UNCHECKED
    assert "tool record" in words and "engine.pid" in words and "cannot be checked" in words
    ident = manager_module.DEAD_RUN_UNIDENTIFIED
    assert "cannot be identified" in ident and "restart" in ident and len(ident) < 200
    from app.web_scan_ui import STOP_REFUSED
    route = STOP_REFUSED["unchecked"]
    assert "tool record" in route and "engine.pid" in route and "identity" in route
    assert "cannot be checked" in route


def test_round2_p4_with_no_group_left_the_start_is_accepted_and_a_hand_stop_kills_nothing(
        runs_root, fake_proc, monkeypatch):
    """Pen ruling 2, probe P4: Minor A (a live pid, argv unreadable) with no live group. Round 3 nit 5: a live foreign
    pid, never this console's own (which is "cannot tell" as junk since round 3 nit 3), so the unreadable-argv branch is
    the one under test. Nothing blocks the start; the hand Stop answers `unchecked` and kills nothing; the run is left as
    it was."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=live_foreign_pid(monkeypatch))
    plant_pgids(run_dir, 4461)
    seen = fake_proc(leaders=set(), exes={}, argvs={})
    assert ScanManager._engine_pid_state(run_dir) == (False, False, True)    # live, argv unreadable: not junk
    m = ScanManager(runs_root)
    with m._lock:
        assert m._dead_run_locked(run_dir) == (True, None, True)
    with m._lock:
        m._refuse_start_locked()                                       # nothing left: not refused
    assert stale_stop(m) == {"cleared": 0, "already_gone": 0, "left": 0, "junk": 0, "unchecked": True}
    assert seen.killed == [] and RunState.load(run_dir).state == "running"


def test_round2_nit4_a_junk_engine_pid_is_cannot_tell_never_a_dead_engine(runs_root, fake_proc):
    """Pen ruling 4 (nit 4, probe P5) and round 3 nit 3: engine.pid = 1, 0, -1, this console's own pid or its parent's
    is "cannot tell" (as SAFETY NEXT 187 b S3's `_engine_gone` reads it), never a dead engine: the dead-run check refuses
    as unchecked, no Stop is offered, no kill runs, and status/recover leave the run as it was."""
    pids = (1, 0, -1, os.getpid(), os.getppid())
    argvs = {1: ["/usr/lib/systemd/systemd"], os.getpid(): [sys.executable, "-m", "pytest"],
             os.getppid(): ["/bin/bash"]}
    dirs = {}
    for i, pid in enumerate(pids):
        rid = f"2026112{i}_150000"
        dirs[pid] = running_folder(runs_root, run_id=rid, tools=RUN_TOOLS, pid=pid)
        plant_pgids(dirs[pid], 4470 + i)
    seen = fake_proc(leaders={4470, 4471, 4472, 4473, 4474},
                     exes={4470: "/usr/bin/nmap", 4471: "/usr/bin/nmap", 4472: "/usr/bin/nmap",
                           4473: "/usr/bin/nmap", 4474: "/usr/bin/nmap"}, argvs=argvs)
    m = ScanManager(runs_root)
    for pid, run_dir in dirs.items():
        assert manager_module._engine_gone(run_dir) is None          # the S3 rule, unchanged
        with m._lock:
            assert m._dead_run_locked(run_dir)[:2] == (True, manager_module.DEAD_RUN_UNIDENTIFIED), pid
        with m._lock:
            with pytest.raises(manager_module.ToolLeftRunning) as refused:
                m._refuse_start_locked()
        assert str(refused.value) == manager_module.DEAD_RUN_UNIDENTIFIED, pid
        assert m.stop_needed() is None                               # never offered
        assert m._stop_dead_engine(SITE, run_dir.name) is False      # the direct cleanup: nothing
    assert seen.killed == [] and all(RunState.load(d).state == "running" for d in dirs.values())
    assert m.recover() == []                                         # cannot tell is not dead on the restart path
    assert m.status(SITE, dirs[1].name)["state"] == "running"
    assert seen.killed == []


def test_round3_nit4_the_double_fault_stays_closed_and_its_words_say_the_way_out(runs_root, fake_proc):
    """Round 3 nit 4 (probe R5b): a junk engine.pid (1) over a tool record that cannot be checked (a junk tool-pgids
    line) stays fail closed — before and after a restart — and the refusal says what the operator really does: check by
    hand, then move that run's engine.pid aside and restart the console. No false "clears once…": in this fault the tool
    record is unreadable too, so no read can ever see a checked group gone."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS, pid=1)
    (run_dir / "tool-pgids").write_text("not-a-pgid\n")            # the record cannot be checked
    seen = fake_proc(leaders=set())
    m = ScanManager(runs_root)
    with m._lock:
        assert m._dead_run_locked(run_dir)[:2] == (True, manager_module.DEAD_RUN_UNIDENTIFIED)
    assert m.stop_needed() is None                                  # never offered
    assert m.recover() == []                                        # a restart leaves it exactly as it was
    with m._lock:
        with pytest.raises(manager_module.ToolLeftRunning) as refused:
            m._refuse_start_locked()
    assert str(refused.value) == manager_module.DEAD_RUN_UNIDENTIFIED
    words = manager_module.DEAD_RUN_UNIDENTIFIED
    assert "engine.pid aside" in words and "restart the console" in words and "clears" not in words
    assert len(words) < 200
    assert seen.killed == [] and RunState.load(run_dir).state == "running"
    (run_dir / "engine.pid").unlink()                              # the way out's first move
    assert m.recover() == [RUN_ID]                                 # a restart then marks it interrupted
    assert RunState.load(run_dir).state == "interrupted"


def test_round2_nit5_a_stop_without_the_offers_site_never_cleans(runs_root, fake_proc):
    """Pen ruling 5 (nit 5, probes C3/P6): the cleanup requires the offer's own site. With an offer armed and a dead
    run whose group still lives, a Stop with no site (a page cached before n6, or a hand POST) cleans nothing; the
    same Stop with the offer's site cleans it."""
    run_dir = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(run_dir, 4481)
    seen = fake_proc(leaders={4481}, exes={4481: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    assert m.stop_stale_run(RUN_ID) is None                   # no site: no folder guessing
    assert seen.killed == [] and RunState.load(run_dir).state == "running"
    assert stale_stop(m)["cleared"] == 1
    assert seen.killed == [4481]


def test_round2_nit5_a_same_id_folder_in_another_site_is_never_guessed(runs_root, fake_proc):
    """Probe P6: the same id dead in two sites, the offer naming B. A Stop with no site cleans neither; a Stop with
    site A (not the offer's) cleans neither; only the offer's own (B, id) cleans B."""
    a = running_folder(runs_root, tools=RUN_TOOLS)
    plant_pgids(a, 4482)
    b = running_folder(runs_root, site=OTHER_SITE, tools=RUN_TOOLS)
    plant_pgids(b, 4483)
    seen = fake_proc(leaders={4482, 4483}, exes={4482: "/usr/bin/nmap", 4483: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    m._stop_needed = {"site": OTHER_SITE, "run_id": RUN_ID}
    assert m.stop_stale_run(RUN_ID) is None                   # offer B, no site: nothing
    assert m.stop_stale_run(RUN_ID, site=SITE) is None        # offer B, site A: nothing
    assert seen.killed == []
    assert RunState.load(a).state == "running" and RunState.load(b).state == "running"
    assert m.stop_stale_run(RUN_ID, site=OTHER_SITE)["cleared"] == 1
    assert seen.killed == [4483]
    assert RunState.load(a).state == "running" and RunState.load(b).state == "stopped"


def test_round2_nit7_a_symlinked_run_folder_is_never_stopped_through(runs_root, fake_proc, tmp_path):
    """Pen ruling 7 (nit 7, probe P7): a run folder swapped for a symlink is refused by `_stop_dead_engine` itself
    (an lstat of the folder), so neither the offered cleanup nor the direct stop() follows it."""
    real = tmp_path / "elsewhere" / RUN_ID
    real.parent.mkdir()
    src = running_folder(runs_root, run_id="20261101_000000", tools=RUN_TOOLS)
    plant_pgids(src, 4491)
    os.rename(src, real)
    os.symlink(real, runs_root / SITE / RUN_ID)
    seen = fake_proc(leaders={4491}, exes={4491: "/usr/bin/nmap"})
    m = ScanManager(runs_root)
    m._stop_needed = {"site": SITE, "run_id": RUN_ID}
    assert m.stop_stale_run(RUN_ID, site=SITE) is None        # the walk lstat's the folders: nothing to act on
    assert m._stop_dead_engine(SITE, RUN_ID) is False         # the direct cleanup: the folder is a link
    assert m.stop(SITE, RUN_ID) is False                      # and the direct stop()
    assert seen.killed == []
    assert RunState.load(real).state == "running"
