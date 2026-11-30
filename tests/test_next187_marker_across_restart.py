"""SAFETY NEXT 187 (pen 02:0x, ui-1's restart gap): a stop-not-confirmed marker outlives the console that wrote it.

A failed stop's record (last_stop_failed) lives in memory (P2 I-8), so a restarted loopback console forgot it: only the run
folder's STOP_MARKER was left, and only the report gates read it. The state route said idle and clear, every page said
"Stopped", and a start was accepted beside an engine that may still have been running. Now, with no record of its own for
that run, the manager reads the marker (lstat + S_ISREG, as the LAN feed and the report gates do):
- the phase says stop_failed with a note (STOP_LEFT_RUNNING / STOP_LEFT_UNCHECKED), and failed_stop(site, run) says it too;
- start and authorise are refused (ToolLeftRunning: the routes' 409 "running" with the note);
- the marker is removed only when that run's engine is confirmed gone (engine.pid: no such process, or a live pid whose argv
  reads and is no engine's) and its tool groups are too; anything unreadable keeps it (fail closed).
A restart is a new ScanManager over the same runs root. Engines here are `python -c "sleep"` children (conftest refuses any
child with an engine's argv, P3-C2-25N) tagged ENGINE_TAG, which the `engine` fixture makes M5's identity check
(quickstart_launch.is_engine_argv, as the manager calls it) read as an engine; the real check still reads the live pid's argv
from /proc. Nothing is ever signalled but by this test's own clean-up.
RFC 5737 fakes only; no network, no real scan."""
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import manager as manager_module
from app.main import create_app
from app.manager import STOP_LEFT_RUNNING, STOP_LEFT_UNCHECKED, STOP_MARKER, ScanManager, ToolLeftRunning
from test_manager import SITE, dead_pid, harness, plant_run, request, runs_root, wait_until  # noqa: F401

OLD = "20261127_230000"                     # the run whose stop did not confirm, before the restart
OLDER = "20261127_220000"
SLEEPER = "import time; time.sleep(120)"
ENGINE_TAG = "zz-engine-stand-in"
SLEEP_TOOLS = {"sleep": {"path": shutil.which("sleep") or "/bin/sleep", "version": None, "privileged": False}}


def _cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


@pytest.fixture
def procs():
    """Children this test starts (an engine stand-in, a reused pid, a tool group), each killed and reaped at teardown."""
    started: list[subprocess.Popen] = []

    def start(*argv: str, marker: str) -> subprocess.Popen:
        proc = subprocess.Popen(list(argv), start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(proc)
        # the exec has happened (before it, /proc shows the forked pytest's own argv): the identity check reads the child's
        assert wait_until(lambda: marker in _cmdline(proc.pid), 10), "the child never showed its own argv"
        return proc
    yield start
    for proc in started:
        proc.kill()
        proc.wait(10)


@pytest.fixture
def engine(procs, monkeypatch):
    """Start an engine stand-in: a live pid whose argv the identity check reads as the engine's (and no other argv)."""
    monkeypatch.setattr(manager_module.quickstart_launch, "is_engine_argv", lambda argv, _depth=0: ENGINE_TAG in argv)
    return lambda: procs(sys.executable, "-c", SLEEPER, ENGINE_TAG, marker=ENGINE_TAG)


def marked_run(runs_root: Path, pid: int | None, run_id: str = OLD, launched: bool = False, **kw) -> Path:
    """What the console before the restart left: a stopped run, its engine.pid, its marker (written as the manager writes it,
    NEXT 187 b S4: with whether tools had been launched; none here unless the test says so)."""
    run_dir = plant_run(runs_root, run_id, state="stopped", pid=pid, **kw)
    manager_module._mark_stop_unconfirmed(run_dir, launched)
    assert (run_dir / STOP_MARKER).is_file()
    return run_dir


def restarted(runs_root: Path) -> ScanManager:
    """A console started after the one that wrote the marker: a new manager, no record, the same runs root."""
    def no_launch(*a, **kw):
        raise AssertionError("a scan was launched")
    return ScanManager(runs_root, launcher=no_launch)


def assert_holds(m: ScanManager, run_dir: Path, note: str) -> None:
    phase = m.quickstart_phase()
    assert phase["phase"] == "idle" and (phase["site"], phase["run_id"]) == (None, None)
    assert (phase["stop_failed"], phase["stop_note"], phase["kind"]) == (True, note, None)
    assert set(phase) == {"phase", "site", "run_id", "here", *manager_module.NO_STOP_FIELDS, "stop_note", "stop_failed_run"}
    assert phase["stop_failed_run"] == f"{SITE}/{run_dir.name}"       # NEXT 201 edge: which run's stop did not confirm
    assert m.failed_stop(SITE, run_dir.name) == note                    # the run page and the report gates
    with pytest.raises(ToolLeftRunning) as refused:                      # a classic start
        m.start(request())
    assert (str(refused.value), refused.value.site, refused.value.run_id) == (note, SITE, run_dir.name)
    with pytest.raises(ToolLeftRunning):                                 # a one-click start
        m.start_quickstart("start")
    m.last_answer = {"run_id": "20261128_000001", "site": SITE}          # an authorise on a held answer is refused the same way
    with pytest.raises(ToolLeftRunning):
        m.start_quickstart("authorise", ack="x", answer="20261128_000001")
    m.last_answer = None
    assert (run_dir / STOP_MARKER).is_file()                             # kept


def assert_clears(m: ScanManager, run_dir: Path) -> None:
    phase = m.quickstart_phase()
    assert (phase["stop_failed"], phase.get("stop_note")) == (False, None)
    assert not (run_dir / STOP_MARKER).exists()                          # removed: its engine and tools are confirmed gone
    assert m.failed_stop(SITE, run_dir.name) is None


def test_next187_a_live_engine_holds_the_phase_and_refuses_every_start_after_a_restart(runs_root, engine):
    eng = engine()
    run_dir = marked_run(runs_root, eng.pid)
    m = restarted(runs_root)
    assert_holds(m, run_dir, STOP_LEFT_RUNNING)
    assert eng.poll() is None                                            # read only: nothing was signalled


def test_next187_the_engine_gone_and_no_tools_clears_the_marker_and_a_start_is_accepted(harness, runs_root):
    run_dir = marked_run(runs_root, dead_pid())
    h = harness()
    assert_clears(h.manager, run_dir)
    site, run_id = h.manager.start(request())                           # the next scan starts (the fake engine)
    assert site == SITE and len(h.argvs) == 1


def test_next187_an_engine_pid_reused_by_another_process_counts_as_gone(runs_root, procs):
    other = procs(sys.executable, "-c", SLEEPER, marker="time.sleep")   # a live pid whose argv is no engine's
    run_dir = marked_run(runs_root, other.pid)
    assert_clears(restarted(runs_root), run_dir)
    assert other.poll() is None


@pytest.mark.parametrize("pid_text", [None, "", "not-a-pid\n", "0\n", "99999999999\n"], ids=["missing", "empty", "junk", "zero", "huge"])
def test_next187_an_engine_pid_that_cannot_be_read_keeps_the_marker(runs_root, pid_text):
    run_dir = marked_run(runs_root, dead_pid())
    if pid_text is None:
        (run_dir / "engine.pid").unlink()
    else:
        (run_dir / "engine.pid").write_text(pid_text)
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


def test_next187_a_live_pid_whose_argv_cannot_be_read_keeps_the_marker(runs_root, procs, monkeypatch):
    other = procs(sys.executable, "-c", SLEEPER, marker="time.sleep")
    run_dir = marked_run(runs_root, other.pid)
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: None)     # a zombie, a process whose files are not ours
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


def test_next187_the_engine_gone_but_a_tool_group_alive_keeps_the_marker(runs_root, procs):
    tool = procs(SLEEP_TOOLS["sleep"]["path"], "120", marker="120")     # its own session: pgid == pid, the tool's recorded exe
    run_dir = marked_run(runs_root, dead_pid(), tools=SLEEP_TOOLS)
    (run_dir / "tool-pgids").write_text(f"{tool.pid}\n")
    m = restarted(runs_root)
    assert_holds(m, run_dir, STOP_LEFT_RUNNING)
    tool.kill()
    tool.wait(10)
    assert_clears(m, run_dir)                                            # the next read, once the tool is gone


@pytest.mark.parametrize("pgids", ["not-a-pid\n", "12\nzz\n"], ids=["junk", "torn"])
def test_next187_tools_that_cannot_be_checked_keep_the_marker(runs_root, pgids):
    run_dir = marked_run(runs_root, dead_pid(), tools=SLEEP_TOOLS)
    (run_dir / "tool-pgids").write_text(pgids)
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


def test_next187_an_unreadable_run_json_keeps_the_marker(runs_root):
    run_dir = marked_run(runs_root, dead_pid())
    (run_dir / "run.json").write_text("{not json")
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


def test_next187_a_link_or_a_folder_is_no_marker(runs_root, tmp_path):
    run_dir = plant_run(runs_root, OLD, state="stopped", pid=dead_pid())
    (tmp_path / "target").write_text("x")
    (run_dir / STOP_MARKER).symlink_to(tmp_path / "target")
    m = restarted(runs_root)
    assert m.quickstart_phase()["stop_failed"] is False and m.failed_stop(SITE, OLD) is None
    assert (run_dir / STOP_MARKER).is_symlink() and (tmp_path / "target").exists()    # never followed, never removed
    (run_dir / STOP_MARKER).unlink()
    (run_dir / STOP_MARKER).mkdir()
    assert m.quickstart_phase()["stop_failed"] is False


def test_next187_the_newest_marked_run_is_named_and_every_marked_run_is_checked(runs_root, engine):
    eng = engine()
    old = marked_run(runs_root, eng.pid, OLDER)                          # its engine alive
    new = marked_run(runs_root, dead_pid(), OLD)                         # its engine gone: cleared on the read
    m = restarted(runs_root)
    with pytest.raises(ToolLeftRunning) as refused:
        m.start(request())
    assert refused.value.run_id == OLDER
    assert (old / STOP_MARKER).is_file() and not (new / STOP_MARKER).exists()
    marked_run(runs_root, eng.pid, "20261127_235900")
    with pytest.raises(ToolLeftRunning) as refused:
        m.start(request())
    assert refused.value.run_id == "20261127_235900"                     # two held: the newest is named


def test_next187_this_consoles_own_record_governs_its_run(runs_root):
    """A run this console's record speaks for is never read through its marker (O-1 and NEXT 171 decide it, and drop the
    marker with the record): the marker check skips it, and no other path removes that marker."""
    run_dir = marked_run(runs_root, dead_pid())
    m = restarted(runs_root)
    m.last_stop_failed = {"site": SITE, "run_id": OLD, "kind": "classic", "launched": False}
    with m._lock:
        assert m._marked_note_locked(run_dir) is None and m._marked_left_locked() is None
    assert (run_dir / STOP_MARKER).is_file()


@pytest.mark.parametrize("site, run_id", [("../x", OLD), (SITE, "../../etc"), (SITE, ""), (None, OLD), (SITE, 5)])
def test_next187_failed_stop_reads_a_marker_only_under_a_checked_name(runs_root, site, run_id):
    marked_run(runs_root, dead_pid())
    assert restarted(runs_root).failed_stop(site, run_id) is None


# -- the routes: the state poll, the start 409, and the loopback feed's flag ------------------------------------------------------

class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, out_path, log_path, env):
        self.calls.append(argv)
        raise AssertionError("a quickstart call was launched")


def test_next187_the_loopback_routes_hold_after_a_restart(tmp_path, engine):
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    runs.mkdir()
    sites.mkdir()
    eng = engine()
    run_dir = marked_run(runs, eng.pid)
    rec = Recorder()

    def no_classic(*a, **kw):
        raise AssertionError("a classic scan was launched")
    app = create_app(runs, sites, launcher=no_classic, quickstart_launcher=rec, port=8765)   # the restarted console
    c = TestClient(app, base_url="http://127.0.0.1:8765")
    st = c.get("/api/scan/state").json()
    assert (st["phase"], st["stop_failed"], st["stop_note"]) == ("idle", True, STOP_LEFT_RUNNING)
    r = c.post("/ui/scan", data={"token": app.state.console.token, "action": "start"})
    assert r.status_code == 409
    assert r.json() == {"error": "running", "site": SITE, "run_id": OLD, "detail": STOP_LEFT_RUNNING}
    assert rec.calls == [] and (run_dir / STOP_MARKER).is_file()
    eng.kill()
    eng.wait(10)
    st = c.get("/api/scan/state").json()                                 # the engine gone (no tools): the next poll clears it
    assert (st["stop_failed"], st["stop_note"]) == (False, None) and not (run_dir / STOP_MARKER).exists()


def test_next187_the_feed_carries_the_flag_on_loopback_and_holdof_holds_by_it():
    """The loopback feed has the run's marker as stop_unconfirmed (feedview, both shapes), feed.js keeps it on loopback, and
    loopback holdOf holds a run whose own feed carries it ('failed'), before anything else."""
    root = Path(__file__).resolve().parent.parent / "app"
    fv = (root / "feedview.py").read_text()
    assert '"stop_unconfirmed": stop_unconfirmed(run_dir),' in fv and "if lan else {})}" not in fv   # NEXT 278: a key follows it
    fj = (root / "static" / "ui" / "feed.js").read_text()
    assert "lan && snap.stop_unconfirmed" not in fj and fj.count("snap.stop_unconfirmed === true") == 2
    u = (root / "static" / "ui" / "pages" / "unconfirmed.js").read_text()
    body = u[u.index("export const holdOf"):u.index("export const holdWords")]
    assert body.index("if (ctx?.lan) return") < body.index("  if (mark === true) return 'failed';") < body.index("const own = shown")


# -- ui-3's rehearsal N8: the restart left the engine running, its run.json still `running` (an outside run to the new console) --

def test_next187_n8_an_outside_running_run_with_its_marker_says_stop_failed_and_refuses_by_hand(runs_root, engine):
    eng = engine()
    run_dir = plant_run(runs_root, OLD, state="running", pid=eng.pid)
    m = restarted(runs_root)
    phase = m.quickstart_phase()                                         # before the marker: a plain outside run, as before
    assert (phase["phase"], phase["here"], phase["stop_failed"]) == ("running", False, False)
    with pytest.raises(manager_module.RunInProgress) as busy:
        m.start(request())
    assert type(busy.value) is manager_module.RunInProgress
    manager_module._mark_stop_unconfirmed(run_dir, False)                # the stop that did not confirm, before the restart
    phase = m.quickstart_phase()
    assert (phase["phase"], phase["site"], phase["run_id"], phase["here"]) == ("running", SITE, OLD, False)
    assert (phase["stop_failed"], phase["stop_note"]) == (True, STOP_LEFT_RUNNING)   # never a plain running scan
    assert phase["stop_failed_run"] == f"{SITE}/{OLD}"                   # NEXT 201 edge (c2692660 SHOULD-2): the marked run is named
    for start in (lambda: m.start(request()), lambda: m.start_quickstart("start")):
        with pytest.raises(ToolLeftRunning) as refused:                  # the by-hand words, not "site … is already running"
            start()
        assert (str(refused.value), refused.value.run_id) == (STOP_LEFT_RUNNING, OLD)
    assert m.failed_stop(SITE, OLD) == STOP_LEFT_RUNNING
    eng.kill()
    eng.wait(10)
    phase = m.quickstart_phase()                                         # the engine confirmed gone, no tools: cleared
    assert (phase["phase"], phase["stop_failed"]) == ("idle", False) and not (run_dir / STOP_MARKER).exists()



# -- SAFETY NEXT 187 b (the 985758fc read's four SHOULDs) --

def _phase_within(m: ScanManager, seconds: float = 5.0) -> dict:
    """quickstart_phase on a thread: it must answer (a FIFO must never block it under the lock)."""
    import threading
    out: dict = {}
    t = threading.Thread(target=lambda: out.update(m.quickstart_phase()), daemon=True)
    t.start()
    t.join(seconds)
    assert not t.is_alive(), "quickstart_phase blocked"
    return out


@pytest.mark.parametrize("name", ["tool-pgids", "engine.pid", "run.json"])
def test_next187b_s1_a_fifo_in_a_marked_run_never_blocks_the_phase_and_keeps_the_marker(runs_root, name):
    import os
    run_dir = marked_run(runs_root, dead_pid())
    (run_dir / name).unlink(missing_ok=True)
    os.mkfifo(run_dir / name)
    m = restarted(runs_root)
    phase = _phase_within(m)
    assert (phase["stop_failed"], phase["stop_note"]) == (True, STOP_LEFT_UNCHECKED)   # unreadable: kept
    assert (run_dir / STOP_MARKER).is_file()
    with pytest.raises(ToolLeftRunning):
        m.start(request())


@pytest.mark.parametrize("what", ["pid-link", "pid-big", "pgids-link", "pgids-big"])
def test_next187b_s1_a_link_or_an_oversized_file_is_unreadable(runs_root, tmp_path, what):
    run_dir = marked_run(runs_root, dead_pid())
    name = "engine.pid" if what.startswith("pid") else "tool-pgids"
    (run_dir / name).unlink(missing_ok=True)
    if what.endswith("link"):
        target = tmp_path / "elsewhere"
        target.write_text(f"{dead_pid()}\n")                             # a dead pid, behind a link: never followed
        (run_dir / name).symlink_to(target)
    else:
        cap = manager_module.PID_FILE_MAX if name == "engine.pid" else manager_module.TOOL_PGIDS_MAX
        with open(run_dir / name, "wb") as f:
            f.write(f"{dead_pid()}\n".encode())
            f.truncate(cap + 1)                                          # over its cap
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


def test_next187b_s1_the_safe_read_flags_and_caps():
    src = Path(manager_module.__file__).read_text()
    assert "SAFE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK" in src
    body = src[src.index("def _read_small("):src.index("def _marker_launched(")]
    assert body.index("fd = os.open(path, SAFE_READ_FLAGS)") < body.index("if not stat.S_ISREG(info.st_mode):") < body.index("os.read(")
    assert "_read_small(run_dir / \"tool-pgids\", TOOL_PGIDS_MAX)" in src and "raw = _read_small(path, PID_FILE_MAX)" in src
    assert manager_module.TOOL_PGIDS_MAX >= 1 << 20                     # a kill reads it too: it must reach every group
    assert manager_module.PID_FILE_MAX == 64 and manager_module.MARKER_BODY_MAX == 4096


def test_next187b_s1_a_long_real_tool_pgids_is_still_read_whole(tmp_path):
    lines = [str(1000 + i) for i in range(20000)]                        # 20 000 groups: ~100 kB
    (tmp_path / "tool-pgids").write_text("\n".join(lines) + "\n")
    assert manager_module._tool_pgid_read(tmp_path) == lines


def test_next187b_s2_a_symlinked_run_folder_or_a_bad_site_name_is_never_walked(tmp_path):
    import os
    runs = tmp_path / "runs"
    outside = tmp_path / "outside"
    for base in (outside / "a" / OLD, outside / "b" / OLD):                # two runs outside runs/, marked, engine gone
        base.mkdir(parents=True)
        (base / "engine.pid").write_text(f"{dead_pid()}\n")
        (base / "run.json").write_text("{}")
        manager_module._mark_stop_unconfirmed(base, False)
    (runs / SITE).mkdir(parents=True)
    (runs / SITE / OLD).symlink_to(outside / "a" / OLD)                    # a symlinked run folder in a good site
    (runs / "Bad Name!").symlink_to(outside / "b")                         # a bad site name, symlinked out
    (runs / "Bad Name 2!" / OLDER).mkdir(parents=True)                     # a bad site name, a real folder
    manager_module._mark_stop_unconfirmed(runs / "Bad Name 2!" / OLDER, False)
    (runs / "lab2").symlink_to(outside / "b")                              # a good name, symlinked out
    m = restarted(runs)
    assert m._run_dirs() == [] and m._run_dirs(SITE) == [] and m._run_dirs("lab2") == []
    phase = m.quickstart_phase()
    assert (phase["stop_failed"], phase.get("stop_note")) == (False, None)
    for base in (outside / "a" / OLD, outside / "b" / OLD, runs / "Bad Name 2!" / OLDER):
        assert (base / STOP_MARKER).is_file()                            # nothing outside or misnamed was unlinked
    site, run_id = None, None
    try:
        m.start(request())
    except Exception as exc:                                             # noqa: BLE001 — whatever refuses, never with that name
        site = getattr(exc, "site", None)
    assert site not in ("Bad Name!", "Bad Name 2!", "lab2")
    assert os.path.islink(runs / SITE / OLD)


@pytest.mark.parametrize("which", ["one", "self", "parent"])
def test_next187b_s3_init_or_this_console_is_never_the_engine(runs_root, which):
    import os
    pid = {"one": 1, "self": os.getpid(), "parent": os.getppid()}[which]
    run_dir = marked_run(runs_root, pid)
    assert manager_module._engine_gone(run_dir) is None
    assert_holds(restarted(runs_root), run_dir, STOP_LEFT_UNCHECKED)


@pytest.mark.parametrize("body, holds", [(None, False), (b"", True), (b'{"launched": true}', True), (b"junk", True),
                                         (b'{"launched": 0}', True), (b"[]", True)],
                         ids=["written-false", "old-empty", "true", "junk", "not-a-bool", "not-an-object"])
def test_next187b_s4_the_marker_keeps_launched_and_fails_closed(runs_root, body, holds):
    """With the engine gone and no tool-pgids: only a marker that says no tools had been launched clears; an old empty one,
    junk, or `launched` true keeps it (N-3 after a restart: the missing tool-pgids cannot be checked)."""
    run_dir = marked_run(runs_root, dead_pid())
    if body is not None:
        (run_dir / STOP_MARKER).write_bytes(body)
    m = restarted(runs_root)
    if holds:
        assert_holds(m, run_dir, STOP_LEFT_UNCHECKED)
    else:
        assert json.loads((run_dir / STOP_MARKER).read_text()) == {"launched": False}
        assert_clears(m, run_dir)


def test_next187b_s4_the_marker_is_written_with_launched_and_replaces_an_old_body(tmp_path):
    import os
    manager_module._mark_stop_unconfirmed(tmp_path, True)
    assert json.loads((tmp_path / STOP_MARKER).read_text()) == {"launched": True}
    manager_module._mark_stop_unconfirmed(tmp_path, False)
    assert json.loads((tmp_path / STOP_MARKER).read_text()) == {"launched": False}
    assert (os.lstat(tmp_path / STOP_MARKER).st_mode & 0o777) == 0o600
    assert manager_module._marker_launched(tmp_path) is False
    (tmp_path / STOP_MARKER).unlink()
    assert manager_module._marker_launched(tmp_path) is True                # no marker, or unreadable: launched


def test_next187b_tools_unchecked_gives_no_restart_advice():
    """pen 03:0x (ui-1's NIT d): since 187 a restart only leads to the marker's STOP_LEFT_UNCHECKED refusal, so TOOLS_UNCHECKED
    no longer offers it: check by hand, the runbook's by-hand step."""
    assert manager_module.TOOLS_UNCHECKED == ("a stopped scan's tools cannot be checked: check by hand that none is still "
                                              "running (the runbook's by-hand step)")
    for note in (manager_module.TOOLS_UNCHECKED, STOP_LEFT_UNCHECKED, STOP_LEFT_RUNNING, manager_module.TOOL_LEFT_RUNNING):
        assert "restart" not in note
