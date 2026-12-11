"""ScanManager.stop_own and the one stop sequence it shares with the classic stop() (P2 Task 1, spec
§7.2, pins S1-S4, S8-S11, S13-S15).

Stop is safety code: it signals processes. Every pin here counts signals at the sender, at one layer
only (G4): the `sent` fixture records every `subprocess.Popen.send_signal` (SIGINT, and `proc.kill`,
which calls it) and every `app.manager.os.killpg`, passing each through, and a call to
`app.manager.os.kill` with any signal but 0 outside `send_signal` fails the test. A stub `proc`
carries the pid of a `sleep` this test started and records what it is sent (it is the sender then)
without delivering it, so no pin signals a pid it did not start (I-4, I-5c). Every pin runs for both
kinds of slot (a classic run and a quickstart call) unless it names one (M-8). The engines are
tests/fake_engine.py and tests/fake_quickstart.py and their knobs (FAKE_IGNORE_SIGINT,
FAKE_LATE_HANDLER, FAKE_LEAVE_TOOL, FAKE_POST_STAGE, FAKE_DONE_ON_SIGINT); synthetic data only (RFC
5737), no network, no real scan."""
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import manager as manager_module
from app.manager import ScanManager
from app.quickstart_launch import call_paths
from scanengine.run import RunState, StageState
from test_manager import (CLOCK, OTHER_SITE, SITE, STARTED, alive, forked_group, harness,  # noqa: F401
                          plant_run, request, runs_root, tool_recorded, wait_until)
from test_manager_quickstart import QDIR, call, plants, qs, wait_run  # noqa: F401

KINDS = pytest.mark.parametrize("kind", ["classic", "quickstart"])
REAL_KILLPG = os.killpg                     # bound before any patch: the test's own clean-up
WAIT = 30.0                                 # a child needs a moment; under a loaded suite, longer
SLEEP_TOOLS = {"sleep": {"path": shutil.which("sleep") or "/bin/sleep", "version": None,
                         "privileged": False}}
OTHER_ID = "20261101_100000"                # a run folder that is not this console's
STUB_ID = "20261112_150000"                 # the run id of a hand-built slot


# --- the one-layer signal recorder (G4) ---------------------------------------------------------

@pytest.fixture
def sent(monkeypatch):
    """Every signal this process sends, recorded once at the sender: `(fn, pid, sig)` for each
    Popen.send_signal and each os.killpg as app/manager.py sees it, both passed through. os.kill with a
    real signal is allowed only inside send_signal (which calls it); anywhere else it fails the test."""
    records: list[tuple[str, int, int]] = []
    strays: list[tuple[int, int]] = []
    real_send, real_kill = subprocess.Popen.send_signal, os.kill
    inside = threading.local()

    def send_signal(self, sig):
        records.append(("send_signal", self.pid, sig))
        inside.depth = getattr(inside, "depth", 0) + 1
        try:
            return real_send(self, sig)
        finally:
            inside.depth -= 1

    def killpg(pgid, sig):
        records.append(("killpg", pgid, sig))
        return REAL_KILLPG(pgid, sig)

    def kill(pid, sig):
        if sig != 0 and not getattr(inside, "depth", 0):
            strays.append((pid, sig))
            raise AssertionError(f"os.kill({pid}, {sig}): a signal sent outside Popen.send_signal")
        return real_kill(pid, sig)

    monkeypatch.setattr(subprocess.Popen, "send_signal", send_signal)
    monkeypatch.setattr(manager_module.os, "killpg", killpg)
    monkeypatch.setattr(manager_module.os, "kill", kill)
    yield records
    assert strays == [], f"os.kill with a real signal: {strays}"


def sigints(sent) -> list[tuple[str, int, int]]:
    return [r for r in sent if r[0] == "send_signal" and r[2] == signal.SIGINT]


def killpgs(sent) -> list[tuple[str, int, int]]:
    return [r for r in sent if r[0] == "killpg"]


@pytest.fixture
def owned():
    """`sleep 60` processes this test starts, each leading its own session; killed at teardown."""
    procs: list[subprocess.Popen] = []

    def start() -> subprocess.Popen:
        proc = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        procs.append(proc)
        return proc

    yield start
    for proc in procs:
        try:
            REAL_KILLPG(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait(timeout=30)


class StubProc:
    """Popen-shaped, its pid a process the test started. What it is sent is recorded into `sent`
    (the sender) and never delivered. `exited`: poll() says 0 (the child already reaped: I-5a);
    `dies_on_sigint`: a SIGINT makes it exit; `stuck`: poll() stays None and every wait() times
    out (a child that will not die); `on_sigint`: called once a SIGINT is recorded (what the engine
    would do to its run folder)."""

    def __init__(self, pid: int, sent: list, *, exited=False, dies_on_sigint=False, stuck=False,
                 on_sigint=None):
        self.pid, self.sent = pid, sent
        self.returncode = 0 if exited else None
        self.dies_on_sigint, self.stuck, self.on_sigint = dies_on_sigint, stuck, on_sigint

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        if self.returncode is not None:                    # as Popen: a reaped child is not signalled
            return
        self.sent.append(("send_signal", self.pid, sig))
        if self.on_sigint is not None and sig == signal.SIGINT:
            self.on_sigint()
        if self.dies_on_sigint and sig == signal.SIGINT:
            self.returncode = -signal.SIGINT

    def kill(self):
        self.send_signal(signal.SIGKILL)

    def wait(self, timeout=None):
        if self.returncode is not None:
            return self.returncode
        if self.stuck:
            raise subprocess.TimeoutExpired("stub (test)", timeout or 0)
        raise AssertionError("an untimed wait on a stub that never exits")


def plant_own_folder(runs_root: Path, run_id: str = STUB_ID, *, site: str = SITE) -> Path:
    """A run folder as the engine leaves it once a stage has started: run.json `running`, the run's
    tools recorded, an engine.pid that is dead (the slot's proc, not this file, is the engine)."""
    return plant_run(runs_root, run_id, site=site, state="running", tools=SLEEP_TOOLS,
                     stages={"discover": StageState(state="running", started=STARTED),
                             "ports": StageState()})


def hand_slot(m: ScanManager, kind: str, proc, *, site: str = SITE, run_id: str = STUB_ID) -> dict:
    """This console's slot, built by hand around a stub proc (no watcher thread)."""
    slot = {"kind": kind, "site": site, "run_id": run_id, "proc": proc}
    if kind == "quickstart":
        slot.update(remove=(), token=None, new_site=False, use_site=None,
                    log=m.runs_root / QDIR / f"{run_id}.engine.log")
    m._active = slot
    return slot


# --- this console's own runs on the fakes --------------------------------------------------------

class Own:
    """One manager over the test's runs and sites roots that starts real fake runs of either kind."""

    def __init__(self, qs, kind: str, **manager_kwargs):
        self.qs, self.kind = qs, kind
        self.h = qs.build(**manager_kwargs)
        self.m = self.h.manager

    def start(self, env: dict | None = None) -> SimpleNamespace:
        """Start this console's own run with these fake knobs and wait until it is stoppable (a stage
        started, its tool recorded), unless `wait` is False in env (popped)."""
        env = dict(env or {})
        settle = env.pop("wait", True)
        assert wait_until(lambda: self.m._active is None, WAIT), "the previous run still holds the slot"
        if self.kind == "classic":
            for key in [k for k in self.h.env if k != "FAKE_RUNS"]:
                del self.h.env[key]
            self.h.env.update(env)
            site, run_id = self.m.start(request())
            proc = self.h.procs[-1]
        else:
            for key in [k for k in self.qs.launcher.env if k not in ("FAKE_QS_NET", "FAKE_QS_TAG")]:
                del self.qs.launcher.env[key]
            ask = call(self.m)
            self.qs.launcher.env.update(env)
            site = ask["site"]
            run_id = self.m.start_quickstart("confirm", ack=ask["object"]["screen"]["token"],
                                             answer=ask["run_id"])
            proc = self.qs.launcher.procs[-1]
        run = SimpleNamespace(site=site, run_id=run_id, proc=proc,
                              run_dir=self.m.runs_root / site / run_id)
        if settle:
            wait_run(run.run_dir)
            assert wait_until(lambda: self.m.quickstart_phase()["stoppable"], WAIT), "never stoppable"
            # NEXT 580: wait_run returns the moment tool-pgids exists; the fake creates it at its
            # open and writes the pgid only at the write/close. A stop landing in that window (the
            # load flake) leaves no launched tool, and stop_own then confirms a stop it never could
            # check. Wait for the record itself: its line is on disk only once the engine wrote it.
            assert wait_until(lambda: tool_recorded(run.run_dir), WAIT), \
                "the engine never recorded its tool in tool-pgids"
        return run

    def finished(self) -> None:
        assert wait_until(lambda: self.m._active is None, WAIT), "the watcher never freed the slot"


def tool_pgids(run_dir: Path) -> list[int]:
    return [int(x) for x in (run_dir / "tool-pgids").read_text().split() if x.isdigit()]


def run_state(run_dir: Path) -> str:
    return json.loads((run_dir / "run.json").read_text())["state"]


class Results(list):
    """A thread call's return values, plus the exception it raised when it raised (NEXT 580 N-4):
    the fail-closed assert can name the exception instead of leaving it to pytest's unhandled-thread
    warning."""
    error: BaseException | None = None


def in_thread(fn, *args):
    """Run fn in a thread; returns (thread, results list). An exception the call raised is kept in
    `results.error` and the list stays empty, so the caller's named assert can show it."""
    out = Results()

    def run():
        try:
            out.append(fn(*args))
        except Exception as exc:                  # noqa: BLE001 — the assert names it, never swallows it
            out.error = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, out


# --- S1 own slot only ----------------------------------------------------------------------------

@KINDS
def test_stop_own_stops_this_consoles_run(kind, qs, runs_root, sent):
    o = Own(qs, kind, stop_grace=5)
    run = o.start()
    tools = tool_pgids(run.run_dir)
    assert tools and all(alive(p) for p in tools)
    assert o.m.stop_own(run.run_id) == "stopped"
    assert run_state(run.run_dir) == "stopped"
    assert run.proc.poll() is not None
    assert wait_until(lambda: not any(alive(p) for p in tools)), "a tool group outlived the stop"
    o.finished()
    assert o.m.active() is None
    assert sigints(sent) == [("send_signal", run.proc.pid, signal.SIGINT)]


@KINDS
def test_stop_own_refuses_another_id_an_empty_id_and_a_finished_slot(kind, qs, runs_root, sent):
    o = Own(qs, kind)
    done = o.start({"FAKE_FINISH": "1", "wait": False})
    o.finished()
    assert o.m.stop_own(done.run_id) == "stale"              # (e) a finished slot's id
    run = o.start()
    for other in ("20261112_160000", "", done.run_id, f"{run.run_id}-2"):    # (b) another id, (c) empty
        assert o.m.stop_own(other) == "stale", other
    assert sent == []
    assert run.proc.poll() is None and o.m.active() == (run.site, run.run_id)
    assert all(alive(p) for p in tool_pgids(run.run_dir))


@KINDS
def test_stop_own_refuses_a_slot_whose_child_was_reaped(kind, runs_root, owned, sent):
    plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)
    hand_slot(m, kind, StubProc(sleeper.pid, sent, exited=True))
    assert m.stop_own(STUB_ID) == "stale"                    # (f) poll() is 0: reaped, I-5a
    assert sent == []
    assert alive(sleeper.pid)
    assert run_state(runs_root / SITE / STUB_ID) == "running"


def test_stop_own_never_touches_a_run_this_console_did_not_start(qs, plants, runs_root, sent):
    m = qs.build().manager
    script_id = "20261101_090000"
    engine = plants.script_form(runs_root, OTHER_SITE, script_id)       # a CLI run, live, with a tool
    their_tools = tool_pgids(runs_root / OTHER_SITE / script_id)
    assert their_tools, "the planted run recorded no tool"
    caller = plants.module_form()                                       # a live quickstart call ...
    marker_id = "20261101_080000"
    marker = call_paths(runs_root, marker_id).pid                       # ... its marker in .quickstart/
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(f"{caller.pid}\n")
    assert m.quickstart_phase()["here"] is False
    for their in (script_id, marker_id):
        assert m.stop_own(their) == "stale", their
    assert sent == []
    for pid in (engine.pid, caller.pid, *their_tools):
        assert alive(pid), pid
    assert run_state(runs_root / OTHER_SITE / script_id) == "running"


# --- S2, S3: exactly this run's groups, never a pid from a file --------------------------------------

@KINDS
def test_a_forced_stop_kills_exactly_this_runs_groups(kind, qs, runs_root, owned, sent):
    """The other folder's group is a `sleep` the run recorded as its tool, so only the folder decides.
    The leader check (a recycled pid) is pinned by the unit tests in tests/test_manager.py:485-503
    (`test_a_reused_pid_is_not_killed_and_says_so`, `..._no_longer_leads_its_own_session_...`), not
    here with a `sleep` decoy: the fakes record `sleep` as the run's tool, so correct code kills one
    (I-3).

    r1 n5: the decoy run.json stays `running` over a live engine-argv process, planted after this console's own start
    so it is no refused start. A forced stop that wrote `stopped` into another folder would now be caught (the check
    the old `stopped` decoy gave up).

    The live engine-argv process is tests/fake_quickstart.py held before it does anything (FAKE_QS_HOLD names a file
    this test never creates): under P3-C2-25N only a repo fake may be launched with `-m scanengine.cli` in its argv
    (tests/conftest.py), and is_engine_argv reads the fakes' argv as an engine on purpose. Its cmdline is exactly the
    engine's, it writes nothing while held, and this test kills it at the end."""
    o = Own(qs, kind, stop_grace=0.5)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})
    other = plant_own_folder(runs_root, OTHER_ID, site=OTHER_SITE)
    fake = Path(__file__).resolve().parent / "fake_quickstart.py"
    decoy_engine = subprocess.Popen([sys.executable, str(fake), "-m", "scanengine.cli", "quickstart",
                                     "--json", "--site-per-network", "--run-id", OTHER_ID],
                                    env={**os.environ, "SCAN_RUNS_DIR": str(runs_root),
                                         "SCAN_SITES_DIR": str(runs_root),
                                         "FAKE_QS_HOLD": str(other / "never-created")},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        (other / "engine.pid").write_text(f"{decoy_engine.pid}\n")
        theirs = owned()
        (other / "tool-pgids").write_text(f"{theirs.pid}\n")
        ours = tool_pgids(run.run_dir)
        assert o.m.stop_own(run.run_id) == "stopped"
        assert wait_until(lambda: not any(alive(p) for p in ours)), "a group of this run survived"
        assert alive(theirs.pid), "a group of another run folder was killed"
        assert alive(decoy_engine.pid), "another run folder's live engine was killed"
        assert o.m._is_engine(decoy_engine.pid, record=None) is True                  # a live engine-argv process
        assert ("killpg", run.proc.pid, signal.SIGKILL) in sent          # the forced path ran
        assert all(pid != theirs.pid for _, pid, _ in sent)
        assert all(pid != decoy_engine.pid for _, pid, _ in sent)
        assert run_state(other) == "running"                             # its run.json untouched
    finally:
        try:
            REAL_KILLPG(decoy_engine.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            decoy_engine.wait(timeout=WAIT)
        except subprocess.TimeoutExpired:
            decoy_engine.kill()
        decoy_engine.wait(timeout=30)


def test_stop_own_kills_a_leaderless_group_before_it_says_stopped(runs_root, forked_group, owned, sent):
    """NEXT 190 (a): the recorded group's leader is gone while its forked worker still runs. Stop
    must reach the worker and see it gone before it answers stopped (the leader-only check missed it)."""
    pgid, child = forked_group()
    tools = {"python": {"path": sys.executable, "version": None, "privileged": False}}
    run_dir = plant_run(runs_root, STUB_ID, site=SITE, state="running", tools=tools,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "tool-pgids").write_text(f"{pgid}\n")
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.5)
    hand_slot(m, "classic", StubProc(sleeper.pid, sent, dies_on_sigint=True))
    assert m.stop_own(STUB_ID) == "stopped"
    assert wait_until(lambda: not alive(child), 5), "the leaderless group's member survived the stop"
    assert ("killpg", pgid, signal.SIGKILL) in sent
    assert run_state(run_dir) == "stopped"


def test_stop_own_never_says_stopped_while_an_unproved_member_lives(runs_root, forked_group, owned, sent):
    """Pen ruling Q1 (fail closed): a live member in the recorded session that started with the run
    but cannot be proved is never signalled, and Stop answers not_stopped with the named sentence —
    never stopped. The member lives on; the failed stop's record keeps the refusal."""
    pgid, child = forked_group()
    started = (datetime.now().astimezone() - timedelta(minutes=5)).isoformat()
    run_dir = plant_run(runs_root, STUB_ID, site=SITE, state="running", tools=SLEEP_TOOLS,
                        started=started,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "tool-pgids").write_text(f"{pgid}\n")
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.5)
    hand_slot(m, "classic", StubProc(sleeper.pid, sent, dies_on_sigint=True))
    assert m.stop_own(STUB_ID) == "not_stopped"
    assert alive(child), "the unproved member was signalled"
    assert ("killpg", pgid, signal.SIGKILL) not in sent
    assert m.quickstart_phase()["stop_failed"] is True
    m._active = None                                # what the watcher does once the child has exited
    phase = m.quickstart_phase()
    assert phase["stop_failed"] is True and phase["stop_note"] == manager_module.TOOL_LEFT_RUNNING
    assert m.last_stop_failed is not None           # the refusal outlives the stop


@KINDS
def test_stop_own_signals_only_its_own_proc_never_a_pid_from_a_file(kind, qs, runs_root, owned, sent):
    o = Own(qs, kind, stop_grace=0.5)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})                       # the killpg branch runs
    decoy = owned()                                                  # leads its own session
    assert o.m.quickstart_phase()["stoppable"] is True               # the site cached, stoppable
    (run.run_dir / "engine.pid").write_text(f"{decoy.pid}\n")
    call_paths(runs_root, run.run_id).pid.write_text(f"{decoy.pid}\n")
    assert o.m.stop_own(run.run_id) == "stopped"
    assert alive(decoy.pid), "the decoy a file named was signalled"
    assert all(pid != decoy.pid for _, pid, _ in sent), sent
    assert sigints(sent) == [("send_signal", run.proc.pid, signal.SIGINT)]
    assert run.proc.poll() is not None


# --- S4, S15: fail closed ---------------------------------------------------------------------------

def stuck_slot(runs_root, kind, owned, sent, monkeypatch):
    """A slot whose child will not die, with the group kills replaced by recorders."""
    plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1, post_grace=0.2)
    stub = StubProc(sleeper.pid, sent, stuck=True)
    hand_slot(m, kind, stub)
    groups, tools = [], []
    monkeypatch.setattr(manager_module, "_kill_group", groups.append)
    monkeypatch.setattr(manager_module, "kill_tool_groups",
                        lambda run_dir, tools_, skip=frozenset(), pending=None, *, started:
                        tools.append(run_dir) or [])
    return SimpleNamespace(m=m, stub=stub, sleeper=sleeper, groups=groups, tools=tools)


@KINDS
def test_a_child_that_will_not_die_is_not_stopped(kind, runs_root, owned, sent, monkeypatch):
    s = stuck_slot(runs_root, kind, owned, sent, monkeypatch)
    assert s.m.stop_own(STUB_ID) == "not_stopped"
    assert sigints(sent) == [("send_signal", s.stub.pid, signal.SIGINT)]
    assert s.groups == [s.stub.pid]                                   # the forced path was tried
    phase = s.m.quickstart_phase()
    assert phase["stop_failed"] is True and phase["stopping"] is True
    assert phase["stop_phase"] is None                                # no stop runs now: N-2
    assert s.m.stop_own(STUB_ID) == "stopping"                        # a second Stop is refused
    assert len(sigints(sent)) == 1
    assert alive(s.sleeper.pid)


@KINDS
def test_classic_stop_still_returns_true_when_not_stopped(kind, runs_root, owned, sent, monkeypatch):
    s = stuck_slot(runs_root, kind, owned, sent, monkeypatch)
    assert s.m.stop(SITE, STUB_ID) is True                            # as today (G5)
    assert s.m.quickstart_phase()["stop_failed"] is True
    assert sigints(sent) == [("send_signal", s.stub.pid, signal.SIGINT)]


# --- S8 no stop before it is stoppable ---------------------------------------------------------------

def test_no_stop_before_it_is_stoppable(qs, runs_root, owned, sent, tmp_path):
    # (a) a quickstart call held before its folder
    o = Own(qs, "quickstart", stop_grace=5)
    hold = tmp_path / "go"
    run = o.start({"FAKE_QS_HOLD": str(hold), "wait": False})
    assert o.m.stop_own(run.run_id) == "not_started"
    assert sent == [] and run.proc.poll() is None
    assert o.m.quickstart_phase()["stoppable"] is False
    hold.touch()
    wait_run(run.run_dir)
    assert wait_until(lambda: o.m.quickstart_phase()["stoppable"], WAIT)
    assert wait_until(lambda: tool_recorded(run.run_dir), WAIT), \
        "the engine never recorded its tool in tool-pgids"
    assert o.m.stop_own(run.run_id) == "stopped"
    o.finished()

    # (b) a classic slot (a stub, a test-owned pid) with no folder
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)
    hand_slot(m, "classic", StubProc(sleeper.pid, sent, dies_on_sigint=True))
    before = list(sent)
    assert m.stop_own(STUB_ID) == "not_started"
    assert sent == before and alive(sleeper.pid)
    assert m.quickstart_phase()["stoppable"] is False
    plant_own_folder(runs_root)                                       # now a stage has started
    assert m.quickstart_phase()["stoppable"] is True
    assert m.stop_own(STUB_ID) == "stopped"
    assert sigints(sent)[-1] == ("send_signal", sleeper.pid, signal.SIGINT)
    assert run_state(runs_root / SITE / STUB_ID) == "stopped"
    m._active = None

    # (c) a folder and run.json with no stage started yet (the engine's first second), both kinds
    for kind in ("classic", "quickstart"):
        o = Own(qs, kind, stop_grace=5)
        run = o.start({"FAKE_LATE_HANDLER": "3", "wait": False})
        assert wait_until(lambda: (run.run_dir / "run.json").is_file(), WAIT)
        assert run_state(run.run_dir) == "running"
        before = list(sent)
        assert o.m.stop_own(run.run_id) == "not_started", kind
        assert sent == before and run.proc.poll() is None
        assert o.m.quickstart_phase()["stoppable"] is False
        wait_run(run.run_dir)
        assert wait_until(lambda: o.m.quickstart_phase()["stoppable"], WAIT)
        assert wait_until(lambda: tool_recorded(run.run_dir), WAIT), \
            "the engine never recorded its tool in tool-pgids"
        assert o.m.stop_own(run.run_id) == "stopped", kind
        o.finished()


# --- S9 one stop at a time ---------------------------------------------------------------------------

@KINDS
def test_two_stops_send_one_sigint(kind, qs, runs_root, sent):
    o = Own(qs, kind, stop_grace=2)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})
    gate = threading.Barrier(2)
    results: list[str] = []

    def stop_once():
        gate.wait(10)
        results.append(o.m.stop_own(run.run_id))

    threads = [threading.Thread(target=stop_once, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    assert wait_until(lambda: sigints(sent), WAIT), "no SIGINT was sent"
    third, classic = in_thread(o.m.stop, run.site, run.run_id)       # only after the first SIGINT
    for t in (*threads, third):
        t.join(60)
    assert sorted(results) == ["stopped", "stopping"]
    assert classic == [True]
    assert sigints(sent) == [("send_signal", run.proc.pid, signal.SIGINT)]


# --- r1 n1 (critical review 0a36ce73): no stop overwrites another's record ---------------------------

CLEANUP = {"site": OTHER_SITE, "run_id": OTHER_ID, "kind": None}     # a dead-engine cleanup's `_stop_running`


@KINDS
def test_r1_n1_a_stop_of_our_own_run_never_overwrites_a_cleanup_still_out(kind, runs_root, owned, sent):
    """r1 n1: while a stale cleanup waits (`_stop_running` names it, kind None), stop_own of this console's
    own run answers `stop_out` (round 2, nit 3: its own accurate words, never "this scan is already being
    stopped") and sends nothing; the direct stop() answers True without signalling; neither overwrites the
    cleanup's own record (its finally clears it)."""
    plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)
    hand_slot(m, kind, StubProc(sleeper.pid, sent, dies_on_sigint=True))
    m._stop_running = CLEANUP
    assert m.stop_own(STUB_ID) == "stop_out"
    assert sent == [] and alive(sleeper.pid)
    assert m._stop_running is CLEANUP
    assert m.stop(SITE, STUB_ID) is True
    assert sent == [] and alive(sleeper.pid)
    assert m._stop_running is CLEANUP
    assert run_state(runs_root / SITE / STUB_ID) == "running"


def test_r1_n1_a_stop_sequence_clears_only_its_own_record(runs_root, owned, sent, monkeypatch):
    """r1 n1: `_run_stop_sequence` clears `_stop_running` only when it is the record of the slot it stopped; a
    cleanup's record is left alone, and the failed-stop record it writes is the slot's own (never a kind None)."""
    plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)
    slot = hand_slot(m, "classic", StubProc(sleeper.pid, sent, dies_on_sigint=True))
    run_dir = runs_root / SITE / STUB_ID
    monkeypatch.setattr(m, "_stop_sequence", lambda slot, proc, run_dir: "stopped")
    m._stop_running = CLEANUP
    assert m._run_stop_sequence(slot, slot["proc"], run_dir) == "stopped"
    assert m._stop_running is CLEANUP                                  # another stop's record is not ours to clear
    m._stop_running = m._stop_record(slot)
    monkeypatch.setattr(m, "_stop_sequence", lambda slot, proc, run_dir: None)
    assert m._run_stop_sequence(slot, slot["proc"], run_dir) is None
    assert m._stop_running is None
    assert m.last_stop_failed == {"site": SITE, "run_id": STUB_ID, "kind": "classic", "launched": False}


# --- S11 stopped means the tools are gone ------------------------------------------------------------

@KINDS
def test_stopped_means_no_tool_left(kind, qs, runs_root, sent, monkeypatch):
    o = Own(qs, kind, stop_grace=5)
    run = o.start({"FAKE_LEAVE_TOOL": "1"})
    left = tool_pgids(run.run_dir)
    assert o.m.stop_own(run.run_id) == "stopped"
    assert not any(alive(p) for p in left), "the group the engine left is still alive"
    assert all(("killpg", p, signal.SIGKILL) in sent for p in left)     # the after-exit sweep
    assert run_state(run.run_dir) == "stopped"
    o.finished()

    run = o.start({"FAKE_LEAVE_TOOL": "1"})
    left = tool_pgids(run.run_dir)
    monkeypatch.setattr(o.m, "_kill_tool_groups", lambda run_dir, **kw: "")   # no sweep
    assert o.m.stop_own(run.run_id) == "not_stopped"
    assert all(alive(p) for p in left)
    assert o.m._active is None or o.m.quickstart_phase()["stop_failed"] is True


# --- S13 the post-scan wait --------------------------------------------------------------------------

def record_phases(m: ScanManager, monkeypatch) -> list:
    """Every stop phase the manager sets, in order, recorded where it is set (NEXT 375): a poll of
    quickstart_phase() every 20 ms missed `signalled` when the machine was loaded for longer than stop_grace."""
    seen: list = []
    real = m._set_stop_phase

    def record(slot, phase):
        if not seen or seen[-1] != phase:
            seen.append(phase)
        return real(slot, phase)
    monkeypatch.setattr(m, "_set_stop_phase", record)
    return seen


def stop_watching(m: ScanManager, run_id: str, seen: list) -> SimpleNamespace:
    """stop_own in a thread joined on WAIT; the stop_phase values it set (`seen`, from
    record_phases), in order. A stop that never returns fails closed here with the phases it had
    reached, never hanging the test to its own timeout (NEXT 576 Q1, NEXT 580)."""
    seen.clear()
    began = time.monotonic()
    t, out = in_thread(m.stop_own, run_id)
    t.join(WAIT)
    assert not t.is_alive(), f"the stop never came back: phases {list(seen)}"
    assert out, f"the stop raised, no result: {out.error!r}; phases {list(seen)}"
    return SimpleNamespace(result=out[0], phases=list(seen), took=time.monotonic() - began)


@KINDS
def test_post_scan_wait(kind, qs, runs_root, owned, sent, monkeypatch, tmp_path):
    """NEXT 560: the cases that need the engine in analyse when stop_grace ends run that stop on a FakeClock
    (GatedStop): stop_grace ends only once the fake has stopped its tool and saved analyse, and post_grace only when
    the test moves the clock. On the wall clock a fake descheduled for longer than stop_grace after its SIGINT was
    still in its scan stage then, so it was forced: killed in the first case, phases ['signalled'] in the last."""
    o = Own(qs, kind, stop_grace=0.5)
    seen = record_phases(o.m, monkeypatch)
    clock = FakeClock()

    # analyse with no tool alive: waited on, not killed, until the engine writes stopped and exits
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)
    g.saw("wait")
    g.saw("wait")                                        # looked at again past stop_grace: still waited on
    assert killpgs(sent) == [], "the post-scan wait killed an engine that was finishing its report"
    g.step()                                             # the engine ends analyse and exits
    assert g.end() == "stopped"
    assert killpgs(sent) == [], "the post-scan wait killed an engine that was finishing its report"
    assert seen == ["signalled", "finishing_report"]                  # G3
    state = RunState.load(g.run.run_dir)
    assert state.state == "stopped" and state.stages["analyse"].reason == "interrupted"   # the fake's
    o.finished()
    monkeypatch.setattr(manager_module, "time", time)   # the next two cases are forced on the wall clock

    # analyse with a tool group of the run alive: forced after stop_grace
    run = o.start({"FAKE_POST_STAGE": "analyse:30"})
    tool = owned()
    with open(run.run_dir / "tool-pgids", "a") as pgids:
        pgids.write(f"{tool.pid}\n")
    stop = stop_watching(o.m, run.run_id, seen)
    assert stop.result == "stopped" and stop.took < 10
    assert ("killpg", run.proc.pid, signal.SIGKILL) in sent
    assert wait_until(lambda: not alive(tool.pid))
    o.finished()

    # between two stages, no tool alive: forced after stop_grace (G6)
    sent.clear()
    run = o.start({"FAKE_POST_STAGE": "between:30"})
    stop = stop_watching(o.m, run.run_id, seen)
    assert stop.result == "stopped" and stop.took < 10
    assert ("killpg", run.proc.pid, signal.SIGKILL) in sent
    assert "finishing_report" not in stop.phases
    o.finished()

    # analyse past post_grace: forced then, and not before (the FakeClock is moved short of it, then past it)
    sent.clear()
    seen.clear()
    o.m.post_grace = 2
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)   # never opened: analyse runs until killed
    g.saw("wait")
    clock.advance(1.39)                                  # 1.9 s after the SIGINT: short of post_grace
    g.saw("wait")
    g.saw("wait")                                        # a whole pass on 1.9 s: still waited on
    assert killpgs(sent) == [], "forced before post_grace"
    clock.advance(0.2)                                   # 2.1 s: past post_grace
    assert g.end() == "stopped"
    assert ("killpg", g.run.proc.pid, signal.SIGKILL) in sent
    assert seen == ["signalled", "finishing_report"]
    assert RunState.load(g.run.run_dir).stages["analyse"].reason.startswith(manager_module.KILLED_BY_CONSOLE)


# --- S14 a scan that finishes during the stop ----------------------------------------------------------

@KINDS
def test_a_scan_that_finishes_during_the_stop_is_done(kind, qs, runs_root, sent):
    o = Own(qs, kind, stop_grace=5)
    run = o.start({"FAKE_DONE_ON_SIGINT": "1"})
    assert o.m.stop_own(run.run_id) == "done"
    assert run_state(run.run_dir) == "done"
    assert killpgs(sent) == []


# --- S10 a stopped quickstart call is not a no-answer ------------------------------------------------

def test_a_stopped_quickstart_call_is_not_a_no_answer(qs, runs_root, sent, monkeypatch):
    """NEXT 576: every wait is bounded and fails closed with the state it was in. The answered half
    ends on the child's own answer on the manager's FakeClock (the 563 pattern): the fake prints
    `ran` on the SIGINT and exits - the event the stop must end on - so stop_grace never runs out
    on the wall clock and a loaded machine that did not schedule the fake inside 0.5 s cannot have
    the console SIGKILL it before it answers (the 5 Dec suite: killpg SIGKILL of the engine, stage
    "killed by console", last_answer None). The no-answer half stays on the real clock:
    FAKE_IGNORE_SIGINT makes the console's own SIGKILL its only end, whatever the load."""
    o = Own(qs, "quickstart", stop_grace=0.5)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})                       # killed: it prints nothing
    t, out = in_thread(o.m.stop_own, run.run_id)
    no_answer = []
    deadline = time.monotonic() + WAIT
    while (t.is_alive() or o.m._active is not None) and time.monotonic() < deadline:
        phase = o.m.quickstart_phase()
        held = o.m.last_answer
        if phase["phase"] == "answered" and (held is None or held.get("object") is None):
            no_answer.append(phase)
        time.sleep(0.02)
    t.join(max(0.0, deadline - time.monotonic()))
    assert not t.is_alive(), f"the stop never came back: state {o.m.quickstart_phase()}"
    assert out, f"the stop raised, no result: {out.error!r}; state {o.m.quickstart_phase()}"
    o.finished()
    assert out == ["stopped"]
    assert no_answer == [], "a stopped call read as one that stopped before answering"
    assert o.m.last_error is None
    assert o.m.last_answer is None
    assert o.m.quickstart_phase()["phase"] == "idle"

    run = o.start()                                                   # it prints `ran` on SIGINT
    monkeypatch.setattr(manager_module, "time", FakeClock())          # NEXT 576: ends on the child's own exit
    t, out = in_thread(o.m.stop_own, run.run_id)
    t.join(WAIT)
    assert not t.is_alive(), f"the stop never came back: state {o.m.quickstart_phase()}"
    assert out, f"the stop raised, no result: {out.error!r}; state {o.m.quickstart_phase()}"
    assert out == ["stopped"]
    o.finished()
    assert wait_until(lambda: o.m.last_answer is not None, WAIT), "the answering call's answer was never held"
    assert o.m.last_answer["run_id"] == run.run_id
    assert o.m.last_answer["object"]["status"] == "ran"
    assert o.m.last_error is None


# --- M-3 one sequence for both entry points ----------------------------------------------------------

@KINDS
def test_classic_stop_of_own_slot_runs_the_same_sequence(kind, qs, runs_root, sent):
    o = Own(qs, kind, stop_grace=3)
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})
    t, out = in_thread(o.m.stop, run.site, run.run_id)
    assert wait_until(lambda: sigints(sent), WAIT)
    slot = o.m._active
    assert slot["stopping"] is True and slot["stopped_by_operator"] is True
    before = list(sent)
    assert o.m.stop_own(run.run_id) == "stopping"
    assert sent == before
    t.join(60)
    assert out == [True]
    assert sigints(sent) == [("send_signal", run.proc.pid, signal.SIGINT)]
    assert run_state(run.run_dir) == "stopped"


# --- the phase fields (NEXT 119, Review Focus 4) -------------------------------------------------------

CLEAR = {"stopping": False, "stop_failed": False, "stop_phase": None}


@KINDS
def test_phase_carries_kind_stoppable_stopping(kind, qs, plants, runs_root, owned, sent, tmp_path):
    o = Own(qs, kind, stop_grace=2)
    if kind == "quickstart":                                          # own `starting`: held, no folder
        hold = tmp_path / "go"
        run = o.start({"FAKE_QS_HOLD": str(hold), "wait": False})
        phase = o.m.quickstart_phase()
        assert phase["phase"] == "starting" and phase["here"] is True
        assert phase["kind"] == "quickstart" and phase["stoppable"] is False
        assert {k: phase[k] for k in CLEAR} == CLEAR
        hold.touch()
        wait_run(run.run_dir)
        assert wait_until(lambda: o.m.quickstart_phase()["stoppable"], WAIT)
        assert wait_until(lambda: tool_recorded(run.run_dir), WAIT), \
            "the engine never recorded its tool in tool-pgids"
        assert o.m.stop_own(run.run_id) == "stopped"
        o.finished()
    else:                                                             # a classic slot, no folder yet
        sleeper = owned()
        m = ScanManager(runs_root, clock=CLOCK)
        hand_slot(m, "classic", StubProc(sleeper.pid, sent))
        phase = m.quickstart_phase()
        assert phase["phase"] == "starting" and phase["here"] is True
        assert phase["kind"] == "classic" and phase["stoppable"] is False
        assert {k: phase[k] for k in CLEAR} == CLEAR

    sent.clear()
    run = o.start({"FAKE_IGNORE_SIGINT": "1"})
    phase = o.m.quickstart_phase()
    assert phase["phase"] == "running" and phase["kind"] == kind and phase["stoppable"] is True
    assert {k: phase[k] for k in CLEAR} == CLEAR

    t, out = in_thread(o.m.stop_own, run.run_id)                     # a forced stop under way
    assert wait_until(lambda: sigints(sent), WAIT)
    # `sent` records before the real send, and the phase is set once send_signal returns (N-1)
    assert wait_until(lambda: o.m.quickstart_phase()["stop_phase"] == "signalled", WAIT)
    began = time.monotonic()
    phase = o.m.quickstart_phase()
    assert time.monotonic() - began < 1.0, "the phase read waited on the stop"
    assert phase["stopping"] is True and phase["stop_phase"] == "signalled"
    assert phase["kind"] == kind and phase["stop_failed"] is False
    t.join(60)
    assert out == ["stopped"]
    o.finished()

    outside = qs.build().manager                                     # a run this console did not start
    plants.script_form(runs_root, OTHER_SITE, "20261101_090000")
    phase = outside.quickstart_phase()
    assert phase["phase"] == "running" and phase["here"] is False
    assert phase["kind"] is None and phase["stoppable"] is False
    assert {k: phase[k] for k in CLEAR} == CLEAR


# --- the fix round of the Task 1 xhigh review (566c2da): I-1, M-1, M-2, M-3 ---------------------------

class FakeClock:
    """The manager's own clock (NEXT 375): `monotonic` moves only when the test says, `sleep` yields briefly and
    moves nothing, so how long a gap "lasted" to stop_own is what the test advanced, never how loaded the machine
    was. Each pause it is asked for is also recorded (`asked`), so a test can pin how long the stop itself waits
    between passes (NEXT 560). Anything else on `time` is the real one."""

    def __init__(self):
        self.now = 1000.0
        self.asked: list = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.asked.append(seconds)
        time.sleep(0.002)

    def advance(self, seconds):
        self.now += seconds

    def __getattr__(self, name):
        return getattr(time, name)


class GatedStop:
    """stop_own on a run whose fake engine holds each FAKE_POST_STAGE step (`:g`) until `step()` opens its gate,
    under a FakeClock; `saw(what)` waits until the manager has looked at the run again and found `what`."""

    def __init__(self, o, monkeypatch, tmp_path, spec, clock):
        self.o, self.clock, self.gate = o, clock, tmp_path / "post-gate"
        self.gate.write_text("0")
        self.looked: list = []
        self.look_lock = threading.Lock()       # NEXT 567 a: a test's append and a look never interleave
        self.asked_at: list = []                # NEXT 567 b r2: per look, the pauses asked before it
        real = o.m._post_scan_state

        def look(run_dir, **kw):
            with self.look_lock:                # the read and its record are one step, so a look a test sees is complete
                got = real(run_dir, **kw)
                self.looked.append(got)
                self.asked_at.append(len(clock.asked))
            return got
        monkeypatch.setattr(o.m, "_post_scan_state", look)
        self.run = o.start({"FAKE_POST_STAGE": spec, "FAKE_POST_GATE": str(self.gate)})
        self.opened = 0
        self.thread, self.out = in_thread(o.m.stop_own, self.run.run_id)
        assert wait_until(lambda: o.m.quickstart_phase()["stop_phase"] == "signalled", WAIT)
        # the engine has stopped its tool and is in its first post-scan step (a "force" look is a tool still alive)
        assert wait_until(lambda: real(self.run.run_dir) != "force", WAIT), "the engine never got to its post-scan steps"
        clock.advance(o.m.stop_grace + 0.01)          # stop_grace over: the post-scan wait begins

    def saw(self, what: str) -> None:
        mark = len(self.looked)
        assert wait_until(lambda: what in self.looked[mark:], WAIT), f"the manager never saw {what!r} again; it looked {self.looked[mark:][-5:]} ({len(self.looked)} looks)"

    def step(self) -> None:
        self.opened += 1
        self.gate.write_text(str(self.opened))

    def end(self):
        self.thread.join(WAIT)
        assert not self.thread.is_alive(), "stop_own never returned"
        return self.out[0]


@KINDS
def test_a_short_gap_between_post_scan_stages_is_waited_on(kind, qs, runs_root, sent, monkeypatch, tmp_path):
    """I-1 (P2-T1-I1-26N): the engine saves run.json between vulns and analyse; a read in that gap
    (no stage running) must not SIGKILL it. A gap shorter than BETWEEN_GRACE: waited on; one that lasts
    it: forced. Two short gaps with a stage between: waited on, the gap's clock starts again (F-2).
    NEXT 375: the gaps are held by a gate file and measured on a FakeClock, not slept, so a loaded machine
    cannot lengthen one: the old 0.3 s sleeps were forced when the engine was descheduled for 0.5 s."""
    # the spec's own numbers (safety read b6e1ed2f MUST-1), never derived from BETWEEN_GRACE: a 0.3 s gap is waited on,
    # a 1.2 s one is forced, so a BETWEEN_GRACE moved to 0.01 or 5.0 fails here
    short = 0.3
    o = Own(qs, kind, stop_grace=0.5)
    clock = FakeClock()
    monkeypatch.setattr(manager_module, "time", clock)

    g = GatedStop(o, monkeypatch, tmp_path, "vulns:g,between:g,analyse:g", clock)
    g.saw("wait")                                        # vulns running
    g.step()
    g.saw("between")                                     # the save gap, seen by the manager
    g.saw("between")                                     # n1: looked at again, so its gap clock has started
    clock.advance(short)
    g.saw("between")                                     # still in the gap, looked at again, still waited on
    assert killpgs(sent) == [], "a save gap between two post-scan stages ended the wait"
    g.step()
    g.saw("wait")                                        # analyse running
    g.step()                                             # the engine ends (analyse interrupted, run stopped)
    assert g.end() == "stopped"
    assert killpgs(sent) == [], "a save gap between two post-scan stages ended the wait"
    assert RunState.load(g.run.run_dir).stages["analyse"].reason == "interrupted"     # the fake's own end
    o.finished()

    g = GatedStop(o, monkeypatch, tmp_path, "vulns:g,between:g,vulns:g,between:g,analyse:g", clock)
    g.saw("wait")
    g.step()
    g.saw("between")
    g.saw("between")                                     # n1
    clock.advance(short)
    g.step()
    g.saw("wait")
    g.step()
    g.saw("between")                                     # a second gap: its own clock, not the first one's
    g.saw("between")                                     # n1
    clock.advance(short)                                 # 2 x short is past BETWEEN_GRACE in all
    g.saw("between")
    assert killpgs(sent) == [], "the gap's clock did not start again"
    g.step()
    g.saw("wait")
    g.step()
    assert g.end() == "stopped" and killpgs(sent) == [], "the gap's clock did not start again"
    o.finished()

    sent.clear()
    g = GatedStop(o, monkeypatch, tmp_path, "vulns:g,between:g,analyse:g", clock)
    g.saw("wait")
    g.step()
    g.saw("between")
    g.saw("between")                                     # n1
    clock.advance(1.2)                                   # the spec's 1.2 s gap with no stage: forced (G6)
    assert g.end() == "stopped"
    assert ("killpg", g.run.proc.pid, signal.SIGKILL) in sent
    o.finished()


@KINDS
def test_a_tool_that_appears_during_the_wait_forces_at_once(kind, qs, runs_root, owned, sent, monkeypatch, tmp_path):
    """M-2 (a): the post-scan check is made on every pass, not once. The tool's pgid is appended and the look mark
    taken under GatedStop's look lock, so no look is in flight across the append: the FIRST look recorded after it
    read tool-pgids with the tool there, and it must force (exactly one "force", first); a pass that looked N more
    times before noticing fails here.
    NEXT 560: stop_grace ends on a FakeClock (GatedStop) only once the fake has stopped its tool and saved analyse; on
    the wall clock a fake descheduled for longer than stop_grace after its SIGINT was still in its scan stage then, and
    the stop was forced before finishing_report (the flake at the wait below). The clock never moves again, so the
    kill can only come from a pass's own check, never from post_grace.
    NEXT 567: the pause window runs from the last look before the tool appeared to the stop's own answer: GatedStop
    records at each look how many pauses had been asked, and the test takes the last such mark under the same lock, so
    the waiting loop's own pause after that look (app/manager.py:1592, 0.1 s; a 3.0 s one fails) is caught as well as
    the kill path's sweep pauses (0.05 s each; a 1.0 s one fails). The passes that finished before that last look are
    out of the window, and no wall-clock bound measures how loaded the machine was (P9)."""
    o = Own(qs, kind, stop_grace=0.5)
    clock = FakeClock()
    monkeypatch.setattr(manager_module, "time", clock)
    g = GatedStop(o, monkeypatch, tmp_path, "analyse:g", clock)   # never opened: analyse runs until killed
    run = g.run
    assert wait_until(lambda: o.m.quickstart_phase()["stop_phase"] == "finishing_report", WAIT)
    g.saw("wait")
    g.saw("wait")                                        # looked at again in analyse: still waited on
    assert killpgs(sent) == []
    tool = owned()
    with g.look_lock:                                    # NEXT 567 a: no look is in flight while the tool appears
        asked0 = g.asked_at[-1]                          # NEXT 567 b r2: the mark at the last look before the append (that pass's own pause included)
        with open(run.run_dir / "tool-pgids", "a") as pgids:
            pgids.write(f"{tool.pid}\n")
        mark = len(g.looked)
    assert wait_until(lambda: ("killpg", run.proc.pid, signal.SIGKILL) in sent, WAIT), \
        "the stop never forced once a live tool appeared"
    after = g.looked[mark:]                              # every look that read the folder once the tool was there
    assert after.count("force") == 1 and after[0] == "force", \
        f"the first look after the live tool appeared did not force: {after[:5]}"   # M-2 (a): checked on every pass
    assert g.end() == "stopped"                          # the stop's own answer: every pause it asked is in the window
    pauses = clock.asked[asked0:]                        # the pauses asked from the last look before the append to that answer
    assert max(pauses, default=0) <= 0.5, pauses         # M-2a "forces at once": one pass waits <= 0.5 s, faked or not
    assert wait_until(lambda: not alive(tool.pid))


def plant_post_scan_folder(runs_root: Path, **run_json) -> Path:
    """A run folder in its post-scan stage (analyse running), run.json fields replaced as given."""
    run_dir = plant_run(runs_root, STUB_ID, site=SITE, state="running", tools=SLEEP_TOOLS,
                        stages={"discover": StageState(state="done", started=STARTED),
                                "analyse": StageState(state="running", started=STARTED)})
    if run_json:
        doc = json.loads((run_dir / "run.json").read_text())
        doc.update(run_json)
        (run_dir / "run.json").write_text(json.dumps(doc))
    return run_dir


def recorded_kills(monkeypatch) -> SimpleNamespace:
    groups, tools = [], []
    monkeypatch.setattr(manager_module, "_kill_group", groups.append)
    monkeypatch.setattr(manager_module, "kill_tool_groups",
                        lambda run_dir, tools_, skip=frozenset(), pending=None, *, started:
                        tools.append(run_dir) or [])
    return SimpleNamespace(groups=groups, tools=tools)


@KINDS
def test_a_post_scan_check_that_raises_still_forces(kind, runs_root, owned, sent, monkeypatch):
    """M-1: anything the post-scan check raises forces the stop; it never skips the kill."""
    plant_post_scan_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1, post_grace=30)
    stub = StubProc(sleeper.pid, sent, stuck=True)
    hand_slot(m, kind, stub)
    kills = recorded_kills(monkeypatch)
    assert m.quickstart_phase()["stoppable"] is True

    def boom(*_):
        raise RuntimeError("a check that breaks")
    monkeypatch.setattr(manager_module, "_live_tool_groups", boom)
    began = time.monotonic()
    assert m.stop_own(STUB_ID) == "not_stopped"            # the stub never dies: fail closed
    assert kills.groups == [stub.pid], "the forced kill was skipped"
    assert time.monotonic() - began < 15                  # not the 30 s post_grace
    phase = m.quickstart_phase()
    assert phase["stop_failed"] is True and phase["stop_phase"] is None


@KINDS
def test_a_junk_run_json_is_not_stoppable_and_a_junk_tools_still_forces(kind, runs_root, owned, sent,
                                                                         monkeypatch):
    """M-1: `stages: []` makes no poll raise (not stoppable); `tools: ["x"]` raises nowhere in the force
    (it records no tool: a run in a scan stage is forced at stop_grace)."""
    run_dir = plant_post_scan_folder(runs_root, stages=[])
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1, post_grace=30)
    hand_slot(m, kind, StubProc(sleeper.pid, sent, stuck=True))
    assert m.quickstart_phase()["stoppable"] is False
    assert m.stop_own(STUB_ID) == "not_started" and sent == []

    shutil.rmtree(run_dir)                                   # a scan stage running, `tools: []`
    run_dir = plant_own_folder(runs_root)
    doc = json.loads((run_dir / "run.json").read_text())
    doc["tools"] = ["x"]                    # no mapping: the pre-fix _tool_exes raised here (F-4)
    (run_dir / "run.json").write_text(json.dumps(doc))
    kills = recorded_kills(monkeypatch)
    assert m.quickstart_phase()["stoppable"] is True
    began = time.monotonic()
    assert m.stop_own(STUB_ID) == "not_stopped"            # the stub never dies
    assert kills.groups == [sleeper.pid]                    # forced, not waited on for post_grace
    assert time.monotonic() - began < 15


@KINDS
def test_stop_failed_is_set_when_the_sequence_raises(kind, runs_root, owned, sent, monkeypatch):
    """M-2 (b)."""
    plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)
    hand_slot(m, kind, StubProc(sleeper.pid, sent, dies_on_sigint=True))

    def boom(run_dir, **kw):
        raise RuntimeError("a sweep that breaks")
    monkeypatch.setattr(m, "_kill_tool_groups", boom)
    with pytest.raises(RuntimeError):
        m.stop_own(STUB_ID)
    phase = m.quickstart_phase()
    assert phase["stop_failed"] is True and phase["stopping"] is True
    # the clear sits in the finally (F-1, M-1 b): a raising stop never leaves starts refused for good;
    # no tool-pgids was ever written, so the record says none was launched (N-3)
    assert m._stop_running is None
    assert m.last_stop_failed == {"site": SITE, "run_id": STUB_ID, "kind": kind, "launched": False}
    with m._lock:
        assert m._tool_left_locked() is None and m.last_stop_failed is None   # missing, none launched


@KINDS
def test_a_run_json_that_cannot_be_read_at_the_end_is_not_stopped(kind, runs_root, owned, sent):
    """M-2 (c): the last condition, run.json no longer `running`, is checked by reading it."""
    run_dir = plant_own_folder(runs_root)
    sleeper = owned()
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1)

    def tear():
        (run_dir / "run.json").write_text("{")              # the engine's last write, torn
    hand_slot(m, kind, StubProc(sleeper.pid, sent, dies_on_sigint=True, on_sigint=tear))
    assert m.stop_own(STUB_ID) == "not_stopped"
    assert m.quickstart_phase()["stop_failed"] is True


@KINDS
def test_an_ended_run_json_with_a_live_tool_is_forced(kind, runs_root, owned, sent, monkeypatch):
    """M-3: ruling 1 waits on an engine that has written its end only while no tool of the run lives."""
    run_dir = plant_post_scan_folder(runs_root)
    sleeper, tool = owned(), owned()

    def end_with_a_tool_alive():
        doc = json.loads((run_dir / "run.json").read_text())
        doc["state"] = "stopped"
        (run_dir / "run.json").write_text(json.dumps(doc))
        (run_dir / "tool-pgids").write_text(f"{tool.pid}\n")
    m = ScanManager(runs_root, clock=CLOCK, stop_grace=0.1, post_grace=30)
    hand_slot(m, kind, StubProc(sleeper.pid, sent, stuck=True, on_sigint=end_with_a_tool_alive))
    kills = recorded_kills(monkeypatch)
    began = time.monotonic()
    assert m.stop_own(STUB_ID) == "not_stopped"           # the stub never dies, the tool lives on
    assert kills.groups == [sleeper.pid] and time.monotonic() - began < 15


@KINDS
def test_a_tool_a_failed_stop_left_alive_refuses_the_next_start(kind, qs, runs_root, sent, monkeypatch):
    """O-1 (P2-T2-RULINGS-26N): the slot is freed when the engine exits, but a tool of that run that
    survived the stop still refuses a new start and keeps stop_failed on the state, until it dies."""
    o = Own(qs, kind, stop_grace=1)
    run = o.start({"FAKE_LEAVE_TOOL": "1"})
    left = tool_pgids(run.run_dir)
    real_sweep = o.m._kill_tool_groups
    monkeypatch.setattr(o.m, "_kill_tool_groups", lambda run_dir, **kw: "")      # the group survives
    assert o.m.stop_own(run.run_id) == "not_stopped"
    o.finished()                                                     # the watcher freed the slot
    monkeypatch.setattr(o.m, "_kill_tool_groups", real_sweep)
    assert all(alive(p) for p in left)
    phase = o.m.quickstart_phase()
    assert phase["stop_failed"] is True and phase["kind"] == kind and phase["phase"] == "idle"
    assert phase["stop_failed_run"] == f"{run.site}/{run.run_id}"   # NEXT 201 edge: the failed stop's run is named
    with pytest.raises(manager_module.ToolLeftRunning) as refused:
        if kind == "classic":
            o.m.start(request())
        else:
            o.m.start_quickstart("start")
    assert str(refused.value) == manager_module.TOOL_LEFT_RUNNING
    assert (refused.value.site, refused.value.run_id) == (run.site, run.run_id)
    # the run page's read (P2 final I-1, P2-FINAL-RULINGS-26N): this run's note, no other run's, the record kept
    assert o.m.failed_stop(run.site, run.run_id) == manager_module.TOOL_LEFT_RUNNING
    assert o.m.failed_stop(run.site, "20991231_000000") is None and o.m.failed_stop("other", run.run_id) is None
    assert o.m.last_stop_failed is not None

    for pgid in left:                                                # the operator stops it by hand
        REAL_KILLPG(pgid, signal.SIGKILL)
    assert wait_until(lambda: not any(alive(p) for p in left), WAIT)
    assert o.m.last_stop_failed is not None                          # nothing clears it on a timer …
    assert o.m.failed_stop(run.site, run.run_id) is None             # … its None is _tool_left_locked's clear
    assert o.m.last_stop_failed is None
    assert o.m.quickstart_phase()["stop_failed"] is False
    assert o.m.last_stop_failed is None                              # cleared on that read, no timer
    again = o.start()                                                # now a start is accepted
    assert o.m.stop_own(again.run_id) == "stopped"


@KINDS
@pytest.mark.parametrize("entry", ["stop_own", "stop"])
def test_no_start_is_accepted_while_a_stop_still_runs(kind, entry, qs, runs_root, sent, monkeypatch):
    """F-1 (P2-T1-FIX2-26N), through either entry (M-1 a: the classic route's `stop` too): the watcher
    frees the slot when the engine exits; a start from a second caller before the stop has answered
    is refused with STOP_FINISHING (N-1, the phase still reads idle), and accepted once it has said
    "stopped". T08b r3 (pen ruling 27 Nov): in that gap the idle phase says stopping True and the stop's
    kind (the stop's answer is still coming), never "no stop out"; cleared once the stop has answered."""
    o = Own(qs, kind, stop_grace=5)
    run = o.start()
    release = threading.Event()
    real_gone = o.m._tools_gone

    def held_gone(run_dir):
        release.wait(30)                    # the stop's last check, held open by the test
        return real_gone(run_dir)
    monkeypatch.setattr(o.m, "_tools_gone", held_gone)
    if entry == "stop":
        t, out = in_thread(o.m.stop, run.site, run.run_id)
    else:
        t, out = in_thread(o.m.stop_own, run.run_id)
    assert wait_until(lambda: o.m._active is None, WAIT), "the watcher never freed the slot"
    phase = o.m.quickstart_phase()                                   # no new state (N-1) …
    assert phase["phase"] in ("idle", "answered")
    # … but its stop fields say the stop is still out (T08b r3): stopping, its kind, nothing failed yet
    assert (phase["stopping"], phase["kind"], phase["stop_failed"]) == (True, kind, False)
    with pytest.raises(manager_module.StopFinishing) as refused:
        if kind == "classic":
            o.m.start(request())
        else:
            o.m.start_quickstart("start")
    assert (refused.value.site, refused.value.run_id, refused.value.here) == (run.site, run.run_id, True)
    assert str(refused.value) == manager_module.STOP_FINISHING
    release.set()
    t.join(60)
    assert out == [True if entry == "stop" else "stopped"]
    assert o.m._stop_running is None and o.m.last_stop_failed is None
    assert o.m.quickstart_phase()["stopping"] is False                # the stop answered: no stop out
    again = o.start()                                                # accepted now
    assert o.m.stop_own(again.run_id) == "stopped"


@KINDS
def test_a_failing_stop_reads_stopping_after_the_engine_exits_until_stop_failed(kind, qs, runs_root, sent,
                                                                                monkeypatch):
    """T08b r3 MUST-1 (pen ruling 27 Nov): the engine exits, its watcher frees the slot, and the stop's last
    check (_tools_gone, up to TOOLS_GONE_WAIT) is still out: the state reads idle/answered with stopping True,
    never the "no stop out" a page would read as a finished stop. When that check finds a tool left, the
    finally sets last_stop_failed and the same read says stop_failed: there is no read in between that says
    neither."""
    o = Own(qs, kind, stop_grace=5)
    run = o.start()
    release = threading.Event()

    def held_gone(run_dir):
        release.wait(30)                    # the stop's last check, held open by the test …
        return False                        # … and it finds a tool still alive: the stop fails
    monkeypatch.setattr(o.m, "_tools_gone", held_gone)
    monkeypatch.setattr(o.m, "_tool_left_locked",
                        lambda: None if o.m.last_stop_failed is None else {**o.m.last_stop_failed,
                                                                             "note": manager_module.TOOL_LEFT_RUNNING})
    t, out = in_thread(o.m.stop_own, run.run_id)
    assert wait_until(lambda: o.m._active is None, WAIT), "the watcher never freed the slot"
    gap = o.m.quickstart_phase()
    assert gap["phase"] in ("idle", "answered")
    assert (gap["stopping"], gap["kind"], gap["stop_failed"]) == (True, kind, False)
    assert set(gap) == {"phase", "site", "run_id", "here", *manager_module.NO_STOP_FIELDS}   # the same keys, no new one
    release.set()
    t.join(60)
    assert out == ["not_stopped"] and o.m._stop_running is None
    after = o.m.quickstart_phase()
    assert after["phase"] in ("idle", "answered")
    assert (after["stop_failed"], after["kind"], after["stopping"]) == (True, kind, False)
    assert after["stop_note"] == manager_module.TOOL_LEFT_RUNNING


def _break_tools(tools):
    def breaking(run_dir, monkeypatch):
        doc = json.loads((run_dir / "run.json").read_text())
        doc["tools"] = tools                          # json.dumps writes the NUL as an escape
        (run_dir / "run.json").write_text(json.dumps(doc))
    return breaking


def _check_raises(run_dir, monkeypatch):            # M-2: the check itself fails (a /proc error)
    def boom(*a, **kw):
        raise RuntimeError("a check that breaks")
    monkeypatch.setattr(manager_module, "_live_tool_groups", boom)


def _pgids_unreadable(run_dir, monkeypatch):        # N-3: present but cannot be read (EISDIR; root ignores modes)
    (run_dir / "tool-pgids").unlink()
    (run_dir / "tool-pgids").mkdir()


def _pgids_junk(run_dir, monkeypatch):              # N-3: a line that names no group cannot be parsed
    with open(run_dir / "tool-pgids", "a") as pgids:
        pgids.write("12x4\n")


def _pgids_missing(run_dir, monkeypatch):           # N-3: removed although tools had been launched
    (run_dir / "tool-pgids").unlink()


@KINDS
@pytest.mark.parametrize("breaking", [
    _break_tools(["x"]), _break_tools({"sleep": {"path": "/bin/sl\u0000eep"}}), _check_raises,
    _pgids_unreadable, _pgids_junk, _pgids_missing],
    ids=["no-mapping", "nul-path", "check-raises", "pgids-unreadable", "pgids-junk", "pgids-missing"])
def test_a_failed_stops_tools_that_cannot_be_checked_keep_the_refusal(kind, breaking, qs, runs_root, sent,
                                                                       monkeypatch):
    """Pen 26 Nov (with F-5, M-2, N-3): a run.json whose tools cannot be read, or name no exe a check can
    resolve, a check that raises, and a tool-pgids that cannot be read or parsed, or is gone although tools
    had been launched, never clear the record on a guess: starts stay refused with the "cannot be checked"
    sentence, and the state says it, even once the group is gone; a restarted console (a new manager)
    forgets it (P2 I-8)."""
    o = Own(qs, kind, stop_grace=1)
    run = o.start({"FAKE_LEAVE_TOOL": "1"})
    left = tool_pgids(run.run_dir)
    monkeypatch.setattr(o.m, "_kill_tool_groups", lambda run_dir, **kw: "")
    assert o.m.stop_own(run.run_id) == "not_stopped"
    o.finished()
    assert o.m.last_stop_failed["launched"] is True
    for pgid in left:
        REAL_KILLPG(pgid, signal.SIGKILL)
    assert wait_until(lambda: not any(alive(p) for p in left), WAIT)
    breaking(run.run_dir, monkeypatch)
    try:
        _still_refused(o, kind)
    finally:
        if (run.run_dir / "tool-pgids").is_dir():                    # the teardown reads it as a file
            (run.run_dir / "tool-pgids").rmdir()
    assert ScanManager(runs_root, clock=CLOCK).last_stop_failed is None          # a restart forgets it


def _still_refused(o, kind):
    for _ in range(2):                                               # re-read: never cleared on a guess
        phase = o.m.quickstart_phase()
        assert phase["stop_failed"] is True and phase["stop_note"] == manager_module.TOOLS_UNCHECKED
        with pytest.raises(manager_module.ToolLeftRunning) as refused:
            if kind == "classic":
                o.m.start(request())
            else:
                o.m.start_quickstart("start")
        assert str(refused.value) == manager_module.TOOLS_UNCHECKED
        assert o.m.last_stop_failed is not None                     # the record kept


# -- SAFETY NEXT 162: the failed stop, marked on disk for the client's LAN console (its own process) ----------------------------

def _marker(run_dir: Path) -> Path:
    return run_dir / manager_module.STOP_MARKER


@KINDS
def test_next162_a_failed_stop_marks_its_run_folder_until_the_record_drops(kind, qs, runs_root, sent, monkeypatch):
    """The marker is there exactly while the run is kept as last_stop_failed: a plain file, 0600, holding {"launched": ...} (NEXT 187 b S4), written in the stop's
    finally; removed by the read that drops the record (the tools gone). A restart keeps it (option i): fail closed, and true.
    NEXT 568: the no-op tool sweep is the FAILED stop's only (the group must survive); the second run's stop uses the product's own
    sweep, so it finishes "stopped" whether the engine's SIGINT handler gets there inside stop_grace or the manager's forced kill
    does, and a confirmed stop leaves no record and writes no marker."""
    o = Own(qs, kind, stop_grace=1)
    run = o.start({"FAKE_LEAVE_TOOL": "1"})
    left = tool_pgids(run.run_dir)
    real_sweep = o.m._kill_tool_groups                           # NEXT 568: the product's own sweep, for the second run
    monkeypatch.setattr(o.m, "_kill_tool_groups", lambda run_dir, **kw: "")      # the group survives
    assert not _marker(run.run_dir).exists()
    assert o.m.stop_own(run.run_id) == "not_stopped"
    o.finished()
    assert _marker(run.run_dir).is_file(), "a failed stop left no stop-not-confirmed marker"
    st = os.lstat(_marker(run.run_dir))
    assert o.m.last_stop_failed is not None and (st.st_mode & 0o777) == 0o600
    # NEXT 187 b S4: its body is whether tools had been launched, the record's own `launched`
    assert json.loads(_marker(run.run_dir).read_text()) == {"launched": o.m.last_stop_failed["launched"]}
    assert os.path.isfile(_marker(run.run_dir)) and not os.path.islink(_marker(run.run_dir))
    assert ScanManager(runs_root, clock=CLOCK).last_stop_failed is None and _marker(run.run_dir).is_file()   # a restart keeps the file
    for pgid in left:                                                # the operator stops it by hand
        REAL_KILLPG(pgid, signal.SIGKILL)
    assert wait_until(lambda: not any(alive(p) for p in left), WAIT)
    assert _marker(run.run_dir).is_file()                            # no timer: only the read that drops the record
    assert o.m.failed_stop(run.site, run.run_id) is None and o.m.last_stop_failed is None
    assert not _marker(run.run_dir).exists(), "the read that dropped the record left its marker"
    monkeypatch.setattr(o.m, "_kill_tool_groups", real_sweep)      # NEXT 568: the second run's stop uses the product's own sweep
    again = o.start()
    assert o.m.stop_own(again.run_id) == "stopped" and not _marker(again.run_dir).exists()   # a confirmed stop writes none
    assert o.m.last_stop_failed is None                                                   # and leaves no record


def test_next162_the_marker_never_follows_a_link_and_an_oserror_is_logged_not_raised(tmp_path, caplog):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    _marker(run_dir).symlink_to(target)
    manager_module._mark_stop_unconfirmed(run_dir)                   # O_NOFOLLOW: ELOOP, logged
    assert target.read_text() == "keep" and _marker(run_dir).is_symlink()
    assert "stop-not-confirmed marker was not written (OSError)" in caplog.text
    manager_module._unmark_stop_unconfirmed(run_dir)                 # the link goes, never its target
    assert not _marker(run_dir).is_symlink() and target.read_text() == "keep"
    manager_module._unmark_stop_unconfirmed(run_dir)                 # missing: fine, nothing logged
    assert "was not removed" not in caplog.text
    gone = tmp_path / "no-such-folder"
    manager_module._mark_stop_unconfirmed(gone)                      # ENOENT: logged, never raised
    assert not gone.exists()
    _marker(run_dir).mkdir()
    manager_module._unmark_stop_unconfirmed(run_dir)                 # a folder in its place: unlink refuses, logged
    assert "stop-not-confirmed marker was not removed" in caplog.text and _marker(run_dir).is_dir()


def test_next162_b_a_fifo_in_the_markers_place_never_blocks_and_only_a_regular_file_passes(tmp_path, caplog):
    """NEXT 162 b SHOULD-2 (pen 00:3x): the marker is written under self._lock, so a FIFO of its name must never block: O_NONBLOCK
    makes a write-only open of a FIFO with no reader fail (ENXIO, logged); with a reader the open succeeds, and fstat on the fd
    (not a regular file) is logged and nothing is written. Either way the call returns at once and never raises."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    os.mkfifo(_marker(run_dir))
    done = threading.Event()
    t = threading.Thread(target=lambda: (manager_module._mark_stop_unconfirmed(run_dir), done.set()), daemon=True)
    t.start()
    assert done.wait(5), "the marker's open blocked on a FIFO"         # without O_NONBLOCK this open waits for a reader for ever
    assert "stop-not-confirmed marker was not written (OSError)" in caplog.text
    caplog.clear()
    reader = os.open(_marker(run_dir), os.O_RDONLY | os.O_NONBLOCK)    # a reader: the write-only open now succeeds
    try:
        manager_module._mark_stop_unconfirmed(run_dir)
        assert "stop-not-confirmed marker is not a regular file" in caplog.text
        assert os.read(reader, 16) == b""                                  # nothing was written into it
    finally:
        os.close(reader)
    flags = manager_module.STOP_MARKER_FLAGS
    for f in (os.O_WRONLY, os.O_CREAT, os.O_NOFOLLOW, os.O_NONBLOCK):
        assert flags & f == f
    assert not flags & (os.O_TRUNC | os.O_APPEND | os.O_RDWR)


def test_next162_the_marker_is_written_under_the_lock_beside_the_record_and_dropped_with_it():
    src = Path(manager_module.__file__).read_text()
    seq = src[src.index("    def _run_stop_sequence("):src.index("    def _set_stop_phase(")]
    assert seq.index("with self._lock:") < seq.index("if status is None:") < seq.index("self.last_stop_failed = {") \
        < seq.index("_mark_stop_unconfirmed(run_dir, launched)") < seq.index("return status")
    assert src.count("_mark_stop_unconfirmed(run_dir, launched)") == 2 and src.count("_unmark_stop_unconfirmed(run_dir)") == 2
    assert src.count("_mark_stop_unconfirmed(") == 3                   # its definition and two calls: the stop sequence, NEXT 468
    # NEXT 468: stop_stale_run's leftover write is the same one locked step, in its own method; r1 MF2: in its finally,
    # the step that also clears its `_stop_running` (as `_run_stop_sequence` does)
    stale = src[src.index("    def stop_stale_run("):src.index("    def stop_needed(", src.index("    def stop_stale_run("))]
    tail = stale[stale.index("        finally:\n            with self._lock:\n"):]
    assert tail.index("if self._stop_running is mine:") < tail.index("self._stop_running = None") \
        < tail.index("if left:") < tail.index("self.last_stop_failed = {") < tail.index("_mark_stop_unconfirmed(run_dir, launched)")
    assert stale.index("self._stop_running = mine") < stale.index("left = True") < stale.index("try:") \
        < stale.index("cleaned = self._stop_dead_engine(site, run_id)")
    # SAFETY NEXT 187: the one other removal, of a marker no record speaks for, only once its engine and tools are confirmed gone
    marked = src[src.index("    def _marked_note_locked("):src.index("    def _marked_left_locked(")]
    assert ("        if engine is True and tools is None:\n            _unmark_stop_unconfirmed(run_dir)") in marked
    left = src[src.index("    def _tool_left_locked("):src.index("    def _run_stop_sequence(")]
    assert "            self.last_stop_failed = None\n            _unmark_stop_unconfirmed(run_dir)" in left
    assert src.count("self.last_stop_failed = None") == 1
    # NEXT 162 b SHOULD-2 (L99 re-anchor): the same open, its flags named (O_NONBLOCK added: a FIFO never blocks the lock)
    assert "STOP_MARKER_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK" in src
    assert "fd = os.open(run_dir / STOP_MARKER, STOP_MARKER_FLAGS, 0o600)" in src


# -- SAFETY NEXT 171 (ui-3's repro on a --stop-fails kit, pen 01:0x): the record and the marker outlive the tools while the engine holds the slot

@KINDS
def test_next171_a_stuck_engine_keeps_the_record_and_the_marker_after_its_tools_are_gone(kind, runs_root, owned, sent, monkeypatch):
    """The stop failed because the engine will not die; its tool groups are gone (none recorded: the check finds none alive). The
    slot still holds stop_failed for that run, so _tool_left_locked must keep last_stop_failed AND the stop-not-confirmed marker:
    the loopback console says not confirmed, and the LAN console (which reads only the marker) must too, never "Stopped", and
    never serve a report. Both drop on the first read after the engine is confirmed gone: poll() reports the exit, or the
    watcher frees the slot."""
    s = stuck_slot(runs_root, kind, owned, sent, monkeypatch)
    run_dir = runs_root / SITE / STUB_ID
    assert s.m.stop_own(STUB_ID) == "not_stopped"
    assert _marker(run_dir).is_file() and s.m.last_stop_failed is not None
    for _ in range(3):                                                    # every read: a start, a phase read, a report gate
        with s.m._lock:
            left = s.m._tool_left_locked()
        assert left is not None and left["run_id"] == STUB_ID and left["note"] == manager_module.TOOL_LEFT_RUNNING
        assert s.m.failed_stop(SITE, STUB_ID) == manager_module.TOOL_LEFT_RUNNING
        assert s.m.quickstart_phase()["stop_failed"] is True
        assert _marker(run_dir).is_file() and s.m.last_stop_failed is not None
    # only this run's failed stop holds it: a slot of another run, or one without stop_failed, does not
    with s.m._lock:
        assert s.m._slot_holds_failed_locked(STUB_ID) is True
        assert s.m._slot_holds_failed_locked("20261117_000000") is False
        s.m._active["stop_failed"] = False
        assert s.m._slot_holds_failed_locked(STUB_ID) is False
        s.m._active["stop_failed"] = True
    # a proc whose poll cannot be read counts as alive (fail closed)
    real_poll = s.stub.poll
    s.stub.poll = lambda: (_ for _ in ()).throw(OSError("no poll"))
    with s.m._lock:
        assert s.m._slot_holds_failed_locked(STUB_ID) is True and s.m._tool_left_locked() is not None
    s.stub.poll = real_poll
    assert _marker(run_dir).is_file()
    # the engine exits (poll reports it) while the slot is still there: the record and the marker drop on the next read
    s.stub.returncode = -signal.SIGKILL
    assert s.m.failed_stop(SITE, STUB_ID) is None
    assert s.m.last_stop_failed is None and not _marker(run_dir).exists()


@KINDS
def test_next171_the_record_drops_once_the_watcher_frees_the_slot(kind, runs_root, owned, sent, monkeypatch):
    """The other way out: the engine exits and its watcher frees the slot (_active None); the next read drops both."""
    s = stuck_slot(runs_root, kind, owned, sent, monkeypatch)
    run_dir = runs_root / SITE / STUB_ID
    assert s.m.stop_own(STUB_ID) == "not_stopped"
    with s.m._lock:
        assert s.m._tool_left_locked() is not None
    assert _marker(run_dir).is_file()
    with s.m._lock:                                                       # what the watcher does once the child has exited
        s.stub.returncode = -signal.SIGKILL
        s.m._active = None
    phase = s.m.quickstart_phase()
    assert phase["stop_failed"] is False and phase["phase"] in ("idle", "answered")
    assert s.m.last_stop_failed is None and not _marker(run_dir).exists()
