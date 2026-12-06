"""The scan manager: start, status, stop and recovery, with tests/fake_engine.py as the engine.

Every child here is the fake engine, so these tests cover the manager's own bookkeeping — the
command line it builds, the one active slot, the kill path, the run listing, the recovery pass —
without a single scanning tool. Synthetic data only (RFC 5737 ranges); no network, no real scan.

Two shapes the brief leaves open are pinned here so the page tasks can rely on them: a status()
dict carries run.json's own keys (`state`, `stages`, the id under `id`) plus elapsed_s and
current_stage, and a history() row is that same shape for its run, flat or nested under "run" —
`row_fields` reads either.
"""
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import manager as manager_module
from app.manager import KILLED_BY_CONSOLE, RunInProgress, ScanManager, ScanRequest
from helpers import carries_env, env_carriers
from scanengine.run import RUN_SCHEMA, RunState, StageState

FAKE_ENGINE = Path(__file__).resolve().parent / "fake_engine.py"
REPO_ROOT = FAKE_ENGINE.parents[1]
SITE = "lab"
OTHER_SITE = "other"                      # a second site, for the run listing
EID = "2026-11-lab"
RANGE = "192.0.2.0/29"                    # what a run scans
STAGES = ["discover", "ports"]
IST = timezone(timedelta(hours=5, minutes=30))
CLOCK = datetime(2026, 11, 12, 14, 50, tzinfo=IST)      # every manager below starts from this clock
RUN_ID = CLOCK.strftime("%Y%m%d_%H%M%S")                # the id that clock picks: 20261112_145000
STARTED = "2026-11-12T14:49:30+05:30"                   # 30 s before CLOCK: elapsed_s is 30
FINISHED = "2026-11-12T14:52:00+05:30"


def request(baseline: bool = True, stages: list[str] | None = None) -> ScanRequest:
    """The form a New-scan page posts."""
    return ScanRequest(site=SITE, engagement=EID, range=RANGE, profile="quick",
                       stages=stages or list(STAGES), baseline=baseline)


def names_request(*hosts: str) -> ScanRequest:
    """What a New-scan page posts when it names hostnames beside the range."""
    return ScanRequest(site=SITE, engagement=EID, range=RANGE, profile="quick",
                       stages=list(STAGES), baseline=True, hosts=hosts)


def flag(argv: list[str], name: str) -> str:
    assert name in argv, f"{name} missing from the engine command line: {argv}"
    return argv[argv.index(name) + 1]


def dead_pid() -> int:
    """A pid that was alive and is reaped, so os.kill(pid, 0) raises ProcessLookupError."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=60)
    return proc.pid


def alive(pid: int) -> bool:
    """Is that pid — or, for a tool started in its own session, that group — still running?

    A killed process the parent has not reaped yet is a zombie that still answers signal 0, so the
    state in /proc decides — or `ps`, on a host with no /proc (macOS); the tests all wait for a real
    death, not a half-death."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    if not Path("/proc").is_dir():
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                               capture_output=True, text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")     # no row: gone between the two calls
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:                                     # gone between the two calls
        return False
    return stat.rsplit(") ", 1)[1].split()[0] != "Z"


def wait_until(predicate, timeout: float = 5.0) -> bool:
    """Poll a condition for up to `timeout` s: a child process needs a moment, never longer."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return bool(predicate())


def tool_recorded(run_dir: Path) -> bool:
    """Whether the run's tool-pgids holds a recorded tool group yet: the engine creates the file
    before it writes the pgid, so existence is not the event (NEXT 580). A line counts as the
    product's `_pgid` counts one — ASCII digits only, a value above zero — so an empty file, junk,
    `0` or a non-ASCII digit is no record."""
    try:
        lines = (run_dir / "tool-pgids").read_bytes().decode("ascii", "replace").split()
    except FileNotFoundError:
        return False
    return any(x.isascii() and x.isdigit() and int(x) > 0 for x in lines)


ENGINE_TIMEOUT = 120.0                  # s: a python fake engine's hang guard, never a speed bound (NEXT 560)
MARKER_WAIT = 30.0                      # s: how long a run's env marker may take to go (NEXT 610 nit 4)
MARKER_POLL = 0.5                       # s: one env scan reads every /proc/<pid>/environ, so poll slowly
KILL_GRACE = 10.0                       # s: SIGINT to an engine, its own stop, then SIGKILL (NEXT 631)


def wait_for_engine(h, predicate, what: str, ceiling: float = ENGINE_TIMEOUT) -> None:
    """NEXT 394: wait on the engine's own progress, not a 5 s guess. A fake engine is a real python child; under a loaded
    suite its start-up alone can pass 5 s. Poll until the condition holds, fail at once if the child has died (with its exit
    code), and only a hung child reaches the ceiling (a hang guard, not a speed bound)."""
    deadline = time.monotonic() + ceiling
    while not predicate():
        proc = h.procs[0]
        assert proc.poll() is None or predicate(), f"the fake engine exited ({proc.returncode}) before: {what}"
        assert time.monotonic() < deadline, f"the fake engine hung before: {what}"
        time.sleep(0.05)


def wait_for_refusal(h, what: str) -> None:
    """NEXT 560: a start the engine refused, waited on as two events, never a 5 s guess. First the child's own exit (a
    fake engine is a real python child: under a loaded suite its start-up alone passed 5 s, and wait_until's default
    timed out with "the watcher recorded nothing"), then the watcher's record, which it makes in-process right after it
    reaps that child. ENGINE_TIMEOUT bounds each as a hang guard, never as a speed bound; a child that never exits fails."""
    try:
        h.procs[-1].wait(timeout=ENGINE_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"the fake engine did not exit within {ENGINE_TIMEOUT:g} s: {what}") from None
    assert wait_until(lambda: bool(h.manager.last_error), ENGINE_TIMEOUT), what


def tool_pgids(run_dir: Path) -> list[int]:
    """The tool groups a run recorded, counted as `tool_recorded` counts a line: ASCII digits above zero."""
    try:
        lines = (run_dir / "tool-pgids").read_text(errors="replace").split()
    except FileNotFoundError:
        return []
    return [int(x) for x in lines if x.isascii() and x.isdigit() and int(x) > 0]


def marker_carriers(pgids: list[int], name: str, value: str) -> list[int]:
    """NEXT 610 nit 5: which of `pgids` can be shown to carry `name`=`value`, read straight from
    /proc/<pid>/environ. carries_env turns an unreadable environ into "no marker" (hidepid, no
    /proc), which would let the after-stop check pass vacuously; here an unreadable environ raises
    instead, so a recorded pid that cannot be read fails the check, never passes it."""
    needle = f"{name}={value}".encode()
    found = []
    for pid in pgids:
        try:
            environ = Path(f"/proc/{pid}/environ").read_bytes()
        except OSError as exc:
            raise AssertionError(
                f"/proc/{pid}/environ cannot be read to prove {name}={value}: {exc}") from exc
        if needle in environ.split(b"\0"):
            found.append(pid)
    return found


def assert_marker_readable(run_dir: Path, name: str, value: str) -> None:
    """NEXT 631 (610 nit 5, shared with test_manager_quickstart.py): before a stop, show that every
    tool group the run recorded really carries `name`=`value`, read from /proc by marker_carriers.
    Then the after-stop "none left" check cannot pass vacuously: an environ that cannot be read
    fails here instead of turning every carrier into "no marker". Raises rather than passes. The
    record is written as the tool execs and /proc lays that environment out a moment later (the
    NEXT 324 window), so the read gets a bounded moment; an unusable environ still raises at once."""
    recorded = tool_pgids(run_dir)
    assert recorded, f"the run recorded no tool group: {run_dir / 'tool-pgids'}"

    def proven() -> bool:
        return set(recorded) <= set(marker_carriers(recorded, name, value))

    if not wait_until(proven, 2):
        carriers = marker_carriers(recorded, name, value)      # raises if an environ cannot be read
        raise AssertionError(
            f"recorded tool group(s) {sorted(set(recorded) - set(carriers))} of run {run_dir.name} "
            f"do not carry this test's {name} marker")


def _wait_no_carriers(name: str, value: str) -> bool:
    """Poll env_carriers at MARKER_POLL until none is left (True), or MARKER_WAIT passes (False).
    An env scan costs tens of ms on a loaded box, so it is not polled at wait_until's 0.05 s
    (NEXT 610 nit 4)."""
    deadline = time.monotonic() + MARKER_WAIT
    while env_carriers(name, value):
        if time.monotonic() >= deadline:
            return False
        time.sleep(MARKER_POLL)
    return True


def assert_no_tool_left(run_dir: Path, *, tag: str | None = None,
                        timeout: float = ENGINE_TIMEOUT) -> None:
    """NEXT 610/580b: after its stop, nothing of this run is alive — no tool group it recorded, and
    no live process carrying this run's marker (classic: FAKE_RUNS=<runs root>; quickstart:
    FAKE_QS_TAG=<tag>, its launcher's tag). The env read ignores the record, so a tool that started
    before tool-pgids was written is caught too (the 580b leak). `timeout` bounds the recorded-group
    wait; the marker wait has its own MARKER_WAIT bound (NEXT 610 nit 4)."""
    pgids = tool_pgids(run_dir)
    assert wait_until(lambda: not any(alive(pgid) for pgid in pgids), timeout), \
        f"a tool group of run {run_dir.name} outlived the stop: {pgids}"
    name, value = ("FAKE_QS_TAG", tag) if tag is not None else ("FAKE_RUNS", str(run_dir.parents[1]))
    assert _wait_no_carriers(name, value), \
        f"a process of run {run_dir.name} outlived the stop: {env_carriers(name, value)}"


def row_fields(row: dict) -> dict:
    """A history() row's run fields, whether the row flattens run.json or nests it under "run"."""
    nested = row.get("run")
    return {**(nested if isinstance(nested, dict) else {}), **row}


def row_id(row: dict):
    fields = row_fields(row)
    return fields.get("id") or fields.get("run_id")


def plant_run(runs_root: Path, run_id: str, *, site: str = SITE, state: str = "done",
              stages: dict[str, StageState] | None = None, pid: int | None = None,
              started: str = STARTED, tools: dict | None = None) -> Path:
    """Write runs_root/<site>/<run_id>/ with a run.json and an engine.pid, as the engine would."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=RANGE, profile="quick", started=started, scanner_ip="192.0.2.6",
             privileged=False, stages=stages if stages is not None else
             {"discover": StageState(state="done", counts={"live": 3})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site, engagement=EID, scope_sha256=None,
             tools=tools if tools is not None else {}).save(run_dir)
    (run_dir / "engine.pid").write_text(f"{dead_pid() if pid is None else pid}\n")
    return run_dir


def plant_pgids(run_dir: Path, *pgids: int) -> Path:
    """tool-pgids as the guard writes it: one pid per line, and a line is never removed."""
    (run_dir / "tool-pgids").write_text("".join(f"{pgid}\n" for pgid in pgids))
    return run_dir


# The tools a planted run recorded, so kill_tool_groups has paths to recognise its own leaders by.
RUN_TOOLS = {"nmap": {"path": "/usr/bin/nmap", "version": None, "privileged": True},
             "testssl": {"path": "/opt/testssl.sh", "version": None, "privileged": False}}

# NEXT 190 a r1: the real `_started_after_run` (the fake_proc fixture swaps that seam for its table), and a
# real binary a forked member can run as the run's recorded tool.
REAL_STARTED_AFTER = manager_module._started_after_run
SLEEP_BIN = os.path.realpath(shutil.which("sleep") or "/bin/sleep")
TOOL_SLEEP = {"sleep": {"path": SLEEP_BIN, "version": None, "privileged": False}}


class FakeProc:
    """What /proc says about a list of pids, and what got killed, with no process behind any of it.

    The five reads of app/manager.py that touch a pid or /proc (`_session_id`, `_proc_exe`, `_proc_argv`,
    `_proc_cmdline`, `_argv_pending`), the NEXT 190 a group reads (`_proc_pids`, `_stat_group`,
    `_group_maybe_alive`, `_started_after_run`) and `_kill_group` are the seam, so a test can say exactly
    which pids still lead a session, which binary each runs, which argv it was started with, which are
    mid-exec (NEXT 324: cmdline empty, argv not laid out yet), which group each pid is in, its session and
    starttime, and which groups a kill has reached — including pid numbers that have never been a process
    on this machine. No fake pid is ever looked up in the real /proc."""

    def __init__(self, leaders=(), exes=None, argvs=None, raises=None, pending=(),
                 pgrps=None, sids=None, states=None, ticks=None, after_ticks=()):
        self.leaders, self.exes, self.argvs = set(leaders), dict(exes or {}), dict(argvs or {})
        self.raises = dict(raises or {})          # pid -> the OSError os.getsid would raise
        self.pending = set(pending)               # pids whose argv is not laid out yet (mid-exec)
        self.pgrps = dict(pgrps or {})            # pid -> its process group (default: own, if a leader; else 0)
        self.sids = dict(sids or {})              # pid -> its session id (default: its process group)
        self.states = dict(states or {})          # pid -> the stat state letter (default b"S")
        self.ticks = dict(ticks or {})            # pid -> starttime ticks (default 0)
        self.after_ticks = set(after_ticks)       # starttime ticks at or after the run's start
        self.dead_groups: set[int] = set()        # groups a kill has reached
        self.killed: list[int] = []               # what kill_tool_groups SIGKILLed, in order

    def group_of(self, pid):
        return self.pgrps.get(pid, pid if pid in self.leaders else 0)

    def pids(self):
        return sorted(set(self.leaders) | set(self.exes) | set(self.argvs) | set(self.raises)
                      | set(self.pending) | set(self.pgrps) | set(self.sids) | set(self.states)
                      | set(self.ticks))

    def stat(self, pid):
        """(state, pgrp, session, starttime ticks), or None where /proc would give nothing."""
        pgrp = self.group_of(pid)
        if pid in self.raises or pgrp in self.dead_groups:
            return None
        return self.states.get(pid, b"S"), pgrp, self.sids.get(pid, pgrp), self.ticks.get(pid, 0)

    def group_maybe_alive(self, pgid):
        return pgid not in self.dead_groups and (pgid in self.leaders or pgid in self.pgrps.values())

    def started_after(self, ticks, started):
        return ticks in self.after_ticks

    def session_id(self, pid):
        if pid in self.raises:
            raise self.raises[pid]
        return pid if pid in self.leaders else 1     # reused: now a member of someone else's session

    def _gone(self, pid):
        return self.states.get(pid, b"S") in (b"Z", b"X") or self.group_of(pid) in self.dead_groups

    def exe(self, pid):
        return None if self._gone(pid) else self.exes.get(pid)

    def argv(self, pid):
        return None if self._gone(pid) else self.argvs.get(pid)

    def cmdline(self, pid):
        if pid in self.pending:
            return b""
        argv = self.argvs.get(pid)
        return None if argv is None else b"".join(part.encode() + b"\x00" for part in argv)

    def argv_pending(self, pid, cmdline):
        return cmdline == b"" and pid in self.pending

    def kill(self, pgid):
        self.killed.append(pgid)
        self.leaders.discard(pgid)                # the group is gone (NEXT 422, 383 r2 NIT-5: no TOOLS_GONE_WAIT per test)
        self.dead_groups.add(pgid)


def _signal_own(pid: int, sig: int) -> None:
    """Signal the pid's own group when it leads one (every engine and tool starts in a session of
    its own, so its pid is its pgid), else the pid itself. A process that is already gone is gone."""
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _marked_sigkill(pid: int, name: str, value: str) -> None:
    """SIGKILL `pid` only while /proc shows it carrying `name`=`value`, read again right before the
    signal (NEXT 631): a test kills only what it started, never a pid the kernel has since reused."""
    if carries_env(pid, name, value):
        _signal_own(pid, signal.SIGKILL)


class Harness:
    """A ScanManager whose engine is tests/fake_engine.py, plus everything needed to take it down.

    The launcher is the manager's seam: it checks the command line (the real CLI's own argv) and
    swaps `scanengine.cli` for the fake script, keeping the log file, the new session, the cwd and
    the env the manager was given, with the fake's own switches on top."""

    def __init__(self, runs_root: Path, *, env: dict | None = None, engine: bool = True,
                 clock: datetime | None = CLOCK, **manager_kwargs):
        self.runs_root = runs_root
        self.env = {"FAKE_RUNS": str(runs_root), **(env or {})}
        self.engine = engine                          # False: start a child that exits at once
        self.argvs: list[list[str]] = []
        self.log_paths: list[Path] = []
        self.envs: list[dict] = []                    # what the manager told each child
        self.procs: list[subprocess.Popen] = []
        if clock is None:
            self.manager = ScanManager(runs_root, launcher=self, **manager_kwargs)
        else:
            self.manager = ScanManager(runs_root, launcher=self, clock=clock, **manager_kwargs)

    def __call__(self, argv, log_path, env) -> subprocess.Popen:
        assert argv[:3] == [sys.executable, "-m", "scanengine.cli"], f"not the engine CLI: {argv}"
        command = ([sys.executable, str(FAKE_ENGINE), *argv[3:]] if self.engine
                   else [sys.executable, "-c", "pass"])
        log_path = Path(log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = open(log_path, "ab")
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True,
                                cwd=REPO_ROOT, env={**env, **self.env})
        self.argvs.append(list(argv))
        self.log_paths.append(log_path)
        self.envs.append(dict(env))
        self.procs.append(proc)
        return proc

    def kill_all(self) -> None:
        """NEXT 631 (610 r1 minor 3): no child of this test outlives it, and nothing that is not its
        own is ever signalled. Each live engine is SIGINTed first, as a real stop is, and given
        KILL_GRACE (one shared deadline) to run its own stop handler (which kills the tool it
        started); a SIGKILLed engine never gets to, and its tool lives in a session of its own, out
        of the engine's group. Then a marker sweep SIGKILLs every process of this run still alive,
        wherever it sits — a recorded pid need not be one of ours by now, so helpers.carries_env is
        read again right before each signal and a stranger is left alone. Only then are engines that
        ignored the SIGINT killed the same way. A harness that started nothing has nothing to reap
        and does not scan /proc (nit 5)."""
        if not self.procs:                       # nothing started: no child, no tool of ours (nit 5)
            return
        marker = str(self.runs_root)
        for proc in self.procs:
            if proc.poll() is None and carries_env(proc.pid, "FAKE_RUNS", marker):
                _signal_own(proc.pid, signal.SIGINT)
        deadline = time.monotonic() + KILL_GRACE
        for proc in self.procs:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        for pid in env_carriers("FAKE_RUNS", marker):
            _marked_sigkill(pid, "FAKE_RUNS", marker)
        for proc in self.procs:
            try:
                proc.wait(timeout=KILL_GRACE)
            except subprocess.TimeoutExpired:
                _marked_sigkill(proc.pid, "FAKE_RUNS", marker)
                try:
                    proc.wait(timeout=KILL_GRACE)
                except subprocess.TimeoutExpired:
                    pass
        # Every engine is reaped now, so nothing can start another tool after this scan (a tool in
        # the NEXT 322 window was missed by the sweep above, its environ not laid out yet): sweep
        # once more, then prove nothing of this run is left, as Run.close does (minor 2). An environ
        # that cannot be read hides both the marker and the reason, so an own child left alive is
        # named here: this teardown fails loudly, never returns silently (the review's probe D).
        for pid in env_carriers("FAKE_RUNS", marker):
            _marked_sigkill(pid, "FAKE_RUNS", marker)
        assert wait_until(lambda: all(proc.poll() is not None for proc in self.procs), 2), \
            f"the teardown left its own child(ren) alive: {[p.pid for p in self.procs if p.poll() is None]}"
        assert wait_until(lambda: not env_carriers("FAKE_RUNS", marker), 5), \
            f"a process of this run outlived its teardown: {env_carriers('FAKE_RUNS', marker)}"


@pytest.fixture
def runs_root(tmp_path) -> Path:
    """An empty runs root with one site folder in it: the engine would make that folder itself, but
    the engine log sits beside it and has to be openable before the child starts."""
    root = tmp_path / "runs"
    (root / SITE).mkdir(parents=True)
    return root


@pytest.fixture
def harness(runs_root):
    """Build managers over one runs root; every engine they start is killed at teardown."""
    built: list[Harness] = []

    def build(**kwargs) -> Harness:
        h = Harness(runs_root, **kwargs)
        built.append(h)
        return h

    yield build
    for h in built:
        h.kill_all()


@pytest.fixture
def fake_proc(monkeypatch):
    """`/proc` and `killpg` as the manager sees them, so kill_tool_groups can be shown a pid that
    is not a process here at all; the test then reads back what it decided to kill."""
    def build(**kwargs) -> FakeProc:
        seen = FakeProc(**kwargs)
        monkeypatch.setattr(manager_module, "_session_id", seen.session_id)
        monkeypatch.setattr(manager_module, "_proc_exe", seen.exe)
        monkeypatch.setattr(manager_module, "_proc_argv", seen.argv)
        monkeypatch.setattr(manager_module, "_proc_cmdline", seen.cmdline)
        monkeypatch.setattr(manager_module, "_argv_pending", seen.argv_pending)
        monkeypatch.setattr(manager_module, "_proc_pids", seen.pids)
        monkeypatch.setattr(manager_module, "_stat_group", seen.stat)
        monkeypatch.setattr(manager_module, "_group_maybe_alive", seen.group_maybe_alive)
        monkeypatch.setattr(manager_module, "_started_after_run", seen.started_after)
        monkeypatch.setattr(manager_module, "_kill_group", seen.kill)
        return seen

    return build


@pytest.mark.parametrize("env", [{}, {"FAKE_FIRST_SAVE_AFTER": "1"}, {"FAKE_FIRST_SAVE_AFTER": "6"}],
                         ids=["engine", "slow-first-save", "loaded-box-first-save"])    # 6 s: past the old 5 s guess
def test_start_launches_the_engine_and_the_run_folder_appears(harness, runs_root, env):
    # NEXT 166: the engine makes the folder, writes engine.pid, then saves run.json, so the folder alone does not mean
    # either file reads yet (under a loaded suite status() was None). Each is waited for; "slow-first-save" holds that
    # gap open for 1 s, so a wait on the folder alone fails every time, not one suite in many.
    h = harness(env=env)
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    pid_file = run_dir / "engine.pid"
    wait_for_engine(h, run_dir.is_dir, "the run folder")
    wait_for_engine(h, lambda: pid_file.is_file() and pid_file.read_text().endswith("\n"), "a whole engine.pid line")
    assert int(pid_file.read_text()) == h.procs[0].pid
    assert h.manager.active() == (SITE, RUN_ID)             # ours, and only ours
    wait_for_engine(h, lambda: h.manager.status(SITE, RUN_ID) is not None, "run.json was saved")
    status = h.manager.status(SITE, RUN_ID)
    assert status["state"] == "running"                     # the child lives, so this is the truth
    assert status["current_stage"] == "discover"            # the stage the engine put in "running"
    assert h.log_paths == [runs_root / SITE / f".{RUN_ID}.engine.log"]
    # NEXT 610/631: the run is stopped before the test ends, so its tool can never outlive it. The
    # engine starts the tool right after the first save, so wait for that record (a stalled write may
    # lag the save), show each recorded group really carries this test's marker (so "none left" after
    # the stop cannot pass vacuously), then stop the run and show nothing of it is still alive.
    wait_for_engine(h, lambda: tool_recorded(run_dir), "the tool record")
    assert_marker_readable(run_dir, "FAKE_RUNS", str(runs_root))
    h.manager.stop(SITE, RUN_ID)
    assert h.manager.last_stop_failed is None, h.manager.last_stop_failed   # stop() says True whatever it found
    assert_no_tool_left(run_dir)


def test_a_stop_that_really_fails_is_named_and_never_taken_for_stopped(harness, runs_root, monkeypatch):
    """NEXT 610 minor 2 (the review's probe G): the classic stop route returns True whatever its
    sequence found (app/manager.py:1699), so the start test reads last_stop_failed instead. Here the
    engine leaves its tool (FAKE_LEAVE_TOOL) and the kill is a no-op: Stop still says True, and
    last_stop_failed names the run. If the record were dropped, the start test's check would go blind
    again and this test fails."""
    h = harness(env={"FAKE_LEAVE_TOOL": "1"}, stop_grace=1)
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    wait_for_engine(h, lambda: tool_recorded(run_dir), "the tool record")
    monkeypatch.setattr(manager_module, "_kill_group", lambda pgid: None)
    assert h.manager.stop(SITE, RUN_ID) is True            # the route's answer, whatever happened
    assert h.manager.last_stop_failed is not None, "a stop that left the tool alive was not recorded"
    assert h.manager.last_stop_failed["run_id"] == RUN_ID   # the teardown kills the recorded tool


def test_the_marker_wait_is_thirty_seconds_and_polls_slowly(monkeypatch, tmp_path):
    """NEXT 610 nit 4 / 631 nit 1: one env scan reads every /proc/<pid>/environ (about 80 ms at 600
    pids), so a surviving carrier is looked for at MARKER_POLL (>= 0.5 s) and given up at MARKER_WAIT
    (30 s), never at ENGINE_TIMEOUT's 120 s. The scan and the clock are injected, and the clock is
    bound on this module only: a patch of the shared time module reaches every other thread in the
    worker, where a straggling watcher's own sleep would land in `sleeps` and move the fake clock."""
    clock, sleeps = [0.0], []
    real_sleep, real_monotonic = time.sleep, time.monotonic
    monkeypatch.setattr(sys.modules[__name__], "env_carriers", lambda name, value: [424242])

    def tick() -> float:
        return clock[0]

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(sys.modules[__name__], "time",
                        SimpleNamespace(monotonic=tick, sleep=sleep, time=time.time))
    with pytest.raises(AssertionError, match="outlived the stop"):
        assert_no_tool_left(tmp_path / "runs" / SITE / RUN_ID)     # no tool-pgids: only the marker wait
    assert sleeps and all(seconds >= MARKER_POLL >= 0.5 for seconds in sleeps)
    assert MARKER_WAIT == 30.0 and MARKER_WAIT <= clock[0] < MARKER_WAIT + MARKER_POLL
    shared = sys.modules["time"]                       # what every other thread that imports time sees
    assert shared.sleep is real_sleep and shared.monotonic is real_monotonic, \
        "the fake clock leaked into the shared time module"


def test_marker_carriers_reads_the_environment_and_fails_when_it_cannot():
    """NEXT 610 nit 5: the pre-stop check reads /proc/<pid>/environ directly, so a recorded pid whose
    environment cannot be read fails the check (never passes it), and a readable pid without the
    marker is reported as not carrying it."""
    me = os.getpid()
    assert marker_carriers([me], "PATH", os.environ["PATH"]) == [me]       # readable, marker there
    assert marker_carriers([me], "FAKE_RUNS", "/a-run-root-that-is-not-here") == []
    with pytest.raises(AssertionError, match="cannot be read"):
        marker_carriers([dead_pid()], "FAKE_RUNS", "/a-run-root-that-is-not-here")


def test_assert_marker_readable_proves_the_record_before_a_stop(tmp_path):
    """NEXT 631 (610 nit 5, shared with the quickstart stops): the proof fails closed three ways — no
    record at all, a recorded pid without the marker, and an environ that cannot be read."""
    run_dir = plant_run(tmp_path / "runs", RUN_ID)
    plant_pgids(run_dir, os.getpid())                     # this test's own process, readable
    assert_marker_readable(run_dir, "PATH", os.environ["PATH"])
    with pytest.raises(AssertionError, match="do not carry"):
        assert_marker_readable(run_dir, "FAKE_RUNS", "/a-run-root-that-is-not-here")
    with pytest.raises(AssertionError, match="cannot be read"):
        assert_marker_readable(plant_pgids(plant_run(tmp_path / "runs", "20261112_150000"),
                                          dead_pid()), "FAKE_RUNS", "/a-run-root-that-is-not-here")
    (run_dir / "tool-pgids").write_text("")
    with pytest.raises(AssertionError, match="no tool group"):
        assert_marker_readable(run_dir, "PATH", os.environ["PATH"])


def test_a_second_start_is_refused_while_one_is_running(harness, runs_root):
    h = harness()
    h.manager.start(request())
    assert wait_until(lambda: h.manager.active() is not None)
    with pytest.raises(RunInProgress) as exc:
        h.manager.start(request())
    assert exc.value.site == SITE
    assert h.manager.active() == (SITE, RUN_ID)              # still the first run, unchanged
    assert len(h.procs) == 1                                 # the refusal launched nothing


@pytest.mark.parametrize("env", [{"FAKE_RECORD_STALL": "20"},
                                 {"FAKE_LEAVE_TOOL": "1", "FAKE_RECORD_STALL": "20"}],
                         ids=["engine-stops-its-own", "engine-leaves-its-tool"])
def test_the_teardown_reaches_a_tool_the_run_never_recorded(harness, runs_root, env):
    """NEXT 631 (610 r1 minor 3, probes S/H): a tool exists for a moment before its pgid is in
    tool-pgids, so no record names it when the test ends (FAKE_RECORD_STALL holds that window open).
    The old teardown SIGKILLed the engine, whose tool lives in a session of its own, and it survived;
    the teardown now SIGINTs the engine first, then kills what still carries this run's marker — so
    even an engine that leaves its tool (FAKE_LEAVE_TOOL) leaves nothing behind."""
    h = harness(env=env)
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    engine = h.procs[0].pid
    assert wait_until(lambda: [pid for pid in env_carriers("FAKE_RUNS", str(runs_root)) if pid != engine],
                      30), "the tool never started"
    assert not tool_recorded(run_dir), "the record was written before the teardown: the window closed"
    h.kill_all()
    if not env.get("FAKE_LEAVE_TOOL"):          # this engine stops itself on SIGINT and writes why
        assert json.loads((run_dir / "run.json").read_text())["state"] == "stopped", \
            "the teardown killed an engine that would have written its own stop (SIGINT comes first)"
    assert wait_until(lambda: not env_carriers("FAKE_RUNS", str(runs_root)), 10), \
        "a process of this test survived its teardown"


def test_the_teardown_never_signals_a_process_that_does_not_carry_the_marker(harness, runs_root, monkeypatch):
    """NEXT 631 (the review's probe B, in the teardown): a recorded pid, and a pid one /proc scan
    returned, need not be this test's own by the time it signals — a reused number, or a run planted
    by an earlier test. The old teardown SIGKILLed whatever tool-pgids named. Here a record names a
    live stranger and the sweep is handed the same stranger's pid, as the scan would be if the
    kernel reused it right after listing it: _marked_sigkill reads /proc/<pid>/environ again before
    the signal and leaves the stranger alone."""
    h = harness(env={"FAKE_LEAVE_TOOL": "1"})    # the engine exits on SIGINT, leaving its tool to the sweep
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    wait_for_engine(h, lambda: tool_recorded(run_dir), "the tool record")
    stranger = subprocess.Popen([SLEEP_BIN, "60"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    with open(run_dir / "tool-pgids", "a") as f:     # a record that is not this test's process
        f.write(f"{stranger.pid}\n")
    real, calls = sys.modules[__name__].env_carriers, [0]

    def carriers(name, value):                        # the scan saw the marker on a stranger's pid
        calls[0] += 1
        return real(name, value) + ([stranger.pid] if calls[0] == 1 else [])
    monkeypatch.setattr(sys.modules[__name__], "env_carriers", carriers)
    try:
        h.kill_all()
        assert not wait_until(lambda: stranger.poll() is not None, 2), \
            "the teardown signalled a pid that does not carry its FAKE_RUNS marker"
    finally:
        try:
            os.killpg(stranger.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stranger.wait(timeout=30)
        except subprocess.TimeoutExpired:
            stranger.kill()


def test_the_teardown_names_what_it_could_not_reap_when_environ_cannot_be_read(harness, runs_root,
                                                                               monkeypatch):
    """NEXT 631 minor 2 (the review's probe D): with every /proc/<pid>/environ unreadable no marker
    can prove an engine or a tool is this test's, so nothing is signalled. The old teardown returned
    as though it were done, leaving its own engine and the tool alive; now it fails loudly, naming
    the child it left (the harness fixture's own teardown, with /proc readable again, reaps them)."""
    h = harness()
    assert h.manager.start(request()) == (SITE, RUN_ID)
    run_dir = runs_root / SITE / RUN_ID
    wait_for_engine(h, lambda: tool_recorded(run_dir), "the tool record")
    real = Path.read_bytes

    def read_bytes(self):
        if str(self).startswith("/proc/") and str(self).endswith("/environ"):
            raise PermissionError(13, "Permission denied (the hidepid stand-in)")
        return real(self)
    with monkeypatch.context() as patch:           # undone here, so the fixture's teardown reaps them
        patch.setattr(Path, "read_bytes", read_bytes)
        patch.setattr(sys.modules[__name__], "KILL_GRACE", 0.5)   # the waits are not the pin; keep it quick
        with pytest.raises(AssertionError, match="left its own child"):
            h.kill_all()


def test_start_builds_the_engine_command_line_and_picks_a_free_run_id(harness, runs_root):
    (runs_root / SITE / RUN_ID).mkdir()             # a run started in the same second exists
    h = harness(engine=False)                       # a child that exits at once: only the argv here
    assert h.manager.start(request()) == (SITE, f"{RUN_ID}-2")
    assert h.argvs[0] == [sys.executable, "-m", "scanengine.cli", "run",
                          "--site", SITE, "--engagement", EID, "--range", RANGE,
                          "--profile", "quick", "--stages", "discover,ports",
                          "--run-id", f"{RUN_ID}-2"]
    assert h.log_paths[0] == runs_root / SITE / f".{RUN_ID}-2.engine.log"
    off = harness(engine=False)                     # the baseline box unticked asks for a flag
    off.manager.start(request(baseline=False))
    assert off.argvs[0][-1] == "--no-baseline"
    full = harness(engine=False)                    # the full web box ticked asks for its flag
    req = request()
    req.full_web = True
    full.manager.start(req)
    assert full.argvs[0][-1] == "--full-web" and "--full-web" not in h.argvs[0]


def test_the_manager_passes_each_target_separately(harness, runs_root):
    """One --target per hostname, in the order the form gave them: the engine resolves each name
    itself, so joining them into one argument would hand `--target` a name with a comma in it.
    The fake engine takes today's flags only, so this child exits at once: the argv is the point."""
    h = harness(engine=False)
    h.manager.start(names_request("a.example.com", "b.example.com"))
    argv = h.argvs[0]
    assert argv[argv.index("--target"):argv.index("--target") + 4] == [
        "--target", "a.example.com", "--target", "b.example.com"]
    assert flag(argv, "--range") == RANGE        # the posted range still goes


def test_a_range_only_request_still_builds_todays_argv(harness, runs_root):
    """Hostnames are an addition: a request that names none builds the command line exactly as it
    was before a run could be aimed at a name."""
    h = harness(engine=False)
    h.manager.start(request())
    assert h.argvs[0] == [sys.executable, "-m", "scanengine.cli", "run",
                          "--site", SITE, "--engagement", EID, "--range", RANGE,
                          "--profile", "quick", "--stages", "discover,ports",
                          "--run-id", RUN_ID]


def test_the_launcher_is_told_where_the_runs_live(harness, runs_root):
    """The engine and this console have to agree on one runs tree (scanengine/cli.py runs_dir)."""
    h = harness(engine=False)                       # a child that exits at once: only the env here
    h.manager.start(request())
    assert h.envs[0]["SCAN_RUNS_DIR"] == str(runs_root)     # the folder the page will watch
    assert h.envs[0]["PATH"] == os.environ["PATH"]          # the rest of the environment carries over


def test_a_new_start_clears_the_refusal_of_the_run_before_it(harness, runs_root):
    h = harness(env={"FAKE_REFUSE": "1"})
    assert h.manager.last_error is None
    h.manager.start(request())
    wait_for_refusal(h, "the refusal left no record")
    h.env = {"FAKE_RUNS": str(runs_root), "FAKE_FINISH": "1"}    # this child runs and finishes
    # the refusal wrote nothing, and still its id is never issued again (P3-RUNID-1)
    assert h.manager.start(request()) == (SITE, f"{RUN_ID}-2")
    assert h.manager.last_error is None                # a new run is not the old run's refusal
    try:                                               # NEXT 560: its own exit, then the watcher frees the slot
        h.procs[-1].wait(timeout=ENGINE_TIMEOUT)
    except subprocess.TimeoutExpired:                  # NEXT 567 c: fail closed with a named message, never a bare timeout
        raise AssertionError(
            f"the fake engine did not exit within {ENGINE_TIMEOUT:g} s: the new run that finishes") from None
    assert wait_until(lambda: h.manager.active() is None, ENGINE_TIMEOUT)
    assert (runs_root / SITE / f"{RUN_ID}-2").is_dir() and not (runs_root / SITE / RUN_ID).exists()


def test_a_run_that_finishes_clears_the_active_slot_and_reports_done(harness, runs_root):
    h = harness(env={"FAKE_FINISH": "1"})
    assert h.manager.start(request()) == (SITE, RUN_ID)
    assert wait_until(lambda: h.manager.active() is None), "the watcher never cleared the run"
    assert h.manager.status(SITE, RUN_ID)["state"] == "done"


def test_stop_sigsint_the_engine_and_its_tool_group_goes_with_it(harness, runs_root):
    h = harness()
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: tool_recorded(run_dir)), "no tool group was recorded"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    engine_pid = int((run_dir / "engine.pid").read_text())
    assert alive(tool_pgid)
    assert h.manager.stop(SITE, RUN_ID) is True
    assert wait_until(lambda: not alive(tool_pgid)), "the sleep in its own group is still running"
    assert wait_until(lambda: not alive(engine_pid)), "the engine survived its own SIGINT"
    assert wait_until(lambda: h.manager.active() is None)
    assert h.manager.status(SITE, RUN_ID)["state"] == "stopped"


def test_stop_forces_a_kill_when_the_engine_ignores_sigint(harness, runs_root):
    h = harness(env={"FAKE_IGNORE_SIGINT": "1"}, stop_grace=1)
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: tool_recorded(run_dir)), "no tool group was recorded"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    engine_pid = int((run_dir / "engine.pid").read_text())
    began = time.time()
    assert h.manager.stop(SITE, RUN_ID) is True
    assert time.time() - began >= 0.9                       # it waited the grace period out
    assert wait_until(lambda: not alive(engine_pid)), "the engine ignored SIGINT forever"
    assert wait_until(lambda: not alive(tool_pgid)), "a tool group survived the forced kill"
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "killed by console"
    assert wait_until(lambda: h.manager.active() is None)


def test_a_forced_stop_reaches_a_tool_that_started_after_the_stop_began(harness, runs_root):
    """A guard may still be starting a tool when the kill goes out, so the manager re-reads
    tool-pgids until a pass finds nothing new; one read would leave this sleep running."""
    h = harness(env={"FAKE_IGNORE_SIGINT": "1", "FAKE_LATE_TOOL": "0.3"}, stop_grace=1)
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: tool_recorded(run_dir)), "no tool group was recorded"

    def pgids() -> list[int]:
        return [int(line) for line in (run_dir / "tool-pgids").read_text().split()]

    assert h.manager.stop(SITE, RUN_ID) is True
    assert wait_until(lambda: len(pgids()) == 2), "the engine never started its tool after the stop"
    assert wait_until(lambda: not any(alive(pgid) for pgid in pgids())), \
        "a tool group started during the kill survived it"


def test_a_tool_pgid_line_that_is_not_a_number_is_reported_not_dropped(harness, runs_root, capfd):
    """A torn append leaves a line that names no group, so a tool may still be scanning while the
    console says the run is stopped. It is said on stderr, written to the site's audit log, and put
    in the reason the stopped stage carries — never filtered away as if the file had said nothing."""
    h = harness(env={"FAKE_IGNORE_SIGINT": "1", "FAKE_JUNK_PIDS": "1"}, stop_grace=1)
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    torn = run_dir / "tool-pgids"        # the child engine writes it a moment after it starts
    assert wait_until(lambda: torn.is_file() and "not-a-pid" in torn.read_text()), \
        "the fake engine never left its torn line"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    assert h.manager.stop(SITE, RUN_ID) is True
    assert wait_until(lambda: not alive(tool_pgid)), "the junk line stopped the real group's kill"

    reason = RunState.load(run_dir).stages["discover"].reason
    assert reason.startswith(KILLED_BY_CONSOLE), "the kill is still what stopped the run"
    assert "not-a-pid" in reason and "tool-pgids" in reason

    err = capfd.readouterr().err                       # said out loud, as it happens
    assert "scan: warning:" in err and "not-a-pid" in err

    records = [json.loads(line) for line in
               (runs_root / SITE / "audit.jsonl").read_text().splitlines()]
    noted = [r for r in records if r.get("result") == "NOTED"]
    assert len(noted) == 1, "reported once, however many passes read the file"
    assert noted[0]["tool"] == "tool-pgids" and "not-a-pid" in noted[0]["reason"]
    assert noted[0]["run"] == RUN_ID and noted[0]["ts"]
    assert wait_until(lambda: h.manager.active() is None)


def test_a_tool_pgid_file_of_junk_alone_is_still_reported(harness, runs_root, capfd):
    """Nothing to kill and one line that names no group: the kill has nothing to do, and the line
    is still reported. No engine runs here, so the manager is pointed at the file directly."""
    h = harness()
    run_dir = plant_run(runs_root, RUN_ID, state="running",
                        stages={"discover": StageState(state="running")})
    (run_dir / "tool-pgids").write_text("not-a-pid\n")
    note = h.manager._kill_tool_groups(run_dir)
    assert note.startswith("tool-pgids held a line"), note
    assert "not-a-pid" in note and "scan: warning:" in capfd.readouterr().err
    record = json.loads((runs_root / SITE / "audit.jsonl").read_text())
    assert record["result"] == "NOTED" and record["run"] == RUN_ID
    assert h.manager._kill_tool_groups(run_dir).count("not-a-pid") == 1     # once per kill, not twice


def test_a_real_pgid_list_is_not_reported_as_junk(harness, runs_root, capfd):
    """The ordinary case stays quiet: pids only, nothing killed by this path, nothing said."""
    h = harness()
    run_dir = plant_run(runs_root, RUN_ID)
    (run_dir / "tool-pgids").write_text(f"{dead_pid()}\n")
    assert h.manager._kill_tool_groups(run_dir) == ""
    assert capfd.readouterr().err == ""
    assert not (runs_root / SITE / "audit.jsonl").exists()


def test_stop_only_works_for_the_run_that_is_running(harness, runs_root):
    h = harness()
    h.manager.start(request())
    assert h.manager.stop(SITE, "20261112_160000") is False  # a run id this console is not running
    assert h.manager.active() == (SITE, RUN_ID)              # so nothing was stopped
    assert h.manager.stop(SITE, RUN_ID) is True


# --- killing a dead engine's tool groups, without killing a stranger (audit 1, 14 Nov) --------
# A guard puts every tool in its own session, so killing the engine never reaches it, and a run
# folder's pid may belong to some unrelated program by the time anyone reads the list again.

def test_a_group_that_is_still_one_of_the_runs_tools_is_killed(runs_root, fake_proc):
    """The normal case, and the only one: the leader is the tool run.json recorded."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4001, 4002)
    seen = fake_proc(leaders={4001, 4002},
                     exes={4001: "/usr/bin/nmap", 4002: "/usr/bin/python3"})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4001]
    assert seen.killed == [4001]                     # 4002: a session leader, but not a scan tool


def test_a_reused_pid_is_not_killed_and_says_so(runs_root, fake_proc, caplog):
    """/proc/<pid>/exe names the program, so a pid the kernel handed to something else since the
    run wrote it down is left alone — loudly, because a tool may still be scanning."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4003)
    seen = fake_proc(leaders={4003}, exes={4003: "/usr/bin/python3"})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []
    assert "pgid 4003 is no longer a scan tool; not killed" in caplog.text


def test_a_group_that_no_longer_leads_its_own_session_is_not_killed(runs_root, fake_proc):
    """os.getsid(pgid) != pgid: that pid is a member of somebody else's session now, whatever it
    runs, so a group kill would hit an unrelated process tree."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4004)
    seen = fake_proc(leaders=set(), exes={4004: "/usr/bin/nmap"})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []


def test_a_script_tool_started_through_an_interpreter_is_killed_by_its_script(runs_root, fake_proc):
    """testssl.sh is a shell script: its group leader's exe is bash, so the run's tool is the
    script in argv[1] — which is what a leader has to resolve to for the group to be killed."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4005)
    fake_proc(leaders={4005}, exes={4005: "/usr/bin/bash"},
              argvs={4005: ["/usr/bin/bash", "/opt/testssl.sh", "--mode", "parallel"]})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4005]


# --- NEXT 190 (a): a recorded group whose leader died while members of it still run ---------------
# A tool that forks workers (start_new_session makes every process in the group share pgrp == sid ==
# the recorded pid). The group used to read gone and Stop could say "stopped" while they scanned.

def test_a_leaderless_group_whose_member_is_the_runs_tool_is_live_and_killed(runs_root, fake_proc):
    """The leader is gone; a member resolves to the run's nmap: live, and the kill reaches the group."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4101)
    seen = fake_proc(pgrps={4102: 4101}, exes={4102: "/usr/bin/nmap"})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4101]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4101]
    assert seen.killed == [4101]


def test_a_leaderless_group_proven_by_its_members_script_is_killed(runs_root, fake_proc):
    """testssl.sh under bash: the member's exe is bash, its argv[1] is the run's script."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4111)
    seen = fake_proc(pgrps={4112: 4111}, exes={4112: "/usr/bin/bash"},
                     argvs={4112: ["/usr/bin/bash", "/opt/testssl.sh", "--mode", "parallel"]})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4111]
    assert seen.killed == [4111]


def test_an_unproven_member_that_started_with_the_run_is_live_and_never_signalled(runs_root, fake_proc,
                                                                                   caplog):
    """Pen ruling (Q1, fail closed): a live member in the recorded session that started at or after the
    run's start counts as live even though its exe/argv prove nothing — so Stop never says stopped —
    but it is never signalled, because it cannot be proved this run's tool."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4105)
    seen = fake_proc(pgrps={4106: 4105}, exes={4106: "/usr/bin/python3"},
                     ticks={4106: 77}, after_ticks={77})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4105]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []
    assert "may be one of the run's tools" in caplog.text      # the named no-signal warning


def test_an_unproven_member_that_started_before_the_run_is_gone(runs_root, fake_proc):
    """The starttime rule: a member older than the run cannot be its tool's child; the group is gone."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4107)
    seen = fake_proc(pgrps={4108: 4107}, exes={4108: "/usr/bin/python3"}, ticks={4108: 78})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []


def test_a_member_in_another_session_proves_nothing(runs_root, fake_proc):
    """pgrp alone is not enough: a member of the recorded group whose session differs (a reused group
    id) fails the identity rule, even when it started after the run."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4109)
    seen = fake_proc(pgrps={4110: 4109}, sids={4110: 1}, exes={4110: "/usr/bin/python3"},
                     ticks={4110: 79}, after_ticks={79})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []


def test_a_zombie_leader_with_no_members_is_gone(runs_root, fake_proc):
    """The leader is a zombie (no exe, no argv, state Z): it cannot scan, so the group is gone."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4113)
    seen = fake_proc(leaders={4113}, exes={4113: "/usr/bin/nmap"}, states={4113: b"Z"})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []


def test_started_after_run_fails_closed_when_it_cannot_tell(monkeypatch):
    """NEXT 190 a r1 m1 (pen ruling): no run start, a start that will not parse, a start that is not
    even a string, or no /proc/uptime is "cannot tell", never "gone". The future-stamp row shows the
    answer really changes when uptime stops reading (it is False while readable)."""
    assert manager_module._started_after_run(77, None) is True
    assert manager_module._started_after_run(77, "not-a-date") is True
    assert manager_module._started_after_run(77, 5) is True       # a torn run.json: not a string at all
    future = (datetime.now().astimezone() + timedelta(days=1)).isoformat()
    assert manager_module._started_after_run(77, future) is False
    monkeypatch.setattr(manager_module, "_proc_uptime", lambda: None)
    assert manager_module._started_after_run(77, future) is True


@pytest.mark.parametrize("started", [None, "not-a-date"], ids=["no-start", "garbage-start"])
def test_an_unproven_member_reads_live_when_the_run_start_cannot_be_read(runs_root, fake_proc,
                                                                         monkeypatch, started):
    """NEXT 190 a r1 m1: a run.json whose started is null (or garbage) cannot show a member began
    before the run, so a live unprovable member in the recorded session keeps its group live (held)
    and is never signalled — not "gone"."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS, started=started)
    plant_pgids(run_dir, 4105)
    seen = fake_proc(pgrps={4106: 4105}, exes={4106: "/usr/bin/python3"}, ticks={4106: 77})
    monkeypatch.setattr(manager_module, "_started_after_run", REAL_STARTED_AFTER)
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=started) == [4105]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=started) == []
    assert seen.killed == []


def test_an_unproven_member_reads_live_when_uptime_cannot_be_read(runs_root, fake_proc, monkeypatch):
    """NEXT 190 a r1 m1: /proc/uptime unreadable is "cannot tell" too. With the member aged against a
    run stamped tomorrow it would read gone; fail closed makes it live (held, never signalled)."""
    started = (datetime.now().astimezone() + timedelta(days=1)).isoformat()
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS, started=started)
    plant_pgids(run_dir, 4105)
    seen = fake_proc(pgrps={4106: 4105}, exes={4106: "/usr/bin/python3"}, ticks={4106: 77})
    monkeypatch.setattr(manager_module, "_started_after_run", REAL_STARTED_AFTER)
    monkeypatch.setattr(manager_module, "_proc_uptime", lambda: None)
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=started) == [4105]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=started) == []
    assert seen.killed == []


def test_a_pending_leader_in_a_maybe_group_is_looked_at_again_and_killed(runs_root, fake_proc,
                                                                         monkeypatch):
    """NEXT 190 a r1 m4 (mutant M8): the order proved -> pending -> maybe keeps NEXT 324's look-again.
    A leader caught mid-exec sits in a group that is also maybe (a live unprovable member started with
    the run). Checking maybe first would mark the group seen and Stop would end "not stopped" instead
    of killing it once the exec finishes; it must land in pending, and pass 2 must kill it."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4201)
    seen = fake_proc(leaders={4201}, pending={4201}, pgrps={4202: 4201},
                     exes={4202: "/usr/bin/python3"}, ticks={4202: 77}, after_ticks={77})

    def exec_finished(_seconds):
        seen.pending.discard(4201)                # the leader's exec finished between the passes
        seen.exes[4201] = "/usr/bin/nmap"         # and it now runs the run's tool

    monkeypatch.setattr(manager_module.time, "sleep", exec_finished)
    assert ScanManager(runs_root)._kill_tool_groups(run_dir) == ""
    assert seen.killed == [4201]


def test_pgid_1_is_never_probed_in_the_kernel(monkeypatch):
    """NEXT 190 a r1 n4: os.kill(-1, 0) asks about EVERY process, so pgid 1 is never probed."""
    calls = []
    monkeypatch.setattr(manager_module.os, "kill", lambda pid, sig: calls.append((pid, sig)))
    assert manager_module._group_maybe_alive(1) is False
    assert calls == []


def test_pgid_1_is_never_scanned_or_signalled(runs_root, fake_proc, caplog):
    """NEXT 190 a r1 m4 (mutant M12): a hand-edited tool-pgids line "1" names init's group. Even a
    process in group 1 that resolves to a run tool must never prove (or be signalled for) it: the
    scan's own pgid > 1 guard drops it, and the group is only named as not a scan tool."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 1)
    seen = fake_proc(pgrps={2: 1}, sids={2: 1}, exes={2: "/usr/bin/nmap"})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []
    assert "pgid 1 is no longer a scan tool; not killed" in caplog.text


def test_kill_group_refuses_pgid_1_zero_and_the_consoles_own_group(monkeypatch, caplog):
    """NEXT 190 a r1 n4: os.killpg(1) is kill(-1) (every process), 0/negative names the caller's own
    group, and the console's own group is itself. All are refused with a logged line, before the
    kernel is asked (defence in depth: no caller should reach any of them)."""
    calls = []
    monkeypatch.setattr(manager_module.os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))
    manager_module._kill_group(1)
    manager_module._kill_group(0)
    manager_module._kill_group(-5)
    manager_module._kill_group(os.getpgrp())
    assert calls == []
    assert caplog.text.count("refusing to kill process group") == 4


# -- the same rules against the real /proc: a real group whose leader exited, its forked child left ---

FORK_AND_EXIT = ("import os, time\n"
                 "if os.fork() == 0:\n"
                 "    time.sleep(60)\n")

PYTHON_TOOL = {"python": {"path": sys.executable, "version": None, "privileged": False}}


def _group_members(pgid: int) -> list[int]:
    """The live, non-zombie pids in that process group, read straight from /proc."""
    members = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            fields = Path(f"/proc/{name}/stat").read_bytes().rsplit(b")", 1)[1].split()
        except OSError:
            continue
        if len(fields) >= 4 and int(fields[2]) == pgid and fields[0] not in (b"Z", b"X"):
            members.append(int(name))
    return members


@pytest.fixture
def forked_group():
    """A real group (its own session) whose leader has exited and been reaped while one forked child
    (same binary, no exec) still runs in it. Returns (pgid, child pid)."""
    groups: list[int] = []

    def start() -> tuple[int, int]:
        proc = subprocess.Popen([sys.executable, "-c", FORK_AND_EXIT], start_new_session=True)
        pgid = proc.pid
        proc.wait(timeout=60)                     # the leader is reaped: gone, not a zombie
        groups.append(pgid)
        assert wait_until(lambda: _group_members(pgid), 5), "the forked child is not in the group"
        members = _group_members(pgid)
        assert len(members) == 1, f"one forked child expected, got {members}"
        return pgid, members[0]

    yield start
    for pgid in groups:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def test_a_real_leaderless_group_whose_member_is_the_runs_tool_is_live_and_killed(runs_root, forked_group):
    pgid, child = forked_group()
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=PYTHON_TOOL)
    plant_pgids(run_dir, pgid)
    assert manager_module._live_tool_groups(run_dir, PYTHON_TOOL, started=STARTED) == [pgid]
    assert manager_module.kill_tool_groups(run_dir, PYTHON_TOOL, started=STARTED) == [pgid]
    assert wait_until(lambda: not alive(child), 5), "the leaderless group's member survived the kill"
    assert not _group_members(pgid)


def test_a_real_unproven_member_started_with_the_run_is_live_and_never_signalled(runs_root, forked_group,
                                                                                  monkeypatch):
    pgid, child = forked_group()
    started = (datetime.now().astimezone() - timedelta(minutes=5)).isoformat()
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS, started=started)
    plant_pgids(run_dir, pgid)
    kills: list[int] = []
    monkeypatch.setattr(manager_module, "_kill_group", kills.append)
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=started) == [pgid]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=started) == []
    assert kills == [] and alive(child), "a group that cannot be proved was signalled"


def test_the_three_callers_treat_a_real_unproven_member_as_live(runs_root, forked_group):
    """The hold, the post-scan decision and the final tools-gone check all read the group live; none
    of them signals it, and the answer clears once the member is gone."""
    pgid, child = forked_group()
    started = (datetime.now().astimezone() - timedelta(minutes=5)).isoformat()
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS, started=started,
                        stages={"analyse": StageState(state="running", started=STARTED)})
    plant_pgids(run_dir, pgid)
    m = ScanManager(runs_root, clock=CLOCK)
    try:
        assert m._tools_note(run_dir, True, RUN_ID) == manager_module.TOOL_LEFT_RUNNING
        assert m._post_scan_state(run_dir) == "force"
        assert m._tools_gone(run_dir) is False
        os.killpg(pgid, signal.SIGKILL)
        assert wait_until(lambda: not alive(child), 5)
        assert wait_until(lambda: m._tools_gone(run_dir), 5)
        assert m._tools_note(run_dir, True, RUN_ID) is None
    finally:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


# -- NEXT 190 a r1 MF1: a live leader that failed the kill's own check is never killed on a member's proof ----

SPAWN_AND_EXEC = ("import os, sys, time\n"
                  "if os.fork() == 0:\n"
                  "    os.execv(sys.argv[1], sys.argv[1:])\n"
                  "time.sleep(60)\n")

OWN_GROUP_READER = r'''
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from app import manager as manager_module
run_dir, sleep_path, started = Path(sys.argv[2]), sys.argv[3], sys.argv[4]
child = os.fork()
if child == 0:
    devnull = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull, 1)                       # the member must not hold the reader's output pipe open
    os.dup2(devnull, 2)
    try:
        os.execv(sleep_path, [sleep_path, "60"])
    finally:
        os._exit(127)
import time
deadline = time.monotonic() + 20
while True:
    try:
        exe = os.readlink("/proc/%d/exe" % child)
        laid_out = bool(open("/proc/%d/cmdline" % child, "rb").read())
    except OSError:
        exe, laid_out = "", False
    if os.path.realpath(exe) == sleep_path and laid_out:
        break
    if time.monotonic() >= deadline:
        print(json.dumps({"error": "the member never exec'd"}))
        sys.exit(2)
    time.sleep(0.01)
pgid = os.getpgrp()
tools = {"sleep": {"path": sleep_path, "version": None, "privileged": False}}
with open(os.path.join(run_dir, "tool-pgids"), "w") as pgids:
    pgids.write("%d\n" % pgid)
signals = []
real_killpg = os.killpg
os.killpg = lambda group, sig: signals.append([group, sig])
try:
    killed = manager_module.kill_tool_groups(run_dir, tools, started=started)
finally:
    os.killpg = real_killpg
print(json.dumps({"pgid": pgid, "pid": os.getpid(), "child": child,
                  "killed": killed, "signals": signals}))
'''


@pytest.fixture
def live_leader_group():
    """A real session leader (a python this test started) that stays live while one forked member of
    its group execs `argv`. The leader itself runs no tool of the run: the exact group MF1 is about.
    Returns (pgid, the member pid that runs argv[0])."""
    procs: list[subprocess.Popen] = []

    def start(argv: list[str]) -> tuple[int, int]:
        proc = subprocess.Popen([sys.executable, "-c", SPAWN_AND_EXEC, *argv],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        procs.append(proc)
        pgid = proc.pid
        want = os.path.realpath(argv[0])

        def member_ready() -> bool:
            return any(manager_module._proc_exe(pid) == want and manager_module._proc_argv(pid)
                       for pid in _group_members(pgid) if pid != pgid)

        assert wait_until(member_ready, 10), f"a member of group {pgid} never exec'd {argv[0]}"
        return pgid, next(pid for pid in _group_members(pgid)
                          if pid != pgid and manager_module._proc_exe(pid) == want)

    yield start
    for proc in procs:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait(timeout=30)


def test_a_live_leader_that_failed_its_check_blocks_a_members_proof(runs_root, fake_proc, caplog):
    """NEXT 190 a r1 MF1: a live session leader the kill's own check just refused (not the run's tool,
    or a reused pgid) is positive evidence that the group is no longer the run's; a member that still
    resolves to a recorded path must NOT prove it. The group reads live (held), never signalled."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4301)
    seen = fake_proc(leaders={4301}, pgrps={4302: 4301},
                     exes={4301: "/usr/bin/python3", 4302: "/usr/bin/nmap"})
    assert manager_module._live_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [4301]
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []
    assert seen.killed == []
    assert "pgid 4301 has a live member that may be one of the run's tools; not killed" in caplog.text


def test_a_live_leader_that_failed_its_check_never_kills_its_group_f1(runs_root, live_leader_group,
                                                                      monkeypatch):
    """MF1 F1: the recorded group's leader is a live python that is no tool of the run; a forked child
    of its group exec'd the recorded binary. The member's proof used to killpg the whole group — a kill
    of a group whose leader the kill itself had just refused. It reads live and nothing is signalled."""
    pgid, member = live_leader_group([SLEEP_BIN, "60"])
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=TOOL_SLEEP)
    plant_pgids(run_dir, pgid)
    kills: list[int] = []
    monkeypatch.setattr(manager_module, "_kill_group", kills.append)
    assert manager_module._live_tool_groups(run_dir, TOOL_SLEEP, started=STARTED) == [pgid]
    assert manager_module.kill_tool_groups(run_dir, TOOL_SLEEP, started=STARTED) == []
    assert kills == [] and alive(member), "a group whose live leader failed the check was signalled"


def test_a_live_leader_that_failed_its_check_never_kills_its_group_f2(runs_root, live_leader_group,
                                                                      monkeypatch, tmp_path):
    """MF1 F2: the same live leader, its member matched only by argv[1] — `flock <recorded script>
    sleep`, the other member proof. Still never signalled."""
    script = tmp_path / "tool.sh"
    script.write_text("#!/bin/sh\nexit 0\n")
    flock_bin = shutil.which("flock") or "/usr/bin/flock"
    pgid, member = live_leader_group([flock_bin, str(script), "sleep", "60"])
    tools = {"testssl": {"path": str(script), "version": None, "privileged": False}}
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=tools)
    plant_pgids(run_dir, pgid)
    kills: list[int] = []
    monkeypatch.setattr(manager_module, "_kill_group", kills.append)
    assert manager_module._live_tool_groups(run_dir, tools, started=STARTED) == [pgid]
    assert manager_module.kill_tool_groups(run_dir, tools, started=STARTED) == []
    assert kills == [] and alive(member), "a group whose live leader failed the check was signalled"


def test_the_recorded_group_that_is_the_readers_own_is_never_signalled_f7(runs_root):
    """MF1 F7: the record names the READER's own process group (a console that leads its own session on
    a reused pgid) and a child in it runs the recorded binary: a group kill would SIGKILL the console
    itself. A real reader process (its own session) must read the group live and signal nothing;
    _kill_group's own-group refusal is the second line. The reader patches os.killpg to a recorder, so
    the RED run records the kill instead of dying."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=TOOL_SLEEP, started=STARTED)
    reader = subprocess.Popen([sys.executable, "-c", OWN_GROUP_READER, str(REPO_ROOT), str(run_dir),
                               SLEEP_BIN, STARTED],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True, cwd=str(REPO_ROOT))
    try:
        out, err = reader.communicate(timeout=60)
        assert reader.returncode == 0, err.decode()
        result = json.loads(out)
        assert result["pgid"] == result["pid"] == reader.pid
        assert result["killed"] == [] and result["signals"] == [], result
        assert alive(result["child"]), "the process group of the reader itself was signalled"
    finally:
        try:
            os.killpg(reader.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            reader.wait(timeout=30)
        except subprocess.TimeoutExpired:
            reader.kill()


def test_stat_group_and_starttime_answer_from_the_kernel():
    """The real /proc shapes behind the member rule: our own group, session and starttime parse; a
    dead pid gives nothing; the starttime rule is true for a run that began before this process and
    false for one stamped after it; no stamp at all is true (fail closed, r1 m1)."""
    state, pgrp, sid, ticks = manager_module._stat_group(os.getpid())
    assert state not in (b"Z", b"X") and pgrp == os.getpgrp() and sid == os.getsid(0)
    assert isinstance(ticks, int) and ticks >= 0
    assert os.getpid() in manager_module._proc_pids()
    assert manager_module._stat_group(dead_pid()) is None
    now = datetime.now().astimezone()
    assert manager_module._started_after_run(ticks, (now - timedelta(days=1)).isoformat()) is True
    assert manager_module._started_after_run(ticks, (now + timedelta(days=1)).isoformat()) is False
    assert manager_module._started_after_run(ticks, None) is True      # cannot tell: fail closed (NEXT 190 a r1 m1)


def test_a_group_that_has_vanished_or_is_not_ours_is_skipped(runs_root, fake_proc):
    """A tool that already died, or another user's, is nobody's error: skip, never raise."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4006, 4007, 4008)
    fake_proc(leaders={4006}, raises={4006: ProcessLookupError(), 4007: PermissionError(),
                                      4008: FileNotFoundError()})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []


def test_no_pgids_file_is_nothing_to_kill(runs_root, fake_proc):
    """A run that never started a tool (or an engine that died before its first call)."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    fake_proc()
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == []


def test_a_run_json_whose_tools_are_null_kills_nothing_and_does_not_raise(runs_root, fake_proc):
    """An old or hand-made run.json may say `tools: null`: recover() must not crash on it."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4009)
    seen = fake_proc(leaders={4009}, exes={4009: "/usr/bin/nmap"})
    assert manager_module.kill_tool_groups(run_dir, None, started=STARTED) == []
    assert seen.killed == []


def test_a_group_an_earlier_pass_handled_is_neither_checked_nor_logged_again(runs_root, fake_proc,
                                                                           caplog):
    """The forced kill re-reads the list between passes; a group it already killed is gone by
    then and must not be reported as "no longer a scan tool"."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4010, 4011)
    seen = fake_proc(leaders={4011}, exes={4011: "/usr/bin/nmap"})
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, skip={4010}, started=STARTED) == [4011]
    assert seen.killed == [4011] and "pgid 4010" not in caplog.text


def test_stop_of_a_run_whose_engine_already_died_kills_its_tools_and_says_stopped(runs_root,
                                                                                 fake_proc):
    """The 409 of the 12 Nov lesson: once the child is reaped Stop refused, so an engine killed or
    OOM'd left its tools firing at the client network with nothing left to stop them."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED),
                                "ports": StageState(state="queued")})
    plant_pgids(run_dir, 4011, 4012)                 # a real tool and a pid that was reused
    seen = fake_proc(leaders={4011, 4012},
                     exes={4011: "/usr/bin/nmap", 4012: "/usr/bin/python3"})
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert seen.killed == [4011]
    state = RunState.load(run_dir)
    assert state.state == "stopped" and state.finished            # the stop its engine never wrote
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "engine gone, stopped by console"
    assert state.stages["ports"].state == "queued"                # only what was under way changes


def test_stop_of_a_run_with_no_folder_at_all_is_still_refused(runs_root, fake_proc):
    fake_proc()
    assert ScanManager(runs_root).stop(SITE, "20261112_160000") is False


def test_stop_does_not_touch_a_run_whose_engine_is_still_running(runs_root, fake_proc):
    """engine.pid alive: another console, or this one's own run, is still driving those tools."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS, pid=os.getpid())
    plant_pgids(run_dir, 4013)
    seen = fake_proc(leaders={4013}, exes={4013: "/usr/bin/nmap"})
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is False
    assert seen.killed == []
    assert RunState.load(run_dir).state == "running"


def test_stop_a_real_run_whose_engine_was_killed_externally(harness, runs_root):
    """End to end over the fake engine: kill it the way `kill` or systemd does, then Stop. Waits are
    15 s: under a loaded machine the watcher thread can take longer than the 5 s default to reap."""
    h = harness()
    h.manager.start(request())
    run_dir = runs_root / SITE / RUN_ID
    assert wait_until(lambda: tool_recorded(run_dir), 15), "no tool group was recorded"
    tool_pgid = int((run_dir / "tool-pgids").read_text().split()[0])
    engine_pid = int((run_dir / "engine.pid").read_text())
    os.kill(engine_pid, signal.SIGKILL)
    assert wait_until(lambda: h.manager.active() is None, 15), "the watcher never freed the slot"
    assert wait_until(lambda: not alive(engine_pid), 15)
    assert h.manager.stop(SITE, RUN_ID) is True                   # was a 409, and the tool survived
    assert wait_until(lambda: not alive(tool_pgid), 15), "the tool the dead engine left is still there"
    assert RunState.load(run_dir).state == "stopped"


def test_recover_marks_a_dead_running_run_interrupted_and_leaves_the_rest(runs_root):
    mine = plant_run(runs_root, RUN_ID, state="running",
                     stages={"discover": StageState(state="running", started=STARTED)})
    live = plant_run(runs_root, "20261112_153000", state="running", pid=os.getpid())
    finished = plant_run(runs_root, "20261112_144500")       # state done
    (runs_root / SITE / "notarun").mkdir()                   # junk, and a run without a pid file
    manager = ScanManager(runs_root)
    assert sorted(manager.recover()) == [RUN_ID]
    state = RunState.load(mine)
    assert state.state == "interrupted"
    assert state.stages["discover"].state == "stopped"
    assert state.stages["discover"].reason == "console restarted"
    assert RunState.load(live).state == "running"            # its engine.pid is a live process
    assert RunState.load(finished).state == "done"           # a finished run is nobody's business
    assert ScanManager(runs_root).recover() == []            # a second pass has nothing to fix


def test_recover_kills_the_tool_groups_of_the_run_it_interrupts(runs_root, fake_proc):
    """A console that died mid-run leaves its tools scanning too: interrupting the run is only
    half of it, and the other console that comes after has to reach those groups (audit 1)."""
    mine = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                     stages={"discover": StageState(state="running", started=STARTED)})
    plant_pgids(mine, 4021, 4022)                            # the run's nmap, and a reused pid
    seen = fake_proc(leaders={4021, 4022},
                     exes={4021: "/usr/bin/nmap", 4022: "/usr/bin/python3"})
    assert ScanManager(runs_root).recover() == [RUN_ID]
    assert seen.killed == [4021]
    assert RunState.load(mine).state == "interrupted"


def test_status_rejects_a_bad_site_or_run_id(runs_root):
    plant_run(runs_root, RUN_ID)
    manager = ScanManager(runs_root)
    assert manager.status("../x", RUN_ID) is None             # nothing may climb out of runs_root
    assert manager.status("../x/run.json", RUN_ID) is None
    assert manager.status("Lab", RUN_ID) is None              # a site name is lower case
    assert manager.status(SITE, "../20261112_145000") is None
    assert manager.status(SITE, "not-a-run-id") is None
    assert manager.status(SITE, "20261112_14500") is None
    assert manager.status(SITE, "2026-11-12T145000") is None
    assert manager.status(SITE, "20261112_145000/../x") is None
    assert manager.status(SITE, "20261112_150000") is None    # a valid id with no run folder


def test_status_reports_a_run_whose_engine_died_as_interrupted_with_its_elapsed_time(runs_root):
    plant_run(runs_root, RUN_ID, state="running", stages={"discover": StageState(
        state="running", started=STARTED), "ports": StageState(state="queued")})
    status = ScanManager(runs_root, clock=lambda: CLOCK).status(SITE, RUN_ID)
    assert status["state"] == "interrupted"        # run.json says running, but engine.pid is dead
    assert 29 <= status["elapsed_s"] <= 32         # CLOCK minus the start it recorded: 30 s
    assert status["current_stage"] == "discover"   # the stage it never got out of


def test_history_is_newest_first_and_skips_junk(runs_root):
    plant_run(runs_root, "20261112_145000")
    plant_run(runs_root, "20261112_150000")
    plant_run(runs_root, "20261112_144500", site=OTHER_SITE)
    (runs_root / SITE / "notarun").mkdir()                             # not a run id
    (runs_root / SITE / "audit.jsonl").write_text("{}\n")              # not a folder
    (runs_root / SITE / "20261112_130000").mkdir()                     # no run.json in it
    junk = runs_root / SITE / "20261112_120000"
    junk.mkdir()
    (junk / "run.json").write_text("{ not json")                       # unreadable
    manager = ScanManager(runs_root)
    # the unreadable run is listed, not hidden: a scan was launched and something went wrong, and a
    # history that drops it says it never happened (brief item 6/7)
    assert [row_id(r) for r in manager.history()] == ["20261112_150000", "20261112_145000",
                                                      "20261112_144500", "20261112_120000"]
    assert [row_fields(r).get("site") for r in manager.history()] == [SITE, SITE, OTHER_SITE, SITE]
    assert row_fields(manager.history()[-1])["state"] == "unreadable"
    assert [row_id(r) for r in manager.history(site=SITE)] == ["20261112_150000",
                                                              "20261112_145000",
                                                              "20261112_120000"]
    assert manager.history(site="nosite") == []


def test_a_run_from_a_newer_major_engine_is_listed_as_unreadable_not_misread(runs_root):
    """SCH1-min in the console: a run.json of a newer major (a field agent's run copied in) is a
    run this console cannot read, so it lists as unreadable, never as a run it guessed at."""
    run = plant_run(runs_root, "20261112_145000", state="done")
    raw = json.loads((run / "run.json").read_text())
    (run / "run.json").write_text(json.dumps({**raw, "schema_version": "2.0"}))
    manager = ScanManager(runs_root)
    assert [row_fields(r)["state"] for r in manager.history()] == ["unreadable"]
    major, minor = RUN_SCHEMA.split(".")
    raw["schema_version"] = f"{major}.{int(minor) + 1}"     # a newer minor still reads
    (run / "run.json").write_text(json.dumps(raw))
    assert [row_fields(r)["state"] for r in manager.history()] == ["done"]


def test_an_engine_that_refuses_to_start_leaves_its_stderr_in_last_error(harness, runs_root):
    h = harness(env={"FAKE_REFUSE": "1"})
    assert h.manager.start(request()) == (SITE, RUN_ID)
    wait_for_refusal(h, "the watcher recorded nothing")
    assert "no in-scope addresses in 192.0.2.0/29" in h.manager.last_error
    assert "without writing anything" not in h.manager.last_error   # it did write its refusal
    assert h.manager.active() is None
    assert not (runs_root / SITE / RUN_ID).exists()           # nothing was created for it


def test_item16_a_launch_failure_with_an_empty_log_is_not_an_empty_error(harness, runs_root):
    """Item 16: the child died before it wrote a line, so the tail the watcher kept was "" and the
    New-scan page showed a failure with nothing said about it."""
    h = harness(engine=False)                       # a child that exits at once and writes nothing
    assert h.manager.start(request()) == (SITE, RUN_ID)
    wait_for_refusal(h, "the watcher recorded nothing")
    assert h.manager.last_error == (
        f"the engine exited without writing anything to {h.log_paths[0]}")
    assert h.manager.active() is None
    assert not (runs_root / SITE / RUN_ID).exists()


def test_log_tail_is_the_running_stage_log_then_the_engine_log(runs_root):
    running = plant_run(runs_root, RUN_ID, state="running", pid=os.getpid(),
                        stages={"discover": StageState(state="running"),
                                "ports": StageState(state="queued")})
    tool_log = "".join(f"line {n}\n" for n in range(1, 41))
    (running / "discover.log").write_text(tool_log)
    (running / "ports.log").write_text("a queued stage has no log yet\n")
    (runs_root / SITE / f".{RUN_ID}.engine.log").write_text("engine: starting discover\n")
    manager = ScanManager(runs_root)
    assert manager.log_tail(SITE, RUN_ID) == tool_log         # the stage under way, not the engine
    tail = manager.log_tail(SITE, RUN_ID, max_bytes=8)
    assert len(tail.encode()) <= 8 and tail.endswith("line 40\n")
    finished = plant_run(runs_root, "20261112_150000")        # no stage running: the engine log
    (runs_root / SITE / ".20261112_150000.engine.log").write_text("engine: run finished\n")
    assert manager.log_tail(SITE, "20261112_150000") == "engine: run finished\n"
    plant_run(runs_root, "20261112_144500")                   # a run folder with nothing logged
    assert manager.log_tail(SITE, "20261112_144500") == ""
    assert manager.log_tail("../x", RUN_ID) == ""             # a bad name tails nothing
    assert manager.log_tail(SITE, "20261112_160000") == ""    # nor does a run that is not there


def test_log_tail_follows_the_newest_log_of_a_multi_tool_stage(runs_root):
    """ports writes naabu.log then ports.log, tls and ssh one log per target under tls/ and ssh/:
    the tail is whichever of the running stage's logs was written last."""
    running = plant_run(runs_root, RUN_ID, state="running", pid=os.getpid(),
                        stages={"tls": StageState(state="running")})
    (running / "tls").mkdir()
    (running / "tls" / "192.0.2.5_443.log").write_text("first target\n")
    newer = running / "tls" / "192.0.2.6_443.log"
    newer.write_text("second target\n")
    os.utime(running / "tls" / "192.0.2.5_443.log", (1, 1))
    manager = ScanManager(runs_root)
    assert manager.log_tail(SITE, RUN_ID) == "second target\n"
    ports = plant_run(runs_root, "20261112_150000", state="running", pid=os.getpid(),
                      stages={"ports": StageState(state="running")})
    (ports / "naabu.log").write_text("naabu found 3 ports\n")
    assert manager.log_tail(SITE, "20261112_150000") == "naabu found 3 ports\n"


def test_the_console_makes_a_first_time_site_folder_owner_only(tmp_path):
    """c7 review, 20 Nov (SAFE3): in the console flow the launcher makes the site's runs folder
    before the engine runs, so it must be owner-only too, or private_mkdir finds it already there
    and the site's audit log and engine logs stay readable by every local account."""
    old = os.umask(0)
    try:
        site_runs = tmp_path / "runs" / "lab"
        proc = manager_module.default_launcher([sys.executable, "-c", "pass"],
                                               site_runs / "engine.log", dict(os.environ))
        proc.wait(timeout=30)
    finally:
        os.umask(old)
    assert (os.stat(site_runs).st_mode & 0o777) == 0o700


# -- Task 4b: pid and stamp checks (the pen's line read of P1 Task 4) --------------------------------

HUGE_PID = 10 ** 29                                       # a 30-digit int: no pid_t holds it


class KillSpy:
    """os.kill as app/manager.py sees it: every call is recorded, and only os.getpid() ever reaches
    the real os.kill. Any other pid raises what the test says it would, or nothing (a live pid)."""

    def __init__(self, real):
        self.real = real
        self.calls: list[tuple[int, int]] = []
        self.raises: dict[int, BaseException] = {}

    def __call__(self, pid, sig):
        self.calls.append((pid, sig))
        if pid == os.getpid():
            return self.real(pid, sig)
        if pid in self.raises:
            raise self.raises[pid]
        return None


@pytest.fixture
def kill_spy(monkeypatch):
    spy = KillSpy(os.kill)
    monkeypatch.setattr(manager_module.os, "kill", spy)
    return spy


@pytest.mark.parametrize("pid", [0, -1, -4242])
def test_pid_alive_zero_or_less_is_not_alive_and_never_signalled(kill_spy, pid):
    """os.kill(0 or -n, 0) asks about a process group, never one pid: it must not be asked at all."""
    assert manager_module._pid_alive(pid) is False
    assert kill_spy.calls == []


def test_pid_alive_a_30_digit_pid_is_not_alive(kill_spy):
    kill_spy.raises[HUGE_PID] = OverflowError("signed integer is greater than maximum")
    assert manager_module._pid_alive(HUGE_PID) is False


def test_pid_alive_a_30_digit_pid_with_the_real_conversion_is_not_alive(monkeypatch):
    """The real os.kill refuses the int before any syscall, so no signal can go anywhere."""
    calls = []
    real = os.kill                                         # manager_module.os is this same module

    def guarded(pid, sig):
        calls.append(pid)
        assert pid == HUGE_PID                             # nothing else reaches the real call
        return real(pid, sig)

    monkeypatch.setattr(manager_module.os, "kill", guarded)
    assert manager_module._pid_alive(HUGE_PID) is False
    assert calls == [HUGE_PID]


def test_pid_alive_permission_denied_means_alive(kill_spy):
    kill_spy.raises[4242] = PermissionError(1, "Operation not permitted")
    assert manager_module._pid_alive(4242) is True


@pytest.mark.parametrize("exc", [ProcessLookupError(3, "No such process"), OverflowError("big"),
                                 ValueError("bad")])
def test_pid_alive_lookup_overflow_and_value_errors_mean_gone(kill_spy, exc):
    kill_spy.raises[4243] = exc
    assert manager_module._pid_alive(4243) is False


def test_pid_alive_a_dead_pid_is_not_alive(kill_spy):
    pid = dead_pid()
    kill_spy.raises[pid] = ProcessLookupError(3, "No such process")
    assert manager_module._pid_alive(pid) is False
    assert kill_spy.calls == [(pid, 0)]


def test_pid_alive_this_process_is_alive(kill_spy):
    assert manager_module._pid_alive(os.getpid()) is True
    assert kill_spy.calls == [(os.getpid(), 0)]


@pytest.mark.parametrize("pid", ["0", "-1"])
def test_a_running_run_with_engine_pid_zero_or_less_reads_interrupted(runs_root, kill_spy, pid):
    run_dir = plant_run(runs_root, RUN_ID, state="running",
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text(f"{pid}\n")
    assert ScanManager(runs_root, clock=lambda: CLOCK).status(SITE, RUN_ID)["state"] == "interrupted"
    assert kill_spy.calls == []


@pytest.mark.parametrize("pid", ["0", "-1"])
def test_recover_treats_engine_pid_zero_or_less_as_gone(runs_root, kill_spy, fake_proc, pid):
    """Reconcile: the engine is gone, so the run is interrupted and its recorded groups — only
    those, through the same checked kill — are killed."""
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text(f"{pid}\n")
    plant_pgids(run_dir, 4031)
    seen = fake_proc(leaders={4031}, exes={4031: "/usr/bin/nmap"})
    assert ScanManager(runs_root).recover() == [RUN_ID]
    assert seen.killed == [4031]
    assert RunState.load(run_dir).state == "interrupted"
    assert kill_spy.calls == []                              # no os.kill(0 or -1, ...) ever


@pytest.mark.parametrize("pid", ["0", "-1"])
def test_stop_treats_engine_pid_zero_or_less_as_gone(runs_root, kill_spy, fake_proc, pid):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text(f"{pid}\n")
    plant_pgids(run_dir, 4032)
    seen = fake_proc(leaders={4032}, exes={4032: "/usr/bin/nmap"})
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert seen.killed == [4032]
    assert RunState.load(run_dir).state == "stopped"
    assert kill_spy.calls == []


@pytest.mark.parametrize("started", [5, {"a": 1}, ["2026-11-12T14:49:30+05:30"], 1.5, True])
def test_elapsed_of_a_non_string_stamp_is_none(started):
    assert manager_module._elapsed(started, CLOCK) is None


@pytest.mark.parametrize("started", ["0001-01-01T00:00:00", "9999-12-31T23:59:59"])
def test_elapsed_of_a_naive_stamp_at_the_edge_of_time_is_none(started):
    assert manager_module._elapsed(started, CLOCK) is None


@pytest.mark.parametrize("started", ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"])
def test_elapsed_of_an_aware_stamp_at_the_edge_of_time_is_a_number(started):
    assert isinstance(manager_module._elapsed(started, CLOCK), int)


class _BrokenZone(tzinfo):
    """A tzinfo whose offset cannot be worked out: the subtraction itself raises."""

    def __init__(self, exc):
        self.exc = exc

    def utcoffset(self, dt):
        raise self.exc

    def dst(self, dt):
        return None


@pytest.mark.parametrize("exc", [OverflowError("date value out of range"), ValueError("bad offset")])
def test_elapsed_whose_subtraction_raises_is_none(exc):
    now = datetime(2026, 11, 12, 14, 50, tzinfo=_BrokenZone(exc))
    assert manager_module._elapsed(STARTED, now) is None


@pytest.mark.parametrize("started", [5, "0001-01-01T00:00:00", "9999-12-31T23:59:59"])
def test_status_of_a_run_with_an_odd_start_stamp_has_no_elapsed(runs_root, started):
    run_dir = plant_run(runs_root, RUN_ID)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["started"] = started
    (run_dir / "run.json").write_text(json.dumps(raw))
    status = ScanManager(runs_root, clock=lambda: CLOCK).status(SITE, RUN_ID)
    assert status["state"] == "done" and status["elapsed_s"] is None


# -- Task 4b fix round 1: a tool-pgids line that is no pgid never stops recover or a stop ------------

PGID_MAX = 2 ** 31 - 1
# 14 digits: two pids joined; "0"*4301: past int()'s 4300-digit limit; a padded "1" longer than any
# pid_t (10 digits) is junk too, pinned: a guard writes str(pid), never a 5001-character line
ODD_PGID_LINES = ["²", "1" * 30, "12345671234567", "0", "9" * 5000, "0" * 4301, "0" * 5000 + "1"]
GOOD_PGID = 4041


def as_read(line: str) -> str:
    """A line as the manager reads tool-pgids back (ASCII, every other byte U+FFFD; fix round 3):
    "²", written as UTF-8, is read as two replacement characters, and is junk either way."""
    return line.encode().decode("ascii", "replace")


class SidSpy:
    """os.getsid as the real one answers for a pid no pid_t holds (OverflowError), and otherwise
    from a table: no real process is ever asked."""

    def __init__(self, leaders=(), raises=None):
        self.leaders, self.raises, self.calls = set(leaders), dict(raises or {}), []

    def __call__(self, pid):
        self.calls.append(pid)
        if pid > PGID_MAX:
            raise OverflowError("signed integer is greater than maximum")
        if pid in self.raises:
            raise self.raises[pid]
        return pid if pid in self.leaders else 1


@pytest.fixture
def os_spies(monkeypatch, kill_spy):
    """os.kill, os.killpg, os.getsid and the /proc group reads replaced: the real ones are never
    reached (os.kill only for os.getpid()), and /proc says GOOD_PGID runs the run's nmap."""
    killpg_calls: list[tuple[int, int]] = []
    sid = SidSpy(leaders={GOOD_PGID})
    def killpg(pgid, sig):
        killpg_calls.append((pgid, sig))
        if sig == signal.SIGKILL:                 # 383 r2: a SIGKILLed group is gone, as the kernel says next (no 2 s wait)
            sid.leaders.discard(pgid)
    monkeypatch.setattr(manager_module.os, "killpg", killpg)
    monkeypatch.setattr(manager_module.os, "getsid", sid)
    monkeypatch.setattr(manager_module, "_proc_exe",
                        lambda pid: "/usr/bin/nmap" if pid == GOOD_PGID else None)
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: None)
    monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: None)            # NEXT 324 n7: never the real /proc
    monkeypatch.setattr(manager_module, "_argv_pending", lambda pid, cmdline: False)
    # NEXT 190 a: the group scans are never the real /proc either; the group is gone once killpg ran
    monkeypatch.setattr(manager_module, "_proc_pids", lambda: [GOOD_PGID])
    monkeypatch.setattr(manager_module, "_stat_group",
                        lambda pid: ((b"S", GOOD_PGID, GOOD_PGID, 0)
                                     if pid == GOOD_PGID and GOOD_PGID in sid.leaders else None))
    monkeypatch.setattr(manager_module, "_group_maybe_alive",
                        lambda pgid: pgid == GOOD_PGID and GOOD_PGID in sid.leaders)
    monkeypatch.setattr(manager_module, "_started_after_run", lambda ticks, started: False)
    return {"kill": kill_spy, "killpg": killpg_calls, "getsid": sid}


def _odd_pgids_run(runs_root, pid="0"):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text(f"{pid}\n")
    (run_dir / "tool-pgids").write_text("".join(f"{line}\n" for line in [*ODD_PGID_LINES, str(GOOD_PGID)]))
    return run_dir


def test_tool_pgids_keeps_only_whole_pgids_and_the_rest_is_junk(runs_root):
    run_dir = _odd_pgids_run(runs_root)
    assert manager_module._tool_pgids(run_dir) == [GOOD_PGID]
    assert manager_module._tool_pgid_junk(run_dir) == [as_read(line) for line in ODD_PGID_LINES]
    (run_dir / "tool-pgids").write_text(f"{PGID_MAX}\n{PGID_MAX + 1}\n0001\n")
    assert manager_module._tool_pgids(run_dir) == [PGID_MAX, 1]      # leading zeros: the same pid
    assert manager_module._tool_pgid_junk(run_dir) == [str(PGID_MAX + 1)]


def test_recover_does_not_raise_on_odd_tool_pgid_lines(runs_root, os_spies):
    run_dir = _odd_pgids_run(runs_root)
    assert ScanManager(runs_root).recover() == [RUN_ID]
    assert os_spies["killpg"] == [(GOOD_PGID, signal.SIGKILL)]       # the good group is still killed
    # no odd line reaches the kernel (383 r2: recover asks again whether the killed group is gone before its sweep)
    assert os_spies["getsid"].calls and set(os_spies["getsid"].calls) == {GOOD_PGID}
    assert os_spies["kill"].calls == []
    assert RunState.load(run_dir).state == "interrupted"


def test_stop_of_a_dead_engine_does_not_raise_on_odd_tool_pgid_lines(runs_root, os_spies):
    run_dir = _odd_pgids_run(runs_root)
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert os_spies["killpg"] == [(GOOD_PGID, signal.SIGKILL)]
    assert RunState.load(run_dir).state == "stopped"


class _StubbornChild:
    """The active run's engine as stop() sees it: it ignores SIGINT until the session is killed.
    No process stands behind it, and its pid is one os_spies never lets reach the kernel."""
    pid = 4040

    def __init__(self):
        self.dead = False

    def poll(self):
        return 0 if self.dead else None

    def send_signal(self, sig):
        """As Popen's: poll first, then os.kill (which os_spies records and never delivers)."""
        if self.poll() is None:
            os.kill(self.pid, sig)

    def wait(self, timeout=None):
        self.dead = True
        return 0

    def kill(self):
        self.dead = True


def test_a_forced_stop_with_odd_tool_pgid_lines_reaches_mark_stopped_and_names_each(runs_root, os_spies,
                                                                                   capfd):
    run_dir = _odd_pgids_run(runs_root)
    manager = ScanManager(runs_root, stop_grace=0.1)
    child = _StubbornChild()
    manager._active = {"site": SITE, "run_id": RUN_ID, "proc": child}
    assert manager.stop(SITE, RUN_ID) is True
    assert os_spies["kill"].calls == [(child.pid, signal.SIGINT)]
    assert (child.pid, signal.SIGKILL) in os_spies["killpg"]          # the engine's own session
    assert (GOOD_PGID, signal.SIGKILL) in os_spies["killpg"]          # and the one real tool group
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    reason = state.stages["discover"].reason
    assert reason.startswith(KILLED_BY_CONSOLE)
    for line in ODD_PGID_LINES:
        assert manager_module._junk_entry(as_read(line)) in reason, line[:20]
    assert "scan: warning:" in capfd.readouterr().err


@pytest.mark.parametrize("exc", [OverflowError("too big"), ValueError("bad"), PermissionError(1, "no")])
def test_kill_tool_groups_skips_a_group_getsid_refuses(runs_root, os_spies, exc):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS)
    plant_pgids(run_dir, 4042, GOOD_PGID)
    os_spies["getsid"].raises[4042] = exc
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [GOOD_PGID]


# -- Task 4b fix round 2: junk named on every kill path, each entry capped ---------------------------

def _junk_records(runs_root):
    audit = runs_root / SITE / "audit.jsonl"
    return [r for r in map(json.loads, audit.read_text().splitlines()) if r.get("result") == "NOTED"] \
        if audit.is_file() else []


def test_a_pgid_line_is_parsed_from_at_most_ten_digits(runs_root):
    assert manager_module._pgid("0" * 4301) is None              # never meets int()'s digit limit
    assert manager_module._pgid("0" * 5000 + "1") is None        # longer than any pid_t: junk
    assert manager_module._pgid("0001") == 1 and manager_module._pgid("2147483647") == PGID_MAX
    assert manager_module._pgid("2147483648") is None and manager_module._pgid("0000000000") is None
    assert manager_module._pgid("+12") is None and manager_module._pgid("") is None


def test_recover_names_the_junk_lines_in_the_reason_and_the_audit_log(runs_root, os_spies, capfd):
    run_dir = _odd_pgids_run(runs_root)
    assert ScanManager(runs_root).recover() == [RUN_ID]
    reason = RunState.load(run_dir).stages["discover"].reason
    assert reason.startswith("console restarted; tool-pgids held 7 lines"), reason[:80]
    noted = _junk_records(runs_root)
    assert len(noted) == 1 and noted[0]["run"] == RUN_ID and noted[0]["tool"] == "tool-pgids"
    for line in ODD_PGID_LINES:
        entry = manager_module._junk_entry(as_read(line))
        assert entry in reason and entry in noted[0]["reason"], line[:20]
    assert "scan: warning:" in capfd.readouterr().err
    assert os_spies["killpg"] == [(GOOD_PGID, signal.SIGKILL)]


def test_recover_with_a_clean_pgid_list_says_nothing_more(runs_root, os_spies):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text("0\n")
    plant_pgids(run_dir, GOOD_PGID)
    assert ScanManager(runs_root).recover() == [RUN_ID]
    assert RunState.load(run_dir).stages["discover"].reason == "console restarted"
    assert _junk_records(runs_root) == []


def test_a_dead_engine_stop_names_the_junk_lines_in_the_reason_and_the_audit_log(runs_root, os_spies,
                                                                                  capfd):
    run_dir = _odd_pgids_run(runs_root)
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    reason = state.stages["discover"].reason
    assert reason.startswith("engine gone, stopped by console; tool-pgids held 7 lines"), reason[:80]
    noted = _junk_records(runs_root)
    assert len(noted) == 1 and noted[0]["run"] == RUN_ID
    for line in ODD_PGID_LINES:
        assert manager_module._junk_entry(as_read(line)) in reason, line[:20]
    assert "scan: warning:" in capfd.readouterr().err


def test_a_dead_engine_stop_with_a_clean_pgid_list_keeps_its_reason(runs_root, os_spies):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text("0\n")
    plant_pgids(run_dir, GOOD_PGID)
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert RunState.load(run_dir).stages["discover"].reason == "engine gone, stopped by console"
    assert _junk_records(runs_root) == []


def test_each_junk_entry_is_capped_and_carries_its_length(runs_root, os_spies):
    run_dir = _odd_pgids_run(runs_root)
    ScanManager(runs_root).recover()
    assert manager_module._junk_entry("not-a-pid") == "'not-a-pid'"            # short: as it was
    long_entry = manager_module._junk_entry("0" * 4301)
    assert long_entry.startswith("'000") and long_entry.endswith("…' (4301 chars)"), long_entry
    assert len(long_entry) <= 40 + len(" (4301 chars)")
    odd = manager_module._junk_entry("\x01" * 100)                             # repr escapes: still capped
    assert len(odd) <= 40 + len(" (100 chars)") and odd.endswith("(100 chars)")
    reason = RunState.load(run_dir).stages["discover"].reason
    assert len(reason) < 600, len(reason)                    # 7 lines of up to 5001 chars, capped
    assert "0" * 100 not in reason and "9" * 100 not in reason
    assert len(_junk_records(runs_root)[0]["reason"]) < 600


# -- Task 4b fix round 3: bytes that are not text, a note of bounded size, a stderr that cannot be written

BAD_BYTES = {"ff-fe-80": b"\xff\xfe\x80", "latin-1": b"caf\xe9", "surrogate": b"\xed\xa0\x80"}


def _bytes_pgids_run(runs_root, bad: bytes):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text("0\n")
    (run_dir / "tool-pgids").write_bytes(bad + b"\n" + str(GOOD_PGID).encode() + b"\n")
    return run_dir


def test_tool_pgid_bytes_that_are_not_ascii_are_junk_and_the_rest_still_parse(runs_root):
    for bad in BAD_BYTES.values():
        run_dir = _bytes_pgids_run(runs_root, bad)
        assert manager_module._tool_pgids(run_dir) == [GOOD_PGID]
        junk = manager_module._tool_pgid_junk(run_dir)
        assert len(junk) == 1 and "�" in junk[0], junk
        shutil.rmtree(run_dir)


@pytest.mark.parametrize("bad", list(BAD_BYTES.values()), ids=list(BAD_BYTES))
def test_recover_with_undecodable_tool_pgids_still_kills_and_reports(runs_root, os_spies, bad):
    run_dir = _bytes_pgids_run(runs_root, bad)
    assert ScanManager(runs_root).recover() == [RUN_ID]
    assert os_spies["killpg"] == [(GOOD_PGID, signal.SIGKILL)]
    state = RunState.load(run_dir)
    assert state.state == "interrupted"
    assert state.stages["discover"].reason.startswith("console restarted; tool-pgids held a line")


@pytest.mark.parametrize("bad", list(BAD_BYTES.values()), ids=list(BAD_BYTES))
def test_a_dead_engine_stop_with_undecodable_tool_pgids_still_kills_and_reports(runs_root, os_spies, bad):
    run_dir = _bytes_pgids_run(runs_root, bad)
    assert ScanManager(runs_root).stop(SITE, RUN_ID) is True
    assert os_spies["killpg"] == [(GOOD_PGID, signal.SIGKILL)]
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    assert state.stages["discover"].reason.startswith("engine gone, stopped by console; tool-pgids held a line")


@pytest.mark.parametrize("bad", list(BAD_BYTES.values()), ids=list(BAD_BYTES))
def test_a_forced_stop_with_undecodable_tool_pgids_still_kills_and_marks_stopped(runs_root, os_spies, bad):
    run_dir = _bytes_pgids_run(runs_root, bad)
    manager = ScanManager(runs_root, stop_grace=0.1)
    child = _StubbornChild()
    manager._active = {"site": SITE, "run_id": RUN_ID, "proc": child}
    assert manager.stop(SITE, RUN_ID) is True
    assert (child.pid, signal.SIGKILL) in os_spies["killpg"]
    assert (GOOD_PGID, signal.SIGKILL) in os_spies["killpg"]
    state = RunState.load(run_dir)
    assert state.state == "stopped"
    assert state.stages["discover"].reason.startswith(f"{KILLED_BY_CONSOLE}; tool-pgids held a line")


MANY_JUNK = 20_000
JUNK_CPU_BUDGET = 0.3        # s for one junk-collection pass over MANY_JUNK lines (NEXT 547; pen D1: ceiling 5 x = 1.5 s)


def _junk_sweep_bound(runs_root, os_spies, *, clock=time.thread_time) -> bool:
    """NEXT 547: the load-robust replacement for the forced stop's absolute `thread_time() < 2.0` cap.

    The cap failed in the 69013ac1 departure suite (2.4956 s and 6.13 s, about 0.41 s quiet) while
    the work did not grow: the stop reads tool-pgids a bounded number of times and parses each line
    once per read (the `reads`/`parsed` assertions below), and a thread descheduled by load cannot
    do more reads or polls. What grew was CPU accounting under contention. This measures the
    quadratic-prone steps themselves -- one real `_kill_tool_groups(run_dir)` (read, collect the
    distinct junk lines, kill, report them) on a running run with tools under runs_root/junk-bound
    whose tool-pgids ends in one killable group, so the kill loop's body runs as on a real forced
    stop (r2: a no-group folder broke out before it) -- at MANY_JUNK lines and at a quarter of
    them, with an injectable clock (thread CPU, the old instrument): tests/cpu_bound.py passes a
    full cost under JUNK_CPU_BUDGET or growth about linear from the quarter (ratio ~4 linear; the
    pre-9f43505a O(n²) junk list would be ~16 if it ran, but its first full run takes seconds and
    fails the D1 ceiling at 5 x budget, so a hang runs once). Each pass asserts the returned note
    starts "tool-pgids held " and that it SIGKILLed the group (os_spies: no real kill), so a pass
    that skipped the junk or the kill fails instead of passing vacuously. Run with the real
    parsers, not the counting wrappers.
    """
    from tests.cpu_bound import within_linear_bound
    calls = [0]

    def junk_pass(text):
        calls[0] += 1
        run_dir = plant_run(runs_root, f"{calls[0]}", site="junk-bound", state="running", tools=RUN_TOOLS,
                            stages={"discover": StageState(state="running", started=STARTED)},   # own site: not lab/
                            pid=0)       # NEXT 553: no dead_pid() child inside the timed pass; the kill never reads it
        (run_dir / "tool-pgids").write_text(text + f"{GOOD_PGID}\n")   # after any slice: every pass has a group to kill
        os_spies["getsid"].leaders.add(GOOD_PGID)                 # alive again, so every pass does the same kill
        killed = len(os_spies["killpg"])
        note = ScanManager(runs_root)._kill_tool_groups(run_dir)
        assert note.startswith("tool-pgids held "), note[:80]      # the pass did the junk work
        assert os_spies["killpg"][killed:] == [(GOOD_PGID, signal.SIGKILL)]   # and the kill loop's body ran

    text = "".join(f"torn{i}\n" for i in range(MANY_JUNK))
    return within_linear_bound(junk_pass, text, clock=clock, budget=JUNK_CPU_BUDGET)


def _many_junk_run(runs_root, lines):
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running", started=STARTED)})
    (run_dir / "engine.pid").write_text("0\n")
    (run_dir / "tool-pgids").write_text("".join(f"{line}\n" for line in [*lines, str(GOOD_PGID)]))
    return run_dir


PENDING_PGID = 4099                                        # NEXT 324: a group whose leader stays mid-exec all stop long


@pytest.mark.parametrize("pending", [False, True], ids=["junk", "junk+pending"])
def test_a_forced_stop_over_20000_junk_lines_is_quick_and_its_note_is_short(runs_root, os_spies, monkeypatch, pending):
    """NEXT 320 (pen 1 Dec): the cap is on the work, not the wall clock. Most of a forced stop's ~2.3 s is the bounded waits
    (TOOLS_GONE_WAIT polled every 0.05 s, BETWEEN_GRACE every 0.1 s); the old `< 3.0 s` wall cap failed at 3.6 s beside a
    parallel suite (6abaa88e, 1 Dec). Now: the file is read at most as often as those waits and the kill passes allow (each
    poll sleeps, so load can only lower the count; 12 measured), and every read parses each line once (a per-line rescan
    is caught). NEXT 547: the old absolute thread-CPU guard (2.0 s; ~0.41 s quiet) failed at 2.4956 s and 6.13 s in the
    69013ac1 departure suite beside parallel suites, with the reads/parsed counts still capped: it measured CPU accounting
    under contention, not work. The growth bound `_junk_sweep_bound` replaces it, in
    test_the_junk_sweep_is_cheap_or_linear_and_reports_its_junk below: the full and quarter cost of one real
    kill pass (junk collection, the kill loop, the report), under JUNK_CPU_BUDGET or growing about linearly,
    plus the D1 ceiling.

    NEXT 324 n8: with one group that stays mid-exec (never laid out) each of the two sweeps runs all TOOL_KILL_PASSES
    passes, three reads each (junk, pgids, the kill's own), so the cap counts 3 reads per pass per sweep: 32 measured
    (85 cap) against 12 measured (65 cap) without it."""
    reads, parsed = [0], [0]
    real_lines, real_pgid = manager_module._tool_pgid_lines, manager_module._pgid
    monkeypatch.setattr(manager_module, "_tool_pgid_lines",
                        lambda run_dir: reads.__setitem__(0, reads[0] + 1) or real_lines(run_dir))
    monkeypatch.setattr(manager_module, "_pgid", lambda line: parsed.__setitem__(0, parsed[0] + 1) or real_pgid(line))
    lines = [f"torn{i}" for i in range(MANY_JUNK)]
    if pending:
        lines.append(str(PENDING_PGID))
        os_spies["getsid"].leaders.add(PENDING_PGID)
        monkeypatch.setattr(manager_module, "_proc_exe", lambda pid: {GOOD_PGID: "/usr/bin/nmap",
                                                                      PENDING_PGID: "/usr/bin/bash"}.get(pid))
        monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: b"" if pid == PENDING_PGID else None)
        monkeypatch.setattr(manager_module, "_argv_pending", lambda pid, cmdline: pid == PENDING_PGID and cmdline == b"")
    run_dir = _many_junk_run(runs_root, lines)
    manager = ScanManager(runs_root, stop_grace=0.1)
    child = _StubbornChild()
    manager._active = {"site": SITE, "run_id": RUN_ID, "proc": child}
    assert manager.stop(SITE, RUN_ID) is True
    most_reads = (int(manager_module.TOOLS_GONE_WAIT / 0.05) + int(manager_module.BETWEEN_GRACE / 0.1)
                  + (2 * 3 if pending else 2) * manager_module.TOOL_KILL_PASSES + 10)
    assert 0 < reads[0] <= most_reads, (reads[0], most_reads)
    assert parsed[0] <= reads[0] * (MANY_JUNK + 2), (parsed[0], reads[0])        # one parse per line per read
    assert (PENDING_PGID, signal.SIGKILL) not in os_spies["killpg"]   # never killed on a mid-exec reading
    reason = RunState.load(run_dir).stages["discover"].reason
    assert f"tool-pgids held {MANY_JUNK} lines" in reason
    more = f"and {MANY_JUNK - manager_module.JUNK_NAMED} more"
    left = f"; tool group(s) {PENDING_PGID} could not be identified (still starting); not killed"
    assert reason.endswith(more + left if pending else more), reason[-160:]
    assert "'torn0'" in reason and f"'torn{manager_module.JUNK_NAMED}'" not in reason
    assert len(reason) < 1500, len(reason)
    noted = _junk_records(runs_root)
    junk_noted = [r for r in noted if r["reason"].startswith("tool-pgids held")]
    assert len(junk_noted) == 1 and len(junk_noted[0]["reason"]) < 1500
    # both sweeps (forced, then after the reap) name the group still starting, each in the audit log
    assert [r["reason"] for r in noted if r not in junk_noted] == ([left[2:]] * 2 if pending else [])


def test_the_junk_sweep_is_cheap_or_linear_and_reports_its_junk(runs_root, os_spies):
    """NEXT 547: once (not per parametrized stop), real parsers; the 1x/3x clock proof is in test_next539_acceptance."""
    assert _junk_sweep_bound(runs_root, os_spies), "the kill pass grew faster than linearly (or past the D1 ceiling)"
    assert (GOOD_PGID, signal.SIGKILL) in os_spies["killpg"]       # the kill branch ran (spied: no real kill)


def test_recover_over_20000_junk_lines_keeps_its_note_short(runs_root, os_spies):
    run_dir = _many_junk_run(runs_root, [f"torn{i}" for i in range(MANY_JUNK)])
    assert ScanManager(runs_root).recover() == [RUN_ID]
    reason = RunState.load(run_dir).stages["discover"].reason
    assert len(reason) < 1500 and reason.endswith("more"), len(reason)


def test_a_line_torn_the_same_way_many_times_is_named_once(runs_root, os_spies):
    run_dir = _many_junk_run(runs_root, ["torn"] * MANY_JUNK)
    assert ScanManager(runs_root).recover() == [RUN_ID]
    reason = RunState.load(run_dir).stages["discover"].reason
    assert reason == "console restarted; tool-pgids held a line that is not a process group id: 'torn'"


def test_a_stderr_that_cannot_be_written_does_not_stop_the_report(runs_root, monkeypatch):
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr(manager_module.sys, "stderr", closed)
    run_dir = plant_run(runs_root, RUN_ID, state="running")
    note = ScanManager(runs_root)._report_junk_pgids(run_dir, ["torn"])
    assert note.endswith("'torn'")
    assert len(_junk_records(runs_root)) == 1                # the audit log is still written


# NEXT 74 (NEXT 72/73 review): the manager's own run-name check is the engine's `run_id_ok`, so a
# non-ASCII digit or an over-long name never reaches the filesystem from a console route
@pytest.mark.parametrize("run_id", ["20261125_120000", "20261125_120000-2"])
def test_run_dir_takes_an_engine_id(tmp_path, run_id):
    assert ScanManager(tmp_path)._run_dir("site-a", run_id) == tmp_path / "site-a" / run_id


@pytest.mark.parametrize("run_id", ["٢٠٢٦١١٢٥_١٢٠٠٠٠",                     # Arabic-Indic digits: RUN_ID_RE's \d takes them
                                    "20261125_120000-" + "1" * 113])       # 129 characters, over RUN_ID_MAX
def test_run_dir_refuses_what_run_id_ok_refuses(tmp_path, run_id):
    from scanengine.run import RUN_ID_RE
    assert RUN_ID_RE.fullmatch(run_id)                    # the old check let it through
    assert ScanManager(tmp_path)._run_dir("site-a", run_id) is None


def test_run_dir_accepts_exactly_the_longest_id_the_engine_makes(tmp_path):
    """NEXT 88 M1: the cap's edge on the manager's own check (tests/test_run_name_cap.py covers rundata only)."""
    edge = "20261125_120000-" + "1" * 112
    assert len(edge) == 128
    assert ScanManager(tmp_path)._run_dir("site-a", edge) == tmp_path / "site-a" / edge
    assert ScanManager(tmp_path)._run_dir("site-a", edge + "1") is None
