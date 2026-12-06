"""NEXT 324 (pen 1 Dec, found in NEXT 322): Popen returns while the child's execve is still laying out argv and environ, so for
a moment /proc/<pid>/cmdline reads empty. A script tool (testssl.sh: its leader's exe is bash, so it is matched by argv[1])
read in that moment was not matched, skipped by kill_tool_groups, and the forced-stop sweep marked it `seen` anyway: no later
pass looked again, and it kept scanning. Now a group the sweep cannot yet tell is ours or not is re-checked on the next pass,
never marked seen; one still pending after the last pass is named in the stop's note (returned, stderr, the site's audit log).
`seen` holds only groups killed or confirmed not ours. What gets killed is unchanged: only a positive match in the kill's own
check (its exe, or argv[1], is one of the run's tools).

Pending (looked at again, never killed on that reading), each on positive evidence only:
- mid-exec: a session leader, live, exe readable, cmdline empty (`_argv_pending`);
- r1 M1: the exec finished between the identity read and the pending read, so the group now matches (`_leads_as_run_tool`);
- r1 m2: the `#!/usr/bin/env bash` hop: a session leader whose exe is `env` and whose argv[2] (the script the kernel hands the
  shebang interpreter) is one of the run's tools; a moment later env has exec'd bash and argv[1] matches.

/proc is faked (`Timeline`, or the real `_argv_pending` fed faked files); no process is signalled."""
import itertools
import os
import subprocess
import sys
import time
from typing import NamedTuple

import pytest
from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import StageState
from test_manager import (  # noqa: F401  (fixtures)
    RUN_ID,
    RUN_TOOLS,
    SITE,
    STARTED,
    _junk_records,
    dead_pid,
    plant_pgids,
    plant_run,
    runs_root,
)

TESTSSL = ["/usr/bin/bash", "/opt/testssl.sh", "--mode", "parallel"]
ENV_HOP = ["/usr/bin/env", "bash", "/opt/testssl.sh", "--mode", "parallel"]   # the kernel's argv for '#!/usr/bin/env bash'
BASH_AFTER_ENV = ["bash", "/opt/testssl.sh", "--mode", "parallel"]
PID = 4005
LEFT = f"tool group(s) {PID} could not be identified (still starting); not killed"


class Step(NamedTuple):
    leader: bool
    exe: str | None
    argv: list[str] | None
    pending: bool                                   # what a read of /proc right now says: cmdline empty, mid-exec


MID = Step(True, "/usr/bin/bash", None, True)                 # mid-exec: exe bash, cmdline empty
UP = Step(True, "/usr/bin/bash", TESTSSL, False)              # laid out: testssl.sh under bash
ENV = Step(True, "/usr/bin/env", ENV_HOP, False)              # the env hop of '#!/usr/bin/env bash'
BASH = Step(True, "/usr/bin/bash", BASH_AFTER_ENV, False)     # env has exec'd bash
FOREIGN = Step(True, "/usr/bin/python3", ["python3", "/home/x/other.py"], False)


class Timeline:
    """What /proc says about PID, one step at a time. Each sweep pass ends in time.sleep, which moves to the next step;
    `at` {(kind, n): step} moves it right after the n-th read of that kind ("argv": `_proc_argv`, "cmdline":
    `_proc_cmdline`, "pending": `_argv_pending`), so an exec can finish between two reads of one pass; `at_read` {n: step}
    is `at` for argv reads. Every read answers from the step as it is at that moment: none replays an earlier read."""

    def __init__(self, steps, at_read=None, at=None):
        self.steps, self.i = list(steps), 0
        self.at = {**{("argv", n): step for n, step in (at_read or {}).items()}, **(at or {})}
        self.reads = {"argv": 0, "cmdline": 0, "pending": 0}
        self.passes, self.killed = 0, []

    @property
    def now(self) -> Step:
        return self.steps[min(self.i, len(self.steps) - 1)]

    @property
    def argv_reads(self):
        return self.reads["argv"]

    def _read(self, kind):
        self.reads[kind] += 1
        self.i = self.at.get((kind, self.reads[kind]), self.i)   # the exec moves on right after this read

    def session_id(self, pid):
        return pid if pid == PID and self.now.leader else 1

    def exe(self, pid):
        return self.now.exe if pid == PID else None

    def argv(self, pid):
        if pid != PID:
            return None
        argv = self.now.argv
        self._read("argv")
        return argv

    def cmdline(self, pid):
        """/proc/PID/cmdline as the kernel writes it: b"" mid-exec, else NUL-terminated argv."""
        if pid != PID:
            return None
        argv = self.now.argv
        self._read("cmdline")
        return b"" if argv is None else b"".join(a.encode() + b"\x00" for a in argv)

    def pending(self, pid, cmdline):
        live = pid == PID and self.now.pending                 # stat not Z/X and the exe link reads, as of now
        self._read("pending")
        return live and cmdline == b""

    def kill(self, pgid):
        self.killed.append((pgid, self.passes + 1))          # (group, the pass that killed it)

    def sleep(self, _s):
        self.passes += 1
        self.i += 1


@pytest.fixture
def timeline(runs_root, monkeypatch):  # noqa: F811
    def build(steps, at_read=None, pgids=(PID,), at=None):
        run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                            stages={"discover": StageState(state="running")})
        plant_pgids(run_dir, *pgids)
        t = Timeline(steps, at_read, at)
        monkeypatch.setattr(manager_module, "_session_id", t.session_id)
        monkeypatch.setattr(manager_module, "_proc_exe", t.exe)
        monkeypatch.setattr(manager_module, "_proc_argv", t.argv)
        monkeypatch.setattr(manager_module, "_proc_cmdline", t.cmdline)
        monkeypatch.setattr(manager_module, "_argv_pending", t.pending)
        monkeypatch.setattr(manager_module, "_kill_group", t.kill)
        monkeypatch.setattr(manager_module.time, "sleep", t.sleep)
        # NEXT 190 a r1 m3: the four group reads are fakes too, so no sweep ever asks the kernel
        # (a real os.kill(-4005, 0)) or walks the real /proc: the fake pid is never looked up there.
        monkeypatch.setattr(manager_module, "_proc_pids", list)
        monkeypatch.setattr(manager_module, "_stat_group", lambda pid: None)
        monkeypatch.setattr(manager_module, "_proc_uptime", lambda: 1000.0)
        monkeypatch.setattr(manager_module, "_group_maybe_alive", lambda pgid: pgid == PID)
        return run_dir, t
    return build


def sweep(runs_root, run_dir, **kwargs):  # noqa: F811
    return ScanManager(runs_root)._kill_tool_groups(run_dir, **kwargs)


def test_the_timeline_never_reaches_the_real_kernel(runs_root, timeline, monkeypatch):  # noqa: F811
    """NEXT 190 a r1 m3: the fixture's four group seams answer every /proc and group question, so a
    whole sweep through it never asks the kernel about pid 4005 (the real os.kill(-4005, 0) the spy
    used to log more than 1,700 times): the spy sees no call at all."""
    calls = []
    real_kill = os.kill

    def kill(pid, sig):
        calls.append((pid, sig))
        return real_kill(pid, sig)

    monkeypatch.setattr(manager_module.os, "kill", kill)
    run_dir, _ = timeline([MID])
    assert sweep(runs_root, run_dir) == LEFT
    assert calls == []


# -- mid-exec (d972a25d) ------------------------------------------------------------------------------------------------------

def test_a_script_tool_caught_mid_exec_is_killed_on_the_next_pass(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID, UP])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [(PID, 2)]


def test_one_still_unreadable_after_the_last_pass_is_named_and_not_killed(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID])
    note = sweep(runs_root, run_dir)
    assert t.killed == []                                               # never killed without a match
    assert t.passes == manager_module.TOOL_KILL_PASSES                  # looked at on every pass
    assert note == LEFT, note


def test_a_group_that_turns_out_not_ours_is_never_killed(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID, Step(True, "/usr/bin/bash", ["/usr/bin/bash", "/home/x/other.sh"], False)])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == []


def test_mid_exec_then_recycled_to_a_foreign_leader_is_never_killed(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID, FOREIGN])
    assert sweep(runs_root, run_dir) == "" and t.killed == []


def test_a_group_confirmed_not_ours_is_checked_once(runs_root, timeline):  # noqa: F811
    """A readable argv that is no tool of the run: marked seen at once, as before (no extra passes, no note)."""
    run_dir, t = timeline([Step(True, "/usr/bin/bash", ["/usr/bin/bash", "/home/x/other.sh"], False)])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1


def test_mid_exec_but_not_a_session_leader_is_not_ours_and_checked_once(runs_root, timeline):  # noqa: F811
    """The session-leader check of `_starting_as_run_tool`: a pid that no longer leads its session (reused, a member of some
    other session) is confirmed not ours whatever its cmdline says: seen at once, no extra passes, no note."""
    run_dir, t = timeline([Step(False, "/usr/bin/bash", None, True)])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1
    assert manager_module._starting_as_run_tool(PID, manager_module._tool_exes(RUN_TOOLS)) is False


def test_a_session_leader_whose_cmdline_cannot_be_read_is_checked_once(runs_root, timeline, monkeypatch):  # noqa: F811
    """NEXT 330 (324 r2 n1): a leader whose one cmdline read fails (`_proc_cmdline` None: the pid is gone, or its files are
    not ours) gives no positive evidence that it is starting, so it is confirmed not ours: seen at once, no extra passes,
    no note, never killed. Before this case a pending reading of None (mutant U) survived every test."""
    run_dir, t = timeline([Step(True, "/usr/bin/bash", None, True)])          # live-looking, exe readable, argv unreadable
    reads = []
    monkeypatch.setattr(manager_module, "_proc_cmdline", lambda pid: reads.append(pid) or None)
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1
    assert reads == [PID]                                                     # one read decided it
    assert manager_module._starting_as_run_tool(PID, manager_module._tool_exes(RUN_TOOLS)) is False


def test_kill_tool_groups_itself_never_kills_an_unreadable_group(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID])
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, started=STARTED) == [] and t.killed == []
    pending = []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, pending=pending,
                                           started=STARTED) == [] and pending == [PID]
    assert t.killed == []


# -- r1 M1: the exec finishes between the identity read and the pending read ------------------------------------------------

def test_exec_ending_between_the_identity_read_and_the_pending_read_is_killed_next_pass(runs_root, timeline):  # noqa: F811
    """The identity check reads argv empty; before `_argv_pending` reads cmdline the exec finishes, so it reads laid out
    (False). The group now matches: pending, looked at again, killed on pass 2 by the kill's own check, never on pass 1."""
    run_dir, t = timeline([MID, UP], at_read={1: 1})
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [(PID, 2)]


def test_matching_only_at_the_recheck_then_recycled_is_never_killed(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID, UP, FOREIGN], at_read={1: 1})
    assert sweep(runs_root, run_dir) == "" and t.killed == []


def test_kill_tool_groups_does_not_kill_on_the_recheck_reading(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID, UP], at_read={1: 1})
    pending = []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, pending=pending, started=STARTED) == []
    assert pending == [PID] and t.killed == []


# -- r1 m2: the '#!/usr/bin/env bash' hop -------------------------------------------------------------------------------------

def test_the_env_hop_of_a_script_tool_is_killed_on_the_next_pass(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([ENV, BASH])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [(PID, 2)]


def test_an_env_hop_that_never_moves_on_is_named_and_not_killed(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([ENV])
    assert sweep(runs_root, run_dir) == LEFT
    assert t.killed == [] and t.passes == manager_module.TOOL_KILL_PASSES


def test_a_binary_tool_whose_exe_turns_ours_after_the_checks_exe_read_is_killed_later(runs_root, timeline):  # noqa: F811
    """The classifier's last reading: the exe link is one of the run's tools now (the kill's own check read it before):
    pending, killed by the kill's own check on pass 2, never on pass 1."""
    nmap = Step(True, "/usr/bin/nmap", ["/usr/bin/nmap", "-sS"], False)
    run_dir, t = timeline([Step(True, "/usr/bin/python3", ["python3", "-c", "x"], False), nmap], at_read={1: 1})
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [(PID, 2)]


def test_the_env_hop_is_read_from_argv_alone(runs_root, timeline):  # noqa: F811
    """r2 F1: the hop is told from the one cmdline read (argv[0] named env), not from a second read of the exe link that
    env may already have left: an exe that cannot be read still leaves it pending, named, never killed."""
    run_dir, t = timeline([Step(True, None, ENV_HOP, False)])
    assert sweep(runs_root, run_dir) == LEFT and t.killed == []


@pytest.mark.parametrize("step", [
    Step(True, "/usr/bin/env", ["/usr/bin/env", "bash", "/home/x/other.sh"], False),       # argv[2] no tool of the run
    Step(True, "/usr/bin/env", ["/usr/bin/env", "bash"], False),                            # no argv[2] at all
    Step(True, "/usr/bin/python3", ["/usr/bin/python3", "-u", "/opt/testssl.sh"], False),  # argv[0] python
    Step(True, "/usr/bin/printenv", ["/usr/bin/printenv", "bash", "/opt/testssl.sh"], False),   # argv[0] printenv
    Step(True, "/usr/bin/env", ["/usr/bin/xenv", "bash", "/opt/testssl.sh"], False),       # argv[0] not named env
    Step(False, "/usr/bin/env", ENV_HOP, False),                                            # not a session leader
], ids=["argv2-not-a-tool", "no-argv2", "argv0-python", "argv0-printenv", "argv0-not-env", "not-leader"])
def test_what_is_not_the_env_hop_is_confirmed_not_ours_once(runs_root, timeline, step):  # noqa: F811
    run_dir, t = timeline([step])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1


# -- r2 F1: the env -> bash exec chain moving on between the classifier's reads ----------------------------------------------

ENV_MID = Step(True, "/usr/bin/env", None, True)              # the kernel is laying out env's argv
BASH_MID = Step(True, "/usr/bin/bash", None, True)            # env has called execve(bash): bash's argv not laid out yet


def test_env_execing_bash_between_the_pending_read_and_the_recheck_is_killed_later(runs_root, timeline):  # noqa: F811
    """The pending read sees env laid out (not mid-exec); env then execs bash, and bash is still mid-exec when the rest of
    the reads run, so no reading alone said "ours" or "starting" (r1 hole: marked seen, never killed). Classified from one
    cmdline read, env's laid-out argv already says the env hop: pending, and the bash it becomes is killed on a later pass,
    never on pass 1."""
    run_dir, t = timeline([ENV, BASH_MID, BASH], at={("pending", 1): 1, ("cmdline", 1): 1})
    assert sweep(runs_root, run_dir) == ""
    assert t.killed and {pgid for pgid, _ in t.killed} == {PID} and min(p for _, p in t.killed) >= 2, t.killed


CHAIN_ENV = {"M0": ENV_MID, "E": ENV, "M": BASH_MID, "B": BASH}             # testssl.sh: '#!/usr/bin/env bash'
CHAIN_BASH = {"M0": MID, "E": MID, "M": MID, "B": BASH}                     # a plain '#!/bin/bash' script


@pytest.mark.parametrize("chain", [CHAIN_ENV, CHAIN_BASH], ids=["env-bash", "bash"])
def test_every_placement_of_the_exec_chain_in_one_pass_is_killed_or_pending(runs_root, monkeypatch, chain):  # noqa: F811
    """The reviewer's per-read clock (next324-r1-critical-51355b14/probe_fast.py) as a test: every read of /proc is one
    tick, and the leader moves on M0 -> E -> M -> B at three ticks placed anywhere in one pass of kill_tool_groups. Each
    placement must end killed (the kill's own check matched) or pending (looked at again): never neither."""
    order = ["M0", "E", "M", "B"]
    clock = {"n": 0, "ts": (), "log": []}

    def step(kind):
        state = order[min(sum(clock["n"] >= t for t in clock["ts"]), 3)]
        clock["log"].append(f"{kind}:{state}")
        clock["n"] += 1
        return chain[state]

    def pending(pid, cmdline):                          # every state here is live with a readable exe link
        step("pend")
        return cmdline == b""

    def cmdline(pid):
        argv = step("cmdline").argv
        return b"" if argv is None else b"".join(a.encode() + b"\x00" for a in argv)

    monkeypatch.setattr(manager_module, "_tool_pgids", lambda run_dir: [PID])
    monkeypatch.setattr(manager_module, "_group_maybe_alive", lambda pgid: False)   # NEXT 190 a r1 m3: never the kernel
    monkeypatch.setattr(manager_module, "_proc_pids", list)
    monkeypatch.setattr(manager_module, "_session_id", lambda pid: (step("sid"), pid)[1])
    monkeypatch.setattr(manager_module, "_proc_exe", lambda pid: step("exe").exe)
    monkeypatch.setattr(manager_module, "_proc_argv", lambda pid: step("argv").argv)
    monkeypatch.setattr(manager_module, "_proc_cmdline", cmdline)
    monkeypatch.setattr(manager_module, "_argv_pending", pending)
    killed = []
    monkeypatch.setattr(manager_module, "_kill_group", killed.append)
    holes = []
    for ts in itertools.combinations_with_replacement(range(16), 3):
        clock.update(n=0, ts=ts, log=[])
        killed.clear()
        found = []
        manager_module.kill_tool_groups(runs_root, RUN_TOOLS, pending=found, started=STARTED)
        if not killed and not found:
            holes.append(" ".join(clock["log"]))
    assert holes == [], f"{len(holes)} placements neither killed nor pending, e.g. {sorted(set(holes))[:3]}"


# -- the note: every sweep that leaves a group pending says so where a person looks (n4, n5, n6) ------------------------------

def test_the_pending_note_goes_to_stderr_and_the_audit_log(runs_root, timeline, capfd):  # noqa: F811
    run_dir, _ = timeline([MID])
    assert sweep(runs_root, run_dir) == LEFT
    assert f"scan: warning: {SITE}/{RUN_ID}: {LEFT}" in capfd.readouterr().err
    assert [r["reason"] for r in _junk_records(runs_root)] == [LEFT]


def test_a_second_sweep_still_names_a_group_pending(runs_root, timeline):  # noqa: F811
    """`report=False` (the after-reap sweep of a forced stop) mutes only the junk lines already reported; a group still
    pending in this sweep is this sweep's own finding, so it is named again."""
    run_dir, t = timeline([MID])
    (run_dir / "tool-pgids").write_text(f"torn\n{PID}\n")
    first = sweep(runs_root, run_dir)
    assert first.startswith("tool-pgids held a line") and first.endswith(f"; {LEFT}"), first
    assert sweep(runs_root, run_dir, report=False) == LEFT
    assert [r["reason"] for r in _junk_records(runs_root)][1:] == [LEFT, LEFT]
    assert t.killed == []


def test_a_pgid_written_twice_is_named_once(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID], pgids=(PID, PID))
    assert sweep(runs_root, run_dir) == LEFT and t.killed == []


# -- the real `_argv_pending`, fed faked /proc files ---------------------------------------------------------------------------

class _Files:
    """/proc/123/{stat,cmdline} as bytes or an OSError, and the exe link's answer: what the real `_argv_pending` reads."""

    def __init__(self, stat, cmdline=b"", exe="/usr/bin/bash"):
        self.files, self.exe = {"stat": stat, "cmdline": cmdline}, exe

    @staticmethod
    def answer(value):
        if isinstance(value, BaseException):
            raise value
        return value

    def path_class(self):
        files = self

        class FakePath:
            def __init__(self, name):
                assert str(name).startswith("/proc/123/"), name
                self.name = str(name).rsplit("/", 1)[1]

            def read_bytes(self):
                return files.answer(files.files[self.name])

            def read_text(self, *a, **k):
                return files.answer(files.files[self.name]).decode("utf-8")
        return FakePath

    def readlink(self, path):
        assert path == "/proc/123/exe", path
        return self.answer(self.exe)


def _pending(monkeypatch, files):
    monkeypatch.setattr(manager_module, "Path", files.path_class())
    monkeypatch.setattr(manager_module.os, "readlink", files.readlink)
    try:
        return manager_module._argv_pending(123, manager_module._proc_cmdline(123))
    finally:
        monkeypatch.undo()


@pytest.mark.parametrize("files, expected", [
    (_Files(b"123 (bash) R 1 1 1"), True),                               # live, exe reads, cmdline empty: mid-exec
    (_Files(b"123 (bash) S 1 1 1"), True),
    (_Files(b"123 (bash) D 1 1 1"), True),
    (_Files(b"123 (a) Z (b) R 1 1"), True),                              # ')' in comm: the last ')' ends it; live
    (_Files(b"123 (\xff\xfe) R 1 1"), True),                             # comm that is no UTF-8: still read
    (_Files(b"123 (bash) R 1", cmdline=b"bash\x00/opt/testssl.sh\x00"), False),   # laid out
    (_Files(b"123 (bash) R 1", cmdline=b"\x00"), False),                 # an argv of one empty string: laid out
    (_Files(b"123 (bash) Z 1 1 1"), False),                              # zombie
    (_Files(b"123 (bash) X 1 1 1"), False),                              # dead
    (_Files(b"123 (a) R (b) Z 1 1"), False),                             # zombie whose comm says ') R ('
    (_Files(b"123 (bash) R 1", exe=PermissionError(13, "denied")), False),    # exe not ours to read
    (_Files(b"123 (bash) R 1", exe=FileNotFoundError(2, "gone")), False),     # no exe: kernel thread, zombie, gone
    (_Files(FileNotFoundError(2, "gone")), False),                       # the pid is gone
    (_Files(ProcessLookupError(3, "No such process")), False),
    (_Files(b"123 (bash) R 1", cmdline=ProcessLookupError(3, "No such process")), False),
    # stat that cannot be parsed gives no zombie verdict (fail closed: never read as dead), so exe and cmdline decide
    (_Files(b""), True),
    (_Files(b"123 (abc R 1"), True),
    (_Files(b"123 (abc)"), True),
    (_Files(b"123 (abc)", cmdline=b"bash\x00x\x00"), False),
], ids=["R", "S", "D", "paren-in-comm-live", "comm-not-utf8", "laid-out", "nul-argv", "Z", "X", "paren-in-comm-zombie",
        "exe-EACCES", "exe-ENOENT", "stat-ENOENT", "stat-ESRCH", "cmdline-ESRCH", "stat-empty", "stat-no-paren",
        "stat-ends-at-paren", "stat-unparsable-laid-out"])
def test_the_real_pending_check_on_faked_proc_files(monkeypatch, files, expected):
    assert _pending(monkeypatch, files) is expected


def test_the_real_pending_check_reads_this_process_as_laid_out_and_a_dead_pid_as_not_pending():
    for pid in (os.getpid(), dead_pid()):
        assert manager_module._argv_pending(pid, manager_module._proc_cmdline(pid)) is False


def test_the_real_pending_check_reads_a_real_zombie_as_not_pending():
    """A child that has exited and is not reaped yet: cmdline empty, but state Z: not mid-exec."""
    child = subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while open(f"/proc/{child.pid}/stat", "rb").read().rsplit(b")", 1)[1].split()[0] != b"Z":
            assert time.monotonic() < deadline, "child never became a zombie"
            time.sleep(0.01)
        assert open(f"/proc/{child.pid}/cmdline", "rb").read() == b""
        assert manager_module._argv_pending(child.pid, manager_module._proc_cmdline(child.pid)) is False
    finally:
        child.wait(timeout=10)
