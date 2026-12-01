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
import os
import subprocess
import sys
import time
from typing import NamedTuple

import pytest

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import StageState
from test_manager import (RUN_ID, RUN_TOOLS, SITE, _junk_records, dead_pid, plant_pgids,  # noqa: F401  (fixtures)
                          plant_run, runs_root)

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
    `at_read` {n: step} moves it right after the n-th argv read, so an exec can finish between two reads of one pass.
    Every read answers from the step as it is at that moment: `pending` never replays an earlier argv read."""

    def __init__(self, steps, at_read=None):
        self.steps, self.i, self.at_read = list(steps), 0, dict(at_read or {})
        self.passes, self.argv_reads, self.killed = 0, 0, []

    @property
    def now(self) -> Step:
        return self.steps[min(self.i, len(self.steps) - 1)]

    def session_id(self, pid):
        return pid if pid == PID and self.now.leader else 1

    def exe(self, pid):
        return self.now.exe if pid == PID else None

    def argv(self, pid):
        if pid != PID:
            return None
        argv = self.now.argv
        self.argv_reads += 1
        if self.argv_reads in self.at_read:
            self.i = self.at_read[self.argv_reads]           # the exec finishes right after this read
        return argv

    def pending(self, pid):
        return pid == PID and self.now.pending

    def kill(self, pgid):
        self.killed.append((pgid, self.passes + 1))          # (group, the pass that killed it)

    def sleep(self, _s):
        self.passes += 1
        self.i += 1


@pytest.fixture
def timeline(runs_root, monkeypatch):  # noqa: F811
    def build(steps, at_read=None, pgids=(PID,)):
        run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                            stages={"discover": StageState(state="running")})
        plant_pgids(run_dir, *pgids)
        t = Timeline(steps, at_read)
        monkeypatch.setattr(manager_module, "_session_id", t.session_id)
        monkeypatch.setattr(manager_module, "_proc_exe", t.exe)
        monkeypatch.setattr(manager_module, "_proc_argv", t.argv)
        monkeypatch.setattr(manager_module, "_argv_pending", t.pending)
        monkeypatch.setattr(manager_module, "_kill_group", t.kill)
        monkeypatch.setattr(manager_module.time, "sleep", t.sleep)
        return run_dir, t
    return build


def sweep(runs_root, run_dir, **kwargs):  # noqa: F811
    return ScanManager(runs_root)._kill_tool_groups(run_dir, **kwargs)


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
    """The session-leader check of `_mid_exec_leader`: a pid that no longer leads its session (reused, a member of some
    other session) is confirmed not ours whatever its cmdline says: seen at once, no extra passes, no note."""
    run_dir, t = timeline([Step(False, "/usr/bin/bash", None, True)])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1
    assert manager_module._mid_exec_leader(PID) is False


def test_kill_tool_groups_itself_never_kills_an_unreadable_group(runs_root, timeline):  # noqa: F811
    run_dir, t = timeline([MID])
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS) == [] and t.killed == []
    pending = []
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, pending=pending) == [] and pending == [PID]
    assert t.killed == []


# -- r1 M1: the exec finishes between the identity read and the pending read ------------------------------------------------

def test_exec_finishing_between_the_identity_read_and_the_pending_read_is_killed_on_the_next_pass(runs_root, timeline):  # noqa: F811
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
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS, pending=pending) == []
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


@pytest.mark.parametrize("step", [
    Step(True, "/usr/bin/env", ["/usr/bin/env", "bash", "/home/x/other.sh"], False),       # argv[2] no tool of the run
    Step(True, "/usr/bin/env", ["/usr/bin/env", "bash"], False),                            # no argv[2] at all
    Step(True, "/usr/bin/python3", ["/usr/bin/python3", "-u", "/opt/testssl.sh"], False),  # exe not env
    Step(True, "/usr/bin/printenv", ["/usr/bin/printenv", "bash", "/opt/testssl.sh"], False),   # basename not env
    Step(True, None, ["/usr/bin/env", "bash", "/opt/testssl.sh"], False),                   # exe unreadable
    Step(False, "/usr/bin/env", ENV_HOP, False),                                            # not a session leader
], ids=["argv2-not-a-tool", "no-argv2", "exe-python", "exe-printenv", "exe-unreadable", "not-leader"])
def test_what_is_not_the_env_hop_is_confirmed_not_ours_once(runs_root, timeline, step):  # noqa: F811
    run_dir, t = timeline([step])
    assert sweep(runs_root, run_dir) == ""
    assert t.killed == [] and t.passes == 1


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
        return manager_module._argv_pending(123)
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
    assert manager_module._argv_pending(os.getpid()) is False
    assert manager_module._argv_pending(dead_pid()) is False


def test_the_real_pending_check_reads_a_real_zombie_as_not_pending():
    """A child that has exited and is not reaped yet: cmdline empty, but state Z: not mid-exec."""
    child = subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while open(f"/proc/{child.pid}/stat", "rb").read().rsplit(b")", 1)[1].split()[0] != b"Z":
            assert time.monotonic() < deadline, "child never became a zombie"
            time.sleep(0.01)
        assert open(f"/proc/{child.pid}/cmdline", "rb").read() == b""
        assert manager_module._argv_pending(child.pid) is False
    finally:
        child.wait(timeout=10)
