"""NEXT 324 (pen 1 Dec, found in NEXT 322): Popen returns while the child's execve is still laying out argv and environ, so for
a moment /proc/<pid>/cmdline reads empty. A script tool (testssl.sh: its leader's exe is bash, so it is matched by argv[1])
read in that moment was not matched, skipped by kill_tool_groups, and the forced-stop sweep marked it `seen` anyway: no later
pass looked again, and it kept scanning. Now a group whose argv cannot be read yet is re-checked on the next pass, never
marked seen; one still unreadable after the last pass is named in the stop's note. What gets killed is unchanged: only a
positive match (its exe, or argv[1], is one of the run's tools). /proc is faked (test_manager.FakeProc); no process is
signalled."""
import pytest

from app import manager as manager_module
from app.manager import ScanManager
from scanengine.run import StageState
from test_manager import RUN_ID, RUN_TOOLS, fake_proc, plant_pgids, plant_run, runs_root  # noqa: F401  (fixtures)

TESTSSL = ["/usr/bin/bash", "/opt/testssl.sh", "--mode", "parallel"]
PID = 4005


class Exec:
    """argv of PID reads empty (mid-exec) for its first `empty` reads, then `then`."""

    def __init__(self, seen, empty, then=TESTSSL):
        self.left, self.then, self.reads, self.empty_now = empty, then, 0, False
        seen.argv, self._argv = self.argv, seen.argv

    def argv(self, pid):
        if pid != PID:
            return self._argv(pid)
        self.reads += 1
        self.empty_now = self.left > 0
        if self.empty_now:
            self.left -= 1
            return None
        return self.then

    def pending(self, pid):
        """What /proc says right after that argv read: still empty, or laid out."""
        return pid == PID and self.empty_now


def _setup(runs_root, fake_proc, monkeypatch, empty, then=TESTSSL):  # noqa: F811
    run_dir = plant_run(runs_root, RUN_ID, state="running", tools=RUN_TOOLS,
                        stages={"discover": StageState(state="running")})
    plant_pgids(run_dir, PID)
    seen = fake_proc(leaders={PID}, exes={PID: "/usr/bin/bash"})
    ex = Exec(seen, empty, then)
    monkeypatch.setattr(manager_module, "_proc_argv", ex.argv)
    monkeypatch.setattr(manager_module, "_argv_pending", ex.pending, raising=False)
    monkeypatch.setattr(manager_module.time, "sleep", lambda s: None)
    return run_dir, seen, ex


def test_a_script_tool_caught_mid_exec_is_killed_on_the_next_pass(runs_root, fake_proc, monkeypatch):  # noqa: F811
    run_dir, seen, _ = _setup(runs_root, fake_proc, monkeypatch, empty=1)
    note = ScanManager(runs_root)._kill_tool_groups(run_dir)
    assert seen.killed == [PID]
    assert note == ""


def test_one_still_unreadable_after_the_last_pass_is_named_and_not_killed(runs_root, fake_proc, monkeypatch):  # noqa: F811
    run_dir, seen, ex = _setup(runs_root, fake_proc, monkeypatch, empty=10 ** 6)
    note = ScanManager(runs_root)._kill_tool_groups(run_dir)
    assert seen.killed == []                                            # never killed without a match
    assert ex.reads == manager_module.TOOL_KILL_PASSES                  # looked at on every pass
    assert f"{PID}" in note and "could not be identified" in note, note


def test_a_group_that_turns_out_not_ours_is_never_killed(runs_root, fake_proc, monkeypatch):  # noqa: F811
    run_dir, seen, _ = _setup(runs_root, fake_proc, monkeypatch, empty=1, then=["/usr/bin/bash", "/home/x/other.sh"])
    assert ScanManager(runs_root)._kill_tool_groups(run_dir) == ""
    assert seen.killed == []


def test_a_group_confirmed_not_ours_is_checked_once(runs_root, fake_proc, monkeypatch):  # noqa: F811
    """A readable argv that is no tool of the run: marked seen at once, as before (no extra passes, no note)."""
    run_dir, seen, ex = _setup(runs_root, fake_proc, monkeypatch, empty=0, then=["/usr/bin/bash", "/home/x/other.sh"])
    assert ScanManager(runs_root)._kill_tool_groups(run_dir) == ""
    assert seen.killed == [] and ex.reads == 1


def test_kill_tool_groups_itself_never_kills_an_unreadable_group(runs_root, fake_proc, monkeypatch):  # noqa: F811
    run_dir, seen, _ = _setup(runs_root, fake_proc, monkeypatch, empty=10 ** 6)
    assert manager_module.kill_tool_groups(run_dir, RUN_TOOLS) == [] and seen.killed == []


def test_the_real_pending_check_reads_this_process_as_laid_out_and_a_dead_pid_as_not_pending():
    import os
    from test_manager import dead_pid
    assert manager_module._argv_pending(os.getpid()) is False
    assert manager_module._argv_pending(dead_pid()) is False
