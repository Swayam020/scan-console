"""tests/fake_reaper.py: no fake engine outlives the test that started it (NEXT 384a). Not a test, not shipped.

The fakes (tests/fake_quickstart.py, tests/fake_engine.py) start in a session of their own
(app/quickstart_launch.launch: start_new_session) and may wait for good (FAKE_QS_HOLD, a run until SIGINT). Each
spawn has its own fixture closer, but a closer runs only if that fixture set up and its teardown reaches the
kill; a fake left behind then runs until its parent (the pytest worker) exits, because its own orphan watch
(tests/fake_engine.py:watch_parent) fires only when the parent changes, never on a timer. This module gives the
suite one invariant instead: at the end of every test (tests/conftest.py's autouse fixture), the direct children
of this worker are read from /proc/<pid>/task/<tid>/children; each child whose argv[1] runs one of this repo's
fakes (app.quickstart_launch.is_test_fake_argv, the fakes-only guard's own test, resolved against the child's
cwd) is stopped: SIGINT to its own group, so its handler kills the tool groups it started and writes its stop;
a bounded wait; then SIGKILL. The grace only runs once a fake is found.

A fake started by a relay (a child of a child) or by the render kit is not reaped here: its own watch and its
test's finally own it. The fakes a launcher starts are direct children of this worker by construction.
"""
import os
import signal
import sys
import time
from pathlib import Path

REAP_GRACE = 10.0                       # after a fake is found: its own stop, then SIGKILL
REAP_STEP = 0.02
SURVIVED = "fake_reaper: fake engine {pid} survived SIGKILL"


def _state_ppid(pid: int) -> tuple[str | None, int | None]:
    """(state, parent) from /proc/<pid>/stat; (None, None) when the pid is gone. `comm` may hold spaces and
    parentheses, so the fields are read after its last `)`."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[0], int(fields[1])
    except (OSError, IndexError, ValueError):
        return None, None


def _argv(pid: int) -> list[str] | None:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    return [os.fsdecode(part) for part in raw.split(b"\0") if part]


def _cwd(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return None


def is_fake(pid: int) -> bool:
    """Is `pid` a live direct child of this process whose argv runs one of this repo's fake engines? A
    zombie, a pid that is no longer this process's child (a recycled number) and one whose cmdline cannot be
    read are never a fake: nothing here can be a wrong kill."""
    from app.quickstart_launch import is_test_fake_argv
    state, ppid = _state_ppid(pid)
    if state is None or state == "Z" or ppid != os.getpid():
        return False
    argv = _argv(pid)
    return bool(argv) and is_test_fake_argv(argv, cwd=_cwd(pid))


def own_fakes() -> list[int]:
    """Every live fake engine this worker still holds: its direct children, from the children files its own
    threads keep. A worker with no /proc reads none (the launcher fixtures and the orphan watch remain)."""
    found: list[int] = []
    try:
        tasks = list(Path("/proc/self/task").iterdir())
    except OSError:
        return found
    seen: set[int] = set()
    for task in tasks:
        try:
            kids = (task / "children").read_text().split()
        except OSError:
            continue
        for text in kids:
            try:
                pid = int(text)
            except ValueError:
                continue
            if pid not in seen:
                seen.add(pid)
                if is_fake(pid):
                    found.append(pid)
    return found


def _signal(pid: int, sig: int) -> None:
    """Signal the fake's own group when it leads one (every launcher starts it in a new session), else the pid."""
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _dead(pid: int) -> bool:
    """A killed child the parent has not reaped yet is a zombie: dead for this purpose, as test_manager.alive
    reads it. A pid that is no longer this process's child is never waited for."""
    state, ppid = _state_ppid(pid)
    return state is None or state == "Z" or ppid != os.getpid()


def _wait_dead(pid: int, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while not _dead(pid):
        if time.monotonic() >= end:
            return False
        time.sleep(REAP_STEP)
    return True


def _reap(pid: int) -> None:
    """Take the exit status of a child this process started, unless another thread (a manager watcher) did."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


def reap_own_fakes() -> None:
    """The suite's invariant (NEXT 384a): every fake this worker still holds is stopped, then killed."""
    for pid in own_fakes():
        _signal(pid, signal.SIGINT)
        if _wait_dead(pid, REAP_GRACE):
            _reap(pid)
            continue
        _signal(pid, signal.SIGKILL)
        if _wait_dead(pid, REAP_GRACE):
            _reap(pid)
        else:
            print(SURVIVED.format(pid=pid), file=sys.stderr, flush=True)
