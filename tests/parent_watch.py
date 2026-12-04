"""tests/parent_watch.py: the one Linux parent-death watch for test children (NEXT 482). Not a test, not shipped.

die_with_parent() returns a preexec_fn: the kernel SIGKILLs the child when its parent dies (PR_SET_PDEATHSIG, cleared in
the child of a fork, so it is set after fork and before exec). Review nits: the race guard compares the child's ppid with
the pid captured before the fork, not 1 (under a subreaper an orphan's ppid is not 1) (N1); libc's prctl is resolved in the
caller, so the child makes no dlopen (N2); render_kit.py and test_next265_kit_term.py both use this copy (N3).
Fail closed: a prctl that fails raises in the child, so Popen raises and the command never runs."""
import ctypes
import os
import signal
from pathlib import Path

HERE = Path(__file__).resolve().parent
PR_SET_PDEATHSIG = 1
PR_GET_PDEATHSIG = 2


def _libc_prctl():
    return ctypes.CDLL("libc.so.6", use_errno=True).prctl


def die_with_parent(parent: int | None = None):
    """A preexec_fn for Popen. `parent` is the pid the child must have as its parent (default: the caller)."""
    prctl = _libc_prctl()
    parent = os.getpid() if parent is None else parent

    def preexec() -> None:
        if prctl(PR_SET_PDEATHSIG, signal.SIGKILL) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")
        if os.getppid() != parent:                      # the parent died before the watch was set
            os.kill(os.getpid(), signal.SIGKILL)

    return preexec


def parent_death_signal() -> int:
    """This process's own parent-death signal (0: none)."""
    sig = ctypes.c_int(0)
    if _libc_prctl()(PR_GET_PDEATHSIG, ctypes.byref(sig)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_GET_PDEATHSIG)")
    return sig.value
