"""The per-site lock that keeps a purge and a scan out of each other's way in one site's folder
(M7b Task 3; no callers yet).

A lock is a `flock` over `runs/<site>/.purge.lock`. The dot prefix copies the engine log
(app/manager.py:256): the name is not a run id (`scanengine/run.py:13`), so every run listing walks
past it — app/console.py:46-54 only reads folders, and app/console.py:66-76 and
app/manager.py:459-468 match the name against RUN_ID_RE before they look inside. The file is created
0o600 and holds no bytes; it exists to be locked.

A purge takes the lock exclusive, a reader of a site (a report, an analyst thread) takes it shared,
so nobody reads a folder while files are being moved out of it. `flock` locks an open file
description, not a process, so two acquires contend even inside one process as long as each opened
the file itself — which is why `acquire` opens the file every time and never reuses an fd.

A refusal is a `LockHeld`, a ValueError subclass, so scanengine/cli.py:494-498 already answers it
with one stderr line and exit 2. The fd a refused call opened is closed before it raises, so a
caller that retries a busy site in a loop leaks nothing. This is the only place `fcntl` is used.
"""
import fcntl
import os
import threading
from pathlib import Path

from scanengine.run import private_mkdir

LOCK_FILE = ".purge.lock"     # dot-prefixed, so no run listing can mistake it for a run


class LockHeld(ValueError):
    """Another purge or a scan holds the site: the caller waits, gives up, or says so. A ValueError,
    so cli.py:494-498 already answers it with one message and exit 2."""


class SiteLock:
    """One held lock: the fd flock was taken on, closed by `release` (or by leaving the `with`)."""

    def __init__(self, fd: int, path: Path):
        self.fd = fd
        self.path = path

    def release(self) -> None:
        """Let go of the site; releasing twice is fine, so a caller can release in a `finally` and
        still release at the end of the happy path."""
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> "SiteLock":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def acquire(site_dir: Path, *, shared: bool, block: bool = False) -> SiteLock:
    """Take the site's lock: shared to read a site, exclusive to purge one. Without `block` a busy
    site raises at once; with it the call sits in flock until the site is free. The site dir is
    created if absent, so locking a site that has never been scanned needs no check of its own —
    owner-only, as every folder the engine makes for run data is (SAFE3; an existing one is left
    as it is, see scanengine/run.py private_mkdir)."""
    private_mkdir(site_dir, exist_ok=True)
    path = site_dir / LOCK_FILE
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    lock_op = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | (0 if block else fcntl.LOCK_NB)
    try:
        fcntl.flock(fd, lock_op)
    except OSError:
        os.close(fd)                                  # nothing was locked: give the fd back
        # Who refused says what the caller may do next. A shared acquire is refused by an exclusive
        # holder alone, and the only exclusive holder is a purge; an exclusive acquire is refused by
        # either kind of holder, and a purge cannot tell a scan from another purge from here.
        held_by = "a purge" if shared else "another purge or a scan"
        raise LockHeld(f"site {site_dir.name} is busy: {held_by} holds {path}")
    return SiteLock(fd, path)


PRINT_BUSY = "a report is being made for this run; try again when it is done"
PRINT_ORPHAN_HINT = ("a print that stays held after the engine died is an orphaned Chrome still holding the lock: "
                     "find it with pgrep -f -- '--user-data-dir=<the resolved run folder>/.chrome-' and kill it")


def acquire_print(run_dir: Path) -> SiteLock:
    """The run's print lock (NEXT 104): an exclusive, non-blocking flock on the run FOLDER itself, so two prints of
    one run (a second console, `scan report`, a second tab) never overlap: report.py unlinks the PDF and its
    Chrome profile under a running print. A directory has no bytes to leave behind: no lock file to litter the run
    or the site, to be classified as a stray by a purge, or to be unlinked by the report. Like `acquire` it opens
    the folder every call, so two acquires contend inside one process too. A purge holds the site lock exclusive
    and a print holds it shared, so the folder is not moved while the engine that is printing lives. Should that
    engine die (SIGKILL, OOM), the browser keeps THIS lock (`print_lock_fd`, NEXT 109) and a purge reads it with
    `print_held`, so a purge still leaves the run alone while the browser can write into it. Fail closed by design:
    an orphaned browser that hangs holds the lock until it is killed (`PRINT_ORPHAN_HINT`). Raises LockHeld, whose
    text starts with `PRINT_BUSY` (the console's 409 detail, which the page's net.js matches by prefix)."""
    fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:                    # EWOULDBLOCK: held. Any other OSError (ENOLCK on NFS...) stays visible.
        os.close(fd)                           # (`acquire` above keeps its bare OSError: left as it is, NEXT 104 nit)
        raise LockHeld(PRINT_BUSY) from None
    except BaseException:  # broad: close the lock fd on any failure, then re-raise
        os.close(fd)
        raise
    lock = _PrintLock(fd, run_dir)
    with _HELD_GUARD:
        _HELD[str(Path(run_dir).resolve())] = lock
    return lock


_HELD: dict[str, "_PrintLock"] = {}      # run folder -> this process's print lock on it (NEXT 109)
_HELD_GUARD = threading.Lock()


class _PrintLock(SiteLock):
    """A print lock, remembered by folder while held, so the print can hand its descriptor to the browser."""

    def release(self) -> None:
        with _HELD_GUARD:
            if _HELD.get(str(Path(self.path).resolve())) is self:
                del _HELD[str(Path(self.path).resolve())]
        super().release()


def print_held(run_dir: Path) -> bool:
    """Is a print lock held on `run_dir` by anyone (a live print, or a browser that outlived its engine)? A probe: it
    takes the flock and lets go at once, and never registers anything. For a purge that holds the site exclusive; the
    dashboard must not call it, because a probe could make a concurrent console print answer PRINT_BUSY."""
    try:
        fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return False                          # the folder is not there (or not a folder): nothing to print into
    except OSError:
        return True                           # EACCES, EMFILE ...: cannot tell, and a purge deletes: keep the run
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True                           # BlockingIOError is 'held'; ENOLCK, EINTR ... cannot tell: keep the run
    finally:
        os.close(fd)                           # closing releases a lock the probe itself took
    return False


def print_lock_fd(run_dir: Path) -> int | None:
    """The descriptor of the print lock this process holds on `run_dir`, or None. Chrome runs in a session of its own
    and outlives an engine that is killed mid-print (SIGKILL, OOM): handed this descriptor it keeps the flock, so the
    folder stays 'being printed' for as long as the browser can still write into it (NEXT 109). Valid only on the
    thread of the holder, which is the one that prints: the descriptor can be closed and reused by another thread
    once the lock is released."""
    with _HELD_GUARD:
        lock = _HELD.get(str(Path(run_dir).resolve()))
        return lock.fd if lock is not None else None
