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
