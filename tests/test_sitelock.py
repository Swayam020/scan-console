"""`scanengine/sitelock.py`: the per-site flock that keeps a purge and a scan from overlapping (M7b
Task 3, no callers yet).

A lock is a `flock` over `runs/<site>/.purge.lock`, created 0o600 like the engine log
(`app/manager.py:256`) and dot-prefixed so no listing mistakes it for a run: it is not a run id
(`scanengine/run.py:11`), so `app/console.py:46-54`, `app/console.py:66-76` and
`app/manager.py:459-468` all walk past it. A purge takes it exclusive, a report or an analyst thread
takes it shared, so nobody reads a folder while files are being moved out of it.

Two `acquire()` calls in one process open the file twice, and `flock` locks an open file description
rather than a process, so the two do contend — every test here holds two locks at once on purpose.
A refused acquire is a `LockHeld`, a `ValueError` subclass, so `scanengine/cli.py:494-498` already
answers it with one stderr line and exit 2, and the fd it opened is closed before it raises: a
caller that retries a busy site in a loop leaks nothing.
"""
import os
import threading
import time

import pytest

from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.run import RUN_ID_RE
from scanengine.sitelock import LOCK_FILE, LockHeld, SiteLock, acquire
from test_site import make_site

SITE = "lab"


def lock_of(d):
    return d / LOCK_FILE


FD_DIR = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"     # macOS has no /proc


def fd_count():
    """How many fds this process holds, including the one listdir opens on FD_DIR."""
    return len(set(os.listdir(FD_DIR)))


# --- what the lock is -------------------------------------------------------------------------------

def test_the_lock_file_name_is_dot_prefixed_and_is_not_a_run_id():
    """`.purge.lock`: a dot prefix, so every run listing ignores it (see the test below)."""
    assert LOCK_FILE == ".purge.lock"
    assert RUN_ID_RE.fullmatch(LOCK_FILE) is None


def test_a_refusal_is_a_valueerror_so_the_cli_answers_it_with_exit_2():
    assert issubclass(LockHeld, ValueError)


def test_acquire_makes_the_site_dir_and_every_parent_of_it(tmp_path):
    d = tmp_path / "runs" / SITE                      # a fresh site: nothing on disk yet
    assert not d.exists()
    assert isinstance(acquire(d, shared=True), SiteLock)
    assert d.is_dir() and lock_of(d).is_file()


def test_the_lock_file_is_created_inside_the_site_dir_at_0600(tmp_path):
    d = tmp_path / SITE
    lock = acquire(d, shared=False)
    try:
        assert lock_of(d).is_file()
        assert [p.name for p in d.iterdir()] == [LOCK_FILE]     # nothing else is dropped there
        assert lock_of(d).stat().st_mode & 0o777 == 0o600
    finally:
        lock.release()


def test_no_run_listing_sees_the_lock_file_as_a_run(tmp_path):
    """The dot prefix does its job: a site folder holding a lock and no runs shows no phantom run."""
    root = tmp_path / "runs"
    lock = acquire(root / SITE, shared=False)
    try:
        (root.parent / "sites").mkdir()
        make_site(root.parent / "sites", SITE)
        client = TestClient(create_app(root, root.parent / "sites"), base_url="http://127.0.0.1:8765")
        (site,) = client.get("/api/sites").json()["sites"]       # the console's run list (/ui)
        assert site["runs"] == [] and site["latest_run"] is None
    finally:
        lock.release()


# --- who contends with whom -------------------------------------------------------------------------

def test_two_shared_locks_are_held_at_the_same_time(tmp_path):
    """Two readers of a site (a report and an analyst thread) do not block each other."""
    d = tmp_path / SITE
    first = acquire(d, shared=True)
    try:
        second = acquire(d, shared=True)
        try:
            assert isinstance(second, SiteLock)
        finally:
            second.release()
    finally:
        first.release()


def test_an_exclusive_holder_refuses_a_shared_acquire_naming_the_lock(tmp_path):
    """The shared refusal line, exactly: only a purge takes the site exclusive, so only a purge can
    refuse a reader, and the line says so — 'a scan holds the site' was never a possible answer here,
    since a scan is itself a shared holder and the two overlap by design. The lock file is named."""
    d = tmp_path / SITE
    holder = acquire(d, shared=False)
    try:
        with pytest.raises(LockHeld) as exc:
            acquire(d, shared=True)
        assert str(exc.value) == (f"site {SITE} is busy: a purge holds {lock_of(d)}")
    finally:
        holder.release()


def test_a_shared_holder_refuses_an_exclusive_acquire(tmp_path):
    """A scan is writing the site, so a purge waits instead of deleting under it — and the refusal
    keeps today's wording, because a shared holder is either of those two things and a purge cannot
    tell which."""
    d = tmp_path / SITE
    holder = acquire(d, shared=True)
    try:
        with pytest.raises(LockHeld) as exc:
            acquire(d, shared=False)
        assert str(exc.value) == (f"site {SITE} is busy: another purge or a scan holds {lock_of(d)}")
    finally:
        holder.release()


def test_two_exclusive_holders_refuse_each_other(tmp_path):
    d = tmp_path / SITE
    holder = acquire(d, shared=False)
    try:
        with pytest.raises(LockHeld):
            acquire(d, shared=False)
    finally:
        holder.release()


def test_the_site_name_in_the_refusal_is_the_site_dirs_own_name(tmp_path):
    d = tmp_path / "runs" / "site-b"                  # site_dir.name, never a caller's guess
    holder = acquire(d, shared=False)
    try:
        with pytest.raises(LockHeld, match=r"^site site-b is busy: "):
            acquire(d, shared=True)
    finally:
        holder.release()


# --- letting go --------------------------------------------------------------------------------------

def test_releasing_frees_the_site_for_the_other_kind_of_lock_and_twice_is_fine(tmp_path):
    d = tmp_path / SITE
    first = acquire(d, shared=False)
    first.release()
    first.release()                                   # idempotent: a second release is not an error
    assert isinstance(acquire(d, shared=True), SiteLock)


def test_a_context_manager_releases_the_lock_when_the_body_raises(tmp_path):
    """A purge that dies mid-plan must not leave the site locked for the next one."""
    d = tmp_path / SITE
    with pytest.raises(RuntimeError, match="plan died"):
        with acquire(d, shared=False) as lock:
            assert isinstance(lock, SiteLock)
            raise RuntimeError("plan died")
    assert isinstance(acquire(d, shared=False), SiteLock)      # free again, exclusive to exclusive


def test_a_context_manager_releases_the_lock_on_a_clean_exit(tmp_path):
    d = tmp_path / SITE
    with acquire(d, shared=True):
        with pytest.raises(LockHeld):
            acquire(d, shared=False)
    assert isinstance(acquire(d, shared=False), SiteLock)


# --- block=True --------------------------------------------------------------------------------------

def test_blocking_on_a_free_site_returns_immediately(tmp_path):
    """`block` only asks flock to wait; with the site free there is nothing to wait for."""
    d = tmp_path / SITE
    started = time.monotonic()
    lock = acquire(d, shared=False, block=True)
    try:
        assert time.monotonic() - started < 1.0
    finally:
        lock.release()


def test_blocking_waits_for_the_holder_and_then_takes_the_lock(tmp_path):
    """The other half of `block=True`: parked in flock, woken by the release, never a LockHeld."""
    d = tmp_path / SITE
    holder = acquire(d, shared=False)
    got = []

    def waiter():
        got.append(acquire(d, shared=True, block=True))

    thread = threading.Thread(target=waiter)
    thread.start()
    try:
        time.sleep(0.05)                              # the waiter is now sitting in flock
        assert got == []
        holder.release()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert len(got) == 1
    finally:
        for lock in got:
            lock.release()


# --- a refusal costs nothing -------------------------------------------------------------------------

def test_twenty_refused_acquires_leak_no_fd(tmp_path):
    """The refused call did open the lock file before flock said no; it must close it again."""
    d = tmp_path / SITE
    holder = acquire(d, shared=False)
    try:
        before = fd_count()
        for _ in range(20):
            with pytest.raises(LockHeld):
                acquire(d, shared=True)
        assert fd_count() == before
    finally:
        holder.release()
