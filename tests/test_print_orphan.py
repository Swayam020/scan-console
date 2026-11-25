"""NEXT 109: Chrome runs in its own session; if the engine dies mid-print its print lock must not free while the browser can
still write into the run folder. The browser inherits the lock's file descriptor, so the lock lives as long as it does."""
import stat
import threading
import time

import pytest

from scanengine import report
from scanengine.sitelock import LockHeld, acquire_print
from test_report_render import page_files  # noqa: F401  (a fixture)

FAKE_CHROME = """#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
touch "$(dirname "$out")/chrome-started"
sleep 1.5
printf '%%PDF-1.7 fake' > "$out"
"""


def test_the_print_lock_outlives_the_engine_while_chrome_is_still_running(tmp_path, page_files):  # noqa: F811
    html_path, pdf_path = page_files
    run = pdf_path.parent
    chrome = tmp_path / "chrome"
    chrome.write_text(FAKE_CHROME)
    chrome.chmod(chrome.stat().st_mode | stat.S_IXUSR)
    lock = acquire_print(run)
    result = {}
    t = threading.Thread(target=lambda: result.update(pdf=report.render_pdf(html_path, pdf_path, chrome=str(chrome))))
    t.start()
    try:
        for _ in range(100):
            if (run / "chrome-started").exists():
                break
            time.sleep(0.05)
        assert (run / "chrome-started").exists()
        lock.release()                                    # the engine dies: its own descriptor closes
        with pytest.raises(LockHeld):                     # ...and the browser, still writing, still holds the lock
            acquire_print(run)
    finally:
        t.join(20)
    assert result["pdf"] == pdf_path and pdf_path.is_file()
    acquire_print(run).release()                          # the browser is gone: the lock is free again


def test_no_lock_held_means_no_descriptor_is_passed_on(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    printed = FakeChrome()
    report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
    assert not printed.calls[0][1].get("pass_fds")


# -- F1: a purge treats a run whose print lock is held as running (the orphaned browser can still write into it) -----

def test_a_purge_keeps_a_run_whose_print_lock_is_held_even_with_no_site_lock_anywhere(tmp_path):
    from scanengine import purge
    from test_purge_keep import NOW, make_lab, plant, rid, runs_at
    site = make_lab(tmp_path, keep_last=1)
    d = runs_at(tmp_path)
    old, new = rid(1, 5), rid(3, 5)
    plant(d, old)
    plant(d, new)
    orphan = acquire_print(d / old)                # what Chrome keeps after the engine dies
    try:
        plan = purge.build_plan(site, d, policy=site.retention, filters={}, now=NOW)
        assert [e.site_rel for e in plan.entries if e.run_id == old] == []          # nothing of it is planned
        assert any(k.site_rel == old and k.cls == purge.RUN_CLASS and k.reason == purge.RUNNING for k in plan.kept)
    finally:
        orphan.release()
    again = purge.build_plan(site, d, policy=site.retention, filters={}, now=NOW)
    assert [e.site_rel for e in again.entries if e.run_id == old]                   # free again: it is a candidate


def test_the_dashboards_retention_gap_never_probes_the_print_lock(tmp_path, monkeypatch):
    """No exclusive site lock is held there: probing would make a concurrent console print fail PRINT_BUSY."""
    from datetime import timedelta
    from scanengine import purge, sitelock
    from test_purge_keep import NOW, make_lab, plant, rid, runs_at
    site = make_lab(tmp_path, keep_last=1)
    d = runs_at(tmp_path)
    plant(d, rid(1, 5))
    plant(d, rid(3, 5))
    seen = []
    real = sitelock.print_held
    monkeypatch.setattr(sitelock, "print_held", lambda p: seen.append(p) or real(p))
    monkeypatch.setattr(purge, "print_held", sitelock.print_held, raising=False)
    purge.retention_gap(site, d, policy=site.retention, now=NOW + timedelta(days=400))
    assert seen == []


def test_print_held_probes_without_keeping_the_lock_or_registering_it(tmp_path):
    from scanengine import sitelock
    run = tmp_path / "run"
    run.mkdir()
    assert sitelock.print_held(run) is False
    assert sitelock.print_lock_fd(run) is None
    lock = acquire_print(run)
    assert sitelock.print_held(run) is True
    lock.release()
    assert sitelock.print_held(run) is False and acquire_print(run).release() is None      # the probe let go


# -- F3: the lookup follows relative and symlinked paths, and forgets a released lock -----------------------------

def test_the_registered_fd_is_found_through_a_relative_or_symlinked_path_and_gone_after_release(tmp_path, monkeypatch):
    from scanengine import sitelock
    run = tmp_path / "real" / "run"
    run.mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    monkeypatch.chdir(tmp_path)
    lock = acquire_print(tmp_path / "link" / "run")               # taken through a symlink
    try:
        assert sitelock.print_lock_fd(run) == lock.fd
        assert sitelock.print_lock_fd(__import__("pathlib").Path("real/run")) == lock.fd       # a relative spelling
    finally:
        lock.release()
    assert sitelock.print_lock_fd(run) is None


def test_render_pdf_passes_exactly_the_lock_fd_when_the_pdf_path_is_symlinked_in(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    other = tmp_path / "other"
    other.mkdir()
    pdf_path.symlink_to(other / "report.pdf")         # report.pdf is a link: its resolved folder is NOT the locked one
    lock = acquire_print(pdf_path.parent)
    try:
        printed = FakeChrome()
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
        assert printed.calls[0][1]["pass_fds"] == (lock.fd,)
    finally:
        lock.release()


def test_print_held_fails_closed_when_it_cannot_tell(tmp_path, monkeypatch):
    """NEXT 109 M1: a delete decision never reads 'unknown' as 'not printing'."""
    import errno
    import fcntl
    import os
    from scanengine import sitelock
    run = tmp_path / "run"
    run.mkdir()
    assert sitelock.print_held(tmp_path / "nowhere") is False                    # no such folder: nothing to protect

    def denied(*a, **k):
        raise PermissionError(errno.EACCES, "denied")
    monkeypatch.setattr(os, "open", denied)
    assert sitelock.print_held(run) is True
    monkeypatch.undo()

    def no_locks(*a, **k):
        raise OSError(errno.ENOLCK, "no locks available")
    monkeypatch.setattr(fcntl, "flock", no_locks)
    assert sitelock.print_held(run) is True
