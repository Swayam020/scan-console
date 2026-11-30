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
touch "$(dirname "$(dirname "$out")")/chrome-started"      # out is <run>/.chrome-xxx/<file> (NEXT 127)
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


def test_render_pdf_refuses_a_symlinked_report_pdf_and_touches_nothing_it_points_at(tmp_path, page_files):  # noqa: F811
    """NEXT 115 (was: the print followed the link, unlinked the foreign file and made the Chrome profile beside it)."""
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    other = tmp_path / "other"
    other.mkdir()
    victim = other / "report.pdf"
    victim.write_text("precious")
    pdf_path.symlink_to(victim)
    lock = acquire_print(pdf_path.parent)
    try:
        printed = FakeChrome()
        with pytest.raises(report.PrintError, match="not a plain file"):
            report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
        assert printed.calls == []                                     # Chrome never started
    finally:
        lock.release()
    assert victim.read_text() == "precious" and list(other.iterdir()) == [victim]   # no unlink, no profile there
    assert pdf_path.is_symlink()                                       # the planted link is left for the operator to see


def test_render_pdf_refuses_a_report_pdf_that_is_a_folder(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    pdf_path.mkdir()
    with pytest.raises(report.PrintError, match="not a plain file"):
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FakeChrome())


def test_generate_refuses_a_symlinked_report_html_instead_of_writing_through_it(tmp_path, monkeypatch):
    """The same class one step earlier: write_text followed a planted report.html."""
    run = tmp_path / "run"
    run.mkdir()
    victim = tmp_path / "victim.html"
    victim.write_text("precious")
    (run / "report.html").symlink_to(victim)
    monkeypatch.setattr(report, "build_context", lambda *a, **k: {})
    monkeypatch.setattr(report, "render_main", lambda *a, **k: "<p>new</p>")             # C4a: the main page is v2
    with pytest.raises(report.ReportError, match="not a plain file") as caught:
        report.generate(run, None, None)
    assert not isinstance(caught.value, report.PrintError)      # NEXT 127 N1: a conflict (409), not "could not be printed" (503)
    assert victim.read_text() == "precious"


# -- NEXT 116: a killed engine leaves its .chrome-* profile; the next print of that run cleans it up when THIS print holds the lock

def test_the_next_print_removes_a_stale_profile_it_holds_the_lock_for(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    stale = pdf_path.parent / ".chrome-dead1"
    (stale / "Default").mkdir(parents=True)
    (stale / "Default" / "Cookies").write_text("x")
    keep = pdf_path.parent / "notes.txt"
    keep.write_text("mine")
    lock = acquire_print(pdf_path.parent)
    try:
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FakeChrome())
    finally:
        lock.release()
    assert not stale.exists() and keep.read_text() == "mine"


def test_without_the_print_lock_a_stale_profile_is_left_alone(tmp_path, page_files):  # noqa: F811
    """Fail closed: a print that does not hold the lock cannot tell a dead profile from a live browser's."""
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    stale = pdf_path.parent / ".chrome-maybe-live"
    stale.mkdir()
    report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FakeChrome())
    assert stale.is_dir()


def test_the_cleanup_never_follows_a_planted_link_out_of_the_run(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    (pdf_path.parent / ".chrome-link").symlink_to(outside)
    lock = acquire_print(pdf_path.parent)
    try:
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FakeChrome())
    finally:
        lock.release()
    assert (outside / "keep.txt").read_text() == "keep"
    assert not (pdf_path.parent / ".chrome-link").exists()


def test_a_dry_run_lists_a_stale_chrome_profile_as_raw_not_unclassified(tmp_path):
    from scanengine import purge
    from test_purge_keep import NOW, make_lab, plant, rid, runs_at
    assert purge.classify(".chrome-abc/Default/Cookies") == "raw"
    assert purge.classify("20261113_133041/.chrome-abc/Default/Cookies") == "raw"
    site = make_lab(tmp_path, keep_last=1)
    d = runs_at(tmp_path)
    old = rid(1, 2)
    plant(d, rid(3, 1))                                              # a newer run: keep_last holds that one, not the old
    plant(d, old, files={".chrome-dead/Default/Cookies": "x"})
    plan = purge.build_plan(site, d, policy=site.retention, filters={"older_than_days": None, "class": None, "run": None}, now=NOW)
    assert not [u for u in plan.unclassified if ".chrome-" in u]
    assert [e for e in plan.entries if ".chrome-dead/Default/Cookies" in e.site_rel and e.cls == "raw"]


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


# -- NEXT 127 (the NEXT 115/116 opus review): atomic report files, Chrome prints into its private profile, read side refuses links

def test_the_lock_descriptor_is_handed_to_chrome_exactly(tmp_path, page_files):  # noqa: F811
    """N5: the exact pin (the hand-off itself is also pinned behaviourally above)."""
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    lock = acquire_print(pdf_path.parent)
    try:
        printed = FakeChrome()
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
        assert printed.calls[0][1]["pass_fds"] == (lock.fd,)
    finally:
        lock.release()


def test_chrome_prints_into_its_private_profile_and_the_pdf_is_renamed_into_place(tmp_path, page_files):  # noqa: F811
    """N3: the browser never writes report.pdf itself; the engine renames what it printed, after checking it."""
    from pathlib import Path
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    printed = FakeChrome()
    report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
    argv = printed.calls[0][0]
    out = Path(FakeChrome.target(argv))
    profile = Path([a for a in argv if a.startswith("--user-data-dir=")][0].split("=", 1)[1])
    assert out.parent == profile and out != pdf_path.resolve()
    assert pdf_path.read_bytes() == b"%PDF-1.7 a page\n" and not profile.exists()


def test_a_link_planted_at_report_pdf_while_the_browser_runs_is_replaced_not_written_through(tmp_path, page_files):  # noqa: F811
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    victim = tmp_path / "victim.pdf"
    victim.write_text("precious")

    class Planter(FakeChrome):
        def __call__(self, argv, **kw):
            pdf_path.symlink_to(victim)                      # planted after the lstat check, before the rename
            return super().__call__(argv, **kw)
    report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=Planter())
    assert victim.read_text() == "precious"
    assert not pdf_path.is_symlink() and pdf_path.read_bytes().startswith(b"%PDF")


def test_a_printed_file_that_is_not_a_plain_file_is_refused_and_nothing_reaches_report_pdf(tmp_path, page_files):  # noqa: F811
    """S1 (mutant mB): the re-check after the print, now on what the browser left in its profile."""
    from pathlib import Path
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files
    victim = tmp_path / "victim.pdf"
    victim.write_bytes(b"%PDF-1.4 foreign")

    class Swapper(FakeChrome):
        def __call__(self, argv, **kw):
            Path(self.target(argv)).symlink_to(victim)        # the output is a link, not a file
            return __import__("subprocess").CompletedProcess(argv, 0, "", "")
    with pytest.raises(report.PrintError, match="Chrome's output was not a plain file"):      # N-e: names what is wrong
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=Swapper())
    assert not pdf_path.exists() and victim.read_bytes() == b"%PDF-1.4 foreign"


def test_report_html_is_written_by_rename_not_through_the_name(tmp_path, monkeypatch):
    """N2: temp file in the run folder, then os.replace onto report.html: a reader never sees half a page."""
    import os
    run = tmp_path / "run"
    run.mkdir()
    (run / "report.html").write_text("old")
    monkeypatch.setattr(report, "build_context", lambda *a, **k: {})
    monkeypatch.setattr(report, "render_main", lambda *a, **k: "<p>new</p>")             # C4a: the main page is v2
    monkeypatch.setattr(report, "render_annex", lambda *a, **k: "<p>annex</p>")          # NEXT 168: the second page, the same way
    monkeypatch.setattr(report, "render_pdf", lambda html, pdf, chrome=None, **k: pdf)
    seen = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (seen.append((str(a), str(b))), real(a, b))[1])
    report.generate(run, None, None)
    assert (run / "report.html").read_text() == "<p>new</p>"
    assert seen and seen[0][1] == str(run / "report.html") and seen[0][0] != seen[0][1]
    assert seen[1][1] == str(run / "annex.html") and seen[1][0] != seen[1][1]
    assert sorted(p.name for p in run.iterdir()) == ["annex.html", "report.html"]          # no temp left behind


# -- NEXT 132 (the NEXT 127 review)

def test_a_folder_planted_at_report_pdf_while_the_browser_runs_is_a_print_error_not_a_500(tmp_path, page_files):  # noqa: F811
    """S-1: os.replace of a file onto a folder raises IsADirectoryError; the callers catch ReportError only."""
    from test_report_render import FakeChrome
    html_path, pdf_path = page_files

    class FolderPlanter(FakeChrome):
        def __call__(self, argv, **kw):
            pdf_path.mkdir()                                  # after the lstat check, before the rename
            return super().__call__(argv, **kw)
    with pytest.raises(report.PrintError, match="cannot be put in place"):
        report.render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FolderPlanter())
    assert pdf_path.is_dir() and not any(pdf_path.iterdir())
    assert not [p for p in pdf_path.parent.iterdir() if p.name.startswith(report.PROFILE_PREFIX)]


def test_a_failed_page_write_leaves_the_old_page_and_no_temp_file_and_a_good_one_is_0644(tmp_path, monkeypatch):
    """N-d (mutants: no temp unlink, no chmod)."""
    import os
    import stat as _stat
    run = tmp_path / "run"
    run.mkdir()
    page = run / "report.html"
    page.write_text("old")

    def refuse(src, dst):
        raise OSError(28, "No space left on device")
    real = os.replace
    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(OSError):
        report._write_text_atomic(page, "<p>new</p>")
    assert page.read_text() == "old" and [p.name for p in run.iterdir()] == ["report.html"]
    monkeypatch.setattr(os, "replace", real)
    report._write_text_atomic(page, "<p>new</p>")
    assert page.read_text() == "<p>new</p>" and _stat.S_IMODE(page.stat().st_mode) == 0o644


def test_the_run_page_offers_no_report_link_for_a_planted_symlink(tmp_path):
    """N-b: _report_info and the feed's report flags use the same no-follow check the download routes do."""
    from app import web_runs
    run = tmp_path / "run"
    run.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("x")
    (run / "report.html").symlink_to(secret)
    assert web_runs._report_info(run) is None
    (run / "report.html").unlink()
    (run / "report.html").write_text("<p>ok</p>")
    (run / "report.pdf").symlink_to(secret)
    assert web_runs._report_info(run)["pdf"] is False
