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
