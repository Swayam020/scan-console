"""NEXT 582c (pen-written RED acceptance, 5 Dec): an engagement file that cannot be decoded or read
is one unusable approval with the fixed sentence, never a 500 and never its bytes on the page."""
import logging
from html import unescape

import pytest

from app import web_scans
from test_next582_scan_form_dropdowns import _main, _no_leak
from test_web_scans import EID, SITE, build, post

FAILS = [
    UnicodeDecodeError("utf-8", b"\xffSECRET-BYTES", 0, 1, "invalid start byte"),
    PermissionError(13, "Permission denied"),
    IsADirectoryError(21, "Is a directory"),
]


@pytest.mark.parametrize("exc", FAILS, ids=["non-utf8", "no-permission", "a-directory"])
def test_an_unreadable_engagement_file_is_one_unusable_approval_not_a_500(tmp_path, monkeypatch,
                                                                          caplog, exc):
    app, _launcher, client = build(tmp_path, monkeypatch)
    real = web_scans.load_engagement

    def boom(site, eid):
        if eid == EID:
            raise exc
        return real(site, eid)

    monkeypatch.setattr(web_scans, "load_engagement", boom)
    caplog.set_level(logging.WARNING, logger="scan-console.scans")
    resp = client.get(f"/scans/new?site={SITE}")
    assert resp.status_code == 200
    page = unescape(_main(resp.text))
    assert "its approval file cannot be used; the console's log has the detail" in page
    assert "SECRET-BYTES" not in page and "Permission denied" not in page
    _no_leak(page, tmp_path)
    resp = post(client, app)                                   # the POST load path
    assert resp.status_code == 400
    assert "SECRET-BYTES" not in resp.text
    _no_leak(_main(resp.text), tmp_path)
    assert EID in caplog.text                                  # the detail goes to the log
