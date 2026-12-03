"""NEXT 470 (G10-R1-3D): the KB records, per feed, when its refresh last SUCCEEDED — a 304 included,
a failure never — and the report cover says "stale" only when that CHECK is older than seven days,
never because a feed's own data date is old.

Made-up data only: the m5b synthetic fixtures and temp stores, never the real KB, never a socket
(update-kb is driven through its injected http_get). Pen ruling (1) is pinned by the rollback test:
the stamp shares the feed's own transaction, so a rollback leaves neither the data nor the stamp.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from scanengine.report import render_main
from scanengine.report_main import feed_ages_of
from scanengine.run import StageState
from scanengine.site import load_site
from scanengine.vulnkb import update
from scanengine.vulnkb.http import KEV_JSON
from scanengine.vulnkb.store import FeedMeta, VulnStore
from scanengine.vulns import kb_as_of, load_kb_as_of
from test_next446_kb_delta import _kb as seeded_kb, _kev_files, _server
from test_report_context import SITE, STAGES, build_ctx, make_site
from test_vulnkb_update import _files

WARNING = ("Knowledge base not checked for over 7 days: newer vulnerabilities may be "
           "missing from this report.")
STARTED = "2026-11-12T10:00:00+00:00"
FEED_KEYS = ("nvd", "oval", "kev", "epss")
FRESH_DATA = {"nvd": "2026-11-12", "oval": {"jammy-cve": "2026-11-12"},
              "kev": "2026-10-01", "epss": "2026-11-12"}


# --- update-kb writes the stamp ------------------------------------------------------------------

def _update(tmp_path, *, feeds=None, files=None, unchanged=(), releases=("jammy",), getter=None):
    calls: list = []
    path = tmp_path / "kb" / "vulnkb.sqlite"
    http_get = getter or _server(files if files is not None else _files(releases=tuple(releases)),
                                 calls, unchanged=unchanged)
    r = update.update_kb(store_path=path, allow_network=True, feeds=feeds, http_get=http_get,
                         ubuntu_releases=tuple(releases), nvd_names=["2024"],
                         nvd_key_path=tmp_path / "absent-key", work_dir=tmp_path / "work")
    return path, r, calls


def _stamps(path):
    store = VulnStore.open_readonly(path)
    try:
        return store.feed_checks()
    finally:
        store.close()


def test_a_successful_refresh_stamps_every_selected_feed_in_utc(tmp_path):
    before = datetime.now(timezone.utc)
    path, r, _ = _update(tmp_path)
    after = datetime.now(timezone.utc)
    assert r.ok, r.notes
    stamps = _stamps(path)
    assert set(stamps) == set(FEED_KEYS)
    for stamp in stamps.values():
        parsed = datetime.fromisoformat(stamp)
        assert parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0)
        assert before <= parsed <= after


def test_a_304_still_records_a_fresh_check(tmp_path):
    """The point of 470: the server says unchanged, the feed's own data (and its meta date) stay
    old, but the check is now. This is 446's real path: the fetcher sends the stored validator and
    handles the unchanged answer."""
    path = seeded_kb(tmp_path)
    store = VulnStore.open_readonly(path)
    try:
        meta_before = store.get_meta("kev")
    finally:
        store.close()
    before = datetime.now(timezone.utc)
    calls: list = []
    r = update.update_kb(store_path=path, allow_network=True, feeds=["kev"],
                         http_get=_server(_kev_files(), calls, unchanged={KEV_JSON}),
                         work_dir=tmp_path / "work")
    after = datetime.now(timezone.utc)
    assert r.ok and "kev: unchanged" in r.notes, r.notes
    assert calls[0][0] == KEV_JSON and calls[0][1] is not None       # a condition was sent
    store = VulnStore.open_readonly(path)
    try:
        assert store.get_meta("kev") == meta_before                    # 304: nothing of the data written
        stamp = store.feed_checks()["kev"]
    finally:
        store.close()
    assert before <= datetime.fromisoformat(stamp) <= after


def test_a_failed_refresh_keeps_the_old_stamp(tmp_path):
    path, r1, _ = _update(tmp_path, feeds=["kev"])
    assert r1.ok, r1.notes
    stamp = _stamps(path)["kev"]

    def down(url, **kw):
        raise RuntimeError("publisher down")

    r2 = update.update_kb(store_path=path, allow_network=True, feeds=["kev"], http_get=down,
                          work_dir=tmp_path / "work2")
    assert r2.failed == ["kev"] and not r2.ok
    assert _stamps(path)["kev"] == stamp                    # a failure never refreshes the stamp


def test_a_feed_never_successfully_refreshed_has_no_stamp(tmp_path):
    def down(url, **kw):
        raise RuntimeError("publisher down")

    path, r, _ = _update(tmp_path, feeds=["kev"], getter=down)
    assert r.failed == ["kev"]
    assert "kev" not in _stamps(path)


def test_a_partial_oval_refresh_records_no_oval_stamp(tmp_path):
    """Release jammy imports and commits, then noble fails: the feed as a whole failed, so no
    oval stamp — a partial write never counts as a successful check."""
    calls: list = []
    path = tmp_path / "kb" / "vulnkb.sqlite"
    r = update.update_kb(store_path=path, allow_network=True, feeds=["oval"],
                         http_get=_server(_files(releases=("jammy",)), calls),
                         ubuntu_releases=("jammy", "noble"), work_dir=tmp_path / "work")
    assert r.failed == ["oval"]
    assert "oval" not in _stamps(path)
    store = VulnStore.open_readonly(path)
    try:
        assert store.get_meta("oval-jammy-cve") is not None    # the partial write really happened
    finally:
        store.close()


def test_only_the_selected_feeds_are_stamped(tmp_path):
    path, r, _ = _update(tmp_path, feeds=["kev"])
    assert r.ok, r.notes
    assert set(_stamps(path)) == {"kev"}


def test_an_empty_release_list_checks_nothing_and_stamps_nothing(tmp_path):
    """The CLI cannot send an empty list (parse_releases rejects it); a programmatic caller that does
    must not read as "OVAL was checked"."""
    path, r, calls = _update(tmp_path, feeds=["oval"], releases=())
    assert r.ok, r.notes                    # nothing failed: nothing was selected
    assert calls == []                      # and nothing was fetched
    assert "oval" not in _stamps(path)


def test_a_rollback_leaves_neither_the_feed_data_nor_its_stamp(tmp_path, monkeypatch):
    """Pen ruling (1): the stamp is written inside the feed's own transaction (KEV: one batch with
    the rows and the meta), so the rollback that undoes failed data also undoes the stamp."""
    def fail_commit(self):
        raise RuntimeError("disk full")

    monkeypatch.setattr(VulnStore, "commit_batch", fail_commit)
    path, r, _ = _update(tmp_path, feeds=["kev"])
    assert r.failed == ["kev"]
    store = VulnStore.open_readonly(path)
    try:
        assert store.feed_checks() == {}
        assert store.get_meta("kev") is None
        assert not store.is_kev("CVE-0000-3001")
    finally:
        store.close()


# --- an old KB keeps working --------------------------------------------------------------------

def _pre_470_kb(path: Path) -> None:
    """A store written before 470: the same schema with the new table dropped."""
    store = VulnStore(path)
    store.initialize()
    store.close()
    con = sqlite3.connect(path)
    con.execute("DROP TABLE feed_checks")
    con.commit()
    con.close()


def test_a_pre_470_kb_reads_as_no_stamps_and_never_raises(tmp_path):
    path = tmp_path / "kb.sqlite"
    _pre_470_kb(path)
    store = VulnStore.open_readonly(path)
    try:
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"] == {key: None for key in FEED_KEYS}
    assert "checked" not in kb["line"]


def test_update_kb_adds_the_table_to_a_pre_470_kb_and_stamps(tmp_path):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _pre_470_kb(path)
    before = datetime.now(timezone.utc)
    r = update.update_kb(store_path=path, allow_network=True, feeds=["kev"],
                         http_get=_server(_kev_files(), []), work_dir=tmp_path / "work")
    after = datetime.now(timezone.utc)
    assert r.ok, r.notes
    assert before <= datetime.fromisoformat(_stamps(path)["kev"]) <= after


def test_a_bundle_without_the_table_still_imports(tmp_path):
    old = tmp_path / "old.sqlite"
    _pre_470_kb(old)
    bundle = tmp_path / "bundle"
    update.export_kb(old, bundle)
    dest = tmp_path / "dest" / "vulnkb.sqlite"
    update.import_kb(bundle, dest)
    store = VulnStore.open_readonly(dest)
    try:
        assert kb_as_of(store)["checked"] == {key: None for key in FEED_KEYS}
    finally:
        store.close()


def test_kb_as_of_exposes_the_stamps_and_keeps_the_line(tmp_path):
    store = VulnStore(tmp_path / "kb.sqlite")
    store.initialize()
    try:
        store.set_meta(FeedMeta("kev", "https://example.invalid/kev",
                                "2026-11-10T09:00:00+00:00", "2026-11-10T00:00:00.000",
                                None, None, "synthetic", "synthetic"))
        store.set_feed_check("kev", "2026-11-11T10:00:00+00:00")
        store.set_feed_check("nvd", "2026-11-12T10:00:00+00:00")
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"] == {"nvd": "2026-11-12T10:00:00+00:00", "oval": None,
                             "kev": "2026-11-11T10:00:00+00:00", "epss": None}
    assert kb["line"] == ("Knowledge base as of: NVD not loaded, OVAL not loaded, "
                          "KEV 2026-11-10, EPSS not loaded")


# --- the cover says "stale" on the check, never on the data date --------------------------------

def _site(tz):
    return SimpleNamespace(tz=lambda: ZoneInfo(tz))


def _cover_kb(dates=None, checked=None):
    kb = {"nvd": None, "oval": {}, "kev": None, "epss": None,
          "line": "Knowledge base as of: ..."}
    kb.update(dates or {})
    kb["checked"] = {key: None for key in FEED_KEYS}
    kb["checked"].update(checked or {})
    return kb


def _feeds(kb, started=STARTED, tz="Asia/Kolkata"):
    return {f["key"]: f for f in feed_ages_of(kb, started, _site(tz))["feeds"]}


def test_an_old_check_marks_the_feed_stale_and_an_old_data_date_never_does():
    """One test, both halves (the pen's ruling on test k): a check 8 days before the scan day is
    stale beside a same-day data date, while a 42-day-old data date under a fresh check is not."""
    kb = _cover_kb(FRESH_DATA, {"nvd": "2026-11-04T10:00:00+00:00",     # 8 days before 12 Nov
                                "kev": "2026-11-11T10:00:00+00:00"})    # fresh check, old data
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["nvd"]["stale"] is True
    assert feeds["nvd"]["words"] == "same day as the scan, stale"
    assert feeds["kev"]["stale"] is False
    assert feeds["kev"]["words"] == "42 days old"
    assert "stale" not in feeds["kev"]["words"]
    assert block["warning"] == WARNING


def test_a_check_exactly_seven_days_before_the_scan_is_not_stale():
    block = feed_ages_of(_cover_kb(FRESH_DATA, {"nvd": "2026-11-05T10:00:00+00:00"}),
                         STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["nvd"]["stale"] is False
    assert feeds["nvd"]["words"] == "same day as the scan"
    assert block["warning"] is None


def test_no_stamps_with_old_data_dates_are_never_stale():
    """G10-R1-3D's regression pin: an old KB (no stamps) says nothing stale, whatever its data
    dates are — the old wrong-signal version would have warned here on every feed."""
    kb = _cover_kb({"nvd": "2026-09-01", "oval": {"jammy-cve": "2026-09-01"},
                    "kev": "2026-09-01", "epss": "2026-09-01"})
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    assert all(not f["stale"] for f in block["feeds"])
    assert block["warning"] is None
    assert "stale" not in " ".join(f["words"] for f in block["feeds"])


def test_a_fresh_check_with_an_old_data_date_is_not_stale():
    feeds = _feeds(_cover_kb({"kev": "2026-10-01"}, {"kev": "2026-11-11T10:00:00+00:00"}))
    assert feeds["kev"]["stale"] is False and feeds["kev"]["words"] == "42 days old"


def test_an_old_check_with_a_fresh_data_date_is_stale():
    block = feed_ages_of(_cover_kb({"nvd": "2026-11-12"},
                                   {"nvd": "2026-11-04T10:00:00+00:00"}),
                         STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["nvd"]["stale"] is True
    assert feeds["nvd"]["words"] == "same day as the scan, stale"


def test_the_check_age_is_measured_in_the_site_zone():
    """The 439 rule applied to the check: 4 Nov 20:00 UTC is 5 Nov in Kolkata, so it is 8 days old
    in UTC but 7 (not stale) in the site's own zone."""
    kb = _cover_kb(FRESH_DATA, {"nvd": "2026-11-04T20:00:00+00:00"})
    assert _feeds(kb, tz="UTC")["nvd"]["stale"] is True
    assert _feeds(kb, tz="Asia/Kolkata")["nvd"]["stale"] is False


def test_an_unreadable_future_or_unmeasurable_check_is_not_stale():
    kb = _cover_kb(FRESH_DATA, {"nvd": "not-a-date",
                                "kev": "2026-12-01T10:00:00+00:00",     # after the run
                                "epss": "2026-11-04T10:00:00+00:00"})   # 8 days old
    feeds = _feeds(kb)
    assert feeds["nvd"]["stale"] is False and feeds["kev"]["stale"] is False
    assert feeds["epss"]["stale"] is True
    block = feed_ages_of(kb, None, _site("Asia/Kolkata"))
    assert all(not f["stale"] for f in block["feeds"]) and block["warning"] is None


# --- the rendered cover -------------------------------------------------------------------------

@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


def _render(tmp_path, site, kb):
    doc = {"vulns.json": {"knowledge_base": kb, "vulns": [], "ruled_out": []}}
    stages = dict(STAGES, vulns=StageState(state="done"))
    return render_main(build_ctx(tmp_path, site, over=doc, stages=stages))


def _feed_block(page):
    m = re.search(r'<div class="feed-ages" id="feed-ages">(.*?)</div>', page, re.S)
    assert m, page[:400]
    return m.group(1)


def test_the_warning_renders_once_inside_the_feed_block(tmp_path, site):
    kb = _cover_kb(FRESH_DATA, {"nvd": "2026-11-04T10:00:00+00:00",
                                "kev": "2026-11-04T10:00:00+00:00",
                                "epss": "2026-11-04T10:00:00+00:00"})
    page = _render(tmp_path, site, kb)
    assert page.count(WARNING) == 1                 # one line, however many feeds are stale
    block = _feed_block(page)
    assert WARNING in block
    assert "NVD: same day as the scan, stale" in re.sub(r"<[^>]+>", "", block)


def test_no_warning_when_nothing_is_stale(tmp_path, site):
    page = _render(tmp_path, site, _cover_kb(FRESH_DATA, {"nvd": "2026-11-11T10:00:00+00:00"}))
    assert WARNING not in page
    assert "stale" not in _feed_block(page)


# --- end to end: store -> kb_as_of -> vulns.json -> cover ---------------------------------------

def test_a_real_store_feeds_the_cover_end_to_end(tmp_path):
    store = VulnStore(tmp_path / "kb.sqlite")
    store.initialize()
    try:
        store.set_meta(FeedMeta("nvd-2026", "https://example.invalid/nvd",
                                "2026-11-12T09:00:00+00:00", "2026-11-12T00:00:00.000",
                                None, None, "synthetic", "synthetic"))
        store.set_feed_check("nvd", "2026-11-04T10:00:00+00:00")
        store.set_feed_check("oval", "2026-11-11T10:00:00+00:00")
        kb = kb_as_of(store)
    finally:
        store.close()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "vulns.json").write_text(json.dumps(
        {"knowledge_base": kb, "vulns": [], "ruled_out": []}), encoding="utf-8")
    loaded = load_kb_as_of(run_dir)
    assert loaded == kb and loaded["checked"]["nvd"] == "2026-11-04T10:00:00+00:00"
    block = feed_ages_of(loaded, STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["nvd"]["stale"] is True and feeds["oval"]["stale"] is False
    assert block["warning"] == WARNING
