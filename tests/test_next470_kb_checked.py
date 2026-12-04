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
from scanengine.vulnkb.store import FEED_CHECKS_SINCE as SINCE, FeedMeta, VulnStore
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
    assert set(stamps) == {*FEED_KEYS, SINCE}
    for stamp in stamps.values():
        parsed = datetime.fromisoformat(stamp)
        assert parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0)
        assert before <= parsed <= after


def test_a_304_still_records_a_fresh_check(tmp_path):
    """The point of 470: the server says unchanged, the feed's own data (and its meta date) stay
    old, but the check is now. This is 446's real path: the fetcher sends the stored validator and
    handles the unchanged answer."""
    # r1 MUST-FIX-1: seeded relative to the real clock the fetcher reads (store.condition(now=<real now>)); a fixed
    # seed date ages past VALIDATOR_MAX_AGE and the 304 is then refused, so the test would go red on a calendar day
    path = seeded_kb(tmp_path, at=datetime.now(timezone.utc) - timedelta(days=1))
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
    assert set(_stamps(path)) == {"kev", SINCE}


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
        assert set(store.feed_checks()) == {SINCE}           # the table's own 'since' row, no kev stamp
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


def test_a_future_or_unmeasurable_check_is_not_stale():
    kb = _cover_kb(FRESH_DATA, {"kev": "2026-12-01T10:00:00+00:00",     # after the run
                                "epss": "2026-11-04T10:00:00+00:00"})   # 8 days old
    feeds = _feeds(kb)
    assert feeds["kev"]["stale"] is False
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


# === r1 (safety r0 234c59a1) =====================================================================
# MUST-FIX-2: each fail-open order at a stamp site has a test that goes red on it (M04, M05, M07, M08,
# M09, M14, M16, M17 of the review's mutation run). MINOR-1: a new feed_checks table carries a 'since'
# row, and a feed with data but no stamp reads as checked at 'since'. MINOR-2: OVAL (and NVD) are
# stamped only when the selection covered every release (name) the KB holds. Nit 1: a feed_checks
# table of another layout reads as no stamps, with one warning. The reader fails closed on a stamp it
# cannot read.

import gzip

from scanengine.report_main import FEED_CHECK_STALE_WARNING
from scanengine.vulnkb import nvd as nvd_mod
from scanengine.vulnkb.http import (EPSS_CURRENT, KEV_LICENSE, NVD_FEED_META, OVAL_CVE_BZ2,
                                    OVAL_LICENSE, OVAL_USN_BZ2)
from scanengine.vulns import CHECK_UNKNOWN
from test_next446_kb_delta import NVD_SAME

OLD = "2026-01-01T00:00:00+00:00"            # a stamp a non-success must leave exactly as it was


@pytest.fixture
def no_rate_limit(monkeypatch):
    monkeypatch.setattr(nvd_mod.NvdRateLimiter, "wait", lambda self: None)


def _preset(path, **stamps):
    store = VulnStore(path)
    store.initialize()
    try:
        for feed, at in stamps.items():
            store.set_feed_check(feed, at)
    finally:
        store.close()


def _meta_of(path, feed):
    store = VulnStore.open_readonly(path)
    try:
        return store.get_meta(feed)
    finally:
        store.close()


def _run(path, tmp, getter, feeds, *, releases=("jammy",), nvd_names=("2024",)):
    return update.update_kb(store_path=path, allow_network=True, feeds=feeds, http_get=getter,
                            ubuntu_releases=tuple(releases), nvd_names=list(nvd_names),
                            nvd_key_path=tmp / "absent-key", work_dir=tmp / "work")


def _recent():
    return datetime.now(timezone.utc) - timedelta(days=1)


# --- MUST-FIX-2: EPSS ----------------------------------------------------------------------------

def test_r1_an_epss_304_stamps_and_writes_no_data(tmp_path):
    """M05: the 304 is a successful check, so it stamps; the meta row stays as it was."""
    path = seeded_kb(tmp_path, at=_recent())
    before = _meta_of(path, "epss")
    r = _run(path, tmp_path, _server({}, [], unchanged={EPSS_CURRENT}), ["epss"])
    assert r.ok, r.notes
    assert _meta_of(path, "epss") == before
    assert "epss" in _stamps(path)


def test_r1_an_epss_stamp_write_failure_rolls_back_the_meta_too(tmp_path, monkeypatch):
    """M08 (one order): the completion meta row and the stamp are one transaction."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    real = VulnStore.set_feed_check

    def boom(self, feed, at):
        if feed == "epss":
            raise sqlite3.OperationalError("disk I/O error")
        return real(self, feed, at)

    monkeypatch.setattr(VulnStore, "set_feed_check", boom)
    r = _run(path, tmp_path, _server(_files(), []), ["epss"])
    assert r.failed == ["epss"]
    assert "epss" not in _stamps(path)
    assert _meta_of(path, "epss") is None


def test_r1_an_epss_meta_write_failure_leaves_no_stamp(tmp_path, monkeypatch):
    """M08 (the other order): a stamp written on its own before the meta row would survive this."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, epss=OLD)
    real = VulnStore.set_meta

    def boom(self, meta):
        if meta.feed == "epss":
            raise sqlite3.OperationalError("disk I/O error")
        return real(self, meta)

    monkeypatch.setattr(VulnStore, "set_meta", boom)
    r = _run(path, tmp_path, _server(_files(), []), ["epss"])
    assert r.failed == ["epss"]
    assert _stamps(path)["epss"] == OLD


def test_r1_a_bad_epss_file_keeps_the_old_stamp(tmp_path):
    """M07: a stamp written before the import would outlive the failed import."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, epss=OLD)
    files = _files()
    files[EPSS_CURRENT] = gzip.compress(b"not,a,header\n1,2,3\n")
    r = _run(path, tmp_path, _server(files, []), ["epss"])
    assert r.failed == ["epss"]
    assert _stamps(path)["epss"] == OLD


# --- MUST-FIX-2: the 304 refusals (KEV and EPSS) -------------------------------------------------

@pytest.mark.parametrize("feed, url", [("kev", KEV_JSON), ("epss", EPSS_CURRENT)])
def test_r1_an_unprompted_304_is_refused_and_keeps_the_old_stamp(tmp_path, feed, url):
    """M04 / M09: no meta row and no validator, so no condition was sent; the 304 is an error and
    must not stamp first."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, **{feed: OLD})
    calls: list = []
    r = _run(path, tmp_path, _server({}, calls, unchanged={url}), [feed])
    assert r.failed == [feed], r.notes
    assert calls == [(url, None)]
    assert _stamps(path)[feed] == OLD


@pytest.mark.parametrize("feed, url", [("kev", KEV_JSON), ("epss", EPSS_CURRENT)])
def test_r1_a_304_on_a_too_old_validator_is_refused_and_keeps_the_old_stamp(tmp_path, feed, url):
    """M04 / M09: an 8-day-old validator sends no condition (446), so a 304 is an error."""
    path = seeded_kb(tmp_path, at=datetime.now(timezone.utc) - timedelta(days=8))
    _preset(path, **{feed: OLD})
    calls: list = []
    r = _run(path, tmp_path, _server({}, calls, unchanged={url}), [feed])
    assert r.failed == [feed], r.notes
    assert calls == [(url, None)]
    assert _stamps(path)[feed] == OLD


# --- MUST-FIX-2: OVAL ----------------------------------------------------------------------------

JAMMY_CVE = OVAL_CVE_BZ2.format(release="jammy")
JAMMY_USN = OVAL_USN_BZ2.format(release="jammy")


def test_r1_oval_all_304_stamps(tmp_path):
    path = seeded_kb(tmp_path, at=_recent())
    r = _run(path, tmp_path, _server({}, [], unchanged={JAMMY_CVE, JAMMY_USN}), ["oval"])
    assert r.ok, r.notes
    assert _stamps(path)["oval"] != OLD and "oval" in _stamps(path)


def test_r1_oval_one_304_then_one_failure_keeps_the_old_stamp(tmp_path):
    """M14: a stamp per unchanged file inside the loop would stamp before the next file fails."""
    path = seeded_kb(tmp_path, at=_recent())
    _preset(path, oval=OLD)
    files = {JAMMY_USN: b"not bz2", OVAL_LICENSE: b"x\n"}
    r = _run(path, tmp_path, _server(files, [], unchanged={JAMMY_CVE}), ["oval"])
    assert r.failed == ["oval"], r.notes
    assert _stamps(path)["oval"] == OLD


# --- MUST-FIX-2: NVD -----------------------------------------------------------------------------

def test_r1_an_nvd_meta_match_stamps(tmp_path, no_rate_limit):
    path = seeded_kb(tmp_path, at=_recent())
    calls: list = []
    r = _run(path, tmp_path, _server({NVD_FEED_META.format(name="2024"): NVD_SAME}, calls), ["nvd"])
    assert r.ok, r.notes
    assert [c[0] for c in calls] == [NVD_FEED_META.format(name="2024")]       # no .gz fetched
    assert "nvd" in _stamps(path)


def test_r1_an_nvd_meta_fetch_failure_keeps_the_old_stamp(tmp_path, no_rate_limit):
    """M16: a stamp written before the loop would survive the first name failing."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, nvd=OLD)
    r = _run(path, tmp_path, _server({}, []), ["nvd"])
    assert r.failed == ["nvd"]
    assert _stamps(path)["nvd"] == OLD


def test_r1_an_nvd_sha_mismatch_twice_keeps_the_old_stamp(tmp_path, no_rate_limit):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, nvd=OLD)
    files = _files()
    files[NVD_FEED_META.format(name="2024")] = (b"lastModifiedDate:2026-12-01T00:00:00-05:00\r\nsha256:"
                                                + b"cd" * 32 + b"\r\n")
    r = _run(path, tmp_path, _server(files, []), ["nvd"])
    assert r.failed == ["nvd"], r.notes
    assert _stamps(path)["nvd"] == OLD


def test_r1_nvd_first_name_imports_second_fails_keeps_the_old_stamp(tmp_path, no_rate_limit):
    """M17 (a stamp per name) and M16: 2024 commits, 2025 fails, so the logical feed failed."""
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _preset(path, nvd=OLD)
    r = _run(path, tmp_path, _server(_files(), []), ["nvd"], nvd_names=("2024", "2025"))
    assert r.failed == ["nvd"]
    assert _meta_of(path, "nvd-2024") is not None          # the first name really committed
    assert _stamps(path)["nvd"] == OLD


# --- MINOR-1: the 'since' row ----------------------------------------------------------------------

def test_r1_a_new_table_records_since_in_utc(tmp_path):
    before = datetime.now(timezone.utc)
    _preset(tmp_path / "kb.sqlite")
    after = datetime.now(timezone.utc)
    since = datetime.fromisoformat(_stamps(tmp_path / "kb.sqlite")[SINCE])
    assert since.utcoffset() == timedelta(0) and before <= since <= after


def test_r1_update_kb_on_a_pre_470_kb_records_since(tmp_path):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    _pre_470_kb(path)
    before = datetime.now(timezone.utc)

    def down(url, **kw):
        raise RuntimeError("publisher down")

    r = _run(path, tmp_path, down, ["kev"])
    assert r.failed == ["kev"]
    stamps = _stamps(path)
    assert set(stamps) == {SINCE} and datetime.fromisoformat(stamps[SINCE]) >= before


def test_r1_a_second_initialize_keeps_since(tmp_path):
    path = tmp_path / "kb.sqlite"
    _preset(path)
    first = _stamps(path)[SINCE]
    _preset(path)
    assert _stamps(path)[SINCE] == first


def test_r1_the_table_and_its_since_row_are_one_transaction(tmp_path, monkeypatch):
    """A table without its 'since' row is never left behind: the insert failing undoes the CREATE."""
    path = tmp_path / "kb.sqlite"
    _pre_470_kb(path)
    store = VulnStore(path)
    real_connect = VulnStore._connect

    class Boom:
        def __init__(self, conn):
            self._c = conn

        def execute(self, sql, *a):
            if "INSERT INTO feed_checks" in sql:
                raise sqlite3.OperationalError("disk full")
            return self._c.execute(sql, *a)

        def __getattr__(self, name):
            return getattr(self._c, name)

    monkeypatch.setattr(VulnStore, "_connect", lambda self: Boom(real_connect(self)))
    monkeypatch.setattr(VulnStore, "_db", property(lambda self: Boom(self._conn)))
    with pytest.raises(sqlite3.OperationalError):
        store.initialize()
    monkeypatch.undo()
    store.close()
    store = VulnStore.open_readonly(path)
    try:
        assert "feed_checks" not in store.table_names()
        assert store.feed_checks() is None
    finally:
        store.close()


@pytest.mark.parametrize("feed", ["since", "nvd-2024", "oval-jammy-cve", "KEV", "", "cves"])
def test_r1_set_feed_check_refuses_a_name_off_the_four_feeds(tmp_path, feed):
    store = VulnStore(tmp_path / "kb.sqlite")
    store.initialize()
    try:
        since = store.feed_checks()[SINCE]
        with pytest.raises(ValueError):
            store.set_feed_check(feed, "2026-11-12T10:00:00+00:00")
        assert store.feed_checks() == {SINCE: since}
    finally:
        store.close()


def _store_with(path, metas=(), stamps=None):
    store = VulnStore(path)
    store.initialize()
    try:
        for feed, day in metas:
            store.set_meta(FeedMeta(feed, "https://example.invalid/x", f"{day}T09:00:00+00:00",
                                    f"{day}T00:00:00.000", None, None, "synthetic", "synthetic"))
        for feed, at in (stamps or {}).items():
            store.set_feed_check(feed, at)
        return kb_as_of(store)
    finally:
        store.close()


def _set_since(path, at):
    con = sqlite3.connect(path)
    con.execute("UPDATE feed_checks SET checked_at = ? WHERE feed = ?", (at, SINCE))
    con.commit()
    con.close()


def test_r1_a_feed_with_data_but_no_stamp_reads_as_checked_at_since(tmp_path):
    path = tmp_path / "kb.sqlite"
    _store_with(path)
    _set_since(path, "2026-09-01T08:00:00+00:00")
    store = VulnStore(path)
    store.initialize()
    try:
        store.set_meta(FeedMeta("oval-jammy-cve", "https://example.invalid/o", "2026-09-01T09:00:00+00:00",
                                "2026-09-01T00:00:00.000", None, None, "synthetic", "synthetic"))
        store.set_feed_check("kev", "2026-11-12T01:00:00+00:00")
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"] == {"nvd": None,                             # no data, no stamp: no claim
                             "oval": "2026-09-01T08:00:00+00:00",     # data, no stamp: since
                             "kev": "2026-11-12T01:00:00+00:00",      # its own stamp
                             "epss": None}


def test_r1_p14_a_never_stamped_feed_in_a_stamping_kb_goes_stale(tmp_path):
    """The review's P14: nvd/kev/epss fresh, OVAL never stamped since stamps began 72 days ago."""
    path = tmp_path / "kb.sqlite"
    _store_with(path)
    _set_since(path, "2026-09-01T08:00:00+00:00")
    fresh = "2026-11-12T01:00:00+00:00"
    kb = _store_with(path, metas=(("nvd-2026", "2026-11-12"), ("oval-jammy-cve", "2026-09-01"),
                                  ("kev", "2026-11-11"), ("epss", "2026-11-12")),
                     stamps={"nvd": fresh, "kev": fresh, "epss": fresh})
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["oval"]["stale"] is True and feeds["oval"]["words"] == "72 days old, stale"
    assert not any(feeds[k]["stale"] for k in ("nvd", "kev", "epss"))
    assert block["warning"] == FEED_CHECK_STALE_WARNING


def test_r1_a_table_without_its_since_row_fails_closed(tmp_path):
    """Only a tampered store (or one from 234c59a1) has no 'since' row: an unstamped feed that holds
    data then reads as checked at an unknown time, and the cover calls it stale."""
    path = tmp_path / "kb.sqlite"
    _store_with(path)
    con = sqlite3.connect(path)
    con.execute("DELETE FROM feed_checks WHERE feed = ?", (SINCE,))
    con.commit()
    con.close()
    kb = _store_with(path, metas=(("kev", "2026-11-11"),))
    assert kb["checked"]["kev"] == CHECK_UNKNOWN and kb["checked"]["nvd"] is None
    feeds = _feeds(kb)
    assert feeds["kev"]["stale"] is True and feeds["nvd"]["stale"] is False


def test_r1_a_pre_470_kb_still_makes_no_claim(tmp_path, capsys):
    """The old-KB ruling stands: no table at all, whatever data the KB holds, is never stale, and it is
    not the foreign-layout case: no warning."""
    path = tmp_path / "kb.sqlite"
    _store_with(path, metas=(("kev", "2026-09-01"), ("oval-jammy-cve", "2026-09-01")))
    con = sqlite3.connect(path)
    con.execute("DROP TABLE feed_checks")
    con.commit()
    con.close()
    store = VulnStore.open_unchanging(path)
    try:
        assert store.feed_checks() is None
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"] == {key: None for key in FEED_KEYS}
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    assert block["warning"] is None and not any(f["stale"] for f in block["feeds"])
    assert "feed_checks" not in capsys.readouterr().err


# --- MINOR-2: OVAL (and NVD) stamp only when the selection covers the KB ---------------------------

def test_r1_p15_an_oval_release_subset_leaves_the_oval_stamp_untouched(tmp_path):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    r = _run(path, tmp_path, _server(_files(releases=("jammy", "noble")), []), ["oval"],
             releases=("jammy", "noble"))
    assert r.ok, r.notes
    _preset(path, oval=OLD)
    jammy_before = _meta_of(path, "oval-jammy-cve").retrieved_at
    r = _run(path, tmp_path / "2", _server(_files(releases=("noble",)), []), ["oval"], releases=("noble",))
    assert r.ok, r.notes                                      # noble itself refreshed fine
    assert _meta_of(path, "oval-jammy-cve").retrieved_at == jammy_before
    assert _stamps(path)["oval"] == OLD                       # jammy was not checked: no OVAL stamp


def test_r1_an_oval_selection_covering_every_release_stamps(tmp_path):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    r = _run(path, tmp_path, _server(_files(releases=("jammy",)), []), ["oval"], releases=("jammy",))
    assert r.ok, r.notes
    _preset(path, oval=OLD)
    r = _run(path, tmp_path / "2", _server(_files(releases=("jammy", "noble")), []), ["oval"],
             releases=("jammy", "noble"))
    assert r.ok, r.notes
    assert _stamps(path)["oval"] != OLD


def test_r1_an_oval_meta_row_of_an_unknown_shape_stamps_nothing(tmp_path):
    """Fail closed: a KB OVAL row this code cannot read a release from is never 'covered'."""
    path = seeded_kb(tmp_path, at=_recent())
    _preset(path, oval=OLD)
    store = VulnStore(path)
    store.initialize()
    try:
        store.set_meta(FeedMeta("oval-jammy-pkg", "https://example.invalid/o", _recent().isoformat(),
                                "2026-11-12T00:00:00.000", None, None, "synthetic", "synthetic"))
    finally:
        store.close()
    r = _run(path, tmp_path, _server({}, [], unchanged={JAMMY_CVE, JAMMY_USN}), ["oval"])
    assert r.ok, r.notes
    assert _stamps(path)["oval"] == OLD


def test_r1_an_nvd_name_subset_leaves_the_nvd_stamp_untouched(tmp_path, no_rate_limit):
    """The same rule for NVD (programmatic nvd_names only): a KB name not refreshed means no stamp."""
    path = seeded_kb(tmp_path, at=_recent())
    store = VulnStore(path)
    store.initialize()
    try:
        store.set_meta(FeedMeta("nvd-2023", "https://example.invalid/n", _recent().isoformat(),
                                "2026-11-12T00:00:00.000", None, None, "synthetic", "synthetic"))
        store.set_feed_check("nvd", OLD)
    finally:
        store.close()
    r = _run(path, tmp_path, _server({NVD_FEED_META.format(name="2024"): NVD_SAME}, []), ["nvd"])
    assert r.ok, r.notes
    assert _stamps(path)["nvd"] == OLD


# --- nit 1: a foreign feed_checks layout ------------------------------------------------------------

def _foreign_table(path):
    con = sqlite3.connect(path)
    con.execute("DROP TABLE feed_checks")
    con.execute("CREATE TABLE feed_checks (x TEXT)")
    con.execute("INSERT INTO feed_checks VALUES ('2026-01-01')")
    con.commit()
    con.close()


def test_r1_p18_a_foreign_feed_checks_layout_reads_as_no_stamps_with_one_warning(tmp_path, capsys):
    path = tmp_path / "kb.sqlite"
    _store_with(path, metas=(("kev", "2026-11-11"),))
    _foreign_table(path)
    store = VulnStore.open_readonly(path)
    try:
        assert store.feed_checks() is None
        assert capsys.readouterr().err.count("feed_checks") == 1
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"] == {key: None for key in FEED_KEYS}
    assert kb["kev"] == "2026-11-11"


def test_r1_p18_the_vulns_step_and_its_cve_section_survive_a_foreign_layout(tmp_path):
    from helpers import make_scope
    from scanengine import inventory, vulns
    from vuln_fixture import EXPECTED, build_store, plant_run
    run = plant_run(tmp_path / "run")
    kb_path = build_store(tmp_path / "kb.sqlite")
    _foreign_table(kb_path)
    res = vulns.run_vulns(run, inventory.build(run, {}, make_scope(["192.0.2.0/24"])), kb_path)
    assert res.state == "done", res
    data = json.loads((run / "vulns.json").read_text())
    assert [(r["device"], r["port"], r["cve"], r["confidence"], r["status"])
            for r in data["vulns"]] == EXPECTED
    assert data["knowledge_base"]["checked"] == {key: None for key in FEED_KEYS}


# --- the reader fails closed on a stamp it cannot read ------------------------------------------------

@pytest.mark.parametrize("stamp", ["not-a-date", 1730000000, "", "unknown", ["2026-11-11"]])
def test_r1_an_unreadable_stamp_is_stale(stamp):
    kb = _cover_kb(FRESH_DATA, {"nvd": stamp})
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    feeds = {f["key"]: f for f in block["feeds"]}
    assert feeds["nvd"]["stale"] is True and feeds["nvd"]["words"].endswith(", stale")
    assert block["warning"] == FEED_CHECK_STALE_WARNING


@pytest.mark.parametrize("checked", [[], "x", 7])
def test_r1_an_unreadable_checked_value_marks_every_feed_stale(checked):
    kb = dict(_cover_kb(FRESH_DATA), checked=checked)
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    assert all(f["stale"] for f in block["feeds"])
    assert block["warning"] == FEED_CHECK_STALE_WARNING


def test_r1_a_vulns_json_without_checked_makes_no_claim():
    kb = _cover_kb({"nvd": "2026-01-01", "kev": "2026-01-01"})
    del kb["checked"]
    block = feed_ages_of(kb, STARTED, _site("Asia/Kolkata"))
    assert block["warning"] is None and not any(f["stale"] for f in block["feeds"])


def test_r1_data_rows_without_a_meta_row_count_as_data(tmp_path):
    """A failed first EPSS import can leave committed rows and no meta row: still data, so 'since'."""
    from scanengine.vulnkb.store import EpssRecord
    path = tmp_path / "kb.sqlite"
    _store_with(path)
    _set_since(path, "2026-09-01T08:00:00+00:00")
    store = VulnStore(path)
    store.initialize()
    try:
        store.upsert_epss(EpssRecord("CVE-0000-0001", 0.5, 0.9, "v-synthetic", "2026-09-01"))
        assert store.get_meta("epss") is None
        kb = kb_as_of(store)
    finally:
        store.close()
    assert kb["checked"]["epss"] == "2026-09-01T08:00:00+00:00"
    assert kb["checked"]["kev"] is None
    assert _feeds(kb)["epss"]["stale"] is True


@pytest.mark.parametrize("feed", ["since", "meta", "cves", "nvd-2024", ""])
def test_r1_feed_has_rows_refuses_a_name_off_the_four_feeds(tmp_path, feed):
    store = VulnStore(tmp_path / "kb.sqlite")
    store.initialize()
    try:
        with pytest.raises(ValueError):
            store.feed_has_rows(feed)
    finally:
        store.close()


def test_r1_feed_has_rows_reads_a_missing_table_as_no_data(tmp_path):
    path = tmp_path / "kb.sqlite"
    _store_with(path)
    con = sqlite3.connect(path)
    con.execute("DROP TABLE epss")
    con.commit()
    con.close()
    store = VulnStore.open_readonly(path)
    try:
        assert store.feed_has_rows("epss") is False
        assert kb_as_of(store)["checked"]["epss"] is None
    finally:
        store.close()
