"""NEXT 439 / G10: the report cover states the age of each vulnerability feed.

Made-up data only (documentation addresses 192.0.2.x, example names). Ages are
calendar days from each knowledge-base date to the run's own date in the site's
zone, never "now", so a later re-render of the same run is unchanged. A missing,
unreadable, or future date shows "date unknown".
"""
from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from scanengine.report import build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site
from scanengine.vulnkb.store import FeedMeta, VulnStore
from scanengine.vulns import kb_as_of
from test_report_context import NOW, STAGES, build_ctx, make_site, plant, run_files, SITE


HEADING = "Vulnerability feed age on the scan day"
UNKNOWN = "date unknown"
SAME = "same day as the scan"
FEEDS = ("NVD", "OVAL", "KEV", "EPSS")

# Run date in the default fixtures is 12 Nov 2026 (STARTED). These dates are
# measured against that, not against NOW (13 Nov).
FRESH = {
    "nvd": "2026-11-12",   # same day as the scan
    "oval": "2026-11-11",  # 1 day old
    "kev": "2026-11-10",   # 2 days old
    "epss": "2026-11-05",  # 7 days old — 8 days before NOW
}
FRESH_TEXT = (
    f"{HEADING} NVD: {SAME} OVAL: 1 day old "
    f"KEV: 2 days old EPSS: 7 days old"
)
UNKNOWN_TEXT = (
    f"{HEADING} NVD: {UNKNOWN} OVAL: {UNKNOWN} "
    f"KEV: {UNKNOWN} EPSS: {UNKNOWN}"
)
TZ_STARTED = "2026-11-12T22:00:00+00:00"
TZ_DATES = {name: "2026-11-12" for name in ("nvd", "oval", "kev", "epss")}
KOLKATA_TEXT = (
    f"{HEADING} NVD: 1 day old OVAL: 1 day old "
    f"KEV: 1 day old EPSS: 1 day old"
)
UTC_TEXT = (
    f"{HEADING} NVD: {SAME} OVAL: {SAME} "
    f"KEV: {SAME} EPSS: {SAME}"
)


def _kb(dates):
    line = "Knowledge base as of: " + ", ".join(
        f"{name.upper()} {dates[name]}"
        for name in ("nvd", "oval", "kev", "epss")
        if name in dates and isinstance(dates[name], str)
    )
    return {"knowledge_base": {**dates, "line": line}, "vulns": [], "ruled_out": []}


def _ctx(tmp_path, site, dates=None, *, over=None, stages=None):
    doc = {}
    if dates is not None:
        doc["vulns.json"] = _kb(dates)
        if stages is None:
            stages = dict(STAGES, vulns=StageState(state="done"))
    if over:
        doc.update(over)
        if "vulns.json" in over and stages is None:
            stages = dict(STAGES, vulns=StageState(state="done"))
    return build_ctx(tmp_path, site, over=doc or None, stages=stages)


def _set_started(run_dir: Path, started: str) -> None:
    path = run_dir / "run.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["started"] = started
    path.write_text(json.dumps(raw), encoding="utf-8")


def _cover(page):
    m = re.search(r'<section class="page[^"]*" id="cover">(.*?)</section>', page, re.S)
    assert m, page[:400]
    return m.group(1)


def _plain(html):
    return html.replace("&#39;", "'").replace("&apos;", "'")


def _block_text(page):
    body = _cover(page)
    m = re.search(r'<div class="feed-ages" id="feed-ages">(.*?)</div>', body, re.S)
    assert m, body
    text = re.sub(r"</(?:p|li|h2|ul|div|small|dt|dd)>", " ", m.group(1), flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", _plain(text)).strip()


def _meta(feed: str, day: str | None) -> FeedMeta:
    last = f"{day}T00:00:00.000" if day else None
    retrieved = f"{day or '2026-11-12'}T09:00:00+00:00"
    return FeedMeta(feed, f"https://example.invalid/{feed}", retrieved, last,
                    None, None, "synthetic", "synthetic")


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


def test_cover_states_the_age_of_each_fresh_feed(tmp_path, site):
    """Ages are taken from the run date, not NOW: EPSS on 5 Nov is 7 days before
    the 12 Nov run, not 8 days before NOW (13 Nov)."""
    text = _block_text(render_main(_ctx(tmp_path, site, FRESH)))
    assert text == FRESH_TEXT
    assert "EPSS: 8 days old" not in text
    assert "stale" not in text
    assert "Feed older than" not in text


def test_a_missing_date_shows_date_unknown(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, {"nvd": "2026-11-12"})))
    assert f"NVD: {SAME}" in text
    assert f"OVAL: {UNKNOWN}" in text
    assert f"KEV: {UNKNOWN}" in text
    assert f"EPSS: {UNKNOWN}" in text


def test_an_unreadable_date_shows_date_unknown(tmp_path, site):
    assert _block_text(render_main(_ctx(tmp_path, site, {
        "nvd": "not-a-date",
        "oval": "",
        "kev": None,
        "epss": 20261112,
    }))) == UNKNOWN_TEXT


def test_no_knowledge_base_shows_date_unknown_for_every_feed(tmp_path, site):
    assert _block_text(render_main(_ctx(tmp_path, site))) == UNKNOWN_TEXT


def test_a_feed_dated_after_the_run_shows_date_unknown(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, {
        "nvd": "2026-11-12",
        "oval": "2026-11-12",
        "kev": "2026-11-13",
        "epss": "2030-01-01",
    })))
    assert f"NVD: {SAME}" in text
    assert f"OVAL: {SAME}" in text
    assert f"KEV: {UNKNOWN}" in text
    assert f"EPSS: {UNKNOWN}" in text
    assert "same day as the scan" in text  # only for the on-the-day feeds
    assert "days old" not in text


def test_oval_is_unknown_when_any_release_has_no_date(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, {
        "nvd": "2026-11-12",
        "oval": {"jammy": "2026-11-01", "focal": None},
        "kev": "2026-11-12",
        "epss": "2026-11-12",
    })))
    assert f"OVAL: {UNKNOWN}" in text
    assert "OVAL: 11 days old" not in text


def test_a_later_rerender_does_not_change_the_ages(tmp_path, site):
    later = NOW + timedelta(days=30)
    run_dir = plant(
        tmp_path,
        artefacts=run_files({"vulns.json": _kb(FRESH)}),
        stages=dict(STAGES, vulns=StageState(state="done")),
    )
    first = _block_text(render_main(build_context(run_dir, site, NOW)))
    second = _block_text(render_main(build_context(run_dir, site, later)))
    assert first == second == FRESH_TEXT


def test_oval_age_uses_the_oldest_dated_release(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, {
        "nvd": "2026-11-12",
        "oval": {"jammy": "2026-11-01", "focal": "2026-11-10"},
        "kev": "2026-11-12",
        "epss": "2026-11-12",
    })))
    # 1 Nov is 11 days before the 12 Nov run; the newer 10 Nov release must not hide that.
    assert "OVAL: 11 days old" in text
    assert "OVAL: 2 days old" not in text


def test_ages_use_the_site_timezone(tmp_path):
    """A run started 2026-11-12T22:00:00+00:00 is 13 Nov in Asia/Kolkata and
    still 12 Nov in UTC. KB dates of 2026-11-12 are then one day old in
    Kolkata and the same day as the scan in UTC."""
    kolkata_root = tmp_path / "kolkata"
    utc_root = tmp_path / "utc"
    make_site(kolkata_root, tz="Asia/Kolkata")
    make_site(utc_root, tz="UTC")
    site_k = load_site(SITE, root=kolkata_root)
    site_u = load_site(SITE, root=utc_root)
    stages = dict(STAGES, vulns=StageState(state="done"))
    artefacts = run_files({"vulns.json": _kb(TZ_DATES)})
    run_k = plant(kolkata_root, artefacts=artefacts, stages=stages)
    run_u = plant(utc_root, artefacts=artefacts, stages=stages)
    _set_started(run_k, TZ_STARTED)
    _set_started(run_u, TZ_STARTED)
    assert _block_text(render_main(build_context(run_k, site_k, NOW))) == KOLKATA_TEXT
    assert _block_text(render_main(build_context(run_u, site_u, NOW))) == UTC_TEXT


def test_cover_ages_come_from_kb_as_of_on_a_real_store(tmp_path, site):
    store = VulnStore(tmp_path / "kb.sqlite")
    store.initialize()
    try:
        store.set_meta(_meta("nvd-2026", "2026-11-12"))
        store.set_meta(_meta("oval-jammy-cve", "2026-11-11"))
        store.set_meta(_meta("kev", "2026-11-10"))
        store.set_meta(_meta("epss", "2026-11-05"))
        kb = kb_as_of(store)
    finally:
        store.close()
    page = render_main(_ctx(tmp_path, site, over={"vulns.json": {
        "knowledge_base": kb, "vulns": [], "ruled_out": [],
    }}))
    assert _block_text(page) == FRESH_TEXT


def test_the_four_feeds_appear_in_order(tmp_path, site):
    text = _block_text(render_main(_ctx(tmp_path, site, FRESH)))
    positions = [text.index(f"{name}:") for name in FEEDS]
    assert positions == sorted(positions)


def test_cover_places_the_block_on_page_one(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, FRESH))
    cover = _cover(page)
    assert 'id="feed-ages"' in cover
    assert cover.index('class="kv"') < cover.index('id="feed-ages"')
    assert cover.index('id="feed-ages"') < cover.index('class="stats"')
