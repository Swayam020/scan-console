"""NEXT 439 / G10: the report cover states the age of each vulnerability feed.

Made-up data only (documentation addresses 192.0.2.x, example names). Ages are
calendar days from each knowledge-base date to the run's own date, never "now",
so a later re-render of the same run is unchanged. A feed older than 7 days is
marked stale and carries the warning line; a missing or unreadable date shows
"date unknown".
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from scanengine.report import build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site
from test_report_context import NOW, STAGES, build_ctx, make_site, plant, run_files, SITE


HEADING = "Vulnerability feeds"
UNKNOWN = "date unknown"
STALE_MARK = "stale"
WARNING = (
    "Feed older than 7 days: newer vulnerabilities may be missing from this report."
)
FEEDS = ("NVD", "OVAL", "KEV", "EPSS")

# Run date in the fixtures is 12 Nov 2026 (STARTED). These dates are measured
# against that, not against NOW (13 Nov).
FRESH = {
    "nvd": "2026-11-12",   # same day as the run
    "oval": "2026-11-11",  # 1 day old
    "kev": "2026-11-10",   # 2 days old
    "epss": "2026-11-05",  # 7 days old — not older than 7, so not stale
}
STALE_KB = {
    "nvd": "2026-11-04",   # 8 days old — stale
    "oval": "2026-11-11",
    "kev": "2026-11-10",
    "epss": "2026-11-05",
}
FRESH_TEXT = (
    f"{HEADING} NVD: same day OVAL: 1 day old "
    f"KEV: 2 days old EPSS: 7 days old"
)
STALE_TEXT = (
    f"{HEADING} NVD: 8 days old, stale OVAL: 1 day old "
    f"KEV: 2 days old EPSS: 7 days old {WARNING}"
)
UNKNOWN_TEXT = (
    f"{HEADING} NVD: {UNKNOWN} OVAL: {UNKNOWN} "
    f"KEV: {UNKNOWN} EPSS: {UNKNOWN}"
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
    return build_ctx(tmp_path, site, over=doc or None, stages=stages)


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


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


def test_cover_states_the_age_of_each_fresh_feed(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, FRESH))
    assert 'id="feed-ages"' in _cover(page)
    assert _block_text(page) == FRESH_TEXT
    assert STALE_MARK not in _block_text(page)
    assert WARNING not in _block_text(page)


def test_a_feed_older_than_seven_days_is_stale_and_carries_the_warning(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, STALE_KB))
    text = _block_text(page)
    assert text == STALE_TEXT
    assert "NVD: 8 days old, stale" in text
    assert WARNING in text
    assert "OVAL: 1 day old," not in text  # only the stale feed is marked


def test_a_feed_exactly_seven_days_old_is_not_stale(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, FRESH))
    text = _block_text(page)
    assert "EPSS: 7 days old" in text
    assert "EPSS: 7 days old, stale" not in text
    assert WARNING not in text


def test_a_missing_date_shows_date_unknown(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, {"nvd": "2026-11-12"}))
    text = _block_text(page)
    assert "NVD: same day" in text
    assert f"OVAL: {UNKNOWN}" in text
    assert f"KEV: {UNKNOWN}" in text
    assert f"EPSS: {UNKNOWN}" in text
    assert WARNING not in text


def test_an_unreadable_date_shows_date_unknown(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, {
        "nvd": "not-a-date",
        "oval": "",
        "kev": None,
        "epss": 20261112,
    }))
    assert _block_text(page) == UNKNOWN_TEXT
    assert WARNING not in _block_text(page)


def test_no_knowledge_base_shows_date_unknown_for_every_feed(tmp_path, site):
    page = render_main(_ctx(tmp_path, site))
    assert _block_text(page) == UNKNOWN_TEXT
    assert WARNING not in _block_text(page)


def test_ages_are_measured_against_the_run_date_not_now(tmp_path, site):
    """NVD 5 Nov is 7 days before the 12 Nov run, not 8 days before NOW (13 Nov)."""
    page = render_main(_ctx(tmp_path, site, FRESH))
    text = _block_text(page)
    assert "EPSS: 7 days old" in text
    assert "EPSS: 8 days old" not in text
    assert WARNING not in text


def test_a_later_rerender_does_not_change_the_ages(tmp_path, site):
    later = NOW + timedelta(days=30)
    run_dir = plant(
        tmp_path,
        artefacts=run_files({"vulns.json": _kb(STALE_KB)}),
        stages=dict(STAGES, vulns=StageState(state="done")),
    )
    first = _block_text(render_main(build_context(run_dir, site, NOW)))
    second = _block_text(render_main(build_context(run_dir, site, later)))
    assert first == second == STALE_TEXT


def test_oval_age_uses_the_oldest_dated_release(tmp_path, site):
    page = render_main(_ctx(tmp_path, site, {
        "nvd": "2026-11-12",
        "oval": {"jammy": "2026-11-01", "focal": "2026-11-10"},
        "kev": "2026-11-12",
        "epss": "2026-11-12",
    }))
    text = _block_text(page)
    # 1 Nov is 11 days before the 12 Nov run, so OVAL is stale; the newer
    # 10 Nov release must not hide that.
    assert "OVAL: 11 days old, stale" in text
    assert WARNING in text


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
