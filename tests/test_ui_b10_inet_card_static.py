"""Build 10, NEXT 216 (final3 review 76873fc6 NITs 6 + 7, pen 29 Nov). Display only.
6: the map's internet card marks a finished run `in-end ok` (inetcard.js) but no `.in-end.ok` rule existed, so "Finished" fell back
   to plain ink while "Stopped" etc. read in the warning colour. It now reads in --ok, as the reports page's .rp-state.ok does.
7: the device drawer starts under the header (top: var(--top)); it must still reach the screen's foot: bottom: 0 and no fixed
   height (a 100vh height would overflow by --top), a flex column whose body scrolls."""
import re
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


def test_item6_a_finished_run_reads_in_the_ok_colour_on_the_internet_card():
    css = (UI / "pages" / "map.css").read_text()
    js = (UI / "pages" / "inetcard.js").read_text()
    assert "<b class=\"in-end ${s.run.state === 'done' ? 'ok' : 'warn'}\">" in js
    assert ".mp-layer .in-end.ok { color: var(--ok); }" in css
    assert ".mp-layer .in-end.warn { color: var(--d3-high, #FF9A66); }" in css          # unchanged


def test_item7_the_drawer_below_the_header_still_reaches_the_foot():
    css = (UI / "css" / "app.css").read_text()
    base = re.search(r"^\.drawer \{[^}]*\}", css, re.M).group(0)
    assert "bottom: 0;" in base and "display: flex; flex-direction: column;" in base
    # review ec5d0c24 NIT 1: no height or max-height on the panel in any rule that names .drawer or #drawer (grouped selectors too)
    assert not re.search(r"(?:\.drawer|#drawer)(?![\w-])[^{}]*\{[^}]*\b(?:max-)?height:", css)
    assert ".drawer { top: var(--top, 60px); }" in css and "@media (max-width: 860px) { .drawer { top: 0; } }" in css
    assert ".drawer-b { overflow-y: auto;" in css
