"""Build 9 frame C, the map's share (ui-1 + ui-3, 29 Nov): at 1366x768 the map's ground band (horizon to the device card) was about
200 scene px and the nested network ring needs about 260. ui-1's scene.js takes opt.horizon (a host y the horizon sits no higher
than on screen); the map passes the find card's foot + 16. On short desktop screens the device card lists 2 problems, not 3 (the
pen's two-lines-per-row ruling kept; "and N more" counts from 2), with tighter padding, and the twin is shorter."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
MAP = UI / "pages" / "map.js"


def test_the_map_lifts_the_horizon_to_the_find_card():
    js = MAP.read_text()
    assert ("horizon: () => { const c = $('.at-scene').getBoundingClientRect(), f = $('.mp-find').getBoundingClientRect(); return f.bottom - c.top + 16; },") in js


def test_short_screens_list_two_problems_and_count_the_rest_from_two():
    js, css = MAP.read_text(), (MAP.parent / "map.css").read_text()
    assert "const SHORT = matchMedia('(max-height: 860px) and (min-width: 1101px)'), few = () => (SHORT.matches ? 2 : 3);" in js
    assert "rows.slice(0, few()).map(" in js and "${rows.length > few() ? `<p class=\"muted\">and ${fmt(rows.length - few())} more on its device page</p>` : ''}" in js
    assert "slice(0, 3)" not in js and "rows.length - 3" not in js
    assert "SHORT.addEventListener('change', onShort);" in js and "SHORT.removeEventListener('change', onShort);" in js   # redrawn when the window changes
    assert ("@media (max-height: 860px) and (min-width: 1101px) { .mp-dev { padding: 10px 20px; } .mp-dev h2 { font-size: 26px; margin: 2px 0 4px; }"
            " .mp .at-twin-b svg { max-height: 120px; } }") in css
    assert "at-twin { height" not in css                                   # no fixed twin height (it clipped the drawing)
    assert "-webkit-line-clamp: 2; line-clamp: 2;" in css                     # the pen's ruling: two lines per problem, unchanged
