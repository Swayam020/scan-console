"""Map walk 30 Nov (pen, ui-3's build-10 render walk, item a): at 1366 Overview the map's ring ran behind the "drag to turn" hint.
The hint shows only on hover, so foot()'s box of the toolbar did not cover it. Wide (> 1100 px) it now keeps its place in the
toolbar while hidden (visibility, not display), so the toolbar's box covers it and the ring is fitted clear of it. Narrow
layouts keep the hint out (display none, style.css). UI only. (The straight-down Top-down is NEXT 245, after the demo.)"""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
MAP_CSS = (UI / "pages" / "map.css").read_text()


def test_the_maps_hint_keeps_its_box_while_hidden_when_wide():
    assert ".mp .at-pov:not(:hover):not(:focus-within) .at-hint { display: none; }" in MAP_CSS
    assert "@media (min-width: 1101px) { .at.mp .at-pov:not(:hover):not(:focus-within) .at-hint { display: block; visibility: hidden; } }" in MAP_CSS
    assert MAP_CSS.index(".mp .at-pov:not(:hover):not(:focus-within) .at-hint { display: none; }") < MAP_CSS.index("@media (min-width: 1101px) { .at.mp")
    m = (UI / "pages" / "map.js").read_text()
    assert "return [$('.mp-dev'), $('.at-twin'), povBar.pov].filter((e) => !e.hidden)" in m   # foot(): the toolbar's box, hint and all
    assert "@media (max-width: 1100px)" in (UI / "dash" / "atlas" / "style.css").read_text()   # the narrow layout the wide rule leaves alone
