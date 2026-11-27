"""T10: the Network map (design 3, Atlas, frame 3-network-map.png), read as text.

The map is pages/map.js on the landscape that Live also uses (dash/atlas/scene.js). Its districts come from one helper in
model.js: each detected network, split by device class while the map stays readable. These pins keep it honest: no route from
the internet is drawn or claimed, an unchecked area never reads 0, the comparison filter says when there is no comparison, and
the scene repaints at most 4 times a second. Static pins only; the renders are the builder's, on the fakes.
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
MAP = UI / "pages" / "map.js"
SCENE = UI / "dash" / "atlas" / "scene.js"
LIVE = UI / "dash" / "atlas" / "main.js"


def _code(text: str) -> str:
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_the_districts_come_from_one_model_helper_by_network_then_class():
    model = (UI / "model.js").read_text()
    assert "export function districtsOf(meta, state)" in model
    body = model.split("export function districtsOf(meta, state)")[1].split("\nfunction ")[0]
    assert "networksOf(meta, state)" in body and "CLASSES.map" in body and "classOf(v)" in body   # by detected network, then class
    assert "MAX_DISTRICTS" in body and "nets.map(whole)" in body                                     # too many: networks stay whole
    assert "M.districtsOf(feed.meta, feed.state)" in MAP.read_text()


def test_live_and_the_map_share_one_scene():
    scene, live, page = SCENE.read_text(), LIVE.read_text(), MAP.read_text()
    assert "export function createScene(root, feed, ctx, opt)" in scene
    assert "import { createScene } from './scene.js';" in live and "import { createScene } from '../dash/atlas/scene.js';" in page
    assert "M.networksOf(feed.meta, feed.state)" in live                                           # Live keeps the detected networks
    assert "const MIN_PAINT_MS = 250;" in scene and "MIN_PAINT_MS - (performance.now() - lastPaint)" in scene   # at most 4 a second
    assert "new ResizeObserver" in scene and "requestAnimationFrame" not in page                     # the page never paints on its own


def test_no_route_from_the_internet_is_drawn_or_claimed():
    page, scene = _code(MAP.read_text()), _code(SCENE.read_text())
    assert "How the internet reaches it" not in page and "Paths from the internet" not in page
    assert "never which inside device answers behind them" in page                               # the card says what is not known
    assert "M.classOf(v) === 'internet'" in scene                                                  # a gold line only for an outside record
    assert "Gold line = a device on a public address you approved." in page


def test_an_unchecked_area_never_reads_zero_on_the_map():
    page = MAP.read_text()
    assert "noDevs = ended && M.totals(s).devices == null" in page
    assert "let n = noDevs ? null : all.filter(c.test).length" in page and "n == null ? '—' : fmt(n)" in page
    assert "'Devices: not checked in this scan.'" in page
    assert "noDevs ? 'Not checked in this scan' : 'None found'" in page
    assert "Not checked: ${esc(M.uncheckedWhy(s))}." in page
    assert "M.portsChecked(s) ?" in page and "'open ports not checked'" in page


def test_new_since_last_scan_needs_the_comparison():
    page = MAP.read_text()
    assert "const compared = () => Boolean(diff() && diff().previous != null);" in page
    assert "This is the first scan of this network: nothing to compare with." in page
    assert "The comparison with the last scan appears when this scan finishes." in page


def test_the_card_names_why_it_shows_a_device():
    page = MAP.read_text()
    assert "picked === id ? 'Selected device' : 'The worst problem on the map'" in page
    assert "M.LEVEL_RANK[b.level] - M.LEVEL_RANK[a.level]" in page                                 # the default is the worst level
    assert "r.sure ? '' : ' <span class=\"conf\">not confirmed</span>'" in page


def test_the_map_page_is_wired_and_night():
    frame = (UI / "frame.js").read_text()
    assert "'internet', 'map', 'devices'" in frame                                                 # PAGE_MODS
    assert "map: () => '<div class=\"page\"></div>'," in frame
    assert "map: 'night'" in frame
    assert "export function mount(host, feed, ctx)" in MAP.read_text()


def test_the_map_keeps_keyboard_and_screen_reader_paths():
    page, scene = MAP.read_text(), SCENE.read_text()
    assert "Press Enter to show it below." in page and "aria-roledescription=\"network map\"" in page
    assert "e.target.closest('input, textarea, select, [contenteditable]')" in page                # T never fires while typing
    assert "role=\"status\" aria-live=\"polite\"" in page and "aria-pressed" in page and "aria-expanded" in page
    assert "live.textContent = `${r.name}, ${levelText(r).toLowerCase()}." in scene
