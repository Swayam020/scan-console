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
    assert "districts: () => M.districtsOf(feed.meta, feed.state), plane: true," in live           # Atlas target: Live's zones are the map's groups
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
    assert "noDevs ? (halting || checking ? 'Not checked yet' : 'Not checked in this scan') : halting || checking ? 'None found yet in this scan.' : 'None found'" in page
    assert "Not checked: ${esc(whyNot(ctx, M.forDevice(M, v), s))}." in page          # 3b: forDevice keeps whyNot; NEXT 162: never "ended" under a Stop out or before the first read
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
    assert "r.wordSure ? '' : ' <span class=\"conf\">not confirmed</span>'" in page   # pen 30 Nov: the word from the rows (model.wordSure)


def test_the_map_page_is_wired_and_night():
    frame = (UI / "frame.js").read_text()
    assert "'history', 'map', 'devices'" in frame and "'internet'" not in frame.split("const PAGE_MODS = ")[1].split("\n")[0]   # PAGE_MODS
    assert "if (route === 'internet') route = 'map';" in frame                                      # ONE-MAP: the old link opens the map
    assert "tab('internet'" not in frame                                                            # one nav entry: Network map
    assert "map: () => '<div class=\"page\"></div>'," in frame
    assert "map: 'night'" in frame
    assert "export function mount(host, feed, ctx)" in MAP.read_text()


def test_the_map_keeps_keyboard_and_screen_reader_paths():
    page, scene = MAP.read_text(), SCENE.read_text()
    assert "Press Enter to show it below." in page and "aria-roledescription=\"network map\"" in page
    assert "e.target.closest('input, textarea, select, [contenteditable]')" in page                # T never fires while typing
    assert "role=\"status\" aria-live=\"polite\"" in page and "aria-pressed" in page and "aria-expanded" in page
    assert "live.textContent = `${r.name}, ${levelText(r).toLowerCase()}." in scene


# -- T07 review (ea1ab052, 27 Nov) and the pen's T10 check (FIX-1): the fixes, pinned -------------------------------------------
def test_t07_review_a_feed_update_beside_a_hover_is_never_lost():
    """SHOULD-1: the paint-only frame has its own variable; schedule() never waits on it, and a full render cancels it."""
    scene = _code(SCENE.read_text())
    sched = scene[scene.index("function schedule() {"):scene.index("const repaintMarks")]
    assert "if (pending || raf) return;" in sched and "marksRaf" not in sched
    assert "function render() { pending = 0; raf = 0; cancelAnimationFrame(marksRaf); marksRaf = 0;" in scene
    assert "marksRaf = requestAnimationFrame(() => { marksRaf = 0; paint();" in scene
    assert "cancelAnimationFrame(raf); cancelAnimationFrame(marksRaf);" in scene                     # destroy() drops both


def test_t07_review_counts_say_when_a_level_is_not_confirmed():
    """MUST-2 (pen): a level from a version match only is said as such wherever it is counted: the district names, Live's key,
    the map's key; the words are devices.js's."""
    scene, live, page = _code(SCENE.read_text()), _code(LIVE.read_text()), _code(MAP.read_text())
    assert "return M.LEVELS.includes(mk.level) && !mk.sure;" in scene and "${unsure ? ` · ${fmt(unsure)} not confirmed` : ''}" in scene
    # pen item 5 (29 Nov): Live's card heads with the worst level and says how many of those are not confirmed
    assert "worst ? all.filter((r) => r.level === worst && !r.sure).length : 0" in live
    assert "${worstUnsure ? ` (${fmt(worstUnsure)} not confirmed)` : ''}" in live
    assert "if (r.lit && M.LEVELS.includes(r.level) && !r.sure)" in page and "not confirmed</span>" in page


def test_lives_worst_level_counts_every_device_fragile_ones_too():
    """Live sweep 2 #30 (pen 28 Nov): the card said "1 critical · 1 not confirmed. None at the other levels." while 9 fragile cameras
    carried a Medium finding. Each device counts at its own worst level (model.deviceMark: findings and matches, as its light and
    the drawer), fragile ones too, so "None at the other levels" is true (checked on the kit: a fragile device's Medium finding counts)."""
    live = _code(LIVE.read_text())
    assert "const by = { critical: 0, high: 0, medium: 0, low: 0 }; for (const r of all) if (by[r.level] != null) by[r.level] += 1;" in live
    assert "r.lit && by[" not in live
    # pen item 5 (29 Nov): ONE fragile count (every fragile light); the fragile ones carrying a level are a note under it, never
    # a second "fragile devices" count ("9 ... counted here were left alone" vs "(17)" on build 5)
    assert "const fragFinding = all.filter((r) => r.status === 'fragile' && by[r.level] != null).length;" in live
    # B9 item 6: the note says why they were left alone, from this run (model.fragileLine); no reasons in the feed: today's words
    assert "${num(nFrag, 'left alone', `${fragWhy ?? 'fragile, not probed'}${fragFinding ? ` · ${fmt(fragFinding)} with a finding` : ''}`)}" in live
    assert "const checked = all.filter((r) => r.lit && r.status !== 'fragile'), withProblem = checked.filter((r) => by[r.level] != null);" in live
    assert "counted here" not in live and "of them left alone" not in live and "Dashed rings" not in live   # the legend is the key's
    scene = _code(SCENE.read_text())
    assert "const mk = M.deviceMark(v), status = M.deviceStatus(v, s);" in scene and "level: mk.level, sure: mk.sure," in scene


def test_t07_review_the_scene_shows_focus():
    """SHOULD-3: an outline is painted over the canvas (an inset shadow was painted under it)."""
    css = (UI / "dash" / "atlas" / "style.css").read_text()
    assert ".at-scene:focus-visible { outline: 2px solid var(--d3-live); outline-offset: -2px; }" in css
    assert ".at-scene:focus-visible { box-shadow" not in css


def test_t07_review_the_run_again_line_never_reaches_lan_from_the_atlas():
    """SHOULD-4: the flow-2d pin guards code Live no longer mounts. Any 'Run a full scan' line in dash/atlas sits behind the
    loopback gate (it returns on Live in the SAFETY T07 commit)."""
    for f in (UI / "dash" / "atlas").rglob("*.js"):
        text = f.read_text()
        assert text.count("Run a full scan") == text.count("M.ON_LAN ? '' : ' Run a full scan"), f.name


def test_t10_fix_names_keep_off_each_other_and_the_lights():
    """FIX-1 (pen, T10 check): on the map a district's name climbs clear of nearer names, lights and tags; tags try over,
    right and left of their light; back rows end left of the key card; the scene keeps the nearest row above the device card."""
    scene, page = _code(SCENE.read_text()), _code(MAP.read_text())
    clash = scene[scene.index("function unclash() {"):scene.index("function twinSVG(")]
    assert "const dots = !opt.tall && !opt.plane ? [] :" in clash and ".concat([...labs.querySelectorAll('.at-tag')]" in clash
    assert "const spots = [[cx - w / 2, below], [cx - w / 2, below - 12 - 24 - h], [cx + 16, mid], [cx - 16 - w, mid]];" in clash
    assert "const keep = opt.keep?.() || [], X = (h, sz) =>" in scene and "opt.floor()" in scene
    assert "keep: cards, clear: foot," in page                                                       # the plane: under the cards, over the device card and twin
    assert "bot = Math.min(H - 20, ...foot.filter(over).map((c) => c.t)) - 26;" in scene


def test_t07_review_many_networks_stay_on_the_scene_and_off_the_cards():
    """SHOULD-5: rows that cannot hold every district draw every district smaller (to 40 %), and each row keeps to the side of
    the cards (Live: the step card and "Happening now"; the map: the find and key cards), so no light is drawn off the scene."""
    scene, live = _code(SCENE.read_text()), _code(LIVE.read_text())
    lay = scene[scene.index("function layout(nets) {"):scene.index("function sync() {")]   # layout() ends where sync() starts (item 3 moved ipKey up)
    assert "while (!rows && g > 0.45) { g -= 0.1; rows = pack(g); }" in lay
    assert "let lo = 24, hi = W - 24;" in lay and "const f = Math.max(0.4, room / total);" in lay
    assert "keep: cards, clear });" in live and "root.querySelector('.at-step')" in live and "querySelector('.rail')" in live


def test_pen_ruling_29n_map_problem_rows_clamp_at_two_lines_so_the_plain_cve_title_shows():
    """pen ruling on 08acddbe's SHOULD (29 Nov): the map's problem rows show two lines (the plain CVE title), never a shorter form."""
    css = (UI / "pages" / "map.css").read_text()
    assert ".mp-probs li > span:not(.sev) { display: -webkit-box; -webkit-line-clamp: 2; line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }" in css
    assert "-webkit-line-clamp: 1" not in css
    assert "text: `${r.cve}: ${M.cvePlainTitle(r.cve, " in MAP.read_text()   # the plain title, not a shortened map form
