"""B9 item 4 (Swayam 29 Nov 22:3x, shot 17: "show a glimpse of the network map"): the Scan page's running screen draws the network
map of this console's own running scan, small, in its right card. The Scan page is a UI-EFFORT-1 screen, so (pen 29 Nov) the mini
view is display only: no control of its own, inert (no focus, pointer or keyboard), inside the card only, never over or moving the
scope list, the authorise controls or Stop (they are on other screens or in the top bar)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "app" / "static_analyst" / "scan"
PAGE, MINI, CSS = (SCAN / "page.js").read_text(), (SCAN / "minimap.js").read_text(), (SCAN / "style.css").read_text()


def test_safety_the_mini_view_lives_on_the_running_screen_only():
    assert PAGE.count('class="panel sc-mapcard"') == 1                       # ownRunScreen alone: never beside scope or authorise
    run = PAGE[PAGE.index("function ownRunScreen(st) {"):PAGE.index("export function runCard(")]
    assert 'class="panel sc-mapcard"' in run
    assert "glimpse(body.querySelector('.sc-mapcard'), st);" in PAGE         # after each draw; no card: the mini goes
    assert "miniLoad ||= import('./minimap.js')" in PAGE and "mini?.destroy(); mini = null;" in PAGE


def test_safety_the_mini_view_is_display_only():
    assert "el.className = 'at sc-mini'; el.inert = true; el.setAttribute('aria-hidden', 'true');" in MINI
    assert "el.innerHTML = '<canvas class=\"at-scene\"></canvas><div class=\"at-labs\"></div><div class=\"at-live\"></div>';" in MINI
    for gone in ("tabindex", "<button", "<a ", "<input", "addEventListener", "postAnswer", "postPage", "pick:", "camera:", "twin:",
                 "enterWord", "/api/scan", "/ui/scan"):
        assert gone not in MINI, gone
    opts = re.search(r"createScene\(el, feed, \{ model: ctx\.model \}, \{([^}]*)\}\)", MINI)
    assert opts and opts.group(1).strip() == "districts: () => ctx.model.districtsOf(feed.meta, feed.state), tall: true, plane: true"
    assert ".sc-page .sc-mini { pointer-events: none; z-index: 0; }" in CSS
    assert ".sc-page .sc-mapcap, .sc-page .sc-mapbtn { z-index: 1; }" in CSS


def test_the_mini_view_reads_only_the_runs_own_feed():
    assert MINI.count("getJSON(") == 1
    assert "getJSON(`/api/runs/${encodeURIComponent(st.site)}/${encodeURIComponent(st.run_id)}/feed`)" in MINI
    assert "} catch { /* the last picture stands */ }" in MINI
