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
    opts = re.search(r"createScene\(el, next, \{ model: ctx\.model \}, \{([^}]*)\}\)", MINI)
    assert opts and opts.group(1).strip() == "districts: () => ctx.model.districtsOf(next.meta, next.state), tall: true, plane: true, nested: true, clear: words"
    assert ".sc-page .sc-mini { position: absolute; inset: 0; overflow: hidden; pointer-events: none; z-index: 0; }" in CSS
    assert ".sc-page .sc-mapcap, .sc-page .sc-mapbtn { z-index: 1; }" in CSS


def test_the_mini_view_reads_only_the_runs_own_feed():
    assert MINI.count("getJSON(") == 1
    assert "getJSON(`/api/runs/${encodeURIComponent(st.site)}/${encodeURIComponent(st.run_id)}/feed`)" in MINI
    assert "} catch { /* the last picture stands */ }" in MINI


def test_the_mini_view_never_polls_faster_than_the_page_and_ends_with_it():
    """Pen 29 Nov: no faster than the Scan page's own running poll; it stops on page leave or destroy; a failed or slow read never
    delays or blocks the page's own state reads."""
    assert "const EVERY_MS = 10000;" in MINI and "st?.phase === 'running' ? 10000" in PAGE          # the page's running poll
    assert "if (busy || gone || (k === tried && performance.now() - lastAt < EVERY_MS)) return;" in MINI
    assert "busy = true; lastAt = performance.now(); tried = k;" in MINI
    for gone in ("setTimeout", "setInterval", "requestAnimationFrame"):                            # no clock of its own
        assert gone not in MINI, gone
    assert "destroy() { gone = true; sc?.destroy(); sc = null; el.remove(); link?.remove(); }" in MINI
    assert "if (gone) return;" in MINI                                                              # a late answer after leaving
    assert "mini?.destroy(); mini = null; host.removeEventListener('keydown', onKey);" in PAGE    # the page's destroy ends it
    # never awaited: the page's draw hands over and goes on; its own read (getJSON('/api/scan/state')) never waits on the mini
    assert "await mini" not in PAGE and "await miniLoad" not in PAGE and "mini.show(card, st); return;" in PAGE
    assert "try { mini = make(C); mini.show(now, st); } catch (err) {" in PAGE                     # review NIT-1: a throw never escapes
    assert "show(card, st) { if (gone) return; if (el.parentNode !== card) card.prepend(el); read(st); }," in MINI
