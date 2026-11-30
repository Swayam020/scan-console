"""NEXT 250 (pen 30 Nov, after the demo; UI-EFFORT-1 scope screen: the safety-reviewer reads it; ui-1 walk item 11). Display only:
nothing here decides what is scanned (gridOf, the binds, the calls and the authorise button are unchanged).
1. The authorise screen moves the focus to its heading (K4, for screen readers); the browser drew a focus ring on 'What will be
   scanned' when that move came from no key at all (a script's click, a poll's redraw, a load). The move stays; the ring shows only
   when the focus it replaces was keyboard focus (that element matched :focus-visible, the browser's own rule for a script's move)
   or the click that led here came from a key (detail 0: a call disables its button, so that focus is gone when the screen lands).
2. The legend listed 'fragile, not probed' with no fragile square on the grid; that entry now shows only when one square is fragile."""
import re
from pathlib import Path

from test_ui_k1k4_keyboard_static import _code, _fn

PAGE = Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "scan" / "page.js"


def _draw(code):
    i = code.index("  function draw(st) {")
    return code[i:code.index("\n  }\n", i)]


def test_1_the_heading_takes_the_focus_with_a_ring_only_after_keyboard_focus():
    code = _code(PAGE.read_text())
    draw = _draw(code)
    i = draw.index("body.innerHTML = html;")
    kbd = "const kbd = keyLed || document.activeElement?.matches?.(':focus-visible') === true;"
    assert kbd in draw and draw.index(kbd) < i                     # read before the screen replaces the focused element
    assert draw.index(kbd) < draw.index("calls = next;")           # r2 NIT-3: read before the calls change (calls and markup move together)
    assert "if (head && (shownId !== headFor || wasIn)) { headFor = shownId; head.focus({ focusVisible: kbd }); }" in draw
    assert code.count(".focus(") == 1                              # still the Scan page's only focus move
    assert code.count("addEventListener('keydown'") == 1           # no new key listener
    # the click that led here: from a key (detail 0) on a call button or the top Scan button; set before the call is sent
    on, top = _fn(code, "onClick"), _fn(code, "onTopClick")
    # r2 (review NIT-1): each click's FIRST statement, before any early return (Cancel, Escape's detail-0 click, a miss)
    assert on.startswith("async function onClick(e) {\n  keyLed = e.detail === 0;\n")
    assert top.startswith("async function onTopClick(e) {\n  keyLed = e?.detail === 0;\n")
    assert len(re.findall(r"keyLed\s*=(?!=)", code)) == 3 and "let keyLed = false;" in code   # the declaration and the two clicks, any spacing


def test_2_the_legend_names_fragile_only_when_a_square_is_fragile():
    panel = _fn(_code(PAGE.read_text()), "gridPanel")
    assert ('<ul class="sc-legend"><li data-k="me">this machine</li><li data-k="gw">gateway</li>'
            "${g.squares.some((q) => q.f) ? '<li data-k=\"fragile\">fragile, not probed</li>' : ''}</ul>") in panel
    grid = _fn(_code(PAGE.read_text()), "gridOf")
    assert "isF = frag.some((f) => f.start <= hi && f.start + f.size - 1 >= lo);" in grid   # what is fragile: unchanged
