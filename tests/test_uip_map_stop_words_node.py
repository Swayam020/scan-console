"""SAFETY review uip-nav 94dac4de..432344c0 item 3 MUST-2 (pen 29 Nov: ui-1, feat/uip-map): the Network map said the final
"None found" (its empty box) and "No devices found." (its legend) while a Stop was out or not confirmed: the feed reads the run ended
while the Stop is still out (pages/unconfirmed.js header), and for good when the stop fails. Same rule and same source as Live's card
(atlas/main.js, 019a977e/47cb1aca): devices never listed read "not checked"; a stop out or not confirmed reads "yet"; only a real end
says none. halting is the page's ctx test (frame.js stopFailed / stopping). The two lines are lifted from map.js and run in node."""
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _line, _node

MAP = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "pages" / "map.js"
CASES = {   # isLive, halting, noDevs, slot read -> [empty box, legend]
    "live": (True, False, False), "live, stop out": (True, True, False), "ended": (False, False, False),
    "ended, stop out or not confirmed": (False, True, False), "ended, not checked": (False, False, True),
    "not checked, stop out": (False, True, True), "not checked, slot not read": (False, False, True, False),   # F3 review cb6d6d77 SHOULD-2/3: the real end keeps the final words; the slot not read holds them
    # review 11c80e31 SHOULD-1 (NEXT 164): before the first slot read answers, no end word either
    "ended, slot not read yet": (False, False, False, False), "live, slot not read yet": (True, False, False, False),
}


@sts.needs_node
def test_the_map_says_none_only_at_a_real_end():
    js = MAP.read_text()
    empty = _line(js, "    if (!all.length) set(el.empty, ")
    legend = _line(js, "      || `<li class=\"none\">")
    assert legend.endswith("</li>`);")
    src = f"""
const out = {{}}, set = (_, t) => t;
for (const [name, [isLive, halting, noDevs, read = true]] of Object.entries({__import__('json').dumps(CASES)})) {{
  const all = [], el = {{}}, feed = {{ state: {{ phase: {{ live: isLive }} }} }}, checking = !read;
  let box = null; {empty.replace('if (!all.length) set(', 'if (!all.length) box = set(')}
  const li = ((halting) => ('' {legend[:-2]}))(halting || checking);   // drawLegend's halting: the box's halting || checking
  out[name] = [box.replace(/<[^>]+>/g, ''), li.replace(/<[^>]+>/g, '')];
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {
        "live": ["Looking for devices. Each one shows here as it answers.", "No devices yet."],
        "live, stop out": ["None found yet in this scan.", "No devices yet."],
        "ended": ["None found", "No devices found."],
        "ended, stop out or not confirmed": ["None found yet in this scan.", "No devices yet."],
        "ended, not checked": ["Not checked in this scan", "Devices: not checked in this scan."],
        "not checked, stop out": ["Not checked yet", "Devices: not checked yet."],
        "not checked, slot not read": ["Not checked yet", "Devices: not checked yet."],   # F3 (pen 30 Nov, N3 ruling a): a stop out or the slot not read is no end: 'not checked yet'
        "ended, slot not read yet": ["None found yet in this scan.", "No devices yet."],
        "live, slot not read yet": ["Looking for devices. Each one shows here as it answers.", "No devices yet."],
    }, out


def test_the_legend_and_chips_get_the_same_hold_as_the_box():
    js = MAP.read_text()
    assert "const checking = typeof ctx.slotRead === 'function' && !ctx.slotRead();" in js
    assert "drawChips(all, noDevs, held); drawLegend(all, noDevs, halting || checking); drawDevice();" in js
    assert "function drawLegend(all, noDevs, halting) {" in js and js.count("drawLegend(") == 2
    # SHOULD-2: a chip's count is "—", never a final 0, while the stop is out or the slot not read
    assert "function drawChips(all, noDevs, held) {" in js and js.count("drawChips(") == 2
    assert "let n = noDevs ? null : all.filter(c.test).length, off = false" in js and "if (!n && held) { n = null; why = why || held; }" in js
    # MUST-1 (11c80e31): a stop change redraws the 2D twin too
    assert "stopChanged() { words2(); sc.redrawTwin(); sc.schedule(); inetCard.again(); }," in js   # ONE-MAP: the Internet layer card follows the Stop too
    frame = (UI / "frame.js").read_text()
    assert "stopFailed, stopping, slotRead: () => slotRead({ lan: LAN }), lan: LAN," in frame   # PAGE_CTX: the pages' NEXT 164 test
    live = (UI / "dash" / "atlas" / "main.js").read_text()
    assert "stopChanged() { emptyLine(); stepCard(); stepStrip(); sc.redrawTwin(); sc.schedule(); }," in live
    assert ": noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan') : halting || checkingSlot() ? 'None found yet in this scan.' : 'None found'}" in live   # F3 (pen 30 Nov, N3 ruling a): a stop out or the slot not read is no end: 'not checked yet'


SCENE = UI / "dash" / "atlas" / "scene.js"
TWIN = {   # live, run state, devices total, stopFailed, stopping, slot read -> the twin's word with no devices drawn
    "live": (True, "running", 0, False, False, True), "idle": (False, "idle", None, False, False, True),
    "ended": (False, "stopped", 0, False, False, True), "ended, not checked": (False, "stopped", None, False, False, True),
    "ended, stop out": (False, "stopped", 0, False, True, True), "ended, stop not confirmed": (False, "stopped", 0, True, False, True),
    "ended, slot not read": (False, "done", 0, False, False, False), "not checked, stop out": (False, "stopped", None, False, True, True),
    "not checked, slot not read": (False, "stopped", None, False, False, False),   # F3 review cb6d6d77 SHOULD-2/3: the real end keeps the final words; the slot not read holds them
}


@sts.needs_node
def test_review_11c80e31_must1_the_twin_never_says_none_while_a_stop_is_out():
    js = SCENE.read_text()
    i = js.index("  function twin() {"); body = js[i:js.index("\n  }\n", i) + 4]
    src = f"""
const out = {{}};
for (const [name, [live, state, devices, failed, stopping, read]] of Object.entries({__import__('json').dumps(TWIN)})) {{
  let shown = null; const set = (_, t) => {{ shown = t; }}, recs = new Map(), twinSVG = () => 'svg', opt = {{ twin: {{}} }};
  const feed = {{ state: {{ phase: {{ live }}, run: {{ state }} }} }}, M = {{ totals: () => ({{ devices }}) }};
  const ctx = {{ stopFailed: () => failed, stopping: () => stopping, slotRead: () => read }};
  {body}
  twin(); out[name] = shown.replace(/<[^>]+>/g, '');
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    yet = "No devices to show yet."
    assert out == {"live": yet, "idle": yet, "ended": "No devices found.", "ended, not checked": "Devices: not checked in this scan.",
                   "ended, stop out": yet, "ended, stop not confirmed": yet, "ended, slot not read": yet,
                   "not checked, stop out": "Devices: not checked yet.", "not checked, slot not read": "Devices: not checked yet."}, out   # F3 (pen 30 Nov, N3 ruling a): a stop out or the slot not read is no end: 'not checked yet'
    assert "render, schedule, repaintMarks, twinSVG, redrawTwin: twin," in js
