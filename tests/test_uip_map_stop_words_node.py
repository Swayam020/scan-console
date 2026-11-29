"""SAFETY review uip-nav 94dac4de..432344c0 item 3 MUST-2 (pen 29 Nov: ui-1, feat/uip-map): the Network map said the final
"None found" (its empty box) and "No devices found." (its legend) while a Stop was out or not confirmed: the feed reads the run ended
while the Stop is still out (pages/unconfirmed.js header), and for good when the stop fails. Same rule and same source as Live's card
(atlas/main.js, 019a977e/47cb1aca): devices never listed read "not checked"; a stop out or not confirmed reads "yet"; only a real end
says none. halting is the page's ctx test (frame.js stopFailed / stopping). The two lines are lifted from map.js and run in node."""
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import _line, _node

MAP = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "pages" / "map.js"
CASES = {   # isLive, halting, noDevs -> [empty box, legend]
    "live": (True, False, False), "live, stop out": (True, True, False), "ended": (False, False, False),
    "ended, stop out or not confirmed": (False, True, False), "ended, not checked": (False, False, True),
    "not checked, stop out": (False, True, True),
}


@sts.needs_node
def test_the_map_says_none_only_at_a_real_end():
    js = MAP.read_text()
    empty = _line(js, "    if (!all.length) set(el.empty, ")
    legend = _line(js, "      || `<li class=\"none\">")
    assert legend.endswith("</li>`);")
    src = f"""
const out = {{}}, set = (_, t) => t;
for (const [name, [isLive, halting, noDevs]] of Object.entries({__import__('json').dumps(CASES)})) {{
  const all = [], el = {{}}, feed = {{ state: {{ phase: {{ live: isLive }} }} }};
  let box = null; {empty.replace('if (!all.length) set(', 'if (!all.length) box = set(')}
  const li = ('' {legend[:-2]});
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
        "not checked, stop out": ["Not checked in this scan", "Devices: not checked in this scan."],
    }, out


def test_the_legend_gets_the_same_halting_as_the_box():
    js = MAP.read_text()
    assert "drawChips(all, noDevs); drawLegend(all, noDevs, halting); drawDevice();" in js
    assert "function drawLegend(all, noDevs, halting) {" in js and js.count("drawLegend(") == 2
