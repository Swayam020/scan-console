"""SAFETY branch review uip-map c3604dae..873e80c2 NIT-2 (pen 29 Nov: one look at the 'stopped before' texts): feed.js notes()'s
"The scan was stopped before it finished." reached Live's coverage list (frame.js coverageHTML) before the first slot read answered,
while the band said Checking… (NEXT 164: no end word until the slot was read; the read may say the stop did not confirm). The note
now waits for the read, as it waits while the Stop says stopping. The two lines are lifted from frame.js and run in node."""
import json
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import _line, _node

FRAME = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js"
CASES = {   # stopFailed, stopping, slot read, LAN -> kinds of the notes kept
    "read, nothing out": (False, False, True, False), "stopping": (False, True, True, False), "not confirmed": (True, False, True, False),
    "before the first read": (False, False, False, False), "LAN (no slot read)": (False, False, False, True),
}


@sts.needs_node
def test_live_coverage_holds_the_stopped_note_until_the_first_slot_read():
    js = FRAME.read_text()
    i = js.index("function coverageHTML() {")
    heads = _line(js[i:], "  const unconfirmed = stopFailed(), halting = ")
    kept = _line(js[i:], "  const s = feed.state, notes = ")
    src = f"""
const out = {{}};
for (const [name, [failed, stop, read, LAN]] of Object.entries({json.dumps(CASES)})) {{
  const stopFailed = () => failed, stopping = () => stop, slotRead = (c) => Boolean(c?.lan) || read;
  const feed = {{ state: {{ notes: [{{ kind: 'stopped' }}, {{ kind: 'partial' }}] }} }};
  {heads}
  {kept}
  out[name] = notes.map((n) => n.kind);
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {"read, nothing out": ["stopped", "partial"], "stopping": ["partial"], "not confirmed": ["stopped", "partial"],
                   "before the first read": ["partial"], "LAN (no slot read)": ["stopped", "partial"]}, out
