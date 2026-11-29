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


@sts.needs_node
def test_live_coverage_holds_the_failed_note_while_a_stop_is_out_failed_or_not_read():
    """review 0caac551..ac3aa3a1 SHOULD-1 (pen: do it now): feed.js notes()'s 'failed' note, "The scan could not finish. The results
    are partial.", is an end word too (a failed stop's run.json can read an end state, B1 r3). Live's caveat list held only 'stopped';
    it now holds 'failed' while the Stop says stopping, before the first slot read, and while the stop is not confirmed (nothing final
    then: the note is left out, as Reports does at reports.js:230). The 'stopped' note while unconfirmed is kept: it draws the
    stop-not-confirmed line, never "stopped"."""
    js = FRAME.read_text()
    i = js.index("function coverageHTML() {")
    heads = _line(js[i:], "  const unconfirmed = stopFailed(), halting = ")
    kept = _line(js[i:], "  const s = feed.state, notes = ")
    src = f"""
const out = {{}};
for (const [name, [failed, stop, read, LAN]] of Object.entries({json.dumps(CASES)})) {{
  const stopFailed = () => failed, stopping = () => stop, slotRead = (c) => Boolean(c?.lan) || read;
  const feed = {{ state: {{ notes: [{{ kind: 'stopped' }}, {{ kind: 'failed' }}, {{ kind: 'partial' }}] }} }};
  {heads}
  {kept}
  out[name] = notes.map((n) => n.kind);
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {"read, nothing out": ["stopped", "failed", "partial"], "stopping": ["partial"], "not confirmed": ["stopped", "partial"],
                   "before the first read": ["partial"], "LAN (no slot read)": ["stopped", "failed", "partial"]}, out
