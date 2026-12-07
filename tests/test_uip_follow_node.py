"""fix/uip-follow (pen 29 Nov 13:4x, ui-1): the NITs left from review 94dac4de and uip-map 873e80c2.

NIT-1 (94dac4de): a Scan click the server refuses at once (a 4xx: another scan running, a stale screen, a bad token) starts no call,
yet its per-tab follow mark stood until CALL_SEEN_MS lapsed, and a 409 "another scan running" read here: true at once, so the mark
was "seen" and this tab could follow the other tab's run. page.js's afterCall knows the refusal: it now ends the mark at once
(wireButton's ctx.callRefused, frame.js endTabCall). A 2xx, a slow answer or no answer keep the mark (the call may have started).
NIT-3 (873e80c2): a map chip held at "—" while a stop is out / not confirmed, or before the first slot read, now says why (title +
the screen-reader line), as its "not checked" and "no comparison" chips already did. Lines are lifted from the shipped JS."""
import json
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _line, _node

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "app" / "static_analyst" / "scan" / "page.js"
MAP = UI / "pages" / "map.js"


def _fn(text, head):
    i = text.index(head)
    return text[i:text.index("\n}\n", i) + 2]


@sts.needs_node
def test_nit1_a_refused_scan_click_ends_this_tabs_follow_mark_at_once():
    js = PAGE.read_text()
    after = _fn(js, "function afterCall(r, action = '') {")
    cases = {   # send()'s answer, the action -> the mark ended?
        "409 start": [{"status": 409, "json": {"detail": "x"}}, "start"], "409 top click": [{"status": 409}, ""],
        "403 confirm": [{"status": 403}, "confirm"], "422 choose": [{"status": 422}, "choose"],
        "202 start": [{"status": 202}, "start"], "200 confirm": [{"status": 200}, "confirm"], "slow": ["slow", "start"],
        "no answer": [False, "start"], "500 start": [{"status": 500}, "start"], "409 cancel": [{"status": 409}, "cancel"],
    }
    src = f"""
const out = {{}}, AUTHORISING = ['confirm'], page = null, readButton = () => {{}}, refusalLine = () => '', namedRun = () => null;
let clickRefused = false, launched = false, refusedLine = '', refusedRun = null, callGen = 0, unread = false, ended = 0, onRefused = () => {{ ended += 1; }};
{after}
for (const [name, [r, action]] of Object.entries({json.dumps(cases)})) {{ ended = 0; afterCall(r, action); out[name] = ended; }}
onRefused = null; afterCall({{ status: 409 }}, 'start');   // no frame hook (the page alone): no throw
console.log(JSON.stringify(out));"""
    assert _node(src) == {"409 start": 1, "409 top click": 1, "403 confirm": 1, "422 choose": 1, "202 start": 0,
                          "200 confirm": 0, "slow": 0, "no answer": 0, "500 start": 0, "409 cancel": 0}


def test_nit1_the_hook_is_the_frames_endtabcall_and_only_wirebutton_sets_it():
    js = PAGE.read_text()
    assert "let topBtn = null, topLabel = null, onState = null, onRefused = null, btnTimer = null;" in js
    assert "onRefused = typeof ctx?.callRefused === 'function' ? ctx.callRefused : null;" in js
    assert js.count("onRefused =") == 2   # its declaration and wireButton: the page mount's C = ctx never drops it
    frame = (UI / "frame.js").read_text()
    assert "scanMod.wireButton(scan, { ...PAGE_CTX, onState: showScanState, callRefused: () => { endTabCall(); stopBox?.update(); }, stopAsked: () => { stopBox?.update(); } });" in frame   # NEXT 468 r1: endTabCall still runs first on every refusal
    assert "callRefused" not in _line(frame, "const PAGE_CTX = {")   # never handed to the other pages


@sts.needs_node
def test_nit3_a_held_map_chip_says_why():
    js = MAP.read_text()
    chips = _fn(js.replace("\n  function drawChips", "\nfunction drawChips").replace("\n  }\n  function bucket", "\n}\n  function bucket"),
                "function drawChips(all, noDevs, held) {")
    held = _line(js, "    const held = halting ? ")
    cases = {   # halting, checking, noDevs, devices -> per chip [count, title]
        "stop out, none fragile": [True, False, False, [{"inet": True}]],
        "slot not read": [False, True, False, [{"inet": True}]],
        "ended, read": [False, False, False, [{"inet": True}]],
        "not checked, stop out": [True, False, True, []],
        "not checked, ended": [False, False, True, []], "not checked, slot not read": [False, True, True, []],   # F3 review cb6d6d77 SHOULD-2/3: the real end keeps the final words; the slot not read holds them
    }
    src = f"""
const out = {{}}, esc = (s) => String(s), fmt = String, chip = null, diff = () => null, compared = () => true, isNew = () => false;
const CHIPS = [{{ id: 'inet', label: 'I', test: (r) => r.inet, glyph: 'g' }}, {{ id: 'fragile', label: 'F', test: (r) => r.status === 'fragile', glyph: 'g' }}];
let html = '';
const el = {{ chips: 1 }}, set = (_, h) => {{ html = h; }}, feed = {{ state: {{ phase: {{ live: false }} }} }};
{chips}
for (const [name, [halting, checking, noDevs, all]] of Object.entries({json.dumps(cases)})) {{
  {held}
  drawChips(all, noDevs, held);
  out[name] = [...html.matchAll(/data-chip="(\\w+)"[^>]*?(?: title="([^"]*)")?>.*?<span class="c">([^<]*)<\\/span>/g)].map((m) => [m[1], m[3], m[2] || '']);
}}
console.log(JSON.stringify(out));"""
    stop = "Not counted yet: the Stop is still under way or not confirmed."
    read = "Not counted yet: the console is still reading this scan's state."
    # B9 (critical-reviewer 1585ce64 MUST-1): the public-address chip always says inbound is not checked
    pub = "Devices the inside scan found on the public addresses you approved. Open to the internet: not checked yet (no outside scan)."
    assert _node(src) == {
        "stop out, none fragile": [["inet", "1", pub], ["fragile", "—", stop]],
        "slot not read": [["inet", "1", pub], ["fragile", "—", read]],
        "ended, read": [["inet", "1", pub], ["fragile", "0", ""]],
        # pen 30 Nov (N3 ruling a, F3): a stop out is no end: a run that never listed devices is "not checked yet"
        "not checked, stop out": [["inet", "—", "Devices: not checked yet."], ["fragile", "—", "Devices: not checked yet."]],
        "not checked, ended": [["inet", "—", "Devices: not checked in this scan."], ["fragile", "—", "Devices: not checked in this scan."]],
        "not checked, slot not read": [["inet", "—", "Devices: not checked yet."], ["fragile", "—", "Devices: not checked yet."]],
    }
    assert "drawChips(all, noDevs, held); drawLegend(all, noDevs, halting || checking); drawDevice();" in js


@sts.needs_node
def test_nita_the_top_button_stays_off_after_an_answered_call_until_a_read_made_after_it():
    """review 5ee339d9 NIT-a: between a 2xx and the next read, a Stop-line change repainted with the old idle phase and turned the
    top button on; a second click then 409ed on this console's own call and (NIT-1) ended the mark. Now the button stays off until a
    read started after the answer lands; an older read that lands late never frees it."""
    js = PAGE.read_text()
    after = _fn(js, "function afterCall(r, action = '') {")
    fresh = _line(js, "const readFrom = (gen) => ")
    off = _line(js, "  topBtn.disabled = ")
    src = f"""
const out = {{}}, AUTHORISING = ['confirm'], page = null, readButton = () => {{}}, refusalLine = () => '', namedRun = () => null, onRefused = null;
let clickRefused = false, launched = false, refusedLine = '', refusedRun = null, callGen = 0, unread = false;
const topBtn = {{}}, ready = true, pending = false, running = false, starting = false, askOpen = false, failed = false, stopping = false;
const btn = () => {{ {off.strip()} return topBtn.disabled; }};
{after}
{fresh}
out.before = btn();
const old = callGen; afterCall({{ status: 202 }}, ''); out['202, no read yet'] = btn();
readFrom(old); out['a read started before the answer'] = btn();
readFrom(callGen); out['a read started after it'] = btn();
afterCall('slow', 'start'); out['slow, no read yet'] = btn(); readFrom(callGen); out['slow, then read'] = btn();
afterCall({{ status: 409 }}, 'start'); out['409'] = btn();
console.log(JSON.stringify(out));"""
    assert _node(src) == {"before": False, "202, no read yet": True, "a read started before the answer": True,
                          "a read started after it": False, "slow, no read yet": True, "slow, then read": False, "409": False}


def test_nita_both_readers_take_the_call_count_before_they_ask():
    js = PAGE.read_text()
    assert "let callGen = 0, unread = false;" in js
    assert "  if (ok) { callGen += 1; unread = true; }" in _fn(js, "function afterCall(r, action = '') {")
    rb = _fn(js, "async function readButton() {")
    assert "const my = ++btnSeq, gen = callGen;" in rb and "if (goodRead(st)) { readFrom(gen); publish(st); ok = true; }" in rb
    i = js.index("  async function refresh() {"); ref = js[i:js.index("\n  }\n", i)]
    assert "const my = ++seq, gen = callGen;" in ref and "    readFrom(gen);\n    publish(st);" in ref
    assert "stopping || !ready || unread ? holdWord()" in _line(js, "  if (topLabel) topLabel.nodeValue = ")
