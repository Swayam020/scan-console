"""Held words on every page (pen 30 Nov, after NEXT 232 N3, ruling (a): "unknown never reads as final"). While a Stop is out,
not confirmed, or before the first slot read, a value a run never reported says "not checked yet", never the finished "not
checked in this scan":
- F1: Home's card bar title and its "not checked in this scan" line (held(s, latest));
- F3: the frame's totals, its Devices page head and its event feed; Live's empty line and its device line; the Map's chips
  (re-pinned in test_uip_follow_node);
- NIT-3: Fix first items drop the known-exploited tag under a hold, as the head does (k = ran && !H())."""
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app/static/ui"
HOME, FRAME = (UI / "pages/home.js").read_text(), (UI / "frame.js").read_text()
LIVE, MAP = (UI / "dash/atlas/main.js").read_text(), (UI / "pages/map.js").read_text()


def test_f1_home_card_holds():
    # follow-up (pen 30 Nov): the card's words are pinned in test_held_words_followups_static (kind: checking / held / none)
    assert "const nc = kind === 'checking' ? `not shown while ${CHECKING_WHY}` : kind ? 'not checked yet' : 'not checked in this scan';" in HOME
    assert "${levelsAll ? `<br>${esc(levelsAll)}` : ok ? '' : `<br>${esc(short)}`}" in HOME   # pen 30 Nov: + "N no score" (levelsAll)   # render walk (pen 30 Nov): the narrow cell's short form
    assert '<span class="hm-bar nc" title="Not checked in this scan">' not in HOME and "'<br>not checked in this scan'" not in HOME


def test_f3_frame_holds():
    assert "const heldNow = () => stopping() || stopFailed() || !slotRead({ lan: LAN });" in FRAME
    assert "const hold = s.phase.live || heldNow(), none = !hold && model.noneChecked(s);" in FRAME   # pen 30 Nov: none checked (ui-2's 0-row walk)
    assert "const NOT = hold ? 'not checked yet' : none ? `not checked: ${esc(model.noneCheckedWhy(s))}` : 'not checked in this scan';" in FRAME
    assert "title=\"${hold ? 'Not checked yet' : none ? `Not checked: ${esc(model.noneCheckedWhy(s))}` : 'Not checked in this scan'}\"" in FRAME
    assert "!feed.state.phase.live ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in FRAME
    assert "totals(s).devices == null ? (heldNow() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in FRAME


def test_f3_live_and_map_hold():
    assert "noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan')" in LIVE
    assert "noDevs ? (halting || unconfirmed || checking ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in LIVE
    assert "why = noDevs ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : '';" in MAP
    assert "noDevs ? (halting || checking ? 'Not checked yet' : 'Not checked in this scan')" in MAP                       # the empty box
    assert "${noDevs ? (halting ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in MAP             # the legend
    scene = (UI / "dash/atlas/scene.js").read_text()
    assert "M.totals(s).devices == null ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : held ?" in scene   # the twin


def test_nit3_fix_first_items_drop_the_kev_tag_under_a_hold():
    assert "${x.kev && !H() ? ctx.ui.kevTag(x.kevWord) : ''}" in HOME   # pen 30 Nov: "Known exploited, no score" (NEXT 248: kevWord); still none under a hold


import json  # noqa: E402

import test_ui_settings_static as sts  # noqa: E402
from test_uip_a3_one_stop_source_node import _node  # noqa: E402
from test_uip_follow_node import _fn  # noqa: E402


@sts.needs_node
def test_review_cb6d6d77_must1_frame_totals_say_one_thing_per_state():
    """review cb6d6d77 MUST-1 + SHOULD-4: the frame's totals block (matching not run, no devices listed) runs per state; under a
    hold its dashes, sub-lines and the by-level line all say "not checked yet"; only a real end says "not checked in this scan"."""
    fn = _fn(FRAME, "function totalsHTML(s) {")
    cases = {"live": [True, False], "held": [False, True], "ended": [False, False]}   # phase.live, heldNow()
    src = f"""
const LEVELS = ['critical'], LEVEL_LABEL = {{ critical: 'Critical' }}, fmt = String, esc = String, out = {{}};
let HELD = false; const heldNow = () => HELD;
const totals = () => ({{ devices: null, ports: null, matches: null, unique: null, kev: null, notConfirmed: null, byLevel: null }});
const model = {{ matchingRan: () => false, noneChecked: () => false, pl: (n, a, b) => (n === 1 ? a : b) }};
{fn}
for (const [name, [live, held]] of Object.entries({json.dumps(cases)})) {{
  HELD = held; const h = totalsHTML({{ phase: {{ live }} }});
  out[name] = {{ final: /not checked in this scan/i.test(h), yet: (h.match(/not checked yet/gi) || []).length }};
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out["live"]["final"] is False and out["held"]["final"] is False, out
    assert out["held"]["yet"] == out["live"]["yet"] > 0, out          # every not-run figure, sub-line and the level line
    assert out["ended"] == {"final": True, "yet": 0}, out
    assert "hold ? '<p class=\"nc-line\">Not checked yet: no device has been checked for known vulnerabilities so far.</p>'" in FRAME


def test_should1_the_other_pages_hold_too():
    ledger, devices = (UI / "ledger.js").read_text(), (UI / "pages/devices.js").read_text()
    vulns, settings = (UI / "pages/vulns.js").read_text(), (UI / "pages/settings.js").read_text()
    assert "t.devices == null ? (ctx && heldEnd(ctx) ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in ledger
    assert "const k = { feed, model, ui, f, ST, he: () => heldEnd(ctx) };" in devices
    assert "noDev ? (he?.() ? 'devices: not checked yet' : 'devices: not checked in this scan')" in devices          # the figure
    assert "(he?.() ? 'Not checked yet.' : 'Not checked in this scan.') : 'No device matches." in devices            # the empty row
    assert "!feed.state.phase.live ? (he?.() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in devices   # the head
    assert "devices == null ? (he?.() ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.')" in vulns
    assert "(st.phase.live || held() ? 'devices: not checked yet' : 'devices: not checked in this scan')" in settings
    assert "const held = () => Boolean(ctx?.stopFailed?.() || ctx?.stopping?.() || (typeof ctx?.slotRead === 'function' && !ctx.slotRead()));" in settings
    assert "'|' + held();" in settings and "stopChanged() { last = ''; render(); }" in settings   # follow-up: no timer
