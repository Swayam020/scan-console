"""SAFETY demo walk item 4 (A3, ui-3's #35; pen 28 Nov): after a confirmed stop the band, the top button, Live's card and the Stop box
disagreed for ~15 s, and the top bar said "Scan stopped" twice. ONE source now decides "stopped": unconfirmed.js's stoppedHere (the
stop POST's 202 `stopped` line AND the frame's feed reading the run ended; NEXT 193 B5), wrapped by frame.js's stopConfirmed (no failed
stop) and handed to page.js as ctx.stopConfirmed. The Stop's "Scan stopped" line is never drawn (the band says it). Also here: Live's
card leads with a count (never a bare "Devices found."), the band's "Last scan …" while this console's newest attempt made no run
(pen ruling, item 3 follow-up), and bare() strips ui-3's n.why. The blocks are lifted from the shipped files and run in node."""
import json
import re
import subprocess
from pathlib import Path

import pytest

import test_ui_settings_static as sts

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
FRAME, UNCONF, CSS, ATLAS = UI / "frame.js", UI / "pages" / "unconfirmed.js", UI / "css" / "app.css", UI / "dash" / "atlas" / "main.js"


def _line(text, start):
    i = text.index(start)
    return text[i:text.index("\n", i)]


def _node(src):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@sts.needs_node
def test_the_band_says_last_scan_while_this_consoles_newest_attempt_made_no_run():
    js = FRAME.read_text()
    i = js.index("const noRunMade = () =>"); no_run = js[i:js.index(";\n", i) + 1]
    own = _line(js, "  const own = (w) =>")
    newest = _line(js, "const shownNewest = () =>")
    ran = {"here": True, "phase": "answered", "run": {"state": "done"}, "answer": {"status": "ran"}}
    states = {
        "refused": {"here": True, "phase": "answered", "run": None, "answer": {"status": "refused"}},
        "crashed": {"here": True, "phase": "answered", "run": None, "answer": None, "log_tail": "x"},
        "proposal open": {"here": True, "phase": "answered", "run": None, "answer": {"status": "ask"}},
        "choose open": {"here": True, "phase": "answered", "run": None, "answer": {"status": "choose"}},
        "ran": ran,
        "another console's answer": {"here": False, "phase": "answered", "run": None, "answer": {"status": "refused"}},
        "idle": {"here": False, "phase": "idle", "run": None, "answer": None},
        "no read yet": None,
    }
    src = f"""
const out = {{}};
const boots = {{ '': {{ site: {{ runs: [{{ id: 'r1' }}, {{ id: 'r0' }}] }}, run: {{ id: 'r1' }} }},
  ' older run': {{ site: {{ runs: [{{ id: 'r1' }}, {{ id: 'r0' }}] }}, run: {{ id: 'r0' }} }},
  ' oldest run': {{ site: {{ runs: [{{ id: 'r2' }}, {{ id: 'r1' }}, {{ id: 'r0' }}] }}, run: {{ id: 'r0' }} }},
  ' newer than the list': {{ site: {{ runs: [{{ id: 'r0' }}] }}, run: {{ id: 'r1' }} }} }};
for (const [name, st] of Object.entries({json.dumps(states)})) {{
  for (const live of [false, true]) {{
    for (const [bk, boot] of Object.entries(boots)) {{
      const scanState = st, s = {{ phase: {{ live }} }};
      {newest}
      {no_run}
      {own}
      out[name + (live ? ' live' : '') + bk] = [own('Scan complete'), own('Scan stopped'), own('Scan complete, partly'), own('Waiting to start')];
    }}
  }}
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    last = ["Last scan complete", "Last scan stopped", "Last scan complete, partly", "Waiting to start"]
    plain = ["Scan complete", "Scan stopped", "Scan complete, partly", "Waiting to start"]
    assert out["refused"] == last and out["crashed"] == last
    for name in ("proposal open", "choose open", "ran", "another console's answer", "idle", "no read yet"):
        assert out[name] == plain, name
    for name in states:
        assert out[name + " live"] == plain, name                                # a live run is never "Last scan"
        for bk in (" older run", " oldest run"):                                 # SHOULD-1: only the site's newest run is the last scan
            assert out[name + bk] == plain and out[name + " live" + bk] == plain, (name, bk)
        assert out[name + " newer than the list"] == out[name], name             # a run newer than the boot list is the newest
    assert js.count("const shownNewest = ") == 1                                 # the one NEXT 162 b test, shared with lanSlow


@sts.needs_node
def test_bare_strips_the_notes_own_why_else_the_coverage_reason():
    js = FRAME.read_text()
    i = js.index("  const bare = (n) =>"); bare = js[i:js.index("n.text; };", i) + len("n.text; };")]
    src = f"""
const out = {{}};
const s = {{ coverage: {{ inv: {{ reason: 'inventory.json is missing' }}, web: {{ reason: 'cut short' }} }} }};
for (const [unconfirmed, halting] of [[false, true], [false, false]]) {{
  {bare}
  const k = halting ? 'halting' : 'idle';
  out[k + ' why'] = bare({{ area: 'inv', text: 'Finding devices: not checked. This step\\u2019s results could not be read.', why: 'This step\\u2019s results could not be read.' }});
  out[k + ' old'] = bare({{ area: 'web', text: 'Web: partly checked. cut short' }});
  out[k + ' null why'] = bare({{ area: 'web', text: 'Web: skipped. cut short', why: null }});
  out[k + ' no area'] = bare({{ text: 'The scan was stopped.' }});
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out["halting why"] == "Finding devices: not checked."                  # ui-3's PLAIN_REASON sentence, by its own why
    assert out["halting old"] == "Web: partly checked."                           # before ui-3's field: the coverage reason, as T07c
    assert out["halting null why"] == "Web: skipped."                             # a null why falls back to the coverage reason
    assert out["halting no area"] == "The scan was stopped."
    assert out["idle why"].endswith("could not be read.") and out["idle old"].endswith("cut short")   # no stop out: the full note


@sts.needs_node
def test_lives_card_leads_with_a_count_never_a_bare_devices_found():
    js = ATLAS.read_text()
    i = js.index("    const found = "); found = js[i:js.index(";", i) + 1]   # the whole statement (two lines)
    i = js.index("    const parts = [`<b>${found}"); parts = js[i:js.index("];", i) + 2]
    cases = {"live, none": (0, True, False, 0), "live, three": (3, True, False, 2), "stopping, none": (0, True, True, 0),
             "stopped, one": (1, False, False, 1), "ended, none": (0, False, False, 0),
             # review 98d74d46 MUST-2: devices never listed, and a stop still out or not confirmed while the feed already reads ended
             "ended, devices not checked": (0, False, False, 0, False, True), "feed ended, stop out": (0, False, True, 0),
             "feed ended, stop not confirmed": (0, False, False, 0, True), "stop not confirmed, devices not checked": (0, False, False, 0, True, True),
             # final review 67b7d25e S1 (NEXT 164): before the first slot read nothing is known either
             "ended, slot not read": (0, False, False, 0, False, False, True)}
    src = f"""
const fmt = (n) => String(n), out = {{}};
for (const [name, [n, live, halting, nets, unconfirmed = false, noDevs = false, checking = false]] of Object.entries({json.dumps(cases)})) {{
  const all = Array.from({{ length: n }}, () => ({{}})), s = {{ phase: {{ live }} }}, levels = 'x';
  {found}
  {parts}
  out[name] = parts[0].replace(/<[^>]+>/g, '').split(' Worst level')[0];
  out[name + ' level'] = parts[0].includes(' Worst level');
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    words = {k: v for k, v in out.items() if not k.endswith(" level")}
    assert words == {"live, none": "No devices yet · looking.", "live, three": "3 devices found on 2 networks.",
                     "stopping, none": "No devices yet.", "stopped, one": "1 device found on 1 network.", "ended, none": "No devices found.",
                     "ended, devices not checked": "Devices not checked.", "feed ended, stop out": "No devices yet.",
                     "feed ended, stop not confirmed": "No devices yet.", "stop not confirmed, devices not checked": "Devices not checked.",
                     "ended, slot not read": "No devices yet."}
    # the level ("Not checked in this scan." when no devices were listed) follows a count or "not checked", never "No devices"
    assert [k[:-6] for k, v in out.items() if k.endswith(" level") and v] == ["live, three", "stopped, one", "ended, devices not checked",
                                                                              "stop not confirmed, devices not checked"]
    assert "<b>Devices found" not in js


def test_one_stop_source_feeds_the_band_the_button_and_the_stop_box():
    u, js, css = UNCONF.read_text(), FRAME.read_text(), CSS.read_text()
    assert "export const stoppedHere = () => { try { return !spent && shown(STOPPED_LINE) && feedEnded() === true; } catch { return false; } };" in u
    assert "const stopConfirmed = () => !stopFailed() && stoppedHere() === true;" in js
    assert "runs: boot.site?.runs || [], navGroup, stopConfirmed,   // A3: page.js's Scan button hold ends on it" in js
    assert js.count("stoppedHere") == 2                                           # imported once, used once: no second test
    # the Stop's stopped line stays shown (the source the tests read through .hidden) but is never drawn: "Scan stopped" once
    assert '.ui-stop [data-stop-line="stopped"] { display: none; }' in css
    assert re.search(r'data-stop-line="stopped"[^{]*\{[^}]*display:\s*+(?!none)', css) is None
    stop = (UI.parents[1] / "static_analyst" / "scan" / "uistop.js").read_text()
    assert '<span class="ui-stop-line" data-stop-line="stopped" hidden>Scan stopped</span>' in stop   # unchanged: it still answers


def test_review_432344c0_lives_big_counter_says_none_only_at_a_real_end():
    """re-review 94dac4de..432344c0 item 3 MUST-1: the feed reads ended before the Stop answers; under "Stopping" or "Stop not
    confirmed" the big counter and its line never say "None" / "0 devices found."."""
    js = ATLAS.read_text()
    big = _line(js, "    else if (ended) fitBig(")
    i = js.index("      : ended ? (noDevs ? "); sub = js[i:js.index("\n", i)]
    assert sub.endswith("'));"); sub = sub[:-3]                       # set(hud.sub, esc(… : …)); without its two closers
    src = f"""
const fmt = (n) => String(n), M = {{ pl: (n, a, b) => `${{n}} ${{n === 1 ? a : b}}` }}, out = {{}};
for (const [name, [n, halting, unconfirmed, noDevs, checking = false]] of Object.entries({{ end: [0, false, false, false], stopping: [0, true, false, false],
    unconfirmed: [0, false, true, false], 'not checked': [0, true, false, true], two: [2, true, false, false], 'slot not read': [0, false, false, false, true] }})) {{
  const ended = true; let shown = null; const fitBig = (t) => {{ shown = t; }};
  if (false) ; {big}
  const line = (false ? '' {sub});
  out[name] = [shown, line];
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {"end": ["None", "0 devices found."], "stopping": ["—", "No devices yet."], "unconfirmed": ["—", "No devices yet."],
                   "not checked": ["—", "Devices: not checked in this scan."], "two": ["2", "2 devices found."],
                   "slot not read": ["—", "No devices yet."]}



def test_final_review_67b7d25e_s1_the_rail_says_none_only_once_the_slot_was_read():
    frame = FRAME.read_text()
    assert (": totals(s).devices == null ? 'Devices: not checked in this scan.' : stopping() || stopFailed() || !slotRead({ lan: LAN })"
            " ? 'None found yet in this scan.' : 'No devices were found in this scan.'); return; }") in frame


def test_review_873e80c2_must1_lives_key_says_yet_while_a_stop_is_out_or_not_read():
    """branch review c3604dae..873e80c2 MUST-1: with devices drawn and none (or some) levelled, the key said the final "No device has a
    known vulnerability or finding." / "None at the other levels." after a failed stop, during the stop and before the first slot read."""
    js = ATLAS.read_text()
    shown = _line(js, "    const shown = Object.keys(by)")
    i = js.index("    const levels = noDevs ? "); levels = js[i:js.index(";\n", i) + 1]
    src = f"""
const fmt = (n) => String(n), LEVEL_WORD = {{ critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }}, M = {{ pl: (n, a, b) => (n === 1 ? a : b) }}, out = {{}};
for (const [name, [isLive, halting, unconfirmed, checking, med]] of Object.entries({{ end: [false, false, false, false, 0],
    'end, one medium': [false, false, false, false, 1], live: [true, false, false, false, 0], stopping: [false, true, false, false, 0],
    'not confirmed': [false, false, true, false, 0], 'not read': [false, false, false, true, 1] }})) {{
  const noDevs = false, by = {{ critical: 0, high: 0, medium: med, low: 0 }}, leftAlone = 0, unsure = 0;
  {shown}
  {levels}
  out[name] = levels;
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {"end": "No device has a known vulnerability or finding.", "end, one medium": "1 Medium. None at the other levels.",
                   "live": "No worst level known yet.", "stopping": "No worst level known yet.", "not confirmed": "No worst level known yet.",
                   "not read": "1 Medium. None yet at the other levels."}, out
