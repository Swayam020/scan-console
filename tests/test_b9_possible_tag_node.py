"""Build 9, the pen's S5 + S4 (29 Nov, from the b9 honesty review): after the engine fix in build 8 many devices (the Wazuh dashboard
among them) carry ONLY "possible" matches (banner-only, client-side, disputed). Those devices have level 'none', so the map tag, the
legend row and the light's tooltip called them "Nothing found", which is false. The device card already follows v.possible.length
("No confirmed or likely vulnerability", map.js and frame.js); the tag, the legend and the tooltip now do too:
"Possible matches: check first", never "Nothing found".
S4: a device whose only matches have no score (level 'unknown') counts as a match in Live's headline, never under "No device has a
known vulnerability or finding". The same for possible-only devices, and Live's stub ("no known vulnerabilities matched", which shows
only when no confirmed or likely match was counted) says the possible matches are there to check.
The real lines of main.js run in node; the stop and hold words around them stay pinned in test_ui_nav_static.py."""
import json
import subprocess

import pytest

from node_timeout import NODE_TIMEOUT
import test_ui_settings_static as sts
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
ATLAS = UI / "dash" / "atlas" / "main.js"
SCENE = UI / "dash" / "atlas" / "scene.js"
MAP = UI / "pages" / "map.js"
POSS = "Possible matches: check first"


def _line(js, start):
    i = js.index(start)
    return js[i:js.index("\n", i)]


def _node(src):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_s5_a_possible_only_device_is_never_nothing_found_on_the_map_or_the_light():
    page, scene = MAP.read_text(), SCENE.read_text()
    # the device card's tag follows the card body's own rule (v.possible.length)
    assert (": r.level === 'none' ? (v.possible.length ? '<span class=\"mp-k possible\">Possible matches: check first</span>'"
            " : '<span class=\"mp-k none\">Nothing found</span> <span class=\"conf\">(we cannot see inside the device)</span>') :") in page
    # the legend: its own row, never counted under "Nothing found"
    assert "function bucket(r) { return r.status === 'fragile' ? 'fragile' : !r.lit ? r.status : r.level === 'none' && r.v?.possible?.length ? 'possible' : r.level; }" in page
    assert f"{{ k: 'possible', label: '{POSS}' }}, {{ k: 'none', label: 'Nothing found' }}" in page
    # the light's tooltip and spoken line (ui-1's line, one arm)
    assert (f": r.level === 'none' ? (r.v?.possible?.length ? '{POSS}' : 'Nothing found (we cannot see inside the device)') :") in scene
    css = (MAP.parent / "map.css").read_text()
    assert ".mp-k.possible { color: var(--steel); } .mp-k.possible::before { border-radius: 2.5px; background: transparent; box-shadow: inset 0 0 0 1.5px currentColor; }" in css


def _parts():
    js = ATLAS.read_text()
    i = js.index("    const head = "); head = js[i:js.index(";\n", i) + 1]
    lines = [_line(js, s) for s in ("    const yet = isLive", "    const worst = ", "    const worstUnsure = ", "    const nNoScore = ", "    const loose = ", "    const what = ")]
    i = js.index("    if (showStub) set(hud.stub, "); stub = js[i:js.index(");\n", i) + 2]
    return head, "\n  ".join(lines), stub


@sts.needs_node
def test_s4_s5_lives_headline_and_stub_count_unscored_and_possible_matches():
    head, lines, stub = _parts()
    src = f"""
const fmt = (n) => String(n), esc = (s) => s, LEVEL_WORD = {{ critical: 'critical', high: 'high', medium: 'medium', low: 'low' }}, out = {{}};
const M = {{ pl: (n, a, b) => (n === 1 ? a : b), matchingRan: () => true, capFirst: (s) => s, uncheckedWhy: () => 'why', ON_LAN: false }};
const ctx = {{ stopFailed: () => false, stopping: () => false }}, checkingSlot = () => false;
const dev = (level, possible = 0, status = 'done') => ({{ level, sure: level === 'none', lit: status !== 'fragile', status, v: {{ possible: Array(possible).fill({{}}) }} }});
const cases = {{
  'plain': [[dev('none'), dev('none')], 0],
  'one with no score': [[dev('unknown'), dev('none')], 0],
  'possible only': [[dev('none', 3), dev('none', 1), dev('none')], 4],
  'both': [[dev('unknown'), dev('none', 2), dev('none')], 2],
  'possible, some left alone': [[dev('none', 2), dev('none'), dev('none', 0, 'fragile')], 2],
  'possible, live': [[dev('none', 2), dev('none')], 2, true],
  'no score with possible rows too': [[dev('unknown', 2), dev('none', 1)], 3],
  'all left alone, possible': [[dev('none', 2, 'fragile'), dev('none', 0, 'fragile')], 2],
}};
for (const [name, [all, possible, live = false]] of Object.entries(cases)) {{
  const isLive = live, halting = false, unconfirmed = false, checking = false, noDevs = false, found = 'x', showStub = !live;
  const by = {{ critical: 0, high: 0, medium: 0, low: 0 }}, s = {{ phase: {{ live }} }}, t = {{ possible }};
  const checked = all.filter((r) => r.lit && r.status !== 'fragile');
  let stubHtml = null; const hud = {{ stub: 'stub' }}, set = (where, h) => {{ stubHtml = h; }};
  {lines}
  {head}
  {stub}
  out[name] = [head, stubHtml];
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {
        "plain": ["No device has a known vulnerability or finding.", "<b>No known vulnerabilities matched in this run.</b>"],
        "one with no score": ["No device has a scored vulnerability or finding; 1 device with a match that has no score.",
                              "<b>No known vulnerabilities matched in this run.</b>"],   # the stub is hidden then (t.matches > 0)
        "possible only": ["No device has a confirmed or likely vulnerability or finding; 2 devices with possible matches to check first.",
                          "<b>No confirmed or likely vulnerability matched; 4 possible matches to check first.</b>"],
        "both": ["No device has a confirmed or likely vulnerability with a score, or a finding; 1 device with a match that has no score, 1 device with possible matches to check first.",
                 "<b>No confirmed or likely vulnerability matched; 2 possible matches to check first.</b>"],
        "possible, some left alone": ["No confirmed or likely vulnerability or finding on the 2 devices checked; 1 device with possible matches to check first.",
                                      "<b>No confirmed or likely vulnerability matched on the 2 devices checked; 2 possible matches to check first.</b>"],
        "possible, live": ["No problem known yet.", None],
        "no score with possible rows too": ["No device has a confirmed or likely vulnerability with a score, or a finding; 1 device with a match that has no score, 2 devices with possible matches to check first.",
                                            "<b>No confirmed or likely vulnerability matched; 3 possible matches to check first.</b>"],   # the stub is hidden then (t.matches > 0)
        "all left alone, possible": ["No confirmed or likely vulnerability or finding; no device was fully checked. 1 device with possible matches to check first.",
                                     "<b>No confirmed or likely vulnerability matched: every device was left alone; 2 possible matches to check first.</b>"],
    }, out
