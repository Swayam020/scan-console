"""Build 9 honesty items 9, 10 and 12 (ui-4's sweep of run 20261129_221825, /data/agentic/briefs/ui-build/ui-4-b9-honesty.md; pen
29 Nov). Final words the inside scan cannot back up as written:
 9. "Nothing found" for a probed device with no open port: the map's device tag, its legend row and the light's tooltip now carry the
    qualifier frame.js already uses, "(we cannot see inside the device)".
10. Live's headline "No device has a known vulnerability or finding." counted the fragile devices that were never probed (and any not
    checked): when not every device was checked it says "on the N devices checked".
12. Live's stub "No known vulnerabilities matched in this run." gets the same qualifier.
The real lines of main.js run in node over: every device checked, some left alone, none checked. The stop and hold words around them
(stopFailed / stopping / checkingSlot, "so far", "yet") are unchanged and stay pinned in test_ui_nav_static.py and test_static_ui.py."""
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
QUAL = "(we cannot see inside the device)"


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


def test_item9_nothing_found_carries_the_qualifier_on_the_map_and_the_light():
    page, scene = MAP.read_text(), SCENE.read_text()
    assert f" : '<span class=\"mp-k none\">Nothing found</span> <span class=\"conf\">{QUAL}</span>') :" in page   # b9 S5: after the possible arm   # the device card's tag
    # the legend row: the same words, said for one device or for several
    assert ("<li><span class=\"mp-lab\"><span class=\"mp-k ${x.k}\">${esc(x.label)}</span>${x.k === 'none' ? "
            "`<span class=\"mp-unsure mp-q\">(we cannot see inside ${by.none === 1 ? 'the device' : 'these devices'})</span>` : x.k === 'not-checked' && ncWhy ? `<span class=\"mp-unsure mp-q\">(${esc(ncWhy)})</span>` : ''}</span>") in page   # NEXT 251: ncWhy
    assert f" : 'Nothing found {QUAL}') :" in scene   # b9 S5: after the possible arm        # the light's tooltip and spoken line (ui-1's OK, 29 Nov)
    assert "'Nothing found'" not in scene and ">Nothing found</span>'" not in page   # no bare final word left
    css = (MAP.parent / "map.css").read_text()
    assert ".mp-legend .mp-q { display: block; font-weight: 400; padding-left: 18px; }" in css


def _head_and_stub():
    js = ATLAS.read_text()
    i = js.index("    const head = "); head = js[i:js.index(";\n", i) + 1]
    yet = _line(js, "    const yet = isLive")
    worst = _line(js, "    const worst = ")
    unsure = _line(js, "    const worstUnsure = ") + "\n  " + _line(js, "    const nNoScore = ") + "\n  " + _line(js, "    const loose = ") + "\n  " + _line(js, "    const what = ")   # b9 S4/S5
    i = js.index("    if (showStub) set(hud.stub, "); stub = js[i:js.index(");\n", i) + 2]   # two lines: up to its closing ");"
    return head, yet, worst, unsure, stub


@sts.needs_node
def test_items10_and_12_the_end_words_say_how_many_devices_were_checked():
    head, yet, worst, unsure, stub = _head_and_stub()
    src = f"""
const fmt = (n) => String(n), esc = (s) => s, LEVEL_WORD = {{ critical: 'critical', high: 'high', medium: 'medium', low: 'low' }}, out = {{}};
const M = {{ pl: (n, a, b) => (n === 1 ? a : b), matchingRan: () => true, capFirst: (s) => s, uncheckedWhy: () => 'why', ON_LAN: false }};
const ctx = {{ stopFailed: () => false, stopping: () => false }}, checkingSlot = () => false;
// review 0b57c0af NIT 7: a live run with some left alone keeps "yet" (no stub); unlit devices not checked count as not checked
for (const [name, [nAll, nChecked, live = false, rest = 'fragile']] of Object.entries({{ 'all checked': [5, 5], 'one checked': [3, 1], 'some left alone': [22, 5],
    'none checked': [4, 0], 'live, some left alone': [22, 5, true], 'unlit, not fragile': [4, 2, false, 'not-checked'] }})) {{
  const isLive = live, halting = false, unconfirmed = false, checking = false, noDevs = false, found = 'x', showStub = !live;
  const by = {{ critical: 0, high: 0, medium: 0, low: 0 }}, s = {{ phase: {{ live }} }}, t = {{ possible: 0 }};
  const all = Array.from({{ length: nAll }}, (_, k) => ({{ level: 'none', sure: true, lit: k < nChecked, status: k < nChecked ? 'done' : rest }}));
  const checked = all.filter((r) => r.lit && r.status !== 'fragile');
  let stubHtml = null; const hud = {{ stub: 'stub' }}, set = (where, h) => {{ stubHtml = h; }};
  {yet}
  {worst}
  {unsure}
  {head}
  {stub}
  out[name] = [head, stubHtml];
}}
console.log(JSON.stringify(out));"""
    out = _node(src)
    assert out == {
        "all checked": ["No device has a known vulnerability or finding.", "<b>No known vulnerabilities matched in this run.</b>"],
        "one checked": ["No known vulnerability or finding on the 1 device checked.", "<b>No known vulnerabilities matched on the 1 device checked.</b>"],
        "some left alone": ["No known vulnerability or finding on the 5 devices checked.", "<b>No known vulnerabilities matched on the 5 devices checked.</b>"],
        "none checked": ["No known vulnerability or finding; no device was fully checked.", "<b>No known vulnerabilities matched: every device was left alone, so there was little to match.</b>"],
        "live, some left alone": ["No problem known yet.", None], "unlit, not fragile": ["No known vulnerability or finding on the 2 devices checked.", "<b>No known vulnerabilities matched on the 2 devices checked.</b>"],
    }, out
