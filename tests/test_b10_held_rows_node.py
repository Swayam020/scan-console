"""NEXT 251 follow-up (review 62db260d NEXT items 1 + 3, pen 30 Nov): the short "Not checked: no version was read" words and the Atlas
scene's not-checked reason follow a held Stop as the device card does (whyNot: a Stop's words first).
- model.notCheckedWord(v, state, held): held (the caller's unconfirmed.js words(ctx)?.why) comes first; the Devices rows, Changes,
  the map tag and frame.js (drawer + device table) pass it.
- the scene's rec.nover (tooltip, card, Live's "N not checked: …" count) takes opt.heldWhy first: the map passes words(ctx)?.why,
  Live its own signals in said()/words()'s order (its ctx has no lan: words(ctx) would read "checking" for good on the LAN view).
flow-2d is left as it is (pen: not live; NEXT). The real lines run in node, over the REAL unconfirmed.js words."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
read = lambda rel: (UI / rel).read_text()
NV = "no version was read"


def _line(js, start):
    i = js.index(start)
    return js[i:js.index("\n", i)]


HARNESS = r"""
const [, , root, casesJson, linesJson] = process.argv;
globalThis.document = { querySelectorAll: () => [] };
const U = await import(root + '/pages/unconfirmed.js');
const L = JSON.parse(linesJson), out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const ctx = { lan: c.lan, stopFailed: () => c.failed, stopping: () => c.stopping, slotRead: () => c.read };
  const noVersionRead = () => c.nover, noVersionWhy = () => 'no version was read';
  const notCheckedWord = new Function('noVersionRead', 'noVersionWhy', L.ncw.replace('export const notCheckedWord = ', 'return '))(noVersionRead, noVersionWhy);
  const held = U.words(ctx)?.why;                                   // what the pages pass (map, Changes, Devices, frame)
  const word = notCheckedWord({}, {}, held);
  const checkingSlot = () => typeof ctx.slotRead === 'function' && !ctx.slotRead();
  const live = new Function('ctx', 'checkingSlot', 'WHY_UNCONF', 'WHY_STOPPING', 'CHECKING_WHY', L.live + ' return heldWhy();')(ctx, checkingSlot, U.WHY_UNCONF, U.WHY_STOPPING, U.CHECKING_WHY);
  const M = { noVersionRead, noVersionWhy };
  const nover = (hw, lit) => new Function('M', 'v', 's', 'hw', 'lit', `return { ${L.nover} }.nover;`)(M, {}, {}, hw, lit);
  out[name] = { word, live, scene: nover(held || '', false), sceneLit: nover(held || '', true) };
}
out._ = { WHY_UNCONF: U.WHY_UNCONF, WHY_STOPPING: U.WHY_STOPPING, CHECKING_WHY: U.CHECKING_WHY };
console.log(JSON.stringify(out));
"""


@needs_node
def test_held_rows_the_word_the_scene_and_live_say_the_real_stop_words(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    shutil.copy(UI / "pages" / "unconfirmed.js", tmp_path / "pages" / "unconfirmed.js")
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(HARNESS)
    lines = {"ncw": _line(read("model.js"), "export const notCheckedWord = ").rstrip(";"),
             "live": _line(read("dash/atlas/main.js"), "  const heldWhy = ").strip(),
             "nover": "nover: M.noVersionRead(v, s) ? (hw || M.noVersionWhy(s)) : !lit ? hw : ''"}
    assert lines["nover"] + "," in read("dash/atlas/scene.js")
    cases = {"failed": {"lan": True, "failed": True, "stopping": False, "read": True, "nover": True},
             "failed, version not the reason": {"lan": True, "failed": True, "stopping": False, "read": True, "nover": False},
             "stopping": {"lan": False, "failed": False, "stopping": True, "read": True, "nover": True},
             "slot not read": {"lan": False, "failed": False, "stopping": False, "read": False, "nover": True},
             "no hold": {"lan": True, "failed": False, "stopping": False, "read": True, "nover": True},
             "no hold, version not the reason": {"lan": True, "failed": False, "stopping": False, "read": True, "nover": False}}
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(cases), json.dumps(lines)],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1]); w = out.pop("_")
    for name, why in {"failed": w["WHY_UNCONF"], "stopping": w["WHY_STOPPING"], "slot not read": w["CHECKING_WHY"]}.items():
        assert out[name] == {"word": f"Not checked: {why}", "live": why, "scene": why, "sceneLit": why}, (name, out[name])
    assert out["failed, version not the reason"] == {"word": f"Not checked: {w['WHY_UNCONF']}", "live": w["WHY_UNCONF"], "scene": w["WHY_UNCONF"], "sceneLit": ""}
    assert out["no hold"] == {"word": f"Not checked: {NV}", "live": "", "scene": NV, "sceneLit": NV}          # as before
    assert out["no hold, version not the reason"] == {"word": "Not checked", "live": "", "scene": "", "sceneLit": ""}   # as before


def test_held_rows_every_caller_passes_the_held_why():
    assert "${esc(model.notCheckedWord(v, feed.state, hw?.()))}" in read("pages/devices.js")
    assert "k.hw = () => words(ctx)?.why;" in read("pages/devices.js")
    assert "${esc(model.notCheckedWord(v, s, words(ctx)?.why))}" in read("pages/changes.js")
    mp = read("pages/map.js")
    assert "M.notCheckedWord(v, s, words(ctx)?.why)" in mp and "heldWhy: () => words(ctx)?.why," in mp
    fr = read("frame.js")
    assert fr.count("model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why)") == 2
    for rel in ("pages/devices.js", "pages/changes.js", "pages/map.js", "frame.js"):
        assert "notCheckedWord(v, feed.state)" not in read(rel) and "notCheckedWord(v, s)" not in read(rel), rel   # no bare call left
    assert "enterWord: 'Press Enter to open.', heldWhy," in read("dash/atlas/main.js")
    assert "const hw = opt.heldWhy?.() || '';" in read("dash/atlas/scene.js")
