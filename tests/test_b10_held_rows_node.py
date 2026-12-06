"""NEXT 251 follow-up (review 62db260d NEXT items 1 + 3, pen 30 Nov): the short "Not checked: no version was read" words and the Atlas
scene's not-checked reason follow a held Stop as the device card does (whyNot: a Stop's words first).
- model.notCheckedWord(v, state, held): held (the caller's unconfirmed.js words(ctx)?.why) comes first; the Devices rows, Changes,
  the map tag and frame.js (drawer + device table) pass it.
- the scene's rec.nover (tooltip, card, Live's "N not checked: …" count) takes opt.heldWhy first: the map passes words(ctx)?.why,
  Live its own signals in said()/words()'s order (its ctx has no lan: words(ctx) would read "checking" for good on the LAN view).
flow-2d is left as it is (pen: not live; NEXT). The real lines run in node, over the REAL unconfirmed.js words."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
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
  const ctx = c.liveCtx ? { stopFailed: () => c.failed, stopping: () => c.stopping, slotRead: () => c.read } : { lan: c.lan, stopFailed: () => c.failed, stopping: () => c.stopping, slotRead: () => c.read };
  const noVersionRead = () => c.nover, noVersionWhy = () => 'no version was read';
  const notCheckedWord = new Function('noVersionRead', 'noVersionWhy', L.ncw.replace('export const notCheckedWord = ', 'return '))(noVersionRead, noVersionWhy);
  const held = U.words(ctx)?.why;                                   // what the pages pass (map, Changes, Devices, frame)
  const word = notCheckedWord({}, {}, held);
  const checkingSlot = () => typeof ctx.slotRead === 'function' && !ctx.slotRead();
  const live = new Function('ctx', 'checkingSlot', 'WHY_UNCONF', 'WHY_STOPPING', 'CHECKING_WHY', L.live + ' return heldWhy();')(ctx, checkingSlot, U.WHY_UNCONF, U.WHY_STOPPING, U.CHECKING_WHY);
  const M = { noVersionRead, noVersionWhy };
  const nover = (hw, status) => new Function('M', 'v', 's', 'hw', 'status', `return { ${L.nover} }.nover;`)(M, {}, {}, hw, status);
  out[name] = { word, live, scene: nover(held || '', 'not-checked'), sceneLit: nover(held || '', 'done'), sceneChecking: nover(held || '', 'checking') };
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
             "nover": "nover: M.noVersionRead(v, s) ? (hw || M.noVersionWhy(s)) : status === 'not-checked' ? hw : ''"}
    assert lines["nover"] + "," in read("dash/atlas/scene.js")
    cases = {"failed": {"lan": True, "failed": True, "stopping": False, "read": True, "nover": True},
             "failed, version not the reason": {"lan": True, "failed": True, "stopping": False, "read": True, "nover": False},
             "stopping": {"lan": False, "failed": False, "stopping": True, "read": True, "nover": True},
             "slot not read": {"lan": False, "failed": False, "stopping": False, "read": False, "nover": True},
             "no hold": {"lan": True, "failed": False, "stopping": False, "read": True, "nover": True},
             "no hold, version not the reason": {"lan": True, "failed": False, "stopping": False, "read": True, "nover": False},
             "live ctx, LAN, no hold": {"liveCtx": True, "failed": False, "stopping": False, "read": True, "nover": True},
             "live ctx, failed and stopping": {"liveCtx": True, "failed": True, "stopping": True, "read": True, "nover": True},
             "live ctx, slot not read": {"liveCtx": True, "failed": False, "stopping": False, "read": False, "nover": True}}
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(cases), json.dumps(lines)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1]); w = out.pop("_")
    for name, why in {"failed": w["WHY_UNCONF"], "stopping": w["WHY_STOPPING"], "slot not read": w["CHECKING_WHY"]}.items():
        assert out[name] == {"word": f"Not checked: {why}", "live": why, "scene": why, "sceneLit": why, "sceneChecking": why}, (name, out[name])   # a no-version device: its own branch
    # review 76627d30 NIT 4: only a not-checked device carries the held why (a checked, fragile or being-checked one: nothing)
    assert out["failed, version not the reason"] == {"word": f"Not checked: {w['WHY_UNCONF']}", "live": w["WHY_UNCONF"], "scene": w["WHY_UNCONF"], "sceneLit": "", "sceneChecking": ""}
    assert out["no hold"] == {"word": f"Not checked: {NV}", "live": "", "scene": NV, "sceneLit": NV, "sceneChecking": NV}          # as before
    assert out["no hold, version not the reason"] == {"word": "Not checked", "live": "", "scene": "", "sceneLit": "", "sceneChecking": ""}   # as before
    # review 76627d30 NIT 2: Live's own ctx (no lan; frame passes slotRead({ lan: LAN }), true on the LAN view): never "checking" for
    # good; a failed Stop wins over stopping, as in said()
    assert out["live ctx, LAN, no hold"]["live"] == ""
    assert out["live ctx, failed and stopping"]["live"] == w["WHY_UNCONF"]
    assert out["live ctx, slot not read"]["live"] == w["CHECKING_WHY"]


def test_held_rows_every_caller_passes_the_held_why():
    assert "${esc(model.notCheckedWord(v, feed.state, hw?.()))}" in read("pages/devices.js")
    assert "k.hw = () => words(ctx)?.why;" in read("pages/devices.js")
    assert "${esc(model.notCheckedWord(v, s, words(ctx)?.why))}" in read("pages/changes.js")
    mp = read("pages/map.js")
    assert "M.notCheckedWord(v, s, words(ctx)?.why)" in mp and "heldWhy: () => words(ctx)?.why," in mp
    fr = read("frame.js")
    assert fr.count("model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why)") == 2
    # review 76627d30 NIT 3: no two-argument call left anywhere in the UI (any argument names, any file)
    bare = [(p.relative_to(UI).as_posix(), m.group(0)) for p in UI.rglob("*.js") for m in re.finditer(r"notCheckedWord\(\s*(?:[^,()]|\([^()]*\))+,\s*(?:[^,()]|\([^()]*\))+\)", p.read_text())]
    assert not bare, bare
    assert "enterWord: 'Press Enter to open.', heldWhy," in read("dash/atlas/main.js")
    assert "const hw = opt.heldWhy?.() || '';" in read("dash/atlas/scene.js")


# review 76627d30, pre-existing (pen 30 Nov): a Stop's change redraws the open device drawer and the fallback table at once
def test_a_stop_change_redraws_the_open_drawer_and_the_fallback_table():
    fr = read("frame.js")
    i = fr.index("function stopSignal() {"); body = fr[i:fr.index("\n}\n", i)]
    # review d1700b13 MUST-1 / SHOULD-1: only when the held words change (stopSignal runs on every Stop poll)
    assert "const hk = JSON.stringify(heldWords(PAGE_CTX) || null);\n  if (hk !== heldDrawn) { heldDrawn = hk; refreshDevice(); tableDraw?.(); }" in body
    assert body.count("refreshDevice()") == 1 and body.count("tableDraw?.()") == 1
    assert "function refreshDevice() {\n  if (!selected || !$('#drawer')?.classList.contains('on')) return;\n  drawerKeep = true; try { openDevice(selected); } finally { drawerKeep = false; }\n}" in fr
    od = fr[fr.index("function openDrawer(html) {"):fr.index("\n}\n", fr.index("function openDrawer(html) {"))]
    keep = od[od.index("if (drawerKeep) {"):od.index("lastFocus = document.activeElement;")]
    assert "lastFocus" not in keep and "classList.add('on')" not in keep            # a redraw never steals lastFocus or slides again
    assert "if (d.dataset.h === html) return;" in keep and "nb.scrollTop = top;" in keep
    assert "if (had && !d.contains(document.activeElement)) $('.close', d)?.focus({ preventScroll: true });" in keep
    # review d1700b13 SHOULD-2: "show all" wired once, delegated; openDevice adds no listener
    od2 = fr[fr.index("function openDevice(id) {"):fr.index("\n}\n", fr.index("function openDevice(id) {"))]
    assert "addEventListener" not in od2 and "const b = e.target.closest('#show-all'); if (!b) return;" in fr
    assert "function openDevice(id) {" in fr and "  selected = null; viz?.highlight?.(null);\n  openDrawer(`" in fr   # a CVE drawer: selected null, never redrawn as a device
