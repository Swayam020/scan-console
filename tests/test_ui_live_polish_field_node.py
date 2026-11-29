"""feat/ui-live-polish (Swayam 29 Nov 19:05 on build 5 Live, real run 20261129_185659: "Polishing needed very much"), items 1-3.
(1) While scanning every device was a hard aqua ring with a solid bar ("lollipops"): Live draws news in the last minute as a soft
    breathing ring of light with a thin beam fading upward, and a grey (still being checked) device as a soft glowing orb.
(2) The plane jumped: the zones were re-laid from the cards' live heights on every repaint (the step card's words change its
    height), and going from one zone to four re-formed the whole picture. Live's field (scene.js fieldPlan) keeps one cell size for
    the same devices however they are grouped, its card boxes never shrink while the host keeps its size (stickBoxes), and a
    device moving to a new place glides (FIELD_EASE_MS, Live only).
(3) At the end the devices sat small and scattered with their names far away: one dense block in the middle of the free scene,
    each zone's name just over its own zone.
Plus the 2D twin's NaN circles on a tiny first paint (ui-3's hunt): every size is clamped and a dot with no real place is left out.
The pure functions run in node from the shipped file."""
import json
import math
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

SCENE = UI / "dash" / "atlas" / "scene.js"

# build 9 frame C: the field's pure plan (fieldPlan) is gone; nestPlan's tests are in test_ui_b9_nested_node.py
HOST_1920 = {"L": 28, "R": 1892, "W": 1920, "top": 486, "bot": 922,
             "boxes": [{"l": 12, "r": 436, "t": -1e9, "b": 660}, {"l": 1504, "r": 1908, "t": -1e9, "b": 390},
                       {"l": 1584, "r": 1908, "t": 760, "b": 1e9}]}
HOST_1366 = {"L": 28, "R": 1338, "W": 1366, "top": 380, "bot": 620,
             "boxes": [{"l": 12, "r": 400, "t": -1e9, "b": 560}, {"l": 1040, "r": 1354, "t": -1e9, "b": 330},
                       {"l": 1080, "r": 1354, "t": 520, "b": 1e9}]}


def _plan(counts, room):
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
const p = m.fieldPlan({json.dumps(counts)}, {json.dumps(room)});
const slots = p.zones.map((z, i) => Array.from({{ length: {json.dumps(counts)}[i] }}, (_, j) => p.slot(i, j)));
console.log(JSON.stringify({{ cell: p.cell, rows: p.rows, zones: p.zones, slots }}));
}})();"""
    return _node(src)


def _all_finite(v):
    if isinstance(v, (int, float)):
        return math.isfinite(v)
    if isinstance(v, dict):
        return all(_all_finite(x) for x in v.values())
    if isinstance(v, list):
        return all(_all_finite(x) for x in v)
    return True


@sts.needs_node
def test_item2_card_boxes_never_shrink_while_the_host_keeps_its_size():
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
let s = m.stickBoxes([], [{{ l: 24, r: 424, t: -1e9, b: 600 }}]);
s = m.stickBoxes(s, [{{ l: 24, r: 424, t: -1e9, b: 430 }}]);             // the step card's words got shorter
s = m.stickBoxes(s, [{{ l: 24, r: 424, t: -1e9, b: 640 }}, {{ l: 1516, r: 1896, t: -1e9, b: 200 }}]);
console.log(JSON.stringify(s));
}})();"""
    assert _node(src) == [{"l": 24, "r": 424, "t": -1e9, "b": 640}, {"l": 1516, "r": 1896, "t": -1e9, "b": 200}]


def test_item2_live_uses_the_field_with_sticky_boxes_and_a_longer_glide():
    js = SCENE.read_text()
    assert "const FIELD = Boolean(opt.plane && (opt.camera || opt.nested));" in js   # Live, the map (camera: true) and a still glimpse (nested: true)
    assert "if (opt.plane) return FIELD ? layoutNet(nets) : layoutPlane(nets);" in js   # build 9 frame C: the nested rings
    lay = js[js.index("  function layoutNet(nets) {"):js.index("  function sync() {")]
    assert "stK = stickBoxes(stK, " in lay and "stF = stickBoxes(stF, " in lay and "nestPlan(" in lay
    assert "EASE_MS = 700, FIELD_EASE_MS = 1100," in js                                 # review SHOULD 1: the map keeps 700 ms
    assert "(now - r.t0) / (FIELD ? FIELD_EASE_MS : EASE_MS)" in js


def test_item1_news_is_a_soft_breathing_ring_with_a_fading_beam_and_grey_is_a_glowing_orb():
    js = SCENE.read_text()
    paint = js[js.index("  function paintOnce() {"):js.index("  // ---------- the words on the scene")]
    assert "if (FIELD) halo(g, sx, sy, s, r, t, still);" in paint
    assert "if (FIELD) orb(g, sx, sy, s, COL.wait, r, t, still);" in paint
    assert "if (r.status === 'fragile' && FIELD) orb(g, sx, sy, s, COL.fragile, r, t, still);" in paint
    h = js[js.index("  function halo("):js.index("  function orb(")]
    assert "createRadialGradient" in h and "createLinearGradient" in h and "stroke()" not in h   # no hard ring
    assert "still ? .85 : .6 + .4 * Math.sin(" in h                                      # breathes only while the scene moves


def test_the_twin_skips_a_dot_with_no_real_place_and_clamps_its_scale():
    js = SCENE.read_text()
    tw = js[js.index("  function twinSVG(named = false) {"):js.index("  function twin() {")]
    assert "Math.max(1, x1 - x0)" in tw and "Math.max(1, z1 - z0)" in tw
    assert "const k = Number.isFinite(x1 - x0) && Number.isFinite(z1 - z0) ? Math.min(" in tw   # no districts: scale 1 (fix-reader NIT 1)
    assert "if (!Number.isFinite(Number(cx)) || !Number.isFinite(Number(cy))) return '';" in tw
    plane = js[js.index("function layoutPlane(nets) {"):js.index("  function layoutNet(nets) {")]
    assert "wz = Math.max(1, xr - xl - 24), dz0 = Math.max(1, bot - top0);" in plane


def test_item3_lives_ring_sits_close_round_the_block():
    js = SCENE.read_text()
    rb = js[js.index("  function ringBox() {"):js.index("  const ringSize = ")]
    assert "(FIELD ? 1.12 : 1.3) + (FIELD ? 34 : 50)" in rb and "(FIELD ? 1.08 : 1.18) + (FIELD ? 48 : 70)" in rb
