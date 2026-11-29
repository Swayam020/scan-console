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
def test_item2_the_same_devices_keep_one_size_and_one_middle_when_they_split_into_zones():
    for host in (HOST_1920, HOST_1366):
        one, four = _plan([22], host), _plan([1, 9, 9, 3], host)
        assert one["cell"] == four["cell"], (one["cell"], four["cell"])       # no re-form of the picture's scale
        mid = lambda p: ((p["zones"][0]["xl"] + p["zones"][-1]["xr"]) / 2, (min(z["top"] for z in p["zones"]) + max(z["bot"] for z in p["zones"])) / 2)
        (x1, y1), (x4, y4) = mid(one), mid(four)
        assert abs(x1 - x4) <= one["cell"] and abs(y1 - y4) <= one["cell"], (mid(one), mid(four))


@sts.needs_node
def test_item3_a_dense_block_in_the_free_scene_clear_of_the_cards():
    for host in (HOST_1920, HOST_1366):
        p = _plan([1, 9, 9, 3], host)
        assert p["cell"] >= 50, p["cell"]                                    # big lights, not a scattered field
        width = p["zones"][-1]["xr"] - p["zones"][0]["xl"]
        assert width <= 0.7 * (host["R"] - host["L"]), width                 # dense: never spread over the whole host
        pts = [pt for z in p["slots"] for pt in z]
        assert len(pts) == 22 and len({(round(x), round(y)) for x, y in pts}) == 22
        for x, y in pts:
            assert host["L"] <= x <= host["R"] and host["top"] <= y <= host["bot"], (x, y)
            for c in host["boxes"]:
                assert not (c["l"] < x < c["r"] and c["t"] < y < c["b"]), (x, y, c)


@sts.needs_node
def test_item3_each_zone_holds_its_own_devices_side_by_side():
    p = _plan([1, 9, 9, 3], HOST_1920)
    for i, z in enumerate(p["zones"]):
        for x, y in p["slots"][i]:
            assert z["xl"] <= x <= z["xr"] and z["top"] <= y <= z["bot"], (i, x, y, z)
    for a, b in zip(p["zones"], p["zones"][1:]):
        assert a["xr"] < b["xl"]                                             # a gap between neighbours


@sts.needs_node
def test_a_big_site_still_fits_and_a_tiny_first_paint_has_no_nan():
    big = _plan([120, 60, 40, 20], HOST_1920)
    assert big["cell"] >= 14 and _all_finite(big)
    tiny = _plan([22], {"L": 28, "R": -27, "W": 1, "top": 0, "bot": -60, "boxes": []})
    assert _all_finite(tiny), tiny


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
    assert "const FIELD = Boolean(opt.plane && opt.camera);" in js                   # Live only: the map keeps its plane layout
    assert "if (opt.plane) return FIELD ? layoutField(nets) : layoutPlane(nets);" in js
    lay = js[js.index("  function layoutField(nets) {"):js.index("  function sync() {")]
    assert "stK = stickBoxes(stK, " in lay and "stF = stickBoxes(stF, " in lay and "fieldPlan(" in lay
    assert "EASE_MS = 700, FIELD_EASE_MS = 1100," in js                                 # review SHOULD 1: the map keeps 700 ms
    assert "(now - r.t0) / (FIELD ? FIELD_EASE_MS : EASE_MS)" in js


def test_item3_a_zones_name_sits_just_over_its_zone():
    lay = SCENE.read_text()
    lay = lay[lay.index("  function layoutField(nets) {"):lay.index("  function sync() {")]
    assert "lx: (z.xl + z.xr) / 2, ly: z.top - 18" in lay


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
    plane = js[js.index("function layoutPlane(nets) {"):js.index("  function layoutField(nets) {")]
    assert "wz = Math.max(1, xr - xl - 24), dz0 = Math.max(1, bot - top0);" in plane


def test_item3_lives_ring_sits_close_round_the_block():
    js = SCENE.read_text()
    rb = js[js.index("  function ringBox() {"):js.index("  const ringSize = ")]
    assert "(FIELD ? 1.12 : 1.3) + (FIELD ? 34 : 50)" in rb and "(FIELD ? 1.08 : 1.18) + (FIELD ? 48 : 70)" in rb
