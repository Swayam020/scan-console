"""Build 10 (Swayam 29 Nov 23:54 "top down doesnt cvoer it properly"; 23:56 "Dont make the circle so empty use the space properly").
Pen: "size the ring from its groups, then frame that ring in the free scene for every view". Pinned numerically on the shipped
scene.js (nestPlan and the pure camera: camBasis, camFlat, hostToGround, polysBox, fitCam), at 1366 and 1920, done (four groups)
and mid-scan (one group, devices still arriving):
- fill: the groups' area over the network ring's area above a floor (was 0.17 at 1920), the ring hugging the groups (margin);
- the names on one line and one baseline, every dot inside its group;
- Low and Top-down framed: the network ring's box (and its subnet's room over it) inside the free scene, between the side cards, under
  the subnet room below the horizon and over the step strip; every dot inside its group as seen through that camera;
- the field's progress is its network ring's own line (no second ring), and turned names sit by their own ring."""
import json
import math

import test_ui_settings_static as sts
from test_ui_b9_nested_node import GROUPS, GROUPS_17, LIVE_1366, LIVE_1920, JS, SCENE, _check, _plan
from test_uip_a3_one_stop_source_node import _node

ONE_1920 = [{"m": 22, "nameW": 170}]          # mid-scan: one group "Not identified yet", its devices still arriving
ONE_1366 = [{"m": 22, "nameW": 150}]
MID_FEW = [{"m": 5, "nameW": 170}]             # the first devices of a scan


def _area(rx, ry, n):
    return 4 * rx * ry * math.gamma(1 + 1 / n) ** 2 / math.gamma(1 + 2 / n)


def _fill(n):
    return sum(math.pi * g["a"] * g["b"] for g in n["groups"]) / _area(n["rx"], n["ry"], n["n"])


@sts.needs_node
def test_the_groups_fill_the_network_ring():
    for groups, room, floor in [(GROUPS, LIVE_1920, .28), (GROUPS_17, LIVE_1366, .28), (ONE_1920, LIVE_1920, .55), (ONE_1366, LIVE_1366, .5)]:
        p = _plan([{"groups": groups}], room)
        _check(p, room)                                                         # every dot inside, clear of the cards, subnet on its ring
        n = p["nets"][0]
        assert _fill(n) >= floor, (room["W"], len(groups), _fill(n))
        assert all(g["lines"] == 1 for g in n["groups"])                       # the names on one line
        assert len({round(g["base"], 3) for g in n["groups"] if abs(g["y"] - n["groups"][0]["y"]) < .01}) == 1   # one baseline a row


@sts.needs_node
def test_the_ring_hugs_its_groups_and_the_groups_are_readable():
    for groups, room in [(GROUPS, LIVE_1920), (GROUPS_17, LIVE_1366), (ONE_1920, LIVE_1920), (ONE_1366, LIVE_1366)]:
        n = _plan([{"groups": groups}], room)["nets"][0]
        xl, xr = min(g["x"] - g["w"] / 2 for g in n["groups"]), max(g["x"] + g["w"] / 2 for g in n["groups"])
        yt, yb = min(g["base"] - g["lh"] for g in n["groups"]), max(g["y"] + g["b"] for g in n["groups"])
        assert (n["rx"] - (xr - xl) / 2) / n["rx"] <= .2, ("side margin", room["W"], n["rx"], xl, xr)
        assert (n["ry"] - (yb - yt) / 2) / n["ry"] <= .42, ("top/bottom margin", room["W"], n["ry"], yt, yb)
        big = max(g["a"] for g in n["groups"])
        assert all(g["a"] >= .6 * big - .01 and 2 * g["a"] >= g["nameW"] - .01 for g in n["groups"])   # no tiny ring beside a big one


def _frame(groups, room, views=("low", "top")):
    """Live's numbers (scene.js): the scene 1440 x 900 scaled to the host; Live's horizon is where the room says (hz)."""
    W = room["W"]
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
const room = {json.dumps(room)}, W = room.W, sc = W / m.W0, HOR = 330, K = {{ CH: 250, HG: HOR - 700 }}, G = {{ ox: 0, oy: room.hz - HOR * sc, sc }};
const p = m.nestPlan([{{ groups: {json.dumps(groups)} }}], room), q = p.nets[0], g2 = (x, y) => m.hostToGround(x, y, K, G);
const ring = (cx, cy, a, b, n) => Array.from({{ length: 72 }}, (_, t) => g2(...m.ringPt(cx, cy, a, b, n, t / 36 * Math.PI)));
const net = ring(q.cx, q.cy, q.rx, q.ry, q.n), gs = q.groups.map((g) => ({{ poly: ring(g.x, g.y, g.a, g.b, 2), pts: g.pts.map(([dx, dy]) => g2(g.x + dx, g.y + dy)) }}));
const ext = gs.map((g) => {{ const xs = g.poly.map((p) => p[0]); return [Math.min(...xs), Math.max(...xs)]; }}), cz = q.groups.map((g) => g2(g.x, g.y)[1]);
const piv = [(Math.min(...ext.map((e) => e[0])) + Math.max(...ext.map((e) => e[1]))) / 2, cz.reduce((a, z) => a + z, 0) / cz.length];
const L = Math.max(28, Math.min(72, W * .04)), F = {{ l: Math.max(room.bl, L), r: Math.min(room.br, W - L), t: room.hz + 4 + room.NH, b: room.bot }};
const VIEWS = {{ low: {{ yaw: .42, tilt: -.06, k: .85 }}, top: {{ yaw: 0, tilt: 1.32, k: 1.05 }} }}, out = {{ F }};
for (const v of {json.dumps(list(views))}) {{
  const c = m.fitCam([net], VIEWS[v], piv, F, K, G), B = m.camBasis(c, piv, K), see = (pt) => {{ const s = m.camFlat(B, pt[0], pt[1], K); return s && [G.ox + s[0] * sc, G.oy + s[1] * sc]; }};
  out[v] = {{ c, box: m.polysBox([net], c, piv, K, G), groups: gs.map((g) => ({{ poly: g.poly.map(see), pts: g.pts.map(see) }})) }};
}}
console.log(JSON.stringify(out));
}})();"""
    return _node(src)


def _inside(pt, poly):
    x, y = pt
    hit = False
    for (x1, y1), (x2, y2) in zip(poly, poly[1:] + poly[:1]):
        if (y1 > y) != (y2 > y) and x < x1 + (y - y1) * (x2 - x1) / (y2 - y1):
            hit = not hit
    return hit


@sts.needs_node
def test_low_and_top_down_frame_the_whole_ring_in_the_free_scene_done_and_mid_scan():
    for groups, room in [(GROUPS, LIVE_1920), (GROUPS_17, LIVE_1366), (ONE_1920, LIVE_1920), (ONE_1366, LIVE_1366), (MID_FEW, LIVE_1366)]:
        r = _frame(groups, room)
        F = r["F"]
        for v in ("low", "top"):
            b = r[v]["box"]
            assert b, (v, room["W"], "part of the ring behind the eye")
            assert F["l"] - 1 <= b["l"] and b["r"] <= F["r"] + 1 and F["t"] - 1 <= b["t"] and b["b"] <= F["b"] + 1, (v, room["W"], len(groups), b, F)
            assert max((b["r"] - b["l"]) / (F["r"] - F["l"]), (b["b"] - b["t"]) / (F["b"] - F["t"])) >= .85, (v, room["W"], b, F)   # and fills it
            for g in r[v]["groups"]:
                assert all(p for p in g["poly"]) and all(p and _inside(p, g["poly"]) for p in g["pts"]), (v, room["W"], "a dot outside its group")


def test_the_field_progress_is_its_network_ring_line_not_a_second_ring():
    sw = JS[JS.index("  function sweep(g, still, now) {"):JS.index("  // Live (feat/ui-live-polish item 1")]
    assert "if (FIELD && netRings.length) {" in sw and "polyPath(g, p, true)" in sw
    assert "const progArcs = () => netRings.map((n) => n.arc(clamp(ringNow ?? 0, 0, 1)));" in JS
    assert "-Math.PI / 2 + 2 * Math.PI * p * i / m" in JS                                 # clockwise from the ring's top
    tw = JS[JS.index("  function twinSVG(named = false) {"):JS.index("  function twin() {")]
    assert "progArcs().map((p) => `<polyline points=" in tw                              # the twin the same


def test_turned_views_are_framed_and_follow_the_ring_and_names_keep_by_their_ring():
    assert "go(name) { if (!opt.camera) return; if (FIELD && (name === 'low' || name === 'top')) { fitFor = { [name]: fitView(VW[name]) }; goTo(fitFor[name]); return; }" in JS
    assert "if (held) { fitFor = { [held]: fitView(VW[held]) }; Object.assign(cam, fitFor[held]); }" in JS   # devices still arriving
    assert "const HG = FIELD ? HOR - FIELD_LIFT : HOR;" in JS and "s * MK]" in JS         # the field's ground; marks keep their size
    un = JS[JS.index("  function unclash() {"):JS.index("  function unclash() {") + 6000]
    assert "if (y0 - y > (FIELD ? 40 : 120)" in un and "e.dataset.under" in un and "e.dataset.alt" in un


def test_a_lone_group_name_sits_inside_its_ring_so_the_subnet_keeps_the_ring_top():
    # pen (b10, mid-1920 top): one group mid-scan: its name inside its own ring, the subnet centred alone on the network ring's line
    assert "solo: q.groups.length === 1," in JS and "if (V && FIELD && d.poly && d.solo) {" in JS
    assert "const dot = hit(box(x, y, w, h), dots, 2);" in JS and "e.dataset.in ?" not in JS   # and still steps off a light (review SHOULD 2)


@sts.needs_node
def test_a_lone_group_name_inside_its_ring_scales_with_the_ring_and_steps_out_of_a_tiny_one():
    # pen (b10 review SHOULD 1/2): the offset follows the projected ring's height; under ~90 px the name keeps its old spot over the ring
    src = f"""(async () => {{ const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify([[100, 160], [100, 189], [100, 200], [100, 220], [100, 400]].map(([t, b]) => m.soloNameY(t, b)))); }})();"""
    one, edge, low, low2, big = _node(src)
    assert one is None and edge is None                                   # one device: a ring ~60 px tall, the name stays over it
    assert low == 100 + 40 and low2 == 100 + 48                           # Low's squashed ring: 0.4 of its height, at most 48
    assert big == 100 + 48                                                # a full ring: the fixed 48 px below its top
    assert "const yo = ys.length ? soloNameY(toHost(0, Math.min(...ys))[1], toHost(0, Math.max(...ys))[1]) : null;" in JS
