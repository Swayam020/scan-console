"""Build 9 item 1, bug part (Swayam 29 Nov 22:3x, shot 18: "the dots are outside of the circle"): Live's zone outline left dots
outside it. Two causes:
(a) at home the outline (zoneOutline) was an ellipse that only bounded each row's width: a block's corner lights fell outside it, and
    a light could sit 8 px past its column;
(b) in a turned view the outline was a different shape, an ellipse on the ground inscribed in the zone's box, whose corners (and,
    in perspective, its neighbour's box) it never covered, so dots fell outside and outlines crossed.
Now every light stays in its column, the outline grows (taller) until every light is inside it with a margin, and the outline is that
same ellipse taken to the ground point by point (d.poly), drawn through the camera like the lights: a light inside at home stays
inside from every view, and outlines that never meet at home never meet."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

SCENE = UI / "dash" / "atlas" / "scene.js"
JS = SCENE.read_text()


def _outline(cases):
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify({json.dumps(cases)}.map(([hp, cell, z]) => m.zoneOutline(hp, cell, z))));
}})();"""
    return _node(src)


def _grid(xl, xr, top, rows, cols):
    w = (xr - xl) / cols
    return [[xl + w * (c + .5), top + 60 * r] for r in range(rows) for c in range(cols)]


@sts.needs_node
def test_every_light_is_inside_its_outline_with_a_margin():
    z = {"xl": 500, "xr": 760}
    cases = [
        [_grid(500, 760, 600, 3, 3), 70, z],                                     # a block: its corners
        [[[500, 600], [760, 600], [500, 720], [760, 720], [630, 660]], 70, z],   # lights on the column's very edges
        [[[630, 640]], 70, z],                                                   # one light
        [_grid(500, 760, 600, 1, 4), 70, z],                                     # one row
        [_grid(100, 1300, 500, 4, 20), 30, {"xl": 100, "xr": 1300}],             # a big zone, small cells
    ]
    for (hp, cell, zz), e in zip(cases, _outline(cases)):
        for x, y in hp:
            assert abs((x - e["x"]) / e["rx"]) ** e["n"] + abs((y - e["y"]) / e["ry"]) ** e["n"] <= .87, (x, y, e)   # inside, in from the line


@sts.needs_node
def test_the_outline_points_lie_on_the_rounded_box():
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.outlinePts({{ x: 600, y: 400, rx: 120, ry: 50, n: 4 }})));
}})();"""
    pts = _node(src)
    assert len(pts) == 64
    for x, y in pts:
        assert abs(abs((x - 600) / 120) ** 4 + abs((y - 400) / 50) ** 4 - 1) < 1e-6


@sts.needs_node
def test_neighbouring_outlines_still_never_meet():
    room = {"L": 28, "R": 1338, "W": 1366, "top": 300, "bot": 470, "boxes": []}
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
const p = m.fieldPlan([9, 9, 4], {json.dumps(room)}), out = [];
for (const z of p.zones) {{
  const hp = [[z.xl, z.top], [z.xr, z.bot], [(z.xl + z.xr) / 2, (z.top + z.bot) / 2]];
  const e = m.zoneOutline(hp, p.cell, z); out.push([e.x - e.rx, e.x + e.rx]);
}}
console.log(JSON.stringify(out));
}})();"""
    out = _node(src)
    for a, b in zip(out, out[1:]):
        assert b[0] - a[1] >= 4, out                                                 # a visible gap between neighbours


def test_a_light_stays_in_its_column():
    lay = JS[JS.index("  function layoutField(nets) {"):JS.index("  function sync() {")]
    assert "const xc = Math.min(z.xr, Math.max(z.xl, xh)); hp.push([xc, yh]);" in lay and "z.xr + 8" not in lay


def test_the_outline_is_one_shape_on_the_ground_drawn_through_the_camera_in_every_view():
    lay = JS[JS.index("  function layoutField(nets) {"):JS.index("  function sync() {")]
    assert "poly: outlinePts(oe).map(([x, y]) => toGround(x, y))," in lay
    g = JS[JS.index("  function paintGround(g) {"):JS.index("  const hoodAt = ")]
    assert "polyPath(g, d.poly);" in g and "g.ellipse((d.oe.x" not in g                      # no separate home-only shape
    assert "function polyPath(g, pts) {" in JS and "const [sx, sy] = prj(x, z);" in JS
    tw = JS[JS.index("  function twinSVG(named = false) {"):JS.index("  function twin() {")]
    assert "d.poly.map(([x, z]) => `${PX(x, z)},${PY(x, z)}`).join(' ')" in tw
