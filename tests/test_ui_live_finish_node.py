"""feat/ui-live-finish: Swayam's Live "finish pass" (29 Nov 20:56, his go "Yes, send all 7"; bar: atlas-target/2-live.png), items
1-6 (item 7, the view toolbar, is ui-3's). All Live only (scene.js FIELD); the map keeps its plane.
1 the field fills the view for a small site (a bigger cell, up to 96 px) and the horizon is soft, no hard line across the top;
2 a lit outline round each zone, close to its devices, so neighbouring zones never overlap;
3 a fragile device is a dim dot in its level colour inside its dashed ring (not an empty circle);
4 name tags on the worst devices (critical, then high; at most 8): "name · critical";
5 a finished scan settles: critical devices pulse gently (a slow paint loop, never hidden or with reduced motion);
6 the 2D twin fits to the devices, with each zone's outline and the scene's colours."""
import json
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

SCENE = UI / "dash" / "atlas" / "scene.js"
JS = SCENE.read_text()


def _fn(start, end):
    return JS[JS.index(start):JS.index(end, JS.index(start))]


@sts.needs_node
def test_item4_the_worst_devices_get_tags_critical_first_at_most_eight():
    recs = ([{"id": f"c{i}", "level": "critical", "lit": True, "cves": i} for i in range(3)]
            + [{"id": f"h{i}", "level": "high", "lit": True, "cves": 50} for i in range(7)]
            + [{"id": "m", "level": "medium", "lit": True, "cves": 99}, {"id": "g", "level": "critical", "lit": False, "cves": 9}])
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.worstTags({json.dumps(recs)}, 8)));
}})();"""
    assert _node(src) == ["c2", "c1", "c0", "h0", "h1", "h2", "h3", "h4"]


@sts.needs_node
def test_item1_a_small_site_gets_a_big_cell_and_still_keeps_off_the_cards():
    room = {"L": 28, "R": 1892, "W": 1920, "top": 484, "bot": 922,
            "boxes": [{"l": 12, "r": 436, "t": -1e9, "b": 660}, {"l": 1504, "r": 1908, "t": -1e9, "b": 390}, {"l": 1584, "r": 1908, "t": 760, "b": 1e9}]}
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
const p = m.fieldPlan([1, 9, 9, 3], {json.dumps(room)});
console.log(JSON.stringify({{ cell: p.cell, w: p.zones[3].xr - p.zones[0].xl }}));
}})();"""
    out = _node(src)
    assert 84 <= out["cell"] <= 96 and out["w"] <= 0.7 * 1864, out


def test_item1_the_horizon_is_soft_on_live():
    g = _fn("  function paintGround(g) {", "  const hoodAt = ")
    assert "if (!FIELD) { g.fillStyle = 'rgba(160,192,250,.24)'; g.fillRect(-W0, HOR, W0 * 3, 1.2); }" in g
    assert "FIELD ? HOR - 70 : HOR" in g
    assert "oy = Math.min(0, (H - H0 * sc) / 2) - (FIELD && H >= 900 ? Math.round(H * .1) : 0);" in JS


def test_item2_each_zone_has_a_lit_outline_close_to_its_devices():
    g = _fn("  function paintGround(g) {", "  const hoodAt = ")
    assert "if (FIELD && dists.length > 1) for (const d of dists) {" in g and "g.ellipse((d.oe.x - ox) / sc, (d.oe.y - oy) / sc, d.oe.rx / sc, d.oe.ry / sc, 0, 0, Math.PI * 2);" in g
    lay = _fn("  function layoutField(nets) {", "  function sync() {")
    assert "const oe = zoneOutline(hp, cell, z);" in lay


@sts.needs_node
def test_item2_neighbouring_outlines_never_meet_even_with_lights_past_the_column_edge():
    """review SHOULD 1: a light may sit 8 px past its column (the clamp) plus jitter; the outline still stays in its half of the gap."""
    room = {"L": 28, "R": 1338, "W": 1366, "top": 300, "bot": 470, "boxes": []}
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
const p = m.fieldPlan([9, 9, 4], {json.dumps(room)}), out = [];
for (const z of p.zones) {{
  const hp = [[z.xl - 8, z.top], [z.xr + 8, z.bot], [(z.xl + z.xr) / 2, (z.top + z.bot) / 2]];
  const e = m.zoneOutline(hp, p.cell, z); out.push([e.x - e.rx, e.x + e.rx, z.xl, z.xr]);
}}
console.log(JSON.stringify({{ cell: p.cell, out }}));
}})();"""
    r = _node(src)
    for a, b in zip(r["out"], r["out"][1:]):
        assert a[1] < b[0], r                                                     # never touch
    for l, rt, xl, xr in r["out"]:
        assert l <= xl and rt >= xr, r                                            # still round its whole column


def test_item3_a_fragile_device_is_a_dim_dot_in_its_level_colour_in_its_ring():
    paint = _fn("  function paintOnce() {", "  // ---------- the words on the scene")
    assert "if (FIELD) { g.beginPath(); g.arc(sx, sy, 2.4 * s + 1.2, 0, 7); g.fillStyle = rgba(COL[r.level] || COL.unknown, .62); g.fill(); }" in paint


def test_item5_a_finished_scan_settles_with_a_gentle_pulse_on_critical_devices():
    assert "const calmOn = () => FIELD && !feed.state?.phase?.live && !rm?.matches && !document.hidden && [...recs.values()].some((r) => r.lit && r.level === 'critical');" in JS
    assert "CALM_MS = 100" in JS
    paint = _fn("  function paintOnce() {", "  // ---------- the words on the scene")
    assert "if (calm && r.lit && r.level === 'critical') " in paint
    assert "calmLast = now; paint(true); }" in JS and "if (calmOnly) return;" in JS          # review NIT 1


def test_item6_the_twin_fits_the_devices_with_zone_outlines():
    tw = _fn("  function twinSVG(named = false) {", "  function twin() {")
    assert "const fit = FIELD && recs.size;" in tw
    assert "const zones = FIELD && dists.length > 1 ? dists.map((d) => (d.oe ? `<ellipse cx=\"${X0(d.oe.x)}\"" in tw
    assert "${arcs}${zones}${rings}${dots}${names}" in tw
    assert "r.status === 'fragile' ? (FIELD ? `<circle cx=\"${cx}\" cy=\"${cy}\" r=\"1.3\" fill=\"${COL[r.level] || COL.unknown}\" opacity=\"${dim(r) ? .2 : .7}\"/>` : '')" in tw


def test_item4_live_writes_the_worst_names_with_their_level():
    lab = _fn("  function labels() {", "  function unclash() {")
    assert "const tagIds = opt.tags ? opt.tags() : FIELD ? worstTags([...recs.values()], 8) : [];" in lab
    assert "FIELD ? `${r.name} · ${levelText(r).toLowerCase()}` : r.name" in lab
