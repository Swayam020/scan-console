"""feat/ui-live-finish: Swayam's Live "finish pass" (29 Nov 20:56, his go "Yes, send all 7"; bar: atlas-target/2-live.png), items
1-6 (item 7, the view toolbar, is ui-3's). All Live only (scene.js FIELD); the map keeps its plane.
1 the field fills the view for a small site (a bigger cell, up to 96 px) and the horizon is soft, no hard line across the top;
2 a lit outline round each zone (build 9 frame C: each group a ring inside its network's ring, tests/test_ui_b9_nested_node.py);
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


def test_item1_the_horizon_is_soft_on_live():
    g = _fn("  function paintGround(g) {", "  const hoodAt = ")
    assert "if (!FIELD) { g.fillStyle = 'rgba(160,192,250,.24)'; g.fillRect(-W0, HOR, W0 * 3, 1.2); }" in g
    assert "FIELD ? HOR - 70 : HOR" in g
    assert "oy = Math.min(0, (H - H0 * sc) / 2) - (FIELD ? Math.round(H * .1) : 0);" in JS   # frame C: at every height


def test_item3_a_fragile_device_is_a_dim_dot_in_its_level_colour_in_its_ring():
    paint = _fn("  function paintOnce() {", "  // ---------- the words on the scene")
    assert "if (FIELD) { g.beginPath(); g.arc(sx, sy, 2.4 * s + 1.2, 0, 7); g.fillStyle = rgba(COL[r.level] || COL.unknown, .62); g.fill(); }" in paint


def test_item5_a_finished_scan_settles_with_a_gentle_pulse_on_critical_devices():
    assert "const calmOn = () => FIELD && !feed.state?.phase?.live && !rm?.matches && !document.hidden && [...recs.values()].some((r) => r.lit && r.level === 'critical');" in JS
    assert "CALM_MS = 100" in JS
    paint = _fn("  function paintOnce() {", "  // ---------- the words on the scene")
    assert "if (calm && r.lit && r.level === 'critical') " in paint
    assert "calmLast = now; paintOnce(); }" in JS                                          # review NIT 1


def test_item6_the_twin_fits_the_network_rings_with_the_groups_rings():
    """superseded in part by build 9 frame C (tests/test_ui_b9_nested_node.py): the twin fits the network rings and draws every ring."""
    tw = _fn("  function twinSVG(named = false) {", "  function twin() {")
    assert "const fit = FIELD && recs.size;" in tw and "netRings.length ? netRings.flatMap((n) => n.poly.map(" in tw
    assert "${arcs}${zones}${rings}${dots}${names}" in tw
    assert "r.status === 'fragile' ? (FIELD ? `<circle cx=\"${cx}\" cy=\"${cy}\" r=\"1.3\" fill=\"${COL[r.level] || COL.unknown}\" opacity=\"${dim(r) ? .2 : .7}\"/>` : '')" in tw


def test_item4_live_writes_the_worst_names_with_their_level():
    lab = _fn("  function labels() {", "  function unclash() {")
    assert "const tagIds = opt.tags ? opt.tags() : FIELD ? worstTags([...recs.values()], 8) : [];" in lab
    assert "FIELD ? `${r.name} · ${levelText(r).toLowerCase()}` : r.name" in lab
