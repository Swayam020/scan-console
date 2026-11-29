"""Build 9 frame C (Swayam 29 Nov 22:44: "One big network circle with the subnet and those other circles in it so that further when
we scan complicated networks it will be helpful"; his OK 22:56 on C-live-1920: "ok build with the first but make sure they are
properly alligned"). Live, the map and the 2D twin share one layout (scene.js nestPlan, pure, run here in node from the shipped file):
- each network one ring, its subnet over it, on it and below the horizon, inside the scene;
- its groups' rings inside it in one row (two rows only when one row would be too small to read), every dot inside its group;
- the group names on one baseline, the rings evenly spaced and vertically centred in the network ring;
- the network ring centred between the cards and clear of every card, button and the twin (the view toolbar at 1920);
- a list of networks: more sit side by side, each its own ring."""
import json
import math

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

SCENE = UI / "dash" / "atlas" / "scene.js"
JS = SCENE.read_text()
CSS = (UI / "dash" / "atlas" / "style.css").read_text()

GROUPS = [{"m": 1, "nameW": 100}, {"m": 9, "nameW": 84}, {"m": 9, "nameW": 205, "nameW2": 125, "LH2": 62},
          {"m": 3, "nameW": 180, "nameW2": 130, "LH2": 62}]   # run 221825's four groups (two lines: "Printers and / cameras")
LIVE_1920 = {"W": 1920, "hz": 160, "bot": 879, "bl": 424, "br": 1571, "LH": 40, "NH": 26, "NW": 250,          # measured on the replay
             "boxes": [{"l": 24, "r": 424, "t": -1e9, "b": 468}, {"l": 1516, "r": 1896, "t": -1e9, "b": 206},
                       {"l": 1571, "r": 1904, "t": 730, "b": 1e9}, {"l": 1588, "r": 1904, "t": 774, "b": 1e9}]}
GROUPS_17 = [{"m": 1, "nameW": 93}, {"m": 9, "nameW": 80}, {"m": 9, "nameW": 183, "nameW2": 114, "LH2": 53},
             {"m": 3, "nameW": 161, "nameW2": 112, "LH2": 53}]   # a laptop: the names at 17 px (style.css, max-width 1500px)
LIVE_1366 = {"W": 1366, "hz": 180, "bot": 567, "bl": 424, "br": 1017, "LH": 34, "NH": 26, "NW": 215,
             "boxes": [{"l": 24, "r": 424, "t": -1e9, "b": 468}, {"l": 962, "r": 1342, "t": -1e9, "b": 206},
                       {"l": 1017, "r": 1350, "t": 418, "b": 1e9}, {"l": 1034, "r": 1350, "t": 462, "b": 1e9}]}


def _plan(nets, room):
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.nestPlan({json.dumps(nets)}, {json.dumps(room)})));
}})();"""
    return _node(src)


def _ell(px, py, cx, cy, rx, ry, n=2):
    return abs((px - cx) / rx) ** n + abs((py - cy) / ry) ** n


def _pt(cx, cy, rx, ry, n, a):
    c, s = math.cos(a), math.sin(a)
    return cx + math.copysign(abs(c) ** (2 / n), c) * rx, cy + math.copysign(abs(s) ** (2 / n), s) * ry


def _check(p, room):
    W, M = room["W"], 10
    for n in p["nets"]:
        cx, cy, rx, ry, en = n["cx"], n["cy"], n["rx"], n["ry"], n["n"]
        assert en in (2, 2.5, 3, 4)
        # every dot inside its group, every group (and its name) inside its network
        for g in n["groups"]:
            assert len(g["pts"]) == g["m"]
            for dx, dy in g["pts"]:
                assert _ell(g["x"] + dx, g["y"] + dy, g["x"], g["y"], g["a"], g["b"]) < .95, (g, dx, dy)
            for t in range(72):
                a = t / 36 * math.pi
                assert _ell(g["x"] + math.cos(a) * g["a"], g["y"] + math.sin(a) * g["b"], cx, cy, rx, ry, en) < 1, g
            for px in (g["x"] - g["nameW"] / 2, g["x"] + g["nameW"] / 2):
                for py in (g["base"], g["base"] - g["lh"]):
                    assert _ell(px, py, cx, cy, rx, ry, en) < 1, ("name outside the network ring", g)
            assert abs(g["base"] - (g["y"] - g["rowB"] - 6)) < .01                    # the name sits on its own row's rings
        # the subnet: centred on the ring's top line, below the horizon, inside the scene, over every name
        lx, ly = n["lab"]
        assert abs(ly - (cy - ry)) < .01 and abs(lx - cx) < .01
        assert ly - room["NH"] / 2 >= room["hz"] + 4, (ly, room["hz"])
        assert all(ly + room["NH"] / 2 < g["base"] - g["lh"] for g in n["groups"])
        assert room["NW"] / 2 + 8 <= lx <= W - 8 - room["NW"] / 2
        # clear of every card, button and the twin, and inside the scene
        assert cx - rx >= 28 - .01 and cx + rx <= W - 28 + .01 and cy + ry <= room["bot"] + .01
        for b in room["boxes"]:
            for t in range(360):
                x, y = _pt(cx, cy, rx, ry, en, t / 180 * math.pi)
                assert not (b["l"] - M + 1 < x < b["r"] + M - 1 and b["t"] - M + 1 < y < b["b"] + M - 1), ("ring meets a box", b, x, y)
            for x in (b["l"], b["r"]):
                for y in (max(b["t"], -1e5), min(b["b"], 1e5)):
                    assert _ell(x, y, cx, cy, rx, ry, en) > 1, ("a box corner inside the ring", b)
            assert not (b["l"] < lx + room["NW"] / 2 and lx - room["NW"] / 2 < b["r"] and b["t"] < ly + room["NH"] / 2 and ly - room["NH"] / 2 < b["b"]), ("subnet on a box", b)


def _rows(n):
    rows = {}
    for g in n["groups"]:
        rows.setdefault(round(g["y"], 3), []).append(g)
    return [sorted(r, key=lambda g: g["x"]) for _, r in sorted(rows.items())]


@sts.needs_node
def test_live_1920_is_one_row_aligned_centred_and_clear_of_the_toolbar():
    p = _plan([{"groups": GROUPS}], LIVE_1920)
    _check(p, LIVE_1920)
    n = p["nets"][0]
    assert p["cols"] == 4 and len(_rows(n)) == 1 and n["n"] in (2, 2.5, 3, 4)           # his pick: the four rings in one row; build 10: a ring that hugs them
    assert len({round(g["base"], 3) for g in n["groups"]}) == 1                         # one baseline for the names
    assert all(abs(g["y"] - n["cy"]) < .01 for g in n["groups"])                       # vertically centred in the network ring
    r = _rows(n)[0]
    gaps = [(b["x"] - b["w"] / 2) - (a["x"] + a["w"] / 2) for a, b in zip(r, r[1:])]
    assert max(gaps) - min(gaps) < .01 and min(gaps) > 0, gaps                          # evenly spaced
    assert abs((r[0]["x"] - r[0]["w"] / 2 + r[-1]["x"] + r[-1]["w"] / 2) / 2 - n["cx"]) < .01   # the row centred in the ring
    assert abs(n["cx"] - (LIVE_1920["bl"] + LIVE_1920["br"]) / 2) < .01                  # the ring centred between the cards
    assert n["rx"] >= 500 and p["u"] >= 40, (n["rx"], p["u"])                            # big: it fills the free scene


@sts.needs_node
def test_live_1366_stays_aligned_whichever_rows_it_takes():
    p = _plan([{"groups": GROUPS_17}], LIVE_1366)
    _check(p, LIVE_1366)
    n = p["nets"][0]
    rows = _rows(n)
    assert p["u"] >= 18, p["u"]
    for r in rows:
        assert len({round(g["base"], 3) for g in r}) == 1                               # one baseline per row
    cols = [[g["x"] for g in r] for r in rows if len(r) == p["cols"]]
    for c in cols[1:]:
        assert all(abs(a - b) < .01 for a, b in zip(c, cols[0]))                        # columns line up between rows
    mid = (rows[0][0]["y"] + rows[-1][0]["y"]) / 2
    assert abs(mid - n["cy"]) < .01                                                      # the rows centred in the network ring
    assert abs(n["cx"] - (LIVE_1366["bl"] + LIVE_1366["br"]) / 2) < .01


@sts.needs_node
def test_one_row_unless_it_is_too_small_to_read():
    wide = dict(LIVE_1920, boxes=[])
    assert _plan([{"groups": GROUPS}], wide)["cols"] == 4
    narrow = dict(LIVE_1920, bl=700, br=1220, boxes=[{"l": 0, "r": 688, "t": -1e9, "b": 1e9}, {"l": 1232, "r": 1920, "t": -1e9, "b": 1e9}])
    p = _plan([{"groups": GROUPS}], narrow)
    _check(p, narrow)
    assert p["cols"] == 2 and p["u"] >= 20, p                                            # 2 x 2 when one row would be tiny


@sts.needs_node
def test_more_networks_sit_side_by_side_each_its_own_ring():
    nets = [{"groups": GROUPS[:2]}, {"groups": GROUPS[2:]}, {"groups": [{"m": 30, "nameW": 120}]}]
    p = _plan(nets, LIVE_1920)
    _check(p, LIVE_1920)
    ns = sorted(p["nets"], key=lambda n: n["cx"])
    assert len(ns) == 3
    for a, b in zip(ns, ns[1:]):
        assert a["cx"] + a["rx"] < b["cx"] - b["rx"]                                       # never touch
    assert len({round(n["cy"], 3) for n in ns}) == 1


@sts.needs_node
def test_a_big_group_and_a_tiny_first_paint():
    big = _plan([{"groups": [{"m": 200, "nameW": 120}, {"m": 3, "nameW": 90}]}], LIVE_1920)
    _check(big, LIVE_1920)
    tiny = _plan([{"groups": GROUPS}], {"W": 1, "hz": 0, "bot": -60, "bl": 0, "br": 1, "boxes": []})
    assert "nan" not in json.dumps(tiny).lower() and "null" not in json.dumps(tiny), tiny


@sts.needs_node
def test_the_worst_sits_in_the_middle_then_orbits_of_6_12_18():
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify([m.orbitSlots(1), m.orbitSlots(9), m.orbitSlots(22)]))
}})();"""
    one, nine, many = _node(src)
    assert one["pts"] == [[0, 0]] and nine["pts"][0] == [0, 0] and len(nine["pts"]) == 9 and nine["rings"] == 2
    assert many["rings"] == 3
    for k, (x, y) in enumerate(nine["pts"][1:7]):
        assert abs(math.hypot(x, y / .5) - 1) < 1e-6                                    # the first orbit: 6 at unit radius


def test_live_the_map_and_the_twin_draw_the_same_nested_rings():
    assert "if (opt.plane) return FIELD ? layoutNet(nets) : layoutPlane(nets);" in JS
    lay = JS[JS.index("  function layoutNet(nets) {"):JS.index("  function sync() {")]
    assert "nestPlan(" in lay and "toGround(" in lay
    assert ".sort((a, b) => rankOf(a) - rankOf(b) || byFound(a, b))" in lay                  # the worst first: the middle of its group
    g = JS[JS.index("  function paintGround(g) {"):JS.index("  const hoodAt = ")]
    assert "for (const n of netRings)" in g and "polyPath(g, n.poly)" in g and "polyPath(g, d.poly)" in g
    tw = JS[JS.index("  function twinSVG(named = false) {"):JS.index("  function twin() {")]
    assert "netRings.map((n) => `<polygon points=" in tw and "dists.map((d) => `<polygon points=" in tw
    lab = JS[JS.index("  function labels() {"):JS.index("  function unclash() {")]
    assert 'class="at-lab at-net"' in lab


def test_the_subnet_keeps_its_slash():
    """C-live-1366: the subnet's slash read as a space in the display face: the subnet is set in the mono face."""
    assert ".at-lab.at-net b { font-family: var(--d3-mono);" in CSS


@sts.needs_node
def test_a_name_wider_than_its_ring_takes_two_lines_and_the_ring_holds_it():
    """review SHOULD 5: the two-line name is the plan's (lines, nameW2, LH2), so the network ring is sized round the taller block.
    build 10: names wrap only when one-line rings would be under NEST.READ and wrapping fits them bigger."""
    room = dict(LIVE_1366, bot=LIVE_1366["bot"] - 70)                                 # one-line rings would be under READ here, and wrapping fits them bigger
    p = _plan([{"groups": GROUPS_17}], room)
    _check(p, room)
    by = {g["m"]: g for g in p["nets"][0]["groups"] if g["m"] != 9}
    two = [g for g in p["nets"][0]["groups"] if g["lines"] == 2]
    assert two and all(g["nameW"] < 2 * g["a"] or g["nameW"] == g["w"] for g in two)
    assert all(g["lh"] == 53 for g in two) and all(g["lh"] == 34 for g in p["nets"][0]["groups"] if g["lines"] == 1)
    assert by[1]["lines"] == 1                                                            # "Endpoints" is one word: one line


@sts.needs_node
def test_no_room_clear_of_the_boxes_still_keeps_under_the_horizon_over_the_floor_inside_the_host():
    """review SHOULD 3: boxes over the whole host (nothing clears them): the rings still keep the horizon, the floor and the host's edges."""
    room = dict(LIVE_1366, boxes=[{"l": 0, "r": 1366, "t": -1e9, "b": 1e9}])
    p = _plan([{"groups": GROUPS_17}], room)
    n = p["nets"][0]
    assert p["u"] > 0 and n["cx"] - n["rx"] >= 28 - .01 and n["cx"] + n["rx"] <= 1366 - 28 + .01
    assert n["cy"] + n["ry"] <= room["bot"] + .01 and n["lab"][1] - room["NH"] / 2 >= room["hz"] + 4 - .01


@sts.needs_node
def test_a_network_with_no_group_has_no_ring_and_a_tiny_host_stays_bounded():
    """review SHOULD 6."""
    assert _plan([{"groups": []}], LIVE_1366) == {"u": 0, "cols": 0, "nets": []}
    p = _plan([{"groups": []}, {"groups": GROUPS_17}], LIVE_1366)
    assert len(p["nets"]) == 1
    tiny = _plan([{"groups": GROUPS}], {"W": 1, "hz": 0, "bot": -60, "bl": 0, "br": 1, "boxes": []})
    assert all(abs(v) < 1e5 for n in tiny["nets"] for v in (n["cx"], n["cy"], n["rx"], n["ry"]))


def test_the_plan_and_the_fonts_are_kept_while_their_inputs_hold_and_a_turned_subnet_stays_under_the_horizon():
    """review BLOCKER 1 and SHOULD 4."""
    lay = JS[JS.index("  function layoutNet(nets) {"):JS.index("  function sync() {")]
    assert "if (fontMemo?.k !== fk) fontMemo = { k: fk, f: nameFonts(ws) };" in lay
    assert "if (planMemo?.k !== pk) planMemo = { k: pk, p: nestPlan(...pin) };" in lay
    lab = JS[JS.index("  function labels() {"):JS.index("  function unclash() {")]
    assert "toHost(p[0], Math.max(p[1], V.hz + 18 / sc))" in lab


def test_a_possible_only_light_is_steel_and_the_key_names_it_apart_from_nothing_found():
    """pen 29 Nov (b9 S5 leftovers): a possible-only device is drawn in the possible (steel) colour of the map legend, never the 'none'
    green, in the scene and the twin; the key gives it its own row and keeps 'Nothing found (we cannot see inside the device)' for none."""
    assert "possible: tok('--steel', '#B4BFCC') };" in JS
    assert "const lc = (r) => (r.level === 'none' && r.v?.possible?.length ? COL.possible : COL[r.level] || COL.unknown);" in JS
    assert JS.count("COL[r.level]") == 1                                              # every light, dot and twin mark goes through lc
    assert "g.fillStyle = rgba(lc(r), .62)" in JS and "const c = lc(r), a = r.sure" in JS
    tw = JS[JS.index("  function twinSVG(named = false) {"):JS.index("  function twin() {")]
    assert tw.count('fill="${lc(r)}"') == 2 and 'stroke="${lc(r)}"' in tw
    key = (SCENE.parent / "key.js").read_text()
    assert "possible: 'var(--steel, #B4BFCC)' };" in key
    assert "['possible', 'Possible matches: check first'], ['none', 'Nothing found (we cannot see inside the device)']];" in key
    assert "'Nothing found']" not in key


@sts.needs_node
def test_build10_names_stay_on_one_line_at_1366_when_the_rings_stay_readable():
    """pen build 10 item 2: at 1366 'Printers and cameras' and 'Not identified yet' keep one line, since the rings still read (u >= READ)."""
    p = _plan([{"groups": GROUPS_17}], LIVE_1366)
    _check(p, LIVE_1366)
    gs = p["nets"][0]["groups"]
    assert all(g["lines"] == 1 and g["lh"] == 34 for g in gs) and p["u"] >= 20
    assert all(g["w"] >= g["nameW"] for g in gs)                                    # the column is as wide as its one-line name


MAP_1920 = {"W": 1920, "hz": 201, "bot": 700, "LH": 40, "NH": 26, "NW": 250,         # the map at 1920 (render 931f4baf): nothing beside the ground on the left
            "br": 1625, "boxes": [{"l": 24, "r": 663, "t": -1e9, "b": 185}, {"l": 1625, "r": 1895, "t": -1e9, "b": 409},
                                  {"l": 1580, "r": 1895, "t": 726, "b": 1e9}, {"l": 1597, "r": 1895, "t": 842, "b": 1e9}]}


@sts.needs_node
def test_build10_the_map_ring_keeps_off_the_screen_edge_under_the_filter_card():
    """pen build 10 item 1: on the map at 1920 the ring sat 30 px off the left edge, under the filter card; it now keeps NEST.EDGE (72) off
    each side (4% of a narrower host, never under 28), as it keeps the floor off the device card."""
    p = _plan([{"groups": GROUPS}], MAP_1920)
    _check(p, MAP_1920)
    n = p["nets"][0]
    assert n["cx"] - n["rx"] >= 72 - .01 and n["cx"] + n["rx"] <= 1625 + .01
    assert len({round(g["base"], 3) for g in n["groups"]}) == 1 and p["cols"] == 4      # still one row, one baseline
    small = _plan([{"groups": GROUPS_17}], dict(LIVE_1366, bl=None, br=None, boxes=[]))
    m = small["nets"][0]
    assert m["cx"] - m["rx"] >= 1366 * .04 - .01 and m["cx"] + m["rx"] <= 1366 - 1366 * .04 + .01
    assert "EDGE: 72, FLOOR: .6 }" in JS and "L = Math.max(28, Math.min(NEST.EDGE, W * .04)), R = W - L" in JS
