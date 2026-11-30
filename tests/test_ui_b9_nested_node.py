"""Build 9 frame C (Swayam 29 Nov 22:44: "One big network circle with the subnet and those other circles in it so that further when
we scan complicated networks it will be helpful"; his OK 22:56 on C-live-1920: "ok build with the first but make sure they are
properly alligned"). Live, the map and the 2D twin share one layout (scene.js nestPlan, pure, run here in node from the shipped file):
- each network one ring, its subnet over it, on it and below the horizon, inside the scene;
- its groups' rings inside it in one row (two rows only when one row would be too small to read), every dot inside its group;
- the group names on one baseline, the rings evenly spaced and vertically centred in the network ring;
- the network ring centred between the cards and clear of every card, button and the twin (the view toolbar at 1920);
- a list of networks: more sit side by side, each its own ring.
RING-B-30N (Swayam 30 Nov 14:0x, layout B, circle packing; pen's tight-pack spec): the groups' rings front-chain packed (the biggest
first, each next tangent to two on the front chain), rings 4 px apart, the network ring the smallest circle round them 8 px off (no
growth: area follows the count, equal counts look equal), the subnet a tab standing on its top, each group's name inside its ring
(the orbits leave a hole for it), fill >= 0.65 where two equal largest rings do not cap it, the widest gap <= 12 px."""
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


def _round(n, g):
    """a group's centre in the network's round space (host y over the flatness sq), where every ring is a circle"""
    return g["x"], (g["y"] - n["cy"]) / n["sq"] + n["cy"]


def _check(p, room):
    W, M = room["W"], 10
    assert p["pack"] == "front"
    for n in p["nets"]:
        cx, cy, rx, ry, en, sq = n["cx"], n["cy"], n["rx"], n["ry"], n["n"], n["sq"]
        assert en == 2 and abs(ry - rx * sq) < .01                                       # a circle seen at the scene's tilt
        gs = n["groups"]
        for g in gs:
            assert len(g["pts"]) == g["m"] and abs(g["b"] - g["a"] * sq) < .01
            for dx, dy in g["pts"]:
                assert _ell(g["x"] + dx, g["y"] + dy, g["x"], g["y"], g["a"], g["b"]) < .95, (g, dx, dy)   # every dot inside its group
            assert g["nameW"] == 0 and g["lh"] == 0 and g["nameIn"] > 0 and abs(g["base"] - g["y"]) < .01   # the name inside, at the middle
            x, y = _round(n, g)
            assert rx - math.hypot(x - cx, y - cy) - g["a"] >= 8 - .01, ("ring 8 px off the network ring", g)
            if g["m"] > 1:                                                               # the hole for the name: no dot in the middle
                assert g["orb"][0] > 0 and min(math.hypot(dx, dy / sq) for dx, dy in g["pts"]) >= g["orb"][0] - .01
        far = max(math.hypot(_round(n, g)[0] - cx, _round(n, g)[1] - cy) + g["a"] for g in gs)
        assert rx - far <= 8 + rx * (1 / math.cos(math.pi / 32) - 1) + .01, ("the network ring hugs its groups", rx, far)   # the smallest circle round them (a 32-gon round each ring)
        for i, g in enumerate(gs):                                                       # 4 px apart, never more than 12 to the nearest
            gaps = [math.hypot(_round(n, g)[0] - _round(n, h)[0], _round(n, g)[1] - _round(n, h)[1]) - g["a"] - h["a"] for j, h in enumerate(gs) if j != i]
            if gaps:
                assert min(gaps) >= 4 - .01 and min(gaps) <= 12, (i, gaps)
        # the subnet: a tab standing on the ring's top, below the horizon, inside the scene
        lx, ly = n["lab"]
        assert abs(lx - cx) < .01 and abs(ly + room["NH"] / 2 - (cy - ry + 2 * 1)) < 2.5, (ly, cy - ry)
        assert ly - room["NH"] / 2 >= room["hz"] + 4 - .01, (ly, room["hz"])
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


def _fill(n):
    return sum(g["a"] ** 2 for g in n["groups"]) / n["rx"] ** 2


SYN_72 = [{"m": 42, "nameW": 150}, {"m": 10, "nameW": 90}, {"m": 10, "nameW": 200}, {"m": 10, "nameW": 170}]   # one big group, three equal
SYN_72_17 = [{"m": 42, "nameW": 133}, {"m": 10, "nameW": 80}, {"m": 10, "nameW": 178}, {"m": 10, "nameW": 151}]


@sts.needs_node
def test_live_1920_packs_the_rings_tight_round_the_biggest_and_centred_between_the_cards():
    for groups, room, floor in [(GROUPS, LIVE_1920, .58), (SYN_72, LIVE_1920, .65), (GROUPS_17, LIVE_1366, .56), (SYN_72_17, LIVE_1366, .62)]:
        p = _plan([{"groups": groups}], room)
        _check(p, room)
        n = p["nets"][0]
        assert _fill(n) >= floor, (room["W"], [g["m"] for g in groups], _fill(n))       # 0.65 where two equal largest rings do not cap it
        assert abs(n["cx"] - (room["bl"] + room["br"]) / 2) < .01                       # the ring centred between the cards
    big = _plan([{"groups": GROUPS}], LIVE_1920)
    assert big["nets"][0]["rx"] >= 500 and big["u"] >= 40, big["u"]                     # big: it fills the free scene


@sts.needs_node
def test_area_follows_the_count_and_equal_counts_look_equal():
    n = _plan([{"groups": GROUPS}], LIVE_1920)["nets"][0]
    by = {}
    for g in n["groups"]:
        by.setdefault(g["m"], set()).add(round(g["a"], 3))
    assert all(len(v) == 1 for v in by.values()), by                                     # the two groups of 9 the same size
    a1, a3, a9 = (next(iter(by[m])) for m in (1, 3, 9))
    assert abs(a9 / a1 - 3) < .01 and abs(a3 / a1 - math.sqrt(3)) < .01                  # radius by the square root of the count


@sts.needs_node
def test_the_same_groups_in_any_order_get_the_same_layout_live_or_reloaded():
    a = _plan([{"groups": GROUPS}], LIVE_1920)["nets"][0]["groups"]
    rev = _plan([{"groups": GROUPS[::-1]}], LIVE_1920)["nets"][0]["groups"][::-1]
    for g, h in zip(a, rev):
        assert abs(g["x"] - h["x"]) < .01 and abs(g["y"] - h["y"]) < .01 and abs(g["a"] - h["a"]) < .01


@sts.needs_node
def test_more_networks_sit_side_by_side_each_its_own_ring():
    nets = [{"groups": GROUPS[:2]}, {"groups": GROUPS[2:]}, {"groups": [{"m": 30, "nameW": 120}]}]
    p = _plan(nets, LIVE_1920)
    _check(p, LIVE_1920)
    ns = p["nets"]
    assert len(ns) == 3
    NH = LIVE_1920["NH"]
    for i, a in enumerate(ns):                                                           # never touch, subnet tabs included (RING-B-30N: rows of networks when that fits them bigger)
        for b in ns[i + 1:]:
            apart_x = a["cx"] + a["rx"] < b["cx"] - b["rx"] or b["cx"] + b["rx"] < a["cx"] - a["rx"]
            apart_y = a["cy"] + a["ry"] < b["cy"] - b["ry"] - NH or b["cy"] + b["ry"] < a["cy"] - a["ry"] - NH
            assert apart_x or apart_y, (a, b)
    rows = {}
    for n in ns:
        rows.setdefault(round(n["cy"], 3), []).append(n)
    assert len(rows) <= 2 and max(len(r) for r in rows.values()) >= 2                  # side by side, in at most two rows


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


def test_b_is_the_only_layout():
    """pen 30 Nov 17:0x (ui-reviewer SHOULD 1 on 6451331b): the old 'circle'/'rows' packers and their room.pack switch are gone."""
    plan = JS[JS.index("export function nestPlan(nets0, room) {"):]
    plan = plan[:plan.index("\n}\n")]
    for gone in ("packCircle", "packRows", "room.pack", "PACK", "nameBox", "'rows'", "'circle'"):
        assert gone not in plan, gone
    assert "packFront(" in plan and "return { u: pick.k, cols: 1, pack: 'front'," in plan


@sts.needs_node
def test_room_pack_is_ignored():
    a = _plan([{"groups": GROUPS}], LIVE_1920)
    b = _plan([{"groups": GROUPS}], dict(LIVE_1920, pack="rows"))
    assert a == b


def test_the_subnet_keeps_its_slash():
    """C-live-1366: the subnet's slash read as a space in the display face: the subnet is set in the mono face."""
    assert ".at-lab.at-net b { font-family: var(--d3-mono);" in CSS


def test_a_name_inside_its_ring_takes_the_fullest_form_that_fits_its_hole():
    """RING-B-30N: the name in the hole the orbits leave: two lines (name, count), one line, a short name (NEXT 299 C: a guess
    plainly, no italics), else the count alone; scaled to the hole (never under half size), the full name on hover; a worst device's tag steps over it."""
    lab = JS[JS.index("  function labels() {"):JS.index("  function unclash() {")]
    assert "if (FIELD && d.poly && d.nin) {" in lab and 'class="at-lab at-in"' in lab and 'data-fw="' in lab and 'title="${esc(`${name}${d.n.guess ? \' (a guess)\' : \'\'}: ${cnt}`)}"' in lab
    un = JS[JS.index("  function unclash() {"):JS.index("\n  function ", JS.index("  function unclash() {") + 10)]
    assert "if (e.dataset.fw) {" in un and "Math.max(.5, kk)" in un and "continue;" in un
    assert "nin: plan.pack === 'front'," in JS
    assert ".at-lab.at-in { transform: translate(-50%, -50%);" in CSS and "b.lk" not in CSS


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
    small = _plan([{"groups": GROUPS_17}], dict(LIVE_1366, bl=None, br=None, boxes=[]))
    m = small["nets"][0]
    assert m["cx"] - m["rx"] >= 1366 * .04 - .01 and m["cx"] + m["rx"] <= 1366 - 1366 * .04 + .01
    assert "EDGE: 72, DOT: 12," in JS and "L = Math.max(28, Math.min(NEST.EDGE, W * .04)), R = W - L" in JS
