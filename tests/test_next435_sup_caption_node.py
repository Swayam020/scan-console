"""NEXT 435 (Swayam 2 Dec 20:5x, during a QA scan: "note this as an ui fix"; C2): on Live (the Atlas map, not turned) the
"Partially identified · N devices" tab of a network's dashed ring (NEXT 299 C) was placed on the ring's top line with no
collision check, so when the dashed ring fills the network (few or no confirmed groups) the tab sat over the network's own
label (its subnet, on the network ring's top line). Now unclash places the network labels first and the tab at the first
clear spot (scene.js supSpot): its ring's top line, else just under what it would cover, else its ring's bottom line.
Checked at the plan's real geometry (nestPlan) at every width, both tab sizes (the caption line at 900 px and wider, the
tab alone narrower) and with two networks. Run in node from the shipped scene.js. Synthetic plans only."""
import json

import test_ui_settings_static as sts
from test_next299_partly_identified_node import GROUPS, SCENE, _plan
from test_uip_a3_one_stop_source_node import _node

NH, NW = 26, 220                         # the subnet block's height and width the plan is given (_plan's room)
WIDE, NARROW = (470, 40), (190, 22)      # the tab with its caption line (stW >= 900) and without it (measured sizes, rounded up)
ONLY_GUESS = [{"m": 9, "nameW": 160, "gu": 1}, {"m": 4, "nameW": 90, "gu": 1}]
ONE_CONF = [{"m": 2, "nameW": 120}, {"m": 27, "nameW": 170, "gu": 1}, {"m": 15, "nameW": 190, "gu": 1}]


def _spot(w, h, spots, placed):
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.supSpot({w}, {h}, {json.dumps(spots)}, {json.dumps(placed)})));
}})();"""
    return _node(src)


def _box(cx, cy, w, h):
    return {"x": cx - w / 2, "y": cy - h / 2, "w": w, "h": h}


def _overlap(a, b):
    return a["x"] < b["x"] + b["w"] and b["x"] < a["x"] + a["w"] and a["y"] < b["y"] + b["h"] and b["y"] < a["y"] + a["h"]


@sts.needs_node
def test_a_clear_top_line_keeps_the_tab_where_it_was():
    assert _spot(190, 22, [[500, 300], [500, 600]], [_box(500, 200, 220, 26)]) == [500, 300]


@sts.needs_node
def test_a_tab_over_the_network_label_moves_just_under_it():
    label = _box(500, 234, 220, 26)
    x, y = _spot(470, 40, [[500, 250], [500, 650]], [label])
    assert x == 500 and not _overlap(_box(x, y, 470, 40), label) and y < 300          # still at its ring's top


@sts.needs_node
def test_with_no_room_under_the_label_it_takes_the_bottom_line():
    label, below = _box(500, 234, 220, 26), _box(500, 290, 600, 80)                    # a name under the label too
    assert _spot(470, 40, [[500, 250], [500, 330]], [label, below]) == [500, 330]


@sts.needs_node
def test_at_the_plans_real_geometry_the_tab_never_covers_the_network_label():
    seen_hit = 0
    for groups in (ONLY_GUESS, ONE_CONF, GROUPS):
        for W in (1920, 1440, 1366, 1024, 900, 800, 600, 390):
            (n,) = _plan(groups, W)["nets"]
            s = n["sup"]
            label = _box(n["lab"][0], n["lab"][1], NW, NH)
            for w, h in ((WIDE, NARROW)[W < 900],):
                top, bot = [s["x"], s["y"] - s["b"]], [s["x"], s["y"] + s["b"]]
                seen_hit += _overlap(_box(*top, w, h), label)
                x, y = _spot(w, h, [top, bot], [label])
                assert not _overlap(_box(x, y, w, h), label), (W, groups is ONLY_GUESS, (x, y))
                assert top[1] <= y <= bot[1], (W, "on its own ring, top line to bottom line")
    assert seen_hit, "the old spot covered the label in at least one case (the bug this pins)"


@sts.needs_node
def test_two_networks_each_tab_clears_both_labels():
    room = {"W": 1440, "hz": 200, "bot": 800, "bl": 60, "br": 1110, "LH": 40, "NH": NH, "NW": NW, "boxes": []}
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.nestPlan([{{ groups: {json.dumps(ONLY_GUESS)} }}, {{ groups: {json.dumps(ONE_CONF)} }}], {json.dumps(room)})));
}})();"""
    nets = _node(src)["nets"]
    labels = [_box(n["lab"][0], n["lab"][1], NW, NH) for n in nets]
    placed = list(labels)
    for n in nets:
        s = n["sup"]
        x, y = _spot(*WIDE, [[s["x"], s["y"] - s["b"]], [s["x"], s["y"] + s["b"]]], placed)
        me = _box(x, y, *WIDE)
        assert not any(_overlap(me, b) for b in labels + placed[len(labels):])
        placed.append(me)


def test_unclash_places_the_network_labels_first_and_the_tab_through_supspot():
    js = SCENE.read_text()
    u = js[js.index("function unclash()"):]
    u = u[:u.index("for (const e of els)")]
    assert "!e.classList.contains('at-sup')" in u and "supSpot(" in u
    assert u.index("!e.classList.contains('at-sup')) placed.push(netBox(e))") < u.index("supSpot(")
    assert 'data-bot="${' in js                                   # the dashed ring's bottom line, for the fallback
