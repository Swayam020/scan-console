"""NEXT 177 (feat/uip-live2, ui-1 29 Nov): the map's big 2D view.
(a) A device pick (a click on the 2D view, the 3D map, the search's Enter, Live's highlight) moved the white selection ring only in
    the small twin and the card: the big 2D view was redrawn only in words2, so it kept the old ring until the next repaint. pick()
    now redraws it at once while it is shown.
(b) Its group names sat at each group's top centre whatever their neighbours, so close groups wrote over each other ("Network
    devicesPrinters and cameras"). scene.js nameSpots places each name block at the first spot (above, below, then further out)
    that clashes with no name placed before it, inside the view box. The function runs in node from the shipped file."""
import json
from pathlib import Path

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _line, _node

SCENE, MAP = UI / "dash" / "atlas" / "scene.js", UI / "pages" / "map.js"


def _spots(boxes):
    src = f"""
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.nameSpots({json.dumps(boxes)})));"""
    return _node(src.replace("const m = await import", "(async () => { const m = await import") + "})();")


def _clash(boxes, ys):
    # a name block with its baseline at y spans y - 4.2 .. y + 4.8 (the 4.6 name over the 3 device line)
    b = [(x["x"] - x["w"] / 2, y - 4.2, x["x"] + x["w"] / 2, y + 4.8) for x, y in zip(boxes, ys)]
    return [(i, j) for i in range(len(b)) for j in range(i + 1, len(b))
            if b[i][0] < b[j][2] and b[j][0] < b[i][2] and b[i][1] < b[j][3] and b[j][1] < b[i][3]]


@sts.needs_node
def test_177b_a_lone_name_keeps_its_spot_over_its_group():
    assert _spots([{"x": 134, "top": 60, "bottom": 100, "w": 40}]) == [53.5]


@sts.needs_node
def test_177b_close_group_names_never_overlap_and_stay_in_the_view():
    cases = [
        [{"x": 120, "top": 40, "bottom": 90, "w": 46}, {"x": 150, "top": 42, "bottom": 88, "w": 52}],                 # side by side
        [{"x": 100, "top": 30, "bottom": 60, "w": 60}, {"x": 110, "top": 31, "bottom": 70, "w": 60},
         {"x": 120, "top": 33, "bottom": 75, "w": 60}],                                                                # three in a row
        [{"x": 134, "top": 12, "bottom": 140, "w": 50}, {"x": 140, "top": 14, "bottom": 138, "w": 50}],               # near both edges
        [{"x": 134, "top": 8, "bottom": 120, "w": 50}],                                                                 # its ring at the top: the name goes under it
    ]
    for boxes in cases:
        ys = _spots(boxes)
        assert len(ys) == len(boxes) and not _clash(boxes, ys), (boxes, ys)
        assert all(4.2 <= y and y + 4.8 <= 150 for y in ys), ys


def test_177b_twinsvg_writes_each_name_at_its_spot():
    js = SCENE.read_text()
    i = js.index("  function twinSVG(named = false) {"); body = js[i:js.index("\n  }\n", i)]
    # the Atlas plane (29 Nov): a zone's name over its column (d.lx) and its rows (d.top..d.bot); other layouts over their ring as before
    assert "const nx = (d) => (opt.plane ? X(d.lx) : X(d.cx)), box = (d) => (opt.plane ? [Number(Y(d.top)), Number(Y(d.bot))] : [Number(Y(d.cz - d.rz)), Number(Y(d.cz + d.rz))]);" in body
    assert "const spots = named ? nameSpots(dists.map((d) => ({ x: Number(nx(d)), top: Math.min(...box(d)), bottom: Math.max(...box(d)), w: nameW(d) }))) : [];" in body
    assert '<text x="${nx(d)}" y="${spots[i].toFixed(1)}"' in body


@sts.needs_node
def test_177a_a_pick_moves_the_big_2d_views_ring_at_once():
    js = MAP.read_text()
    pick = _line(js, "  function pick(id) {")
    src = f"""
const out = [], el = {{ flat: 'flat' }}, set = (where, h) => out.push([where, h]), drawDevice = () => out.push(['card']), foot2 = () => out.push(['foot']);   // build 9: the toolbar's place follows the card
let picked = null, flat = false, sel = null;
const sc = {{ select: (id) => {{ sel = id; out.push(['select', id]); }}, twinSVG: (named) => `svg ring=${{sel}} named=${{named}}` }};
{pick}
pick('a'); flat = true; pick('b');
console.log(JSON.stringify(out));"""
    assert _node(src) == [["select", "a"], ["card"], ["foot"], ["select", "b"], ["card"], ["foot"], ["flat", "svg ring=b named=true"]]
