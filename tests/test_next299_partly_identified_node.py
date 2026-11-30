"""NEXT 299 C (pen DECIDE-NIGHT-30N item 8, shots C approved 1 Dec ~00:5x): the guessed groups (NEXT 270 role_likely) are no longer
"Likely ..." groups each with its own mark. On Live and the map they sit together INSIDE one dashed ring, "Partially identified ·
N devices", with one caption (GUESS_CAPTION; NEXT 302c added "or an earlier scan"); their names are plain, short
and whole ("Personal devices", "Network gear"), no "?", no badge, no italics; the confirmed groups and "Not identified yet" keep
their solid rings outside it. The aria text keeps "(a guess)". Under 900 px the tab drops the caption (it stays in the title and in
"What each mark means"). The Devices list groups the same way under a "Partially identified" heading.
Run in node from the shipped model.js, scene.js and pages/devices.js. TEST-NET-1 addresses only."""
import json
import math

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL, SCENE, DEVICES, KEY = UI / "model.js", UI / "dash" / "atlas" / "scene.js", UI / "pages" / "devices.js", UI / "dash" / "atlas" / "key.js"
CAPTION = "Type read from the network card's maker, its open ports or an earlier scan, not confirmed"   # NEXT 302c


def _districts(devices, live=False):
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
(async () => {{
const m = await import({json.dumps(MODEL.as_uri())});
const state = {{ devices: new Map({json.dumps(devices)}.map((v) => [v.ip, v])), phase: {{ live: {json.dumps(live)} }}, stages: [] }};
console.log(JSON.stringify(m.districtsOf({{ scope: {{ allow: ['192.0.2.0/24'] }} }}, state).map((d) => ({{ name: d.name, label: d.label, guess: d.guess ?? false, likely: d.likely ?? null, n: d.devices.length }}))));
}})();"""
    return _node(src)


def _dev(i, cls="unknown", likely=None):
    v = {"ip": f"192.0.2.{i}", "asset_class": cls}
    if likely:
        v["role_likely"] = {"label": likely}
    return v


OFFICE_LABELS = [("Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine", 6),
                 ("PC, laptop or server", 4), ("Network equipment or IP phone", 3), ("Apple device", 2), ("Phone or TV", 1)]


def _mix():
    ds, i = [_dev(1, "server"), _dev(2, "iot"), _dev(3), _dev(4)], 10
    for lab, n in OFFICE_LABELS:
        for _ in range(n):
            ds.append(_dev(i, likely=lab)); i += 1
    return ds


@sts.needs_node
def test_guessed_groups_get_plain_short_whole_names_and_say_a_guess_only_in_the_aria_text():
    out = _districts(_mix())
    g = [d for d in out if d["guess"]]
    assert [d["name"] for d in g] == ["Personal devices", "PCs, laptops or servers", "Network gear", "Apple devices", "Phones or TVs"]
    assert [d["n"] for d in g] == [6, 4, 3, 2, 1]
    for d in out:
        assert "Likely" not in d["name"] and "?" not in d["name"] and "(" not in d["name"]
    assert all(d["label"] == f"{d['name']} (a guess), Network 192.0.2.0/24" for d in g)
    rest = [d for d in out if not d["guess"]]
    assert {d["name"] for d in rest} == {"Servers", "Printers and cameras", "Not identified yet"}
    assert next(d for d in rest if d["name"] == "Not identified yet")["n"] == 2     # only the devices with no guess


@sts.needs_node
def test_a_label_with_no_short_name_drops_its_bracket_and_never_says_likely():
    out = _districts([_dev(1, likely="IP camera (ONVIF)"), _dev(2, likely="Smart TV")])
    assert [(d["name"], d["guess"]) for d in out] == [("IP camera", True), ("Smart TV", True)]


@sts.needs_node
def test_the_mid_scan_fold_is_a_guess_too_and_never_says_likely():
    ds = [_dev(i, likely=f"Group {chr(65 + i // 2)}") for i in range(1, 40)]
    out = _districts(ds, live=True)
    other = [d for d in out if d["likely"] is None and d["guess"]]
    assert len(other) == 1 and other[0]["name"].startswith("Other types (") and "Likely" not in other[0]["name"]


def _plan(groups, W=1440):
    room = {"W": W, "hz": 200, "bot": 800, "bl": 60, "br": W - 330, "LH": 40, "NH": 26, "NW": 220, "boxes": []}
    src = f"""(async () => {{
const m = await import({json.dumps(SCENE.as_uri())});
console.log(JSON.stringify(m.nestPlan([{{ groups: {json.dumps(groups)} }}], {json.dumps(room)})));
}})();"""
    return _node(src)


def _round(n, x, y):
    return x, (y - n["cy"]) / n["sq"] + n["cy"]


GROUPS = [{"m": 9, "nameW": 160}, {"m": 4, "nameW": 90}, {"m": 27, "nameW": 170, "gu": 1}, {"m": 15, "nameW": 190, "gu": 1},
          {"m": 4, "nameW": 120, "gu": 1}, {"m": 3, "nameW": 130, "gu": 1}, {"m": 1, "nameW": 110, "gu": 1}, {"m": 10, "nameW": 170}]


@sts.needs_node
def test_the_guessed_groups_sit_inside_one_ring_and_the_confirmed_ones_outside_it():
    for W in (1440, 800):
        p = _plan(GROUPS, W)
        (n,) = p["nets"]
        s = n["sup"]
        assert s and s["m"] == 50 and abs(s["b"] - s["a"] * n["sq"]) < .01
        sx, sy = _round(n, s["x"], s["y"])
        for i, g in enumerate(n["groups"]):
            gx, gy = _round(n, g["x"], g["y"])
            d = math.hypot(gx - sx, gy - sy)
            if GROUPS[i].get("gu"):
                assert d + g["a"] <= s["a"] - 4, (W, i, "inside the dashed ring, off its line")
            else:
                assert d - g["a"] >= s["a"] + 2, (W, i, "outside the dashed ring")
        assert math.hypot(sx - n["cx"], sy - n["cy"]) + s["a"] <= n["rx"] - 6, (W, "the dashed ring inside the network ring")
        for i, g in enumerate(n["groups"]):                            # no two group rings cross
            for j, h in enumerate(n["groups"][:i]):
                a, b = _round(n, g["x"], g["y"]), _round(n, h["x"], h["y"])
                assert math.hypot(a[0] - b[0], a[1] - b[1]) >= g["a"] + h["a"] + 3.9, (W, i, j)


@sts.needs_node
def test_no_guess_no_dashed_ring_and_only_guesses_still_get_one():
    p = _plan([{"m": 9, "nameW": 160}, {"m": 4, "nameW": 90}])
    assert not p["nets"][0].get("sup")
    p = _plan([{"m": 9, "nameW": 160, "gu": 1}, {"m": 4, "nameW": 90, "gu": 1}])
    assert p["nets"][0]["sup"]["m"] == 13


def test_the_scene_draws_the_ring_dashed_and_its_tab_with_the_caption_wide_and_without_it_narrow():
    js = SCENE.read_text()
    assert "n.guess ? 1 : 0" in js                                     # the pin carries the guess flag into the plan
    assert "g.setLineDash([8, 6])" in js and "g.setLineDash([])" in js
    assert "Partially identified · " in js and "at-sup" in js
    assert "export const GUESS_CAPTION" in MODEL.read_text() and CAPTION in MODEL.read_text()
    assert "stW >= 900" in js                                          # the caption only at 900 px and wider
    assert "title=\"${esc(M.GUESS_CAPTION)}\"" in js and "aria-label=" in js.split("at-sup")[1][:600]
    assert "Likely" not in js


def test_what_each_mark_means_names_the_dashed_area_on_live_and_the_map():
    key = KEY.read_text()
    assert "guess" in key and CAPTION in key and "Dashed area: partially identified" in key
    assert "mountKey($('.mp-legend'), { height: 'plane', news: true, inet: true, guess: true, cls: 'mp-key' });" in (UI / "pages" / "map.js").read_text()
    assert "mountKey(root.querySelector('.at-step'), { height: 'plane', news: true, inet: true, busy: true, ring: true, guess: true, cls: 'at-mk' });" in (UI / "dash" / "atlas" / "main.js").read_text()


DEVS = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const M = await import(@@MODEL@@), D = await import(@@DEVICES@@);
const mk = (ip, cls, likely) => ({ v: { ip, vulns: [], possible: [], findings: [], role: 'unknown', role_label: likely ? `Likely ${likely}` : 'Not identified yet', ...(likely ? { role_likely: { label: likely } } : {}) },
  st: 'done', mk: { level: 'none', sure: true }, cls, g: null });
const rows = [mk('192.0.2.1', 'server'), mk('192.0.2.2', 'unknown'), mk('192.0.2.3', 'unknown', 'Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine'),
  mk('192.0.2.4', 'unknown', 'Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine'), mk('192.0.2.5', 'unknown', 'Network equipment or IP phone')];
for (const r of rows) r.g = D.guessOfRow(r, M);
const model = { ...M, totals: () => ({ devices: rows.length }), matchingRan: () => true, matchingDone: () => true };
const feed = { state: { phase: { live: false }, run: { state: 'done' } } };
const ui = { esc: (s) => String(s), fmt: (n) => String(n), sevMark: (l, w) => w || l, svgIcon: () => '', nameOf: (v) => v.ip, roleLabel: M.roleLabel };
const ST = [{ id: 'done', label: 'Checked' }];
const d = D.summaryData(rows, feed, model, ST);
const f = { cls: 'all', kev: false, lvl: '', st: '', q: '', g: '' };
const html = D.view.summary(d, { feed, model, ui, f, ST });
const ips = (ff) => D.listData(rows, { ...f, ...ff }, model, ui).map((r) => r.v.ip);
console.log(JSON.stringify({ html, unknownN: d.byCls.find((x) => x.c.id === 'unknown')?.n ?? 0, guess: d.byGuess,
  pers: ips({ g: 'Personal devices' }), unk: ips({ cls: 'unknown' }), chip: D.chipData(rows, feed, model).counts.unknown,
  roles: rows.map((r) => D.roleOfRow(r, M, ui)) }));
"""


@sts.needs_node
def test_the_devices_list_groups_the_guesses_under_partially_identified_with_plain_names():
    out = _node("(async () => {" + DEVS.replace("@@MODEL@@", json.dumps(MODEL.as_uri())).replace("@@DEVICES@@", json.dumps(DEVICES.as_uri())) + "})();")
    h = out["html"]
    assert "Partially identified" in h and CAPTION in h
    assert out["guess"] == [["Personal devices", 2], ["Network gear", 1]]
    assert 'data-fg="Personal devices"' in h and 'data-fg="Network gear"' in h and "Likely" not in h
    assert out["unknownN"] == 1 and out["chip"] == 1                     # "Not identified yet" counts only the device with no guess
    assert out["pers"] == ["192.0.2.3", "192.0.2.4"] and out["unk"] == ["192.0.2.2"]
    assert out["roles"][1:] == ["Not identified yet", "Personal device", "Personal device", "Network gear"]   # a row: the singular plain name
    assert all("Likely" not in r and "?" not in r for r in out["roles"])


ROLE_CELL = r"""
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const M = await import(@@MODEL@@), D = await import(@@DEVICES@@);
const ui = { esc: (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;'), roleLabel: M.roleLabel };
const row = (cls, v) => { const r = { v: { ip: '192.0.2.9', ...v }, cls }; r.g = D.guessOfRow(r, M); return D.roleCell(r, M, ui); };
console.log(JSON.stringify({
  guess: row('unknown', { role: 'unknown', role_label: 'Likely Personal device', role_likely: { label: 'Personal device (phone or laptop with a private Wi-Fi address) or a virtual machine' } }),
  none: row('unknown', { role: 'unknown', role_label: 'Not identified yet' }),
  server: row('server', { role: 'linux', role_label: 'Linux server' }),
  knownWithStale: row('server', { role: 'linux', role_label: 'Linux server', role_likely: { label: 'Apple device' } }),
}));
"""


@sts.needs_node
def test_r2_a_guessed_row_in_the_table_is_marked_the_maps_way_and_a_confirmed_row_never_is():
    """Pen r2 (1 Dec): the table's type cell of a guess reads the plain name, but marked: class dv-guess (a dashed underline),
    the caption as its title, " (a guess)" for screen readers only; no "Likely", no "?". A confirmed (or unguessed) row has none."""
    out = _node("(async () => {" + ROLE_CELL.replace("@@MODEL@@", json.dumps(MODEL.as_uri())).replace("@@DEVICES@@", json.dumps(DEVICES.as_uri())) + "})();")
    g = out["guess"]
    assert g == f'<span class="dv-role dv-guess" title="{CAPTION}">Personal device<span class="dv-vh"> (a guess)</span></span>'
    assert "Likely" not in g and "?" not in g
    for k in ("none", "server", "knownWithStale"):
        assert "dv-guess" not in out[k] and "a guess" not in out[k], k
    assert out["server"] == '<span class="dv-role">Linux server</span>' and out["none"] == '<span class="dv-role">Not identified yet</span>'
    js = DEVICES.read_text()
    assert "${roleCell(r, model, ui)}" in js and "<span class=\"dv-role\">${esc(" not in js     # the table's one way to the cell
    css = (UI / "pages" / "devices.css").read_text()
    assert ".pg-devices .dv-role.dv-guess { border-bottom: 1px dashed var(--" in css
    assert ".pg-devices .dv-vh { position: absolute; width: 1px; height: 1px;" in css
