"""RING-B-30N + Swayam 30 Nov 13:0x "A: own groups": on the map and Live each likely label (NEXT 270's role_likely) is its own group,
named "Likely …", the biggest first; "Not identified yet" keeps only the devices with no guess; with no likely labels the groups are
as before. Run in node from the shipped model.js (TEST-NET-1 addresses only)."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

MODEL = UI / "model.js"


def _districts(devices):
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};   // model.js reads the page's shape meta at load
(async () => {{
const m = await import({json.dumps(MODEL.as_uri())});
const state = {{ devices: new Map({json.dumps(devices)}.map((v) => [v.ip, v])) }};
console.log(JSON.stringify(m.districtsOf({{ scope: {{ allow: ['192.0.2.0/24'] }} }}, state).map((d) => [d.name, d.cls, d.likely ?? null, d.devices.map((v) => v.ip)])));
}})();"""
    return _node(src)


def _dev(i, cls="unknown", likely=None):
    v = {"ip": f"192.0.2.{i}", "asset_class": cls}
    if likely:
        v["role_likely"] = {"label": likely}
    return v


@sts.needs_node
def test_each_likely_label_is_its_own_group_biggest_first_and_unguessed_devices_stay_not_identified():
    ds = [_dev(1, "server"), _dev(2, likely="Printer"), _dev(3, likely="IP camera (ONVIF)"), _dev(4, likely="IP camera (ONVIF)"),
          _dev(5), _dev(6, likely="Printer"), _dev(7, likely="IP camera (ONVIF)"), _dev(8, likely="Smart TV")]
    out = _districts(ds)
    likely = [d for d in out if d[2]]
    assert [d[0] for d in likely] == ["IP camera", "Printer", "Smart TV"]   # NEXT 299 C: plain, the bracket dropped; biggest, then by name
    assert [len(d[3]) for d in likely] == [3, 2, 1] and all(d[1] == "unknown" for d in likely)
    rest = [d for d in out if d[1] == "unknown" and not d[2]]
    assert len(rest) == 1 and rest[0][3] == ["192.0.2.5"]                                        # only the device with no guess
    assert any(d[1] == "server" and d[3] == ["192.0.2.1"] for d in out)
    assert sum(len(d[3]) for d in out) == len(ds)                                               # every device in exactly one group


@sts.needs_node
def test_no_likely_labels_keep_the_groups_as_before():
    out = _districts([_dev(1, "server"), _dev(2), _dev(3)])
    assert all(d[2] is None for d in out) and [len(d[3]) for d in out if d[1] == "unknown"] == [2]


def test_the_shots_only_switches_are_gone():
    js = MODEL.read_text()
    # NEXT 298: catalog.js's LIKELY_WORDS (the vulnerability tier's words) is not the shots-only LIKELY switch
    assert "LIKELY" not in js.replace("LIKELY_WORDS", "") and "'Likely other'" not in js and "bare:" not in js   # review N4
    assert "export const MAX_DISTRICTS = 16;" in js
    scene = (UI / "dash" / "atlas" / "scene.js").read_text()
    assert "__rpCap" not in scene and "packSpiral" not in scene and "'grid'" not in scene and "M.LIKELY" not in scene
    assert ".at-labs.many" not in (UI / "dash" / "atlas" / "style.css").read_text()
