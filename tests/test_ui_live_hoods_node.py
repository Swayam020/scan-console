"""UI polish item 3, A Neighbourhoods (Swayam's pick 28 Nov; final read SHOULD 2): Live's pools come from the real hoodsOf() of
dash/atlas/scene.js, run in node with the real device classes (feed.js ASSET_CLASSES) and the real classOf (model.js's rule, copied
from the source). Every device is in exactly one pool, a type not in the list goes to "Not identified yet", nothing is invented or
dropped, every light fits inside its pool and every pool inside the ground; 0 devices and 1 type draw no pool ring at all."""
import json
import re
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"

HARNESS = r"""
const [, , sceneUrl, feedUrl, classOfSrc, casesJson] = process.argv;
const { hoodsOf } = await import(sceneUrl);
const { ASSET_CLASSES } = await import(feedUrl);
const classOf = new Function('v', classOfSrc);
const out = {};
for (const [name, devs] of Object.entries(JSON.parse(casesJson))) {
  const h = hoodsOf(devs, ASSET_CLASSES, classOf);
  const ids = h.gs.flatMap((g) => g.list.map((v) => v.id));
  // each light at radius 0.95 * sqrt(j + 0.5) from its pool's middle (scene.js sync): inside the pool; each pool inside the ground
  const fits = h.gs.every((g) => g.list.every((_, j) => 0.95 * g.sp * Math.sqrt(j + 0.5) < g.r) && Math.hypot(g.u, g.w) + g.r <= h.R + 1e-9);
  const apart = h.gs.every((a, i) => h.gs.every((b, j) => j <= i || Math.hypot(a.u - b.u, a.w - b.w) >= (a.r + b.r) * 0.75));
  // the ground is centred on its pools and just holds them (a big pool on one side leaves no empty side): R is the farthest pool edge + 1.2
  const tight = h.gs.length < 2 || Math.abs(Math.max(...h.gs.map((g) => Math.hypot(g.u, g.w) + g.r)) + 1.2 - h.R) < 1e-9;
  out[name] = { tight, sp: Object.fromEntries(h.gs.map((g) => [g.id, g.sp])), pools: h.gs.map((g) => [g.id, g.label, g.list.length]), ids, R: h.R, fits, apart, finite: h.gs.every((g) => [g.u, g.w, g.r].every(Number.isFinite)) && Number.isFinite(h.R) };
}
console.log(JSON.stringify(out));
"""


def _class_of_body():
    src = (UI / "model.js").read_text()
    body = re.search(r"export function classOf\(v\) \{\n(.*?)\n\}", src, re.S).group(1)
    return body


def _dev(i, cls, role="", os=""):
    return {"id": f"d{i}", "ip": f"10.0.0.{i}", "found_t": i, "asset_class": cls, "role": role, "os": os}


@needs_node
def test_every_device_is_in_exactly_one_pool(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the scene was not run:\n{NODE_BROKEN}")
    (tmp_path / "harness.mjs").write_text(HARNESS)
    mixed = ([_dev(i, "endpoint") for i in range(40)] + [_dev(100 + i, "server") for i in range(12)]
             + [_dev(200 + i, "network") for i in range(3)] + [_dev(300 + i, "iot") for i in range(7)]
             + [_dev(400 + i, "internet") for i in range(2)] + [_dev(500 + i, "unknown") for i in range(4)]
             + [_dev(600, "spaceship"), _dev(601, None)]                                  # a type not in the list
             + [_dev(700, "server", "windows", "Windows 11 Pro"),                        # classOf: a Windows 11 "server" is an endpoint
               # NEXT 497: a shared client+Server build is neutral, whether feed already filed it 'windows' or still 'server'
               _dev(701, "server", "windows", "Windows 10 / Server 2019 Build 17763"),
               _dev(702, "windows", "windows", "Windows 10 / Server 2025 Build 26100")])
    cases = {"mixed": mixed, "none": [], "one": [_dev(i, "server") for i in range(9)], "big": [_dev(i, ["endpoint", "server"][i % 2]) for i in range(600)]}
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), (UI / "dash" / "atlas" / "scene.js").as_uri(), (UI / "feed.js").as_uri(),
                        _class_of_body(), json.dumps(cases)], capture_output=True, text=True, timeout=NODE_TIMEOUT, env=env)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    m = out["mixed"]
    assert sorted(m["ids"]) == sorted(d["id"] for d in mixed) and len(m["ids"]) == len(set(m["ids"]))   # each once, none invented
    assert m["pools"] == [["endpoint", "Endpoints", 41], ["server", "Servers", 12], ["windows", "Windows", 2],
                          ["network", "Network devices", 3], ["iot", "Printers and cameras", 7],
                          ["internet", "Internet-facing", 2], ["unknown", "Not identified yet", 6]]
    assert m["fits"] and m["apart"] and m["finite"] and m["tight"] and out["big"]["tight"]
    # a big pool spreads out, a small one stays compact: 41 endpoints at the most, 3 network devices at 1 (pen 28 Nov)
    assert m["sp"]["endpoint"] == 1.8 and m["sp"]["network"] == 1 and 1 < m["sp"]["server"] < 1.8
    assert out["none"]["pools"] == [] and out["none"]["finite"]                             # no devices: no pool
    assert out["one"]["pools"] == [["server", "Servers", 9]] and out["one"]["fits"]          # one type: one pool in the middle
    assert len(out["big"]["ids"]) == 600 and out["big"]["fits"] and out["big"]["apart"]
