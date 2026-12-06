"""B9 item 4 (pen 29 Nov; review 7c879725 MUST-1 / NIT-3): the Scan page's mini map never reads the run's feed faster than the
page's own running poll (10 s), a failed read included, never doubles a read in flight, reads a new run at once, and does nothing
after it is destroyed. The real minimap.js runs in node with stubbed net/feed/scene modules and a fake clock."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from pathlib import Path

SCAN = Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "scan"

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
let now = 0; globalThis.performance = { now: () => now };
const mk = () => ({ id: '', rel: '', href: '', className: '', inert: false, innerHTML: '', parentNode: null, setAttribute() {}, remove() { this.parentNode = null; },
  getBoundingClientRect: () => ({ left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }) });
globalThis.document = { getElementById: () => ({}), createElement: mk, head: { appendChild() {} } };
let calls = 0, scenes = 0, pending = [];
globalThis.__get = () => { calls += 1; return new Promise((res, rej) => pending.push(c.fail ? () => rej(new Error('x')) : () => res({ events: [] }))); };
globalThis.__scene = () => { scenes += 1; if (c.sceneThrows) throw new Error('scene'); return { destroy() {} }; };
const { mountMini } = await import(root + '/minimap.js');
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const flush = async () => { const p = pending; pending = []; p.forEach((f) => f()); await settle(); };
const card = { prepend(e) { e.parentNode = card; }, querySelectorAll: () => [] };
const m = mountMini({ model: { districtsOf: () => [] } });
const st = (run) => ({ site: 's', run_id: run });
const out = {};
m.show(card, st('r1')); m.show(card, st('r1')); out.inFlight = calls;           // a read in flight is never doubled
await flush();
now = 2000; m.show(card, st('r1')); await flush(); out.at2s = calls;              // a redraw 2 s later reads nothing
now = 9000; m.show(card, st('r1')); await flush(); out.at9s = calls;
now = 10500; m.show(card, st('r1')); await flush(); out.at10s = calls;            // after 10 s: one more read
now = 11000; m.show(card, st('r2')); await flush(); out.newRun = calls;           // a new run is read at once
m.destroy(); now = 60000; m.show(card, st('r2')); await flush(); out.afterDestroy = calls;
out.scenes = scenes;
console.log(JSON.stringify(out));
"""


def _run(tmp_path, **kw):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir()
    src = (SCAN / "minimap.js").read_text()
    for real, stub in (("'/static/ui/net.js'", "'./net.js'"), ("'/static/ui/feed.js'", "'./feed.js'"), ("'/static/ui/dash/atlas/scene.js'", "'./scene.js'")):
        assert src.count(real) == 1, real
        src = src.replace(real, stub)
    (root / "minimap.js").write_text(src)
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = () => ({ meta: {}, state: {}, start() {}, load() {} });\n")
    (root / "scene.js").write_text("export const createScene = () => globalThis.__scene();\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(kw)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("kw", [{}, {"fail": True}, {"sceneThrows": True}], ids=["ok", "read-fails", "scene-throws"])
def test_the_mini_reads_no_faster_than_every_10_s_failures_included(tmp_path, kw):
    out = _run(tmp_path, **kw)
    assert out["inFlight"] == 1 and out["at2s"] == 1 and out["at9s"] == 1, out
    assert out["at10s"] == 2 and out["newRun"] == 3 and out["afterDestroy"] == 3, out
