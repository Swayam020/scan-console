"""NEXT S1 (opus medium read of e8ca4b6d): History's first ticks when the slot's first answer is a failed or stopping Stop.
The newest run (this console's own) is held, so the default ticks went to the two older scans and never moved again; once the
Stop confirmed, the head compared the newest while the ticks stayed on the older pair. Now the default ticks follow the two
newest finished scans until the user ticks by hand (a hand pick is kept), and still wait for every 'checking' read.

The real pages/history.js and pages/unconfirmed.js run in node, with the stubs of test_safety_next201_history_rereads_on_stop_node."""
import json
import re
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
let timers = [];
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => { timers = []; };
let slotNow = c.first;                                        // the slot's first answer: a failed or stopping Stop
globalThis.__slot = () => Promise.resolve(slotNow);
globalThis.__get = () => Promise.resolve({ state: { run: { state: 'done', finished: '2026-01-01T12:30:00+05:30' }, stages: [],
  coverage: { vulns: { word: 'checked' } }, devices: new Map(), headline: [] }, mark: false });
const { mount } = await import(root + '/pages/history.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const runs = Array.from({ length: 4 }, (_, i) => ({ id: `r${i + 1}`, state: 'done', started: `2026-01-${String(28 - i).padStart(2, '0')}T10:00:00+05:30` }));
const ctx = { lan: false, site: 'lab', runId: 'r1', sites: [{ site: 'lab', display_name: 'Lab', runs }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' },
  model: { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', tookWords: () => '', totals: () => ({ devices: 6, matches: 3, kev: 1, byLevel: { high: 3 } }), matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: 'done' }, phase: { live: false } }, meta: {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
const fire = async () => { const t = timers; timers = []; t.forEach((f) => f()); await settle(); };
let onChange = null;
const host = { innerHTML: '', addEventListener(t, f) { if (t === 'change') onChange = f; }, removeEventListener() {} };
const ticks = () => [...host.innerHTML.matchAll(/data-pick="([^"]+)"[^>]*\bchecked\b/g)].map((m) => m[1]);
const tickRun = async (id, on) => { onChange({ target: { closest: () => ({ dataset: { pick: id }, checked: on }) } }); await settle(); };
const out = {};
const page = mount(host, feed, ctx);
await settle();                                            // the first answer: the newest run (r1) is held by its Stop
out.held = ticks();
if (c.hand) { for (const [id, on] of c.hand) await tickRun(id, on); out.hand = ticks(); }
slotNow = { failed: false, stopping: false };
await fire();                                              // the Stop confirms: r1 is finished
const now = Date.now(); Date.now = () => now + 20000;      // a stopping slot that reads clear holds its words 15 s (HOLD_MS)
await fire();
out.after = ticks();
page.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, **case):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    (root / "pages/history.js").write_text((UI / "pages/history.js").read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("first", [{"failed": True, "stopping": False}, {"failed": False, "stopping": True}],
                         ids=["failed", "stopping"])
def test_s1_default_ticks_follow_the_newest_two_once_the_stop_confirms(tmp_path, first):
    out = _run(tmp_path, first=first)
    assert "r1" not in out["held"]                            # a held run is never ticked (fail closed)
    assert out["after"] == ["r1", "r2"]                       # the Stop confirmed: the two newest, as the head compares


@needs_node
def test_s1_a_pick_by_hand_is_kept_when_the_stop_confirms(tmp_path):
    out = _run(tmp_path, first={"failed": True, "stopping": False}, hand=[["r2", False], ["r4", True]])
    assert out["hand"] == out["after"]                        # the user's picks stay; nothing re-ticks over them
    assert "r1" not in out["after"] and "r4" in out["after"]
