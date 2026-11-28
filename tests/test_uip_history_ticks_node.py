"""History's default ticks and holds in node (pen 28 Nov orders, after the S1 fix a14481bc):
- N2 (opus medium read of e8ca4b6d): on loopback the site's newest run was held before the first slot read only when the
  shown run was in the site's list (`listed`); a shown run missing from it (a list read before the run began) held
  nothing, so the default ticks fired at once, before the slot said whether a Stop was out. The newest is held on
  loopback whatever the list holds (fail closed), as Reports holds its newest.
The real pages/history.js and pages/unconfirmed.js run in node, with the stubs of test_safety_next201_history_rereads_on_stop_node."""
import json
import subprocess

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
let timers = [];
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => { timers = []; };
let answer = null;                                            // the slot's first read is out until the test answers it
globalThis.__slot = () => new Promise((r) => { answer = r; });
const marks = c.marks || {}, held = {};
globalThis.__get = (url) => {
  const id = decodeURIComponent(url.split('/')[4]);
  const a = { state: { run: { state: 'done', finished: '2026-01-01T12:30:00+05:30' }, stages: [], coverage: { vulns: { word: 'checked' } },
    devices: new Map(), headline: [] }, mark: marks[id] === true };
  return (c.holdBack || []).includes(id) ? new Promise((r) => { held[id] = () => r(a); }) : Promise.resolve(a);
};
const { mount } = await import(root + '/pages/history.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const runs = Array.from({ length: 4 }, (_, i) => ({ id: `r${i + 1}`, state: 'done', started: `2026-01-${String(28 - i).padStart(2, '0')}T10:00:00+05:30` }));
const ctx = { lan: Boolean(c.lan), site: 'lab', runId: c.runId || 'r1', sites: [{ site: 'lab', display_name: 'Lab', runs }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' },
  model: { totals: () => ({ devices: 6, matches: 3, kev: 1, byLevel: { high: 3 } }), matchingRan: () => true, pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: 'done' }, phase: { live: false } }, meta: {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
const ticks = () => [...host.innerHTML.matchAll(/data-pick="([^"]+)"[^>]*\bchecked\b/g)].map((m) => m[1]);
const word = (id) => { const row = host.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)) || ''; return (row.split('<td>')[3] || '').split('</td>')[0].replace(/<[^>]+>/g, '').trim(); };
const out = {};
const page = mount(host, feed, ctx);
await settle();
out.before = { ticks: ticks(), r1: word('r1') };              // loopback: the first slot read is out; LAN: some reads are out
if (answer) { answer({ failed: false, stopping: false }); await settle(); }
for (const f of Object.values(held)) f();
await settle();
out.after = { ticks: ticks(), r1: word('r1'), r2: word('r2') };
page.destroy();
console.log(JSON.stringify(out));
"""


def run_history(tmp_path, **case):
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
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("shown", ["r1", "rX"], ids=["listed", "not-listed"])
def test_n2_loopback_holds_the_newest_before_the_first_slot_read_whatever_the_list_holds(tmp_path, shown):
    out = run_history(tmp_path, runId=shown)
    assert out["before"]["ticks"] == [] and out["before"]["r1"].startswith("Checking…")    # nothing ticked, no end word
    assert out["after"]["ticks"] == ["r1", "r2"] and out["after"]["r1"] == "Finished"     # the slot answered: clear
