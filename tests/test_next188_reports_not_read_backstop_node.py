"""NEXT 188 S1 (review of NEXT 178 de885ea3): Reports' "Not read" backstop was pinned only by a source string. Here the real
pages/reports.js runs in node on LAN (perRun: each listed row's own feed carries its stop flag) with per-row feeds that land,
hang or fail, and once more with its read cap lowered under its list cap, the case the backstop is there for: a later change
that lists more rows than it reads. A finished row whose feed was not read says "Not read" (rows the page reads are held
"Checking…" while their read is out or failed, NEXT 162 c), never its end word, and its figures stay dashes; a row whose feed was read keeps its word. Loopback with no failed stop: words."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

READ_CAP = "  const toRead = () => runs.filter((x) => x.id !== ctx.runId && !LIVE.includes(x.state)).slice(0, LIST_RUNS);"
STATES = {"r1": "done", "r2": "stopped", "r3": "done", "r4": "partial", "r5": "failed"}   # r1 is shown (the frame's own feed)
END = {"done": "Finished", "partial": "Partly finished", "stopped": "Stopped", "failed": "Failed"}

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
let timers = [], tick = null;
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => { timers = []; };
globalThis.setInterval = (f) => { tick = f; return 1; };
globalThis.clearInterval = () => {};
globalThis.__slot = () => Promise.resolve({ failed: false, stopping: false });
const asked = [];
globalThis.__get = (url) => {
  const id = decodeURIComponent(url.split('/')[4]); asked.push(id);
  const how = c.feeds[id] || 'ok';
  if (how === 'hang') return new Promise(() => {});
  if (how === 'fail') return Promise.reject(new Error('read failed'));
  return Promise.resolve({ state: { run: { state: c.states[id] } }, run: { report: { html: true } } });
};
const { mount } = await import(root + '/pages/reports.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const runs = Object.keys(c.states).map((id, i) => ({ id, state: c.states[id], started: `S${i + 1}` }));
const totals = () => ({ devices: 6, matches: 3, likely: 1, confirmed: 2, kev: 0, ports: 9, byLevel: { critical: 0, high: 1, medium: 2, low: 0, unknown: 0 } });
const model = { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals, tookWords: () => '', matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', clientText: (s) => s, LEVELS: ['critical', 'high', 'medium', 'low'],
  LEVEL_LABEL: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }, pl: (n, a, b) => (n === 1 ? a : b), uncheckedWhy: () => '' };
const ctx = { lan: Boolean(c.lan), site: 'lab', runId: 'r1', runs, sites: [{ site: 'lab', display_name: 'Lab', runs }], report: { html: true, pdf: false },
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' }, model, markReport() {} };
const feed = { state: { run: { state: 'done', finished: 'F' }, phase: { live: false }, stages: [], notes: [], coverage: { vulns: { word: 'checked' } } },
  meta: { run: { started: 'S0', profile: 'standard', range: '192.0.2.0/24' }, engagement: {}, authorisation: null },
  devices: () => [], on: () => () => {} };
const root2 = { innerHTML: '' };
const host = { innerHTML: '', classList: { add() {}, remove() {} }, querySelector: () => root2, addEventListener() {}, removeEventListener() {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); tick && tick(); };
const row = (id) => { const r = root2.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)); if (!r) return null;
  const cells = r.split(/<td[^>]*>/).slice(1).map((x) => text(x.split('</td>')[0])); return { end: cells[1], devices: cells[2] }; };
const page = mount(host, feed, ctx);
await settle(); await settle();
const out = { asked: [...new Set(asked)], rows: Object.fromEntries(Object.keys(c.states).map((id) => [id, row(id)])) };
page.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, *, feeds=None, lan=True, read_cap=None):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    src = (UI / "pages/reports.js").read_text()
    if read_cap is not None:                     # a later change that reads fewer rows than it lists: the backstop's case
        assert src.count(READ_CAP) == 1
        src = src.replace(READ_CAP, READ_CAP.replace(".slice(0, LIST_RUNS);", f".slice(0, {read_cap});"))
    (root / "pages/reports.js").write_text(src)
    (root / "catalog.js").write_text((UI / "catalog.js").read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\nexport const postForm = () => new Promise(() => {});\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: false } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    case = {"states": STATES, "feeds": feeds or {}, "lan": lan}
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_next188_lan_rows_the_page_reads_hold_while_loading_or_failed(tmp_path):
    """The held path (NEXT 162 c), not the backstop: r3 and r4 are inside toRead, so while their read hangs or after it failed they
    are held 'checking' (heldWord), never their end word; the backstop itself is the next test (rows listed but never read)."""
    out = _run(tmp_path, feeds={"r3": "hang", "r4": "fail"})
    rows = out["rows"]
    assert rows["r2"]["end"].startswith("Stopped") and rows["r5"]["end"].startswith("Failed")  # read: their own words
    # still loading, read failed: rows the page reads are held 'checking' (NEXT 162 c) until their flag is known; never their end word
    for rid in ("r3", "r4"):
        assert rows[rid]["end"] in ("Checking…", "Not read") and rows[rid]["devices"] == "—", (rid, rows[rid])


@needs_node
def test_next188_a_list_longer_than_its_reads_never_says_an_unread_rows_end_word(tmp_path):
    """S1: the read cap lowered under the list cap (2 reads, 5 rows listed): the rows past the reads are never read and say
    "Not read" with dashes, never Finished / Partly finished / Failed; the read rows keep their words."""
    out = _run(tmp_path, read_cap=2)
    assert out["asked"] == ["r2", "r3"]                                                     # the page read only two
    rows = out["rows"]
    assert rows["r2"]["end"].startswith("Stopped") and rows["r3"]["end"] == "Finished"
    for rid in ("r4", "r5"):
        assert rows[rid]["end"] == "Not read" and rows[rid]["devices"] == "—", (rid, rows[rid])


@needs_node
def test_next188_loopback_without_a_failed_stop_keeps_the_end_words(tmp_path):
    rows = _run(tmp_path, read_cap=2, lan=False)["rows"]
    assert rows["r4"]["end"].startswith(END["partial"]) and rows["r5"]["end"].startswith(END["failed"])   # perRun off: run.json's word stands
