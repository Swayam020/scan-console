"""SAFETY (pen 29 Nov, the NEXT 201 class on Reports; review NIT-1 of c2692660): Reports read each listed run's feed once per mount,
so a marker that landed after that read (a failed stop of the console's run) never held its row: it kept its end word until a
reload. Now, as History: when the Stop's signal moves (stop failed / stopping / the failed stop's run, stop_failed_run), every
run read with no marker is read again and held ('checking' / its hold) until that read lands; a second failed stop of another run
under a still-failed slot moves the signal too.

The real pages/reports.js and pages/unconfirmed.js run in node (loopback); net.js, feed.js and the slot read are stubs. Each feed
GET answers the marker as it stands when the GET is sent."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HELD = "Stop not confirmed"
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
let slotNow = { failed: false, stopping: false };
globalThis.__slot = () => Promise.resolve(slotNow);
const marks = {}; let gets = 0; let holdBack = c.inflight ? 'r3' : null; const held = []; const per = {};
const states = { r1: 'done', r2: 'done', r3: 'stopped', r4: 'done' };
globalThis.__get = (url) => { gets += 1; const id = decodeURIComponent(url.split('/')[4]); per[id] = (per[id] || 0) + 1;
  const answer = { state: { run: { state: states[id] } }, run: { report: { html: true } }, mark: marks[id] === true };
  if (holdBack === id) { holdBack = null; return new Promise((r) => held.push(() => r(answer))); }
  return Promise.resolve(answer); };
const { mount } = await import(root + '/pages/reports.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const runs = Object.keys(states).map((id, i) => ({ id, state: states[id], started: `S${i + 1}` }));
const totals = () => ({ devices: 6, matches: 3, likely: 1, confirmed: 2, kev: 0, ports: 9, byLevel: { critical: 0, high: 1, medium: 2, low: 0, unknown: 0 } });
const model = { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals, tookWords: () => '', matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', clientText: (s) => s, LEVELS: ['critical', 'high', 'medium', 'low'],
  LEVEL_LABEL: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }, pl: (n, a, b) => (n === 1 ? a : b), uncheckedWhy: () => '' };
const ctx = { lan: false, site: 'lab', runId: 'r1', runs, sites: [{ site: 'lab', display_name: 'Lab', runs }], report: { html: true, pdf: false },
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' }, model, markReport() {} };
const feed = { state: { run: { state: 'done', finished: 'F' }, phase: { live: false }, stages: [], notes: [], coverage: { vulns: { word: 'checked' } } },
  meta: { run: { started: 'S0', profile: 'standard', range: '192.0.2.0/24' }, engagement: {}, authorisation: null, stop_unconfirmed: false },
  devices: () => [], on: () => () => {} };
const root2 = { innerHTML: '' };
const host = { innerHTML: '', classList: { add() {}, remove() {} }, querySelector: () => root2, addEventListener() {}, removeEventListener() {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); tick && tick(); };
const fire = async () => { const t = timers; timers = []; t.forEach((f) => f()); await settle(); await settle(); };
const word = (id) => { const r = root2.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)) || ''; return text((r.split(/<td[^>]*>/)[2] || '').split('</td>')[0]); };
const out = {};
const page = mount(host, feed, ctx);
await settle(); await settle();
out.before = word('r3'); const g0 = gets; const r30 = per.r3 || 0;
marks.r3 = true;                                              // the marker lands after the page read r3
slotNow = { failed: true, stopping: false, failedRun: 'lab/r3' };
if (c.hold) holdBack = 'r3';                                  // its new read is held back: what does the row say meanwhile?
await fire();                                                 // the slot's next read: the stop failed
out.between = word('r3');
while (held.length) held.shift()(); await settle(); await settle();
out.after = word('r3'); out.reread = gets - g0; out.r3reads = (per.r3 || 0) - r30;
if (c.second) {                                               // a SECOND failed stop (r4) while the slot still says failed
  out.r4Before = word('r4');
  marks.r4 = true; slotNow = { failed: true, stopping: false, failedRun: c.keyed === false ? 'lab/r3' : 'lab/r4' };
  await fire(); out.r4After = word('r4');
}
page.destroy();
if (c.gone) { const g1 = gets; slotNow = { failed: true, stopping: false, failedRun: 'lab/r2' }; await fire(); out.afterGone = gets - g1; }
console.log(JSON.stringify(out));
"""


def _run(tmp_path, **case):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    (root / "pages/reports.js").write_text((UI / "pages/reports.js").read_text())
    (root / "catalog.js").write_text((UI / "catalog.js").read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\nexport const postForm = () => new Promise(() => {});\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_reports_a_marker_after_the_read_holds_the_row_once_the_stop_fails(tmp_path):
    out = _run(tmp_path)
    assert out["before"].startswith("Stopped"), out
    assert out["after"] == HELD and 1 <= out["reread"] <= 5, out                 # at most LIST_RUNS reads per signal move


@needs_node
def test_reports_a_second_failed_stop_of_another_run_reads_that_run_again(tmp_path):
    out = _run(tmp_path, second=True)
    assert out["after"] == HELD and out["r4Before"] == "Finished", out
    assert out["r4After"] == HELD, out


@needs_node
def test_reports_while_the_new_read_is_out_the_row_never_says_its_end_word(tmp_path):
    out = _run(tmp_path, hold=True)
    assert not out["between"].startswith("Stopped") and out["between"], out          # held ('checking') while it is read again
    assert out["after"] == HELD, out


@needs_node
def test_reports_a_second_failed_stop_with_no_new_run_key_is_not_read_again(tmp_path):
    """The key is what moves the signal: an answer that still names the first run (or none, an older console) leaves r4 as read."""
    out = _run(tmp_path, second=True, keyed=False)
    assert out["after"] == HELD and out["r4After"] == "Finished", out


@needs_node
def test_reports_a_read_already_out_when_the_stop_fails_is_read_again(tmp_path):
    """Review SHOULD-1 (3419bba8): r3's FIRST read is sent before the marker lands (it answers no marker) and is held until
    after the signal moved; the gen check reads it again, so the row ends held, never on its end word."""
    out = _run(tmp_path, inflight=True)
    assert out["after"] == HELD, out
    assert out["r3reads"] == 1, out                                                  # the stale answer's one new read


@needs_node
def test_reports_after_destroy_a_signal_move_reads_nothing(tmp_path):
    out = _run(tmp_path, gone=True)
    assert out["afterGone"] == 0, out
