"""SAFETY NEXT 201 (item 35; pen 28 Nov 05:2x, from ui-2's 178 a pre-answer). An open History page read each run's feed once per
mount, so a marker that landed after that read (a failed stop of this console's run) never held the run: it kept its end word
until a reload. Now, when the Stop's signal moves (redo: the slot's answer or the Stop's lines), every run read with no marker is
read again, and is unread (held) until that read lands. A read already in flight when the signal moved is read again (gen).
Loopback (pen: the LAN poll is a NEXT idea, not this patch).

The real pages/history.js and pages/unconfirmed.js run in node. net.js, feed.js and the slot's stopslot.js are stubs: the slot
answers what the test says (its 2 s timer is captured and fired by the test). Each feed GET answers the marker as it stood when
the GET was sent; a GET can be held back and released later."""
import json
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
SLOT_IMPORT = "import('/static/ui/analyst/scan/stopslot.js')"

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
let timers = [];
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => { timers = []; };
let slotNow = { failed: false, stopping: false };
globalThis.__slot = () => Promise.resolve(slotNow);
const marks = {};
let holdBack = null; const held = []; let gets = 0, failOnce = c.failOnce || null;
globalThis.__get = (url) => {
  const id = decodeURIComponent(url.split('/')[4]); gets += 1;
  if (failOnce === id) { failOnce = null; return Promise.reject(new Error('read failed')); }
  const answer = { state: { run: { state: 'done', finished: '2026-01-01T12:30:00+05:30' }, stages: [], coverage: { vulns: { word: 'checked' } }, devices: new Map(), headline: [] }, mark: marks[id] === true };
  if (holdBack === id) { holdBack = null; return new Promise((r) => held.push(() => r(answer))); }
  return Promise.resolve(answer);
};
const { mount } = await import(root + '/pages/history.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const runs = Array.from({ length: c.n || 3 }, (_, i) => ({ id: `r${i + 1}`, state: 'done', started: `2026-01-${String(28 - i).padStart(2, '0')}T10:00:00+05:30` }));
const ctx = { lan: false, site: 'lab', runId: c.runId || 'r1', sites: [{ site: 'lab', display_name: 'Lab', runs }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' },
  model: { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', tookWords: () => '', totals: () => ({ devices: 6, matches: 3, kev: 1, byLevel: { high: 3 } }), matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: 'done' }, phase: { live: false } }, meta: {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
const fire = async () => { const t = timers; timers = []; t.forEach((f) => f()); await settle(); };
let onChange = null;
const host = { innerHTML: '', addEventListener(t, f) { if (t === 'change') onChange = f; }, removeEventListener() {} };
const cmp = () => (host.innerHTML.includes('compared with the later') ? 'compare' : host.innerHTML.includes('Reading the two scans') ? 'reading' : host.innerHTML.includes('Tick two finished scans') ? 'tick' : 'other');
const tickRun = async (id) => { onChange({ target: { closest: () => ({ dataset: { pick: id }, checked: true }) } }); await settle(); };
const word = (id) => { const row = host.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)) || ''; return (row.split('<td>')[3] || '').split('</td>')[0].replace(/<[^>]+>/g, '').trim(); };
const out = {};
if (c.case === 'inflight' || c.case === 'gone') holdBack = 'r2';                // r2's first read is still on its way when the stop fails
const page = mount(host, feed, ctx);
await settle();                                            // the slot's first answer: clear; the reads land with no marker
if (c.tick) await tickRun(c.tick);                         // the user ticks a run (past the chart's twelve)
out.before = word('r2'); out.cmpBefore = cmp();
if (c.mark !== false) marks.r2 = true;                     // then a marker lands on r2 (the page has read it, or is reading it)
slotNow = { failed: true, stopping: false, failedRun: c.keyed === false ? undefined : 'lab/r2' };
if (c.case === 'hold') holdBack = c.holdId || 'r2';        // its new read is held back: what does the row say meanwhile?
await fire();                                              // the slot's next read: the stop failed (redo)
out.between = word('r2'); out.cmpBetween = cmp();
if (c.case === 'gone') { page.destroy(); const g0 = gets; while (held.length) held.shift()(); await settle(); out.getsAfterGone = gets - g0; console.log(JSON.stringify(out)); process.exit(0); }
while (held.length) held.shift()(); await settle();        // the held read lands (the old answer, for 'inflight')
out.after = word('r2'); out.cmpAfter = cmp();
if (c.second) { marks.r3 = true; if (c.keyed !== false) slotNow = { failed: true, stopping: false, failedRun: 'lab/r3' }; await fire(); await settle(); out.r3Second = word('r3'); }   // a SECOND failed stop (r3) while the slot still says failed
if (c.clearAfter) { slotNow = { failed: false, stopping: false }; await fire(); out.cmpCleared = cmp(); }   // the stop clears: a second move
out.r3 = word('r3');
page.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, case, **kw):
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
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({"case": case, **kw})],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


UNCONF = "Stop not confirmed"   # History's own held word (history.js ended())


@needs_node
def test_safety_next201_a_marker_after_the_read_holds_the_row_once_the_stop_moves(tmp_path):
    out = _run(tmp_path, "plain")
    assert out["before"] == "Finished"                       # read with no marker: its end word (as on main)
    assert out["after"].startswith(UNCONF)                   # the stop failed: read again, its marker holds it
    assert out["r3"] == "Finished"                            # a run with no marker is read again and freed again


@needs_node
def test_safety_next201_while_the_new_read_is_out_the_row_never_says_its_end_word(tmp_path):
    out = _run(tmp_path, "hold")
    assert out["between"].startswith("Checking…")              # unread while its read is out: held, never "Finished"
    assert out["after"].startswith(UNCONF)


@needs_node
def test_safety_next201_a_read_on_its_way_when_the_stop_moved_is_read_again(tmp_path):
    out = _run(tmp_path, "inflight")
    assert out["between"].startswith("Checking…")
    assert out["after"].startswith(UNCONF)                   # the old answer (no marker) is dropped; the new read holds it


def test_safety_next201_the_reread_is_tied_to_the_stops_signal_only():
    h = (UI / "pages/history.js").read_text()
    assert "const stopSig = () => `${stopFailed()}|${stopping()}|${failedRun(ctx)}`;" in h
    assert ("const reread = () => { if (stopSig() === lastStop) return; lastStop = stopSig(); gen += 1; for (const [id, v] of [...snaps]) "
            "if (v && (v === 'failed' || v.mark !== true)) snaps.delete(id); };") in h
    assert "sig = holdSig(); reread(); compute();" in h and h.count("reread();") == 1   # called from redo only
    assert "if (g !== gen) { snaps.delete(run.id); if (!gone) load(run); return; }" in h
    assert h.index("catch { snaps.set(run.id, 'failed'); }") < h.index("if (g !== gen)") < h.index("    if (gone) return;\n    // NEXT 162 b")


# NEXT 201 b (opus medium read of 2415668f: S1, S2 and its test gaps). runId 'rX' is not listed, so the Stop holds no shown
# run; since N2 (pen 28 Nov) loopback holds the site's newest (r1) whatever the list holds, so the picks are r2 and r3 (ticked
# by hand: r3 replaces r1) and only the re-read is seen. mark=False: no marker lands, the stop's signal still moves.
@needs_node
def test_next201b_s1_the_compare_picks_survive_the_reread(tmp_path):
    out = _run(tmp_path, "hold", runId="rX", mark=False, tick="r3", holdId="r2")
    assert out["cmpBefore"] == "compare"                      # r2 and r3
    assert out["cmpBetween"] == "reading"                     # a pick being read again: no compare, never "Tick two"
    assert out["cmpAfter"] == "compare"                       # read again: the same two picks compare (was: "Tick two" for good)


@needs_node
def test_next201b_s2_a_ticked_run_past_the_chart_is_read_again(tmp_path):
    out = _run(tmp_path, "plain", runId="rX", mark=False, n=14, tick="r14", clearAfter=True)
    assert out["cmpBefore"] == "compare"                      # r2 and r14 (read when ticked)
    assert out["cmpAfter"] == "compare"                       # the stop failed: r14 is read again
    assert out["cmpCleared"] == "compare"                     # the stop cleared (no hold per run): r14 is read again too
                                                              # (was: "Reading the two scans…" until a reload)


@needs_node
def test_next201b_a_failed_first_read_is_read_again_when_the_stop_moves(tmp_path):
    out = _run(tmp_path, "plain", runId="rX", mark=False, failOnce="r2")
    assert out["before"] == "Finished"                         # loopback, no stop known: the list's word, as on main (perRun false)
    assert out["after"] == "Finished"                          # the stop failed (perRun): a failed read kept would say "Not read";
                                                               # it was read again on the move and answered with no marker


@needs_node
def test_next201b_no_read_again_after_the_page_is_gone(tmp_path):
    out = _run(tmp_path, "gone")                               # r2's first read is held; the stop fails (gen moves); the page goes
    assert out["getsAfterGone"] == 0                           # the stale read lands after unmount: never sent again


@needs_node
def test_next201_edge_a_second_failed_stop_while_the_slot_still_says_failed(tmp_path):
    # pen 29 Nov: the slot's flag does not move between two failed stops (the manager refuses starts while one is failed, so
    # this needs a missed clear: a hidden tab's throttled slot reads, or reads that failed meanwhile). Does r3 get read again?
    # Fixed: the state route names the failed stop's run (stop_failed_run), the slot reads it (failedRun) and History keys its
    # re-read on it, so the second failed stop moves the signal and r3 is read again: held, never its end word.
    out = _run(tmp_path, "plain", second=True)
    assert out["after"].startswith(UNCONF)
    assert out["r3Second"].startswith(UNCONF), out
    # an answer with no run key (an older console) keeps the flag-only signal: r3 is not read again (the gap this closes)
    old = _run(tmp_path / "old", "plain", second=True, keyed=False)
    assert old["after"].startswith(UNCONF) and old["r3Second"] == "Finished", old
