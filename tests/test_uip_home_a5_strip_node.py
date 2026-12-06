"""SAFETY demo walk A5 (ui-1's walk, 28 Nov; pen order): Home read the run list once, from the frame's boot, so after a Stop on
the same page the natural path (Stop, then Overview) showed "Scanning <network> · Running now · Watch it live" under "The scan
was stopped" until a reload. Home now reads /api/sites again: at mount while a listed run reads live, every 5 s while one does or
a Stop is out, and at once on the Stop's signal and the feed's done. While a Stop is out (stopping, or not confirmed) the run a
list said was live keeps its strip in the Stop's words, even once the list says stopped (a failed stop's run lists as stopped
while its tools may live on); a read that fails keeps the last list.

The real pages/home.js and pages/unconfirmed.js run in node; net.js, feed.js, plan.js and the slot's stopslot.js are stubs. The
test answers each /api/sites GET, captures every timer and fires them, and moves Date.now past the stop's 15 s clear hold."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] };
const timers = new Map(); let tid = 0;
globalThis.setTimeout = (f) => { timers.set(++tid, f); return tid; };
globalThis.clearTimeout = (id) => { timers.delete(id); };
let now = 1e12; Date.now = () => now;
let slotNow = { failed: Boolean(c.slotFailed), stopping: false };
globalThis.__slot = () => (c.slotPending ? new Promise(() => {}) : Promise.resolve(slotNow));   // slotPending: the first read never answers
const run = (id, state) => ({ id, state, started: `start-${id}` });
const older = c.onlyRun ? [] : [run('r1', 'done')];              // onlyRun (NEXT 198): the network's first scan, no finished one before it
let listNow = c.listStopped ? [run('r2', 'stopped'), ...older] : [run('r2', 'running'), ...older], failNext = false, siteGets = 0;
let markNow = false;                                             // the run's own stop flag (its folder's marker), as its feed says it
globalThis.__get = (url) => {
  if (url === '/api/sites') { siteGets += 1; if (failNext) { failNext = false; return Promise.reject(new Error('read failed')); } return Promise.resolve({ sites: [{ site: 'lab', display_name: 'Lab', runs: listNow }] }); }
  const id = decodeURIComponent(url.split('/')[4]);
  return Promise.resolve({ state: { run: { state: listNow.find((r) => r.id === id)?.state || 'done', started: `start-${id}` }, devices: new Map() }, mark: id === 'r2' && markNow });
};
const { mount } = await import(root + '/pages/home.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const ctx = { lan: Boolean(c.lan), site: 'lab', runId: 'r2', sites: [{ site: 'lab', display_name: 'Lab', runs: c.bootStopped ? [run('r2', 'stopped'), ...older] : [run('r2', 'running'), ...older] }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '', kevTag: () => '' },
  model: { tookWords: () => '', kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals: () => ({ devices: 2, matches: 0, kev: 0, byLevel: {} }), matchingRan: () => true, deviceMark: () => ({ level: 'none' }), deviceChecked: (v) => !v.fragile, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish', pl: (n, a, b) => (n === 1 ? a : b) } };
const on = {};
const feed = { state: { run: { state: 'running', started: 'start-r2' }, phase: { live: true, text: 'Scanning' }, step: 'Open ports', progress: 0.2, progressKnown: false, findings: [], notes: [], devices: new Map(), coverage: {} },
  meta: {}, on(ev, f) { (on[ev] ||= []).push(f); return () => {}; } };
const settle = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r)); };
const fire = async () => { const t = [...timers.values()]; timers.clear(); t.forEach((f) => f()); await settle(); };
const host = { innerHTML: '', querySelectorAll: () => [] };
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const strip = () => { const m = host.innerHTML.match(/<section class="hm-live">[\s\S]*?<\/section>/); return m ? text(m[0]) : ''; };
const cardEnd = () => { const m = host.innerHTML.match(/<div class="hm-card-f">([\s\S]*?)<\/div>/); return m ? text(m[1]) : null; };
const runningNow = () => { const m = host.innerHTML.match(/<dt>Running now<\/dt><dd>([\s\S]*?)<\/dd>/); return m ? text(m[1]) : null; };
const out = {};
const snap = (k) => { out[k] = { strip: strip(), now: runningNow() }; };
const page = mount(host, feed, ctx);
await settle();
snap('mount');                                                   // the boot list, read again at mount (the slot answered clear)
const all = () => text(host.innerHTML);
out.mountText = all();
if (c.case === 'walk') {
  listNow = [run('r2', 'stopped'), ...older];            // the stop's POST is out; the server already lists the run stopped
  slotNow = { failed: false, stopping: true }; page.stopChanged(); await settle();
  snap('stopping'); out.stoppingCard = cardEnd();
  await fire(); snap('stoppingPoll');                             // the 5 s poll: the list says stopped, the Stop is still out
  slotNow = { failed: false, stopping: false }; await fire();     // the slot reads clear: its 15 s hold starts
  snap('hold'); out.holdCard = cardEnd();
  now += 16000; await fire();                                     // past the hold: the stop is settled
  snap('settled'); out.settledText = all();
  out.timersLeft = timers.size;                                   // a slot timer (mounted reader) only: no list poll with nothing live
}
if (c.case === 'failed') {
  listNow = [run('r2', 'stopped'), ...older];
  slotNow = { failed: true, stopping: false }; page.stopChanged(); await settle();
  await fire(); snap('failed'); out.failedCard = cardEnd();
}
if (c.case === 'lan') {
  listNow = [run('r2', 'stopped'), ...older];                      // the list says stopped before the marker lands
  await fire(); snap('lanEnded'); out.lanEnded.card = cardEnd();
  markNow = true; await fire(); snap('lanMarked'); out.lanMarked.card = cardEnd();   // the marker lands: the next poll reads it
  markNow = false; await fire(); snap('lanStale'); out.lanStale.card = cardEnd();     // r1 SHOULD-1: an older answer never frees it
  now += 181000; await fire(); out.lanTimersAfter = timers.size;  // past the follow window: no more polls
}
if (c.case === 'readfails') {
  failNext = true; listNow = [run('r2', c.doneRun ? 'done' : 'stopped'), ...older];
  on.done.forEach((f) => f()); await settle(); snap('afterFail');  // the feed's done: a re-read, which fails: the last list stands
  on.done.forEach((f) => f()); await settle(); snap('afterRead');  // the next one answers
  out.afterReadText = all();
}
out.siteGets = siteGets;
page.destroy();
const g = siteGets; await fire(); out.getsAfterGone = siteGets - g;
console.log(JSON.stringify(out));
"""


def _run(tmp_path, case, **kw):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text("export const buildPlan = () => [];\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({"case": case, **kw})],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_safety_a5_stop_then_overview_never_reads_running_once_the_stop_is_settled(tmp_path):
    out = _run(tmp_path, "walk")
    assert out["mount"]["strip"].startswith("Scanning Lab Scanning · Open ports") and out["mount"]["now"] == "Started start-r2"
    # the Stop is out: the list already says stopped, the strip stays, in the Stop's words (never "Running now", never gone)
    for k in ("stopping", "stoppingPoll", "hold"):
        assert out[k]["strip"] == "Scanning Lab Stopping… Watch it live", (k, out[k])
        assert out[k]["now"] == "Stopping… · started start-r2", (k, out[k])
    assert out["settled"] == {"strip": "", "now": "Nothing"}      # settled: no strip (was "Running now · Watch it live" to a reload)
    assert out["timersLeft"] == 1                                 # the slot's own 2 s read only: the list poll stopped


@needs_node
def test_safety_a5_a_stop_not_confirmed_keeps_the_strip_in_its_words(tmp_path):
    out = _run(tmp_path, "failed")
    assert out["failed"]["strip"] == "Scanning Lab Stop not confirmed Watch it live"
    assert out["failed"]["now"] == "Stop not confirmed · started start-r2"


@needs_node
def test_safety_a5_the_boot_list_is_read_again_at_mount(tmp_path):
    # the frame's boot list said running; the server says stopped, the Stop is settled (Overview opened after the stop)
    out = _run(tmp_path, "boot", listStopped=True)
    assert out["siteGets"] >= 1                                  # at mount (and on the slot's first answer)
    assert out["mount"] == {"strip": "", "now": "Nothing"}       # was "Scanning Lab · Running now · Watch it live" until a reload


@needs_node
def test_safety_a5_a_failed_read_keeps_the_last_list(tmp_path):
    out = _run(tmp_path, "readfails")
    assert out["afterFail"]["now"] == "Started start-r2"         # a failed read: never "Nothing" running on a guess
    assert out["afterRead"] == {"strip": "", "now": "Nothing"}   # the next read lists it stopped (no Stop out): gone
    assert out["getsAfterGone"] == 0                              # no read after the page is gone


@needs_node
def test_safety_a5_review_should1_after_a_reload_a_failed_stop_never_reads_nothing_running(tmp_path):
    # a reload after a failed stop: the boot list already says stopped (never seen live), the slot says not confirmed
    out = _run(tmp_path, "boot", bootStopped=True, listStopped=True, slotFailed=True)
    assert out["mount"] == {"strip": "", "now": "Stop not confirmed"}   # was "Nothing"


@needs_node
def test_safety_a5_review_should1_before_the_first_slot_read_never_reads_nothing_running(tmp_path):
    out = _run(tmp_path, "boot", listStopped=True, slotPending=True)          # the list answers stopped, the slot never answers
    assert out["mount"] == {"strip": "Scanning Lab Checking… Watch it live", "now": "Checking… · started start-r2"}


@needs_node
def test_safety_a5_review_should2_lan_reads_a_run_that_ended_again_until_its_marker_lands(tmp_path):
    out = _run(tmp_path, "lan", lan=True)
    # r1 MUST-1: a listed live LAN run keeps its live words (its feed is never read here, so it is 'checking' all run long)
    assert out["mount"] == {"strip": "Scanning Lab Scanning · Open ports Watch it live", "now": "Started start-r2"}
    assert out["lanEnded"]["strip"] == "" and out["lanEnded"]["now"] == "Nothing" and "· Stopped " in out["lanEnded"]["card"]
    # the marker landed after the list said stopped: the run's feed is read again on the next poll, and it holds
    assert "· Stop not confirmed " in out["lanMarked"]["card"] and "· Stopped " not in out["lanMarked"]["card"], out["lanMarked"]
    assert out["lanMarked"]["strip"] == "Scanning Lab Stop not confirmed Watch it live"
    assert out["lanMarked"]["now"] == "Stop not confirmed · started start-r2"
    assert out["lanStale"] == out["lanMarked"]                               # a flag read true stays true for the mount
    assert out["lanTimersAfter"] == 0                                        # the follow ends after frame.js LAN_SLOW_FOR_MS


@needs_node
def test_safety_a5_r1_must1_a_listed_live_run_keeps_its_live_words_before_the_first_slot_read(tmp_path):
    out = _run(tmp_path, "boot", slotPending=True)                          # the list stays running; the slot never answers
    assert out["mount"] == {"strip": "Scanning Lab Scanning · Open ports Watch it live", "now": "Started start-r2"}


@needs_node
def test_next198_after_a_stop_the_scanned_networks_card_reads_its_new_run_without_a_reload(tmp_path):
    """NEXT 198 (ui-1, 28 Nov): the network's card under "The networks" read "No finished scan of this network yet" after its
    first scan ended, until a reload (the cards read the frame's boot list). A5's one re-read list now feeds the cards too
    (home.js: every reader reads `sites`; `ctx.sites` only seeds it). Pinned on the walk: first scan of the network, Stop, settled."""
    out = _run(tmp_path, "walk", onlyRun=True)
    assert "No finished scan of this network yet" in out["mountText"]
    assert out["settled"] == {"strip": "", "now": "Nothing"}
    assert "No finished scan of this network yet" not in out["settledText"]
    # ui-3's Home cards (7a7008f3, merged into feat/ui-tonight): a stopped latest run reads "Latest scan <t> · Stopped" ("finished"
    # only for a run that finished). The page's head still reads the harness feed, which stays live for the whole walk (the walk
    # moves the list and the slot only), hence "Scanning now" in settledText: fixture wording, not the card's
    assert "Latest scan start-r2 · Stopped" in out["settledText"] and "Latest finished" not in out["settledText"], out["settledText"]
    # review 73b11734 SHOULD-1: the card the fresh list brings in mid-Stop says the Stop's words, never an end
    for k in ("stoppingCard", "holdCard"):
        assert "Latest scan start-r2 · Stopping…" in out[k] and "Stopped" not in out[k] and "Latest finished" not in out[k], (k, out[k])
    failed = _run(tmp_path / "f", "failed", onlyRun=True)["failedCard"]
    assert "Latest scan start-r2 · Stop not confirmed" in failed and "Latest finished" not in failed, failed


@needs_node
def test_next198_a_first_scan_that_ends_done_fills_its_card_without_a_reload(tmp_path):
    """review 73b11734 NIT-1: the normal end too (the feed's done re-reads the list; the first read fails, the next answers)."""
    out = _run(tmp_path, "readfails", onlyRun=True, doneRun=True)
    assert "No finished scan of this network yet" in out["mountText"]
    assert "No finished scan of this network yet" not in out["afterReadText"]
    assert "Latest finished scan start-r2" in out["afterReadText"] and "Stopped" not in out["afterReadText"], out["afterReadText"]
