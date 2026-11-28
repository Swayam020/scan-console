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
const marks = { r1: false, r2: false, r3: false };
let holdBack = null; const held = [];
globalThis.__get = (url) => {
  const id = decodeURIComponent(url.split('/')[4]);
  const answer = { state: { run: { state: 'done', finished: '2026-01-01T12:30:00+05:30' }, stages: [], coverage: { vulns: { word: 'checked' } }, devices: new Map(), headline: [] }, mark: marks[id] };
  if (holdBack === id) { holdBack = null; return new Promise((r) => held.push(() => r(answer))); }
  return Promise.resolve(answer);
};
const { mount } = await import(root + '/pages/history.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const runs = ['r1', 'r2', 'r3'].map((id, i) => ({ id, state: 'done', started: `2026-01-0${3 - i}T10:00:00+05:30` }));
const ctx = { lan: false, site: 'lab', runId: 'r1', sites: [{ site: 'lab', display_name: 'Lab', runs }],
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' },
  model: { totals: () => ({ devices: 6, matches: 3, kev: 1, byLevel: { high: 3 } }), matchingRan: () => true, pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: 'done' }, phase: { live: false } }, meta: {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
const fire = async () => { const t = timers; timers = []; t.forEach((f) => f()); await settle(); };
const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
const word = (id) => { const row = host.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)) || ''; return (row.split('<td>')[3] || '').split('</td>')[0].replace(/<[^>]+>/g, '').trim(); };
const out = {};
if (c.case === 'inflight') holdBack = 'r2';                // r2's first read is still on its way when the stop fails
const page = mount(host, feed, ctx);
await settle();                                            // the slot's first answer: clear; the reads land with no marker
out.before = word('r2');
marks.r2 = true;                                           // then a marker lands on r2 (the page has read it, or is reading it)
slotNow = { failed: true, stopping: false };
if (c.case === 'hold') holdBack = 'r2';                     // its new read is held back: what does the row say meanwhile?
await fire();                                              // the slot's next read: the stop failed (redo)
out.between = word('r2');
while (held.length) held.shift()(); await settle();        // the held read lands (the old answer, for 'inflight')
out.after = word('r2');
out.r3 = word('r3');
page.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, case):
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
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({"case": case})],
                       capture_output=True, text=True, env=env, timeout=60)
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
    assert "const stopSig = () => `${stopFailed()}|${stopping()}`;" in h
    assert ("const reread = () => { if (stopSig() === lastStop) return; lastStop = stopSig(); gen += 1; for (const [id, v] of [...snaps]) "
            "if (v && (v === 'failed' || v.mark !== true)) snaps.delete(id); };") in h
    assert "sig = holdSig(); reread(); compute();" in h and h.count("reread();") == 1   # called from redo only
    assert "if (g !== gen) { snaps.delete(run.id); if (!gone) load(run); return; }" in h
    assert h.index("catch { snaps.set(run.id, 'failed'); }") < h.index("if (g !== gen)") < h.index("    if (gone) return;\n    // NEXT 162 b")
