"""SAFETY NEXT 183 (ui-1's sweep, 28 Nov; pen 03:4x): Changes names the scans between its baseline and the shown one ("The stopped
25 Nov scan is not used as the baseline"). That end word is run.json's state from the site's run list: the page reads no feed for
those runs, so it has no stop flag for them. While runs are held one by one (perRun: LAN, or a stop not confirmed) or before the
first slot read, one of them may be a held run (a marker left on an older run), so the line names them by day only.

This runs the real mount() of pages/changes.js in node (with the real unconfirmed.js and where.js, copied as an ES module tree;
the loopback slot read, /static/ui/analyst/scan/stopslot.js, is a stub answering the case's slot), one node process per case (the
slot is module state), and reads the lede."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"

STUB = r"""export const stopSlot = () => (globalThis.__slot === null ? new Promise(() => {}) : Promise.resolve(globalThis.__slot));
"""

HARNESS = r"""
import { registerHooks } from 'node:module';
const [, , root, caseJson] = process.argv;
registerHooks({ resolve(spec, context, next) {   // the loopback slot read: the stub, never a server
  return spec === '/static/ui/analyst/scan/stopslot.js' ? { url: root + '/stopslot.mjs', shortCircuit: true } : next(spec, context);
} });
const c = JSON.parse(caseJson);
globalThis.__slot = c.slot;
globalThis.document = { querySelectorAll: () => [], createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(root + '/pages/changes.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const box = { innerHTML: '' };
const host = { classList: { add() {}, remove() {} }, set innerHTML(v) {}, querySelector: () => box };
const ctx = { lan: c.lan, stopFailed: () => c.failed, stopping: () => false, site: 'lab', runId: '20261127_090000',
  sites: [{ site: 'lab', display_name: 'Lab', runs: [{ id: '20261127_090000', state: 'done' }, { id: '20261126_090000', state: 'partial' },
    { id: '20261125_090000', state: 'stopped' }, { id: '20261120_100000', state: 'done' }] }],
  model: { deviceMark: () => ({ level: 'none' }), deviceStatus: () => 'checked', portText: String, totals: () => ({ devices: 2 }) },
  ui: { esc, sevMark: () => '', svgIcon: () => '', nameOf: (v) => v.id, roleLabel: () => '', fmt: String, fmtTime: () => '27 Nov' } };
const feed = { meta: { run: { started: 0 }, scope_known: true, scope: { allow: [] } },
  state: { diff: { previous: '20261120_100000', new: [], gone: [], changes: [] }, phase: { live: false }, run: { state: 'done' } },
  devices: () => [], device: () => null, on: () => () => {} };
const v = mount(host, feed, ctx);
await new Promise((r) => setTimeout(r, 150));   // the first slot read answers and re-renders (loopback)
const h = box.innerHTML, i = h.indexOf('<p class="ch-lede">');
console.log(JSON.stringify(i < 0 ? null : h.slice(i + 19, h.indexOf('</p>', i)).replace(/&#39;/g, "'")));
v.destroy();
process.exit(0);
"""

CLEAR = {"failed": False, "stopping": False}
CASES = {
    "loop_clear": {"lan": False, "failed": False, "slot": CLEAR},                              # nothing holds: the run's own words
    "loop_unread": {"lan": False, "failed": False, "slot": None},                              # the slot read never answers
    "loop_slot_failed": {"lan": False, "failed": False, "slot": {"failed": True, "stopping": False}},   # a marker (187: restart)
    "loop_frame_failed": {"lan": False, "failed": True, "slot": CLEAR},                        # the frame's own failed Stop
    "lan": {"lan": True, "failed": False, "slot": None},                                       # LAN: per run, no flag read here
    "lan_failed": {"lan": True, "failed": True, "slot": None},
}
ENDS = ("stopped", "partly finished", "interrupted", "failed", "unreadable")


def _run(tmp_path, case):
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(case)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_safety_next183_skipped_scans_carry_no_end_word_while_runs_are_held(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    for rel in ("pages/changes.js", "pages/unconfirmed.js", "pages/where.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(HARNESS)
    (tmp_path / "stopslot.mjs").write_text(STUB)
    out = {name: _run(tmp_path, c) for name, c in CASES.items()}
    # the control: with nothing held the line names each skipped scan with its own end word (the harness reads the line)
    assert "The partly finished 26 Nov scan, The stopped 25 Nov scan are not used as the baseline." in out["loop_clear"], out
    for name in ("loop_unread", "loop_slot_failed", "loop_frame_failed", "lan", "lan_failed"):
        lede = out[name]
        assert lede and "The 26 Nov scan, The 25 Nov scan are not used as the baseline." in lede, (name, lede)   # still said, by day
        assert not any(f"The {e} " in lede for e in ENDS), (name, lede)                                          # never an end word
