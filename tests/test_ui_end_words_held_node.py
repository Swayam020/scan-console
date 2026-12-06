"""SAFETY (REHEARSAL 3 dry-run triage, pen 28 Nov 01:0x; Monitoring below, from ui-1's sweep): on a run that did not check for known vulnerabilities, Findings' right
column ("Not checked in this scan", view.coverage) carries the run's end word. While a Stop is out (not confirmed, or stopping) and
before the first slot read, that word is the Stop's own held word, never "Stopped" or another end word: view.summary passed `sw`
where coverage reads `he`, so coverage fell back to the run's own state ("Stopped") on a failed stop.

This runs the real view.summary of pages/vulns.js in node (with the real unconfirmed.js and catalog.js, copied as an ES module
tree), with k built by mount()'s own `const k = …` line (taken from the source), on a stopped run whose coverage has a not-checked area, and reads the badge."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"

HARNESS = r"""
const [, , root, casesJson, kLine] = process.argv;
globalThis.document = { querySelectorAll: () => [] };   // no Stop line on the page: the ctx says it (frame.js's stopFailed / stopping)
const { view } = await import(root + '/pages/vulns.js');
const { heldEnd, words } = await import(root + '/pages/unconfirmed.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const ctx = { lan: c.lan, stopFailed: () => c.failed, stopping: () => c.stopping };
  const feed = { meta: {}, state: { phase: { live: false }, run: { state: c.state },
    coverage: { ports: { word: 'checked' }, vulns: { word: 'not checked in this scan' }, tls: { word: 'not checked in this scan' } } } };
  const model = { totals: () => ({ devices: 3 }), pl: (n, a, b) => (n === 1 ? a : b), capFirst: (s) => s.charAt(0).toUpperCase() + s.slice(1),
                  uncheckedWhy: () => 'matching did not run', LEVEL_LABEL: {} };
  const ui = { esc, sevMark: () => '', fmt: String };
  const f = {};
  const k = new Function('feed', 'model', 'ui', 'f', 'ctx', 'heldEnd', 'words', kLine + ' return k;')(feed, model, ui, f, ctx, heldEnd, words);   // mount()'s own line
  const h = view.summary({ notRun: true }, k);
  const i = h.indexOf('<h2>Not checked in this scan</h2>');
  const badge = i < 0 ? null : (h.slice(i).match(/<span class="vn-end">([^<]*)<\/span>/) || [])[1] ?? '';
  out[name] = { badge, panel: i < 0 ? null : text(h.slice(i, h.indexOf('</section>', i))) };
}
console.log(JSON.stringify(out));
"""

ENDS = ("Stopped", "Interrupted", "Failed", "Partly finished")


@needs_node
def test_safety_findings_not_checked_panel_never_says_stopped_while_a_stop_is_out(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    for rel in ("pages/vulns.js", "pages/unconfirmed.js", "catalog.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(HARNESS)
    cases = {
        "failed_stopped": {"lan": True, "failed": True, "stopping": False, "state": "stopped"},
        "failed_partial": {"lan": True, "failed": True, "stopping": False, "state": "partial"},
        "stopping_stopped": {"lan": True, "failed": False, "stopping": True, "state": "stopped"},
        "unread_stopped": {"lan": False, "failed": False, "stopping": False, "state": "stopped"},   # loopback, no slot read yet
        "lan_stopped": {"lan": True, "failed": False, "stopping": False, "state": "stopped"},       # no Stop out: the run's own word
        "lan_interrupted": {"lan": True, "failed": False, "stopping": False, "state": "interrupted"},
    }
    src = (UI / "pages" / "vulns.js").read_text()
    k_line = next(ln.split("//")[0].strip() for ln in src.splitlines() if ln.startswith("  const k = { feed, model, ui, f,"))
    assert src.count("  const k = {") == 1 and "heldEnd" in k_line      # the one k mount() passes to every view call
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(cases), k_line],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    un = (UI / "pages" / "unconfirmed.js").read_text()
    for name in ("failed_stopped", "failed_partial", "stopping_stopped", "unread_stopped"):
        o = out[name]
        assert o["panel"] is not None, name                               # the panel is drawn (two areas not checked)
        assert o["badge"], name                                           # and carries a word
        assert not any(e in o["panel"] for e in ENDS), (name, o)          # never an end word while a Stop is out / unread
    assert out["failed_stopped"]["badge"] == out["failed_partial"]["badge"]          # the Stop's word, whatever the run says
    assert out["unread_stopped"]["badge"] == "Checking…"
    assert out["failed_stopped"]["badge"] != out["stopping_stopped"]["badge"]        # not confirmed and stopping differ
    for name in ("failed_stopped", "stopping_stopped"):
        assert f"'{out[name]['badge']}'" in un or f'"{out[name]["badge"]}"' in un, name   # the word is unconfirmed.js's own
    assert out["lan_stopped"]["badge"] == "Stopped" and out["lan_interrupted"]["badge"] == "Interrupted"   # the harness reads the badge


# ---------- the same class on Monitoring (ui-1's sweep, pen 28 Nov): the baseline chip said "Stopped part way" with no hold ----------
MON_HARNESS = r"""
const [, , root, casesJson] = process.argv;
globalThis.document = { querySelectorAll: () => [], createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(root + '/pages/monitoring.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const ctx = { lan: c.lan, stopFailed: () => c.failed, stopping: () => c.stopping,
    ui: { esc, svgIcon: () => '', head: (h) => `<h1>${h}</h1>`, fmt: String, fmtWindow: () => 'Not set', soonBanner: () => '' },
    model: { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals: () => ({ devices: 3, ports: 5, matches: 0, kev: 0 }), matchingRan: () => true, noneChecked: () => false, pl: (n, a, b) => (n === 1 ? a : b) } };
  const on = {};
  const feed = { meta: { siem: 'none' }, state: { phase: { live: c.live }, run: { state: c.state }, counts: {} },
                 on: (ev, fn) => { on[ev] = fn; return () => {}; } };
  const host = { innerHTML: '' };
  const chip = () => { const h = host.innerHTML, i = h.indexOf('<h2>What it would compare against</h2>');
    return i < 0 ? null : (h.slice(i).match(/<span class="chip">([^<]*)<\/span>/) || [])[1] ?? ''; };
  const v = mount(host, feed, ctx);
  out[name] = chip();
  if (c.flip) {   // the Stop fails after the page was drawn: the frame's stopChanged(), and a feed update (the 250 ms tick)
    c.failed = true; v.stopChanged(); out[name + '+stopChanged'] = chip(); v.destroy();
    c.failed = false; const v2 = mount(host, feed, ctx);
    c.failed = true; on.update(); await new Promise((r) => setTimeout(r, 400)); out[name + '+update'] = chip(); v2.destroy();
  } else v.destroy();
}
console.log(JSON.stringify(out));
"""


@needs_node
def test_safety_monitoring_baseline_chip_never_says_stopped_while_a_stop_is_out(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    for rel in ("pages/monitoring.js", "pages/unconfirmed.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(MON_HARNESS)
    base = {"lan": True, "failed": False, "stopping": False, "live": False}
    cases = {
        "failed_stopped": {**base, "failed": True, "state": "stopped"},
        "failed_done": {**base, "failed": True, "state": "done"},          # a failed stop's run may already read done
        "failed_partial_lan": {**base, "failed": True, "state": "partial"},
        "stopping_live": {**base, "stopping": True, "live": True, "state": "running"},
        "unread_stopped": {**base, "lan": False, "state": "stopped"},       # loopback, no slot read yet
        "lan_stopped": {**base, "state": "stopped"},                        # no Stop out: the run's own words
        "lan_done": {**base, "state": "done"},
        "lan_live": {**base, "live": True, "state": "running"},
        "flip": {**base, "state": "stopped", "flip": True},                 # drawn with no Stop out, then the Stop fails
    }
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(cases)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    run_words = ("Stopped part way", "Did not finish", "This scan is the baseline", "This scan is still running")
    for name in ("failed_stopped", "failed_done", "failed_partial_lan", "stopping_live", "unread_stopped"):
        assert out[name] and not any(w in out[name] for w in run_words), (name, out[name])
    assert out["failed_stopped"] == out["failed_done"] == out["failed_partial_lan"]     # the Stop's word, whatever the run says
    assert out["unread_stopped"] == "Checking…" and out["stopping_live"] != out["failed_stopped"]
    un = (UI / "pages" / "unconfirmed.js").read_text()
    assert f"'{out['failed_stopped']}'" in un and f"'{out['stopping_live']}'" in un        # unconfirmed.js's own words
    assert out["lan_stopped"] == "Stopped part way: not a full baseline"                  # the harness reads the chip
    assert out["lan_done"] == "This scan is the baseline" and out["lan_live"] == "This scan is still running"
    assert out["flip"] == "Stopped part way: not a full baseline"
    assert out["flip+stopChanged"] == out["failed_stopped"] and out["flip+update"] == out["failed_stopped"]   # both redraw paths
    mon = (UI / "pages" / "monitoring.js").read_text()   # the slot's own read moves it too (as every page with an end word)
    assert "const unslot = readSlot(ctx, redraw);" in mon and "destroy() { unslot(); " in mon and "stopChanged() { redraw(); unslot.again(); }" in mon
