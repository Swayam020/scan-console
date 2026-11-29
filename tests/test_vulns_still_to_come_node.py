"""Pen 30 Nov (ui-2's coverage check after the held-words branches): on Findings' not-run view (matching did not run, a live run
whose vulns stage was skipped or failed while other stages still run), an area still 'waiting' or 'being checked' is listed apart
under "Still to come", Reports' running-now / later split, never under the final "Not checked in this scan" heading or in the
"Also not checked in this scan" line. Runs the real view.summary / view.findingRows of pages/vulns.js in node (harness as in
test_ui_end_words_held_node)."""
import json
import shutil
import subprocess

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_ui_end_words_held_node import UI

HARNESS = r"""
const [, , root, casesJson, kLine] = process.argv;
globalThis.document = { querySelectorAll: () => [] };
const { view } = await import(root + '/pages/vulns.js');
const { heldEnd, words } = await import(root + '/pages/unconfirmed.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const sect = (h, head) => { const i = h.indexOf(`<h2>${head}</h2>`); return i < 0 ? null : text(h.slice(i, h.indexOf('</section>', i))); };
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const ctx = { lan: true, stopFailed: () => false, stopping: () => false };
  const feed = { meta: {}, device: () => null, state: { phase: { live: c.live }, run: { state: c.live ? 'running' : 'done' }, findings: [{ title: 'x', severity: 'low', devices: [] }],
    coverage: { ports: { word: 'checked' }, vulns: { word: 'not checked in this scan' }, smb: { word: 'not checked in this scan' },
                web: { word: c.web }, tls: { word: c.tls } } } };
  const model = { totals: () => ({ devices: 3 }), pl: (n, a, b) => (n === 1 ? a : b), capFirst: (s) => s.charAt(0).toUpperCase() + s.slice(1),
                  uncheckedWhy: () => 'matching did not run', LEVEL_LABEL: { low: 'Low' }, LEVELS: ['low'], nameOf: String, clientText: String };
  const ui = { esc, sevMark: () => '', fmt: String };
  const k = new Function('feed', 'model', 'ui', 'f', 'ctx', 'heldEnd', 'words', kLine + ' return k;')(feed, model, ui, {}, ctx, heldEnd, words);
  const h = view.summary({ notRun: true }, k), rows = text(view.findingRows(k));
  out[name] = { not: sect(h, 'Not checked in this scan'), soon: sect(h, 'Still to come'),
                also: (rows.match(/Also not checked in this scan: [^.]*\./) || [null])[0], later: (rows.match(/Still to come: [^.]*\./) || [null])[0] };
}
console.log(JSON.stringify(out));
"""

CASES = {
    "live, web running, tls waiting": {"live": True, "web": "being checked", "tls": "waiting"},
    "ended, web and tls not checked": {"live": False, "web": "not checked in this scan", "tls": "not checked in this scan"},
}


@needs_node
def test_waiting_and_running_areas_are_listed_apart_never_as_not_checked(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root)
    src = (UI / "pages" / "vulns.js").read_text()
    k_line = next(ln.split("//")[0].strip() for ln in src.splitlines() if ln.startswith("  const k = { feed, model, ui, f,"))
    path, env = NODE
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(CASES), k_line], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    live, ended = out["live, web running, tls waiting"], out["ended, web and tls not checked"]
    W, T, S = "Web pages", "Encryption (SSL / TLS)", "Windows file sharing"
    assert W not in live["not"] and T not in live["not"] and S in live["not"], live           # the final heading: only what ended
    assert live["soon"] == f"Still to come {W} being checked {T} waiting", live
    assert live["also"] == f"Also not checked in this scan: {S}.", live
    assert live["later"] == f"Still to come: {W} (running now) · {T}.", live
    assert ended["soon"] is None and ended["later"] is None, ended                            # an ended run: nothing still to come
    assert W in ended["not"] and T in ended["not"] and S in ended["not"], ended
    assert ended["also"] == f"Also not checked in this scan: {S} · {W} · {T}.", ended
