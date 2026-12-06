"""Pen 30 Nov (ui-2's coverage check after the held-words branches): on Findings' not-run view (matching did not run, a live run
whose vulns stage was skipped or failed while other stages still run), an area still 'waiting' or 'being checked' is listed apart
under "Still to come", Reports' running-now / later split, never under the final "Not checked in this scan" heading or in the
"Also not checked in this scan" line. Runs the real view.summary / view.findingRows of pages/vulns.js in node (harness as in
test_ui_end_words_held_node)."""
import json
import shutil
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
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
  const ctx = { lan: c.lan ?? true, stopFailed: () => Boolean(c.failed), stopping: () => Boolean(c.stopping) };   // loopback: the slot is never read here (CHECKING)
  const feed = { meta: {}, device: () => null, state: { phase: { live: c.live }, run: { state: c.live ? 'running' : 'done' }, findings: [{ title: 'x', severity: 'low', devices: [] }],
    coverage: c.cov || { ports: { word: 'checked' }, vulns: { word: 'not checked in this scan' }, smb: { word: 'not checked in this scan' },
                web: { word: c.web }, tls: { word: c.tls } } } };
  const model = { totals: () => ({ devices: 3 }), pl: (n, a, b) => (n === 1 ? a : b), capFirst: (s) => s.charAt(0).toUpperCase() + s.slice(1),
                  uncheckedWhy: () => 'matching did not run', LEVEL_LABEL: { low: 'Low' }, LEVELS: ['low'], nameOf: String, clientText: String };
  const ui = { esc, sevMark: () => '', fmt: String };
  const k = new Function('feed', 'model', 'ui', 'f', 'ctx', 'heldEnd', 'words', kLine + ' return k;')(feed, model, ui, {}, ctx, heldEnd, words);
  const h = view.summary({ notRun: true }, k), rows = text(view.findingRows(k));
  out[name] = { not: sect(h, 'Not checked in this scan'), soon: sect(h, 'Still to come'), yet: sect(h, 'Not checked yet'), ok: sect(h, 'Checked'),
                also: (rows.match(/Also not checked in this scan: [^.]*\./) || [null])[0], later: (rows.match(/Still to come: [^.]*\./) || [null])[0],
                laterYet: (rows.match(/Not checked yet: [^.]*\./) || [null])[0] };
}
console.log(JSON.stringify(out));
"""

W, T, S = "Web pages", "Encryption (SSL / TLS)", "Windows file sharing"   # the areas' labels (catalog.js AREA_WORDS)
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
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(CASES), k_line], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    live, ended = out["live, web running, tls waiting"], out["ended, web and tls not checked"]
    assert W not in live["not"] and T not in live["not"] and S in live["not"], live           # the final heading: only what ended
    assert live["soon"] == f"Still to come {W} being checked {T} waiting", live
    assert live["also"] == f"Also not checked in this scan: {S}.", live
    assert live["later"] == f"Still to come: {W} (running now) · {T}.", live
    assert ended["soon"] is None and ended["later"] is None, ended                            # an ended run: nothing still to come
    assert W in ended["not"] and T in ended["not"] and S in ended["not"], ended
    assert ended["also"] == f"Also not checked in this scan: {S} · {W} · {T}.", ended


# ---- the pen's four NITs on 7d0ef011 (review ad8bbd24, pen 30 Nov) ---------------------------------------------------------------
_SV = {"ports": {"word": "checked"}, "vulns": {"word": "not checked in this scan"}}
NITS = {
    # NIT-1: the panel lists running-now first, like the line (here the waiting area comes first in the coverage order)
    "waiting first": {"live": True, "cov": {**_SV, "tls": {"word": "waiting"}, "web": {"word": "being checked"}}},
    # NIT-2: an import's area and a missing word never vanish and never land under "Still to come"
    "import + missing": {"live": True, "cov": {**_SV, "smb": {"word": "recorded by an import"}, "web": {}, "tls": {"word": "waiting"}}},
    "all to come": {"live": True, "cov": {**_SV, "web": {"word": "being checked"}, "tls": {"word": "waiting"}}},
    # NIT-3: under a Stop out or not confirmed the head and the line say Reports' "Not checked yet", never "Still to come"
    "stop out": {"live": True, "stopping": True, "web": "being checked", "tls": "waiting"},
    "stop not confirmed": {"live": True, "failed": True, "web": "being checked", "tls": "waiting"},
    # S-1 / S-2 (pen 30 Nov, N3-SOFAR-30N): loopback before the first slot read is a hold too: fail closed, "Not checked yet"
    "loopback, slot not read": {"live": True, "lan": False, "web": "being checked", "tls": "waiting"},
    "loopback, stop out": {"live": True, "lan": False, "stopping": True, "web": "being checked", "tls": "waiting"},
}


def _nits(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root)
    src = (UI / "pages" / "vulns.js").read_text()
    k_line = next(ln.split("//")[0].strip() for ln in src.splitlines() if ln.startswith("  const k = { feed, model, ui, f,"))
    path, env = NODE
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(NITS), k_line], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_review_nits_order_cases_stop_head_and_import(tmp_path):
    out = _nits(tmp_path)
    o = out["waiting first"]
    assert o["soon"] == f"Still to come {W} being checked {T} waiting", o                       # NIT-1: running now first
    o = out["import + missing"]
    assert S in o["ok"] and W in o["not"] and T in o["soon"], o                                 # NIT-2: each in one list
    assert S not in (o["also"] or "") and o["also"] == f"Also not checked in this scan: {W}.", o   # NIT-4: an import counts as checked
    assert o["later"] == f"Still to come: {T}.", o
    o = out["all to come"]
    assert o["also"] is None and o["soon"] == f"Still to come {W} being checked {T} waiting", o          # N-1: exact strings
    assert o["later"] == f"Still to come: {W} (running now) · {T}.", o
    assert o["not"] == "Not checked in this scan Known vulnerabilities not checked in this scan", o   # only the vulns row itself
    for name in ("stop out", "stop not confirmed", "loopback, slot not read", "loopback, stop out"):
        o = out[name]
        assert o["soon"] is None and o["later"] is None, (name, o)                              # NIT-3: never "Still to come"
        assert o["yet"] == f"Not checked yet {W} being checked {T} waiting", (name, o)
        assert o["laterYet"] == f"Not checked yet: {W} (running now) · {T}.", (name, o)
