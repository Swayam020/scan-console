"""Review 361b05bf SHOULD-2 (pen 30 Nov): Settings' device tile follows the frame's stopChanged(). The real pages/settings.js
runs in node; a run that never listed devices is mounted with no hold ("devices: not checked in this scan"), then the frame's
stopping() turns true and the frame calls stopChanged(): the tile now says "devices: not checked yet"; when the hold ends and
stopChanged() comes again, it says the final words again. A slot not read yet holds the tile from the start."""
import json
import shutil
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_ui_settings_static import ST

HARNESS = r"""
const [, , page] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(page);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const tile = (h) => { const m = h.match(/<span>(devices: not checked[^<]*)<\/span>/); return m ? m[1] : null; };
const run = (read) => {
  let stop = false; const seen = [];
  const feed = { meta: { scope: { allow: [], deny: [], fragile: [] }, scope_known: true, engagement: {}, siem: 'none' },
                 state: { phase: { live: false } }, devices: () => [], on: () => () => {} };
  const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
  const ctx = { lan: false, stopFailed: () => false, stopping: () => stop, slotRead: () => read,
                ui: { esc, svgIcon: () => '', fmt: String, nameOf: (d) => d.id, roleLabel: String, fmtWindow: () => 'Not set' },
                model: { networksOf: () => [], pl: (n, a, b) => (n === 1 ? a : b), totals: () => ({ devices: null }) } };
  const p = mount(host, feed, ctx); seen.push(tile(host.innerHTML));
  stop = true; p.stopChanged(); seen.push(tile(host.innerHTML));
  stop = false; p.stopChanged(); seen.push(tile(host.innerHTML));
  p.destroy(); return seen;
};
console.log(JSON.stringify({ read: run(true), unread: run(false) }));
"""


@needs_node
def test_the_device_tile_follows_stop_changed(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    page = tmp_path / "settings.mjs"
    shutil.copyfile(ST, page)
    (tmp_path / "h.mjs").write_text(HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), page.as_uri()], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    fin, yet = "devices: not checked in this scan", "devices: not checked yet"
    assert out["read"] == [fin, yet, fin], out
    assert out["unread"] == [yet, yet, yet], out
