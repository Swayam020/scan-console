"""NEXT 468 (STOP-CLEANUP-3D): what the Stop shows on the stale-cleanup answers.

The real app/static_analyst/scan/uistop.js runs in node on item 31 b's DOM stub (its constant markup
parsed into elements), one POST answered by the case. A 202 `cleaned`/`nothing` shows its own fixed
line and holds it; a 409 `not_stopped` (a group the cleanup could not stop) shows the failed line —
never the cleaned words; an unknown 202 status fails closed to the failed line.
"""
import json
import subprocess
from pathlib import Path

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
CLEANED = "This scan is no longer running. The tool processes it left behind were stopped."
NOTHING = "This scan is no longer running. Nothing it left behind was still running."
FAILED = "The scan did not confirm it stopped"

HARNESS = r"""
const [, , root, answerJson] = process.argv;
class El {
  constructor(tag, attrs = {}) { this.tag = tag; this.attrs = new Map(Object.entries(attrs)); this.children = []; this.listeners = {};
    this._cls = new Set(String(this.attrs.get('class') || '').split(' ').filter(Boolean)); }
  get hidden() { return this.attrs.has('hidden'); } set hidden(v) { if (v) this.attrs.set('hidden', ''); else this.attrs.delete('hidden'); }
  get disabled() { return this.attrs.has('disabled'); } set disabled(v) { if (v) this.attrs.set('disabled', ''); else this.attrs.delete('disabled'); }
  get dataset() { const o = {}; for (const [k, v] of this.attrs) if (k.startsWith('data-')) o[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = v; return o; }
  get classList() { const s = this._cls; return { toggle: (c, on) => { if (on === undefined ? !s.has(c) : on) s.add(c); else s.delete(c); }, contains: (c) => s.has(c) }; }
  set className(v) { this._cls = new Set(String(v).split(' ').filter(Boolean)); }
  setAttribute(k, v) { this.attrs.set(k, String(v)); } getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  click() { if (!this.disabled) for (const f of this.listeners.click || []) f({ preventDefault() {}, stopPropagation() {} }); }
  focus() {} before() {} remove() {} contains() { return false; }
  set textContent(t) { this.children = [String(t)]; }
  set innerHTML(h) {
    this.children = []; const stack = [this];
    for (const m of h.matchAll(/<(\/?)([a-zA-Z0-9]+)([^>]*)>|([^<]+)/g)) {
      if (m[4] !== undefined) { stack[stack.length - 1].children.push(m[4]); continue; }
      if (m[1]) { stack.pop(); continue; }
      const attrs = {}; for (const a of m[3].matchAll(/([\w-]+)(?:="([^"]*)")?/g)) attrs[a[1]] = a[2] ?? '';
      const el = new El(m[2], attrs); stack[stack.length - 1].children.push(el); stack.push(el);
    }
  }
  all() { return this.children.flatMap((c) => (typeof c === 'string' ? [] : [c, ...c.all()])); }
  querySelectorAll(sel) {
    if (sel === '[data-stop-line]') return this.all().filter((e) => e.attrs.has('data-stop-line'));
    const m = sel.match(/^\[([\w-]+)\]$/); if (!m) throw new Error('selector ' + sel);
    return this.all().filter((e) => e.attrs.has(m[1]));
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const seen = (e) => (e.hidden ? '' : e.children.map((c) => (typeof c === 'string' ? c : seen(c))).join(''));
globalThis.document = { createElement: (t) => new El(t), activeElement: null, getElementById: () => null };
let timers = [];
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => {};
globalThis.__state = { here: true, site: 'lab', run_id: 'r1', phase: 'running', stoppable: true,
                       stopping: false, stop_failed: false, stop_note: null };
globalThis.__get = async () => globalThis.__state;
globalThis.__answer = JSON.parse(answerJson);
const { mount } = await import(root + '/uistop.js');
const flush = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const stop = mount({ before: (b) => { globalThis.__box = b; } }, { site: 'lab', runId: 'r1', token: 't', live: () => true });
await flush();
const root_ = globalThis.__box;
root_.querySelector('[data-stop-open]').click();
root_.querySelector('[data-stop-yes]').click();
await flush();
const shown = [...root_.querySelectorAll('[data-stop-line]')].filter((e) => !e.hidden)
  .map((e) => seen(e).replace(/\s+/g, ' ').trim()).filter(Boolean);
stop.destroy();
console.log(JSON.stringify(shown));
"""


def _run(tmp_path, answer):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir()
    src = UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text(
        "export const getJSON = async () => globalThis.__get();\n"
        "export const postAnswer = async () => globalThis.__answer;\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(answer)],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_a_cleaned_answer_shows_the_cleaned_line_and_holds_it(tmp_path):
    shown = _run(tmp_path, {"status": 202, "json": {"stopped": "r1", "status": "cleaned",
                                                    "cleanup": {"cleared": 2, "already_gone": 0, "left": 0, "junk": 0}}})
    assert shown == [CLEANED]


@needs_node
def test_a_nothing_left_answer_says_nothing_was_still_running(tmp_path):
    shown = _run(tmp_path, {"status": 202, "json": {"stopped": "r1", "status": "nothing",
                                                    "cleanup": {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0}}})
    assert shown == [NOTHING]


@needs_node
def test_a_group_left_shows_the_failed_line_never_the_cleaned_words(tmp_path):
    shown = _run(tmp_path, {"status": 409, "json": {"error": "not_stopped", "detail": "x",
                                                    "cleanup": {"cleared": 1, "already_gone": 0, "left": 1, "junk": 0}}})
    assert shown == [FAILED]


@needs_node
def test_an_unknown_202_status_fails_closed(tmp_path):
    shown = _run(tmp_path, {"status": 202, "json": {"stopped": "r1", "status": "clean"}})
    assert shown == [FAILED]
