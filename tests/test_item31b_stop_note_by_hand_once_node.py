"""Item 31 b (ui-3's R3 read, N8 restart): the failed stop's red note read "Stop it by hand: a scan whose stop was not
confirmed may still be running: stop it by hand": the note's own lead, then the server's stop_note, which says the by-hand
step itself. Every note the server sends does (manager.py: TOOL_LEFT_RUNNING, TOOLS_UNCHECKED, STOP_LEFT_RUNNING,
STOP_LEFT_UNCHECKED). A note that says "by hand" now drops the lead and opens the sentence, first letter up (display only: the
state route's text is unchanged); a note that does not keeps the lead. The note shows and hides exactly as before.

The real app/static_analyst/scan/uistop.js runs in node on the small DOM stub of test_next194 (its constant markup parsed into
elements, the attribute selectors it uses); net.js is a stub that answers the state route from the case."""
import json
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

from app import manager

REPO = Path(__file__).resolve().parents[1]
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
SAID = "The scan did not confirm it stopped."
NOTES = [manager.TOOL_LEFT_RUNNING, manager.TOOLS_UNCHECKED, manager.STOP_LEFT_RUNNING, manager.STOP_LEFT_UNCHECKED]
PLAIN = "kill -INT the engine, then remove its stop-not-confirmed file"      # a note with no "by hand" of its own

HARNESS = r"""
const [, , root, stepsJson] = process.argv;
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
  focus() {} before() {} remove() {}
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
  querySelectorAll(sel) { const m = sel.match(/^\[([\w-]+)\]$/); if (!m) throw new Error('selector ' + sel); return this.all().filter((e) => e.attrs.has(m[1])); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
const seen = (e) => (e.hidden ? '' : e.children.map((c) => (typeof c === 'string' ? c : seen(c))).join(''));
globalThis.document = { createElement: (t) => new El(t) };
let timers = [];
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => {};
let state = null;
globalThis.__get = async () => state;
const { mount } = await import(root + '/uistop.js');
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const steps = JSON.parse(stepsJson);
state = steps[0].state;
const box = { before: (b) => { globalThis.__box = b; } };
const stop = mount(box, { site: 'lab', runId: 'r1', token: 't', live: () => false });
const root_ = globalThis.__box;
const look = () => {
  const one = (sel) => { const el = root_.querySelector(sel); return { hidden: el.hidden, text: seen(el).replace(/\s+/g, ' ').trim() }; };
  return { note: one('[data-stop-note]'), byhand: one('[data-stop-byhand]') };
};
const out = [];
await flush();
for (const s of steps) {
  if (s.state !== undefined) state = s.state;
  // a poll: the timer uistop set, or, when its poll had ended (nothing to watch), the frame's update() as on a feed change
  if (s.poll) { const t = timers; timers = []; if (t.length) t.forEach((f) => f()); else stop.update(); await flush(); }
  if (s.stop) { root_.querySelector('[data-stop-open]').click(); root_.querySelector('[data-stop-yes]').click(); await flush(); }
  out.push(look());
}
stop.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, steps):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir()
    src = UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text("export const getJSON = (u) => globalThis.__get(u);\nexport const postAnswer = async () => ({ status: 500, json: null });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(steps)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _failed(note):
    return {"here": False, "site": None, "run_id": None, "stop_failed": True, "stop_note": note}


CLEAR = {"here": False, "site": None, "run_id": None, "stop_failed": False}


def test_item31b_every_server_note_says_by_hand_itself():
    assert all("by hand" in n and n[0].islower() for n in NOTES)


@needs_node
def test_item31b_a_note_that_says_by_hand_is_said_once_and_opens_the_sentence(tmp_path):
    out = _run(tmp_path, [{"state": _failed(n), "poll": i > 0} for i, n in enumerate(NOTES)])
    for n, o in zip(NOTES, out):
        assert not o["note"]["hidden"] and o["byhand"]["hidden"]
        assert o["note"]["text"] == f"{SAID} {n[0].upper()}{n[1:]}"
        assert o["note"]["text"].lower().count("by hand") == 1 and "Stop it by hand:" not in o["note"]["text"]


@needs_node
def test_item31b_a_note_without_by_hand_keeps_the_lead_and_the_note_still_follows_the_state(tmp_path):
    plain, cleared, again = _run(tmp_path, [{"state": _failed(PLAIN)}, {"state": CLEAR, "poll": True},
                                            {"state": _failed(manager.STOP_LEFT_RUNNING), "poll": True}])
    assert plain["note"]["text"] == f"{SAID} Stop it by hand: {PLAIN}" and not plain["note"]["hidden"]
    assert cleared["note"]["hidden"]
    assert not again["note"]["hidden"] and "Stop it by hand:" not in again["note"]["text"]


def test_item31b_the_lead_is_its_own_span_and_the_hidden_flag_is_unchanged():
    src = UISTOP.read_text()
    assert ('<p><b>The scan did not confirm it stopped.</b> <span data-stop-lead>Stop it by hand: </span>'
            '<span data-stop-note-text></span></p>') in src
    assert "const text = st && typeof st.stop_note === 'string' && st.stop_note ? st.stop_note : '';" in src
    assert "    note.hidden = !text;" in src
