"""NEXT 468 (STOP-CLEANUP-3D): what the Stop shows on the stale-cleanup answers, and the offered Stop for a
dead engine's run whose recorded tool groups refused a start (468-BLOCK-3D).

The real app/static_analyst/scan/uistop.js runs in node on item 31 b's DOM stub (its constant markup
parsed into elements), one state route answer and one POST answer per case. A 202 `cleaned`/`nothing`
shows its own fixed line and holds it; a 409 `not_stopped` (a group the cleanup could not stop) shows the
failed line — never the cleaned words; an unknown 202 status fails closed to the failed line. A state
answer whose `stop_ready` names this run shows the Stop button (the same confirm and POST), the confirm
survives a poll while it is offered, and its 202 cleaned answer clears the dead run.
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
OWN = {"here": True, "site": "lab", "run_id": "r1", "phase": "running", "stoppable": True,
       "stopping": False, "stop_failed": False, "stop_note": None}
READY = {"here": False, "site": None, "run_id": None, "phase": "idle", "stoppable": False,
         "stopping": False, "stop_failed": False, "stop_note": None,
         "stop_ready": {"site": "lab", "run_id": "r1"}}
ANSWER_500 = {"status": 500, "json": None}

HARNESS = r"""
const [, , root, stateJson, answerJson, stepsJson, liveFlag] = process.argv;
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
globalThis.__state = JSON.parse(stateJson);
globalThis.__get = async () => globalThis.__state;
globalThis.__answer = JSON.parse(answerJson);
globalThis.__posts = [];
const { mount } = await import(root + '/uistop.js');
const flush = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const live = () => liveFlag === '1';
const stop = mount({ before: (b) => { globalThis.__box = b; } }, { site: 'lab', runId: 'r1', token: 't', live });
await flush();
const q = (s) => globalThis.__box.querySelector(s);
const out = [];
for (const step of JSON.parse(stepsJson)) {
  if (step === 'open') q('[data-stop-open]').click();
  if (step === 'yes') q('[data-stop-yes]').click();
  if (step === 'poll') { const t = timers; timers = []; if (t.length) t.forEach((f) => f()); else stop.update(); }
  await flush();
  out.push({button: !q('[data-stop-open]').hidden, confirm: !q('[data-stop-confirm]').hidden,
            shown: [...globalThis.__box.querySelectorAll('[data-stop-line]')].filter((e) => !e.hidden)
                     .map((e) => seen(e).replace(/\s+/g, ' ').trim()).filter(Boolean),
            posts: globalThis.__posts.length});
}
stop.destroy();
console.log(JSON.stringify(out));
"""


def _run(tmp_path, state, answer, steps, live=True):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir(parents=True)
    src = UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text(
        "export const getJSON = async () => globalThis.__get();\n"
        "export const postAnswer = async (u, b) => { globalThis.__posts.push([u, b]); return globalThis.__answer; };\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(state), json.dumps(answer),
                        json.dumps(steps), "1" if live else "0"],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


CLEANED_ANSWER = {"status": 202, "json": {"stopped": "r1", "status": "cleaned",
                                          "cleanup": {"cleared": 2, "already_gone": 0, "left": 0, "junk": 0}}}


@needs_node
def test_a_cleaned_answer_shows_the_cleaned_line_and_holds_it(tmp_path):
    done = _run(tmp_path, OWN, CLEANED_ANSWER, ["open", "yes"])
    assert done[-1]["shown"] == [CLEANED] and done[-1]["posts"] == 1


@needs_node
def test_a_nothing_left_answer_says_nothing_was_still_running(tmp_path):
    answer = {"status": 202, "json": {"stopped": "r1", "status": "nothing",
                                      "cleanup": {"cleared": 0, "already_gone": 2, "left": 0, "junk": 0}}}
    done = _run(tmp_path, OWN, answer, ["open", "yes"])
    assert done[-1]["shown"] == [NOTHING]


@needs_node
def test_a_group_left_shows_the_failed_line_never_the_cleaned_words(tmp_path):
    answer = {"status": 409, "json": {"error": "not_stopped", "detail": "x",
                                      "cleanup": {"cleared": 1, "already_gone": 0, "left": 1, "junk": 0}}}
    done = _run(tmp_path, OWN, answer, ["open", "yes"])
    assert done[-1]["shown"] == [FAILED]


@needs_node
def test_an_unknown_202_status_fails_closed(tmp_path):
    done = _run(tmp_path, OWN, {"status": 202, "json": {"stopped": "r1", "status": "clean"}}, ["open", "yes"])
    assert done[-1]["shown"] == [FAILED]


@needs_node
def test_a_dead_runs_leftovers_offer_the_stop_button_for_that_run(tmp_path):
    look = _run(tmp_path, READY, ANSWER_500, ["look"], live=False)
    assert look[0]["button"] is True and look[0]["shown"] == ["Stop scan"]
    other = dict(READY, stop_ready={"site": "lab", "run_id": "r2"})          # another run: no button
    assert _run(tmp_path / "other", other, ANSWER_500, ["look"], live=False)[0]["button"] is False
    malformed = dict(READY, stop_ready="r1")                                  # not a name: no button
    assert _run(tmp_path / "bad", malformed, ANSWER_500, ["look"], live=False)[0]["button"] is False
    # r1 m5 (mutant J1): the same run id in another site is another run: no button
    elsewhere = dict(READY, stop_ready={"site": "other", "run_id": "r1"})
    assert _run(tmp_path / "site", elsewhere, ANSWER_500, ["look"], live=False)[0]["button"] is False


@needs_node
def test_the_offered_stop_survives_a_poll_and_clears_the_dead_run(tmp_path):
    out = _run(tmp_path, READY, CLEANED_ANSWER, ["look", "open", "poll", "yes"], live=False)
    assert out[0]["button"] is True and out[0]["confirm"] is False
    assert out[1]["confirm"] is True                                         # the confirm opened
    assert out[2]["confirm"] is True                                         # NEXT 468: a poll does not close it
    assert out[3]["posts"] == 1 and out[3]["shown"] == [CLEANED]
