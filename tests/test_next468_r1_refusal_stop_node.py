"""NEXT 468 r1 MF3 (468-STOP-SHOWN-3D, pen ruling 3 on safety review r0 a11a7afb): after a start refused for a dead
engine's leftover tool groups, the operator sees that run's Stop without a reload, wherever the frame is.

End to end in node, with no reload: the real app/static_analyst/scan/page.js (the Scan page and its button) and the real
uistop.js (the top bar's Stop), their net imports stubbed with one scripted server, on the frame's wiring as frame.js does it
(`wireButton(btn, {...PAGE_CTX, callRefused})`, `mount(host, PAGE_CTX)`, uistop mounted for the frame's own run; frame.js's
`callRefused` now also asks the top bar's Stop to read again, pinned statically in tests/test_ui_stop_static.py).

- The page is mounted on an idle console (no Stop offered), then the start click is refused (409 naming the run, site + run
  id, and the state route then offers that run's Stop: `stop_ready`).
- The refusal names the run, and carries a Stop for exactly that run (its own confirm, one POST `action=stop` with that run
  id). The top bar's Stop shows its button too when the frame shows that same run, and stays without one when it shows
  another run (the refusal's own button is then the way).
- The offer outlives a poll, and goes when the server stops offering it (the groups gone by hand).
- A refusal the server offers no Stop for (the tool record cannot be read, m1) names the run and carries no Stop.
- The Stop's answers: 202 cleaned / nothing say what was cleared; anything else fails closed to the server's words or the
  by-hand line, never "stopped".
"""
import json
import subprocess
from pathlib import Path

import pytest

import test_ui_settings_static as sts

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
PAGE_IMPORTS = ("import { getJSON, postAnswer } from '/static/ui/net.js';\n", "import { esc } from '/static/ui/model.js';\n")
SITE, RID, OTHER_RID = "lab", "20261101_120000", "20261101_110000"
DEAD_WORDS = "a scan whose engine stopped left a tool running: stop the earlier scan to clear its leftover tools"
UNCHECKED_WORDS = "the tool record cannot be read (test words)"

HARNESS = r"""
const [, , dir, casesJson] = process.argv;
let clock = 1000000, seq = 0;
const timers = new Map();
globalThis.setTimeout = (fn, ms) => { seq += 1; timers.set(seq, { at: clock + (ms || 0), fn }); return seq; };
globalThis.clearTimeout = (id) => { timers.delete(id); };
Date.now = () => clock;
class El {
  constructor(tag, attrs = {}) { this.tag = tag; this.attrs = new Map(Object.entries(attrs)); this.children = []; this.listeners = {}; }
  get hidden() { return this.attrs.has('hidden'); } set hidden(v) { if (v) this.attrs.set('hidden', ''); else this.attrs.delete('hidden'); }
  get disabled() { return this.attrs.has('disabled'); } set disabled(v) { if (v) this.attrs.set('disabled', ''); else this.attrs.delete('disabled'); }
  get dataset() { const o = {}; for (const [k, v] of this.attrs) if (k.startsWith('data-')) o[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = v; return o; }
  set className(v) {} setAttribute(k, v) { this.attrs.set(k, String(v)); } getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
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
globalThis.document = { createElement: (t) => new El(t), querySelector: () => null, querySelectorAll: () => [], head: { appendChild() {} },
  activeElement: null, getElementById: () => null };
let reloads = 0;
globalThis.location = { hash: '#/scan', assign() { reloads += 1; }, reload() { reloads += 1; } };
const store = new Map();
globalThis.sessionStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
async function advance(by) {
  const to = clock + by * 1000;
  for (;;) {
    let next = null;
    for (const [id, t] of timers) if (t.at <= to && (!next || t.at < next[1].at)) next = [id, t];
    if (!next) break;
    timers.delete(next[0]); clock = next[1].at; next[1].fn(); await flush();
  }
  clock = to;
}
const el = () => ({ innerHTML: '', hidden: false, dataset: {}, setAttribute() {}, removeAttribute() {}, addEventListener() {}, removeEventListener() {},
  classList: { toggle() {}, contains: () => false }, querySelector: () => null, querySelectorAll: () => [], contains: () => false, focus() {} });
const seen = (e) => (e.hidden ? '' : e.children.map((c) => (typeof c === 'string' ? c : seen(c))).join(''));
const out = {};
let n = 0;
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  timers.clear(); clock = 1000000; reloads = 0; store.clear();
  globalThis.__net = { state: c.state, posts: [], replies: c.replies, after: c.after };
  const page = await import(`${dir}/page.mjs?case=${n}`);
  const uistop = await import(`${dir}/uistop.mjs?case=${n++}`);
  // the frame: the top bar's Stop for the run it opened on, then the button and the page on the same context
  let box = null;
  const stopBox = uistop.mount({ before: (b) => { box = b; } }, { site: c.frame.site, runId: c.frame.run, token: 'tok', live: () => false });
  const ctx = { token: 'tok', site: c.frame.site, runId: c.frame.run, sites: [{ runs: [{ id: 'r0' }] }], stopping: () => false, stopFailed: () => false };
  const topLabel = { nodeType: 3, nodeValue: 'Checking…' };
  const btn = { childNodes: [topLabel], disabled: true, addEventListener() {}, removeAttribute() {} };
  page.wireButton(btn, { ...ctx, callRefused: () => { stopBox.update(); }, stopAsked: () => { stopBox.update(); } });
  const parts = { '.sc-steps-host': el(), '.sc-body': el(), '.sc-page': el(), '[data-sc-said]': el() };
  let onClick = null;
  const host = { ...el(), querySelector: (q) => parts[q] ?? null, addEventListener: (ev, fn) => { if (ev === 'click') onClick = fn; } };
  page.mount(host, ctx); await flush();
  const log = [];
  const said = parts['[data-sc-said]'];
  const body = () => (said.hidden ? '' : `<p>${said.textContent || ''}</p>`) + parts['.sc-body'].innerHTML;
  const look = (ev) => {
    const h = body();
    log.push({ ev, body: h.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(),
      pageStop: /data-sc-oldstop(?![\w-])/.test(h), pageConfirm: /data-sc-oldstop-yes/.test(h),
      topStop: box ? !box.querySelector('[data-stop-open]').hidden : null,
      topLines: box ? [...box.querySelectorAll('[data-stop-line]')].filter((e) => !e.hidden).map((e) => seen(e).replace(/\s+/g, ' ').trim()).filter(Boolean) : [],
      posts: JSON.parse(JSON.stringify(__net.posts)), reloads });
  };
  const press = async (attr) => {
    const h = body();
    if (attr === 'start') {
      const mm = /data-call="(\d+)">Scan this network</.exec(h);
      if (!mm) { log.push({ ev: 'no start button' }); return; }
      onClick({ detail: 1, target: { closest: (s) => (s === '[data-call]' ? { disabled: false, dataset: { call: mm[1] } } : null) } });
    } else {
      if (!new RegExp(attr + '(?![\\w-])').test(h)) { log.push({ ev: `no ${attr}` }); return; }
      onClick({ detail: 1, target: { closest: (s) => (s === `[${attr}]` ? { disabled: false, dataset: {} } : null) } });
    }
    await flush();
  };
  look('mount');
  for (const s of c.steps) {
    if (s.press) { await press(s.press); look(`press ${s.press}`); }
    if (s.advance) { await advance(s.advance); look(`+${s.advance}s`); }
    if (s.state) { __net.state = s.state; }
  }
  stopBox.destroy();
  out[name] = log;
}
console.log(JSON.stringify(out));
"""

STUB_NET = (
    "const getJSON = async () => JSON.parse(JSON.stringify(globalThis.__net.state));\n"
    "const postAnswer = async (url, body) => { const n = globalThis.__net; const f = Object.fromEntries(body); n.posts.push(f); "
    "const a = f.action; if (n.after && n.after[a]) n.state = n.after[a]; return n.replies[a] ?? { status: 500, json: null }; };\n"
)

IDLE = {"phase": "idle", "site": None, "run_id": None, "here": False, "answer": None, "answer_id": None, "log_tail": None,
        "run": None, "kind": None, "stoppable": False, "stopping": False, "stop_failed": False, "stop_phase": None,
        "stop_note": None, "stop_failed_run": None, "stop_ready": None}
OFFERED = {**IDLE, "stop_ready": {"site": SITE, "run_id": RID}}
REFUSED = {"status": 409, "json": {"error": "running", "site": SITE, "run_id": RID, "detail": DEAD_WORDS}}
CLEANED = {"status": 202, "json": {"stopped": RID, "status": "cleaned",
                                   "cleanup": {"cleared": 1, "already_gone": 0, "left": 0, "junk": 0, "unchecked": False}}}
NOTHING = {"status": 202, "json": {"stopped": RID, "status": "nothing",
                                   "cleanup": {"cleared": 0, "already_gone": 1, "left": 0, "junk": 0, "unchecked": False}}}
NOT_STOPPED = {"status": 409, "json": {"error": "not_stopped", "detail": "the scan did not confirm it stopped: stop it by hand",
                                       "cleanup": {"cleared": 0, "already_gone": 0, "left": 1, "junk": 0, "unchecked": False}}}
SAME = {"site": SITE, "run": RID}
OTHER = {"site": SITE, "run": OTHER_RID}
REFUSE_THEN_STOP = [{"press": "start"}, {"press": "data-sc-oldstop"}, {"press": "data-sc-oldstop-yes"}, {"advance": 3}]


def case(frame, steps, replies=None, after=None, state=IDLE):
    # the load's own settle hold (SETTLE_MS, 4 s) shows no start button: wait it out first, as an operator would
    return {"frame": frame, "state": state, "steps": [{"advance": 5}, *steps],
            "replies": {"start": REFUSED, "stop": CLEANED, **(replies or {})},
            "after": {"start": OFFERED, "stop": IDLE, **(after or {})}}


CASES = {
    "same run: refused, then its Stop": case(SAME, REFUSE_THEN_STOP),
    "other run: refused, then its Stop": case(OTHER, REFUSE_THEN_STOP),
    "other run: the offer outlives a poll": case(OTHER, [{"press": "start"}, {"advance": 2.5}, {"press": "data-sc-oldstop"},
                                                        {"advance": 2.5}]),
    "other run: the offer goes when the server drops it": case(OTHER, [{"press": "start"}, {"state": IDLE}, {"advance": 2.5}]),
    "other run: no offer for an unreadable record": case(
        OTHER, [{"press": "start"}, {"advance": 2.5}],
        replies={"start": {"status": 409, "json": {"error": "running", "site": SITE, "run_id": RID, "detail": UNCHECKED_WORDS}}},
        after={"start": IDLE}),
    "same run: no offer for an unreadable record": case(
        SAME, [{"press": "start"}, {"advance": 2.5}],
        replies={"start": {"status": 409, "json": {"error": "running", "site": SITE, "run_id": RID, "detail": UNCHECKED_WORDS}}},
        after={"start": IDLE}),
    "other run: an offer for another run than the refusal named": case(
        OTHER, [{"press": "start"}], after={"start": {**IDLE, "stop_ready": {"site": SITE, "run_id": "20261101_100000"}}}),
    "other run: a name the server never makes": case(
        OTHER, [{"press": "start"}],
        replies={"start": {"status": 409, "json": {"error": "running", "site": "../x", "run_id": RID, "detail": DEAD_WORDS}}},
        after={"start": {**IDLE, "stop_ready": {"site": "../x", "run_id": RID}}}),
    "other run: keep it": case(OTHER, [{"press": "start"}, {"press": "data-sc-oldstop"}, {"press": "data-sc-oldstop-keep"}]),
    "other run: nothing was left": case(OTHER, REFUSE_THEN_STOP, replies={"stop": NOTHING}),
    "other run: a group was left": case(OTHER, REFUSE_THEN_STOP, replies={"stop": NOT_STOPPED},
                                        after={"stop": {**IDLE, "stop_failed": True, "stop_note": "x: stop it by hand"}}),
    "other run: no answer": case(OTHER, REFUSE_THEN_STOP, replies={"stop": False}, after={"stop": OFFERED}),
    "other run: an unknown 202": case(OTHER, REFUSE_THEN_STOP, replies={"stop": {"status": 202, "json": {"status": "clean"}}},
                                      after={"stop": OFFERED}),
    "other run: a 202 for another run": case(OTHER, REFUSE_THEN_STOP, replies={"stop": {**CLEANED, "json": {**CLEANED["json"],
                                                                                                         "stopped": OTHER_RID}}},
                                             after={"stop": OFFERED}),
    "other run: a 202 that left a group": case(OTHER, REFUSE_THEN_STOP, replies={"stop": {**CLEANED, "json": {
        **CLEANED["json"], "cleanup": {**CLEANED["json"]["cleanup"], "left": 1}}}}, after={"stop": OFFERED}),
    "other run: a 202 that read no record": case(OTHER, REFUSE_THEN_STOP, replies={"stop": {**NOTHING, "json": {
        **NOTHING["json"], "cleanup": {**NOTHING["json"]["cleanup"], "unchecked": True}}}}, after={"stop": OFFERED}),
    "other run: a 202 cleaned that cleared none": case(OTHER, REFUSE_THEN_STOP, replies={"stop": {**CLEANED, "json": {
        **CLEANED["json"], "cleanup": {**CLEANED["json"]["cleanup"], "cleared": 0}}}}, after={"stop": OFFERED}),
}


def _src(path, imports=None):
    src = path.read_text()
    if imports is None:                                  # uistop.js: its one net import
        line = "import { getJSON, postAnswer } from '/static/ui/net.js';\n"
        assert src.count(line) == 1
        return src.replace(line, STUB_NET)
    for line in imports:
        assert src.count(line) == 1, line
    esc = "const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/\"/g, '&quot;');\n"
    return src.replace(imports[0], STUB_NET).replace(imports[1], esc)


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    tmp = tmp_path_factory.mktemp("n468r1")
    (tmp / "page.mjs").write_text(_src(PAGE, PAGE_IMPORTS))
    (tmp / "uistop.mjs").write_text(_src(UISTOP))
    (tmp / "harness.mjs").write_text(HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp / "harness.mjs"), tmp.as_uri(), json.dumps(CASES)], env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _at(log, ev):
    return [x for x in log if x["ev"] == ev][-1]


@sts.needs_node
@pytest.mark.parametrize("name, top", [("same run: refused, then its Stop", True), ("other run: refused, then its Stop", False)])
def test_a_refused_start_shows_that_runs_stop_without_a_reload(runs, name, top):
    log = runs[name]
    first = log[0]
    assert first["pageStop"] is False and first["topStop"] is False, first          # mounted idle: nothing offered
    refused = _at(log, "press start")
    assert refused["posts"] == [{"action": "start", "token": "tok"}], refused
    assert "Nothing was scanned" not in refused["body"]
    assert "Stop the earlier scan" in refused["body"] and refused["pageStop"] is True, refused
    assert RID in refused["body"] and SITE in refused["body"], refused                # the refusal names the run
    assert "Stop the earlier scan" in refused["body"]
    assert refused["topStop"] is top, refused                                          # the frame's own run: its bar too
    assert refused["reloads"] == 0


@sts.needs_node
@pytest.mark.parametrize("name", ["same run: refused, then its Stop", "other run: refused, then its Stop"])
def test_the_refusals_stop_confirms_then_posts_one_stop_for_that_run_and_says_what_it_cleared(runs, name):
    log = runs[name]
    asked = _at(log, "press data-sc-oldstop")
    assert asked["pageConfirm"] is True and len(asked["posts"]) == 1, asked          # a confirm first: nothing sent yet
    done = _at(log, "press data-sc-oldstop-yes")
    # one POST, that run and the offer's own site (r1 n6), and nothing else
    assert done["posts"][1:] == [{"action": "stop", "run": RID, "site": SITE, "token": "tok"}], done
    assert "The tool processes the earlier scan left behind were stopped." in done["body"], done
    assert done["pageStop"] is False and done["reloads"] == 0
    later = log[-1]                                      # the top bar's Stop reads again (stopAsked) and drops its button
    assert later["ev"] == "+3s" and later["topStop"] is False and later["pageStop"] is False, later
    assert "The tool processes the earlier scan left behind were stopped." in later["body"], later


@sts.needs_node
def test_the_offer_outlives_a_poll_and_its_open_confirm_too(runs):
    log = runs["other run: the offer outlives a poll"]
    polled = [x for x in log if x["ev"] == "+2.5s"]
    assert len(polled) == 2 and polled[0]["pageStop"] is True, polled          # a poll later the Stop is still there
    assert log[-1]["pageConfirm"] is True and len(log[-1]["posts"]) == 1, log[-1]


@sts.needs_node
def test_the_offer_goes_when_the_server_stops_offering_it(runs):
    after = runs["other run: the offer goes when the server drops it"][-1]
    assert after["pageStop"] is False and "Stop the earlier scan" not in after["body"], after


@sts.needs_node
@pytest.mark.parametrize("name", ["other run: no offer for an unreadable record", "same run: no offer for an unreadable record"])
def test_a_refusal_with_no_offer_names_the_run_and_carries_no_stop(runs, name):
    log = runs[name]
    refused = _at(log, "press start")
    assert UNCHECKED_WORDS.capitalize() in refused["body"] and RID in refused["body"], refused
    assert refused["pageStop"] is False and refused["topStop"] is False, refused
    assert log[-1]["pageStop"] is False and log[-1]["topStop"] is False, log[-1]


@sts.needs_node
@pytest.mark.parametrize("name", ["other run: an offer for another run than the refusal named",
                                  "other run: a name the server never makes"])
def test_the_stop_is_offered_only_for_the_run_the_refusal_named(runs, name):
    refused = _at(runs[name], "press start")
    assert refused["pageStop"] is False, refused
    if "never makes" in name:
        assert "../x" not in refused["body"]


@sts.needs_node
def test_keep_it_closes_the_confirm_and_sends_nothing(runs):
    log = runs["other run: keep it"]
    kept = log[-1]
    assert kept["pageConfirm"] is False and kept["pageStop"] is True and len(kept["posts"]) == 1, kept


@sts.needs_node
def test_nothing_left_says_so(runs):
    done = _at(runs["other run: nothing was left"], "press data-sc-oldstop-yes")
    assert "Nothing the earlier scan left behind was still running." in done["body"], done


@sts.needs_node
@pytest.mark.parametrize("name", ["other run: a group was left", "other run: no answer", "other run: an unknown 202",
                                  "other run: a 202 for another run", "other run: a 202 that left a group",
                                  "other run: a 202 that read no record", "other run: a 202 cleaned that cleared none"])
def test_any_other_stop_answer_fails_closed(runs, name):
    done = _at(runs[name], "press data-sc-oldstop-yes")
    assert "were stopped" not in done["body"] and "Nothing the earlier scan" not in done["body"], done
    assert "by hand" in done["body"].lower() or "not confirm" in done["body"].lower(), done
