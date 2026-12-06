"""SAFETY NEXT 287 r2 (the Scan button + Scan page = UI-EFFORT-1). The laptop's hotfix 29316d06 (Swayam 30 Nov 15:10, "when I go
for another scan it skips the first page"): opening Scan shows the start screen even when the slot still holds an earlier answer
(a finished run, or a proposal left unconfirmed); a live scan, a stop under way and a failed stop always show over it.

The safety-reviewer's verdict on 29316d06 (APPROVE-WITH-NITS, /data/agentic/reviews-verbatim/next287-29316d06-safety-reviewer.md):
- M1: its own test was string presence only. These are node cases on the real page.js (the item 6 harness: its two imports are
  stubs, the state route is a scripted answer, the clock, the timers and the DOM are stubs): ask/ran with stop_failed or stopping
  at entry show no start screen; ask at entry shows it, and its button posts exactly {action: 'start'} (no answer id, no ack);
  after that click the new ask shows. Both of the reviewer's mutations fail here: (a) `if (entryStart(st)) return startScreen();`
  as screenHTML's first line, (b) entryStart without `atEntry &&`.
- M2: onClick cleared atEntry before send(), so the page's 2 s poll during the pending POST redrew the OLD ask. It is cleared only
  after `if (r === null) return;`, as onTopClick does.
- N1: stepOf checks entryStart below `if (refused)`, the order screenHTML has (a refused click's stale screen is step 2).
"""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
import test_ui_settings_static as sts

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
IMPORTS = ("import { getJSON, postAnswer } from '/static/ui/net.js';\n", "import { esc } from '/static/ui/model.js';\n")

HARNESS = r"""
const [, , page] = process.argv;
let clock = 1000000, seq = 0;
const timers = new Map();
globalThis.setTimeout = (fn, ms) => { seq += 1; timers.set(seq, { at: clock + (ms || 0), fn }); return seq; };
globalThis.clearTimeout = (id) => { timers.delete(id); };
Date.now = () => clock;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ dataset: {} }), head: { appendChild() {} } };
globalThis.location = { hash: '#/scan', assign() {} };
const el = () => ({ innerHTML: '', hidden: false, dataset: {}, setAttribute() {}, removeAttribute() {}, addEventListener() {}, removeEventListener() {},
  classList: { toggle() {}, contains: () => false }, querySelector: () => null, querySelectorAll: () => [], contains: () => false, focus() {} });
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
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
// what the body shows, by the screens' own marks
const kind = (h) => (h.includes('data-testid="stop-failed"') ? 'stop-failed' : h.includes('data-testid="stopping"') ? 'stopping'
  : h.includes('data-testid="checking"') ? 'checking' : /\bsc-start(?![\w-])/.test(h) ? 'start' : h.includes('sc-starting') ? 'starting' : h.includes('What you are agreeing to') ? 'ask'
  : h.includes('could not be shown') ? 'broken' : 'other');
const out = {};
let n = 0;
async function scenario(name, c) {
  timers.clear(); clock = 1000000;
  globalThis.__net = { state: c.start, posts: [], held: null };
  const m = await import(`${page}?case=${n++}`);    // a fresh module per case: its state starts clean
  const parts = { '.sc-steps-host': el(), '.sc-body': el(), '.sc-page': el() };
  let onClick = null;
  const host = { ...el(), querySelector: (q) => parts[q] ?? null, addEventListener: (ev, fn) => { if (ev === 'click') onClick = fn; } };
  const ctx = { token: 'tok', sites: [{ runs: [{ id: 'r0' }] }], stopping: () => false, stopFailed: () => false };
  const log = [];
  let btn = null, topLabel = null, onTop = null;
  const look = (ev) => { const h = parts['.sc-body'].innerHTML; log.push({ ev, screen: kind(h), current: parts['.sc-steps-host'].innerHTML.includes('aria-current'), posts: __net.posts.length, startCall: /data-call="(\d+)">Scan this network</.test(h), top: topLabel ? topLabel.nodeValue : null, topOff: btn ? btn.disabled : null }); };
  if (c.wire) {
    topLabel = { nodeType: 3, nodeValue: 'Checking…' };
    btn = { childNodes: [topLabel], disabled: true, addEventListener: (ev, fn) => { if (ev === 'click') onTop = fn; }, removeAttribute() {} };
    m.wireButton(btn, ctx); await flush();
  }
  const shown = m.mount(host, ctx); await flush(); look('mount');
  const click = async () => {
    const mm = /data-call="(\d+)">Scan this network</.exec(parts['.sc-body'].innerHTML);
    if (!mm) { look('no start button'); return; }
    const b = { disabled: false, dataset: { call: mm[1] } };
    onClick({ target: { closest: (s) => (s === '[data-call]' ? b : null) } });   // not awaited: a held POST stays out
    await flush();
  };
  for (const s of c.steps || []) {
    if (s.click) { __net.reply = s.reply ?? { status: 202, json: {} }; __net.after = s.after; __net.hold = Boolean(s.hold); await click(); look('click'); }
    if (s.advance) { await advance(s.advance); look(`+${s.advance}s`); }
    if (s.release) { __net.held(); await flush(); look('release'); }
    if (s.top) { __net.reply = { status: 202, json: {} }; __net.after = s.after; __net.hold = false; if (!btn.disabled) onTop(); await flush(); look('top'); }
    if (s.read) { __net.read = s.read; }     // r3 MINOR-1: 'hang' (a read that never answers) or 'fail' (a read that throws)
    if (s.destroy) { shown.destroy(); await flush(); look('destroy'); }
  }
  out[name] = log;
}
const ASK = { phase: 'answered', here: true, answer_id: 'q1', stopping: false, stop_failed: false,
  answer: { status: 'ask', screen: { token: 'ack-q1', lines: ['scope: 192.0.2.0/24', 'statement: I am authorised'] } } };
const ASK2 = { ...ASK, answer_id: 'q2', answer: { status: 'ask', screen: { token: 'ack-q2', lines: ['scope: 192.0.2.0/24', 'statement: I am authorised'] } } };
const RAN = { phase: 'answered', here: true, site: 'net-a', run_id: 'r1', answer_id: 'r1', stopping: false, stop_failed: false,
  answer: { status: 'ran' }, run: { state: 'done' } };
const RUNNING = { phase: 'running', here: true, site: 'net-a', run_id: 'r1', kind: 'quickstart', stopping: false, stop_failed: false };
const CASES = {
  'ask at entry': { start: ASK },
  'ran at entry': { start: RAN },
  'choose at entry': { start: { ...ASK, answer: { status: 'choose', choices: [{ cidr: '192.0.2.0/24' }, { cidr: '198.51.100.0/24' }] } } },
  'ask + stop_failed at entry': { start: { ...ASK, stop_failed: true } },
  'ran + stop_failed at entry': { start: { ...RAN, stop_failed: true } },
  'ask + stopping at entry': { start: { ...ASK, stopping: true } },
  'ran + stopping at entry': { start: { ...RAN, stopping: true } },
  'running at entry': { start: RUNNING },
  'orphan ran still running at entry': { start: { ...RAN, run: { state: 'running' } } },
  // the start click: one POST, exactly {action: 'start'} (+ the form token); the server then holds a new ask, which shows
  'ask at entry, then the start click': { start: ASK, steps: [{ click: true, after: ASK2 }] },
  // M2: the button is wired (a fresh load polls every 2 s); the start POST is still out when the poll lands
  // M3 (Swayam "A", 17:11): the top button on the entry screen over a held ask/choose
  'top: held ask at entry, then the top click': { start: ASK, wire: true, steps: [{ advance: 0.5 }, { top: true, after: ASK2 }] },
  'top: held choose at entry': { start: { ...ASK, answer: { status: 'choose', choices: [{ cidr: '192.0.2.0/24' }] } }, wire: true },
  'top: held ask at entry, then the page click': { start: ASK, wire: true, steps: [{ advance: 0.5 }, { click: true, after: ASK2 }] },
  'top: held ask at entry, then the page closes': { start: ASK, wire: true, steps: [{ advance: 0.5 }, { destroy: true }] },
  // r3 MINOR-1 (critical-reviewer on 9fa89355): the page closes and the next state read hangs or fails: the top button is
  // repainted off the Scan page at once, not left at the entry screen's "Scan this network" until a good read
  'top: held ask at entry, the page closes, the read hangs': { start: ASK, wire: true, steps: [{ advance: 0.5 }, { read: 'hang' }, { destroy: true }, { advance: 6 }] },
  'top: held ask at entry, the page closes, the read fails': { start: ASK, wire: true, steps: [{ advance: 0.5 }, { read: 'fail' }, { destroy: true }, { advance: 6 }] },
  'top: ask + stop_failed at entry': { start: { ...ASK, stop_failed: true }, wire: true },
  'top: ask + stopping at entry': { start: { ...ASK, stopping: true }, wire: true },
  'top: running at entry': { start: RUNNING, wire: true },
  'a poll during the pending start': { start: ASK, wire: true, steps: [{ click: true, hold: true, after: ASK2 }, { advance: 2.5 }, { release: true }] },
};
for (const [name, c] of Object.entries(CASES)) await scenario(name, c);
console.log(JSON.stringify(out));
"""

STUB_NET = (
    "const getJSON = async () => { const n = globalThis.__net; if (n.read === 'hang') return new Promise(() => {}); "
    "if (n.read === 'fail') throw new Error('read failed'); return JSON.parse(JSON.stringify(n.state)); };\n"
    "const postAnswer = (url, body) => { const n = globalThis.__net; n.posts.push(Object.fromEntries(body)); "
    "const done = () => { if (n.after) n.state = n.after; return n.reply; }; "
    "return n.hold ? new Promise((res) => { n.held = () => res(done()); }) : Promise.resolve(done()); };\n"
)


def _page_src(src):
    for line in IMPORTS:
        assert src.count(line) == 1, line
    return src.replace(IMPORTS[0], STUB_NET).replace(IMPORTS[1], "const esc = (s) => String(s ?? '');\n")


def _run(tmp, src):
    (tmp / "page.mjs").write_text(_page_src(src))
    (tmp / "harness.mjs").write_text(HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp / "harness.mjs"), (tmp / "page.mjs").as_uri()], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    return _run(tmp_path_factory.mktemp("n287"), PAGE.read_text())


def _screens(log):
    return [x["screen"] for x in log]


@sts.needs_node
@pytest.mark.parametrize("name", ["ask at entry", "ran at entry", "choose at entry"])
def test_an_earlier_answer_at_entry_shows_the_start_screen_at_no_step(runs, name):
    (first,) = runs[name]
    assert first["screen"] == "start" and first["startCall"] and first["current"] is False and first["posts"] == 0, runs[name]


@sts.needs_node
@pytest.mark.parametrize("name, want", [("ask + stop_failed at entry", "stop-failed"), ("ran + stop_failed at entry", "stop-failed"),
                                        ("ask + stopping at entry", "stopping"), ("ran + stopping at entry", "stopping")])
def test_a_stop_under_way_or_failed_at_entry_never_shows_the_start_screen(runs, name, want):
    (first,) = runs[name]
    assert first["screen"] == want and not first["startCall"], runs[name]


@sts.needs_node
@pytest.mark.parametrize("name", ["running at entry", "orphan ran still running at entry"])
def test_a_live_scan_at_entry_never_shows_the_start_screen(runs, name):
    (first,) = runs[name]
    assert first["screen"] != "start" and not first["startCall"], runs[name]


@sts.needs_node
def test_the_start_click_posts_only_start_and_then_the_new_ask_shows(runs, tmp_path):
    log = runs["ask at entry, then the start click"]
    assert _screens(log) == ["start", "ask"], log
    assert log[-1]["posts"] == 1


@sts.needs_node
def test_the_start_click_sends_no_answer_id_and_no_ack(tmp_path):
    """The POST of the entry screen's button: exactly {action: 'start'} and the form token (start is not ANSWER_BOUND)."""
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    harness = HARNESS.replace("console.log(JSON.stringify(out));", "console.log(JSON.stringify(out)); console.log(JSON.stringify(__net.posts));")
    (tmp_path / "page.mjs").write_text(_page_src(PAGE.read_text()))
    # only the click case, so __net.posts is its own
    harness = harness.replace("for (const [name, c] of Object.entries(CASES))", "for (const [name, c] of Object.entries(CASES).filter(([k]) => k === 'ask at entry, then the start click'))")
    (tmp_path / "harness.mjs").write_text(harness)
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), (tmp_path / "page.mjs").as_uri()], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == [{"action": "start", "token": "tok"}]


@sts.needs_node
def test_m2_a_poll_during_the_pending_start_never_redraws_the_old_ask(runs):
    log = runs["a poll during the pending start"]
    by = {x["ev"]: x for x in log}
    assert by["+2.5s"]["screen"] == "start", log            # the poll redrew the entry screen (its button off while the POST is out)
    assert by["release"]["screen"] == "ask" and by["release"]["posts"] == 1, log
    assert "ask" not in _screens(log[:-1]), log


MUT_A = ("  const ph = st?.phase, a = st?.answer, s = a && a.status;\n  if (st?.stop_failed === true || domFailed()) return stopFailedScreen(st || {});",
         "  const ph = st?.phase, a = st?.answer, s = a && a.status;\n  if (entryStart(st)) return startScreen();\n  if (st?.stop_failed === true || domFailed()) return stopFailedScreen(st || {});")
MUT_B = ("const entryStart = (st) => Boolean(atEntry) && st?.phase", "const entryStart = (st) => st?.phase")


@sts.needs_node
@pytest.mark.parametrize("mut, case, bad", [(MUT_A, "ask + stop_failed at entry", "start"), (MUT_A, "ran + stopping at entry", "start"),
                                            (MUT_B, "ask at entry, then the start click", "start")])
def test_the_reviewers_mutations_are_caught(tmp_path, mut, case, bad):
    """The verdict's two mutations, applied to the real page.js: each changes what these cases see (so the cases above fail)."""
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    src = PAGE.read_text()
    assert src.count(mut[0]) == 1, mut[0]
    got = _run(tmp_path, src.replace(mut[0], mut[1]))
    assert got[case][-1]["screen"] == bad, got[case]


def test_n1_stepof_checks_the_entry_start_below_a_refused_click():
    js = PAGE.read_text()
    body = js[js.index("function stepOf(st, refused) {"):js.index("function stepsHTML(")]
    assert body.count("if (entryStart(st))") == 1
    assert body.index("if (refused) return { cur: 2, stop: false };") < body.index("if (entryStart(st))"), body


def test_m2_onclick_clears_the_entry_only_after_a_call_went_out():
    js = PAGE.read_text()
    body = js[js.index("async function onClick(e) {"):js.index("// #34 (SAFETY): Cancel")]
    assert body.count("atEntry = false;") == 1
    assert body.index("if (r === null) return;") < body.index("atEntry = false;") < body.index("afterCall(r, fields.action);"), body


# --- M3 (Swayam's pick A, laptop 30 Nov 17:11), settled by SCAN-REPEAT-30N (pen GO 30 Nov): the top button over a held proposal ---
# The top button reads "Scan this network" and is on over a held ask/choose, shown or not, on and off the Scan page: it sends
# NOTHING (it opens the start screen; that screen's own button sends the start, and the new proposal needs its own OK on its
# own screen). In every live, stop and failed-stop state it is exactly as before. "Waiting for your OK" is gone.
TOP = "Scan this network"


@sts.needs_node
@pytest.mark.parametrize("name", ["top: held ask at entry, then the top click", "top: held choose at entry"])
def test_m3_the_top_button_offers_the_start_over_a_hidden_held_proposal(runs, name):
    first = runs[name][0]
    assert first["screen"] == "start" and first["top"] == "Scan this network" and first["topOff"] is False, runs[name]


@sts.needs_node
def test_m3_the_top_click_posts_nothing_and_keeps_the_start_screen(runs):
    log = runs["top: held ask at entry, then the top click"]
    last = log[-1]
    assert last["ev"] == "top" and last["posts"] == 0 and last["screen"] == "start", log
    assert last["top"] == TOP and last["topOff"] is False, log


@sts.needs_node
def test_m3_after_a_page_click_shows_the_ask_the_top_stays_on(runs):
    last = runs["top: held ask at entry, then the page click"][-1]
    assert last["screen"] == "ask" and last["top"] == TOP and last["topOff"] is False, last


@sts.needs_node
def test_m3_off_the_scan_page_the_top_stays_on_over_a_held_proposal(runs):
    last = runs["top: held ask at entry, then the page closes"][-1]
    assert last["ev"] == "destroy" and last["top"] == TOP and last["topOff"] is False, last


@sts.needs_node
@pytest.mark.parametrize("name", ["top: held ask at entry, the page closes, the read hangs",
                                  "top: held ask at entry, the page closes, the read fails"])
def test_r3_off_the_scan_page_the_top_is_unchanged_even_when_the_read_never_answers(runs, name):
    log = runs[name]
    after = log[[r["ev"] for r in log].index("destroy"):]
    assert len(after) == 2 and all(r["top"] == TOP and r["topOff"] is False for r in after), log


@sts.needs_node
def test_r3_kind_tells_the_start_screen_from_a_starting_one():
    """NIT-1: `sc-start` alone is the start screen; `sc-starting` (starting, launching, launch-ended) never reads as it."""
    src = PAGE.read_text()
    assert src.count('class="panel sc-msg sc-start sc-hz"') == 1 and "sc-starting" in src
    assert r"/\bsc-start(?![\w-])/.test(h) ? 'start'" in HARNESS


@sts.needs_node
@pytest.mark.parametrize("name, word", [("top: ask + stop_failed at entry", "Stop not confirmed"),
                                        ("top: ask + stopping at entry", "Stopping…"), ("top: running at entry", "Scan running")])
def test_m3_live_stop_and_failed_stop_keep_the_top_button_as_before(runs, name, word):
    (first,) = runs[name]
    assert first["top"] == word and first["topOff"] is True, runs[name]


@sts.needs_node
def test_m3_the_top_click_from_the_entry_screen_posts_nothing(tmp_path):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    harness = HARNESS.replace("console.log(JSON.stringify(out));", "console.log(JSON.stringify(__net.posts));")
    harness = harness.replace("for (const [name, c] of Object.entries(CASES))", "for (const [name, c] of Object.entries(CASES).filter(([k]) => k === 'top: held ask at entry, then the top click'))")
    (tmp_path / "page.mjs").write_text(_page_src(PAGE.read_text()))
    (tmp_path / "harness.mjs").write_text(harness)
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), (tmp_path / "page.mjs").as_uri()], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == []
