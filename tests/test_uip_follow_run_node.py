"""SAFETY demo walk item 3 (28 Nov): the analyst page that started a scan which ended before any read saw it running (finished,
failed or stopped at once) kept the old run on every tab: page.js's jumpOnce opens only a running run. frame.js's followRun (fed by
the state route through wireButton's onState) follows it, and (pen ruling 28 Nov) ONLY in the tab whose own Scan click started the
call: a per-tab sessionStorage mark set by a click on a Scan page [data-call] button (SCAN-REPEAT r2, review S1: not #scan-btn,
which sends nothing now; the start screen's own button saves the real mark). A tab opened on an older run
(History, a URL, a second tab) never moves: neither when this console's run ends (b) nor for another console's or a CLI's run (a).
The block is lifted from frame.js and run in node; sessionStorage, location, the clock and the click are stubs."""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
import test_ui_settings_static as sts

FRAME = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js"

HARNESS = r"""
const [, src, casesJson] = process.argv;
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const boot = c.boot, store = new Map(Object.entries(c.store || {})), went = [];
  for (const m of c.marks) store.set(m, '1');
  const sessionStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
  const location = { hash: c.hash ?? '#/scan', assign: (u) => went.push(u) };
  let now = 1000000;
  const Date = { now: () => now };
  class Element {}
  // closest() honours the selector: 'click' is a Scan page [data-call] button, 'click-top' the top #scan-btn
  const el = (sel, disabled) => Object.assign(new Element(), { disabled, closest: (q) => (q.split(',').map((x) => x.trim()).includes(sel) ? { disabled } : null) });
  const button = (disabled) => el('[data-call]', disabled);
  const [followRun, markTabCall] = eval(`(() => { ${src}; return [followRun, markTabCall]; })()`);
  for (const step of c.steps) {
    if (step === 'click') markTabCall({ target: button(false) });
    else if (step === 'click-off') markTabCall({ target: button(true) });
    else if (step === 'click-top') markTabCall({ target: el('#scan-btn', false) });
    else if (typeof step === 'number') now += step;
    else followRun(step);
  }
  out[name] = went;
}
console.log(JSON.stringify(out));
"""
RUN = {"state": "done"}
OLD = {"site": {"site": "net-a"}, "run": {"id": "r1"}}
R0 = {"site": {"site": "net-a"}, "run": {"id": "r0"}}
def ran(i, site="net-a", run=RUN):
    return {"phase": "answered", "here": True, "site": site, "run_id": i, "answer_id": i, "run": run, "answer": {"status": "ran"}}
def ask(i="q9"):
    return {"phase": "answered", "here": True, "site": None, "run_id": i, "answer_id": i, "run": None, "answer": {"status": "ask"}}
def refused(i="q10"):
    return {"phase": "answered", "here": True, "site": None, "run_id": i, "answer_id": i, "run": None, "answer": {"status": "refused"}}
def running(i, here, site="net-a"):
    return {"phase": "running", "here": here, "site": site, "run_id": i, "answer_id": None, "run": {"state": "running"}}
IDLE = {"phase": "idle", "here": False, "site": None, "run_id": None, "answer_id": None, "run": None}
STARTING = {"phase": "starting", "here": True, "site": "net-a", "run_id": "q7", "answer_id": None, "run": None}
CRASH = {"phase": "answered", "here": True, "site": None, "run_id": "q11", "answer_id": "q11", "run": None, "answer": None, "log_tail": "x"}
CASES = {
    # this tab's own clicks: the start screen's start button, then the authorise button (both [data-call]: both set the mark)
    "finished at once": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", ran("r2")]},
    # NEXT 189 close (review of 1083ff52, optional 1): a network already acknowledged runs on one click with no proposal; a read that
    # saw it starting, then its answer: the tab follows it too
    "one click, no proposal": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", STARTING, ran("r2")]},
    "a page with no run yet": {"boot": {"site": None, "run": None}, "marks": [],
                               "steps": [{"phase": "idle", "here": False, "run_id": None, "answer_id": None}, "click", ask(), "click", ran("r2")]},
    "own running run, opened by jumpOnce": {"boot": OLD, "marks": ["scan-run-opened:r2"], "steps": [ran("r1"), "click", ask(), "click", running("r2", True), ran("r2")]},
    "own running run, its page left": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", running("r2", True), ran("r2")]},
    "a long run keeps the mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", running("r2", True), 3600000, ran("r2")]},
    # pen ruling (b): a tab with no click of its own never moves when this console's run ends
    "second tab, this console's run": {"boot": R0, "marks": [], "steps": [ran("r1"), ask(), ran("r2")]},
    "second tab, its run ending": {"boot": R0, "marks": [], "steps": [running("r2", True), ran("r2")]},
    # pen ruling (a): another console's or a CLI's run never moves a page, clicked or not
    "outside run, no click": {"boot": OLD, "marks": [], "steps": [ran("r1"), running("r3", False)]},
    "outside run after a click": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", running("r3", False),
                                  {"phase": "answered", "here": False, "site": "net-a", "run_id": "r3", "answer_id": "r3", "run": RUN, "answer": {"status": "ran"}}]},
    # review d4bb3bf9 MUST-1: the held answer (this console's older r1) comes back once an outside run ends: no new run
    "held answer back after an outside run": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r3"}}, "marks": [], "steps": [running("r3", False), "click", ran("r1")]},
    "outside run then held answer": {"boot": R0, "marks": [], "steps": [ran("r1"), "click", running("r3", False), ran("r1")]},
    # a click the server refused at once starts no call: the mark lapses, so another tab's later call never moves this tab
    "refused click, then another tab's call": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ran("r1"), 21000, ask(), ran("r5")]},
    "refused answer ends the mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", refused(), ask("q12"), ran("r6")]},
    "crashed call ends the mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", CRASH, ask("q12"), ran("r6")]},
    "the mark is gone after a follow": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", ran("r2"), ask("q12"), ran("r7")]},
    # SCAN-REPEAT r2 (review S1): the top button sends nothing, so its click marks no call; a held proposal it is clicked over, then
    # a run that another tab confirms, never moves this tab
    "the top button sets no mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click-top", STARTING, ran("r2")]},   # a read that saw the call start: a mark would follow r2
    "the top button over a held proposal": {"boot": OLD, "marks": [], "steps": [ask(), "click-top", ask(), STARTING, running("r2", True), ran("r2")]},
    "a disabled button sets no mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click-off", ask(), ran("r2")]},
    "a garbled mark is no mark": {"boot": OLD, "marks": [], "store": {"scan-call-from-this-tab": "[1]"}, "steps": [ran("r1"), ask(), ran("r2")]},
    # the rules from before the ruling, under a click
    "first read never follows": {"boot": OLD, "marks": [], "store": {"scan-call-from-this-tab": json.dumps({"was": None, "at": 1000000, "seen": True})}, "steps": [ran("r2")]},
    "once per run": {"boot": OLD, "marks": ["scan-run-opened:r2"], "steps": [ran("r1"), "click", ask(), "click", ran("r2")]},
    "no run folder": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", ran("r2", run=None)]},
    "refused or crashed": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", CRASH]},
    "already shown": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r2"}}, "marks": [], "steps": [ask(), "click", ran("r2")]},
    "odd names are encoded": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", ran("r 2&x", site="net a")]},
    "first read without its folder": {"boot": R0, "marks": [], "steps": [ran("r1", run=None), "click", ran("r1")]},
    "a sub-route keeps its tab": {"boot": OLD, "marks": [], "hash": "#/scan/advanced", "steps": [ran("r1"), "click", ask(), "click", ran("r2")]},
    "no hash": {"boot": OLD, "marks": [], "hash": "", "steps": [ran("r1"), "click", ask(), "click", ran("r2")]},
    "a hash with no tab": {"boot": OLD, "marks": [], "hash": "#/", "steps": [ran("r1"), "click", ask(), "click", ran("r2")]},
    # review 94dac4de MUST-1 (the reviewer's two probes): the mark ends with its call, so a later run of another tab never moves this one
    "abandoned proposal, another tab's run": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), ask(), running("r9", True), ran("r9")]},
    "abandoned choose, another tab's run": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", {**ask(), "answer": {"status": "choose"}},
                                                                                 running("r9", True), ran("r9")]},
    "a call that ends idle, another tab's run": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", STARTING, IDLE, running("r9", True), ran("r9")]},
    "idle before the call is seen keeps the mark": {"boot": OLD, "marks": [], "steps": [IDLE, "click", IDLE, STARTING, running("r2", True), ran("r2")]},
    "the held answer read again after the click keeps the mark": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ran("r1"), STARTING,
                                                                                                  running("r2", True), ran("r2")]},
    "a proposal then its confirm click": {"boot": OLD, "marks": [], "steps": [ran("r1"), "click", ask(), "click", STARTING, running("r2", True), ran("r2")]},
}


def _src():
    js = FRAME.read_text()
    start = js.index("const TAB_CALL = 'scan-call-from-this-tab';")
    return js[start:js.index("// this console's newest attempt answered without a run", start)]


@sts.needs_node
def test_a_page_follows_a_new_run_only_in_the_tab_whose_click_started_it():
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", HARNESS, "--", _src(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    r2 = ["/ui?site=net-a&run=r2#/scan"]
    assert out["one click, no proposal"] == r2                                 # NEXT 189: the direct run follows as well
    assert out["finished at once"] == r2                                       # the walk's A2: the page keeps its tab
    assert out["a page with no run yet"] == r2
    assert out["own running run, opened by jumpOnce"] == []                    # its live dashboard was opened once: never twice
    assert out["own running run, its page left"] == r2 and out["a long run keeps the mark"] == r2
    assert out["second tab, this console's run"] == [] and out["second tab, its run ending"] == []        # ruling (b)
    assert out["outside run, no click"] == [] and out["outside run after a click"] == []                  # ruling (a)
    assert out["held answer back after an outside run"] == [] and out["outside run then held answer"] == []
    assert out["refused click, then another tab's call"] == []
    assert out["refused answer ends the mark"] == [] and out["crashed call ends the mark"] == []
    assert out["the mark is gone after a follow"] == r2                        # r2 once; r7 (no new click) never
    assert out["the top button sets no mark"] == [] and out["the top button over a held proposal"] == []   # SCAN-REPEAT r2 S1
    assert out["a disabled button sets no mark"] == [] and out["a garbled mark is no mark"] == []
    assert out["first read never follows"] == [] and out["once per run"] == [] and out["no run folder"] == []
    assert out["refused or crashed"] == [] and out["already shown"] == [] and out["first read without its folder"] == []
    assert out["odd names are encoded"] == ["/ui?site=net%20a&run=r%202%26x#/scan"]
    assert out["a sub-route keeps its tab"] == r2
    assert out["no hash"] == ["/ui?site=net-a&run=r2"] and out["a hash with no tab"] == ["/ui?site=net-a&run=r2"]
    assert out["abandoned proposal, another tab's run"] == [] and out["abandoned choose, another tab's run"] == []   # 94dac4de MUST-1
    assert out["a call that ends idle, another tab's run"] == []
    assert out["idle before the call is seen keeps the mark"] == r2 and out["a proposal then its confirm click"] == r2
    assert out["the held answer read again after the click keeps the mark"] == r2


def test_the_follow_is_fed_by_the_state_route_and_marked_by_this_tabs_own_click():
    js = FRAME.read_text()
    assert "  scanState = st; followRun(st); drawScanCard();\n" in js
    assert js.count("followRun(") == 2 and js.count("followTarget(") == 2     # each defined once, called once
    # the mark: the analyst frame's own listener (capture), set only where the Scan module is wired (never on LAN)
    assert ("  if (scan && scanMod) { document.addEventListener('click', markTabCall, true); scanMod.wireButton(scan, "
            "{ ...PAGE_CTX, onState: showScanState, callRefused: () => { endTabCall(); stopBox?.update(); }, "
            "stopAsked: () => { stopBox?.update(); } }); }") in js   # NEXT 468 r1
    assert js.count("markTabCall") == 2 and "e.target.closest('[data-call]')" in js
    mark = js[js.index("function markTabCall(e) {"):js.index("const ownCall = ")]
    assert "scan-btn" not in mark                                              # SCAN-REPEAT r2 S1: the top button sends nothing, marks nothing
    assert "st.here === false" not in js[js.index("function followTarget("):js.index("let prevRead = null;")]   # no outside-run branch
    page = (FRAME.parents[2] / "static_analyst" / "scan" / "page.js").read_text()
    assert "const mark = 'scan-run-opened:' + st.run_id;" in page and "const mark = `scan-run-opened:${id}`;" in js
