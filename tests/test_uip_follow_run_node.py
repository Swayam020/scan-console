"""SAFETY demo walk item 3 (28 Nov): the analyst page that started a scan which ended before any read saw it running (finished,
failed or stopped at once) kept the old run on every tab: page.js's jumpOnce opens only a running run. frame.js's followRun
(fed by the state route through wireButton's onState) follows a real run whose id first appears during this page's life. The
block is lifted from frame.js and run in node over fake state reads; boot, sessionStorage and location are stubs."""
import json
import subprocess
from pathlib import Path

import pytest

import test_ui_settings_static as sts

FRAME = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "frame.js"

HARNESS = r"""
const [, src, casesJson] = process.argv;
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const boot = c.boot, store = new Map(c.marks.map((m) => [m, '1'])), went = [];
  const sessionStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, v) };
  const location = { hash: c.hash ?? '#/scan', assign: (u) => went.push(u) };
  const followRun = eval(`(() => { ${src}; return followRun; })()`);
  for (const st of c.reads) followRun(st);
  out[name] = went;
}
console.log(JSON.stringify(out));
"""
RUN = {"state": "done"}
OLD = {"site": {"site": "net-a"}, "run": {"id": "r1"}}
def ran(i, site="net-a", run=RUN):
    return {"phase": "answered", "here": True, "site": site, "run_id": i, "run": run, "answer": {"status": "ran"}}
ASK = {"phase": "answered", "here": True, "site": None, "run_id": "q9", "run": None, "answer": {"status": "ask"}}
def running(i, here, site="net-a"):
    return {"phase": "running", "here": here, "site": site, "run_id": i, "run": {"state": "running"}}
CASES = {
    "finished at once": {"boot": OLD, "marks": [], "reads": [ran("r1"), ASK, ran("r2")]},
    "first read never follows": {"boot": OLD, "marks": [], "reads": [ran("r2")]},
    "a page with no run yet": {"boot": {"site": None, "run": None}, "marks": [], "reads": [{"phase": "idle", "here": False, "run_id": None}, ASK, ran("r2")]},
    "own running run, opened by jumpOnce": {"boot": OLD, "marks": ["scan-run-opened:r2"], "reads": [ran("r1"), ASK, running("r2", True), ran("r2")]},
    "own running run, its page left": {"boot": OLD, "marks": [], "reads": [ran("r1"), ASK, running("r2", True), ran("r2")]},
    "elsewhere on the shown site": {"boot": OLD, "marks": [], "reads": [ran("r1"), running("r3", False)]},
    "elsewhere on another site": {"boot": OLD, "marks": [], "reads": [ran("r1"), running("r3", False, "net-b")]},
    "once per run": {"boot": OLD, "marks": ["scan-run-opened:r2"], "reads": [ran("r1"), ASK, ran("r2")]},
    "no run folder": {"boot": OLD, "marks": [], "reads": [ran("r1"), ASK, ran("r2", run=None)]},
    "refused or crashed": {"boot": OLD, "marks": [], "reads": [ran("r1"), ASK,
                           {"phase": "answered", "here": True, "site": None, "run_id": "q10", "run": None, "answer": None, "log_tail": "x"}]},
    "already shown": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r2"}}, "marks": [], "reads": [ASK, ran("r2")]},
    "odd names are encoded": {"boot": OLD, "marks": [], "reads": [ran("r1"), ASK, ran("r 2&x", site="net a")]},
    # review d4bb3bf9 MUST-1: the held answer (this console's older r1) comes back once an outside run ends: no new run
    "held answer back after an outside run": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r3"}}, "marks": [],
                                              "reads": [running("r3", False), ran("r1")]},
    "outside run then held answer": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r0"}}, "marks": [],
                                     "reads": [ran("r1"), running("r3", False), ran("r1")]},
    # SHOULD-2: a first read whose run folder was not read seeds the page as well: the same id with its folder is no new run
    "first read without its folder": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r0"}}, "marks": [], "reads": [ran("r1", run=None), ran("r1")]},
    "own call seen, then the same id": {"boot": OLD, "marks": [], "reads": [ran("r1"), running("r1", True), ran("r1")]},
    # NIT-2: a top-level tab only, never a route tied to the old run
    "a sub-route keeps its tab": {"boot": OLD, "marks": [], "hash": "#/scan/advanced", "reads": [ran("r1"), ASK, ran("r2")]},
    "no hash": {"boot": OLD, "marks": [], "hash": "", "reads": [ran("r1"), ASK, ran("r2")]},
    "a hash with no tab": {"boot": OLD, "marks": [], "hash": "#/", "reads": [ran("r1"), ASK, ran("r2")]},
    # a page opened (from History, say) while an outside run already runs: that run is no new run
    "opened during an outside run": {"boot": {"site": {"site": "net-a"}, "run": {"id": "r0"}}, "marks": [],
                                     "reads": [running("r3", False), running("r3", False)]},
}


def _src():
    js = FRAME.read_text()
    start = js.index("const ownCall = (st) =>")
    return js[start:js.index("const showScanState = ", start)]


@sts.needs_node
def test_the_frame_follows_a_new_run_it_never_saw_running():
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", HARNESS, "--", _src(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["finished at once"] == ["/ui?site=net-a&run=r2#/scan"]          # the walk's A2: the page keeps its tab
    assert out["first read never follows"] == []                               # a page opened on an older run stays on it
    assert out["a page with no run yet"] == ["/ui?site=net-a&run=r2#/scan"]
    assert out["own running run, opened by jumpOnce"] == []                    # its live dashboard was opened once: never twice
    assert out["own running run, its page left"] == ["/ui?site=net-a&run=r2#/scan"]   # its end is followed
    assert out["elsewhere on the shown site"] == ["/ui?site=net-a&run=r3#/scan"]
    assert out["elsewhere on another site"] == []
    assert out["once per run"] == [] and out["no run folder"] == [] and out["refused or crashed"] == [] and out["already shown"] == []
    assert out["odd names are encoded"] == ["/ui?site=net%20a&run=r%202%26x#/scan"]
    assert out["held answer back after an outside run"] == []
    assert out["outside run then held answer"] == ["/ui?site=net-a&run=r3#/scan"]   # the outside run only, never back to r1
    assert out["first read without its folder"] == []
    assert out["own call seen, then the same id"] == []                        # the shown run itself: no reload
    assert out["a sub-route keeps its tab"] == ["/ui?site=net-a&run=r2#/scan"]
    assert out["no hash"] == ["/ui?site=net-a&run=r2"]
    assert out["a hash with no tab"] == ["/ui?site=net-a&run=r2"]
    assert out["opened during an outside run"] == []


def test_the_follow_is_fed_by_the_state_route_and_shares_jumpOnce_mark():
    js = FRAME.read_text()
    assert "const showScanState = (st) => { scanState = st; followRun(st); drawScanCard(); };" in js
    assert js.count("followRun(") == 2 and js.count("followTarget(") == 2     # each defined once, called once
    page = (FRAME.parents[2] / "static_analyst" / "scan" / "page.js").read_text()
    assert "const mark = 'scan-run-opened:' + st.run_id;" in page and "const mark = `scan-run-opened:${id}`;" in js
