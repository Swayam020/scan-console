"""SAFETY NEXT 205 (29 Nov): an engine that dies mid-run writes no end, so run.json keeps the stage it was on as `running` while
the manager reports the run `interrupted` (app/manager.py status: no live engine). Live's step strip said "working now" with
the running bar for good (render kit: 60 s, and after a reload). The real stepStrip (app/static/ui/dash/atlas/main.js), cut out
and run in node over fake feeds: once the run has ended, a stage still `running` says "interrupted", the band's word (no running bar), or
the hold's word while a stop is not confirmed or before the first slot read; a live run's running stage is unchanged."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

MAIN = Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "dash" / "atlas" / "main.js"

HARNESS = r"""
const [, , src, casesJson] = process.argv;
const esc = (x) => String(x ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const hud = { steps: {}, stepList: { style: { setProperty() {} } } };
  let html = '';
  const set = (_el, h) => { html = h; };
  const feed = { state: { phase: { live: c.live }, run: { state: c.run }, stages: c.stages, step: c.step || '', coverage: {} } };
  const ctx = { stopFailed: () => c.failed === true };
  const M = { matchingDone: () => false, matchingRan: () => false };
  const make = new Function('feed', 'ctx', 'hud', 'STEP_SHORT', 'esc', 'set', 'checkingSlot', 'M', 'STEP_UNCONF', `${src}\nreturn stepStrip;`);
  make(feed, ctx, hud, {}, esc, set, () => c.checking === true, M, 'stop not confirmed')();   // NEXT 217: pages/unconfirmed.js's STEP_UNCONF (pinned below)
  out[name] = [...html.matchAll(/<li class="at-st (\w+)(?: hold)?"[^>]*><b>[^<]*<\/b><i><\/i><span>([^<]*)<\/span>/g)].map((m) => [m[1], m[2]]);
  out[`${name} | holds`] = (html.match(/ hold"/g) || []).length;   // final 3/3: held steps' words are never clamped
}
console.log(JSON.stringify(out));
"""

ST = lambda *states: [{"name": f"s{i}", "plain": f"Step {i}", "state": st, "started_t": 0, "finished_t": 5} for i, st in enumerate(states)]
CASES = {
    "dead engine (interrupted)": {"live": False, "run": "interrupted", "stages": ST("done", "running", "queued")},
    "dead engine, stop not confirmed": {"live": False, "run": "interrupted", "stages": ST("running"), "failed": True},
    "dead engine, before the first slot read": {"live": False, "run": "interrupted", "stages": ST("running"), "checking": True},
    "a live run": {"live": True, "run": "running", "stages": ST("done", "running", "queued")},
    "a live run, stop not confirmed": {"live": True, "run": "running", "stages": ST("running"), "failed": True},
    "a live run with the step's words": {"live": True, "run": "running", "stages": ST("running"), "step": "this step is about 40 % done"},
    "failed run": {"live": False, "run": "failed", "stages": ST("failed", "queued")},
}


def _cut() -> str:
    src = MAIN.read_text()
    i = src.index("  function stepStrip() {")
    return src[i:src.index("\n  }\n", i) + 4]


@needs_node
def test_safety_next205_a_dead_engine_stage_never_reads_working_now(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    h = tmp_path / "h.mjs"
    h.write_text(HARNESS)
    r = subprocess.run([path, str(h), _cut(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["dead engine (interrupted)"] == [["done", "done in 0:05"], ["wait", "interrupted"], ["wait", "not started"]]
    assert out["dead engine, stop not confirmed"] == [["wait", "stop not confirmed"]]
    assert out["dead engine, before the first slot read"] == [["wait", "checking…"]]
    assert out["a live run"] == [["done", "done in 0:05"], ["running", "working now"], ["wait", "waiting"]]   # unchanged
    assert out["a live run, stop not confirmed"] == [["running", "working now"]]   # review NIT-4: deadRun never fires while live
    assert out["a live run with the step's words"] == [["running", "about 40 % done"]]
    assert out["failed run"] == [["failed", "could not finish"], ["wait", "not started"]]
    assert not any("working now" in w for case, rows in out.items() if case.startswith("dead") and "| holds" not in case for _, w in rows)
    holds = {k[: -len(" | holds")]: v for k, v in out.items() if k.endswith(" | holds")}
    assert holds == {"dead engine (interrupted)": 1, "dead engine, stop not confirmed": 1, "dead engine, before the first slot read": 1,
                     "a live run": 0, "a live run, stop not confirmed": 0, "a live run with the step's words": 0, "failed run": 1}


def test_safety_next205_the_strip_checks_the_run_ended_before_running():
    strip = _cut()
    assert "const deadRun = ended && st.state === 'running';" in strip
    assert ": deadRun ? (unconfirmed ? STEP_UNCONF : checking ? 'checking…' : 'interrupted')" in strip   # NEXT 217: the one word
    assert "export const STEP_UNCONF = 'stop not confirmed';" in (MAIN.parents[2] / "pages" / "unconfirmed.js").read_text()
    assert strip.index(": deadRun ?") < strip.index(": st.state === 'running' ?")
    assert "const k = noResult || deadRun ? 'wait' :" in strip
    assert re.search(r"ended = !s\.phase\.live && s\.run\.state !== 'idle'", strip)
