"""SAFETY NEXT 193 B5 (pen 28 Nov; ui-1's probe at main d31492f9, render kit, 127.0.0.1, sampled every 150 ms): the stop POST answered
202 `stopped` at 0.33 s and the feed read the run `stopped` at 1.26 s, yet the band and the button read "Stopping…" until 17.25 s and
21.8 s: pages/unconfirmed.js's r3 hold kept a stopping slot that read clear for HOLD_MS (15 s). A 202 `stopped` has no gap for a
stop_failed to land in (the manager answers it only once the engine and tools are gone, and clears its stop record in the same locked
step), so the hold now ends at the next slot read once uistop's "Scan stopped" line shows AND the frame's feed reads the shown run ended.
Every other path keeps the full 15 s. unconfirmed.js is run in node as shipped, its slot read stubbed and its clock faked."""
import json
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
STOPSLOT = "export async function stopSlot() { return globalThis.__answer(); }\n"
HARNESS = r"""
import { registerHooks } from 'node:module';
const [, , root, stub, caseJson] = process.argv;
registerHooks({ resolve(spec, context, next) {   // the loopback slot read: the stub, never a server
  return spec === '/static/ui/analyst/scan/stopslot.js' ? { url: stub, shortCircuit: true } : next(spec, context);
} });
const c = JSON.parse(caseJson);
let now = 0;
Date.now = () => now;
const timers = [];
globalThis.setTimeout = (fn, ms) => { timers.push({ fn, at: now + ms }); return timers.length; };
globalThis.clearTimeout = (id) => { if (timers[id - 1]) timers[id - 1].fn = null; };
// c.script (review 98d74d46 MUST-1): [[untilMs, answer], …], the first entry whose until is after now; else serverStoppingUntil
// without a script: the stopped run's own slot (the manager's watcher not done yet) reads running + stopping before serverStoppingUntil
globalThis.__answer = () => (c.script ? { failed: false, stopping: false, live: false, run: null, ...(c.script.find(([until]) => now < until) || c.script.at(-1))[1] }
  : now < c.serverStoppingUntil ? { failed: false, stopping: true, live: true, run: 'net-a/r2' } : { failed: false, stopping: false, live: false, run: null });
const LINES = { stopped: '.ui-stop [data-stop-line="stopped"]', failed: '.ui-stop [data-stop-line="failed"]' };
globalThis.document = { querySelectorAll: (sel) => (c.line && now >= (c.lineFrom || 0) && sel.split(', ').includes(LINES[c.line]) ? [{ hidden: false }] : []) };
const u = await import(root + '/pages/unconfirmed.js');
if (c.feed === 'ended') u.feedEndedBy(() => true);
else if (c.feed === 'live') u.feedEndedBy(() => false);
else if (c.feed === 'throws') u.feedEndedBy(() => { throw new Error('feed'); });
else if (c.feed === 'truthy') u.feedEndedBy(() => 1);
else if (c.feed === 'not a function') u.feedEndedBy(true);
// the run this tab shows (the one its Stop is for, uistop's site/run): the frame's boot run
if (c.shown === 'throws') u.shownRunBy(() => { throw new Error('shown'); });
else if (c.shown !== 'none') u.shownRunBy(() => c.shown ?? 'net-a/r2');
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const ctx = { lan: false };
u.readSlot(ctx, () => {});
await flush();
let held = u.stopping(ctx), clearedAt = null, seenHeld = held, lastClearedAt = null, was = held;
while (now <= 30000) {
  const live = timers.filter((t) => t.fn).sort((a, b) => a.at - b.at);
  if (!live.length) break;
  const t = live[0], fn = t.fn; t.fn = null; now = t.at; fn(); await flush();
  const s = u.stopping(ctx); if (s) seenHeld = true;
  if (seenHeld && !s && clearedAt === null) clearedAt = now;           // from the first held read (a later stop too)
  if (was && !s) lastClearedAt = now; was = s;                          // the last hold's end (a later stop's own hold)
}
console.log(JSON.stringify({ first: held, clearedAt, failed: u.unconfirmed(ctx), here: u.stoppedHere(), lastClearedAt }));
process.exit(0);
"""

CASES = {   # serverStoppingUntil: the state route says stopping before this (ms); the first read is at 0, then every 2 s
    "202 stopped, feed ended": ({"line": "stopped", "feed": "ended", "serverStoppingUntil": 1000}, 2000),
    "202 stopped, feed ended, server stopping to 6 s": ({"line": "stopped", "feed": "ended", "serverStoppingUntil": 6000}, 6000),
    "202 stopped, feed still live": ({"line": "stopped", "feed": "live", "serverStoppingUntil": 1000}, 18000),
    "no 202 line (another tab), feed ended": ({"line": None, "feed": "ended", "serverStoppingUntil": 1000}, 18000),
    "failed line, feed ended": ({"line": "failed", "feed": "ended", "serverStoppingUntil": 1000}, None),
    "202 stopped, feed test throws": ({"line": "stopped", "feed": "throws", "serverStoppingUntil": 1000}, 18000),
    "202 stopped, feed test truthy not true": ({"line": "stopped", "feed": "truthy", "serverStoppingUntil": 1000}, 18000),
    "202 stopped, no feed test given": ({"line": "stopped", "feed": None, "serverStoppingUntil": 1000}, 18000),
    "202 stopped, feed test not a function": ({"line": "stopped", "feed": "not a function", "serverStoppingUntil": 1000}, 18000),
}


@needs_node
@pytest.mark.parametrize("name", list(CASES))
def test_next193_b5_the_hold_ends_early_only_on_a_202_stopped_and_an_ended_feed(tmp_path, name):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so unconfirmed.js was not run:\n{NODE_BROKEN}")
    case, cleared = CASES[name]
    (tmp_path / "h.mjs").write_text(HARNESS)
    (tmp_path / "stopslot.mjs").write_text(STOPSLOT)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), (tmp_path / "stopslot.mjs").as_uri(), json.dumps(case)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if case["line"] == "failed":                                        # the failed line wins from the first read: the failed words
        assert (out["first"], out["clearedAt"], out["failed"]) == (False, None, True)
    else:
        assert out["first"] is True                                     # the stop was out at the first read: the stopping words
        assert (out["clearedAt"], out["failed"]) == (cleared, False), name   # 2 s: the next read; 18 s: the first clear read + 15 s + 1 read


# review 98d74d46 MUST-1 + ui-2: uistop's line stands for the page's life; a later stop or run spends it, so a later stop's gap keeps the
# full hold (and page.js's ctx.stopConfirmed turns false). Reads at 0, 2 s, 4 s …; a stop out from 2 to 4 s, then clear from 4 s.
LATER = {"stopping": True, "live": True, "run": "net-a/r5"}   # a later run's slot, its stop out
OWN = {"stopping": True, "live": True, "run": "net-a/r2"}     # the stopped run's own slot, its watcher not done yet
SPEND = {   # case, (clearedAt, stoppedHere at the end, unconfirmed)
    "an earlier 202, a later stop from another tab (idle, the stop still answering)": ({"line": "stopped", "feed": "ended",
                                                       "script": [[2000, {}], [4000, {"stopping": True}], [1e12, {}]]}, (20000, False, False)),
    "an earlier 202, a later run stopped from another tab": ({"line": "stopped", "feed": "ended", "script": [[2000, {}], [4000, LATER], [1e12, {}]]},
                                                       (20000, False, False)),
    "an earlier 202, a later run live, its stop never read (ui-2's gap)": ({"line": "stopped", "feed": "ended",
                                                       "script": [[2000, {}], [4000, {"live": True, "run": "net-a/r5"}], [1e12, {}]]}, (None, False, False)),
    "an earlier 202, a later run on another site with the same id": ({"line": "stopped", "feed": "ended",
                                                       "script": [[2000, {}], [4000, {**LATER, "run": "net-b/r2"}], [1e12, {}]]}, (20000, False, False)),
    # the manager answers 202 before its watcher frees the slot: the stopped run's own slot still reads running + stopping. Not spent.
    "the stopped run's own slot after its 202": ({"line": "stopped", "feed": "ended", "script": [[6000, OWN], [1e12, {}]]}, (6000, True, False)),
    "the own slot after the 202, no shown run given": ({"line": "stopped", "feed": "ended", "shown": "none",
                                                       "script": [[6000, OWN], [1e12, {}]]}, (22000, False, False)),
    "the own slot after the 202, the shown-run test throws": ({"line": "stopped", "feed": "ended", "shown": "throws",
                                                       "script": [[6000, OWN], [1e12, {}]]}, (22000, False, False)),
    "the own slot after the 202, then a later run": ({"line": "stopped", "feed": "ended",
                                                       "script": [[4000, OWN], [6000, {}], [8000, LATER], [1e12, {}]]}, (24000, False, False)),
    "an earlier 202, a later stop that failed": ({"line": "stopped", "feed": "ended", "script": [[2000, {}], [1e12, {"failed": True}]]},
                                                       (None, False, True)),
    "an earlier 202, nothing after": ({"line": "stopped", "feed": "ended", "script": [[1e12, {}]]}, (None, True, False)),
    # the read that left before the 202 and lands after it (the line came between two reads; its own stop's answer still out, the slot
    # already freed: idle + stopping, no run): not spent, the hold ends early
    "a stopping read across the 202": ({"line": "stopped", "lineFrom": 1000, "feed": "ended", "script": [[4000, {"stopping": True}], [1e12, {}]]},
                                                       (4000, True, False)),
}


@needs_node
@pytest.mark.parametrize("name", list(SPEND))
def test_review_98d74d46_a_later_stop_or_run_spends_an_earlier_confirmation(tmp_path, name):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so unconfirmed.js was not run:\n{NODE_BROKEN}")
    case, (cleared, here, failed) = SPEND[name]
    (tmp_path / "h.mjs").write_text(HARNESS)
    (tmp_path / "stopslot.mjs").write_text(STOPSLOT)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), (tmp_path / "stopslot.mjs").as_uri(), json.dumps(case)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert (out["lastClearedAt"], out["here"], out["failed"]) == (cleared, here, failed), (name, out)


def test_next193_b5_the_frame_gives_its_feed_test_and_the_hold_reads_both():
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert "const STOPPED_LINE = '.ui-stop [data-stop-line=\"stopped\"]';" in u
    assert "export const stoppedHere = () => { try { return !spent && shown(STOPPED_LINE) && feedEnded() === true; } catch { return false; } };" in u
    assert "    if (lineWas && (next.failed || ((next.stopping || next.live) && !ownRun(next)))) spent = true;" in u
    assert u.count("spent = true") == 1 and u.count("lineWas = lineNow;") == 1
    assert "return typeof r === 'string' && r !== '' && next.run === r; } catch { return false; } };" in u
    slot = (UI.parent.parent / "static_analyst" / "scan" / "stopslot.js").read_text()
    assert "const live = st.phase === 'running' || st.phase === 'starting';" in slot
    assert ("const run = live && st.here === true && typeof st.site === 'string' && st.site && typeof st.run_id === 'string' && st.run_id"
            " ? `${st.site}/${st.run_id}` : null;") in slot
    assert "return { failed: st.stop_failed === true, stopping: st.stopping === true, live, run, failedRun };" in slot
    assert "      if (Date.now() - clearAt < HOLD_MS && !stoppedHere()) { after(); return; }" in u
    assert u.count("stoppedHere()") == 1 and "const SLOT_MS = 2000, HOLD_MS = 15000;" in u
    f = (UI / "frame.js").read_text()
    assert ("feedEndedBy(() => Boolean(boot.run) && feed.state.phase.live === false && FINISHED.includes(feed.state.run.state));"
            in f)
    assert f.index("const feed = createFeed(") < f.index("feedEndedBy(() =>") and f.count("feedEndedBy(") == 1
    assert "shownRunBy(() => (boot.site?.site && boot.run?.id ? `${boot.site.site}/${boot.run.id}` : ''));" in f and f.count("shownRunBy(") == 1
    # uistop is mounted for that same run
    assert "stopBox = mod.mount($('#scan-btn'), { site: boot.site.site, runId: boot.run.id," in f
    us = (UI.parent.parent / "static_analyst" / "scan" / "uistop.js").read_text()
    # the line is uistop's 202 `stopped` and nothing else: the one place it is chosen
    assert "if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';" in us and us.count("return 'stopped'") == 1


SLOT_HARNESS = r"""
import { registerHooks } from 'node:module';
const [, , slotUrl, netStub, stJson] = process.argv;
registerHooks({ resolve(spec, context, next) {   // the state route: the stub's answer, never a server
  return spec === '/static/ui/net.js' ? { url: netStub, shortCircuit: true } : next(spec, context);
} });
globalThis.__st = JSON.parse(stJson);
const m = await import(slotUrl);
console.log(JSON.stringify(await m.stopSlot()));
"""
OWN_ST = {"phase": "running", "site": "net-a", "run_id": "r2", "here": True, "stopping": True, "stop_failed": False}
SLOT_CASES = {   # the state route's answer -> stopSlot()
    "this console's run, its stop out": (OWN_ST, {"failed": False, "stopping": True, "live": True, "run": "net-a/r2", "failedRun": None}),
    "a starting call of this console": ({**OWN_ST, "phase": "starting", "run_id": "q7"}, {"failed": False, "stopping": True, "live": True, "run": "net-a/q7", "failedRun": None}),
    "an outside run (not here)": ({**OWN_ST, "here": False}, {"failed": False, "stopping": True, "live": True, "run": None, "failedRun": None}),
    "here not exactly true": ({**OWN_ST, "here": 1}, {"failed": False, "stopping": True, "live": True, "run": None, "failedRun": None}),
    "no site": ({**OWN_ST, "site": None}, {"failed": False, "stopping": True, "live": True, "run": None, "failedRun": None}),
    "an empty run id": ({**OWN_ST, "run_id": ""}, {"failed": False, "stopping": True, "live": True, "run": None, "failedRun": None}),
    "idle, a stop still answering": ({"phase": "idle", "site": None, "run_id": None, "here": False, "stopping": True},
                                     {"failed": False, "stopping": True, "live": False, "run": None, "failedRun": None}),
    "answered, the held answer's run named": ({"phase": "answered", "site": "net-a", "run_id": "r2", "here": True, "stopping": True},
                                              {"failed": False, "stopping": True, "live": False, "run": None, "failedRun": None}),
    # NEXT 201 edge: a failed stop names its run (stop_failed_run), only while stop_failed is exactly true and the key is a non-empty string
    "idle, a failed stop's run named": ({"phase": "idle", "site": None, "run_id": None, "here": False, "stop_failed": True, "stop_failed_run": "net-a/r2"},
                                        {"failed": True, "stopping": False, "live": False, "run": None, "failedRun": "net-a/r2"}),
    "a run key with no failed stop": ({"phase": "idle", "site": None, "run_id": None, "here": False, "stop_failed": False, "stop_failed_run": "net-a/r2"},
                                      {"failed": False, "stopping": False, "live": False, "run": None, "failedRun": None}),
    "a failed stop, an empty run key": ({"phase": "idle", "site": None, "run_id": None, "here": False, "stop_failed": True, "stop_failed_run": ""},
                                        {"failed": True, "stopping": False, "live": False, "run": None, "failedRun": None}),
}


@needs_node
@pytest.mark.parametrize("name", list(SLOT_CASES))
def test_review_98d74d46_stopslot_names_only_this_consoles_live_run(tmp_path, name):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so stopslot.js was not run:\n{NODE_BROKEN}")
    st, want = SLOT_CASES[name]
    (tmp_path / "h.mjs").write_text(SLOT_HARNESS)
    (tmp_path / "net.mjs").write_text("export async function getJSON() { return globalThis.__st; }\n")
    slot = UI.parent.parent / "static_analyst" / "scan" / "stopslot.js"
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), slot.as_uri(), (tmp_path / "net.mjs").as_uri(), json.dumps(st)],
                       env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == want, name
