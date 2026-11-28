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
globalThis.__answer = () => ({ failed: false, stopping: now < c.serverStoppingUntil });
const LINES = { stopped: '.ui-stop [data-stop-line="stopped"]', failed: '.ui-stop [data-stop-line="failed"]' };
globalThis.document = { querySelectorAll: (sel) => (c.line && sel.split(', ').includes(LINES[c.line]) ? [{ hidden: false }] : []) };
const u = await import(root + '/pages/unconfirmed.js');
if (c.feed === 'ended') u.feedEndedBy(() => true);
else if (c.feed === 'live') u.feedEndedBy(() => false);
else if (c.feed === 'throws') u.feedEndedBy(() => { throw new Error('feed'); });
else if (c.feed === 'truthy') u.feedEndedBy(() => 1);
else if (c.feed === 'not a function') u.feedEndedBy(true);
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const ctx = { lan: false };
u.readSlot(ctx, () => {});
await flush();
let held = u.stopping(ctx), clearedAt = null;
while (now <= 30000) {
  const live = timers.filter((t) => t.fn).sort((a, b) => a.at - b.at);
  if (!live.length) break;
  const t = live[0], fn = t.fn; t.fn = null; now = t.at; fn(); await flush();
  if (held && !u.stopping(ctx) && clearedAt === null) clearedAt = now;
}
console.log(JSON.stringify({ first: held, clearedAt, failed: u.unconfirmed(ctx) }));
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
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if case["line"] == "failed":                                        # the failed line wins from the first read: the failed words
        assert (out["first"], out["clearedAt"], out["failed"]) == (False, None, True)
    else:
        assert out["first"] is True                                     # the stop was out at the first read: the stopping words
        assert (out["clearedAt"], out["failed"]) == (cleared, False), name   # 2 s: the next read; 18 s: the first clear read + 15 s + 1 read


def test_next193_b5_the_frame_gives_its_feed_test_and_the_hold_reads_both():
    u = (UI / "pages" / "unconfirmed.js").read_text()
    assert "const STOPPED_LINE = '.ui-stop [data-stop-line=\"stopped\"]';" in u
    assert "const stoppedHere = () => { try { return shown(STOPPED_LINE) && feedEnded() === true; } catch { return false; } };" in u
    assert "      if (Date.now() - clearAt < HOLD_MS && !stoppedHere()) { after(); return; }" in u
    assert u.count("stoppedHere()") == 1 and "const SLOT_MS = 2000, HOLD_MS = 15000;" in u
    f = (UI / "frame.js").read_text()
    assert ("feedEndedBy(() => Boolean(boot.run) && feed.state.phase.live === false && FINISHED.includes(feed.state.run.state));"
            in f)
    assert f.index("const feed = createFeed(") < f.index("feedEndedBy(() =>") and f.count("feedEndedBy(") == 1
    us = (UI.parent.parent / "static_analyst" / "scan" / "uistop.js").read_text()
    # the line is uistop's 202 `stopped` and nothing else: the one place it is chosen
    assert "if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';" in us and us.count("return 'stopped'") == 1
