"""Live's home fit (pool spread, pen ruling (a), 28 Nov; review of 439f8362 MUST-1 and SHOULD-2): the real fitSearch() of
dash/atlas/scene.js, run in node with made-up scores. It picks the largest size at which a placement keeps off the cards, the
boxes and the edge, with the fewest names on another plain at that size; it always returns a placement, even when none is clear;
it looks at a few sizes, not all; and it stops at its budget, so a site with many networks never holds the page. The budget is
a count of calls, never a clock (ui-1's walk 29 Nov: with an 8 ms clock a busy machine drew the same scan at another size and
left a pool's name out), so the same scores pick the same placement on every machine."""
import json
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

SCENE = Path(__file__).resolve().parent.parent / "app" / "static" / "ui" / "dash" / "atlas" / "scene.js"

HARNESS = r"""
const { fitSearch } = await import(process.argv[2]);
const F = [1, 0.95, 0.9, 0.85, 0.8, 0.75, 0.7, 0.65, 0.6, 0.55, 0.5, 0.45, 0.4], E = [1, 1.25, 1.5];
const DX = [0, -0.08, 0.08, -0.16, 0.16, -0.24, 0.24, -0.32, 0.32];
const out = {};
// clear (c = 0) only at size 0.7 or less and only with dx 0.16; names on plains (l) fewer with the rows further apart
out.threshold = fitSearch(F, E, DX, ([f, e, dx]) => [f <= 0.7 && dx === 0.16 ? 0 : 1, e === 1.5 ? 0 : 2]);
out.full = fitSearch(F, E, DX, () => [0, 0]);                                     // clear at once: full size, first placement
out.none = fitSearch(F, E, DX, ([f, e, dx]) => [f === 0.4 && dx === -0.32 ? 1 : 3, 0]);   // never clear: the least touching
out.labels = fitSearch(F, E, DX, ([f, e]) => [0, e === 1.25 ? 1 : e === 1.5 ? 0 : 4]);   // at full size, the fewest names on plains
out.budget = fitSearch(F, E, DX, () => [1, 0], 8);                               // never clear: stops after 8 calls
let slow = 0;                                                                     // a slow machine: every score takes long; same pick
const thr = ([f, e, dx]) => [f <= 0.7 && dx === 0.16 ? 0 : 1, e === 1.5 ? 0 : 2];
const fast20 = fitSearch(F, E, DX, thr, 20);                                      // a small count budget, fast scores
const slow20 = fitSearch(F, E, DX, (at) => { const t = Date.now() + 2; while (Date.now() < t) slow += 1; return thr(at); }, 20);   // 2 ms each: 40 ms, far past any old 8 ms clock
out.slowSame = slow20.calls === 20 && JSON.stringify(slow20) === JSON.stringify(fast20);
console.log(JSON.stringify(out));
"""


@needs_node
def test_the_fit_picks_the_largest_clear_size_and_stops_at_its_budget(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the fit was not run:\n{NODE_BROKEN}")
    (tmp_path / "harness.mjs").write_text(HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), SCENE.as_uri()], capture_output=True, text=True, timeout=NODE_TIMEOUT, env=env)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    th = out["threshold"]
    assert th["at"] == [0.7, 1.5, 0.16] and not th["over"]           # the largest clear size, and at it the fewest names on plains
    assert th["calls"] <= 27 * 6                                       # about 4 sizes looked at after the full one, not 13
    assert out["full"] == {"at": [1, 1, 0], "calls": 1, "over": False}
    assert out["none"]["at"] == [0.4, 1, -0.32] and out["none"]["calls"] <= 27 * 2   # never clear: the least touching, found fast
    assert out["labels"]["at"] == [1, 1.5, 0]
    b = out["budget"]
    assert b["over"] and b["calls"] == 8 and len(b["at"]) == 3       # 8 calls: stops, still returns a placement
    assert out["slowSame"] is True                                    # slow scores: exactly the same 20 calls and placement as fast ones (no clock)
