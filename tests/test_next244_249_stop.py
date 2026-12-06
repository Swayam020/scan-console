"""NEXT 244 + 249 (pen 30 Nov, after the demo; UI-EFFORT-1 Stop: the safety-reviewer reads it). A failed Stop, as the demo walk
5919bccf (items 6-8) and ui-1's NEXT 217 review (I6) saw it:
244: the Scan page's stop-failed heading called an unconfirmed stop "stopped" ('A stopped scan may still be running'); it now says
     'Stop not confirmed: the scan may still be running'.
249 a: the top bar at 1366 said 'The scan did not confirm it stopped' twice (the band, red, and the Stop's own red line) beside the
     'Stop not confirmed' button, so the network name was cut and the Platform chevron clipped. While the band says it (frame.js
     adds #status.failed exactly then), the Stop's duplicate line is not drawn (display only: frame.js's stopFailed() still reads
     its `hidden`, and the band's sentence is uistop's word for word).
249 b: the by-hand note (a fixed pop) covered Live's 'What this scan did' heading and the Scan page's Advanced link. In the /ui
     frame at 861 px and up it is a full-width strip under the header, and the page, the drawer and Live's stage start below it
     (--stopnote-h, the shown note's height, set by frame.js); its words and its role=status are unchanged.
249 c: jumpOnce (scan/page.js) opened Live once per run per browser session while phase read running, and the manager keeps phase
     running after a failed stop (manager.py stop_failed), so a new tab on #/scan landed on Live, not the stop-failed card. It now
     never jumps, and never spends its mark, while the stop failed (the same test as the page's own screen: stop_failed or domFailed)."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_scan_page_static import _function_body

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"
CSS = REPO / "app" / "static" / "ui" / "css" / "app.css"
NEW_HEAD = "Stop not confirmed: the scan may still be running"


def test_244_the_stop_failed_heading_never_calls_the_stop_stopped():
    page = PAGE.read_text()
    failed = _function_body(page, "stopFailedScreen")
    assert f'<h2>{NEW_HEAD}</h2>' in failed
    assert "A stopped scan may still be running" not in page
    # the rest of the screen is unchanged: the server's own note, the by-hand step, no call button
    assert "${esc(upFirst(st.stop_note) || 'The scan did not confirm it stopped: stop it by hand')}" in failed
    assert "<button" not in failed and "data-call" not in failed


def test_249a_the_bar_says_a_failed_stop_once():
    css = CSS.read_text()
    assert ".top:has(#status.failed) .ui-stop-line.bad { display: none; }" in css
    frame = FRAME.read_text()
    # display only: the frame's signal still reads the line's hidden attribute, and the band says the line's sentence when it shows
    assert ("const stopFailed = () => [...document.querySelectorAll('.ui-stop [data-stop-line=\"failed\"], .ui-stop [data-stop-note]')]"
            ".some((l) => !l.hidden)") in frame
    assert "$('#status').classList.add('failed');" in frame and "${STOP_FAILED}" in frame
    assert "const STOP_FAILED = UNCONF;" in frame


def test_249b_the_by_hand_note_is_a_strip_the_page_starts_below():
    css = CSS.read_text()
    i = css.index("/* NEXT 249 b")
    block = css[i:css.index("\n}\n", i) + 3]
    # n244 r2 N2: screen only, so a landscape print keeps the print rule's 560 px stage (the block came after it at equal specificity)
    assert "@media screen and (min-width: 861px) {" in block and "@media (min-width: 861px) {" not in block
    assert ".app .ui-stop-pop.bad { top: var(--top); left: 0; right: 0; max-width: none;" in block
    assert ".main { padding-top: var(--stopnote-h, 0px); }" in block
    assert ".drawer { top: calc(var(--top, 60px) + var(--stopnote-h, 0px)); }" in block
    assert ".page-live .stage-panel { height: max(620px, calc(100vh - var(--top) - var(--stopnote-h, 0px))); }" in block
    # at 860 and below the note stays the bottom sheet (no padding there)
    assert "@media (max-width: 860px) { .ui-stop-pop { left: var(--s3); right: var(--s3); top: auto; bottom: var(--s3); max-width: none; } }" in css
    frame = FRAME.read_text()
    room = _function_body(frame, "noteRoom")
    # n244 r2 N1 (review mutants): the room is the tallest shown strip (a hidden one is 0, so min would always read 0), and both
    # strips are watched (the by-hand one is the strip while the run still runs, and it is hidden at mount)
    assert "const h = Math.max(0, ...[...box.querySelectorAll('.ui-stop-pop.bad')].map((p) => p.offsetHeight));" in room
    assert "document.documentElement.style.setProperty('--stopnote-h'" in room
    mount = _function_body(frame, "mountStop")
    assert "noteRoom(box);" in mount and "new ResizeObserver(() => noteRoom(box))" in mount
    assert "box.querySelectorAll('.ui-stop-pop.bad').forEach((p) => ro.observe(p));" in mount


JUMP_HARNESS = r"""
const [, , src, casesJson] = process.argv;   // node h.cjs <src> <cases>; the eval runs this repo's own jumpOnce source, as test_uip_follow_run_node.py does
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const store = new Map(), went = [];
  const sessionStorage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)) };
  const location = { assign: (u) => went.push(u) };
  const domFailed = () => c.dom;
  const jumpOnce = eval(`(() => { ${src}; return jumpOnce; })()`);
  const r = jumpOnce(c.st);
  out[name] = [r, went.length, [...store.keys()]];
}
console.log(JSON.stringify(out));
"""


@needs_node
def test_249c_a_failed_stop_never_jumps_to_live(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    page = PAGE.read_text()
    i = page.index("function jumpOnce(st) {")
    src = page[i:page.index("\n}\n", i) + 2]
    run = {"phase": "running", "here": True, "site": "net-a", "run_id": "20261130_043257"}
    cases = {
        "running": {"st": run, "dom": False},
        "stop failed (state)": {"st": {**run, "stop_failed": True}, "dom": False},
        "stop failed (the Stop's line)": {"st": run, "dom": True},
        "not ours": {"st": {**run, "here": False}, "dom": False},
    }
    path, env = NODE
    harness = tmp_path / "h.cjs"
    harness.write_text(JUMP_HARNESS)
    r = subprocess.run([path, str(harness), src, json.dumps(cases)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {
        "running": [True, 1, ["scan-run-opened:20261130_043257"]],
        "stop failed (state)": [False, 0, []],                 # no jump, and the mark is not spent
        "stop failed (the Stop's line)": [False, 0, []],
        "not ours": [False, 0, []],
    }, out
    jump = _function_body(page, "jumpOnce")
    assert re.search(r"if \(st\.stop_failed === true \|\| domFailed\(\)\) return false;", jump)
