"""NEXT 244 r2 F1 (critical-reviewer on n244 24871b6d; UI-EFFORT-1 Stop). After Stop the POST answered 202 not_stopped, so the
held 'failed' line showed the by-hand pop ("kill -INT the pid in runs/<site>/<run>/engine.pid"). The next poll brought the server's
stop_note (a tool left running: the usual real failed stop), and uistop's fromOwn showed the note but returned (`answered`) before
show() could hide the by-hand pop: both red strips showed, and at 861 px and up the by-hand one (a pid file that may be stale) lay
over the server's accurate note. Now a shown note hides the by-hand pop (show() already did so whenever it ran); with no note the
by-hand pop stays, as before.

The real app/static_analyst/scan/uistop.js runs in node on test_item31b's DOM stub; net.js answers the state route from the case
and the stop POST with 202 not_stopped."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_item31b_stop_note_by_hand_once_node import HARNESS, UISTOP
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

from app import manager

RUNNING = {"here": True, "site": "lab", "run_id": "r1", "phase": "running", "stoppable": True, "stopping": False}
NOTE = {"here": False, "site": None, "run_id": None, "phase": "idle", "stop_failed": True, "stop_note": manager.TOOL_LEFT_RUNNING}
NO_NOTE = {"here": False, "site": None, "run_id": None, "phase": "idle", "stop_failed": True}


def _run(tmp_path, steps):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "scan"
    root.mkdir()
    src = UISTOP.read_text()
    assert src.count("from '/static/ui/net.js';") == 1
    (root / "uistop.js").write_text(src.replace("from '/static/ui/net.js';", "from './net.js';"))
    (root / "net.js").write_text("export const getJSON = (u) => globalThis.__get(u);\n"
                                 "export const postAnswer = async () => ({ status: 202, json: { status: 'not_stopped' } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(steps)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_244r2_the_servers_note_replaces_the_by_hand_pop_after_a_not_stopped_answer(tmp_path):
    before, stopped, polled = _run(tmp_path, [{"state": RUNNING}, {"stop": True}, {"state": NOTE, "poll": True}])
    assert before["note"]["hidden"] and before["byhand"]["hidden"]
    assert "runs/lab/r1/engine.pid" in stopped["byhand"]["text"]
    assert not stopped["byhand"]["hidden"] and stopped["note"]["hidden"]
    # one red strip: the server's note, never the pid-file line beside or over it
    assert not polled["note"]["hidden"] and polled["byhand"]["hidden"]


@needs_node
def test_244r2_with_no_note_the_by_hand_pop_stays(tmp_path):
    _, stopped, polled = _run(tmp_path, [{"state": RUNNING}, {"stop": True}, {"state": NO_NOTE, "poll": True}])
    assert not stopped["byhand"]["hidden"]
    assert polled["note"]["hidden"] and not polled["byhand"]["hidden"]


def test_244r2_the_hide_sits_right_after_the_note_and_before_the_held_answer_returns():
    src = UISTOP.read_text()
    i = src.index("    note.hidden = !text;\n    if (!note.hidden) byhand.hidden = true;")
    assert i < src.index("    if (answered || confirming) return;")
