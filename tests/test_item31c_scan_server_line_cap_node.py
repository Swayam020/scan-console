"""Item 31 c (ui-3's R3 read, N8 restart; matches runbook 230-251): on the Scan page the server's sentence opens a paragraph or a
heading, and it started lower case ("a scan whose stop was not confirmed may still be running: stop it by hand" under "A stopped
scan may still be running"; a refused click's 409 line, "a stop is still finishing; …", as the heading). Its first letter now
goes up on display only: the server's text, the state route and refusalLine (and its stale-line test) are unchanged.

The real upFirst, stopFailedScreen and staleScreen run in node, cut from app/static_analyst/scan/page.js (esc, byHand and callBtn
stubbed)."""
import json
import re
import subprocess
from pathlib import Path

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

from app import manager

PAGE = Path(__file__).resolve().parent.parent / "app" / "static_analyst" / "scan" / "page.js"


def _function(src: str, name: str) -> str:
    i = src.index(f"function {name}(")
    j = src.index("{", src.index(")", i))
    depth = 0
    for k in range(j, len(src)):
        depth += {"{": 1, "}": -1}.get(src[k], 0)
        if depth == 0:
            return src[i:k + 1]
    raise AssertionError(name)


HARNESS = r"""
const [, , code, casesJson] = process.argv;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const byHand = () => 'BYHAND', callBtn = () => 'BTN', STALE_LINE = 'This screen is out of date: ask again';
const namedLine = () => '', shownNamed = null;   // NEXT 468 r1: the run a refusal names (none here)
const { stopFailedScreen, staleScreen } = new Function('esc', 'byHand', 'callBtn', 'STALE_LINE', 'namedLine', 'shownNamed', code + '\nreturn { stopFailedScreen, staleScreen };')(esc, byHand, callBtn, STALE_LINE, namedLine, shownNamed);
const c = JSON.parse(casesJson);
const first = (h, tag) => h.match(new RegExp('<' + tag + '>(.*?)</' + tag + '>'))[1];
console.log(JSON.stringify({ failed: c.notes.map((n) => first(stopFailedScreen(n === null ? {} : { stop_note: n }), 'p')),
  stale: c.lines.map((l) => first(staleScreen(l), 'h2')) }));
"""


def _run(tmp_path, notes, lines):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    src = PAGE.read_text()
    code = "\n".join([re.search(r"^const upFirst = .*$", src, re.M).group(0), _function(src, "stopFailedScreen"),
                      _function(src, "staleScreen")])
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), code, json.dumps({"notes": notes, "lines": lines})],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _up(t):
    return t[0].upper() + t[1:]


@needs_node
def test_item31c_the_failed_stop_screen_opens_with_a_capital(tmp_path):
    notes = [manager.STOP_LEFT_RUNNING, manager.STOP_LEFT_UNCHECKED, manager.TOOL_LEFT_RUNNING, manager.TOOLS_UNCHECKED]
    out = _run(tmp_path, notes + ["", None, "Already capital"], [])
    assert out["failed"][:4] == [_up(n).replace("'", "&#39;") for n in notes]
    assert out["failed"][4:] == ["The scan did not confirm it stopped: stop it by hand"] * 2 + ["Already capital"]


@needs_node
def test_item31c_a_refused_clicks_line_opens_with_a_capital_and_the_stale_words_stay(tmp_path):
    lines = [manager.STOP_FINISHING, manager.TOOL_LEFT_RUNNING, "", "<b>x</b>"]
    out = _run(tmp_path, [], lines)
    assert out["stale"] == [_up(manager.STOP_FINISHING), _up(manager.TOOL_LEFT_RUNNING), "This screen is out of date: ask again",
                            "&lt;b&gt;x&lt;/b&gt;"]


def test_item31c_the_server_text_is_untouched_before_display():
    src = PAGE.read_text()
    # used only inside esc() calls (the two screens, NEXT 468 r1's offer) and on the earlier scan's Stop line, which is set as
    # text (textContent), never markup
    assert src.count("const upFirst = ") == 1 and src.count("upFirst(") == 4
    assert src.count("esc(upFirst(") == 3 and "(why ? upFirst(why) + '.'" in src and "said.textContent = stopSaid ? stopSaid.text : '';" in src
    body = _function(src, "refusalLine")
    assert "upFirst" not in body and "if (!d || d === STALE_LINE) return '';" in body
