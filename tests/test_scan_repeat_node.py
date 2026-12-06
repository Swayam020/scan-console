"""SAFETY SCAN-REPEAT-30N (the Scan button + Scan page = UI-EFFORT-1). Swayam 30 Nov, after a finished scan: "I clicked on the scan
this network, the page which shows the scan the network floating on the screen skips and straight to acknowledgement I want whole
Process to reapeat again what if I cahnged the network and want to san another network".

The floating page is the Scan start screen (the big "Scan this network" over the Horizon). The top button (and Home's Scan button,
which frame.js forwards to it) sent `start` at once and skipped that screen (fromTop); a held proposal also turned it off
("Waiting for your OK"). Now (pen GO, SCAN-TOP-A-30N + SCAN-REPEAT-30N): the top button sends NOTHING; it opens the start screen
(over any earlier answer: a finished run, a proposal, a refusal), and only that screen's own button sends {action: 'start'}, so
every scan is: start screen -> this machine's network checked again -> what will be scanned + its own OK. It is on over a held
proposal too; live, stopping and failed-stop states keep it off as before.

Node cases on the real page.js, in NEXT 287's harness (its two imports are stubs, the state route a scripted answer, the clock,
timers and DOM stubs), with three more steps: `set` (the server's state changes), `hash` (the route), `remount` (the router mounts
the page again).
"""
import json
import subprocess
from pathlib import Path

import pytest
import test_ui_settings_static as sts
from node_timeout import NODE_TIMEOUT
from test_next287_entry_start_node import HARNESS as H287
from test_next287_entry_start_node import _page_src

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"

CASES = r"""
const ASK_B = { ...ASK, answer_id: 'qb', answer: { status: 'ask', screen: { token: 'ack-qb', lines: ['scope: 198.51.100.0/24', 'statement: I am authorised'] } } };
const REFUSED = { phase: 'answered', here: true, answer_id: 'x1', stopping: false, stop_failed: false, answer: { status: 'refused', refusals: ['quickstart: no network'] } };
const CASES = {
  // (a) a finished scan is shown; the top click opens the start screen (no POST); its button checks the network again
  'repeat: after a finished run': { start: ASK, wire: true, steps: [{ advance: 4.5 }, { click: true, after: RAN },
    { top: true }, { advance: 2.5 }, { click: true, after: ASK2 }] },
  // (a) off the Scan page (Home's button is the top button): the click only opens Scan, which mounts on the start screen
  'repeat: off the Scan page': { start: RAN, wire: true, steps: [{ advance: 4.5 }, { destroy: true }, { hash: '#/home' }, { top: true },
    { remount: true }, { advance: 2.5 }, { click: true, after: ASK2 }] },
  // (b) network A's proposal is shown and left unconfirmed; the machine is now on network B
  'network change: A shown, then B': { start: ASK, wire: true, steps: [{ advance: 4.5 }, { click: true, after: ASK }, { top: true },
    { advance: 2.5 }, { click: true, after: ASK_B }] },
  'repeat: over a held refusal': { start: RAN, wire: true, steps: [{ advance: 4.5 }, { click: true, after: REFUSED }, { top: true }] },
  'repeat: after a refused click': { start: RAN, wire: true, steps: [{ advance: 4.5 }, { click: true, reply: { status: 409, json: {} } }, { top: true }] },
  // the top button off the Scan page over a held refusal: the remount keeps 'top', so the start screen shows, never the refusal
  'repeat: off the Scan page over a refusal': { start: RAN, wire: true, steps: [{ advance: 4.5 }, { click: true, after: REFUSED }, { destroy: true },
    { hash: '#/home' }, { top: true }, { remount: true }] },
  'top: running': { start: RUNNING, wire: true, steps: [{ advance: 4.5 }, { top: true }] },
  'top: ask + stopping': { start: { ...ASK, stopping: true }, wire: true, steps: [{ advance: 4.5 }, { top: true }] },
};
"""


def _harness():
    h = H287
    look = "log.push({ ev, "
    assert h.count(look) == 1
    h = h.replace(look, "log.push({ hash: location.hash, net: (() => { const b = parts['.sc-body'].innerHTML; return b.includes('198.51.100.0/24') ? 'B' "
                        ": b.includes('192.0.2.0/24') ? 'A' : ''; })(), ev, ")
    assert h.count("  const shown = m.mount(host, ctx);") == 1
    h = h.replace("  const shown = m.mount(host, ctx);", "  let shown = m.mount(host, ctx);")
    destroy = "    if (s.destroy) {"
    assert h.count(destroy) == 1
    h = h.replace(destroy, "    if (s.set) { __net.state = s.set; }\n    if (s.hash) { location.hash = s.hash; }\n"
                           "    if (s.remount) { shown = m.mount(host, ctx); await flush(); look('remount'); }\n" + destroy)
    reset = "  timers.clear(); clock = 1000000;"
    assert h.count(reset) == 1
    h = h.replace(reset, reset + " location.hash = '#/scan';")      # the route starts on Scan in every case
    i, j = h.index("const CASES = {"), h.index("for (const [name, c] of Object.entries(CASES))")
    return h[:i] + CASES + h[j:]


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    tmp = tmp_path_factory.mktemp("repeat")
    (tmp / "page.mjs").write_text(_page_src(PAGE.read_text()))
    (tmp / "harness.mjs").write_text(_harness().replace("console.log(JSON.stringify(out));",
                                                         "console.log(JSON.stringify(out)); console.log(JSON.stringify(__net.posts));"))
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp / "harness.mjs"), (tmp / "page.mjs").as_uri()], check=False, env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().splitlines()
    return json.loads(lines[-2])


def _at(log, ev, k=0):
    return [x for x in log if x["ev"] == ev][k]


@sts.needs_node
def test_a_after_a_finished_run_the_top_click_opens_the_start_screen_and_sends_nothing(runs):
    log = runs["repeat: after a finished run"]
    assert _at(log, "click")["screen"] == "other" and _at(log, "click")["posts"] == 1, log      # the finished run shows
    top = _at(log, "top")
    assert top["screen"] == "start" and top["posts"] == 1 and top["top"] == "Scan this network" and top["topOff"] is False, log
    assert _at(log, "+2.5s")["screen"] == "start", log                                          # a poll keeps it
    last = log[-1]
    assert last["ev"] == "click" and last["screen"] == "ask" and last["posts"] == 2, log         # its own button: one start


@sts.needs_node
def test_a_off_the_scan_page_over_a_refusal_the_remount_shows_the_start_screen(runs):
    log = runs["repeat: off the Scan page over a refusal"]
    assert _at(log, "click")["screen"] == "other" and _at(log, "top")["hash"] == "#/scan" and _at(log, "top")["posts"] == 1, log
    assert _at(log, "remount")["screen"] == "start", log


@sts.needs_node
def test_a_off_the_scan_page_the_top_click_only_opens_scan(runs):
    log = runs["repeat: off the Scan page"]
    top = _at(log, "top")
    assert top["hash"] == "#/scan" and top["posts"] == 0, log
    assert _at(log, "remount")["screen"] == "start" and _at(log, "+2.5s")["screen"] == "start", log
    assert log[-1]["screen"] == "ask" and log[-1]["posts"] == 1, log


@sts.needs_node
def test_b_a_new_network_gets_its_own_check_and_screen_never_the_old_proposal(runs):
    log = runs["network change: A shown, then B"]
    first = _at(log, "click")
    assert first["screen"] == "ask" and first["net"] == "A", log
    assert first["top"] == "Scan this network" and first["topOff"] is False, log                # on over a held proposal
    top = _at(log, "top")
    assert top["screen"] == "start" and top["net"] == "" and top["posts"] == 1, log
    last = log[-1]
    assert last["screen"] == "ask" and last["net"] == "B" and last["posts"] == 2, log


@sts.needs_node
@pytest.mark.parametrize("name", ["repeat: over a held refusal", "repeat: after a refused click"])
def test_the_top_click_opens_the_start_screen_over_a_refusal_too(runs, name):
    log = runs[name]
    assert _at(log, "click")["screen"] != "start", log
    top = _at(log, "top")
    assert top["screen"] == "start" and top["posts"] == 1, log


@sts.needs_node
@pytest.mark.parametrize("name, word", [("top: running", "Scan running"), ("top: ask + stopping", "Stopping…")])
def test_live_and_stopping_keep_the_top_button_off(runs, name, word):
    for x in runs[name]:
        assert x["top"] == word and x["topOff"] is True and x["posts"] == 0 and x["screen"] != "start", runs[name]


@sts.needs_node
def test_every_post_in_these_cases_is_exactly_start(tmp_path):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    (tmp_path / "page.mjs").write_text(_page_src(PAGE.read_text()))
    # review N1: every case, not one: each POST any case makes is exactly the start (the top button adds none)
    # (each case's __net gets one shared posts list here, so the last line holds every case's POSTs; only this test reads it)
    h = _harness()
    assert h.count("posts: [], held: null };") == 1
    h = h.replace("posts: [], held: null };", "posts: (globalThis.__all ??= []), held: null };")
    (tmp_path / "harness.mjs").write_text(h.replace("console.log(JSON.stringify(out));", "console.log(JSON.stringify(__all));"))
    path, env = sts.NODE
    r = subprocess.run([path, str(tmp_path / "harness.mjs"), (tmp_path / "page.mjs").as_uri()], check=False, env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    posts = json.loads(r.stdout.strip().splitlines()[-1])
    assert len(posts) == 8 and all(p == {"action": "start", "token": "tok"} for p in posts), posts    # one per click (8 in 6 cases); the top button adds none


def test_the_top_click_sends_nothing_and_fromtop_is_gone():
    js = PAGE.read_text()
    body = js[js.index("function onTopClick("):js.index("// ---------- the top-bar button and the dashboard card hook")]
    assert "send(" not in body and "postAnswer" not in body, body
    assert "fromTop" not in js
    assert "askOpen" not in js and "Waiting for your OK" not in js


def test_homes_scan_button_is_the_top_button():
    assert "document.addEventListener('click', (e) => { if (e.target.closest('[data-scan-now]')) $('#scan-btn')?.click(); });" in FRAME.read_text()
