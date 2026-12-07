"""Scan page fixes from the demo walk (28 Nov, ui-1's notes A1, A6, B7-B10; pen order to ui-2): each pinned in place.

A1 (#32): after "I am authorised" the page says so ("Authorised. Starting the scan…", step 3) and never goes back to step 1 or to a
bare "Checking…"; the safety holds keep their place (a failed stop first, a stop's hold over any start).
A3 (ui-1's hook): a stop this console's manager answered 202 `stopped` ends the hold at once, only on an exact `true`.
A6 (#33): a run that ended before it finished says how it ended and offers what is true (a new scan, its live view), never a report.
D-24a (B9, SAFETY wording): the agreement's intensity line reads in words from a fixed table, the engine's line kept under it.
B10: one percent spelling, never "about 0 %". #34: Cancel drops the proposal on the server (tests in test_web_scan_ui.py).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from scanengine import intensity
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "app" / "static_analyst" / "scan" / "page.js"
CSS = REPO / "app" / "static_analyst" / "scan" / "style.css"


def _page() -> str:
    return PAGE.read_text()


def _body(text: str, start: str, end: str = "\n}\n") -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


# -- A1 ----------------------------------------------------------------------------------------------------------------------
def test_a1_only_an_accepted_authorising_click_marks_the_launch():
    page = _page()
    assert "const AUTHORISING = ['confirm', 'use_site', 'new_site'];" in page      # never start, choose or cancel
    assert page.count("launched = ") == 3 and "let launched = false;" in page
    after = _body(page, "function afterCall(r, action = '') {")
    assert "launched = ok && AUTHORISING.includes(action);" in after
    click = _body(page, "async function onClick(e) {")       # NEXT 287 r2 M2: no call out (null) returns before atEntry and afterCall
    assert "  if (r === null) return;\n" in click and click.endswith("\n  afterCall(r, fields.action);")
    top = _body(page, "function onTopClick(e) {")                # SCAN-REPEAT-30N: the top button sends nothing, so it never marks a launch
    assert "send(" not in top and "afterCall" not in top and "launched" not in top
    pub = _body(page, "function publish(st) {")
    # cleared once the run is seen live, a stop or a failure takes over, or the start is over and no hold is left
    clear = ("if (launched && (lastPhase === 'running' || lastFailed || seenWhy === 'stop' || (!LIVE_PH.includes(lastPhase) && "
             "!stopHeld()))) launched = false;")
    assert clear in pub and pub.index("else if (stopSeen) {") < pub.index(clear) < pub.index("ready = true;")


def test_a1_the_launch_screens_keep_the_safety_order_and_carry_no_button():
    page = _page()
    assert ("const launchHold = (st) => launched && st?.phase !== 'running' && st?.phase !== 'starting' && stopHeld() && "
            "holdWord() === 'Checking…';") in page                                  # never over a stop: that hold says Stopping…
    screen = _body(page, "function screenHTML(st, refused, line = '') {")
    assert screen.index("stopFailedScreen(") < screen.index("launchHold(st) ? launchingScreen(false) : stoppingScreen(holdWord())")
    assert "ph === 'starting' ? (launched && st?.here === true ? launchingScreen(true) : startingScreen(st))" in screen
    step = _body(page, "function stepOf(st, refused) {")
    assert step.index("domFailed()) return { cur: 0, stop: false };") < step.index("if (launchHold(st)) return { cur: 3, stop: false };") \
        < step.index("if (ph !== 'running' && stopHeld()) return { cur: 0, stop: false };")
    # review N1: only this console's own start (here) is called authorised; another console's start keeps its own screen
    assert "if (ph === 'starting') return { cur: launched && st?.here === true ? 3 : 1, stop: false };" in step
    launch = _body(page, "function launchingScreen(on) {")
    assert "${" not in launch and "callBtn" not in launch and "data-call" not in launch and "<button" not in launch and "href" not in launch
    assert 'data-testid="launching"' in launch and "Authorised. Starting the scan…" in launch and "Live opens as soon as the scan begins." in launch
    assert 'data-testid="launch-ended"' in launch and "Authorised. Checking how the scan started…" in launch
    assert "The scan is no longer starting. What happened shows here in a moment." in launch
    assert "finished" not in launch and "stopped" not in launch                    # claims no outcome: the true screen follows


def test_a1_b7_the_top_button_words_follow_the_launch_and_the_proposal():
    page = _page()
    paint = _body(page, "function paint() {")
    assert "lastSt = st;" in _body(page, "function publish(st) {") and "let lastPhase = null, lastStopping = false, lastFailed = false, lastSt = null;" in page
    # this console's own check reads "Checking…"; an authorised launch, or a start from elsewhere, "Starting…"; never "Waiting for your OK" (SCAN-REPEAT-30N: on over a proposal)
    assert "starting ? (launched || lastSt?.here !== true || lastSt?.kind !== 'quickstart' ? 'Starting…' : 'Checking…')" in paint
    assert "'Checking…') : TOP_WORD;" in paint and "Waiting for your OK" not in page
    assert paint.index("failed ? 'Stop not confirmed'") < paint.index("stopping || !ready || unread ? holdWord()") < paint.index("running ? 'Scan running'")


# -- A3 ----------------------------------------------------------------------------------------------------------------------
def test_a3_a_confirmed_stop_ends_the_hold_only_on_an_exact_true():
    pub = _body(_page(), "function publish(st) {")
    line = ("else if (stopSeen && stopLine && C?.stopConfirmed?.() === true && st?.stopping !== true && st?.stop_failed !== true) "
            "{ stopSeen = false; seenWhy = ''; cleanSince = 0; }")
    assert pub.count("C?.stopConfirmed") == 1 and line in pub
    # after a stop or failure in this read (those hold) and the run-ended check; before the settle it skips
    assert pub.index("if (lastFailed || lastStopping) hold('stop');") < pub.index("hold('check');") < pub.index(line) \
        < pub.index("else if (stopSeen) { cleanSince")
    assert pub.index(line) < pub.index("ready = true;") < pub.index("paint();")
    # the second guard: this tab's own Stop line, spent by any later read of a live run that carries no stop
    page = _page()
    assert "let stopLine = false;" in page and page.count("stopLine = ") == 3
    assert "if (shows(STOP_SEEN)) { hold('stop'); stopLine = true; }" in _body(page, "function observeStop() {")
    reset = "if (LIVE_PH.includes(lastPhase) && st?.stopping !== true) stopLine = false;"
    assert reset in pub and pub.index("lastSt = st;") < pub.index(reset) < pub.index("lastFailed =") < pub.index(line)


# -- A6 ----------------------------------------------------------------------------------------------------------------------
def test_a6_an_ended_run_says_how_and_never_offers_a_report():
    page = _page()
    assert ("const ENDED_LINE = { stopped: 'The scan was stopped before it finished.', interrupted: 'The scan was interrupted before "
            "it finished.', failed: 'The scan could not finish.' };") in page
    assert "const ENDED_WORD = { stopped: 'stopped', interrupted: 'interrupted', failed: 'failed' };" in page
    # review M1: the engine's run states (scanengine/run.py) are running, done, partial, stopped, interrupted; partial went to the
    # end (the report stages ran) and is finished-but-flagged, as feed.js says
    run_py = (REPO / "scanengine" / "run.py").read_text()
    assert 'state: str = "running"   # running | done | partial | stopped | interrupted' in run_py
    assert "const RAN_TO_END = ['done', 'partial'];" in page
    assert ("const FINISHED_LINE = { done: 'The scan finished.', partial: 'The scan finished. One or more checks did not finish: the "
            "report says which.' };") in page
    ran = _body(page, "function ranScreen(st) {")
    ended = ran[ran.index('data-testid="ran-ended"'):]
    assert "${esc(ENDED_LINE[st.run.state] || 'The scan ended before it finished.')} What it found is partial." in ended
    assert "callBtn('Scan this network', { action: 'start' }, 'primary')" in ended and '<a class="btn" href="${liveHref(st)}">See what it found</a>' in ended
    assert "report" not in ended.lower()
    done = ran[ran.index('data-testid="ran-done"'):ran.index('data-testid="ran-ended"')]
    assert "<p>${esc(FINISHED_LINE[st.run.state])}</p>" in done and "Open the report</a>" in done
    assert "return RAN_TO_END.includes(st.run.state)" in ran and "RAN_TO_END.includes(st.run.state) ? { cur: 4, stop: false }" in _body(page, "function stepOf(st, refused) {") and "callBtn('Scan again', { action: 'start' })" in done
    steps = _body(page, "function stepsHTML(st, refused) {")
    assert "<small>${esc(p.word || 'stopped')}</small>" in steps


# -- D-24a (SAFETY wording) --------------------------------------------------------------------------------------------------
def _speed_src() -> str:
    page = _page()
    return page[page.index("const SPEED_KEYS = {"):page.index("\n}\n", page.index("function speedWords(v) {")) + 3]


def test_d24a_the_table_names_every_engine_key_and_preset_and_the_row_keeps_the_engine_line():
    src = _speed_src()
    keys = re.findall(r"^  (\w+): \[", src, re.M)
    assert sorted(keys) == sorted(intensity.KEYS) and len(keys) == len(set(keys))
    assert set(re.findall(r"(\w+): '[^']*\(the (\w+) preset\)\.'", src)[i][0] for i in range(2)) == set(intensity.PRESETS)
    assert "${" not in src                                                          # words are text; esc() is at the row
    # the line the engine writes (authorisation.py), whose shape speedWords parses
    auth = (REPO / "scanengine" / "authorisation.py").read_text()
    assert "f\"  intensity: {', '.join(f'{k} {v}' for k, v in sorted(snap.intensity.items()))} \"" in auth
    assert 'f"(the {snap.preset} preset)",' in auth
    row = _body(_page(), "function lineRow(")
    assert ("k === 'intensity' && speedWords(v) ? `<div class=\"sc-row sc-sub sc-speed\"><span class=\"sc-k\">${esc(k)}</span><span "
            "class=\"sc-v\">${esc(speedWords(v))}<details><summary>engine values</summary><span class=\"mono\">${esc(v)}</span>"
            "</details></span></div>`") in row
    css = CSS.read_text()
    assert ".sc-row.sc-speed details .mono { display: block; overflow-wrap: anywhere; margin-top: 2px; }" in css


def _engine_line(p: intensity.Intensity) -> str:
    vals = {k: getattr(p, k) for k in intensity.KEYS}
    return f"{', '.join(f'{k} {v}' for k, v in sorted(vals.items()))} (the {p.preset} preset)"


@needs_node
def test_d24a_speed_words_read_the_engine_line_and_fall_back_on_anything_else():
    if NODE is None:
        pytest.fail(f"node did not answer: {NODE_BROKEN}")
    scale, today = _engine_line(intensity.SCALE), _engine_line(intensity.TODAY)
    bad = [
        scale.replace("port_rate 1000", "port_rate 1000.5"), scale.replace("port_rate 1000", "port_rate 0"),
        scale.replace("port_rate 1000", "port_rate -3"), scale.replace("port_rate 1000", "port_rate 01000"),
        scale.replace("port_rate 1000", "port_rate 1e3"), scale.replace("port_rate 1000", "nmap_rate 1000"),
        scale.replace("port_rate 1000", "port_rate 1000, port_rate 5"), scale.replace("scale preset", "loud preset"),
        scale.replace(" (the scale preset)", ""), scale + " ", scale.replace(", ", ","), scale.replace("port_rate 1000", "port_rate  1000"),
        "", "(the scale preset)", "toString 1 (the scale preset)", "port_rate 5 (the toString preset)",
    ]
    script = _speed_src() + "\nconst ins = JSON.parse(process.argv[1]);\nprocess.stdout.write(JSON.stringify(ins.map(speedWords)));\n"
    path, env = NODE
    r = subprocess.run([path, "-e", script, json.dumps([scale, today] + bad)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    # exact words, every number taken from the engine's own preset (review N2: no substring match); a "check" is one tool call
    for words, p, lead in ((out[0], intensity.SCALE, "Default speed (the scale preset)."),
                           (out[1], intensity.TODAY, "Turned-down speed (the today preset).")):
        assert words == (f"{lead} Port checks: up to {p.port_rate} packets a second in all, up to {p.port_device_rate} a second per device. "
                         f"Version checks: up to {p.versions_parallel} running at once. Web checks: up to {p.web_rps} requests a second in all, "
                         f"up to {p.web_device_rps} a second per device, up to {p.web_devices_parallel} running at once, {p.web_concurrency} at "
                         f"a time inside each check. TLS checks: up to {p.tls_parallel} running at once, one port each."), words
    assert "Version checks: up to 1 running at once." in out[1]                     # today's lone call: never "1 devices"
    assert out[2:] == [""] * len(bad), list(zip(bad, out[2:]))


# -- B10, the fold, #37 ------------------------------------------------------------------------------------------------------
def test_b10_one_percent_spelling_everywhere():
    for rel in ("app/static_analyst/scan/page.js", "app/static/ui/feed.js"):        # app.js's run-page poller went (458a)
        text = (REPO / rel).read_text()
        assert "this step has just started" in text, rel
        assert "} % (estimate)" not in text and "+ ' % (estimate)'" not in text and '+ " % (estimate)"' not in text, rel


def test_the_authorise_button_fits_a_1440_by_900_screen_and_the_first_run_lede_has_room():
    css = CSS.read_text()
    q = css[css.index("@media (min-width: 1181px) and (max-height: 960px) {"):]
    q = q[:q.index("\n}\n")]
    for rule in (".sc-page:has(.sc-confirm) { gap: 14px; padding-top: 14px; }", ".sc-confirm .panel-b { padding-bottom: 14px; }",
                 ".sc-confirm .sc-row { padding: 4px 0; }", ".sc-confirm .sc-agree { padding: 10px 14px; gap: 6px; }"):
        assert rule in q, rule
    assert "display: none" not in q and "font-size" not in q                          # tighter spacing only: nothing hidden or shrunk
    assert ".sc-page .sc-first.sc-hz .sc-lede { max-width: 620px; font-size: 1.125rem; line-height: 1.5; margin-top: 26px; }" in css


def test_the_authorise_button_fits_a_1280_by_800_screen_by_layout_only():
    # Swayam 29 Nov (SCAN-Q12-29N): fix the fold at 1280x800, layout only, words and rows unchanged (render kit: button 745-789 px)
    css = CSS.read_text()
    head = "@media (min-width: 1181px) and (max-height: 860px) {"
    assert css.count(head) == 1
    q = css[css.index(head):]
    q = q[len(head):q.index("\n}\n")]
    for rule in (".sc-page:has(.sc-confirm) { gap: 8px; padding-top: 8px; }",
                 ".sc-confirm { grid-template-columns: minmax(0, 5fr) minmax(0, 7fr); }",
                 ".sc-confirm .sc-row:not(.sc-top):not(.sc-nokey) { grid-template-columns: 112px minmax(0, 1fr); }",
                 ".sc-confirm .sc-note { padding-left: 124px; }",          # the note under a value lines up with the narrower key column
                 ".sc-confirm .sc-row { padding: 2px 0; }", ".sc-list .sc-rows { margin-bottom: 8px; }",
                 ".sc-confirm .sc-agree { padding: 8px 14px; gap: 4px; }"):
        assert rule in q, rule
    # layout only: nothing hidden, shrunk, reordered, overlaid or made sticky
    for bad in ("display: none", "visibility", "font-size", "order:", "position", "sticky", "overflow", "height:", "line-height"):
        assert bad not in q, bad
    # it comes after every rule it changes, so it wins at equal weight
    for base in (".sc-list .sc-rows { margin-bottom: 24px; }", ".sc-note {", "@media (min-width: 1181px) and (max-height: 960px) {"):
        assert css.index(base) < css.index(head), base


def test_the_authorise_button_fits_a_1366_by_768_screen_by_layout_only():
    # pen 29 Nov after SCAN-Q12-29N: the same layout-only rule at 1366x768 (render kit: button 688-732 px, 1280x800 unchanged)
    css = CSS.read_text()
    head = "@media (min-width: 1181px) and (max-height: 780px) {"
    assert css.count(head) == 1
    q = css[css.index(head) + len(head):]
    q = q[:q.index("\n}\n")]
    assert q.strip() == ".sc-confirm { grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); }"
    assert css.index("@media (min-width: 1181px) and (max-height: 860px) {") < css.index(head)     # later, so it wins at equal weight
