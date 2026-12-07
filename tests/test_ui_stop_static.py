"""P2b item 5: the Stop inside the new console (app/static_analyst/scan/uistop.js), read as text. It is P2's run-page Stop
(tests/test_run_page_stop_static.py) moved to /ui's top bar with every pin kept: the button only from this console's own
stoppable run; a confirm click first; one POST per click, never resent, through net.js; every answer one line, fail closed;
"finishing the report" from stop_phase; the confirm survives the poll; the failed stop's note from the state route (so a
reload keeps it); the manual line for another console's run. Loopback only (P3 pinned 9)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UISTOP = REPO / "app" / "static_analyst" / "scan" / "uistop.js"
FRAME = REPO / "app" / "static" / "ui" / "frame.js"


def _code(text: str) -> str:
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def test_every_line_is_built_once_hidden_and_only_toggled():
    code = _code(UISTOP.read_text())
    lines = _between(code, "const LINES = `", "`;")
    assert "${" not in lines                                          # a constant: nothing from the server or the URL
    for key, words in (("button", "Stop scan"), ("not-yet", "Stop appears once the scan has started"),
                       ("stopping", "Stopping…"), ("finishing", "Stopping… finishing the report of what was found"),
                       ("stopped", "Scan stopped"), ("done", "Scan finished before the stop took effect"),
                       ("stale", "This scan is no longer running"), ("failed", "The scan did not confirm it stopped"),
                       # NEXT 468: a dead engine's run, cleaned (or already gone); the fixed words, no server text
                       ("cleaned", "This scan is no longer running. The tool processes it left behind were stopped."),
                       ("nothing", "This scan is no longer running. Nothing it left behind was still running.")):
        tag = re.search(r'<(?:span|button)\b[^>]*data-stop-line="' + key + r'"[^>]*>([^<]*)<', lines)
        assert tag and tag.group(1).strip() == words and " hidden" in tag.group(0), key
    assert "Stop this scan? The steps not finished will read 'not checked'." in lines
    assert "data-stop-yes>Yes, stop it</button>" in lines and "data-stop-keep>Keep scanning</button>" in lines
    assert code.count("innerHTML") == 1 and "box.innerHTML = LINES;" in code
    assert code.count("textContent") == 2                            # the note and the pid files: text only, never markup


def test_stop_button_only_from_own_stoppable_not_stopping():
    code = _code(UISTOP.read_text())
    from_own = _between(code, "const fromOwn = (st) => {", "\n  };")
    assert "const own = st && st.here === true && st.site === site && st.run_id === runId ? st : null;" in from_own
    # NEXT 468: the one other source is the state route's stop_ready, naming THIS run (a dead engine's recorded groups
    # a refused start named); the button still opens the same confirm and sends the same one POST.
    assert from_own.count("show('button')") == 2
    assert "const ready = Boolean(st && st.stop_ready && st.stop_ready.site === site && st.stop_ready.run_id === runId);" in from_own
    assert "if (!own && ready) { show('button'); return; }" in from_own
    assert "if (own.stoppable === true && own.stopping !== true) { show('button'); return; }" in from_own
    order = ["if (!own) { show(slotFailed ? 'failed' : slotStopping ? 'stopping' : null); return; }", "if (own.stop_failed === true) { show('failed'); return; }",
             "if (own.stopping === true) {", "if (own.stoppable === true", "show(live() ? 'not-yet' : null);"]   # T07d: no button without own
    assert [from_own.index(o) for o in order] == sorted(from_own.index(o) for o in order)
    assert from_own.index("if (!own && ready)") < from_own.index(order[0])          # NEXT 468: before the no-button branch


def test_stop_needs_a_confirm_click():
    code = _code(UISTOP.read_text())
    assert len(re.findall(r"(?<![\w.])stopNow\(", code)) == 2          # its definition and the one call
    assert "yes.addEventListener('click', () => { stopNow(); });" in code
    for handler in ("open.addEventListener", "keep.addEventListener"):
        line = next(l for l in code.splitlines() if handler in l)
        assert "stopNow" not in line, handler


def test_one_post_per_click_never_resent():
    code = _code(UISTOP.read_text())
    stop = _between(code, "async function stopNow() {", "\n  }\n")
    assert stop.index("if (pending) return;") < stop.index("pending = true;") < stop.index("postAnswer(")
    assert "yes.disabled = true; keep.disabled = true;" in stop
    assert stop.count("postAnswer(") == 1 and code.count("postAnswer(") == 1
    assert ("postAnswer('/ui/scan', new URLSearchParams({ action: 'stop', run: runId, site, token: token || '' }), STOP_WAIT_MS)") in stop
    assert "const STOP_WAIT_MS = 150000;" in code
    assert not re.search(r"\b(setTimeout|setInterval|for|while|do)\b", stop), "no timer or loop around the POST"
    assert "fetch" not in code and "postForm" not in code
    assert "import { getJSON, postAnswer } from '/static/ui/net.js';" in code


def test_every_answer_branch_fails_closed():
    code = _code(UISTOP.read_text())
    key = _between(code, "const answerKey = (r) => {", "\n  };")
    for line in ("if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';",
                 "if (r && r.status === 202 && j && j.status === 'done') return 'done';",
                 "if (r && r.status === 202 && j && j.status === 'cleaned') return 'cleaned';",
                 "if (r && r.status === 202 && j && j.status === 'nothing') return 'nothing';",
                 "if (r && r.status === 409 && j && j.error === 'stopping') return 'stopping';",
                 "if (r && r.status === 409 && j && j.error === 'not_started') return 'not-yet';",
                 "if (r && r.status === 409 && j && j.error === 'stale') return 'stale';"):
        assert line in key, line
    assert key.rstrip().endswith("return 'failed';") and key.count("return 'stopped'") == 1 and "'slow'" not in key
    assert "const HOLD = ['stopped', 'done', 'stale', 'cleaned', 'nothing', 'failed'];" in code
    stop = _between(code, "async function stopNow() {", "\n  }\n")
    assert "let r = false;" in stop and "} finally {" in stop
    assert stop.index("} finally {") < stop.index("const key = answerKey(r);") < stop.index("show(key);")


def test_finishing_report_comes_from_stop_phase():
    code = _code(UISTOP.read_text())
    assert code.count("'finishing'") == 2
    assert all("stop_phase === 'finishing_report' ? 'finishing' : 'stopping'" in l for l in code.splitlines() if "'finishing'" in l)


def test_confirm_survives_the_poll():
    code = _code(UISTOP.read_text())
    from_own = _between(code, "const fromOwn = (st) => {", "\n  };")
    assert "if (answered || confirming) return;" in from_own
    assert from_own.index("if (answered || confirming) return;") < from_own.index("show(")
    # NEXT 305b (pen on review c5438d27 N4): the one place fromOwn touches the confirm is this close, byte for byte: never while a
    # POST is out, only when the run itself is over (DECIDE-NIGHT-30N item 6: never on a stoppable blip); it hides the confirm, sends
    # nothing. NEXT 468: not while stop_ready offers this dead run's Stop (the run is over by definition; the Stop is the point).
    close = ("    const runOver = !ready && (!live() || Boolean(st && (st.here !== true || st.site !== site || st.run_id !== runId)));\n"
             "    if (confirming && !pending && runOver) {\n"
             "      const inside = confirm.contains(document.activeElement);\n"
             "      confirming = false; confirm.hidden = true;\n"
             "      if (inside) document.getElementById('main')?.focus({ preventScroll: true });\n"
             "    }\n")
    assert from_own.count(close) == 1
    assert "confirm" not in from_own.replace(close, "").replace("confirming", "")
    assert "confirming =" not in from_own.replace(close, "")      # review 51a422df A6: no other write of the flag from the poll
    assert "keep.addEventListener('click', () => { confirming = false; confirm.hidden = true; fromOwn(last); });" in code


def test_the_failed_stop_note_comes_from_the_state_route_and_survives_a_reload():
    code = _code(UISTOP.read_text())
    from_own = _between(code, "const fromOwn = (st) => {", "\n  };")
    assert "const text = st && typeof st.stop_note === 'string' && st.stop_note ? st.stop_note : '';" in from_own
    # item 31 b: a note that says "by hand" itself drops the lead and opens the sentence (display only)
    assert "note.querySelector('[data-stop-note-text]').textContent = self ? text.charAt(0).toUpperCase() + text.slice(1) : text;" in from_own
    assert "note.hidden = !text;" in from_own
    assert from_own.index("note.hidden") < from_own.index("if (answered || confirming) return;")
    poll = _between(code, "async function poll() {", "\n  }\n")
    assert poll.count("getJSON('/api/scan/state')") == 1
    # T07d: and while a stop is out; NEXT 468: and while the offered Stop stands (its state may clear it)
    assert "const ms = live() || pending || out || ready ? LIVE_POLL_MS : !note.hidden ? NOTE_POLL_MS : 0;" in poll
    assert "const LIVE_POLL_MS = 2000, NOTE_POLL_MS = 10000;" in code
    assert code.rstrip().endswith("}") and "\n  poll();\n" in code             # asked once at mount: a reload shows the note


def test_another_consoles_run_shows_the_manual_line():
    code = _code(UISTOP.read_text())
    assert "const outside = own === null && !pending && !answered && live() && !text && !slotStopping && !slotFailed;" in code   # T07d
    assert "other.hidden = !outside;" in code and "manual.hidden = !(outside && manualOpen);" in code     # opens on a click only
    assert "other.addEventListener('click', () => { manualOpen = !manualOpen; fromOwn(last); });" in code
    assert "const pidfile = `runs/${site}/${runId}/engine.pid`;" in code
    assert "box.querySelectorAll('[data-stop-pidfile]').forEach((el) => { el.textContent = pidfile; });" in code
    # NEXT 468 round 3 nit 3: another console's run may hold a junk engine.pid (a live-looking pid this console cannot
    # verify), so the manual how-to never names a kill: it names the console that started it, then a safe check/restart.
    manual = _between(code, "const LINES = `", "`;")
    manual = _between(manual, "data-stop-manual", "</div>")
    assert "kill -INT" not in manual and "data-stop-pidfile" not in manual
    assert "use the console that started it, or check the run's folder under <code>runs/</code> and restart this console" in manual


def test_the_failed_line_says_how_to_stop_it_by_hand():
    """Render, 26 Nov (kit --stop-fails): a stuck stop showed the fail-closed line with no way on; the run page's line had it."""
    code = _code(UISTOP.read_text())
    lines = _between(code, "const LINES = `", "`;")
    byhand = _between(lines, "data-stop-byhand", "</div>")
    assert " hidden" in byhand and "Stop it by hand: only if <code>ps -o args= -p</code> on the pid in <code data-stop-pidfile></code> shows <code>scanengine</code>, <code>kill -INT</code> that pid." in byhand
    assert "byhand.hidden = !(key === 'failed' && note.hidden);" in _between(code, "const show = (key) => {", "\n")


def test_the_frame_mounts_it_on_loopback_only():
    frame = FRAME.read_text()
    assert frame.count("import('/static/ui/analyst/scan/uistop.js')") == 1
    mount = _between(frame, "async function mountStop() {", "\n}\n")
    assert "if (LAN || !boot.site || !boot.run || !$('#scan-btn')) return;" in mount
    assert "live: () => feed.state.phase.live" in mount
    assert "stopBox?.update();" in _between(frame, "function afterLoad(first) {", "\n}\n")


def test_hidden_wins_over_the_button_display():
    """Render, 26 Nov: `.btn { display: inline-flex }` beat the hidden attribute, so "Stop scan" stayed beside "Scan stopped"."""
    css = (REPO / "app" / "static" / "ui" / "css" / "app.css").read_text()
    assert ".ui-stop [hidden] { display: none !important; }" in css


def test_next468_r1_a_refused_start_asks_the_top_bars_stop_to_read_again():
    """r1 MF3 (468-STOP-SHOWN-3D): a start the server refused may have armed the offer of a dead run's Stop (stop_ready),
    and the top bar's Stop, mounted on an idle state, polls no more: the frame's refusal hook (page.js afterCall's
    onRefused) asks it to read the state route again at once, besides ending this tab's call mark. The Scan page's own
    Stop on the refusal asks it again once its stop has answered (the bar then drops its button)."""
    frame = _code(FRAME.read_text())
    wire = frame[frame.index("scanMod.wireButton(scan, {"):]
    wire = wire[:wire.index("\n")]
    assert "callRefused: () => { endTabCall(); stopBox?.update(); }" in wire
    assert "stopAsked: () => { stopBox?.update(); }" in wire
