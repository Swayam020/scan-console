"""The run page's Stop (P2 Task 4, spec §7.3, pins S4, S6, S7, G1-G3, I-6, M-2, M-10, P5, P6), read as text.

run.html renders every stop line, hidden; app/static_analyst/scan/runstop.js (the loopback bundle: P3 pinned 9 keeps the
stop route out of app/static/) only picks the one to show from `status.own`, which app/static/app.js hands it on every
2 s poll. Static pins only: no browser here (the renders are the UI lead's, on the fakes).
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUN_HTML = REPO / "app" / "templates" / "run.html"
RUNSTOP = REPO / "app" / "static_analyst" / "scan" / "runstop.js"
APP_JS = REPO / "app" / "static" / "app.js"
NET = REPO / "app" / "static" / "ui" / "net.js"


def _code(text: str) -> str:
    """The JS without its // comments (the comments name the routes and words too)."""
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def _stop_block() -> str:
    return _between(RUN_HTML.read_text(), "<div class=\"head-actions run-stop\" data-stop", "    {% endif %}")


def test_run_html_has_no_stop_form_and_one_stop_block():
    html = RUN_HTML.read_text()
    assert 'action="/runs/{{ site }}/{{ run_id }}/stop"' not in html and "/stop\"" not in html
    assert html.count("data-stop ") == 1 and html.count("data-stop-confirm") == 1
    block = _stop_block()
    assert "{{ token_field() }}" in block
    # every line is pre-rendered and hidden; runstop.js only toggles them
    for key, words in (("button", "Stop scan"), ("not-yet", "Stop appears once the scan has started"),
                       ("stopping", "Stopping…"), ("finishing", "Stopping… finishing the report of what was found"),
                       ("stopped", "Scan stopped"), ("done", "Scan finished before the stop took effect"),
                       ("stale", "This scan is no longer running")):
        tag = re.search(r'<(?:p|button)\b[^>]*data-stop-line="' + key + r'"[^>]*>([^<]*)<', block)
        assert tag and tag.group(1).strip() == words and " hidden" in tag.group(0), key
    failed = _between(block, 'data-stop-line="failed"', "</p>")
    assert " hidden" in failed and "The scan did not confirm it stopped. Stop it by" in failed
    assert "<code>kill -INT</code> the pid in <code>runs/{{ site }}/{{ run_id }}/engine.pid</code>." in failed
    confirm = _between(block, "data-stop-confirm", "</div>")
    assert "hidden" in confirm.split(">")[0]
    assert "Stop this scan? The steps not finished will read 'not checked'." in confirm
    assert "data-stop-yes>Yes, stop it</button>" in confirm and "data-stop-keep>Keep scanning</button>" in confirm
    # the script only on a live loopback page (the bundle is never mounted on LAN)
    assert ('{% if live and not readonly %}\n{# the Stop\'s script: the loopback console\'s analyst bundle (never mounted on LAN) #}\n'
            '<script type="module" src="/static/ui/analyst/scan/runstop.js"></script>') in html


def test_stop_button_only_from_own_stoppable_not_stopping():
    code = _code(RUNSTOP.read_text())
    from_own = _between(code, "const fromOwn = (status) => {", "\n  };")
    assert from_own.count("show('button')") == 1
    assert "if (own.stoppable === true && own.stopping !== true) { show('button'); return; }" in from_own
    # the order: nothing for another console's run, then a failed stop, then stopping, then the button, else "not yet"
    order = ["if (!own) { show(null); return; }", "if (own.stop_failed === true) { show('failed'); return; }",
             "if (own.stopping === true) {", "if (own.stoppable === true", "show('not-yet');"]
    assert [from_own.index(o) for o in order] == sorted(from_own.index(o) for o in order)
    assert "const own = status && status.own ? status.own : null;" in from_own


def test_stop_needs_a_confirm_click():
    code = _code(RUNSTOP.read_text())
    assert len(re.findall(r"(?<![\w.])stopNow\(", code)) == 2          # its definition and the one call
    assert "yes.addEventListener('click', () => { stopNow(); });" in code
    assert "open.addEventListener('click', () => { confirming = true; show(null); confirm.hidden = false;" in code
    for handler in ("open.addEventListener", "keep.addEventListener", "run.addEventListener"):
        line = next(l for l in code.splitlines() if handler in l)
        assert "stopNow" not in line, handler


def test_one_post_per_click_never_resent():
    code = _code(RUNSTOP.read_text())
    stop = _between(code, "async function stopNow() {", "\n  }\n")
    assert stop.index("if (pending) return;") < stop.index("pending = true;") < stop.index("postAnswer(")
    assert "yes.disabled = true; keep.disabled = true;" in stop
    assert stop.count("postAnswer(") == 1 and code.count("postAnswer(") == 1
    assert ("postAnswer('/ui/scan', new URLSearchParams({ action: 'stop', run: runId, token: token ? token.value : '' }), "
            "STOP_WAIT_MS)") in stop
    assert "const STOP_WAIT_MS = 150000;" in code
    assert not re.search(r"\b(setTimeout|setInterval|for|while|do)\b", stop), "no timer or loop around the POST"
    assert "fetch" not in code and "postForm" not in code               # the one request, through net.js
    assert "import { postAnswer } from '/static/ui/net.js';" in code
    net = NET.read_text()
    helper = _between(net, "export const postAnswer", "\n")
    assert "withTimeout(ms," in helper and "fetch(url, { method: 'POST', body, signal })" in helper
    assert "e.name === 'AbortError' ? 'slow' : false" in helper and "r.json().catch(() => null)" in helper
    # app.js (served on LAN too) never names the stop route; it only hands the poll's answer over
    app = APP_JS.read_text()
    assert "/ui/scan" not in app and "/api/scan" not in app


def test_confirm_survives_the_poll():
    code = _code(RUNSTOP.read_text())
    from_own = _between(code, "const fromOwn = (status) => {", "\n  };")
    assert "if (answered || confirming) return;" in from_own
    assert from_own.index("if (answered || confirming) return;") < from_own.index("show(")
    assert "confirm" not in from_own.replace("confirming", "")       # the poll never touches the confirm element
    assert "keep.addEventListener('click', () => { confirming = false; confirm.hidden = true; fromOwn(run.runStatus); });" in code
    assert "innerHTML" not in code and "textContent" not in code    # no markup written: the lines are toggled only
    # the poll keeps running during the stop and reloads once the run is over (app.js, as before P2)
    app = APP_JS.read_text()
    assert 'run.dispatchEvent(new CustomEvent("run-status", { detail: status }));' in app
    assert app.index("run-status") < app.index("location.reload(); return;")
    assert "run.addEventListener('run-status', (e) => fromOwn(e.detail));" in code
    assert "if (run.runStatus) fromOwn(run.runStatus);" in code     # a poll that answered before the module loaded


def test_every_answer_branch():
    code = _code(RUNSTOP.read_text())
    key = _between(code, "const answerKey = (r) => {", "\n  };")
    for line in ("if (r && r.status === 202 && j && j.status === 'stopped') return 'stopped';",
                 "if (r && r.status === 202 && j && j.status === 'done') return 'done';",
                 "if (r && r.status === 409 && j && j.error === 'stopping') return 'stopping';",
                 "if (r && r.status === 409 && j && j.error === 'not_started') return 'not-yet';",
                 "if (r && r.status === 409 && j && j.error === 'stale') return 'stale';"):
        assert line in key, line
    assert key.rstrip().endswith("return 'failed';")                 # every other answer, 'slow' and no answer
    assert key.count("return 'stopped'") == 1 and "'slow'" not in key
    assert "const HOLD = ['stopped', 'done', 'stale', 'failed'];" in code
    stop = _between(code, "async function stopNow() {", "\n  }\n")
    assert "let r = false;" in stop and "} finally {" in stop      # a throw on the way is no answer: the fail-closed line
    assert stop.index("} finally {") < stop.index("const key = answerKey(r);") < stop.index("show(key);")


def test_finishing_report_comes_from_stop_phase():
    code = _code(RUNSTOP.read_text())
    assert code.count("'finishing'") == 2
    assert all("own.stop_phase === 'finishing_report' ? 'finishing' : 'stopping'" in l
               for l in code.splitlines() if "'finishing'" in l)


def test_stop_failed_and_outside_show_the_manual_line():
    """M-2, I-8, pen rule 4 (26 Nov): stop_failed shows the fail-closed line, never the button; a live run with `own`
    null shows the manual line, but never while this page's own stop is pending or answered."""
    html = RUN_HTML.read_text()
    manual = _between(html, "data-stop-manual", "</p>")
    assert " hidden" in manual
    assert "To stop it: use the console that started it, or\n          <code>kill -INT</code> the pid in <code>runs/{{ site }}/{{ run_id }}/engine.pid</code>" in manual
    code = _code(RUNSTOP.read_text())
    assert ("if (manual) manual.hidden = !(own === null && !pending && !answered && status && LIVE.includes(status.state));"
            in code)
    assert "const LIVE = ['running', 'starting'];" in code
    from_own = _between(code, "const fromOwn = (status) => {", "\n  };")
    assert from_own.index("manual.hidden") < from_own.index("if (answered || confirming) return;")
    assert from_own.index("if (own.stop_failed === true) { show('failed'); return; }") < from_own.index("show('button')")


def test_progress_words_on_the_running_row():
    app = APP_JS.read_text()
    text = _between(app, "const progressText = (p) => {", "\n  };")
    assert 'if (p.step_over === true) return "this step is taking longer than estimated";' in text
    assert ("if (p.step_pct !== null && p.step_pct !== undefined) return p.step_pct === 0 ? \"this step has just started\" : "
            "`this step about ${p.step_pct}% (estimate)`;") in text   # one spelling, never "about 0 %" (demo walk B10)
    assert text.index("step_over") < text.index("step_pct")          # over its estimate: no figure
    loop = _between(app, "let estimated = false;", "const all = Object.values(stages);")
    assert 'const mine = Boolean(shown) && shown.state === "running" && !estimated;' in loop   # NEXT 205: as patched (seen())
    assert 'est.textContent = mine ? progressText(status.progress) : "";' in loop
    html = RUN_HTML.read_text()
    assert '{%- if live %} <small class="step-est quiet"></small>{% endif %}' in html


def test_the_stop_holds_the_page_while_its_post_is_out_or_failed():
    """P2 final I-1(a): a forced stop marks run.json stopped before the stop answers; the poll must not reload the page
    (which would abort the POST and lose the line) while the POST is out, or while the fail-closed line holds."""
    code = _code(RUNSTOP.read_text())
    assert "const hold = (on) => { if (on) run.dataset.stopHold = '1'; else delete run.dataset.stopHold; };" in code
    stop = _between(code, "async function stopNow() {", "\n  }\n")
    assert stop.index("pending = true;") < stop.index("hold(true);") < stop.index("postAnswer(")
    assert stop.index("const key = answerKey(r);") < stop.index("hold(key === 'failed');") < stop.index("show(key);")
    assert code.count("hold(") == 2                              # the POST and the answer: nothing else lifts or sets it
    app = APP_JS.read_text()
    assert 'const held = run.dataset.stopHold === "1";' in app
    assert "if ((outOfDate || !LIVE.includes(status.state)) && !held) { location.reload(); return; }" in app
    assert app.count("location.reload()") == 2                   # this one, and the analyst poll's


def test_the_run_page_says_a_failed_stop_first():
    html = RUN_HTML.read_text()
    assert html.index("{% if stop_failed %}") < html.index('<div class="page-head">')
    line = _between(html, 'id="stop-failed"', "</p>")
    assert "The scan did not confirm it stopped. Stop it by hand:" in line
    assert "{{ stop_failed.note }}" in line and "|safe" not in line
    assert "{% if live and not readonly %}\n    {# P2 §7.3: one stop block" in html
    assert "{% if live and not readonly %}\n        {# A running run this console did not start" in html
