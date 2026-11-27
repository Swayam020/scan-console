"""B1 Reports (design 3, frames design-round5-pages/03-reports, -stopped, -empty, -running; paper), read as text: Report, PDF
and CSV are real links (CSV loopback only, and only for a run that checked known vulnerabilities); Make report is unchanged;
running, stopped and not-checked words from the frames; the preview writes only what the page's data has (grey bars for the
rest); "Not set up yet" panels, never "Soon"; every figure through model.totals."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
RP = UI / "pages" / "reports.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def _fn(text, head, end):
    return text[text.index(head):text.index(end, text.index(head))]


def test_report_pdf_and_csv_are_real_links_and_csv_is_loopback_only():
    rp = _code(RP.read_text())
    act = _fn(rp, "const actions = (live, ran, state) => {", "\n  };")
    assert "have.html ? `<a class=\"btn rp-btn solid\" href=\"${base}/report\" target=\"_blank\" rel=\"noopener\">Report</a>${pdf}`" in act
    assert "have.pdf ? `<a class=\"btn rp-btn\" href=\"${base}/report.pdf\" target=\"_blank\" rel=\"noopener\">PDF</a>`" in act
    assert "const csv = !ctx.lan && ran ? `<a class=\"btn rp-btn\" href=\"${base}/cves.csv\" download>CSV</a>` : '';" in act
    assert "<a class=\"btn rp-btn\" href=\"#/history\">Compare in History</a>" in act
    # the route the CSV link names exists, and the LAN view does not serve it (so the link is never offered there)
    assert '@router.get("/runs/{site}/{run_id}/cves.csv")' in (REPO / "app" / "web_runs.py").read_text()
    sec = (REPO / "app" / "security.py").read_text()
    lan = sec[sec.index("LAN_ROUTE_PATTERNS: tuple"):sec.index("LAN_ROUTES =")]
    assert "report\\.pdf" in lan and "cves" not in lan


def test_a_running_scan_has_no_report_button_to_press():
    act = _fn(_code(RP.read_text()), "const actions = (live, ran, state) => {", "\n  };")
    lines = [x.strip() for x in act.split("\n")[1:3]]
    assert lines[0].startswith("if (state === HELD) return")               # B1 failed stop first: a held run makes no report either
    first = lines[1]
    assert first.startswith("if (live) return '<span class=\"btn rp-btn\" aria-disabled=\"true\">Report</span>")
    assert "The report is written as the scan runs and is ready when it finishes." in first and "<a " not in first


def test_make_report_is_kept_loopback_only():
    rp = _code(RP.read_text())
    assert "const mk = ctx.lan || have.html === null ? '' : `<button class=\"btn rp-btn solid\" data-make-report${making ? ' disabled' : ''}>Make report</button>`;" in rp
    assert rp.count("postForm(") == 1 and "new URLSearchParams({ token: ctx.token })" in rp


def test_the_other_scans_are_read_from_their_own_feeds():
    rp = _code(RP.read_text())
    assert rp.count("getJSON(") == 1
    assert "snaps.set(run.id, { t: model.totals(f.state), ran: matchingRan(f.state), report: snap?.run?.report || {} });" in rp
    lst = _fn(rp, "function list() {", "\n  }\n")
    assert "s.report.html ? `<a href=\"${rb}/report\"" in lst and "'<span class=\"rp-quiet\">No report yet</span>'" in lst
    assert "s && s.ran ? num(s.t.matches) : '—'" in lst                                # not checked is a dash, never 0
    assert "'<span class=\"rp-why\"> · not all checked</span>'" in lst


def test_states_words_from_the_frames():
    rp = _code(RP.read_text())
    for words in ("The report is <span class=\"hl\">written as the scan runs</span>.",
                  "It is ready when the scan finishes. The figures below say “so far” until then.",
                  "<span class=\"hl\">known vulnerabilities were not checked</span>.",
                  "The steps not finished read “not checked”, never zero.",
                  "report is <span class=\"hl\">ready to open</span> and download.",
                  "Not checked yet: devices are checked for known vulnerabilities later in this scan.",
                  "Nothing to confirm: the known-vulnerability check did not run.", "Nothing to confirm yet.",
                  "The report of what was found before the stop.", "Checked so far", "Not checked yet",
                  "What this report checked, and what it did not", "Scans of this site"):
        assert words in rp, words
    assert "kv(sf ? 'Stop' : CUT.includes(state) ? 'Ended' : 'Finished'," in rp   # B1: a held run says "Stop", never Ended/Finished
    assert "live && lan.kev == null ? '<span class=\"muted\">Not checked yet</span>'" in rp
    assert "grade" not in rp.lower() and "score" not in rp.lower().replace("no score", "")


def test_the_preview_writes_only_what_the_page_has():
    rp = _code(RP.read_text())
    pv = _fn(rp, "function preview(live, lan, state) {", "\n  }\n")
    assert "mv('Authorisation', gb(120))" in pv and "mv('Report generated', gb(110))" in pv
    assert "${gb(96)} · site ${esc(ctx.site)}" in pv                                     # the report's own organisation name is not in the feed
    assert "[gb(34), 'High and critical findings'], [gb(34), 'Findings, all severities']" in pv
    assert '"title": "Internal Network Scan"' in (REPO / "scanengine" / "report.py").read_text()   # the engine's fixed title


def test_features_not_set_up_say_so_never_soon():
    rp = _code(RP.read_text())
    assert "Soon" not in rp and "data-soon" not in rp and "Download all" not in rp
    assert rp.count("<span class=\"rp-chip\">Not set up yet</span>") == 2
    assert "No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here." in rp
    assert "Next: needs repeating scans (Monitoring) and a mail account." in rp and "Next: a pack for the framework you follow." in rp
    sched = _fn(rp, "const sched = `", "</section>`;")
    assert "<button" not in sched and "<input" not in sched and "${" not in sched     # no form, no control, no number


def test_a_run_that_ended_part_way_says_so_in_its_head():
    # review B1-hr SHOULD 2: stopped / interrupted / failed / partial runs that did check vulnerabilities name it in the h1
    rp = _code(RP.read_text())
    hd = _fn(rp, "function headline(state, live, ran, run) {", "\n  }\n")
    assert "const cut = CUT.includes(state) ? `This scan ${CUT_HEAD[state]}; ` : state === 'partial' ? 'This scan partly finished; ' : '';" in hd
    assert hd.index("const cut =") < hd.index("if (have.html === false) return [`The ${day}")
    assert "if (cut && have.html) return [`${cut}its report is <span class=\"hl\">ready to open</span> and download.`, sub];" in hd
    assert "if (cut) return [`${cut}this is its report.`, sub];" in hd


def test_a_report_not_looked_at_yet_is_not_called_missing():
    lst = _fn(_code(RP.read_text()), "function list() {", "\n  }\n")
    assert "const rep = !s || s.report.html === null ? '' :" in lst                      # null: not probed yet (NIT 1)


SEL = """[...document.querySelectorAll('.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]')].some((l) => !l.hidden)"""


def test_b1_a_failed_stop_is_never_read_as_stopped_ended_or_finished():
    # pen 17:58 sweep (kit RC): under a failed stop Reports said "stopped part way", "Ended", a "Stopped" row and the feed's
    # "stopped before it finished" note; the run on screen is 'held' by the frame's own test (ctx.stopFailed, else frame.js's)
    p = _code(RP.read_text())
    assert f"const stopFailed = () => (typeof ctx.stopFailed === 'function' ? ctx.stopFailed() : {SEL});" in p
    assert SEL in (UI / "frame.js").read_text()
    assert "sf = stopFailed(), state = sf ? HELD : s.run.state, ended = !live && !sf && state !== 'idle';" in p
    head = _fn(p, "function headline(", "const actions")
    assert head.index("if (state === HELD)") < head.index("if (live)")
    assert "The stop of this scan is <span class=\"hl\">not confirmed</span>: it may still be running." in head
    assert "const result = sf ? '<span class=\"rp-state warn\">Stop not confirmed</span>' : live ?" in p
    assert "kv(sf ? 'Stop' : CUT.includes(state) ? 'Ended' : 'Finished', sf ? '<span class=\"muted\">Not confirmed: it may still be running</span>'" in p
    assert "!(sf && n.kind === 'stopped')" in p
    assert "live || state === HELD || !s.run.finished ? gb(130)" in p
    assert "state = cur ? (stopFailed() ? HELD : feed.state.run.state) : r.state" in p and "state === HELD ? '<b class=\"rp-end\">Stop not confirmed</b>'" in p


def test_b1_no_report_is_made_while_a_stop_is_not_confirmed():
    p = _code(RP.read_text())
    acts = _fn(p, "const actions = (live, ran, state) => {", "const gb =")
    first = acts[:acts.index("if (live)")]
    assert "if (state === HELD)" in first and "data-make-report" not in first and "cves.csv" not in first
    assert "Make report waits until the stop is confirmed: the scan may still be running." in first
    assert "new MutationObserver(() => { last = ''; dirty = true; })" in p and "obs?.disconnect();" in p
