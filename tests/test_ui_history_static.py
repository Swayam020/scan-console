"""P2b History (UI-TABS-26N, UI-PICKS-26N option A; B1 design 3, frame 02-history), read as text: every figure through
model.totals; a scan that did not check draws a dash and is not compared on vulnerabilities; "no longer found" only for a
device the later scan saw again and checked in full, never "fixed" (pen-notes 10:44); finished scans only."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
HIST = UI / "pages" / "history.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_history_is_a_tab():
    frame = _code((UI / "frame.js").read_text())
    nav = frame[frame.index("const NAV = ["):frame.index("let route = ")]
    results = nav[nav.index("{ group: 'results'"):nav.index("{ group: 'fix'")]                 # T06: Results > History, after Changes
    assert results.index("tab('changes', 'Changes')") < results.index("tab('history', 'History')")
    assert "const PAGE_MODS = ['home', 'history'," in frame
    assert "  history: ['History', 'clock', 'No scans yet'," in (UI / "empty.js").read_text()


def test_history_figures_are_the_feeds_own():
    h = _code(HIST.read_text())
    assert h.count("getJSON(") == 1
    assert "snaps.set(run.id, { state: f.state, t: ctx.model.totals(f.state) });" in h
    assert "const checked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;" in h
    assert "const done = runs.filter((r) => FINISHED.includes(r.state));" in h
    chart = h[h.index("function chart() {"):h.index("function table() {")]
    assert "!by ? '<div class=\"hi-bar nc\" title=\"Not checked in this scan\"></div>'" in chart
    assert "PARTIAL.includes(r.state) ? 'part' : ''" in chart


def test_compare_is_honest():
    h = _code(HIST.read_text())
    cmp = h[h.index("function compare() {"):h.index("function render() {")]
    assert "if (!checked(a) || !checked(b)) return" in cmp and "Known vulnerabilities are not compared" in cmp
    assert "const seenFull = (d) => full(b) && devB.has(d) && !b.state.devices.get(d)?.fragile;" in cmp
    assert "noLonger = goneRows.filter((k) => seenFull(devOf(k))).length" in cmp   # a device not seen again in full is said apart
    assert "const full = (r) => checked(r) && r.state.coverage?.vulns?.word === 'checked';" in h
    assert not re.search(r"\bfixed\b", cmp, re.I)                               # never "fixed": a scan cannot see a fix
    assert "big(noLonger, `no longer found${pc}`, both)" in cmp and "not counted" in cmp and "none in these two scans" in cmp
    assert "a.state.headline" in cmp and "b.state.headline" in cmp                 # confirmed and likely only (the one split)


def test_the_logo_link_keeps_its_colour_everywhere():
    css = (UI / "css" / "app.css").read_text()
    assert ".brand { display: flex; align-items: center; gap: var(--s3); padding: var(--s1) var(--s2) var(--s5); color: inherit; text-decoration: none; }" in css


# -- B1 (design 3, frames 02-history, -empty, -running) ---------------------------------------------------------------------
def test_b1_the_head_states_the_finding_from_the_feeds_only():
    h = _code(HIST.read_text())
    head = h[h.index("function headline() {"):h.index("function chart() {")]
    assert "if (!done.length) return 'No finished scan of this network yet.';" in head
    assert "'Known vulnerabilities were not checked in these scans.'" in head          # never "0 matches" when none checked
    assert "const ck = done.filter((r) => checked(got(r.id)));" in head               # only scans that checked are compared
    assert "<span class=\"hl\">${fmt(d)} fewer</span>" in head and "<span class=\"hl\">${fmt(-d)} more</span>" in head
    assert "grade" not in h.lower() and "score" not in h.lower()


def test_b1_the_list_says_how_each_scan_ended_and_took():
    h = _code(HIST.read_text())
    assert "<th class=\"num\">Took</th>" in h and "tookOf(r.started, s.state.run?.finished)" in h
    assert "const CUT = ['stopped', 'interrupted'];" in h
    assert "<span class=\"hi-why\">· after step ${fmt(k)}</span>" in h
    assert "${ok ? cell(s.t.matches) : dash}${ok ? cell(s.t.kev) : dash}" in h        # not checked is a dash, never 0
    assert "function tally()" in h and "if (!runs.length) return 'none yet';" in h


def test_b1_states_words_from_the_frames():
    h = _code(HIST.read_text())
    for words in ("A scan is running now. It joins the chart and the compare when it finishes.",
                  "Every scan of this network is listed here, with a chart across them and a compare of any two.",
                  "Tick two finished scans in the list to compare them.",
                  "A compare needs two finished scans of this network; the first one becomes the start of this page.",
                  "Known vulnerabilities are not compared when one of the two scans did not check for them",
                  "Hatched: not every step of the scan finished. A dash: it did not check for known vulnerabilities."):
        assert words in h, words
    assert "const none = ctx.lan ? '<p class=\"steel hi-none\">No scan of this network yet.</p>'" in h   # no Scan link on LAN


def test_b1_history_css_is_paper_tokens_only():
    css = (UI / "pages" / "history.css").read_text()
    assert ".pg-history" in css and not re.search(r"#[0-9a-fA-F]{3,8}\b", css)       # surface token names only


def test_b1_a_partly_checked_scan_is_never_read_as_an_improvement():
    # pen MUST 16:52: either end only partly checked -> no "fewer"/"more", no highlight, each partial end said "(partly checked)"
    h = _code(HIST.read_text())
    head = h[h.index("function headline() {"):h.index("function chart() {")]
    guard = "if (pc(now) || pc(then)) return `${open}${pc(now)}, against ${fmt(m)} on ${on}${pc(then)}.`;"
    assert "const pc = (r) => (full(got(r.id)) ? '' : ' (partly checked)');" in head and guard in head
    assert head.index(guard) < head.index("fewer</span>") and "hl" not in guard and "fewer" not in guard
    cmp = h[h.index("function compare() {"):h.index("function render() {")]
    assert "const both = full(a) && full(b), pc = both ? '' : ' (partly checked)';" in cmp
    assert "big(fresh, `new ${ctx.model.pl(fresh, 'match', 'matches')}${pc}`)" in cmp and "big(open, `still open${pc}`)" in cmp
    assert cmp.count("big(") == 5                                                     # 2 device + 3 match tiles; only noLonger may light
    assert "${hl && n > 0 ? `<span class=\"hl\">" in cmp                            # never a highlighted 0


def test_b1_the_run_on_screen_takes_its_state_from_its_own_feed():
    # rehearsal 27 Nov: a scan stopped in this load read "Running" and "No finished scan" (the frame's site list is from boot)
    h = _code(HIST.read_text())
    assert "const fed = feed.state?.run, fedEnded = fed && fed.state && !feed.state.phase?.live && !stopFailed;" in h
    assert "fedEnded && r.id === ctx.runId && r.state !== fed.state ? { ...r, state: fed.state, finished: fed.finished || r.finished } : r" in h
    assert h.index("const runs = ") < h.index("const done = runs.filter((r) => FINISHED.includes(r.state));")


def test_b1_a_failed_stop_never_reads_as_stopped():
    # pen 17:3x: after a failed stop the feed can read "stopped" while the tool lives on; History keeps the list's own state then,
    # by the top bar's own test (frame.js stopFailed), so the two never disagree
    h = _code(HIST.read_text())
    sel = """[...document.querySelectorAll('.ui-stop [data-stop-line="failed"], .ui-stop [data-stop-note]')].some((l) => !l.hidden)"""
    assert f"const stopFailed = {sel};" in h and sel in (UI / "frame.js").read_text()
    assert h.index("const stopFailed =") < h.index("fedEnded = ") < h.index("const runs = ")
