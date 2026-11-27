"""P2b History (UI-TABS-26N, UI-PICKS-26N option A), read as text: every figure through model.totals; a scan that did not
check draws no bar and is not compared on vulnerabilities; "fixed" only for a device seen again; finished scans only."""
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
    assert "fixed = goneRows.filter((k) => devB.has(devOf(k))).length" in cmp      # a device not seen again is not "fixed"
    assert "not counted as fixed" in cmp
    assert "a.state.headline" in cmp and "b.state.headline" in cmp                 # confirmed and likely only (the one split)


def test_the_logo_link_keeps_its_colour_everywhere():
    css = (UI / "css" / "app.css").read_text()
    assert ".brand { display: flex; align-items: center; gap: var(--s3); padding: var(--s1) var(--s2) var(--s5); color: inherit; text-decoration: none; }" in css
