"""P2b Home (Swayam 26 Nov: a home dashboard that opens first, apart from the scan's signal flow; UI-PICKS-26N option A),
read as text. Its figures are the feeds' own: totals, coverage and run stamps; not checked is said; no next scan is
invented; the console opens on it and the logo goes to it; the jump after a confirm still goes to the run's dashboard."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
HOME = UI / "pages" / "home.js"
FRAME = UI / "frame.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_the_console_opens_on_home_and_the_logo_goes_there():
    frame = _code(FRAME.read_text())
    assert "route = (location.hash.replace(/^#\\/?/, '') || 'home').split('/')[0];" in frame
    # T06: Overview (the home link, no menu) leads the band, before the 7 group menus
    assert "$('#nav').innerHTML = `<a class=\"nv-ov\" href=\"#/home\"${cur === 'home' ? ' aria-current=\"page\"' : ''}>Overview</a>${NAV.map(" in frame
    assert "const PAGE_MODS = ['home'," in frame
    assert '<a class="brand" href="#/home" aria-label="SecureWatch Scan: Overview">' in (REPO / "app/templates/ui.html").read_text()
    page = (REPO / "app/static_analyst/scan/page.js").read_text()
    assert "'#/dashboard');" in page                                   # the jump after a confirm is still the run's signal flow


def test_home_figures_are_the_feeds_own():
    home = _code(HOME.read_text())
    assert home.count("getJSON(") == 2 and "getJSON('/api/sites')" in home   # SAFETY demo walk A5: the list, read again
    assert "getJSON(`/api/runs/${encodeURIComponent(site)}/${encodeURIComponent(run.id)}/feed`)" in home
    assert "const matchesChecked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;" in home
    assert "snaps.set(k, { state: f.state, t: ctx.model.totals(f.state)," in home         # the one count, through model.totals
    card = home[home.index("function card(s) {"):home.index("function liveStrip() {")]
    for key in ("t.devices", "t.matches", "t.kev", "t.notConfirmed", "by[l]"):
        assert key in card, key
    assert "not checked in this scan" in card and "'<b class=\"hm-nc\">—</b>'" in card    # unchecked: a dash, never 0
    worst = home[home.index("const markLevel = (snap) => {"):home.index("function spark(")]
    # pen (sweep 2 #30): the worst level is each device's model.deviceMark (findings and matches, as Live's card), not by_severity
    assert "ctx.model.deviceMark(v).level" in worst and "return LEVELS.find((l) => lv.has(l)) || (lv.has('unknown') ? 'unknown' : null);" in worst and "Not checked" in worst
    assert "byLevel" not in worst and "if (!(d instanceof Map)) return undefined;" in worst
    assert "At least ${ctx.ui.sevMark(w, LEVEL_WORD[w])} <span class=\"muted\">· matches not checked</span>" in worst   # SHOULD-2
    # review 1c5c2763 SHOULD-1: the clean "None found" bar only when no device has a level; else a plain "No vulnerability matches"
    assert ": markLevel(snap) === null ? (noneChecked(snap) ? `<span class=\"hm-bar nc\" title=\"${esc(NONE_CHECKED)}\"></span>` : '<span class=\"hm-bar clean\" title=\"None found\"><i></i></span>')" in card   # aeda9b13 NIT 1
    assert "'<span class=\"hm-bar nm\" title=\"No vulnerability matches\"></span>'" in card
    # review 0c1074d8 SHOULD-1: matches with no score only (none at a level): the empty bar says so, never "No vulnerability matches"
    assert ": Number(by.unknown) > 0 || markLevel(snap) === 'unknown' ? '<span class=\"hm-bar nm\" title=\"Matches with no score\"></span>'" in card


def test_no_next_scan_is_invented_and_the_trend_uses_finished_scans_only():
    home = _code(HOME.read_text())
    assert "Not scheduled: scheduled scans are not set up yet" in home
    spark = home[home.index("function spark(site, runs) {"):home.index("function card(s) {")]
    assert ".filter((s) => s && matchesChecked(s) && !noneChecked(s))" in spark          # a scan that did not check adds no point
    assert "const finished = (s) => (s.runs || []).filter((r) => FINISHED.includes(r.state));" in home


def test_the_live_strip_links_to_the_runs_live_dashboard():
    home = _code(HOME.read_text())
    assert "const runHref = (site, id) => `?site=${encodeURIComponent(site)}&run=${encodeURIComponent(id)}#/dashboard`;" in home
    strip = home[home.index("function liveStrip() {"):home.index("function attention() {")]
    assert "Watch it live</a>" in strip and "feed.state.progressKnown !== false" in strip   # no gate on LAN (no share)


def test_lan_home_has_no_scan_button():
    home = _code(HOME.read_text())
    assert "${ctx.lan || actionsOff(ctx) ? '' : '<button class=\"btn primary es-go\" type=\"button\" data-scan-now>Scan this network</button>'}" in home   # T08b r2: nor while a Stop is out


def test_home_never_counts_not_confirmed_as_more_matches():
    """item 4 #1 (28 Nov, real office run): not_confirmed is a subset of the matches (report_vulns counts the banner rows
    of the head), so Home never says "N more not confirmed"; "listed apart" belongs to the possible tier only."""
    home = _code(HOME.read_text())
    assert "more not confirmed" not in home
    assert home.count("listed apart") == 1
    # VULN-ACCURACY-29N (critical-reviewer R8, 3c2c6260): the possible tier holds five reasons, so Home names the split
    assert "more ${pl(t.possible, 'is', 'are')} possible, listed apart and not counted${t.possibleWhy ? `: ${t.possibleWhy}` : ''}." in home
    assert "most likely patched" not in home
    nc = home[home.index("const ncOf = (t) => {"):home.index("function lede() {")]
    assert "if (n >= m) return" in nc and "of them ${pl(n, 'is', 'are')} not confirmed" in nc
    assert "'of these matches: from the version a service shows'" in home
    assert "(t.notConfirmed >= t.matches ? ' · none confirmed' : ` · ${fmt(t.notConfirmed)} of the ${fmt(t.matches)} not confirmed`)" in home
    assert "if (n >= m) return ' Matched from the version a service shows.';" in nc   # ui-1 walk 29 Nov: the head says none confirmed yet
    assert "${allNc(t) ? (t.matches === 1 ? ', not confirmed yet' : ', none confirmed yet') : ''}" in home


def test_visible_product_name_is_securewatch_scan_ui_only():
    """Swayam 29 Nov: "just for now rename it to securewatch scan ... just for ui sake": the header brand, the tab titles,
    the LAN login page and the older pages read SecureWatch Scan; the package, CLI and repo keep their names."""
    ui = (REPO / "app/templates/ui.html").read_text()
    assert "<title>SecureWatch Scan</title>" in ui and "<b>SecureWatch Scan</b>" in ui
    frame = (REPO / "app/static/ui/frame.js").read_text()
    assert "const PRODUCT = 'SecureWatch Scan';" in frame and "Scan Console" not in frame
    assert "SecureWatch Scan" in (REPO / "app/security.py").read_text()
    for t in (REPO / "app/templates").glob("*.html"):
        assert "Scan console" not in t.read_text() and "Scan Console" not in t.read_text(), t.name


def test_drawer_ports_table_keeps_port_and_service_on_one_line():
    """Swayam 29 Nov (real scan, 2-drawer-ports-wrap): the drawer's ports table wrapped "22" to "2/2" and "http" to "htt/p" next
    to a long product; port + service never wrap and take only their width, the product wraps."""
    frame = (REPO / "app/static/ui/frame.js").read_text()
    assert '<table class="t dw-ports"><tbody>' in frame
    css = (REPO / "app/static/ui/css/app.css").read_text()
    assert ".dw-ports td:nth-child(-n+2) { white-space: nowrap; width: 1%; }" in css
    assert ".dw-ports td:nth-child(3) { overflow-wrap: anywhere; }" in css
