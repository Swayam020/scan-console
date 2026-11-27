"""T06 SAFETY (27 Nov): the suite nav (b3 nav-1..4, card.md "Suite nav"; the pen's 11:27 tab list; Swayam's pick for the LAN view).
Static pins: the LAN gates (no Scan this network, no Stop, no Platform group), every planned tab opens the one shared planned page
with card.md's words, every page has its surface, counts only through model.totals, and the band keeps the Scan button's gate."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app/static/ui"
FRAME = UI / "frame.js"
PLANNED = UI / "pages/planned.js"
SHELL = REPO / "app/templates/ui.html"


def _code(js: str) -> str:
    return re.sub(r"(^|\s)//[^\n]*", r"\1", js)


def _nav(frame: str) -> str:
    return frame[frame.index("const NAV = ["):frame.index("let route = ")]


def test_overview_and_seven_groups_in_the_approved_order():
    nav = _nav(_code(FRAME.read_text()))
    groups = re.findall(r"\{ group: '(\w+)', label: '(\w+)'", nav)
    assert groups == [("scan", "Scan"), ("results", "Results"), ("fix", "Fix"), ("prove", "Prove"), ("monitor", "Monitor"),
                      ("report", "Report"), ("platform", "Platform")]
    assert "More" not in nav                                            # nothing behind "More"


def test_the_lan_view_has_no_scan_no_stop_and_no_platform_group():
    frame = _code(FRAME.read_text())
    nav = _nav(frame)
    assert "...(LAN ? [] : [tab('scan', 'Scan this network')])" in nav and nav.count("tab('scan'") == 1
    assert "...(LAN ? [] : [{ group: 'platform', label: 'Platform', tabs: [tab('settings', 'Settings'), tab('scope', 'Scope & fragile devices'), tab('analyst'," in nav
    # the routes behind them are closed on LAN too, the Platform group's planned pages included
    assert "|| (LAN && route === 'settings')" in frame and "(LAN && route === 'scan')" in frame and "(LAN && route === 'analyst')" in frame
    assert "|| (LAN && route === 'planned' && PLANNED[location.hash.replace(/^#\\/?/, '').split('/')[1]]?.group === 'platform')) route = 'dashboard';" in frame
    assert "if (LAN || !boot.site || !boot.run || !$('#scan-btn')) return;" in frame          # Stop: loopback only, unchanged
    shell = SHELL.read_text()
    assert '{% if not readonly %}<button class="btn primary" id="scan-btn">' in shell
    assert '{% else %}<span class="cv">Client view<i>read only</i></span>{% endif %}' in shell


def test_every_planned_tab_opens_the_shared_page_with_cards_words():
    frame, planned = _code(FRAME.read_text()), PLANNED.read_text()
    keys = re.findall(r"planned\('([\w-]+)'\)", _nav(frame))
    assert len(keys) == 18 and len(set(keys)) == 18          # Scan 4, Results 1, Fix 2, Prove 3, Monitor 3, Report 1, Platform 4
    for k in keys:
        assert re.search(rf"^  '?{re.escape(k)}'?: \{{ name: ", planned, re.M), k
    assert "href: `#/planned/${key}`" in frame
    # the compliance line, word for word (test_ui_words_static pins the same sentence on Reports)
    assert "Not set up yet. A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim." in planned
    assert "never prompts or keys" in planned and "no password guessing" in planned
    assert "<button" not in planned and "data-soon" not in planned and "fetch(" not in planned and "getJSON" not in planned   # no control, no request
    assert "Dashed lines hold the places; nothing on this page is a result." in planned


def test_planned_page_opens_without_a_scan_and_the_typed_old_routes_keep_working():
    frame = _code(FRAME.read_text())
    r = frame[frame.index("async function render() {"):]
    assert r.index("if (route === 'planned') {") < r.index("if (!boot.snapshot && noRun() && !boot.problem)")
    assert "'patching', 'monitoring'" in frame                                 # #/patching and #/monitoring still draw when typed
    assert "if (route === 'scope' && !PAGES.scope) route = 'settings';" in frame   # Scope shows Settings until ui-2's page lands


def test_every_page_has_its_surface():
    frame = FRAME.read_text()
    sur = frame[frame.index("const SURFACE = {"):frame.index("};", frame.index("const SURFACE = {"))]
    want = {"home": "paper", "fix": "paper", "reports": "paper", "history": "paper", "changes": "paper", "dashboard": "night", "map": "night",
            "internet": "night", "devices": "carbon", "vulns": "carbon", "services": "carbon", "settings": "carbon", "scope": "carbon",
            "analyst": "carbon", "planned": "carbon", "scan": "carbon"}
    for k, v in want.items():
        assert f"{k}: '{v}'" in sur, k
    assert '<body data-surface="carbon">' in SHELL.read_text()                # NIT-2: a surface before frame.js paints one


def test_counts_only_through_totals_and_never_for_an_area_not_checked():
    frame = _code(FRAME.read_text())
    c = frame[frame.index("const countOf = (t) => {"):frame.index("};", frame.index("const countOf = (t) => {"))]
    assert "const tt = totals(feed.state);" in c
    assert "t.count === 'devices' ? tt.devices : model.matchingRan(feed.state) && tt.matches != null ? tt.matches : null" in c
    assert "${n != null ? `<em>${fmt(n)}</em>` : ''}" in frame                 # no count drawn, never a 0, when it is null


def test_one_menu_at_a_time_and_it_closes():
    frame = _code(FRAME.read_text())
    assert "aria-expanded=\"${openGroup === g.group}\" aria-controls=\"nv-menu\"" in frame
    for close in ("if (e.key === 'Escape' && openGroup) closeMenu(true);", "window.addEventListener('hashchange', () => closeMenu());",
                  "menu.addEventListener('click', (e) => { if (e.target.closest('a')) closeMenu(); });"):
        assert close in frame, close
    assert '<div class="nv-menu" id="nv-menu" hidden></div>' in SHELL.read_text()     # outside the band, so its overflow never clips it
    assert "esc(t.label)" in frame and "esc(on.label)" in frame
