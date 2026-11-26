"""P2b item 6 (option C, UI-FINAL-ONE-26N): before a site's first scan every page shows its designed empty view, read as
text. The dashboard is the signal flow picture in its empty form with the stats strip along the top and the gate as the one
action; every other page the same ring for its own subject. No number on any of them (nothing has been scanned); no button
on LAN; the button is the top bar's Scan button (one way to start a scan), and empty.js names no scan route (P3 pinned 9)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
EMPTY = UI / "empty.js"
FRAME = UI / "frame.js"
PAGES = ("internet", "history", "devices", "vulns", "fix", "patching", "monitoring", "changes", "reports", "services", "settings", "analyst")


def test_every_page_has_its_empty_view():
    empty = EMPTY.read_text()
    for page in PAGES:
        assert re.search(r"^  " + page + r": \['", empty, re.M), page
    assert "if (route === 'dashboard' || !PAGES[route]) return dashboard(lan);" in empty
    assert 'data-empty="${route}"' in empty and 'data-empty="dashboard"' in empty


def test_the_empty_dashboard_is_the_picture_with_the_gate_as_the_action():
    empty = EMPTY.read_text()
    dash = empty[empty.index("function dashboard(lan) {"):empty.index("\n}\n", empty.index("function dashboard(lan) {"))]
    assert '<div class="totals es-totals">' in dash                        # the stats strip along the top
    assert dash.index("es-banks") < dash.index("es-gate") < dash.index("es-shelves")    # banks, gate, shelves: the picture's order
    assert "<h1>No scan of this network yet</h1>${button(lan)}" in dash
    for words in ("Endpoints", "Servers", "Network devices", "Printers, cameras", "Internet-facing", "Not identified"):
        assert f"'{words}'" in empty, words
    for words in ("Critical", "High", "Medium", "Low", "Nothing found", "Left alone on purpose"):
        assert f"'{words}'" in empty, words


def test_no_number_and_no_button_on_lan():
    empty = EMPTY.read_text()
    assert not re.search(r"<span class=\"n[^\"]*\">\d", empty) and "fmt(" not in empty    # only "—": nothing was scanned
    button = empty[empty.index("const button = (lan) => (lan"):empty.index("\n\n", empty.index("const button = (lan) => (lan"))]
    assert button.index("? '<p class=\"es-lan\">") < button.index("data-scan-now")      # LAN gets the sentence, never the button
    assert "/ui/scan" not in empty and "/api/scan" not in empty and "fetch" not in empty and "net.js" not in empty


def test_the_frame_shows_the_empty_view_only_before_the_first_scan():
    frame = FRAME.read_text()
    assert "import { emptyHTML } from './empty.js';" in frame
    assert "if (!boot.snapshot && noRun() && !boot.problem) { $('#main').innerHTML = emptyHTML(route, { lan: LAN });" in frame
    assert frame.index("emptyHTML(route") < frame.index("$('#main').innerHTML = noScansHTML();")   # unreadable runs keep the run list
    assert "document.addEventListener('click', (e) => { if (e.target.closest('[data-scan-now]')) $('#scan-btn')?.click(); });" in frame
