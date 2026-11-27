"""P2b Internet-facing (UI-TABS-26N, UI-PICKS-26N option A), read as text: no outside scan on this console yet, so the page
says so and what it will show; its one figure is this scan's own devices on approved public addresses; no invented name."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
PAGE = UI / "pages" / "internet.js"


def test_internet_facing_is_a_tab():
    frame = (UI / "frame.js").read_text()
    nav = frame[frame.index("const NAV = ["):frame.index("let route = ")]
    scan = nav[nav.index("{ group: 'scan'"):nav.index("{ group: 'results'")]                    # T06: Scan > Internet-facing & domains, after Network map
    assert scan.index("tab('map', 'Network map')") < scan.index("tab('internet', 'Internet-facing & domains')")
    assert "const PAGE_MODS = ['home', 'history', 'internet'," in frame


def test_it_says_no_outside_scan_and_shows_only_the_scans_own_devices():
    code = re.sub(r"(^|\s)//[^\n]*", r"\1", PAGE.read_text())
    assert "<h2>No internet-facing scan yet</h2>" in code and "It is not set up on this console yet." in code
    assert "const ext = feed.devices().filter((v) => v.service === 'external')" in code
    assert "getJSON" not in code and "net.js" not in code and "example.com" not in code     # no request, no sample data
    assert "This scan found no device on approved public addresses." in code and "None found yet in this scan." in code
