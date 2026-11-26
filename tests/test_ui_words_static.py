"""P2b (UI-TABS-26N, CLOUD-26N): the new console's words follow the plan's Now/Next/Later; nothing says "out of scope"
(Swayam 14 Nov: never "out of scope"), and cloud is in the plan (CLD0-CLD4), so no row calls it out of scope."""
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_no_out_of_scope_wording_in_the_new_console():
    files = [f for d in ("app/static/ui", "app/static_analyst") for f in (REPO / d).rglob("*") if f.suffix in (".js", ".css")]
    files.append(REPO / "app" / "templates" / "ui.html")
    for f in files:
        assert "out of scope" not in f.read_text().lower(), f


def test_planned_catalog_rows_say_next_or_later():
    rows = [l for l in (REPO / "app/static/ui/catalog.js").read_text().splitlines() if "status: 'planned'" in l]
    assert rows
    for row in rows:
        says = row.split("says: '", 1)[1]
        assert says.startswith(("Next:", "Later:", "Needs an agent")), row


def test_monitoring_says_what_the_monitoring_system_sees_or_that_none_is_connected():
    """UI-TABS-26N detection gap: from the scan's own agent counts; with no SIEM (optional) a plain sentence, no number."""
    mon = (REPO / "app/static/ui/pages/monitoring.js").read_text()
    gap = mon[mon.index("function gapHTML() {"):mon.index("  function render() {")]
    assert "const connected = feed.meta.siem === 'connected';" in gap
    assert gap.index("!connected") < gap.index("No monitoring system is connected") < gap.index("a.active")
    assert "${gapHTML()}" in mon


def test_settings_says_logged_in_scan_and_cloud_are_not_set_up():
    """UI-TABS-26N sections d/e: honest "not set up yet" panels, no number, never a secret."""
    st = (REPO / "app/static/ui/pages/settings.js").read_text()
    assert "<h2>Logged-in scan</h2><span class=\"chip\">Not set up</span>" in st and "Its password is never shown here." in st
    assert "<h2>Cloud accounts</h2><span class=\"chip\">Not connected</span>" in st
