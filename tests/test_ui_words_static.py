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
    assert "${n == null ? '—' : fmt(n)}" in gap and "n ?? 0" not in gap           # a missing figure is never a zero


def test_settings_says_logged_in_scan_and_cloud_are_not_set_up():
    """UI-TABS-26N sections d/e: honest "not set up yet" panels, no number, never a secret."""
    st = (REPO / "app/static/ui/pages/settings.js").read_text()
    assert "<h2>Logged-in scan</h2><span class=\"chip\">Not set up</span>" in st and "Its password is never shown here." in st
    assert "<h2>Cloud accounts</h2><span class=\"chip\">Not connected</span>" in st


def test_ai_and_mcp_services_come_from_engine_records_only():
    """UI-TABS-26N (AE0's network half): open ports from the AI1 list and web-check findings naming them; not checked is said;
    the web check's tests are claimed only when the web check ran."""
    sv = (REPO / "app/static/ui/pages/services.js").read_text()
    ai = sv[sv.index("function aiHTML() {"):sv.index("  function rowsOf()")]   # T11b: the catalogue (addOnOnly) is gone; aiHTML is unchanged
    assert "const AI_PORTS = { 11434: 'Ollama', 7860: 'Gradio or Langflow', 8188: 'ComfyUI', 6274: 'MCP Inspector', 6333: 'Qdrant' };" in sv
    web = (REPO / "scanengine/stages/web.py").read_text()
    assert "WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 11434, 7860, 8188, 6274, 6333}" in web   # the list it mirrors
    assert "Not checked in this scan: the open ports were not checked." in ai
    assert "const webRan = ['checked', 'partly checked'].includes(feed.state.coverage?.web?.word);" in ai
    assert "the port ${esc(AI_PORTS[pt.port])} uses" in ai                   # a port is a hint, said as one
    assert "${webRan ? ', and the web check" in ai and "${aiHTML()}" in sv


def test_reports_makes_no_compliance_claim():
    """UI-TABS-26N (compliance as a Reports line, CMP1 Later): not set up, no pack, no number."""
    rp = (REPO / "app/static/ui/pages/reports.js").read_text()
    line = rp[rp.index("const comply = `"):rp.index("</section>`;", rp.index("const comply = `"))]
    assert "Not set up yet</span>" in line and "this report makes no compliance claim" in line and "${" not in line
    assert "<div class=\"rp-side\">${sched}${comply}</div>`;" in rp      # B1 Reports (ui-3): the two Not set up yet panels, under the preview


def test_patching_and_monitoring_say_not_set_up_never_a_bare_soon():
    """Swayam via the pen (26 Nov): no bare "Soon"; a designed, honest view of what is not set up yet."""
    frame = (REPO / "app/static/ui/frame.js").read_text()
    # T06 SAFETY (pen 15:54): the nav's planned tag is "Planned" or "Planned · Phase n" (b3 nav-1), drawn by pages/planned.js
    planned = (REPO / "app/static/ui/pages/planned.js").read_text()
    assert "const tagText = (phase) => `Planned${phase == null ? '' : ` · Phase${String(phase).includes('-') ? 's' : ''} ${phase}`}`;" in planned
    assert "(t.planned ? plannedTag(t.phase) :" in frame and "Soon" not in planned
    assert "<span class=\"tag\">Soon</span>" not in frame
    assert "'Not set up yet: planned for a later release'" in (REPO / "app/static/ui/pages/patching.js").read_text()
    assert "'Not set up yet: planned (the Continuous tier)'" in (REPO / "app/static/ui/pages/monitoring.js").read_text()


def test_no_js_comment_inside_a_page_template():
    """A `// ...` comment written inside a template literal is page text (caught 26 Nov in monitoring.js): no comment is
    followed by markup on its line."""
    import re
    for f in list((REPO / "app/static/ui/pages").glob("*.js")) + [REPO / "app/static/ui/empty.js"]:
        for line in f.read_text().splitlines():
            assert not re.search(r"\s//\s[^\n]*</(?:div|p|span|section|b|li)>", line), (f.name, line[:120])
