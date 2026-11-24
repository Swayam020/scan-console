"""app/static/ui: the approved UI moved into the product (P1 Task 5).

Every file under app/static/ui is reachable from the LAN, so these tests read the files as a LAN
client could fetch them: no mockup-only code, no real-data hooks, no tool names, no vulnerability
total counted in the browser. The analyst bundle is in app/static_analyst/, never under static/.
"""
import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
APP_DIR = REPO / "app"
UI = APP_DIR / "static" / "ui"
FORBIDDEN = ["SCAN_DATA", "sample-rates", "data.js", "?data=", "setSpeed", "three.module", "three/addons", "Mockup", "data-mock",
             "realdata", "REAL_HOST", "real.js"]
TOOLS = ("nmap", "naabu", "httpx", "nuclei", "nxc", "testssl", "ssh-audit", "arp-scan", "sslscan", "netexec")


def _ui_files(*suffixes):
    return [f for f in UI.rglob("*") if f.is_file() and f.suffix in suffixes]


def test_the_ui_files_exist():
    for name in ("frame.js", "model.js", "icons.js", "ledger.js", "feed.js", "catalog.js", "tokens.css", "css/app.css",
                 "dash/flow-2d/main.js", "dash/flow-2d/style.css", "pages/plan.js", "fonts/OFL-sora.txt"):
        assert (UI / name).is_file(), name
    assert len(list((UI / "pages").glob("*.js"))) >= 10


def test_no_mockup_only_code_ships():
    for f in UI.rglob("*.js"):
        assert not [w for w in FORBIDDEN if w in f.read_text()], f


def _normalised(text):
    """The text with string pieces glued back together, so splitting a name cannot hide it."""
    low = text.lower()
    low = re.sub(r"""['"`]\s*\+\s*['"`]""", "", low)             # 'nm' + 'ap'
    low = re.sub(r"""['"`]\s*,\s*['"`]""", "", low)                # J('nm', 'ap')
    return low


def test_lan_reachable_static_carries_no_tool_names():
    for f in _ui_files(".js", ".css", ".html"):          # every file under app/static/ui is LAN-reachable
        raw = f.read_text().lower()
        assert not [t for t in TOOLS if t in raw or t in _normalised(f.read_text())], f
        assert not re.search(r"\bJ\(", f.read_text()), f   # the old splitting helper
        assert not re.search(r"""['"](?:nm|ap|nu|clei|na|abu|xc|ssh|-audit)['"]\s*[,+]""", f.read_text()), f


def test_the_tool_words_live_in_the_analyst_bundle():
    words = APP_DIR / "static_analyst" / "toolwords.js"
    assert words.is_file() and "nmap" in words.read_text()
    model = (UI / "model.js").read_text()
    assert "meta[name=\"scan-shape\"]" in model and "import('/static/ui/analyst/toolwords.js')" in model
    assert "export let clientText = (s) => String(s ?? '');" in model       # identity on LAN


def test_no_js_counts_vuln_rows_for_a_total():
    model = (UI / "model.js").read_text()
    assert "rows.filter((r) => r.kev).length" not in model and "state.totals" in model
    assert "rows.length" not in model.split("export function totals")[1].split("export const NOT_CHECKED")[0]


def test_the_analyst_bundle_is_not_under_static():
    assert (APP_DIR / "static_analyst" / "pipeline" / "main.js").is_file()
    assert not (UI / "analyst").exists() and not list((APP_DIR / "static").rglob("pipeline"))
    assert "/static/ui/analyst/" not in "".join(f.read_text() for f in _ui_files(".css"))


def test_the_frame_imports_analyst_only_on_loopback():
    frame = (UI / "frame.js").read_text()
    assert "analyst/pipeline/main.js" in frame and "route === 'analyst' && !LAN" in frame
    assert "...(LAN ? [] : [{ id: 'analyst'" in frame
    assert "feed.play" not in frame and "feed.seek" not in frame and "feed.restart" not in frame


def test_module_imports_resolve_inside_the_ui():
    """Every relative import and dynamic import in the UI points at a file that exists."""
    for f in UI.rglob("*.js"):
        for ref in re.findall(r"""(?:from\s+|import\s*\(\s*)['"](\.{1,2}/[^'"]+)['"]""", f.read_text()):
            assert (f.parent / ref).resolve().is_file(), (f, ref)


def test_the_fix_line_is_the_one_sentence():
    assert "Update the affected product to a version that fixes this CVE." in (UI / "model.js").read_text()


def test_the_wheel_carries_the_static_ui():
    cfg = tomllib.loads((REPO / "pyproject.toml").read_text())["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert "app" in cfg["packages"] and not any("static" in x for x in cfg.get("exclude", []))


# -- M6: every fetch() and import() in the UI is on the allow-list ---------------------------------------
FETCH_OK = (r"'/api/sites'", r"`/api/runs/\$\{[^}]+\}/\$\{[^}]+\}/feed`", r"url", r"runBase\(\) \+ path", r"`\$\{base\}/report`")
IMPORT_OK = (r"'\./[A-Za-z0-9_./-]+\.js'", r"'\.\./[A-Za-z0-9_./-]+\.js'", r"`\./pages/\$\{route\}\.js`", r"`\./dash/\$\{VERSION\}/main\.js`",
             r"'/static/ui/analyst/pipeline/main\.js'", r"'/static/ui/analyst/toolwords\.js'")


def test_every_fetch_and_import_is_on_the_allow_list():
    for f in UI.rglob("*.js"):
        text = f.read_text()
        for arg in re.findall(r"\bfetch\(\s*(runBase\(\) \+ path|'[^']*'|`[^`]*`|\w+)", text):
            assert any(re.fullmatch(p, arg.strip()) for p in FETCH_OK), (f, arg)
        for arg in re.findall(r"\bimport\(\s*([^)]+)\)", text):
            assert any(re.fullmatch(p, arg.strip()) for p in IMPORT_OK), (f, arg)
        for lit in re.findall(r"""['"`](/(?:api|runs|static|brand)[^'"`\s]*)""", text):
            assert lit.startswith(("/api/sites", "/api/runs/", "/runs/", "/static/ui/analyst/")), (f, lit)


def test_csv_and_analyst_urls_are_loopback_only():
    assert "${ctx.lan ? '' : `<a class=\"btn small\" href=\"/runs/" in (UI / "pages" / "vulns.js").read_text()
    for f in UI.rglob("*.js"):
        if f.name != "frame.js" and f.name != "model.js":
            assert "/static/ui/analyst/" not in f.read_text(), f
    assert "!LAN" in (UI / "frame.js").read_text()


# -- pins for the fix round (C1, I1-I5, M4) ----------------------------------------------------------------------
def test_pin_c1_report_word_follows_the_probe_and_head_routes_exist():
    frame = (UI / "frame.js").read_text()
    assert "method: 'HEAD'" in frame and "report.html === null ? ''" in frame and "'No report yet'" in frame
    routes = (APP_DIR / "web_runs.py").read_text()
    assert routes.count('methods=["GET", "HEAD"]') == 2
    assert "ctx.report" in (UI / "pages" / "reports.js").read_text()


def test_pin_i1_lan_never_routes_to_analyst():
    frame = (UI / "frame.js").read_text()
    assert "(LAN && route === 'analyst')" in frame and "?.label || 'Dashboard'" in frame
    assert frame.count("NAV.find((n) => n.id === route).label") == 0


def test_pin_i2_possible_rows_never_count_with_the_headline():
    vulns = (UI / "pages" / "vulns.js").read_text()
    assert "tierOf(r) !== 'possible'" in vulns
    assert "more possible: the distribution has most likely patched these" in vulns and "T.possibleKev" in vulns
    assert "Possible</span>" in vulns
    assert "possible: the distribution has most likely patched these" in (UI / "frame.js").read_text()


def test_pin_i3_ports_need_the_ports_area_checked():
    model = (UI / "model.js").read_text()
    assert "portsChecked(state) ?" in model and "coverage?.ports?.word" in model
    assert "not checked in this scan" in (UI / "frame.js").read_text()
    assert "lan.ports == null" in (UI / "pages" / "reports.js").read_text()


def test_pin_i4_the_scene_end_word_follows_the_run_state():
    flow = (UI / "dash" / "flow-2d" / "main.js").read_text()
    assert "interrupted: 'Interrupted'" in flow and "failed: 'Failed'" in flow and "imported: 'Imported'" in flow
    assert "'interrupted', 'failed', 'imported'" in (UI / "model.js").read_text()
    assert "198.51.100.11" not in flow


def test_pin_i5_import_notes_have_their_own_label():
    reports = (UI / "pages" / "reports.js").read_text()
    assert "Recorded by an import" in reports and "part imp" in reports and "said('checked')" in reports


def test_pin_m4_a_missing_time_reads_a_dash():
    assert "if (!iso || Number.isNaN(new Date(iso).getTime())) return '—'" in (UI / "frame.js").read_text()


def test_pin_m2_the_fetch_times_out_and_the_shell_has_a_watchdog():
    assert "AbortController" in (UI / "frame.js").read_text()
    assert "The console could not load this page. Reload to try again." in (APP_DIR / "templates" / "ui.html").read_text()
