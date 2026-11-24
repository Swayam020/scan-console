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
TOOLS = ("nmap", "naabu", "httpx", "nuclei", "nxc", "testssl", "ssh-audit", "arp-scan")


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


def test_lan_reachable_static_carries_no_tool_names():
    for f in _ui_files(".js", ".css", ".html"):          # every file under app/static/ui is LAN-reachable
        text = f.read_text().lower()
        assert not [t for t in TOOLS if t in text], f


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
