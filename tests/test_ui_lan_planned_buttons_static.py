"""NEXT 295 (PLANNED-A-30N, Swayam 30 Nov: item 11 / NEXT 194 (5) variant A): the planned features' buttons ("Add a schedule",
"Send for approval", "Patch…", "Review changes", "Install the device agent": every [data-soon] button, which only shows what it would
do) are not shown on the client's LAN view. One CSS rule keyed on the LAN shell's own <meta name="scan-shape" content="lan">; the
alert switches (.switch) stay; the loopback console is unchanged."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CSS = REPO / "app" / "static" / "ui" / "css" / "app.css"
LAN_SOON = 'html:has(meta[name="scan-shape"][content="lan"]) button[data-soon]:not(.switch)'


def _rules(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def test_on_lan_a_planned_features_button_is_not_shown():
    css = _rules(CSS.read_text())
    assert f"{LAN_SOON} {{ display: none; }}" in css


def test_the_rule_is_lan_only_and_the_loopback_console_keeps_its_buttons():
    css = _rules(CSS.read_text())
    soon = [r for r in re.findall(r"([^{}]+)\{([^}]*)\}", css) if "data-soon" in r[0]]
    assert soon and all('meta[name="scan-shape"][content="lan"]' in sel for sel, _ in soon)   # never a rule for every shape
    assert all("display: none" not in body or "content=\"lan\"" in sel for sel, body in soon)
    shell = (REPO / "app" / "templates" / "ui.html").read_text()
    assert '<meta name="scan-shape" content="{{ shape }}">' in shell                 # the marker the rule reads
    web = (REPO / "app" / "web_ui.py").read_text()
    assert 'context = {"readonly": c.readonly, "shape": "lan" if c.readonly else "analyst"}' in web   # lan only on the read-only instance


def test_switches_are_not_planned_buttons_here():
    assert ":not(.switch)" in LAN_SOON and LAN_SOON in _rules(CSS.read_text())
