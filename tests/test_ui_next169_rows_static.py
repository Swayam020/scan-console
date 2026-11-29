"""NEXT 169 K8 (ui-2's part): the Devices and Vulnerabilities rows are buttons to a screen reader and open on Enter or Space, as a
click does (Space no longer scrolls the page). Checked by keyboard on the render kit (k5-k8-patches/renders/)."""
from pathlib import Path

PAGES = Path(__file__).resolve().parent.parent / "app" / "static" / "ui" / "pages"
KEY = "if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });"


def test_next169_k8_devices_and_vulns_rows_are_buttons_that_take_enter_and_space():
    d, v = (PAGES / "devices.js").read_text(), (PAGES / "vulns.js").read_text()
    assert f"$('#dv-rows').addEventListener('keydown', (e) => {{ {KEY}" in d
    assert f"$('#vn-rows').addEventListener('keydown', (e) => {{ {KEY}" in v
    assert "if (e.key === 'Enter') e.target.closest('tr')?.click();" not in d + v
    assert d.count('tabindex="0" role="button"') == 1 and v.count('tabindex="0" role="button"') == 2
    assert d.count('tabindex="0"') == d.count('tabindex="0" role="button"') and v.count('tabindex="0"') == v.count('tabindex="0" role="button"')
