"""Item 11 (ui-3's keyboard pass): Enter on a Devices or Findings row opens its drawer and it stays open. The row's keydown
handler cancels Enter before it clicks the row, so the activation does not land on the drawer's Close button, which the drawer
focuses during that same keydown. Checked in a browser on the render kit (p2b-renders-20261127/item11-enter/)."""
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
KEY = "if (e.key === 'Enter' || e.key === ' ') { const r = e.target.closest('tr.click'); if (r) { e.preventDefault(); r.click(); } } });"
OLD = "if (e.key === 'Enter') e.target.closest('tr')?.click();"


def test_item11_row_enter_is_cancelled_before_the_row_is_clicked():
    d, v, f = ((UI / p).read_text() for p in ("pages/devices.js", "pages/vulns.js", "frame.js"))
    assert f"$('#dv-rows').addEventListener('keydown', (e) => {{ {KEY}" in d
    assert f"$('#vn-rows').addEventListener('keydown', (e) => {{ {KEY}" in v
    assert "rows.addEventListener('keydown', (e) => { if (e.key === 'Enter'" in f and "e.preventDefault(); r.click();" in f   # the inline tables
    assert OLD not in d + v + f
    # one Enter handler per table: Findings' row is clicked once
    assert d.count("addEventListener('keydown'") == 1 and v.count("addEventListener('keydown'") == 1
