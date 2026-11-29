"""Item 31 a (ui-3's R3 read): Reports' "What this report checked" card put a green tick before "Checked" even when the list
under it was empty ("Nothing was fully checked in this scan." / "Nothing yet."). The "Checked" block gets class `none` when
the list is empty, and the tick is drawn only on a block without it. The words are unchanged."""
import re
from pathlib import Path

PAGES = Path(__file__).resolve().parent.parent / "app" / "static" / "ui" / "pages"


def test_item31a_the_checked_block_is_marked_none_when_its_list_is_empty():
    js = (PAGES / "reports.js").read_text()
    assert """<div class="yes${checkedList.length ? '' : ' none'}"><h3>${live ? 'Checked so far' : 'Checked'}</h3>""" in js
    assert "checkedList.length ? esc(`${checkedList.join(', ')}.`) : live ? 'Nothing yet.' : 'Nothing was fully checked in this scan.'" in js


def test_item31a_the_tick_is_drawn_only_over_a_list():
    css = (PAGES / "reports.css").read_text()
    rules = re.findall(r'^[^{\n]*h3::before\s*\{[^}]*"✓"[^}]*\}', css, re.M)
    assert rules == ['.pg-reports .rp-cover .yes:not(.none) h3::before { content: "✓"; color: var(--ok); margin-right: 7px; }']
