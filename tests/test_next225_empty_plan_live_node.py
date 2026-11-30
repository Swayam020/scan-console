"""NEXT 225 (29 Nov, ui-2's NEXT 220 review; pen 30 Nov): a live scan with an empty plan said "Nothing to fix in this scan." in
Home's Fix-first column while the head said "Nothing to fix so far."; the column now says "so far" while the scan runs or a
Stop is out (`live || W()`), and "in this scan" only for a scan that is over. Real pages/home.js in node on the home-words
harness (test_uip_home_words_node, as test_ui_b10_home_kev_node extends it); synthetic figures, no devices."""
import pytest

import test_ui_b10_home_kev_node as kev
from test_l98_js_modules_parse import needs_node

_LIVE = "phase: { live: false, text: '' }"
assert kev.HARNESS.count(_LIVE) == 1
_OUT = "console.log(JSON.stringify({ krow:"
assert kev.HARNESS.count(_OUT) == 1
_SLOT = "failed: false, stopping: Boolean(c.stopping)"
assert kev.HARNESS.count(_SLOT) == 1
HARNESS = (kev.HARNESS.replace(_SLOT, "failed: Boolean(c.slotFailed), stopping: Boolean(c.stopping)").replace(_LIVE, "phase: { live: Boolean(c.live), text: '' }")
           .replace(_OUT, "const att = host.innerHTML.match(/<h2>Fix first<\\/h2>[\\s\\S]*?<p class=\"steel\">([^<]*)<\\/p>/);\n"
                          "console.log(JSON.stringify({ att: att ? att[1] : null, krow:"))


def _run(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(kev, "HARNESS", HARNESS)
    return kev._run(tmp_path, **{"ends": ["done"], "m": 0, **kw})


@needs_node
def test_a_live_scan_with_no_fix_yet_says_so_far(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, live=True)
    assert out["att"] == "Nothing to fix so far.", out


@needs_node
@pytest.mark.parametrize("kw", [dict(stopping=True), dict(slotFailed=True)], ids=["stopping", "stop-failed"])
def test_a_stop_out_still_says_so_far(tmp_path, monkeypatch, kw):
    out = _run(tmp_path, monkeypatch, **kw)
    assert out["att"] == "Nothing to fix so far.", out


@needs_node
def test_a_finished_scan_says_in_this_scan(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch)
    assert out["att"] == "Nothing to fix in this scan.", out
