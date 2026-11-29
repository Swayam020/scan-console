"""Review 361b05bf SHOULD-1 (pen 30 Nov): Home's card() words run in node, in their three states, on the N3 harness (real
pages/home.js; matching not run, so the card's figures are unshown): before the first slot read the card says the head's "not
shown while the console is still checking this scan's state"; under a Stop out "not checked yet"; at a real end, slot read,
"not checked in this scan". The bar's title says the same words."""
import pytest

import test_next232_n3_checking_node as n3
import test_ui_b9_carryover_node as co
from test_l98_js_modules_parse import needs_node

_LOG = "console.log(JSON.stringify({ h1: h1 ?"
assert n3.HEAD.count(_LOG) == 1
HEAD = n3.HEAD.replace(_LOG, "const bt = host.innerHTML.match(/<span class=\"hm-bar nc\" title=\"([^\"]*)\"/);\n"
                       "const nc = host.innerHTML.match(/confirmed or likely<br>([^<]*)<\\/small>/);\n"
                       "const wl = host.innerHTML.match(/<span class=\"muted\">([^<]*)<\\/span><small>worst level<\\/small>/);\n"
                       + "console.log(JSON.stringify({ title: bt ? bt[1] : null, nc: nc ? nc[1] : null, worst: wl ? wl[1] : null, h1: h1 ?")

WHY = "not shown while the console is still checking this scan&#39;s state"


def _card(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(co, "HEAD", HEAD)
    return co._h1(tmp_path, **{"ends": ["stopped"], "frag": [False], "noMatch": True, **kw})


@needs_node
@pytest.mark.parametrize("kw, title, short, worst", [
    (dict(slotPending=True), WHY, "not shown yet: still checking", "Not shown yet: still checking"),
    (dict(stopping=True), "not checked yet", "not checked yet", "Not checked yet"),
    (dict(), "not checked in this scan", "not checked in this scan", None),
], ids=["slot-not-read", "stop-out", "ended"])
def test_home_card_says_the_words_of_its_state(tmp_path, monkeypatch, kw, title, short, worst):
    """pen 30 Nov (ui-3's render walk): the narrow cells (worst level, "confirmed or likely") take the short held form; the bar's
    title keeps the full words. At a real end the worst cell is the run's own (not pinned here)."""
    out = _card(tmp_path, monkeypatch, **kw)
    assert out["nc"] == short, out
    assert out["title"].replace("'", "&#39;") == title[0].upper() + title[1:], out
    if worst:
        assert out["worst"].strip() == worst, out
