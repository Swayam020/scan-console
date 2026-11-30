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
                       "const fr = [...host.innerHTML.matchAll(/<p class=\"quiet hm-from\">([^<]*)<\\/p>/g)].map((m) => m[1]);\n"
                       "const dr = host.innerHTML.match(/<b>Devices<\\/b><small>([^<]*)<\\/small>/);\n"
                       + "console.log(JSON.stringify({ from: fr, devRow: dr ? dr[1] : null, title: bt ? bt[1] : null, nc: nc ? nc[1] : null, worst: wl ? wl[1] : null, h1: h1 ?")
# NIT-2 (review a00d9660): the harness's slot answers a failed Stop when the case asks (as test_next232_followups_node's S1)
_SLOT = "failed: false, stopping"
assert HEAD.count(_SLOT) == 1
HEAD = HEAD.replace(_SLOT, "failed: Boolean(c.slotFailed), stopping")

WHY = "not shown while the console is still checking this scan&#39;s state"


def _card(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(co, "HEAD", HEAD)
    return co._h1(tmp_path, **{"ends": ["stopped"], "frag": [False], "noMatch": True, **kw})


@needs_node
@pytest.mark.parametrize("kw, title, short, worst", [
    (dict(slotPending=True), WHY, "not shown yet: still checking", "Not shown yet: still checking"),
    (dict(stopping=True), "not checked yet", "not checked yet", "Not checked yet"),
    (dict(slotFailed=True), "not checked yet", "not checked yet", "Not checked yet"),          # NIT-2: a Stop not confirmed ('failed')
    (dict(), "not checked in this scan", "not checked in this scan", None),
], ids=["slot-not-read", "stop-out", "stop-not-confirmed", "ended"])
def test_home_card_says_the_words_of_its_state(tmp_path, monkeypatch, kw, title, short, worst):
    """pen 30 Nov (ui-3's render walk): the narrow cells (worst level, "confirmed or likely") take the short held form; the bar's
    title keeps the full words. At a real end the worst cell is the run's own (not pinned here)."""
    out = _card(tmp_path, monkeypatch, **kw)
    assert out["nc"] == short, out
    assert out["title"].replace("'", "&#39;") == title[0].upper() + title[1:], out
    if worst:
        assert out["worst"].strip() == worst, out


@needs_node
@pytest.mark.parametrize("kw, so_far", [
    (dict(stopping=True), True), (dict(slotFailed=True), True), (dict(slotPending=True), True), (dict(), False),
], ids=["stop-out", "stop-not-confirmed", "slot-not-read", "ended"])
def test_next220_the_from_lines_hold_under_a_stop(tmp_path, monkeypatch, kw, so_far):
    """NEXT 220 (pen 30 Nov; done by N3, pinned here): under a Stop hold (out, not confirmed) and before the first slot read, the
    Fix first and The numbers from-lines say "so far" (fromShown); the Devices row says what the page holds (a count and its open
    ports, as while live, its column's from-line carrying the "so far"); at a real end the from-lines carry no "so far"."""
    out = _card(tmp_path, monkeypatch, frag=[False, False], **kw)
    fix, nums = out["from"][:2]                                            # the third is the networks column ("each from its latest scan")
    assert fix.endswith(", so far") == so_far and nums.endswith(", so far") == so_far, out
    assert nums == ("the scan shown on the dashboard, so far" if so_far else "the scan shown on the dashboard"), out
    assert out["devRow"] is not None, out
    if so_far:
        assert "not checked in this scan" not in out["devRow"], out            # a held Devices row never reads final
