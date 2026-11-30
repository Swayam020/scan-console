"""Build 10 (pen 30 Nov; critical-reviewer note on ui-2's 117f679c, reviews-verbatim/ui-b10-kev-f00a0df8-critical-reviewer.md):
under the checking hold (the slot not read yet: H() and not W()), Home's lede printed the match, known-exploited and possible
figures with no "so far", while numbers() and the network card showed dashes (the 29 Nov rule: held figures are dashes). The
lede's `ran` now carries `!H()`, so while held it says the figures are not shown, in numbers()'s own words, and nothing final.
States: checking hold, stopping, stop failed, done, done with a known-exploited possible row. Real pages/home.js in node, on the
home-words harness (test_uip_home_words_node) as extended by test_ui_b10_home_kev_node; synthetic figures only."""
from html import unescape

import pytest

import test_ui_b10_home_kev_node as kev
from test_l98_js_modules_parse import needs_node

_SLOT = "failed: false, stopping: Boolean(c.stopping)"
assert kev.HARNESS.count(_SLOT) == 1
HARNESS = kev.HARNESS.replace(_SLOT, "failed: Boolean(c.slotFailed), stopping: Boolean(c.stopping)")
RUN = dict(ends=["done"], m=15, nc=0, kev=2, poss=128, pk=1, pkn=0, why="20 version banner only; 108 distro-patched, unverified")
FIGURES = ("15 confirmed", "15 likely", "known-exploited", "known exploited", "128", "possible", "CISA")


def _run(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(kev, "HARNESS", HARNESS)
    return kev._run(tmp_path, **{**RUN, **kw})


@needs_node
def test_the_checking_hold_lede_shows_no_figure_numbers_and_the_card_hide(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, slotPending=True)
    assert out["krow"] is not None and "more among" not in out["krow"], out          # numbers(): dashes, "not shown while ..."
    assert not any(w in out["lede"] for w in FIGURES), out
    assert unescape(out["lede"]) == "9 devices found so far. Known vulnerabilities: not shown while the console is still checking this scan's state.", out   # NEXT 232 N3 (review 5b3e143b NIT-1): unknown never reads as final
    assert "not checked" not in out["lede"], out        # held, not unchecked: numbers()'s words, never a final "not checked in this scan"


@needs_node
@pytest.mark.parametrize("kw", [dict(stopping=True), dict(slotFailed=True)], ids=["stopping", "stop-failed"])
def test_a_stop_out_lede_has_no_figures_either(tmp_path, monkeypatch, kw):
    out = _run(tmp_path, monkeypatch, **kw)
    assert not any(w in out["lede"] for w in FIGURES), out
    assert out["lede"].startswith("9 devices found so far. "), out


@needs_node
def test_done_lede_keeps_every_figure(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, pk=0)
    assert out["lede"].startswith("9 devices found. 15 confirmed or likely vulnerability matches; 2 known-exploited, on the CISA list. "
                                  "128 more are possible, listed apart and not counted: 20 version banner only; 108 distro-patched, unverified."), out     # then the empty plan's "not a promise" line (the harness plan is empty)


@needs_node
def test_done_with_a_known_exploited_possible_row_says_check_it_first(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch)
    assert " Of the 128 possible, 1 is known-exploited: check it first." in out["lede"], out
