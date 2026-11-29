"""NEXT 232 review N3 (critical-reviewer 478e0ce4; pen 30 Nov): before Home's first Stop-slot read (checking(): the band says
"Checking…"), the other heads hold their stopped / ended words (r7 MUST-1), but headline() and the Fix-first column still said a
finished scan's sentence ("No device was checked for problems", "Nothing to fix was found in what was checked", "This scan did not
check for problems"). They now say the so-far form, as while live or a Stop is out. Real pages/home.js in node on the home-words
harness (n232._REAL: matching-not-run stubs as the real model gives them); synthetic devices; the slot read never answers."""
import pytest

import test_next232_checked_count_node as n232
import test_ui_b9_carryover_node as co
from test_l98_js_modules_parse import needs_node


def _run(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(co, "HEAD", n232._REAL)
    return co._h1(tmp_path, **{"ends": ["stopped"], **kw})


@needs_node
@pytest.mark.parametrize("kw, want", [
    (dict(frag=[True, True], noMatch=True, findings=n232.INFO), "No device has been checked for problems yet; 2 fragile devices were left alone."),
    (dict(frag=[False, False, True], noMatch=True, findings=n232.INFO), "No device has been fully checked yet; 1 fragile device was left alone."),
    (dict(frag=[False, False, True]), "Nothing to fix so far on the 2 devices checked; 1 fragile device was left alone."),
    (dict(frag=[False, False]), "Nothing to fix so far."),
], ids=["all-left-alone", "none-fully-checked", "some-checked", "no-fragile"])
def test_before_the_first_slot_read_home_holds_the_ended_words(tmp_path, monkeypatch, kw, want):
    out = _run(tmp_path, monkeypatch, slotPending=True, **kw)
    assert out["h1"] == want and out["att"] == want, out


@needs_node
def test_before_the_first_slot_read_a_run_that_checked_nothing_is_not_called_ended(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, slotPending=True, frag=[False], noMatch=True)
    assert out["h1"] == "The scan has not checked for problems yet.", out


@needs_node
def test_once_read_the_ended_words_come_back(tmp_path, monkeypatch):
    out = _run(tmp_path, monkeypatch, frag=[True, True], noMatch=True, findings=n232.INFO)
    assert out["h1"] == out["att"] == "No device was checked for problems; 2 fragile devices were left alone.", out
