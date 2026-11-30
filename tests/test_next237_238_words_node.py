"""NEXT 237 + 238 (pen 30 Nov; wording NITs).
- 237: the no-scan-yet Settings card said scans run "Only within what was approved, on the networks listed here" while nothing may
  be approved yet and no network is listed: it now says what must come first, in words true before any approval.
- 238 (NEXT 225 review NIT): Home's Fix-first column, for a scan that ended short (stopped, partial, interrupted, failed) with an
  empty plan, said "Nothing to fix in this scan.", as if the whole scan ran; it now says "Nothing to fix was found in what was
  checked.", the head's own words for those states. A scan that finished stays "Nothing to fix in this scan."."""
from pathlib import Path

import pytest

import test_next225_empty_plan_live_node as n225
from test_l98_js_modules_parse import needs_node

UI = Path(__file__).resolve().parents[1] / "app/static/ui"


def test_237_the_no_scan_card_names_no_approval_that_may_not_exist():
    src = (UI / "empty.js").read_text()
    assert "what was approved" not in src
    assert "${row('Scans run only', 'Only on a network approved or acknowledged before the scan runs, and only inside it')}" in src


@needs_node
@pytest.mark.parametrize("end", ["stopped", "partial", "interrupted", "failed"])
def test_238_a_short_scan_with_no_fix_says_in_what_was_checked(tmp_path, monkeypatch, end):
    out = n225._run(tmp_path, monkeypatch, ends=[end])
    assert out["att"] == "Nothing to fix was found in what was checked.", (end, out)


@needs_node
def test_238_a_finished_scan_still_says_in_this_scan(tmp_path, monkeypatch):
    assert n225._run(tmp_path, monkeypatch, ends=["done"])["att"] == "Nothing to fix in this scan."


@needs_node
def test_238_live_still_says_so_far_even_on_a_short_state_word(tmp_path, monkeypatch):
    assert n225._run(tmp_path, monkeypatch, ends=["stopped"], live=True)["att"] == "Nothing to fix so far."
