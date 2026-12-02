"""NEXT 412 (pen check of a 1 Dec office run): the carry note said "nuclei template filter not recorded for run X or this run"
when only the earlier run (made before NEXT 352 recorded the filter) lacked it. The note now names the side that has no
filter, and every web stage that reaches nuclei (scanned or all carried) records this run's filter, so the next run can
carry. FakeGuard only, documentation addresses only."""
import pytest

from scanengine import webcarry
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.nuclei_pass_b import PASS_B_AS_RULE
from scanengine.stages import web
from test_web_incremental import BASE, ctx_for, player, setup
from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl

BASE_COUNTS = {"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_AS_RULE} | TPL


def _reason(tmp_path, base_filter, now_filter):
    counts = {k: v for k, v in (BASE_COUNTS | {"template_filter": base_filter}).items() if v is not None}
    make_run(tmp_path, "20261113_100000", httpx=[hx()], web_counts=counts)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       templates=TPL | {"template_filter": now_filter}, scope_sha256=SCOPE)
    assert base is None
    return why


def test_a_baseline_from_before_the_filter_record_is_named_and_the_next_run_can_carry(tmp_path):
    why = _reason(tmp_path, None, TPL["template_filter"])
    assert "run 20261113_100000" in why and "or this run" not in why
    assert "template filter not recorded" in why and "next run can carry" in why


def test_this_run_without_a_filter_says_this_run_not_the_baseline(tmp_path):
    why = _reason(tmp_path, TPL["template_filter"], None)
    assert "this run" in why and "20261113_100000" not in why and "next run can carry" not in why
    assert "template filter not recorded" in why


def test_neither_side_with_a_filter_names_this_run_first(tmp_path):
    """No filter here: no nuclei call this run either (templates_identity), so what this run lacks is the reason."""
    why = _reason(tmp_path, None, None)
    assert "this run" in why and "next run can carry" not in why


@pytest.mark.parametrize("fresh_rows", [False, True], ids=["all-carried", "one-scanned"])
def test_every_web_stage_that_reaches_nuclei_records_the_filter(tmp_path, fresh_rows):
    run_dir = setup(tmp_path, base_lines=[nl("a")])
    rows = [hx(), hx(ip="192.0.2.3", title="changed")] if fresh_rows else [hx(), hx(ip="192.0.2.3")]
    guard = player(run_dir, rows)
    c = web.run(ctx_for(run_dir, guard)).counts
    assert c["carried_from"] == BASE
    assert (c["scanned"] > 0) is fresh_rows
    assert c["template_filter"] == webcarry.templates_identity(None, 0)["template_filter"] and c["template_filter"]


def test_a_run_from_before_412_keeps_its_old_note_whole_in_the_report():
    """Product r0 nit 1: a 1 Dec run.json holds the old wording; a re-rendered report still prints it, never "recorded"."""
    from scanengine.report import count_word
    old = "nuclei template filter not recorded for run 20261201_103522 or this run"
    assert count_word("carry_note", old) == old
    assert count_word("carry_note", "nuclei template filter not recorded for run ../x or this run") != \
        "nuclei template filter not recorded for run ../x or this run"
