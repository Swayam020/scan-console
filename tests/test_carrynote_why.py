"""A previous run that is no baseline is named as such, with the real reason; "no previous" only when there is none."""
import json
import re

import pytest

from scanengine import diff as diffmod, report, webcarry
from scanengine.run import RunState, StageState
from tests.test_analyst_facts import site  # noqa: F401  (fixture)
from tests.test_webcarry import NUCLEI, SCOPE, TPL, current, make_run

RNG, PROF = "192.0.2.0/29", "standard"


def why_of(tmp_path):
    cur = tmp_path / "20261113_120000"
    cur.mkdir(exist_ok=True)
    return diffmod.baseline_gap(cur, RNG, PROF)


def test_no_earlier_run_at_all_is_no_gap(tmp_path):
    assert why_of(tmp_path) is None


@pytest.mark.parametrize("kw,text", [
    ({"state": "stopped"}, "the run stopped"),
    ({"web_state": "failed"}, "its web stage failed"),
    ({"profile": "quick"}, "it used another profile"),
    ({"rng": "192.0.2.8/29"}, "it covered another range"),
])
def test_gap_names_the_real_reason(tmp_path, kw, text):
    make_run(tmp_path, "20261113_100000", **kw)
    assert why_of(tmp_path) == f"previous run not comparable: {text}"


def test_ports_partial_is_named(tmp_path):
    d = make_run(tmp_path, "20261113_100000", state="partial")
    st = RunState.load(d)
    st.stages["ports"] = StageState(state="partial")
    st.save(d)
    assert why_of(tmp_path) == "previous run not comparable: its ports stage was partial"


def test_same_profile_run_is_blamed_before_a_newer_other_one(tmp_path):
    make_run(tmp_path, "20261113_100000", state="stopped")
    make_run(tmp_path, "20261114_100000", profile="quick")
    assert why_of(tmp_path) == "previous run not comparable: the run stopped"


def test_a_comparable_run_has_no_gap(tmp_path):
    make_run(tmp_path, "20261113_100000")
    assert why_of(tmp_path) is None


def test_web_carry_note_is_the_reason_and_passes_the_report_allow_list(tmp_path):
    make_run(tmp_path, "20261113_100000", state="stopped")
    base, why = webcarry.load_baseline(current(tmp_path), RNG, PROF, NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and why == "previous run not comparable: the run stopped"
    assert report.count_word("carry_note", why) == why


def test_no_previous_run_text_kept_when_there_is_none(tmp_path):
    base, why = webcarry.load_baseline(current(tmp_path), RNG, PROF, NUCLEI, TPL, scope_sha256=SCOPE)
    assert why == "no previous same-profile, same-range run"


def test_every_gap_text_is_allowed_and_odd_ones_are_not():
    assert report.count_word("carry_note", "previous run not comparable: its web stage failed") \
        == "previous run not comparable: its web stage failed"
    assert report.count_word("carry_note", "previous run not comparable: 192.0.2.5 secret") == report.COUNT_RECORDED


def test_analyst_gap_carries_the_reason(tmp_path, site):
    from tests.test_analyst_facts import facts_of, gap_texts
    why = "previous run not comparable: its ports stage was partial"
    (tmp_path / "a").mkdir()
    gaps = " | ".join(gap_texts(facts_of(tmp_path / "a", site, over={"diff.json": {"previous": None, "previous_why": why}})))
    assert why + ": what changed is unknown" in gaps and "no previous run" not in gaps
    (tmp_path / "b").mkdir()
    bad = " | ".join(gap_texts(facts_of(tmp_path / "b", site, over={"diff.json": {"previous": None, "previous_why": "x 192.0.2.1"}})))
    assert "no previous run to compare with" in bad
