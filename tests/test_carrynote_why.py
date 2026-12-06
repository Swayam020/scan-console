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
    ({"state": "interrupted"}, "the run was interrupted"),
    ({"state": "running"}, "the run is still running"),
    ({"state": "queued"}, "the run was queued"),
    ({"state": "partial"}, "the run ended partial"),
    ({"state": "mystery"}, "the run did not finish"),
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


def test_the_generated_texts_are_all_accepted_and_odd_wordings_are_not():
    for why in ("the run stopped", "the run was interrupted", "the run is still running", "the run was queued",
                "the run ended partial", "the run did not finish", "its web stage failed", "its ports stage was partial"):
        assert diffmod.gap_text_ok(diffmod.GAP_HEAD + why), why
    for why in ("the run running", "the run queued", "its bogus stage failed", "its web stage exploded",
                "the run was interrupted 192.0.2.5", "the run is still running\n", "another range"):
        assert not diffmod.gap_text_ok(diffmod.GAP_HEAD + why), why
    assert not diffmod.gap_text_ok("the run stopped") and not diffmod.gap_text_ok(None)


def test_analyse_writes_previous_why_for_a_real_non_comparable_run(tmp_path):
    from helpers import make_scope
    from scanengine.analyse import analyse
    from test_next275_gradual_roles import CONFIG, NO_SMB, OUI, plant

    run_dir = plant(tmp_path, {n: "done" for n in NO_SMB}, hosts={"192.0.2.25": ("00:1b:21:00:00:25", [], None, None)}, order=NO_SMB)
    earlier = make_run(run_dir.parent, "20261130_152600", rng="192.0.2.0/24", state="stopped")
    assert earlier.parent == run_dir.parent
    analyse(run_dir, CONFIG, make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
    d = json.loads((run_dir / "diff.json").read_text())
    assert d["previous"] is None and d["previous_why"] == "previous run not comparable: the run stopped"


def test_the_known_stage_names_cover_every_pipeline_stage():
    from scanengine.pipeline import POST_STAGES, STAGE_ORDER
    assert {*STAGE_ORDER, "vulns", "analyse", *POST_STAGES} <= set(diffmod.GAP_STAGES)


def test_a_failed_winreg_stage_is_a_gap_exactly_as_a_failed_smb_is(tmp_path):
    """r2 minor 12: winreg sits right after smb in GAP_STAGES, and its stage failure is a gap the
    report and analyst may show — the same rule as any other scan stage, no new one."""
    assert diffmod.GAP_STAGES.index("winreg") == diffmod.GAP_STAGES.index("smb") + 1
    d = make_run(tmp_path, "20261113_100000")
    st = RunState.load(d)
    st.stages["winreg"] = StageState(state="failed")
    st.save(d)
    why = why_of(tmp_path)
    assert why == "previous run not comparable: its winreg stage failed"
    assert diffmod.gap_text_ok(why)
    assert diffmod.gap_text_ok("previous run not comparable: its winreg stage was partial")
