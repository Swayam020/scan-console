"""NEXT 283 (the hv5e rehearsal's resume edge; the pen, 30 Nov): a run.json `hypervisor_signatures` that does not read
(hypervisor_signatures_record gives None) stays as it was through a resumed run's hand-off: it reads as not recorded,
and it is never rewritten from the rules in force at the resume, which would name ports this run never judged with.

So the field holds what is on disk, and every reader asks `RunState.signatures()`, the fail-closed reading (None for a
malformed record). The hand-off writes only when the field is really None: absent, or null as every run saves it before
its first hand-off. Synthetic data only.
"""
import json

import pytest

from scanengine.run import RunState, StageState
from test_hv5e_rebase import EXPECTED_SIGS, _changed_rules, _hand_off

MALFORMED = [{"x": {"ports_any": [1]}}, "junk", [], 0, False, {}, {"hypervisor-esxi-auth": {"ports_all": [0]}}]


def resumed(tmp_path, value):
    """A run whose run.json was written with `value` for the field, loaded as a resume loads it."""
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={"ports": StageState(state="done"), "versions": StageState()})
    state.save(run)
    raw = json.loads((run / "run.json").read_text())
    raw["hypervisor_signatures"] = value
    (run / "run.json").write_text(json.dumps(raw))
    return RunState.load(run)


@pytest.mark.parametrize("value", MALFORMED, ids=range(len(MALFORMED)))
def test_a_malformed_record_survives_a_resumed_hand_off_and_reads_as_not_recorded(tmp_path, value):
    state = resumed(tmp_path, value)
    again, run = _hand_off(tmp_path, config_dir=_changed_rules(tmp_path), state=state)
    assert again.signatures() is None
    assert json.loads((run / "run.json").read_text())["hypervisor_signatures"] == value      # never rewritten
    assert RunState.load(run).signatures() is None


@pytest.mark.parametrize("value", MALFORMED, ids=range(len(MALFORMED)))
def test_load_keeps_what_is_on_disk_and_signatures_reads_it_fail_closed(tmp_path, value):
    state = resumed(tmp_path, value)
    assert state.hypervisor_signatures == value and state.signatures() is None


def test_a_null_record_is_written_at_the_first_hand_off(tmp_path):
    """Every run saves null before its first hand-off; a crash there and a resume must still record it."""
    state = resumed(tmp_path, None)
    again, run = _hand_off(tmp_path, state=state)
    assert again.signatures() == EXPECTED_SIGS
    assert json.loads((run / "run.json").read_text())["hypervisor_signatures"] == EXPECTED_SIGS


def test_a_well_formed_record_reads_as_written_and_is_kept(tmp_path):
    state = resumed(tmp_path, EXPECTED_SIGS)
    assert state.signatures() == EXPECTED_SIGS
    again, _ = _hand_off(tmp_path, config_dir=_changed_rules(tmp_path), state=state)
    assert again.signatures() == EXPECTED_SIGS


def test_signatures_is_a_copy(tmp_path):
    state = resumed(tmp_path, EXPECTED_SIGS)
    got = state.signatures()
    got["hypervisor-esxi-auth"]["ports_all"].append(1)
    assert state.signatures() == EXPECTED_SIGS
