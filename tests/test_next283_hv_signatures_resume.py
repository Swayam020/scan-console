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


# hv5e-r4 review de8e782d SHOULD-1: the app reads RunState through asdict (status, history, the runs list without a
# manager), so a malformed or hostile record on disk must not ride through to the status JSON. Every app row carries
# the fail-closed reading, `signatures()`: None for a malformed record, the record for a well-formed one.
APP_VALUES = [{"<script>": "x" * 50}, {"hypervisor-esxi-auth": {"ports_all": [float("nan")]}}, "junk"]


def _planted(tmp_path, value):
    root = tmp_path / "runs"
    rd = root / "site1" / "20261130_000001"
    rd.mkdir(parents=True)
    state = RunState(id=rd.name, range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(state="done")}, state="done")
    state.hypervisor_signatures = value
    state.save(rd)
    return root, rd


@pytest.mark.parametrize("value", APP_VALUES, ids=range(len(APP_VALUES)))
def test_status_and_history_carry_the_fail_closed_reading_never_the_raw_record(tmp_path, value):
    from app.manager import ScanManager
    root, rd = _planted(tmp_path, value)
    m = ScanManager(root)
    status = m.status("site1", rd.name)
    assert status["hypervisor_signatures"] is None
    json.dumps(status, allow_nan=False)                     # the /runs/…/status body stays valid JSON
    (row,) = m.history("site1")
    assert row["hypervisor_signatures"] is None
    json.dumps(row, allow_nan=False)


@pytest.mark.parametrize("value", APP_VALUES, ids=range(len(APP_VALUES)))
def test_the_runs_list_without_a_manager_carries_the_fail_closed_reading(tmp_path, value):
    from app.console import Console
    from app.web_runs import _rows
    root, _ = _planted(tmp_path, value)
    (row,) = _rows(Console(runs_root=root, sites_root=tmp_path / "sites"), "site1")
    assert row["hypervisor_signatures"] is None
    json.dumps(row, allow_nan=False)


def test_a_well_formed_record_reaches_the_app_rows_as_read(tmp_path):
    from app.console import Console
    from app.manager import ScanManager
    from app.web_runs import _rows
    root, rd = _planted(tmp_path, EXPECTED_SIGS)
    m = ScanManager(root)
    assert m.status("site1", rd.name)["hypervisor_signatures"] == EXPECTED_SIGS
    assert m.history("site1")[0]["hypervisor_signatures"] == EXPECTED_SIGS
    assert _rows(Console(runs_root=root, sites_root=tmp_path / "sites"), "site1")[0]["hypervisor_signatures"] == EXPECTED_SIGS
