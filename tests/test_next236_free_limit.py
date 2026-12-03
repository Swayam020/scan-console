"""NEXT 236 (pen 30 Nov; critical-reviewer b10-words NIT-2): Settings said a free run "stops after N hours" with N = today's
authority.FREE_RUN_MAX, not the limit in force when the run started. A free run now records that limit in run.json
(`free_run_hours`, schema 1.5, display only: the guard still enforces the Authority's not_after); the feed sends it with
`free_run_hours_recorded: true`. An older run (no field, or a field not a positive whole number) falls back to today's value with
`free_run_hours_recorded: false`, and Settings says the limit at the time was not recorded. Nothing here changes enforcement."""
import json

import pytest

import ui_fixture
from scanengine.authority import FREE_RUN_MAX
from scanengine.run import RUN_SCHEMA, RunState
from test_feedview import _snap
from test_uip_feed import ACK, _edit, _free

TODAY = int(FREE_RUN_MAX.total_seconds() // 3600)


def test_run_state_carries_the_limit_field_default_none():
    assert RUN_SCHEMA.startswith("1.") and int(RUN_SCHEMA.split(".")[1]) >= 6   # hv5e: 1.6 adds hypervisor; 1.7 fragile_tiers
    assert RunState.__dataclass_fields__["free_run_hours"].default is None


def test_the_feed_sends_the_recorded_limit(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: (_free(r), r.update(free_run_hours=6)))
    a = _snap(tmp_path, run_dir)["authorisation"]
    assert a["free_run_hours"] == 6 and a["free_run_hours_recorded"] is True, a


@pytest.mark.parametrize("bad", ["missing", None, 0, -8, "8", 8.5, True, [8]])
def test_an_older_or_odd_record_falls_back_to_todays_limit_said_as_not_recorded(tmp_path, bad):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: (_free(r), r.pop("free_run_hours", None) if bad == "missing" else r.update(free_run_hours=bad)))
    a = _snap(tmp_path, run_dir)["authorisation"]
    assert a["free_run_hours"] == TODAY and a["free_run_hours_recorded"] is False, (bad, a)


def test_the_limit_never_brings_the_block_back_without_its_record(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: (r.pop("authorisation", None), r.pop("engagement", None), r.update(free_run_hours=6)))
    assert _snap(tmp_path, run_dir)["authorisation"] is None


def test_feed_js_passes_the_flag_only_as_true():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "app/static/ui/feed.js").read_text()
    assert "free_run_hours_recorded: a.free_run_hours_recorded === true" in src


def test_a_recorded_limit_survives_a_save_and_load(tmp_path):
    """review b5aa8bdd NIT-4: every later writer (pipeline, rebuild, manager) loads and saves through RunState"""
    state = RunState(id="20261130_010000", range="192.0.2.0/24", profile="quick", started="2026-11-30T01:00:00+05:30",
                     scanner_ip=None, privileged=False, stages={}, free_run_hours=8)
    state.save(tmp_path)
    assert json.loads((tmp_path / "run.json").read_text())["free_run_hours"] == 8
    assert RunState.load(tmp_path).free_run_hours == 8
