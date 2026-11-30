"""HYPERVISOR-CHECK-30N step 5 (review a3934e5d N3, plan v4 §10 §4): RunState.load reads run.json `hypervisor`
fail-closed. A bad field never shows a device as cleared, and any value still means "read once already"."""
import json

import pytest

from scanengine.run import RunState, StageState

A, B = "192.0.2.10", "192.0.2.11"
GOOD = {A: {"verdict": "cleared", "kinds": ["vmware"], "why": "clear-negative", "device": [A]},
        B: {"verdict": "confirmed", "kinds": ["proxmox"], "why": "about", "device": [B], "product": {"name": "PVE"}}}


def saved(tmp_path, hypervisor):
    s = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                 scanner_ip="192.0.2.6", privileged=False, stages={"ports": StageState(state="done")})
    s.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw["hypervisor"] = hypervisor
    (tmp_path / "run.json").write_text(json.dumps(raw))
    return RunState.load(tmp_path)


def test_a_good_record_loads_as_written(tmp_path):
    assert saved(tmp_path, GOOD).hypervisor == GOOD


def test_no_record_stays_none(tmp_path):
    assert saved(tmp_path, None).hypervisor is None


@pytest.mark.parametrize("bad", ["odd", [A], 3, True])
def test_a_record_that_is_not_a_mapping_loads_as_an_empty_one_still_read_once(tmp_path, bad):
    assert saved(tmp_path, bad).hypervisor == {}


@pytest.mark.parametrize("entry", [
    "cleared",                                                                   # not a mapping
    {"verdict": "CLEARED", "device": [A]},                                       # unknown verdict
    {"verdict": "cleared"},                                                      # no device
    {"verdict": "cleared", "device": "192.0.2.10"},                              # device not a list
    {"verdict": "cleared", "device": [B]},                                       # device without itself
    {"verdict": "cleared", "device": [A, 7]},                                    # device not all strings
    {"verdict": "cleared", "device": [A], "kinds": "vmware"},                    # kinds not a list
])
def test_an_entry_that_cannot_back_a_clear_loads_kept(tmp_path, entry):
    got = saved(tmp_path, {A: entry}).hypervisor[A]
    assert got["verdict"] == "kept" and got["why"] == "unreadable-record"


def test_a_key_that_is_not_an_address_string_is_dropped_and_a_good_entry_kept(tmp_path):
    got = saved(tmp_path, {"not-an-ip": GOOD[A], A: GOOD[A]}).hypervisor
    assert got == {A: GOOD[A]}


@pytest.mark.parametrize("verdict", ["reading", "kept", "confirmed"])
def test_other_verdicts_load_as_written(tmp_path, verdict):
    e = {"verdict": verdict, "kinds": ["vmware"], "why": "x", "device": [A]}
    assert saved(tmp_path, {A: e}).hypervisor == {A: e}
