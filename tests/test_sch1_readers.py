"""SCH1 follow-up (vm6a review of 4770a1a): the four helpers that read run.json raw refuse a run.json of
a newer major (or a malformed schema_version) the same way they refuse an unreadable one, and still read
a 1.x run. Each helper's own 'unreadable' answer is what a newer run gets."""
import json

import pytest

from app import web_runs
from scanengine import accuracy, analyse, inventory

STARTED = "2026-11-20T10:00:00+05:30"


def _run(tmp_path, version):
    run_dir = tmp_path / "20261120_100000"
    run_dir.mkdir()
    raw = {"started": STARTED, "profile": "quick", "state": "done", "engine_commit": "abc1234",
           "pre_run_gaps": ["nuclei"]}
    if version is not None:
        raw["schema_version"] = version
    (run_dir / "run.json").write_text(json.dumps(raw), encoding="utf-8")
    return run_dir


@pytest.mark.parametrize("version", ["2.0", "1", "x.y"])
def test_a_newer_or_malformed_run_reads_as_unreadable(tmp_path, version):
    run_dir = _run(tmp_path, version)
    assert inventory._run_reference(run_dir) is None
    assert analyse._run_record(run_dir) == {}
    assert web_runs._gaps_as_recorded({"pre_run_gaps": []}, run_dir) == []
    assert accuracy._run_meta(run_dir) == {"started": None, "profile": None, "state": None,
                                           "engine_commit": None}


@pytest.mark.parametrize("version", [None, "1.0", "1.1", "1.9"])
def test_a_1x_run_still_reads(tmp_path, version):
    run_dir = _run(tmp_path, version)
    assert inventory._run_reference(run_dir) is not None
    assert analyse._run_record(run_dir)["started"] == STARTED
    assert web_runs._gaps_as_recorded({"pre_run_gaps": []}, run_dir) == ["nuclei"]
    assert accuracy._run_meta(run_dir)["engine_commit"] == "abc1234"
