"""NEXT 190 (b): `scan run` started by hand refuses while any run folder under the runs root holds the console's
stop-not-confirmed marker (option B, pen 28 Nov). Before the run folder exists; the marker is never removed; its own
override, --despite-unconfirmed-stop, is recorded in pre_run_gaps; --allow-gaps does NOT override it."""
import os

import pytest

from app.manager import STOP_MARKER as CONSOLE_MARKER
from scanengine import cli
from test_cli import (DOCTOR_INFOS, SITE, approve, fresh_kb, planted_runs, recorded_gaps, run_args, stub_pipeline,
                      use_site)

OLD = "20261101_090000"           # a fake earlier run id


def _ready(tmp_path, monkeypatch):
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    fresh_kb(monkeypatch)
    return tmp_path / "runs"


def _mark(root, site, run=OLD, kind="file"):
    folder = root / site / run
    folder.mkdir(parents=True, exist_ok=True)
    marker = folder / cli.STOP_MARKER
    if kind == "file":
        marker.write_text("tools\n")
    elif kind == "symlink":
        os.symlink(folder / "elsewhere", marker)
    else:
        marker.mkdir()
    return marker


def test_the_engine_reads_the_console_s_own_marker_name():
    assert cli.STOP_MARKER == CONSOLE_MARKER


@pytest.mark.parametrize("where", [SITE, "other"], ids=["same-site", "another-site"])
def test_a_marker_on_any_site_refuses_before_the_run_folder_and_stays(tmp_path, monkeypatch, capsys, where):
    root = _ready(tmp_path, monkeypatch)
    marker = _mark(root, where)
    seen = stub_pipeline(monkeypatch)
    capsys.readouterr()
    assert cli.main(run_args()) == 2
    err = capsys.readouterr().err
    assert f"run {where}/{OLD}: its stop was not confirmed" in err and "--despite-unconfirmed-stop" in err
    assert "ctx" not in seen                                       # no stage ran
    assert planted_runs(tmp_path) == ([OLD] if where == SITE else [])   # no new run folder
    assert not (root / SITE / "audit.jsonl").exists()
    assert marker.is_file()                                        # never removed


def test_allow_gaps_does_not_override_the_marker(tmp_path, monkeypatch):
    root = _ready(tmp_path, monkeypatch)
    marker = _mark(root, SITE)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--allow-gaps")) == 2
    assert "ctx" not in seen and planted_runs(tmp_path) == [OLD] and marker.is_file()


def test_the_override_starts_the_run_and_records_it_once_per_marked_run(tmp_path, monkeypatch):
    root = _ready(tmp_path, monkeypatch)
    m1, m2 = _mark(root, SITE), _mark(root, "other", "20261102_090000")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--despite-unconfirmed-stop")) == 0
    gaps = recorded_gaps(seen)
    assert [g for g in gaps if "stop not confirmed" in g] == [
        f"started despite: a stop not confirmed on {SITE}/{OLD}",
        "started despite: a stop not confirmed on other/20261102_090000"]          # sorted: lab, then other
    assert m1.is_file() and m2.is_file()                          # the override removes nothing either


@pytest.mark.parametrize("kind", ["symlink", "folder"])
def test_a_link_or_a_folder_of_that_name_is_no_marker(tmp_path, monkeypatch, kind):
    root = _ready(tmp_path, monkeypatch)
    _mark(root, SITE, kind=kind)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert not [g for g in recorded_gaps(seen) if "stop not confirmed" in g]


def test_no_marker_starts_with_no_marker_gap(tmp_path, monkeypatch):
    _ready(tmp_path, monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert not [g for g in recorded_gaps(seen) if "stop not confirmed" in g]


def test_the_walk_skips_bad_names_and_symlinked_folders(tmp_path):
    root = tmp_path / "runs"
    _mark(root, "Bad Name")                                       # fails NAME_RE
    _mark(root, SITE, "not-a-run-id")                             # fails RUN_ID_RE
    outside = tmp_path / "outside" / OLD
    outside.mkdir(parents=True)
    (outside / cli.STOP_MARKER).write_text("x\n")
    os.symlink(tmp_path / "outside", root / "linked")             # a symlinked site folder
    os.symlink(outside, root / SITE / "20261103_090000")          # a symlinked run folder
    assert cli.unconfirmed_stops(root) == []
    assert cli.unconfirmed_stops(tmp_path / "absent") == []
    _mark(root, SITE)
    assert cli.unconfirmed_stops(root) == [f"{SITE}/{OLD}"]


def test_the_usage_text_names_the_override_and_says_allow_gaps_is_not_it():
    doc = " ".join(cli.__doc__.split())
    assert "[--run-id ID] [--despite-unconfirmed-stop]" in doc
    assert "--despite-unconfirmed-stop (never --allow-gaps) starts anyway" in doc
