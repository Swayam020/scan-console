"""NEXT 190 (b): `scan run` started by hand refuses while any run folder under the runs root holds the console's
stop-not-confirmed marker (option B, pen 28 Nov). Before the run folder exists; the marker is never removed; its own
override, --despite-unconfirmed-stop, is recorded in pre_run_gaps; --allow-gaps does NOT override it."""
import os

import pytest

from app.manager import STOP_MARKER as CONSOLE_MARKER
from scanengine import cli
from test_cli import (DOCTOR_INFOS, SITE, approve, fresh_kb, planted_runs, recorded_gaps, run_args, stub_pipeline,
                      GONE, HOST_SCOPES, NAME, NAME_IP, target_args, use_site)
from test_quickstart import acknowledged_and_run, fresh, quiet_network, run_folders  # noqa: F401  (fresh: a fixture)
from test_quickstart_json import quick_json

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
    assert f"remove {marker} by hand" in err                       # review S1: the file read, so the runs root shows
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


def test_the_runs_root_is_the_one_the_console_hands_the_engine(tmp_path, monkeypatch, capsys):
    """review S3: the console sets SCAN_RUNS_DIR for the engine it launches; a marker there refuses although the
    module's own RUNS holds none (a console on a non-default --runs)."""
    _ready(tmp_path, monkeypatch)                                 # cli.RUNS = tmp_path/runs, no marker in it
    elsewhere = tmp_path / "elsewhere"
    marker = _mark(elsewhere, SITE)
    monkeypatch.setenv("SCAN_RUNS_DIR", str(elsewhere))
    seen = stub_pipeline(monkeypatch)
    capsys.readouterr()
    assert cli.main(run_args()) == 2
    assert f"remove {marker} by hand" in capsys.readouterr().err and "ctx" not in seen


def _record(monkeypatch, asked):
    monkeypatch.setattr(cli, "resolver", lambda name: asked.append(("dns", name)) or [NAME_IP])
    monkeypatch.setattr(cli.tools, "inventory",
                        lambda search=None, probe=False: asked.append(("inventory", probe)) or dict(DOCTOR_INFOS))
    monkeypatch.setattr(cli, "_redetect_env", lambda *a, **k: asked.append(("env",)))


@pytest.mark.parametrize("marked", [False, True], ids=["no-marker-control", "marker"])
def test_refused_before_any_name_lookup_tool_probe_or_env_reread(tmp_path, monkeypatch, marked):
    """review S2: the gate comes first: no DNS for a --target name, no tool inventory, no env.json re-read. The control
    (no marker) shows the same run does ask DNS and probe the tools, so the empty list means the gate stopped it."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, scopes=HOST_SCOPES)
    approve(site, ranges=[], hosts=(NAME, GONE))
    fresh_kb(monkeypatch)
    if marked:
        _mark(tmp_path / "runs", "other")
    asked = []
    _record(monkeypatch, asked)
    stub_pipeline(monkeypatch)
    rc = cli.main(target_args([NAME]))
    if marked:
        assert rc == 2 and asked == []
    else:
        assert ("dns", NAME) in asked and any(x[0] == "inventory" for x in asked)


def test_quickstart_refuses_through_the_same_gate(fresh, monkeypatch, capsys):
    """review S3 / the design note: quickstart runs through cmd_run, so a marker refuses it too (rc 2, nothing run)."""
    runs = quiet_network(monkeypatch)
    acknowledged_and_run(fresh, monkeypatch, capsys)
    count = len(runs)
    folders = run_folders(fresh)
    _mark(fresh / "runs", "other")
    rc, doc, err = quick_json(capsys)
    assert rc == 2 and len(runs) == count and run_folders(fresh) == folders
    assert "its stop was not confirmed" in err + " ".join(map(str, doc["refusals"]))
