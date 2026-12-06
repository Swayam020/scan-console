"""NEXT 514 (4 Dec scan check S2): the scanner's own load is recorded at each stage start and named in
section 7 when it was above the scanning computer's core count.

The VM's load average was about one per core during the checked run, yet run.json and the report
said nothing: a slow or timeout-prone run could not be told from a clean one. The load average
(1/5/15 min) and the core count are now read at each scan stage's start into that stage's counts,
and section 7 says so when any average was above the cores. Documentation addresses only; the
clock and the load reader are fakes (no load generators, no real waiting).
"""
import json
import math
import re
from pathlib import Path

import pytest

from helpers import make_ctx
from scanengine import loadavg, pipeline, report
from scanengine.pipeline import run_pipeline
from scanengine.run import RUN_SCHEMA, RunState, StageState
from scanengine.stages import StageResult

LOAD = {"load_1m": 6.2, "load_5m": 5.1, "load_15m": 4.8, "load_cores": 4}


def ok(counts=None):
    return lambda ctx: StageResult("done", counts=counts or {})


# --- the load reader ---------------------------------------------------------------------------------

def test_the_three_averages_and_cores_are_read():
    got = loadavg.snapshot(loadavg=lambda: (0.5, 1.25, 2.0), cpus=lambda: 4)
    assert got == {"load_1m": 0.5, "load_5m": 1.25, "load_15m": 2.0, "load_cores": 4}


def test_the_values_are_rounded_to_two_decimals():
    got = loadavg.snapshot(loadavg=lambda: (1.234, 5.678, 9.999), cpus=lambda: 2)
    assert got == {"load_1m": 1.23, "load_5m": 5.68, "load_15m": 10.0, "load_cores": 2}


def test_load_without_a_core_count_is_still_recorded():
    assert loadavg.snapshot(loadavg=lambda: (1.0, 2.0, 3.0), cpus=lambda: None) == {
        "load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0}


@pytest.mark.parametrize("bad", [
    None, "1.0 2.0 3.0", (1.0, 2.0), (1.0, 2.0, 3.0, 4.0), [1.0, 2.0],
    ("1.0", 2.0, 3.0), (True, 2.0, 3.0), (-0.1, 2.0, 3.0),
    (math.nan, 2.0, 3.0), (math.inf, 2.0, 3.0),
])
def test_an_unreadable_load_average_is_no_record(bad):
    assert loadavg.snapshot(loadavg=lambda: bad, cpus=lambda: 4) == {}


def test_a_load_reader_that_raises_is_no_record():
    def boom():
        raise OSError("no load average on this host")
    assert loadavg.snapshot(loadavg=boom, cpus=lambda: 4) == {}
    assert loadavg.snapshot(loadavg=lambda: (1.0, 2.0, 3.0), cpus=boom) == {
        "load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0}


@pytest.mark.parametrize("bad", [0, -2, True, 1.5, "8", None])
def test_an_unusable_core_count_is_left_out(bad):
    got = loadavg.snapshot(loadavg=lambda: (1.0, 2.0, 3.0), cpus=lambda: bad)
    assert got == {"load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0}


# --- reading a recorded value back (fail closed) ------------------------------------------------------

def test_recorded_reads_only_finite_non_negative_numbers():
    loads, cores = loadavg.recorded(LOAD)
    assert loads == {"load_1m": 6.2, "load_5m": 5.1, "load_15m": 4.8} and cores == 4
    loads, cores = loadavg.recorded({"load_1m": 6, "load_5m": "x", "load_15m": -1, "load_cores": 4})
    assert loads == {} and cores is None       # one odd value: no record at all, never a partial one
    loads, cores = loadavg.recorded({"load_1m": True, "load_5m": math.inf, "load_15m": math.nan})
    assert loads == {} and cores is None


@pytest.mark.parametrize("bad", [None, [], "x", 3])
def test_recorded_never_raises_on_an_odd_counts_value(bad):
    assert loadavg.recorded(bad) == ({}, None)


@pytest.mark.parametrize("bad_cores", [0, -1, True, 1.5, "8"])
def test_a_bad_core_count_keeps_the_load_but_says_no_cores(bad_cores):
    got = loadavg.recorded({"load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0, "load_cores": bad_cores})
    assert got == ({"load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0}, None)


def test_above_cores_names_each_average_that_exceeded_it():
    assert loadavg.above_cores({"load_1m": 1.0, "load_5m": 5.0, "load_15m": 4.0, "load_cores": 4}) == [
        ("5 min", 5.0)]
    assert loadavg.above_cores({"load_1m": 1.0, "load_5m": 2.0, "load_15m": 3.0, "load_cores": 4}) == []
    assert loadavg.above_cores({"load_1m": 9.0, "load_5m": 1.0, "load_15m": 1.0,
                            "load_cores": 4}) == [("1 min", 9.0)]
    assert loadavg.above_cores({"load_1m": 9.0}) == []          # no cores: no claim


def test_adding_load_counts_does_not_change_the_run_schema():
    """The readings ride in the stages' free-form counts: no new run.json key, no schema bump."""
    assert RUN_SCHEMA.startswith("1.")
    assert not {"load_1m", "load_5m", "load_15m", "load_cores"} & set(RunState.__dataclass_fields__)


# --- the pipeline records at each stage start ---------------------------------------------------------

def test_every_started_scan_stage_records_the_load(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover", "ports", "wazuh"]), make_ctx(run), {},
                         {"discover": ok({"live": 1}), "ports": ok(), "wazuh": ok()})
    for name in ("discover", "ports", "wazuh", "analyse"):
        assert state.stages[name].counts["load_1m"] == 6.2, name
        assert state.stages[name].counts["load_cores"] == 4, name
    saved = json.loads((run / "run.json").read_text())
    for name in ("discover", "ports", "wazuh", "analyse"):
        assert saved["stages"][name]["counts"]["load_5m"] == 5.1, name
    assert RunState.load(run).stages["ports"].counts["load_15m"] == 4.8


def test_load_survives_a_mid_stage_count_replacement_and_the_final_one(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = setup(tmp_path)
    seen = {}

    def discover(ctx):
        ctx.report_counts({"live": 3})
        seen.update(json.loads((run / "run.json").read_text())["stages"]["discover"]["counts"])
        return StageResult("done", counts={"live": 3, "tcp": 1})

    state = run_pipeline(new_state(["discover"]), make_ctx(run), {}, {"discover": discover})
    assert seen["load_1m"] == 6.2 and seen["live"] == 3
    assert state.stages["discover"].counts["load_15m"] == 4.8
    assert state.stages["discover"].counts["tcp"] == 1


def test_run_json_round_trips_the_stage_load_through_the_engine_loader(tmp_path):
    """The readings are inside counts (not new stage keys), so an older engine's StageState loader
    reads the file and an older run.json (no load) reads as before."""
    path = tmp_path / "run"
    path.mkdir()
    state = RunState(id="r", range="192.0.2.0/24", profile="quick", started="2026-11-12T14:50:00+05:30",
                     scanner_ip=None, privileged=False,
                     stages={"discover": StageState(state="done", counts=dict(LOAD))})
    state.save(path)
    assert RunState.load(path) == state
    raw = json.loads((path / "run.json").read_text())
    # an older engine's loader: only the StageState fields it knows, and counts untouched
    old = {k: v for k, v in raw["stages"]["discover"].items()
           if k in {"state", "reason", "started", "finished", "progress", "counts"}}
    assert old["counts"] == LOAD


def test_load_is_kept_when_a_stage_fails(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup

    def boom(ctx):
        raise RuntimeError("tool broke")

    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover"]), make_ctx(run), {}, {"discover": boom})
    assert state.stages["discover"].state == "failed"
    assert state.stages["discover"].counts["load_1m"] == 6.2


def test_analyse_failure_keeps_the_load_and_the_failure(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    monkeypatch.setattr(pipeline, "analyse",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("torn artefact")))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover"]), make_ctx(run), {}, {"discover": ok()})
    assert state.stages["analyse"].state == "failed"
    assert "torn artefact" in state.stages["analyse"].reason
    assert state.stages["analyse"].counts["load_1m"] == 6.2


def test_a_non_mapping_vulns_result_is_not_a_new_failure_and_its_start_load_stays(tmp_path, monkeypatch):
    """NEXT 513: the stage's final counts are a dict of the timing keys whatever the lookup
    returned. A non-mapping result is not turned into a failure, and the load recorded at the
    stage's start stays in that final record (merged with 513's keys, never dropped)."""
    from test_pipeline import new_state, setup
    from scanengine.vulns import VulnsResult
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    monkeypatch.setattr(pipeline.vulns, "run_vulns",
                        lambda *a, **k: VulnsResult("done", counts=None))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["vulns"]), make_ctx(run), {}, {"discover": ok()})
    counts = state.stages["vulns"].counts
    assert state.stages["vulns"].state == "done"
    assert isinstance(counts, dict) and counts["load_1m"] == 6.2 and counts["load_cores"] == 4
    assert "inventory_build_s" in counts and "lookup_s" in counts


def test_a_stage_that_never_starts_records_no_load(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover", "ports"]), make_ctx(run), {},
                         {"discover": lambda ctx: StageResult("failed", reason="no"),
                          "ports": ok()})
    assert state.stages["ports"].state == "skipped"
    assert "load_1m" not in (state.stages["ports"].counts or {})


def test_a_load_read_that_raises_never_stops_or_changes_a_stage(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup

    def boom():
        raise OSError("no /proc on this host")

    monkeypatch.setattr(pipeline.loadavg, "snapshot", boom)
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover"]), make_ctx(run), {}, {"discover": ok({"live": 2})})
    assert state.state == "done" and state.stages["discover"].state == "done"
    assert state.stages["discover"].counts["live"] == 2
    assert not {"load_1m", "load_5m", "load_15m", "load_cores"} & set(state.stages["discover"].counts)


def test_the_vulns_step_records_load_too(tmp_path, monkeypatch):
    from helpers import make_scope
    from vuln_fixture import plant_run
    from scanengine import cli

    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = plant_run(tmp_path / "run")
    RunState(id="run", range="192.0.2.0/24", profile="standard", started="2026-11-13T10:00:00+05:30",
             scanner_ip=None, privileged=False, stages={}, state="done").save(run)
    cli._vulns_step(run, make_scope(["192.0.2.0/24"]), {})
    counts = RunState.load(run).stages["vulns"].counts
    assert counts["load_1m"] == 6.2 and counts["load_cores"] == 4


def test_the_recorded_load_reaches_the_feed_and_is_hidden_by_the_one_tuple(tmp_path, monkeypatch):
    """r1 (suite red, test_next275 BASE_SHA_9): the load values live in the run.json stage counts
    and the feed's stage counts; the feed's hidden list is the one shared tuple, so every stage
    count reader leaves them out (the Analyst pipeline's Counts panel, the run page, the report).
    That tuple is exactly what test_next275's six snapshot pins hash, which is why they move."""
    from app.feedview import FileMemo, snapshot
    from app.manager import ScanManager
    from scanengine.run import COUNTS_NOT_SHOWN
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    site_dir = tmp_path / "runs" / "lab"
    site_dir.mkdir(parents=True)
    run = setup(site_dir)
    state = run_pipeline(new_state(["vulns"]), make_ctx(run), {}, {"discover": ok()})
    counts = state.stages["vulns"].counts
    assert {k: counts[k] for k in LOAD} == LOAD          # recorded in run.json's stage counts
    status = ScanManager(run.parents[1]).status(run.parent.name, run.name)
    assert {k: status["stages"]["vulns"]["counts"][k] for k in LOAD} == LOAD
    sites = tmp_path / "sites"
    sites.mkdir()
    snap = snapshot(run.parents[1], run.parent.name, run.name, status, memo=FileMemo(), sites_root=sites)
    assert {k: snap["stages"]["vulns"]["counts"][k] for k in LOAD} == LOAD
    assert set(LOAD) <= set(COUNTS_NOT_SHOWN)
    assert snap["meta"]["counts_not_shown"] == list(COUNTS_NOT_SHOWN)


def test_the_pipeline_vulns_stage_keeps_the_load_over_its_own_result(tmp_path, monkeypatch):
    from test_pipeline import new_state, setup
    monkeypatch.setattr(pipeline.loadavg, "snapshot", lambda: dict(LOAD))
    run = setup(tmp_path)
    state = run_pipeline(new_state(["vulns"]), make_ctx(run), {}, {"discover": ok()})
    counts = state.stages["vulns"].counts
    assert counts["load_1m"] == 6.2 and counts["load_cores"] == 4
    # a skipped lookup (no KB) still records the load it started under
    assert state.stages["vulns"].state == "skipped" and "load_5m" in counts


# --- section 7 ---------------------------------------------------------------------------------------

def _report_ctx(tmp_path, stages):
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.site import load_site
    make_site(tmp_path)
    run = plant(tmp_path, stages=stages, artefacts=dict(__import__("test_report_context").FULL))
    return report.build_context(run, load_site(SITE, root=tmp_path), NOW)


def test_section_7_names_the_stages_that_started_above_the_cores(tmp_path):
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {
        "discover": StageState(state="done", counts=dict(LOAD)),
        "ports": StageState(state="done", counts={"load_1m": 1.0, "load_5m": 1.5, "load_15m": 2.0,
                                                  "load_cores": 4}),
        "analyse": StageState(state="done", counts={"load_1m": 9.0, "load_5m": 3.0, "load_15m": 2.0,
                                                    "load_cores": 4}),
    }
    ctx = report.build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW)
    got = ctx["method"]["scanner_load"]
    assert [r["name"] for r in got["rows"]] == ["discover", "analyse"]
    assert got["rows"][0]["above"] == ["1 min", "5 min", "15 min"]
    assert got["rows"][1]["above"] == ["1 min"]
    assert got["sentence"] == (
        "Scanner load: one or more of the scanning computer's load averages were above its core count "
        "at the start of "
        "discover: 6.20 (1 min), 5.10 (5 min), 4.80 (15 min) on 4 cores; at the start of analyse: "
        "9.00 (1 min), 3.00 (5 min), 2.00 (15 min) on 4 cores. A stage that ran slowly or timed out "
        "may have been slowed by the load on the scanning computer as well as by the network.")
    html = report.render_main(ctx)
    method = re.search(r'<section class="page" id="method">(.*?)</section>', html, re.S).group(1)
    from html import unescape
    text = " ".join(unescape(re.sub(r"<[^>]+>", " ", method)).split())
    assert 'id="scanner-load"' in method
    assert got["sentence"] in text


def test_section_7_says_nothing_when_load_stayed_within_the_cores(tmp_path):
    stages = {"discover": StageState(state="done", counts={"load_1m": 4.0, "load_5m": 4.0,
                                                           "load_15m": 4.0, "load_cores": 4})}
    ctx = _report_ctx(tmp_path, stages)
    assert ctx["method"]["scanner_load"] is None
    assert 'id="scanner-load"' not in report.render_main(ctx)


def test_section_7_says_nothing_without_a_complete_record(tmp_path):
    for i, counts in enumerate(({}, {"load_1m": 9.0}, {"load_1m": 9.0, "load_cores": 4, "load_5m": "x"},
                                {"load_1m": 9.0, "load_cores": 0})):
        stages = {"discover": StageState(state="done", counts=counts)}
        ctx = _report_ctx(tmp_path / f"case{i}", stages)
        assert ctx["method"]["scanner_load"] is None, counts


def test_post_stages_do_not_make_a_scanner_load_line(tmp_path):
    stages = {"analyst": StageState(state="done", counts=dict(LOAD)),
              "report": StageState(state="done", counts=dict(LOAD))}
    ctx = _report_ctx(tmp_path, stages)
    assert ctx["method"]["scanner_load"] is None


def test_one_core_reads_as_singular_and_a_bad_load_records_nothing():
    got = report._scanner_load(RunState(
        id="r", range="192.0.2.0/24", profile="quick", started="2026-11-12T14:50:00+05:30",
        scanner_ip=None, privileged=False,
        stages={"tls": StageState(state="done", counts={"load_1m": 2.0, "load_5m": 1.0,
                                                       "load_15m": 1.0, "load_cores": 1})}))
    assert "on 1 core." in got["sentence"] and "on 1 cores" not in got["sentence"]
    for bad in ({"load_1m": "9", "load_5m": 1.0, "load_15m": 1.0, "load_cores": 4},
                {"load_1m": -1, "load_5m": 1.0, "load_15m": 1.0, "load_cores": 4},
                {"load_1m": True, "load_5m": 1.0, "load_15m": 1.0, "load_cores": 4}):
        assert report._scanner_load(RunState(
            id="r", range="192.0.2.0/24", profile="quick", started="x", scanner_ip=None,
            privileged=False, stages={"tls": StageState(state="done", counts=bad)})) is None


def test_the_sentence_is_plain_and_never_claims_the_network_was_slow():
    got = report._scanner_load(RunState(
        id="r", range="192.0.2.0/24", profile="quick", started="2026-11-12T14:50:00+05:30",
        scanner_ip=None, privileged=False,
        stages={"tls": StageState(state="done", counts={"load_1m": 8.0, "load_5m": 1.0,
                                                       "load_15m": 1.0, "load_cores": 4})}))
    assert "as well as by the network" in got["sentence"]
    assert "above its core count" in got["sentence"]
    assert "timed out" in got["sentence"]


# --- the raw keys stay out of every stage-count reader -------------------------------------------------

def test_load_keys_are_in_the_one_hidden_tuple_and_its_js_twin():
    from scanengine.run import COUNTS_NOT_SHOWN
    keys = {"load_1m", "load_5m", "load_15m", "load_cores"}
    assert keys <= set(COUNTS_NOT_SHOWN)
    from app.views import HIDDEN_COUNTS
    assert set(HIDDEN_COUNTS) == set(COUNTS_NOT_SHOWN)
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "app.js").read_text()
    listed = set(re.findall(r'"([^"]+)"', re.search(r"const HIDDEN_COUNTS = \[([^\]]*)\]", js).group(1)))
    assert listed == set(COUNTS_NOT_SHOWN)
    assert keys <= listed


def test_the_cli_stage_line_and_both_report_pages_leave_the_raw_load_keys_out(tmp_path):
    from scanengine import cli
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.site import load_site
    line = cli.stage_line("discover", StageState("done", counts={"live": 3, **LOAD}))
    assert "load_" not in line and "'live': 3" in line
    make_site(tmp_path)
    stages = {"discover": StageState(state="done", counts={"live": 3, **LOAD})}
    ctx = report.build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW)
    main, annex = report.render_main(ctx), report.render_annex(ctx)
    for page in (main, annex):
        assert "load_1m=" not in page and "load_cores=" not in page
    assert "6.20 (1 min)" in main          # the section 7 line is the one place the values are shown
    assert "6.2" not in annex