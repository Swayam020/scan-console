"""Scan-speed Task 13 (Z0 budget): each stage's time estimate against its actual time.

`scanengine.estimate.estimate(stage, counts_in, intensity)` gives seconds from the counts a stage
starts with, every rate read from the same functions the guard injects (so a rate change moves the
estimate). The pipeline records `estimate_s` at stage start and `actual_s` at stage end in the
stage's free-form counts; the run page words both and the report appendix flags a stage over twice
its estimate. Counts are office-like and 1,000-device-like (spec 3, 4, 6.7); addresses are RFC 5737.
"""
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from helpers import make_ctx
from scanengine import pipeline
from scanengine.estimate import estimate, over_twice
from scanengine.intensity import SCALE, TODAY
from scanengine.pipeline import run_pipeline
from scanengine.run import RunState, StageState
from scanengine.stages import StageResult

CONFIG = Path(__file__).resolve().parents[1] / "config"
# spec 3 / 4: the office /24 has 75 live, 54 with open ports; the 1,000-device network is 13x that
OFFICE = {"discover": {"targets": 254}, "ports": {"hosts": 75, "ports": 1000, "naabu": True},
          "versions": {"with_open": 54}, "web": {"with_open": 54, "web_split": True},
          "tls": {"with_open": 54}}
THOUSAND = {"discover": {"targets": 1024}, "ports": {"hosts": 1000, "ports": 1000, "naabu": True},
            "versions": {"with_open": 700}, "web": {"with_open": 700, "web_split": True},
            "tls": {"with_open": 700}}


def total(counts: dict, i) -> int:
    return sum(estimate(stage, c, i) for stage, c in counts.items())


def test_office_like_counts_estimate_under_15_min_total():
    assert total(OFFICE, SCALE) < 15 * 60
    assert total(OFFICE, SCALE) > 5 * 60            # spec 6.7 says 10 to 12 min: not a trivial number


def test_thousand_device_counts_under_2h_at_scale():
    assert total(THOUSAND, SCALE) < 2 * 3600
    assert total(THOUSAND, SCALE) > 3600            # spec 6.7: about 1 h 50 min


def test_flag_when_over_twice():
    assert over_twice(100, 201) is True
    assert over_twice(100, 200) is False
    assert over_twice(100, 90) is False


def test_no_flag_without_estimate():
    assert estimate("smb", {"with_open": 54}, SCALE) is None
    assert estimate("wazuh", {}, SCALE) is None
    assert over_twice(None, 9999) is False
    assert estimate("ports", {}, SCALE) is None     # a missing upstream count is no estimate either


def test_estimate_follows_intensity_rate():
    slow = replace(SCALE, port_rate=500)
    fast = estimate("ports", OFFICE["ports"], SCALE)
    assert estimate("ports", OFFICE["ports"], slow) > fast
    nobody = {**OFFICE["ports"], "naabu": False}
    assert estimate("ports", nobody, slow) > estimate("ports", nobody, SCALE)
    # the sweep is bound by the per-device cap of its hostgroup (R19): a site that lowers it is slower
    quiet = replace(SCALE, port_device_rate=1)
    assert estimate("discover", {"targets": 5000}, quiet) > estimate("discover", {"targets": 5000},
                                                                     SCALE)
    assert estimate("web", OFFICE["web"], replace(SCALE, web_rps=100, web_device_rps=10)) \
        > estimate("web", OFFICE["web"], SCALE)
    assert estimate("tls", OFFICE["tls"], replace(SCALE, tls_parallel=1)) \
        > estimate("tls", OFFICE["tls"], SCALE)
    assert estimate("versions", OFFICE["versions"], replace(SCALE, versions_parallel=2)) \
        > estimate("versions", OFFICE["versions"], SCALE)


def test_today_models_the_single_calls_it_makes():
    # one -sV call and one nuclei -as run (spec 3): about 6 min and about 40 min on the office /24
    assert 4 * 60 <= estimate("versions", OFFICE["versions"], TODAY) <= 10 * 60
    today_web = estimate("web", {**OFFICE["web"], "web_split": False}, TODAY)
    assert 30 * 60 <= today_web <= 55 * 60
    # the R18 fallback under scale is that same -as path
    assert estimate("web", {**OFFICE["web"], "web_split": False}, SCALE) > estimate(
        "web", OFFICE["web"], SCALE)


def test_nmap_fallback_is_estimated_separately():
    full = {"hosts": 75, "ports": "full", "naabu": True}
    # without naabu nmap scans the top 1,000 only (ports.NMAP_TOP_MAX), so "full" is far shorter
    assert estimate("ports", {**full, "naabu": False}, SCALE) < estimate("ports", full, SCALE)
    # and it is bound by the lone nmap rate: a lower per-device cap slows it (R19), not naabu's path
    quiet = replace(SCALE, port_device_rate=1)
    nmap = {**OFFICE["ports"], "naabu": False, "hosts": 10}
    assert estimate("ports", nmap, quiet) > estimate("ports", nmap, SCALE)


# --- the pipeline records both numbers -----------------------------------------------------------

def new_state(stages):
    return RunState(id="20261112_145000", range="192.0.2.0/29", profile="standard",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
                    stages={s: StageState() for s in [*stages, "analyse"]})


def setup(tmp_path):
    run = tmp_path / "20261112_145000"
    run.mkdir()
    (run / "rules.yml").write_text((CONFIG / "rules.yml").read_text())
    return run


def clock(monkeypatch, step):
    """now_iso advances `step` seconds on every call."""
    from datetime import datetime, timedelta, timezone
    t = {"n": 0}

    def fake():
        t["n"] += 1
        return (datetime(2026, 11, 12, 14, 50, tzinfo=timezone.utc)
                + timedelta(seconds=step * t["n"])).isoformat(timespec="seconds")
    monkeypatch.setattr(pipeline, "now_iso", fake)


def saved(run, name):
    return json.loads((run / "run.json").read_text())["stages"][name]["counts"]


def test_counts_survive_stage_replacing_counts(tmp_path):
    run = setup(tmp_path)

    def discover(ctx):
        return StageResult("done", counts={"targets": 254, "live": 75})

    def ports(ctx):
        ctx.report_counts({"hosts": 75})                  # mid-stage: replaces stage.counts today
        assert ctx.report_counts is not None
        return StageResult("done", counts={"hosts": 75, "with_open": 54, "open_ports": 300})

    state = run_pipeline(new_state(["discover", "ports"]),
                         make_ctx(run, intensity=SCALE, profile={"top_ports": 1000}), {},
                         {"discover": discover, "ports": ports})
    counts = state.stages["ports"].counts
    assert counts["with_open"] == 54 and counts["estimate_s"] > 0 and "actual_s" in counts
    assert saved(run, "ports") == counts
    assert state.stages["discover"].counts["estimate_s"] > 0


def test_estimate_survives_a_mid_stage_report(tmp_path):
    run = setup(tmp_path)
    seen = {}

    def discover(ctx):
        return StageResult("done", counts={"targets": 6, "live": 3})

    def ports(ctx):
        ctx.report_counts({"hosts": 3})
        seen["mid"] = saved(run, "ports")
        return StageResult("done", counts={"hosts": 3})

    run_pipeline(new_state(["discover", "ports"]),
                 make_ctx(run, intensity=SCALE, profile={"top_ports": 100}), {},
                 {"discover": discover, "ports": ports})
    assert seen["mid"]["hosts"] == 3 and seen["mid"]["estimate_s"] > 0


@pytest.mark.parametrize("how", ["raise", "stop", "refuse"])
def test_actual_recorded_on_failed_stage(tmp_path, monkeypatch, how):
    from scanengine.grammar import Refused
    from scanengine.guard import Stopped
    clock(monkeypatch, 7)
    run = setup(tmp_path)

    def discover(ctx):
        return StageResult("done", counts={"targets": 6, "live": 3})

    def ports(ctx):
        if how == "stop":
            raise Stopped("stopped by user")
        raise Refused("no") if how == "refuse" else RuntimeError("boom")

    state = run_pipeline(new_state(["discover", "ports"]),
                         make_ctx(run, intensity=SCALE, profile={"top_ports": 100}), {},
                         {"discover": discover, "ports": ports})
    stage = state.stages["ports"]
    assert stage.state in ("failed", "stopped")
    assert stage.counts["estimate_s"] > 0 and stage.counts["actual_s"] == 7
    assert saved(run, "ports") == stage.counts


def test_no_estimate_key_for_a_stage_without_a_model(tmp_path):
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover", "wazuh"]), make_ctx(run, intensity=SCALE), {},
                         {"discover": lambda c: StageResult("done", counts={"live": 3}),
                          "wazuh": lambda c: StageResult("done", counts={"alerts": 0})})
    assert "estimate_s" not in state.stages["wazuh"].counts
    assert "actual_s" in state.stages["wazuh"].counts


def test_schema_and_readers_accept_the_new_keys(tmp_path):
    from scanengine.run import check_schema
    run = setup(tmp_path)
    run_pipeline(new_state(["discover"]), make_ctx(run, intensity=SCALE), {},
                 {"discover": lambda c: StageResult("done", counts={"targets": 6, "live": 3})})
    raw = json.loads((run / "run.json").read_text())
    check_schema(raw, run / "run.json")
    assert RunState.load(run).stages["discover"].counts["live"] == 3
    assert raw["schema_version"] == "1.1"


# --- the words -----------------------------------------------------------------------------------

def test_counts_text_reads_times():
    from app import views
    assert views.counts_text({"live": 3, "estimate_s": 120, "actual_s": 180}) \
        == "live 3 · estimate 2 min · took 3 min"
    assert views.counts_text({"estimate_s": 40, "actual_s": 5}) == "estimate 40 s · took 5 s"
    assert views.counts_text({"estimate_s": 3900}) == "estimate 1 h 5 min"
    # the JS twin says the same words
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "app.js").read_text()
    assert "estimate" in js and "took" in js and "estimate_s" in js and "actual_s" in js


def test_report_appendix_flags_over_twice(tmp_path):
    from scanengine import report
    state = new_state(["discover", "ports", "wazuh"])
    state.stages["discover"].counts = {"estimate_s": 60, "actual_s": 130}    # over twice: flagged
    state.stages["ports"].counts = {"estimate_s": 100, "actual_s": 150}
    state.stages["wazuh"].counts = {"actual_s": 5}                          # no estimate: no row
    method = report._method(state, [], None, None, None)
    rows = {r["name"]: r for r in method["stage_times"]}
    assert set(rows) == {"discover", "ports"}
    assert rows["discover"]["flag"] is True and rows["ports"]["flag"] is False


def test_report_page_has_stage_times_table(tmp_path):
    from scanengine.report import build_context, render_html
    from scanengine.site import load_site
    from test_report_context import NOW, SITE, make_site, plant
    make_site(tmp_path)
    stages = {"discover": StageState("done", counts={"estimate_s": 60, "actual_s": 130}),
              "ports": StageState("done", counts={"estimate_s": 100, "actual_s": 150}),
              "wazuh": StageState("done", counts={"actual_s": 5}),
              "analyse": StageState("done")}
    html = render_html(build_context(plant(tmp_path, stages=stages),
                                     load_site(SITE, root=tmp_path), NOW))
    assert "Stage times" in html
    rows = re.findall(r"<tr><td>(\w+)</td><td>([^<]*)</td><td>([^<]*)</td><td>([^<]*)</td></tr>",
                      html.split("Stage times", 1)[1].split("</table>", 1)[0])
    assert rows == [("discover", "1 min", "2 min", "over twice the estimate"),
                    ("ports", "2 min", "2 min", "—")]
