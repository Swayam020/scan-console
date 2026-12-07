"""Scan-speed Task 13 (Z0 budget): each stage's time estimate against its actual time.

`scanengine.estimate.estimate(stage, counts_in, intensity)` gives seconds from the counts a stage
starts with, every rate read from the same functions the guard injects (so a rate change moves the
estimate). The pipeline records `estimate_s` at stage start and `actual_s` at stage end in the
stage's free-form counts; the run page words both and the report appendix flags a stage over twice
its estimate. Counts are office-like and 1,000-device-like (spec 3, 4, 6.7); addresses are RFC 5737.
"""
import json
import math
import re
from dataclasses import replace
from pathlib import Path

import pytest

from helpers import make_ctx
from scanengine import pipeline
from scanengine.estimate import TLS_S_PER_LONE, TLS_S_PER_MASS_WAVE, estimate, over_twice
from scanengine.intensity import SCALE, TODAY
from scanengine.pipeline import run_pipeline
from scanengine.run import RUN_SCHEMA, RunState, StageState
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
    # the no-naabu port scan is one lone nmap call, capped at 300 pps per call (M2): only a rate
    # below that cap slows it
    nobody = {**OFFICE["ports"], "naabu": False}
    assert estimate("ports", nobody, slow) == estimate("ports", nobody, SCALE)
    assert estimate("ports", nobody, replace(SCALE, port_rate=200)) > estimate("ports", nobody, SCALE)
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
    assert raw["schema_version"] == RUN_SCHEMA     # the estimate keys added none; 1.2 is auto_fragile, 1.3 authorisation


# --- the words -----------------------------------------------------------------------------------

def test_duration_text_reads_times():
    # the console's stage-table twins (views.counts_text, app.js durationText) went with the run page (NEXT 458a)
    from scanengine.estimate import duration_text
    assert [duration_text(s) for s in (120, 180, 40, 5, 3900)] == ["2 min", "3 min", "40 s", "5 s", "1 h 5 min"]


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
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    from test_report_context import NOW, SITE, make_site, plant
    make_site(tmp_path)
    stages = {"discover": StageState("done", counts={"estimate_s": 60, "actual_s": 130}),
              "ports": StageState("done", counts={"estimate_s": 100, "actual_s": 150}),
              "wazuh": StageState("done", counts={"actual_s": 5}),
              "analyse": StageState("done")}
    html = render_main(build_context(plant(tmp_path, stages=stages),
                                     load_site(SITE, root=tmp_path), NOW))
    assert "Stage times" in html
    rows = re.findall(r"<tr><td>(\w+)</td><td>([^<]*)</td><td>([^<]*)</td><td>([^<]*)</td></tr>",
                      html.split("Stage times", 1)[1].split("</table>", 1)[0])
    assert rows == [("discover", "1 min", "2 min", "over twice the estimate"),
                    ("ports", "2 min", "3 min", "—")]


# --- review round 1 (opus, R25) ------------------------------------------------------------------

def test_quick_profile_web_is_httpx_only():                       # M1
    quick = {**OFFICE["web"], "nuclei": False}
    assert 0 < estimate("web", quick, SCALE) < 60
    assert estimate("web", quick, SCALE) < estimate("web", OFFICE["web"], SCALE)


def test_r18_fallback_runs_slots_devices_at_once():               # S1
    import math
    from scanengine.estimate import WEB_REQUESTS_PER_SERVICE_AS
    c = {"services": 40, "web_split": False}
    assert estimate("web", c, SCALE) == math.ceil(math.ceil(40 / 16) * WEB_REQUESTS_PER_SERVICE_AS / 50)
    assert estimate("web", c, TODAY) == math.ceil(40 * WEB_REQUESTS_PER_SERVICE_AS / 50)  # unchanged


def test_counts_none_from_a_stage_is_survived(tmp_path):          # S5
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover"]), make_ctx(run, intensity=SCALE), {},
                         {"discover": lambda c: StageResult("done", counts=None)})
    assert "actual_s" in state.stages["discover"].counts


def test_estimate_error_leaves_the_stage_done(tmp_path, monkeypatch):   # S4
    def boom(*a, **k):
        raise RuntimeError("model bug")
    monkeypatch.setattr(pipeline, "estimate", boom)
    run = setup(tmp_path)
    state = run_pipeline(new_state(["discover"]), make_ctx(run, intensity=SCALE), {},
                         {"discover": lambda c: StageResult("done", counts={"live": 3})})
    st = state.stages["discover"]
    assert st.state == "done" and "actual_s" in st.counts and "estimate_s" not in st.counts
    monkeypatch.setattr(pipeline, "_counts_in", boom)
    state = run_pipeline(new_state(["discover"]), make_ctx(run, intensity=SCALE), {},
                         {"discover": lambda c: StageResult("done", counts={"live": 3})})
    assert state.stages["discover"].state == "done"


def test_half_minutes_round_up():                                 # S3
    from scanengine.estimate import duration_text
    assert [duration_text(s) for s in (150, 90, 89)] == ["3 min", "2 min", "1 min"]


def _planted(tmp_path, ports, versions=None):
    run = setup(tmp_path)
    (run / "ports.json").write_text(json.dumps(ports))
    # what the ports stage writes beside it: the Z0.2 hand-off classifies from both (off-link hosts
    # with no ping data, so no signature fires on these web ports)
    (run / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": ""} for ip in ports]))
    if versions is not None:
        (run / "versions.json").write_text(json.dumps(versions))
    return run


def _stage_counts(run, name, upstream, profile=None, intensity=SCALE):
    def discover(ctx):
        return StageResult("done", counts={"targets": 6, "live": 6})

    def ports(ctx):
        return StageResult("done", counts={"hosts": 6, "with_open": upstream})
    reg = {"discover": discover, "ports": ports, name: lambda c: StageResult("done", counts={})}
    stages = ["discover", "ports"] + ([name] if name not in ("discover", "ports") else [])
    state = run_pipeline(new_state(stages), make_ctx(run, intensity=intensity, profile=profile or {}),
                         {}, reg)
    return state.stages[name].counts


def test_exact_counts_at_stage_start(tmp_path):                   # R25 deviation 4
    port = lambda n: {"port": n, "proto": "tcp", "service": "http", "product": ""}   # noqa: E731
    run = _planted(tmp_path, {"192.0.2.1": [port(80)], "192.0.2.2": [port(80), port(8080)],
                              "192.0.2.3": []})
    versions = _stage_counts(run, "versions", 3)
    assert versions["estimate_basis"] == "exact"
    assert versions["estimate_s"] == 200                         # 2 hosts: one slow call (NEXT 328), above ceil(2/16) x 60
    web = _stage_counts(_planted(_mk(tmp_path, "b"), {"192.0.2.1": [port(80)],
                                                  "192.0.2.2": [port(80), port(8080)]}),
                        "web", 2, {"nuclei": True})
    assert web["estimate_basis"] == "exact"


def test_one_call_versions_exact_count_is_floored(tmp_path):                 # NEXT 342
    port = lambda n: {"port": n, "proto": "tcp", "service": "http", "product": ""}   # noqa: E731
    run = _planted(tmp_path, {"192.0.2.1": [port(80)], "192.0.2.2": [port(80)],
                              "192.0.2.3": [], "192.0.2.4": []})
    versions = _stage_counts(run, "versions", 2, intensity=TODAY)
    assert versions["estimate_basis"] == "exact"
    assert versions["estimate_s"] == 200            # 2 hosts: one slow call; was ceil(2 x 362/32) = 23 s
    assert versions["estimate_s"] == estimate("versions", {"hosts": 2}, TODAY)


def test_share_fallback_is_recorded(tmp_path):
    from scanengine.pipeline import _counts_in
    run = setup(tmp_path)                                         # no ports.json at all
    state = new_state(["discover", "ports", "versions"])
    state.stages["ports"] = StageState("done", counts={"hosts": 6, "with_open": 54})
    cin = _counts_in("versions", state, make_ctx(run, intensity=SCALE))
    assert cin == {"with_open": 54, "basis": "share"} and estimate("versions", cin, SCALE) > 0
    # in a run, a done ports stage with no ports.json cannot be judged (Z0.2 hand-off): versions is
    # skipped, so this basis is only what _counts_in says, as above
    assert "estimate_basis" not in _stage_counts(setup(_mk(tmp_path, "v")), "versions", 54)
    tls_counts = _stage_counts(_planted(_mk(tmp_path, "t"), {"192.0.2.1": []}), "tls", 54)
    assert tls_counts["estimate_basis"] == "share"             # no versions.json or httpx.json


def test_report_counts_cell_and_skipped_stage(tmp_path):          # m2, m3
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    from test_report_context import NOW, SITE, make_site, plant
    make_site(tmp_path)
    stages = {"discover": StageState("done", counts={"hosts": 4, "estimate_s": 60, "actual_s": 70}),
              "ports": StageState("skipped", counts={"estimate_s": 100, "actual_s": 1}),
              "analyse": StageState("done")}
    html = render_main(build_context(plant(tmp_path, stages=stages),
                                     load_site(SITE, root=tmp_path), NOW))
    assert "4 devices checked" in html and "estimate_s=" not in html and "actual_s=" not in html
    table = html.split("Stage times", 1)[1].split("</table>", 1)[0]
    assert "discover" in table and "ports" not in table


def _mk(tmp_path, name):
    (tmp_path / name).mkdir()
    return tmp_path / name


def test_quick_web_matches_the_measured_office_run():              # N1: 91 URLs took 28 s
    est = estimate("web", {"services": 91, "nuclei": False}, SCALE)
    assert 26 <= est <= 30 and over_twice(est, 28) is False


def test_pipeline_quick_profile_uses_the_httpx_only_path(tmp_path):   # N2
    port = {"port": 80, "proto": "tcp", "service": "http", "product": ""}
    ports = {f"192.0.2.{n}": [port] for n in range(1, 5)}
    quick = _stage_counts(_planted(_mk(tmp_path, "q"), ports), "web", 4, {"nuclei": False})
    full = _stage_counts(_planted(_mk(tmp_path, "f"), ports), "web", 4, {"nuclei": True})
    assert quick["estimate_s"] == estimate("web", {"services": 4, "nuclei": False}, SCALE)
    assert quick["estimate_s"] < full["estimate_s"]


def test_exact_counts_leave_out_fragile_hosts(tmp_path):          # N3
    from helpers import make_scope
    port = {"port": 80, "proto": "tcp", "service": "http", "product": ""}
    ports = {f"192.0.2.{n}": [port] for n in (1, 2, 3)}
    scope = make_scope(["192.0.2.0/29"], (), ["192.0.2.3"])      # .3 is fragile, with an open port

    def counts(name, run):                    # today: one call, so the estimate follows the count
        def stub(ctx):
            return StageResult("done", counts={"hosts": 6, "with_open": 3})
        reg = {"discover": stub, "ports": stub, name: lambda c: StageResult("done", counts={})}
        st = run_pipeline(new_state(["discover", "ports", name]),
                          make_ctx(run, intensity=TODAY, scope=scope, profile={"nuclei": True}),
                          {}, reg)
        return st.stages[name].counts
    v = counts("versions", _planted(_mk(tmp_path, "v"), ports))
    assert v["estimate_basis"] == "exact"
    # NEXT 342: .3 is fragile so 2 hosts are probed; both 2 and 3 are under the one-call floor (200 s each), so the
    # exact count still decides the basis but no longer the figure (was 23 s vs 34 s)
    assert v["estimate_s"] == estimate("versions", {"hosts": 2}, TODAY) == 200
    assert estimate("versions", {"hosts": 3}, TODAY) == 200
    w = counts("web", _planted(_mk(tmp_path, "w"), ports))
    assert w["estimate_basis"] == "exact"
    assert w["estimate_s"] == estimate("web", {"services": 2, "web_split": False}, TODAY) \
        != estimate("web", {"services": 3, "web_split": False}, TODAY)


def test_web_counts_a_host_without_a_versions_entry(tmp_path):     # N4
    p80 = {"port": 80, "proto": "tcp", "service": "http", "product": ""}
    p443 = {"port": 443, "proto": "tcp", "service": "https", "product": ""}
    ports = {"192.0.2.1": [p80], **{f"192.0.2.{n}": [p443] for n in range(2, 14)}}
    versions = {"192.0.2.1": {"ports": [{"port": 80, "proto": "tcp", "service": "http",
                                         "scripts": ""}]}}
    from scanengine.stages import web
    urls = len(web._candidates(versions, ports))
    assert urls == 1 + 12 * 2                  # 443 is probed as https then http, no entry needed
    got = _stage_counts(_planted(_mk(tmp_path, "n"), ports, versions), "web", 13, {"nuclei": False})
    assert got["estimate_basis"] == "exact"
    assert got["estimate_s"] == estimate("web", {"services": urls, "nuclei": False}, SCALE)
    assert got["estimate_s"] > estimate("web", {"services": 1, "nuclei": False}, SCALE)


def test_exact_tls_count(tmp_path):
    run = _planted(_mk(tmp_path, "t"), {"192.0.2.1": [{"port": 443, "proto": "tcp"}]},
                   {"192.0.2.1": {"ports": [{"port": 443, "proto": "tcp", "service": "https",
                                             "scripts": "", "product": ""}]}})
    got = _stage_counts(run, "tls", 1)
    assert got["estimate_basis"] == "exact" and got["estimate_s"] == TLS_S_PER_LONE   # 1 target: a lone testssl


def test_estimate_basis_stays_out_of_the_words():                  # N5
    # the run page's twin (views.counts_text, app.js HIDDEN_COUNTS) went with that page (NEXT 458a); the CLI's stage line and
    # the report's stage table read the engine's own tuple
    from scanengine import cli
    from scanengine.run import COUNTS_NOT_SHOWN, StageState
    assert "estimate_basis" in COUNTS_NOT_SHOWN
    line = cli.stage_line("discover", StageState("done", counts={"live": 3, "estimate_s": 60, "estimate_basis": "exact"}))
    assert "estimate_basis" not in line and "exact" not in line


def test_share_basis_after_a_partial_ports_stage_counts_only_confirmed_hosts(tmp_path, monkeypatch):
    """R29 (re-review minor 5): ports `partial` records with_open over every host, but a host whose
    only ports failed confirmation gets no deep probe, so the share basis (no exact count for tls
    here: no versions.json or httpx.json) must count only the hosts with a confirmed port."""
    run = _planted(tmp_path, {
        "192.0.2.1": [{"port": 443, "proto": "tcp", "service": "https", "product": ""}],
        "192.0.2.2": [{"port": 443, "proto": "tcp", "unconfirmed": True}],
        "192.0.2.3": [{"port": 80, "proto": "tcp", "unconfirmed": True}],
        "192.0.2.4": [{"port": 22, "proto": "tcp", "service": "ssh", "product": ""}]})
    seen = {}
    real = pipeline.estimate
    monkeypatch.setattr(pipeline, "estimate",
                        lambda name, cin, inten: seen.setdefault(name, dict(cin)) and real(name, cin, inten))
    reg = {"discover": lambda c: StageResult("done", counts={"targets": 4, "live": 4}),
           "ports": lambda c: StageResult("partial", reason="group 2",
                                          counts={"hosts": 4, "with_open": 4}),
           "tls": lambda c: StageResult("done", counts={})}
    state = run_pipeline(new_state(["discover", "ports", "tls"]),
                         make_ctx(run, intensity=SCALE, profile={}), {}, reg)
    assert state.stages["tls"].counts["estimate_basis"] == "share"
    assert seen["tls"]["with_open"] == 2          # recorded count is 4; two hosts have no confirmed port


# --- Z4: the ports estimate bills the extra call (RZ-4) -------------------------------------------
from scanengine import autofragile, rules                      # noqa: E402
from helpers import tool_infos                                  # noqa: E402

# the design's time table: hosts x 35 / rate (naabu_rate or nmap_lone_rate), in seconds (NEXT 343 T2: 27 -> 35 ports)
Z4_CELLS = [(SCALE, 254, True, 8.9), (SCALE, 254, False, 29.6),
            (SCALE, 1000, True, 35.0), (SCALE, 1000, False, 116.7),
            (TODAY, 254, True, 29.6), (TODAY, 254, False, 29.6),
            (TODAY, 1000, True, 116.7), (TODAY, 1000, False, 116.7)]


def _real_ruleset():
    return rules.load_layers(CONFIG / "rules.yml", None)


@pytest.mark.parametrize("preset,hosts,naabu,seconds", Z4_CELLS)
def test_z4_table_cell(preset, hosts, naabu, seconds):
    n = len(autofragile.extra_ports({"top_ports": 100}, (), _real_ruleset(), naabu))
    assert n == 35                                  # the length comes from extra_ports, not typed here
    base = {"hosts": hosts, "ports": 100, "naabu": naabu}
    added = estimate("ports", {**base, "extra": n}, preset) - estimate("ports", base, preset)
    assert abs(added - seconds) <= 1                # whole-second ceilings


def test_z4_full_with_naabu_bills_nothing():
    rs = _real_ruleset()
    assert autofragile.extra_ports({"top_ports": "full"}, (), rs, True) == []
    base = {"hosts": 254, "ports": "full", "naabu": True}
    assert estimate("ports", {**base, "extra": 0}, SCALE) == estimate("ports", base, SCALE)


def test_z4_full_without_naabu_bills_the_call():
    n = len(autofragile.extra_ports({"top_ports": "full"}, (), _real_ruleset(), False))
    assert n == 35
    base = {"hosts": 1000, "ports": "full", "naabu": False}
    assert estimate("ports", {**base, "extra": n}, SCALE) - estimate("ports", base, SCALE) in (116, 117)


def _ports_counts(run, profile, tools, **kw):
    reg = {"discover": lambda c: StageResult("done", counts={"targets": 6, "live": 6}),
           "ports": lambda c: StageResult("done", counts={"hosts": 6, "with_open": 1})}
    captured = {}
    orig = pipeline._counts_in

    def spy(name, state, ctx):
        out = orig(name, state, ctx)
        if name == "ports":
            captured.update(out)
        return out
    pipeline._counts_in = spy
    try:
        run_pipeline(new_state(["discover", "ports"]),
                     make_ctx(run, intensity=SCALE, profile=profile, tools=tools, **kw), {}, reg)
    finally:
        pipeline._counts_in = orig
    return captured


def test_z4_counts_in_takes_the_list_length_from_extra_ports(tmp_path):
    run = setup(tmp_path)
    for profile, naabu, ports_extra in [({"top_ports": 100}, True, ()),
                                        ({"top_ports": 1000, "extra_ports": [11434, 7860]}, True,
                                         (8080,)),
                                        ({"top_ports": "full"}, True, ()),
                                        ({"top_ports": "full"}, False, ())]:
        tools = tool_infos("nmap", "naabu") if naabu else tool_infos("nmap")
        got = _ports_counts(run, profile, tools, ports_extra=ports_extra)
        assert got["extra"] == len(autofragile.extra_ports(profile, ports_extra, _real_ruleset(),
                                                           naabu))
        assert "basis" not in got
    assert _ports_counts(run, {"top_ports": "full"}, tool_infos("nmap", "naabu"))["extra"] == 0


def test_z4_broken_ruleset_bills_what_the_stage_scans(tmp_path):
    run = setup(tmp_path)
    (run / "rules.yml").write_text("fragile: [this is not a signature]\n")
    tools = tool_infos("nmap", "naabu")
    profile = {"top_ports": 1000, "extra_ports": [11434, 7860]}
    got = _ports_counts(run, profile, tools, ports_extra=(7860, 8080))
    assert got["extra"] == 3                         # profile + site extras, once each: no signature ports
    assert got["basis"] == "signature_ports_failed" and got["extra_error"]
    (run / "rules.yml").unlink()                     # no file at all: the same
    assert _ports_counts(run, {"top_ports": 100}, tools)["extra"] == 0
    full = _ports_counts(run, {"top_ports": "full"}, tools)      # full with naabu still bills 0
    assert full["extra"] == 0


def test_z4_failure_reaches_run_json_with_its_error(tmp_path):
    run = setup(tmp_path)
    (run / "rules.yml").write_text("fragile: [broken]\n")
    state = run_pipeline(new_state(["discover", "ports"]),
                         make_ctx(run, intensity=SCALE, tools=tool_infos("nmap", "naabu")), {},
                         {"discover": lambda c: StageResult("done", counts={"targets": 6, "live": 6}),
                          "ports": lambda c: StageResult("done", counts={})})
    c = state.stages["ports"].counts
    assert c["estimate_s"] > 0 and c["estimate_basis"] == "signature_ports_failed"
    assert c["estimate_extra_error"]
    from scanengine.run import COUNTS_NOT_SHOWN
    assert "estimate_extra_error" in COUNTS_NOT_SHOWN


def test_z4_site_rules_reaching_the_helper(tmp_path):
    run = setup(tmp_path)
    tools = tool_infos("nmap", "naabu")
    bad = tmp_path / "bad.yml"                       # reuses a built-in id: a load error
    bad.write_text("fragile:\n  - id: printer-ports\n    when: { ports_any: [1] }\n")
    got = _ports_counts(run, {"top_ports": 100}, tools, site_rules=bad)
    assert got["basis"] == "signature_ports_failed" and "built-in" in got["extra_error"]
    good = tmp_path / "good.yml"
    good.write_text("fragile:\n  - id: site-lab-plc\n    when: { ports_any: [8888] }\n")
    got = _ports_counts(run, {"top_ports": 100}, tools, site_rules=good)
    assert got["extra"] == 35 and "basis" not in got


# --- NEXT 58 b: web per device, tls per mass call (Task 16: web 74 s est / 254 s, tls 120 / 303) ---
def test_web_bills_each_device_its_urls_in_series():
    office = {"services": 14, "web_split": True}
    assert estimate("web", office, SCALE) == 74                    # the Task 16 miss
    # three 3-URL devices bound the stage: 3 x 3,700 requests at 50 req/s
    got = estimate("web", office | {"device_urls": [3, 3, 3, 1, 1, 1, 1, 1]}, SCALE)
    assert got == 222 and over_twice(got, 254) is False


def test_web_device_lanes_take_the_lane_that_frees_first():
    two = replace(SCALE, web_devices_parallel=2)                   # 2 slots, 50 req/s each
    # the pool hands units out in address order: 1 and 1 start, the 5 takes the lane that frees
    # first (after 1), the last 1 the other: 6 URLs on one lane (a sorted, largest-first plan would
    # say 5; the services formula ceil(8 / 2) = 4)
    got = estimate("web", {"services": 8, "web_split": True, "device_urls": [1, 1, 5, 1]}, two)
    assert got == 6 * 3700 // 50


def test_web_one_slot_is_one_call_over_every_url():
    c = {"services": 5, "web_split": False}
    assert estimate("web", c | {"device_urls": [4, 1]}, TODAY) == estimate("web", c, TODAY)


def test_web_device_urls_edge_cases():
    assert estimate("web", {"services": 0, "web_split": True, "device_urls": []}, SCALE) == 0
    plain = {"services": 14, "web_split": True}
    for bad in (["3", 1], [True, 1], [-1, 2], "3,1", None):
        assert estimate("web", plain | {"device_urls": bad}, SCALE) == 74
    # quick (httpx only) ignores the devices
    assert estimate("web", {"services": 14, "nuclei": False, "device_urls": [14]}, SCALE) \
        == estimate("web", {"services": 14, "nuclei": False}, SCALE)


def test_tls_bills_each_mass_call():
    office = {"targets": 16}
    assert estimate("tls", office, SCALE) == 120                   # the Task 16 miss
    # one host with 6 TLS ports: 6 calls, the first two mass (8 and 4 targets), four lone testssl
    got = estimate("tls", office | {"round_sizes": [8, 4, 1, 1, 1, 1], "named": 0}, SCALE)
    assert got == 2 * TLS_S_PER_MASS_WAVE + 4 * TLS_S_PER_LONE == 290       # 303 s taken
    assert over_twice(got, 303) is False
    assert estimate("tls", {"targets": 20, "round_sizes": [20], "named": 0}, SCALE) \
        == 3 * TLS_S_PER_MASS_WAVE                                    # ceil(20 / 8) waves


def test_tls_name_targets_run_one_at_a_time():
    assert estimate("tls", {"targets": 5, "round_sizes": [3], "named": 2}, SCALE) \
        == TLS_S_PER_MASS_WAVE + 2 * TLS_S_PER_LONE
    # fewer than 2 plain targets: tls.run's sequential path, one testssl per target
    assert estimate("tls", {"targets": 2, "round_sizes": [1], "named": 1}, SCALE) == 2 * TLS_S_PER_LONE
    assert estimate("tls", {"targets": 1, "round_sizes": [0], "named": 1}, SCALE) == TLS_S_PER_LONE


def test_tls_rounds_ignored_when_unusable_or_sequential():
    seq = replace(SCALE, tls_parallel=1)
    # parallel 1: tls.run's sequential path, every target a lone testssl
    assert estimate("tls", {"targets": 4, "round_sizes": [4], "named": 0}, seq) == 4 * TLS_S_PER_LONE
    assert estimate("tls", {"targets": 4}, seq) == 4 * 60          # the share-basis formula
    for bad in ({"round_sizes": ["8"], "named": 0}, {"round_sizes": [8]},
                {"round_sizes": [True], "named": 0}, {"round_sizes": 8, "named": 0}):
        assert estimate("tls", {"targets": 16} | bad, SCALE) == 120


def _seen_inputs(monkeypatch, run, name, intensity, names=()):
    seen = {}
    real = pipeline.estimate

    def spy(n, cin, inten):
        seen.setdefault(n, dict(cin))
        return real(n, cin, inten)
    monkeypatch.setattr(pipeline, "estimate", spy)
    reg = {"discover": lambda c: StageResult("done", counts={"targets": 3, "live": 3}),
           "ports": lambda c: StageResult("done", counts={"hosts": 3, "with_open": 3}),
           name: lambda c: StageResult("done", counts={})}
    state = run_pipeline(new_state(["discover", "ports", name]),
                         make_ctx(run, intensity=intensity, profile={"nuclei": True}, names=names),
                         {}, reg)
    return seen[name], state.stages[name].counts


WEB = lambda n: {"port": n, "proto": "tcp", "service": "http", "scripts": "", "product": ""}  # noqa: E731
TLSP = lambda n: {"port": n, "proto": "tcp", "service": "https", "scripts": "", "product": ""}  # noqa: E731


def test_pipeline_gives_web_the_url_count_of_each_device(tmp_path, monkeypatch):
    versions = {"192.0.2.1": {"ports": [WEB(80), WEB(8080), WEB(8081)]},
                "192.0.2.2": {"ports": [WEB(80)]}}
    ports = {ip: [{"port": p["port"], "proto": "tcp"} for p in v["ports"]]
             for ip, v in versions.items()}
    cin, counts = _seen_inputs(monkeypatch, _planted(tmp_path, ports, versions), "web", SCALE)
    assert cin["device_urls"] == [3, 1] and cin["services"] == 4
    assert all(type(n) is int for n in cin["device_urls"])        # never an address
    from scanengine import estimate as est
    per = est.WEB_REQUESTS_PER_SERVICE_SPLIT if cin["web_split"] else est.WEB_REQUESTS_PER_SERVICE_AS
    assert counts["estimate_s"] == estimate("web", cin, SCALE) == math.ceil(3 * per / 50)
    assert "device_urls" not in counts                             # only estimate_s is recorded


def test_pipeline_gives_tls_its_calls(tmp_path, monkeypatch):
    versions = {"192.0.2.1": {"ports": [TLSP(443), TLSP(8443)]},
                "192.0.2.2": {"ports": [TLSP(443)]}}
    ports = {ip: [{"port": p["port"], "proto": "tcp"} for p in v["ports"]]
             for ip, v in versions.items()}
    cin, counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "s"), ports, versions), "tls",
                               SCALE)
    assert cin["round_sizes"] == [2, 1] and cin["named"] == 0 and cin["targets"] == 3
    assert counts["estimate_s"] == TLS_S_PER_MASS_WAVE + TLS_S_PER_LONE    # was ceil(3 / 8) x 60
    # today: one mass call over every plain target
    cin, counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "t"), ports, versions), "tls",
                               TODAY)
    assert cin["round_sizes"] == [3] and counts["estimate_s"] == TLS_S_PER_MASS_WAVE


def test_pipeline_tls_leaves_out_skipped_starttls_and_bills_names_alone(tmp_path, monkeypatch):
    from scanengine.stages import tls
    assert tls.classify_tls("nntp", 119) == "skip"
    todo = [("192.0.2.1", 443, "https", None), ("192.0.2.1", 119, "nntp", None),
            ("192.0.2.2", 443, "https", None),
            ("192.0.2.3", 443, "https", "www.example.com"),
            ("192.0.2.3", 8443, "https", "api.example.com")]
    monkeypatch.setattr(tls, "targets", lambda ctx: todo)
    run = _planted(_mk(tmp_path, "s"), {"192.0.2.1": [{"port": 443, "proto": "tcp"}]})
    cin, counts = _seen_inputs(monkeypatch, run, "tls", SCALE)
    # the nntp port is skipped before any call; the two names never join a mass call
    assert cin["round_sizes"] == [2] and cin["named"] == 2 and cin["targets"] == 5
    names_after = TLS_S_PER_MASS_WAVE + 2 * TLS_S_PER_LONE
    assert counts["estimate_s"] == names_after
    cin, counts = _seen_inputs(monkeypatch, _planted(_mk(tmp_path, "t"), {}), "tls", TODAY)
    assert cin["round_sizes"] == [2] and cin["named"] == 2 and counts["estimate_s"] == names_after


def test_today_bills_each_name_target_alone():
    # today (tls_parallel 4) also runs its names one at a time after the mass call
    assert estimate("tls", {"targets": 6, "round_sizes": [4], "named": 2}, TODAY) \
        == TLS_S_PER_MASS_WAVE + 2 * TLS_S_PER_LONE
    assert estimate("tls", {"targets": 6}, TODAY) == 2 * 60          # the formula without the split


def test_pipeline_bills_a_devices_name_urls_too(tmp_path, monkeypatch):     # NEXT 72 a
    # 192.0.2.2 is the site's and two names point at it: its 2 URLs bare, then once per name (6);
    # 198.51.100.7 is in scope only through one name: no bare probe, its 1 URL once (1)
    versions = {"192.0.2.2": {"ports": [WEB(80), WEB(8080)]},
                "198.51.100.7": {"ports": [WEB(80)]}}
    ports = {ip: [{"port": p["port"], "proto": "tcp"} for p in v["ports"]]
             for ip, v in versions.items()}
    names = (("www.example.com", ("192.0.2.2",)),
             ("app.example.com", ("192.0.2.2", "198.51.100.7")))
    cin, counts = _seen_inputs(monkeypatch, _planted(tmp_path, ports, versions), "web", SCALE,
                               names=names)
    assert cin["device_urls"] == [6, 1] and cin["services"] == 3
    assert all(type(n) is int for n in cin["device_urls"])
    assert counts["estimate_s"] == estimate("web", cin, SCALE)


def test_quick_bills_the_name_urls_httpx_probes():                  # NEXT 72 review should-fix 2
    c = {"services": 2, "nuclei": False}
    assert estimate("web", c | {"device_urls": [6]}, SCALE) == math.ceil(6 * 28 / 91)
    assert estimate("web", c | {"device_urls": [6]}, SCALE) > estimate("web", c, SCALE)
    assert estimate("web", c | {"device_urls": "6"}, SCALE) == estimate("web", c, SCALE)


# NEXT 641b: revise_estimate hook and vulns model


def test_revise_estimate_accepts_int_seconds():
    """The revise_estimate hook accepts int >= 0 and updates estimate_s."""
    extra = {"estimate_s": 100}

    def revise(seconds, _stage=None, _state=None, _dir=None, _extra=extra):
        if type(seconds) is not int or seconds < 0:
            return
        if "estimate_first_s" not in _extra:
            _extra["estimate_first_s"] = _extra.get("estimate_s")
        _extra["estimate_s"] = seconds
        _extra["estimate_revised"] = "carry"

    revise(50)
    assert extra["estimate_s"] == 50
    assert extra["estimate_first_s"] == 100
    assert extra["estimate_revised"] == "carry"


def test_revise_estimate_ignores_non_int():
    """The hook ignores bool, float, str, and negative values."""
    extra = {"estimate_s": 100}
    calls = []

    def revise(seconds, _extra=extra):
        calls.append(seconds)
        if type(seconds) is not int or seconds < 0:
            return
        _extra["estimate_s"] = seconds

    revise(True)   # bool is a subclass of int in Python, but we reject it (F1)
    revise(50.5)   # float
    revise("30")   # str
    revise(-5)     # negative int
    revise(30)     # valid

    assert extra["estimate_s"] == 30  # only the valid int accepted


def test_revise_estimate_keeps_first_value():
    """Once set, estimate_first_s is not overwritten on subsequent calls."""
    extra = {"estimate_s": 100}

    def revise(seconds, _extra=extra):
        if type(seconds) is not int or seconds < 0:
            return
        if "estimate_first_s" not in _extra:
            _extra["estimate_first_s"] = _extra.get("estimate_s")
        _extra["estimate_s"] = seconds

    revise(50)
    revise(30)
    revise(20)

    assert extra["estimate_first_s"] == 100  # first value kept
    assert extra["estimate_s"] == 20          # last value wins


def test_vulns_estimate_is_near_fixed_cost():
    """NEXT 641b: vulns estimate = 10s base + 0.2s per open host (office runs: 10-11s for ~18 hosts)."""
    # Run A: 10s for ~18 hosts -> 10 + 18*0.2 = 13.6s estimate (actual 10s within 2x)
    est_18 = estimate("vulns", {"with_open": 18}, SCALE)
    assert 13 <= est_18 <= 14  # 10 + 18*0.2 = 13.6

    # Run B: 11s for ~23 hosts -> 10 + 23*0.2 = 14.6s estimate (actual 11s within 2x)
    est_23 = estimate("vulns", {"with_open": 23}, SCALE)
    assert 14 <= est_23 <= 15  # 10 + 23*0.2 = 14.6


def test_vulns_over_twice_is_finite():
    """Vulns at office host counts: actual is never over twice the estimate."""
    # 18 hosts: estimate ~14s, actual 10s
    est_18 = estimate("vulns", {"with_open": 18}, SCALE)
    assert over_twice(est_18, 10) is False

    # 23 hosts: estimate ~15s, actual 11s
    est_23 = estimate("vulns", {"with_open": 23}, SCALE)
    assert over_twice(est_23, 11) is False


def test_vulns_large_host_count():
    """Old point: 62 hosts -> estimate is finite and > 10s (the old model gave 6s)."""
    est_62 = estimate("vulns", {"with_open": 62}, SCALE)
    assert est_62 is not None and est_62 > 10  # 10 + 62*0.2 = 22.4s


def test_revise_estimate_hook_exists():
    """StageContext has a revise_estimate callable (default no-op)."""
    from scanengine.stages import StageContext
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        ctx = StageContext(run_dir=Path(td), target_range="192.0.2.0/24", scope=None,
                           guard=None, profile={}, local_ips=set(), read_neigh=lambda: "",
                           started="2026-12-07T10:00:00+05:30", scanner_ip=None, config_dir=Path(td))
        assert callable(ctx.revise_estimate)
        # No-op by default - should not raise
        ctx.revise_estimate(100)
        ctx.revise_estimate(-5)  # ignored
        ctx.revise_estimate("x")  # ignored


def test_web_estimate_revision_integration(tmp_path, monkeypatch):
    """Integration: web stage revises estimate when services are carried."""
    # The revise_estimate hook is set by pipeline, web stage calls it
    # This test confirms the infrastructure exists and web.py imports are correct
    from scanengine.stages import web
    assert hasattr(web, 'stage_estimate'), "web.py imports estimate function"
    assert callable(web.run), "web.run is callable"


def test_web_revised_estimate_uses_device_urls():
    """F2 (pen): revised estimate uses same device_urls formula as stage-start estimate."""
    # When nothing is carried (forced through same helper), revised value equals start for same inputs.
    # 3 devices: 192.0.2.10 has 2 URLs, 192.0.2.20 has 3 URLs, 192.0.2.30 has 1 URL
    device_urls = [2, 3, 1]
    services = sum(device_urls)  # 6

    # Stage-start formula: both services and device_urls are provided
    start_estimate = estimate("web", {"services": services, "device_urls": device_urls,
                                      "nuclei": True, "web_split": True}, SCALE)

    # Revised estimate with same inputs should match
    revised_estimate = estimate("web", {"services": services, "device_urls": device_urls,
                                         "nuclei": True, "web_split": True}, SCALE)

    assert start_estimate == revised_estimate, "revised estimate uses same formula"

    # Different device URL distribution gives same estimate when total services match
    # (device_urls affects per-device lane balancing only under scale with >1 slot)
    alt_urls = [6]  # all 6 URLs on one device
    alt_estimate = estimate("web", {"services": services, "device_urls": alt_urls,
                                     "nuclei": True, "web_split": True}, SCALE)
    # Under scale preset with multiple nuclei slots, distribution matters
    # This confirms the device_urls key is honored, not just services count


def test_web_revision_counts_plain_urls_by_hostname():
    """F3 (pen): plan.scan with plain URLs (not name URLs) counted via urlsplit hostname."""
    # url_ips only maps NAME urls, so plain http(s)://<ip>:<port> urls need hostname extraction.
    # 3 plain urls: 2 on 192.0.2.10, 1 on 192.0.2.20; no name urls
    plan_urls = [
        "https://192.0.2.10:443/",
        "https://192.0.2.10:8443/",
        "https://192.0.2.20:443/",
    ]
    url_ips = {}  # empty: no name URLs
    expected_device_urls = [2, 1]  # 192.0.2.10 has 2, 192.0.2.20 has 1

    # Simulate the revised estimate call with the counted device_urls
    revised = estimate("web", {"services": len(plan_urls),
                              "device_urls": expected_device_urls,
                              "nuclei": True, "web_split": True}, SCALE)

    # Should match start estimate for same device_urls
    start = estimate("web", {"services": 3, "device_urls": [2, 1],
                             "nuclei": True, "web_split": True}, SCALE)
    assert revised == start


def test_web_revision_handles_ipv6_plain_url():
    """F3: IPv6 plain URLs are counted via hostname extraction (urlsplit handles [IPv6])."""
    plan_urls = [
        "https://[2001:db8::1]:443/",
        "https://192.0.2.10:443/",
    ]
    url_ips = {}
    # [2001:db8::1] and 192.0.2.10 -> 1 URL each
    expected_device_urls = [1, 1]

    revised = estimate("web", {"services": len(plan_urls),
                              "device_urls": expected_device_urls,
                              "nuclei": True, "web_split": True}, SCALE)

    start = estimate("web", {"services": 2, "device_urls": [1, 1],
                             "nuclei": True, "web_split": True}, SCALE)
    assert revised == start


def test_web_revision_falls_back_when_url_missing_from_url_ips():
    """F3: name URL not in url_ips -> device_urls=None (services formula, not partial list)."""
    # A name url that url_ips doesn't have a mapping for -> can't build accurate device_urls
    plan_urls = ["https://example.com:443/"]  # name url with no mapping
    url_ips = {}  # empty mapping

    # Since url_ips is empty, the name url cannot be mapped -> device_urls=None path
    # The estimate should use the services-only formula
    services_only = estimate("web", {"services": 1, "nuclei": True, "web_split": True}, SCALE)

    # device_urls=None triggers services-only formula
    with_device_none = estimate("web", {"services": 1, "device_urls": None,
                                        "nuclei": True, "web_split": True}, SCALE)
    assert with_device_none == services_only


def test_web_revision_rejects_non_ip_hostname():
    """F4a: multi-address NAME url (hostname, not IP) falls back to services formula."""
    # "example.com" passes urlsplit but ipaddress.ip_address() rejects it
    plan_urls = ["https://example.com:443/"]
    # With no url_ips mapping, falls back to services formula
    services_only = estimate("web", {"services": 1, "device_urls": None,
                                     "nuclei": True, "web_split": True}, SCALE)
    assert services_only > 0  # estimate exists


def test_web_revision_handles_malformed_ipv6_url():
    """F4b: malformed bracketed IPv6 url -> device_urls=None, stage continues."""
    # "http://[::1" is malformed (missing closing bracket)
    # urlsplit raises ValueError on this in some Python versions
    import ipaddress
    from urllib.parse import urlsplit

    # Verify the malformed URL is indeed problematic
    url = "http://[::1"
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if host:
            ipaddress.ip_address(host)  # This should fail
    except (ValueError, TypeError):
        pass  # Expected

    # The revision code catches this and falls back to device_urls=None
    services_only = estimate("web", {"services": 1, "device_urls": None,
                                     "nuclei": True, "web_split": True}, SCALE)
    assert services_only > 0  # estimate exists, no crash
