import json
import shutil
from pathlib import Path

from scanengine.diff import diff, previous_run
from scanengine.run import RunState, StageState


def dev(id, mac="", ports=(), product="", agent=None, checked=True):
    return {"id": id, "macs": [mac] if mac else [], "wazuh": agent,
            "wazuh_checked": checked,
            "ports": [{"port": p, "proto": "tcp", "product": product} for p in ports]}


def test_diff_new_gone_ports_versions_agents():
    prev = [dev("192.0.2.5", "aa:00:00:00:00:01", (22, 80), "nginx 1.18"),
            dev("192.0.2.6", "aa:00:00:00:00:02")]
    cur = [dev("192.0.2.9", "aa:00:00:00:00:01", (22, 443), "nginx 1.24", agent={"id": "6"}),   # DHCP moved it
           dev("192.0.2.7", "aa:00:00:00:00:03")]
    d = diff(prev, cur)
    assert d["new"] == ["192.0.2.7"] and d["gone"] == ["192.0.2.6"]
    change, = d["changes"]
    assert change["device"] == "192.0.2.9"
    assert change["opened"] == [443] and change["closed"] == [80]
    assert change["versions"] == [{"port": 22, "before": "nginx 1.18", "after": "nginx 1.24"}]
    assert d["agents"] == {"before": 0, "after": 1}


def test_diff_agents_are_none_when_either_side_did_not_check_wazuh():
    checked = [dev("192.0.2.5", "aa:00:00:00:00:01", (22,), agent={"id": "6"})]
    unchecked = [dev("192.0.2.5", "aa:00:00:00:00:01", (22,), checked=False)]
    assert diff(unchecked, checked)["agents"] is None      # the previous run did not look
    assert diff(checked, unchecked)["agents"] is None      # nor this one
    assert diff(checked, checked)["agents"] == {"before": 1, "after": 1}
    assert diff(unchecked, unchecked)["agents"] is None
    legacy = dict(checked[0], wazuh=None)
    del legacy["wazuh_checked"]                     # an inventory written before this key existed
    assert diff([legacy], checked)["agents"] == {"before": 0, "after": 1}


def save_run(runs, name, rng, profile, with_inventory=True, stages=None, state="done"):
    d = runs / name
    d.mkdir()
    RunState(id=name, range=rng, profile=profile, started="x", scanner_ip=None,
             privileged=False, stages=stages or {}, state=state).save(d)
    if with_inventory:
        (d / "inventory.json").write_text(json.dumps([]))
    return d


def test_previous_run_matches_range_and_profile(tmp_path):
    save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    want = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard")
    save_run(tmp_path, "20261106_100000", "192.0.2.0/24", "quick")
    save_run(tmp_path, "20261107_100000", "192.0.2.0/24", "standard", with_inventory=False)
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want
    assert previous_run(want.parent / "20261101_100000", "192.0.2.0/24", "standard") is None


def test_previous_run_skips_a_corrupt_run_json(tmp_path):
    want = save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    corrupt = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard")
    (corrupt / "run.json").write_text("{ not json")
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_previous_run_skips_a_run_json_whose_stages_is_not_a_mapping(tmp_path):
    """NEXT 457 N4: a run.json whose `stages` is a list raises AttributeError in RunState.load;
    like any other corrupt run.json it is not a baseline (before: the web stage crashed)."""
    want = save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    corrupt = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard")
    data = json.loads((corrupt / "run.json").read_text())
    data["stages"] = ["web"]
    (corrupt / "run.json").write_text(json.dumps(data))
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_previous_run_skips_a_run_with_a_failed_stage(tmp_path):
    want = save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard",
             stages={"ports": StageState(state="failed", reason="nmap exited 2")})
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_an_imported_run_is_still_an_automatic_baseline(tmp_path):
    """Item 9 gave a harness import the state word `imported`, and it has no stage of its own to
    have failed: as far as an automatic baseline goes it is a finished run like any other, so the
    next import of the same range gets its diff. The compare page's own warning is separate."""
    want = save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "imported", state="imported")
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "imported", state="imported")
    assert previous_run(cur, "192.0.2.0/24", "imported") == want


def test_previous_run_skips_an_incomplete_run(tmp_path):
    want = save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard", state="running")
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_previous_run_with_no_parent_dir(tmp_path):
    assert previous_run(tmp_path / "gone" / "20261112_100000", "192.0.2.0/24", "standard") is None


def test_diff_ignores_the_clock_in_a_kerberos_banner():
    """nmap folds the KDC's 'server time' into the product string; that clock changes every
    scan and is not a software change, so two otherwise identical banners are not a version
    change, and a device whose only difference is that clock has no row at all."""
    earlier = "Microsoft Windows Kerberos server time: 2026-11-12 08:15:22Z"
    later = "Microsoft Windows Kerberos server time: 2026-11-13 09:01:04Z"
    paren = "Microsoft Windows Kerberos (server time: 2026-11-13 09:01:04Z)"
    prev = [dev("192.0.2.10", "aa:00:00:00:00:0a", (88, 445), earlier)]
    cur = [dev("192.0.2.10", "aa:00:00:00:00:0a", (88, 445), later)]
    d = diff(prev, cur)
    assert d["changes"] == []
    assert d["new"] == [] and d["gone"] == []
    # parentheses around the clock, the other form nmap uses, are also ignored
    d = diff(prev, [dev("192.0.2.10", "aa:00:00:00:00:0a", (88, 445), paren)])
    assert d["changes"] == []


def test_diff_still_reports_a_real_version_change_beside_a_kerberos_clock():
    """A software change on another port of the same device is still a change; the kerberos
    clock is not listed among the version rows."""
    prev = [dev("192.0.2.10", ports=())]
    prev[0]["ports"] = [
        {"port": 88, "proto": "tcp", "product": "Microsoft Windows Kerberos server time: 2026-11-12 08:15:22Z"},
        {"port": 22, "proto": "tcp", "product": "OpenSSH 8.2"},
    ]
    cur = [dev("192.0.2.10", ports=())]
    cur[0]["ports"] = [
        {"port": 88, "proto": "tcp", "product": "Microsoft Windows Kerberos server time: 2026-11-13 09:01:04Z"},
        {"port": 22, "proto": "tcp", "product": "OpenSSH 8.9"},
    ]
    change, = diff(prev, cur)["changes"]
    assert change["device"] == "192.0.2.10"
    assert change["versions"] == [{"port": 22, "before": "OpenSSH 8.2", "after": "OpenSSH 8.9"}]


def test_previous_run_never_picks_an_imported_run_as_the_baseline(tmp_path):
    """The automatic baseline feeds the report's "changes since last run" with no warning, so it
    stays same-profile: an imported harness run on the same range is skipped (the compare page,
    with its warning, is where imported runs are compared)."""
    want = save_run(tmp_path, "20261111_100000", "192.0.2.0/24", "standard")
    save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "imported")     # newer, but imported
    cur = save_run(tmp_path, "20261113_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_previous_run_is_none_when_only_an_imported_run_exists(tmp_path):
    save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "imported")
    cur = save_run(tmp_path, "20261113_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") is None


def test_profiles_comparable_is_the_compare_page_rule():
    from scanengine.diff import profiles_comparable
    assert profiles_comparable("standard", "standard")
    assert profiles_comparable("imported", "standard")
    assert profiles_comparable("standard", "imported")
    assert not profiles_comparable("quick", "standard")


def test_item6_previous_run_never_follows_a_symlinked_run_folder(tmp_path):
    """A dropped-in symlink (to outside runs/<site>/ or to a sibling) is never a baseline: since
    incremental web it supplies findings, not only a comparison."""
    runs, outside = tmp_path / "runs", tmp_path / "outside"
    runs.mkdir()
    outside.mkdir()
    want = save_run(runs, "20261101_100000", "192.0.2.0/24", "standard")
    elsewhere = save_run(outside, "20261105_100000", "192.0.2.0/24", "standard")
    (runs / "20261105_100000").symlink_to(elsewhere, target_is_directory=True)
    (runs / "20261106_100000").symlink_to(want, target_is_directory=True)     # a sibling, still a link
    cur = save_run(runs, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


# --- PARTIAL-1 (R28): which runs are baselines ----------------------------------------------------
import pytest  # noqa: E402

from scanengine.diff import _comparable, failed_version_hosts  # noqa: E402


@pytest.mark.parametrize("state,stages,want", [
    ("done", {}, True),
    ("done", {"versions": StageState("done")}, True),
    ("partial", {"versions": StageState("partial", reason="x")}, True),   # the shape the pipeline writes
    ("partial", {"versions": StageState("failed", reason="x")}, False),
    ("partial", {"versions": StageState("partial"), "ports": StageState("partial")}, False),
    ("partial", {}, False),
    ("done", {"versions": StageState("partial", reason="x")}, True),
    ("done", {"versions": StageState("failed", reason="x")}, False),
    ("done", {"ports": StageState("partial", reason="x")}, False),
    ("done", {"versions": StageState("partial"), "ports": StageState("partial")}, False),
    ("done", {"versions": StageState("partial"), "web": StageState("failed")}, False),
    ("imported", {}, True)])
def test_comparable_truth_table(state, stages, want):
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages=stages, state=state)
    assert _comparable(run) is want


def test_previous_run_takes_a_versions_partial_baseline_but_not_a_ports_partial(tmp_path):
    want = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard",
                    stages={"versions": StageState("partial", reason="x")})
    save_run(tmp_path, "20261106_100000", "192.0.2.0/24", "standard",
             stages={"ports": StageState("partial", reason="x")})
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_diff_skips_version_changes_for_hosts_the_baseline_could_not_probe():
    prev = [dev("192.0.2.10", "aa:00:00:00:00:0a", (22, 80), "OpenSSH 8.0"),
            dev("192.0.2.11", "aa:00:00:00:00:0b", (22,), "OpenSSH 8.0")]
    cur = [dev("192.0.2.10", "aa:00:00:00:00:0a", (22, 80), "OpenSSH 9.0"),
           dev("192.0.2.11", "aa:00:00:00:00:0b", (22,), "OpenSSH 9.0")]
    assert [c["device"] for c in diff(prev, cur)["changes"]] == ["192.0.2.10", "192.0.2.11"]
    d = diff(prev, cur, {"192.0.2.10"})
    assert [c["device"] for c in d["changes"]] == ["192.0.2.11"]
    assert d["versions_unchecked"] == ["192.0.2.10"]
    assert diff(prev, cur)["versions_unchecked"] == []


def test_failed_version_hosts_reads_the_baselines_versions_counts(tmp_path):
    d = save_run(tmp_path, "20261105_100000", "r", "p", stages={"versions": StageState(
        "partial", counts={"failed": [{"ip": "192.0.2.5", "reason": "x"}]}, reason="x")})
    assert failed_version_hosts(d) == {"192.0.2.5"}
    assert failed_version_hosts(save_run(tmp_path, "20261106_100000", "r", "p")) == frozenset()
    assert failed_version_hosts(tmp_path / "nope") == frozenset()


def test_previous_run_takes_a_versions_partial_baseline_built_by_the_pipeline(tmp_path):
    """The run state the pipeline really writes (`partial`, pipeline.failed_scan_stages) for a run
    whose versions stage ended `partial` must still be a baseline (R28/PARTIAL-1)."""
    from helpers import make_ctx
    from scanengine.pipeline import run_pipeline
    from scanengine.stages import StageResult
    run = tmp_path / "20261105_100000"
    run.mkdir()
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")      # what ports leaves; the Z0.2 hand-off reads both
    (run / "ports.json").write_text("{}")
    st = RunState(id=run.name, range="192.0.2.0/24", profile="standard", started="x", scanner_ip=None,
                  privileged=False, stages={s: StageState() for s in ("discover", "ports", "versions", "analyse")})
    reg = {"discover": lambda ctx: StageResult("done"), "ports": lambda ctx: StageResult("done"),
           "versions": lambda ctx: StageResult("partial", reason="some hosts failed")}
    assert run_pipeline(st, make_ctx(run), {}, reg).state == "partial"
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == run


# --- item 4 #4 (29 Nov): a failed post-scan stage (analyst, report) never voids a baseline ---------------------------------
# The pipeline saves such a run `done` (pipeline.failed_scan_stages leaves POST_STAGES out: a model that is down or a machine
# without Chrome is a failed stage, never a failed scan), so the next scan's Changes and its incremental web carry use it.

@pytest.mark.parametrize("state,stages,want", [
    ("done", {"report": StageState("failed", reason="no Chrome")}, True),
    ("done", {"analyst": StageState("failed", reason="model down")}, True),
    ("done", {"analyst": StageState("failed"), "report": StageState("failed")}, True),
    ("done", {"report": StageState("partial")}, True),
    ("done", {"versions": StageState("partial"), "report": StageState("failed")}, True),
    ("partial", {"versions": StageState("partial", reason="x"), "report": StageState("failed")}, True),
    ("partial", {"report": StageState("failed")}, False),                # partial needs a versions-partial scan stage
    ("done", {"ports": StageState("failed"), "report": StageState("failed")}, False),   # a failed SCAN stage still voids it
    ("partial", {"web": StageState("failed"), "analyst": StageState("failed")}, False),
    ("imported", {"report": StageState("failed")}, True)])
def test_n4_a_failed_post_stage_keeps_a_run_comparable(state, stages, want):
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages=stages, state=state)
    assert _comparable(run) is want


def test_n4_previous_run_takes_a_baseline_whose_report_failed(tmp_path):
    save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    want = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard",
                    stages={"report": StageState("failed", reason="no Chrome"), "analyst": StageState("failed", reason="x")})
    save_run(tmp_path, "20261106_100000", "192.0.2.0/24", "standard",
             stages={"ports": StageState("failed", reason="nmap exited 2"), "report": StageState("done")}, state="partial")
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want


def test_n4_the_post_stages_are_the_pipelines():
    """diff, report and app/views keep their own copies (diff cannot import pipeline: pipeline -> analyse -> diff); none drifts."""
    from app import views
    from scanengine import diff as diff_mod, pipeline, report
    assert diff_mod.POST_STAGES == report.POST_STAGES == views.POST_STAGES == pipeline.POST_STAGES
