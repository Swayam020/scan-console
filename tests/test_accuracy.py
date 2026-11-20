"""ACC1: a run scored against a ground-truth file (`scanengine.accuracy`, `scan validate`).

Every address is a documentation one (192.0.2.x). The truth file is the shape `sites/<site>/truth.yml` takes; the devices are
the run's own `inventory.json` records, reduced to the keys scoring reads."""
import json

import pytest

from scanengine import accuracy, cli

TRUTH = """\
version: 1
hosts:
  192.0.2.21:
    tcp:
      must: {22: ssh, 139: netbios-ssn, 445: microsoft-ds, 5357: http, 7680: null}
      may: [135, 49668]
      expected_miss: [5040, 49664]
      never: [42050, 2869]
    smb_signing: required
    smbv1: false
"""


def port(n, service=""):
    return {"port": n, "proto": "tcp", "service": service, "product": ""}


def device(ip, ports=(), smb_signing=None, smbv1=None):
    return {"id": ip, "ips": [ip], "ports": list(ports), "smb_signing": smb_signing,
            "smb": None if smbv1 is None else {"smbv1": smbv1}}


GOOD = [device("192.0.2.21", [port(22, "ssh"), port(135, "msrpc"), port(139, "netbios-ssn"),
                              port(445, "microsoft-ds"), port(5357, "http"), port(7680, "pando-pub")],
               smb_signing="required", smbv1=False)]


@pytest.fixture
def truth_file(tmp_path):
    f = tmp_path / "truth.yml"
    f.write_text(TRUTH)
    return f


def classes(result, layer):
    return sorted((r["item"], r["class"]) for r in result["rows"] if r["layer"] == layer)


def test_a_run_that_matches_the_truth_is_clean(truth_file):
    result = accuracy.score(GOOD, accuracy.load_truth(truth_file))
    assert result["clean"] is True
    assert result["layers"]["tcp"] == {"found": 5, "miss": 0, "false_positive": 0, "may": 1,
                                       "expected_miss": 0, "miss_rate": 0.0, "fp_rate": 0.0}
    assert result["layers"]["hosts"]["miss"] == 0
    assert result["layers"]["smb_signing"] == {"right": 1, "wrong": 0, "unchecked": 0}


def test_a_miss_a_false_positive_and_wrong_signing_are_each_named(truth_file):
    run = [device("192.0.2.21", [port(22, "ssh"), port(139, "netbios-ssn"), port(445, "microsoft-ds"),
                                 port(5357, "http"), port(2869, "icslap"), port(8080, "http-proxy")],
                  smb_signing="not-required")]
    result = accuracy.score(run, accuracy.load_truth(truth_file))
    assert result["clean"] is False
    assert classes(result, "tcp") == [("tcp/139", "found"), ("tcp/22", "found"), ("tcp/2869", "false_positive"),
                                      ("tcp/445", "found"), ("tcp/5357", "found"), ("tcp/7680", "miss"),
                                      ("tcp/8080", "false_positive")]
    never = next(r for r in result["rows"] if r["item"] == "tcp/2869")
    assert "never" in never["detail"]
    assert result["layers"]["tcp"]["miss_rate"] == pytest.approx(1 / 5)
    assert result["layers"]["tcp"]["fp_rate"] == pytest.approx(2 / 6)
    assert result["layers"]["smb_signing"] == {"right": 0, "wrong": 1, "unchecked": 0}


def test_a_wrong_service_name_is_its_own_class(truth_file):
    run = [dict(GOOD[0], ports=[port(22, "telnet")] + GOOD[0]["ports"][1:])]
    result = accuracy.score(run, accuracy.load_truth(truth_file))
    assert ("tcp/22", "service_wrong") in classes(result, "service")
    assert result["layers"]["service"]["wrong"] == 1


def test_an_expected_miss_reported_is_not_a_false_positive_and_a_missing_one_is_not_a_miss(truth_file):
    run = [dict(GOOD[0], ports=GOOD[0]["ports"] + [port(5040, "unknown")])]
    result = accuracy.score(run, accuracy.load_truth(truth_file))
    assert result["clean"] is True
    assert result["layers"]["tcp"]["expected_miss"] == 1          # 5040 was reachable after all: noted
    assert ("tcp/49664", "expected_miss") not in classes(result, "tcp")


def test_a_host_in_the_truth_but_not_in_the_run_is_a_host_miss(truth_file):
    result = accuracy.score([device("192.0.2.99")], accuracy.load_truth(truth_file))
    assert result["layers"]["hosts"] == {"found": 0, "miss": 1, "untracked": 1}
    assert result["clean"] is False


def test_devices_the_truth_does_not_describe_are_counted_never_scored(truth_file):
    run = GOOD + [device("192.0.2.50", [port(9100)])]
    result = accuracy.score(run, accuracy.load_truth(truth_file))
    assert result["clean"] is True
    assert result["layers"]["hosts"]["untracked"] == 1
    assert not [r for r in result["rows"] if r["host"] == "192.0.2.50"]


def test_smb_not_checked_is_unchecked_not_wrong(truth_file):
    run = [dict(GOOD[0], smb_signing=None)]
    result = accuracy.score(run, accuracy.load_truth(truth_file))
    assert result["layers"]["smb_signing"] == {"right": 0, "wrong": 0, "unchecked": 1}
    assert result["clean"] is False                                 # an unchecked known fact is a gap


@pytest.mark.parametrize("text, words", [
    ("version: 2\nhosts: {}\n", "version"),
    ("version: 1\nhosts:\n  192.0.2.7/24: {}\n", "192.0.2.7/24"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: {must: {22: ssh}}, colour: red}\n", "colour"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: {must: {70000: x}}}\n", "70000"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: {must: {22: ssh}, never: [22]}}\n", "22"),
    ("version: 1\nhosts:\n  192.0.2.21: {smb_signing: maybe}\n", "smb_signing"),
])
def test_a_malformed_truth_file_is_refused_by_name(tmp_path, text, words):
    f = tmp_path / "truth.yml"
    f.write_text(text)
    with pytest.raises(accuracy.TruthError) as exc:
        accuracy.load_truth(f)
    assert str(f) in str(exc.value) and words in str(exc.value)


def test_scan_validate_writes_accuracy_json_and_exits_by_the_result(tmp_path, truth_file, capsys):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "inventory.json").write_text(json.dumps(GOOD))
    assert cli.main(["validate", str(run_dir), "--truth", str(truth_file)]) == 0
    doc = json.loads((run_dir / "accuracy.json").read_text())
    assert doc["clean"] is True and doc["truth_sha256"] and doc["layers"]["tcp"]["found"] == 5
    assert "tcp" in capsys.readouterr().out
    (run_dir / "inventory.json").write_text(json.dumps([device("192.0.2.21", [port(22, "ssh")])]))
    assert cli.main(["validate", str(run_dir), "--truth", str(truth_file)]) == 1


def test_scan_validate_refuses_a_run_without_an_inventory(tmp_path, truth_file):
    (tmp_path / "run").mkdir()
    assert cli.main(["validate", str(tmp_path / "run"), "--truth", str(truth_file)]) == 2


# --- review fixes (independent review of b9bb881, 20 Nov) -------------------------------------------

from scanengine import purge                                   # noqa: E402
from scanengine.sitelock import acquire                        # noqa: E402


@pytest.mark.parametrize("inventory", ['{"devices": []}', '[{"id": "192.0.2.21", "ips": ["192.0.2.21"], "ports": [{"proto": "tcp"}]}]',
                                       '[{"id": "192.0.2.21", "ips": null, "ports": []}]', '["192.0.2.21"]', "not json"])
def test_a_malformed_inventory_is_refused_with_exit_2_not_scored(tmp_path, truth_file, inventory):
    run = tmp_path / "run"
    run.mkdir()
    (run / "inventory.json").write_text(inventory)
    assert cli.main(["validate", str(run), "--truth", str(truth_file)]) == 2
    assert not (run / "accuracy.json").exists()


def test_a_malformed_truth_file_through_the_cli_is_exit_2_naming_the_key(tmp_path, capsys):
    run = tmp_path / "run"
    run.mkdir()
    (run / "inventory.json").write_text(json.dumps(GOOD))
    bad = tmp_path / "truth.yml"
    bad.write_text("version: 1\nhosts:\n  192.0.2.21: {colour: red}\n")
    assert cli.main(["validate", str(run), "--truth", str(bad)]) == 2
    assert "colour" in capsys.readouterr().err


def test_a_host_without_a_tcp_section_scores_no_ports(tmp_path):
    f = tmp_path / "t.yml"
    f.write_text("version: 1\nhosts:\n  192.0.2.21: {smb_signing: required}\n")
    result = accuracy.score([device("192.0.2.21", [port(22, "ssh"), port(445)], smb_signing="required")],
                            accuracy.load_truth(f))
    assert result["clean"] is True and not [r for r in result["rows"] if r["layer"] == "tcp"]


def test_a_missed_host_counts_its_must_ports_as_misses(truth_file):
    result = accuracy.score([], accuracy.load_truth(truth_file))
    assert result["layers"]["tcp"]["miss"] == 5 and result["layers"]["tcp"]["miss_rate"] == 1.0


def test_a_rate_with_nothing_to_measure_is_none_never_zero(tmp_path):
    f = tmp_path / "t.yml"
    f.write_text("version: 1\nhosts:\n  192.0.2.21: {smb_signing: required}\n")
    result = accuracy.score([device("192.0.2.21", smb_signing="required")], accuracy.load_truth(f))
    assert result["layers"]["tcp"]["miss_rate"] is None and result["layers"]["tcp"]["fp_rate"] is None


@pytest.mark.parametrize("text, words", [
    ("version: 1\nhosts:\n  192.0.2.21: {}\n  192.0.2.21: {}\n", "192.0.2.21"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: {must: {22: ssh, 22: http}}}\n", "22"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: false}\n", "tcp"),
    ("version: 1\nhosts:\n  192.0.2.21: {tcp: {may: 0}}\n", "may"),
    ("version: true\nhosts:\n  192.0.2.21: {}\n", "version"),
    ("version: 1\nhost: {}\nhosts:\n  192.0.2.21: {}\n", "host"),
    ("version: 1\nhosts: {}\n", "no hosts"),
])
def test_a_truth_file_that_would_score_wrong_is_refused(tmp_path, text, words):
    f = tmp_path / "t.yml"
    f.write_text(text)
    with pytest.raises(accuracy.TruthError) as exc:
        accuracy.load_truth(f)
    assert words in str(exc.value)


def test_a_device_without_ips_is_found_once_and_never_also_untracked(truth_file):
    result = accuracy.score([{"id": "192.0.2.21", "ports": GOOD[0]["ports"], "smb_signing": "required",
                              "smb": {"smbv1": False}}], accuracy.load_truth(truth_file))
    assert result["layers"]["hosts"] == {"found": 1, "miss": 0, "untracked": 0}


def test_accuracy_json_is_derived_run_data_for_purge():
    assert purge.classify("20261120_150000/accuracy.json") == "derived"


def test_scan_validate_takes_the_site_lock(tmp_path, truth_file):
    run = tmp_path / "20261120_150000"
    run.mkdir()
    (run / "inventory.json").write_text(json.dumps(GOOD))
    lock = acquire(tmp_path, shared=False)                     # a purge holding the site
    try:
        assert cli.main(["validate", str(run), "--truth", str(truth_file)]) == 2
    finally:
        lock.release()
    assert cli.main(["validate", str(run), "--truth", str(truth_file)]) == 0


def test_the_recorded_truth_hash_is_of_the_bytes_that_were_scored(tmp_path, truth_file):
    import hashlib
    run = tmp_path / "run"
    run.mkdir()
    (run / "inventory.json").write_text(json.dumps(GOOD))
    assert cli.main(["validate", str(run), "--truth", str(truth_file)]) == 0
    doc = json.loads((run / "accuracy.json").read_text())
    assert doc["truth_sha256"] == hashlib.sha256(truth_file.read_bytes()).hexdigest()


# --- ACC1 follow-up: every run of a site scored into one index, plus a short trend (`scan validate --site S --all`) ---

BAD = [device("192.0.2.21", [port(22, "ssh"), port(445, "microsoft-ds"), port(8080, "http-proxy")],
              smb_signing="required", smbv1=False)]        # 3 of 5 must ports missed, one false positive


def make_run(site_dir, run_id, devices=None, run_json=None):
    d = site_dir / run_id
    d.mkdir(parents=True)
    if devices is not None:
        (d / "inventory.json").write_text(json.dumps(devices))
    if run_json is not None:
        (d / "run.json").write_text(json.dumps(run_json))
    return d


def state(run_id, **extra):
    return {"id": run_id, "range": "192.0.2.0/24", "profile": "standard", "started": "2026-11-20T15:00:00+05:30",
            "scanner_ip": None, "privileged": False, "stages": {}, "state": "done", "site": "lab", **extra}


def test_rates_are_per_layer_miss_and_false_positive_rates(truth_file):
    rates = accuracy.rates(accuracy.score(BAD, accuracy.load_truth(truth_file)))
    assert rates["hosts_miss_rate"] == 0.0
    assert rates["tcp_miss_rate"] == pytest.approx(3 / 5)
    assert rates["tcp_fp_rate"] == pytest.approx(1 / 3)
    assert rates["service_wrong_rate"] == 0.0
    assert rates["smb_signing_wrong_rate"] == 0.0 and rates["smbv1_wrong_rate"] == 0.0


def test_the_index_scores_every_run_with_an_inventory_oldest_first(tmp_path, truth_file):
    site = tmp_path / "lab"
    make_run(site, "20261120_150000", GOOD, state("20261120_150000", engine_commit="bb7db75"))
    make_run(site, "20261119_090000", BAD, state("20261119_090000", profile="quick"))
    make_run(site, "20261119_120000", run_json=state("20261119_120000"))        # no inventory: listed, not scored
    (site / "notes").mkdir()                                                    # not a run id: ignored
    index = accuracy.index_runs(site, accuracy.load_truth(truth_file))
    assert [r["run"] for r in index["runs"]] == ["20261119_090000", "20261120_150000"]
    old, new = index["runs"]
    assert old["clean"] is False and old["profile"] == "quick" and old["engine_commit"] is None
    assert old["rates"]["tcp_miss_rate"] == pytest.approx(3 / 5)
    assert new["clean"] is True and new["engine_commit"] == "bb7db75" and new["started"].startswith("2026-11-20")
    assert index["skipped"] == [{"run": "20261119_120000", "reason": "no inventory.json"}]


def test_an_unreadable_inventory_or_run_json_does_not_stop_the_index(tmp_path, truth_file):
    site = tmp_path / "lab"
    bad = make_run(site, "20261119_090000")
    (bad / "inventory.json").write_text("{not json")
    ok = make_run(site, "20261120_150000", GOOD)
    (ok / "run.json").write_text("{half-written")
    index = accuracy.index_runs(site, accuracy.load_truth(truth_file))
    assert [r["run"] for r in index["runs"]] == ["20261120_150000"]
    assert index["runs"][0]["profile"] is None and index["runs"][0]["started"] is None
    assert index["skipped"][0]["run"] == "20261119_090000" and "unreadable" in index["skipped"][0]["reason"]


def test_a_symlinked_run_folder_is_not_indexed(tmp_path, truth_file):
    site = tmp_path / "lab"
    real = make_run(tmp_path / "elsewhere", "20261120_150000", GOOD)
    site.mkdir()
    (site / "20261120_150000").symlink_to(real, target_is_directory=True)
    assert accuracy.index_runs(site, accuracy.load_truth(truth_file))["runs"] == []


def test_the_trend_shows_each_run_and_what_changed_since_the_previous_one(tmp_path, truth_file):
    site = tmp_path / "lab"
    make_run(site, "20261119_090000", BAD)
    make_run(site, "20261120_150000", GOOD)
    lines = accuracy.trend_lines(accuracy.index_runs(site, accuracy.load_truth(truth_file)))
    text = "\n".join(lines)
    assert lines[1].startswith("20261119_090000") and "NOT clean" in lines[1]
    assert lines[2].startswith("20261120_150000") and "clean" in lines[2]
    assert "tcp_miss_rate 60% -> 0% (better)" in text
    assert "tcp_fp_rate 33% -> 0% (better)" in text


def test_the_trend_of_a_single_run_says_there_is_nothing_to_compare(tmp_path, truth_file):
    site = tmp_path / "lab"
    make_run(site, "20261120_150000", GOOD)
    assert "only one scored run" in "\n".join(accuracy.trend_lines(accuracy.index_runs(site, accuracy.load_truth(truth_file))))


@pytest.fixture
def runs_root(tmp_path, monkeypatch):
    root = tmp_path / "runs"
    monkeypatch.setenv("SCAN_RUNS_DIR", str(root))
    return root


def test_scan_validate_all_writes_the_index_and_exits_by_the_latest_run(runs_root, truth_file, capsys):
    make_run(runs_root / "lab", "20261119_090000", GOOD)
    make_run(runs_root / "lab", "20261120_150000", BAD)
    assert cli.main(["validate", "--site", "lab", "--all", "--truth", str(truth_file)]) == 1   # latest is not clean
    doc = json.loads((runs_root / "lab" / "accuracy-index.json").read_text())
    assert doc["site"] == "lab" and doc["truth_sha256"] and len(doc["runs"]) == 2
    assert "tcp_miss_rate 0% -> 60% (worse)" in capsys.readouterr().out
    assert not (runs_root / "lab" / "20261119_090000" / "accuracy.json").exists()    # run folders are not written


def test_scan_validate_all_is_clean_when_the_latest_run_is(runs_root, truth_file):
    make_run(runs_root / "lab", "20261119_090000", BAD)
    make_run(runs_root / "lab", "20261120_150000", GOOD)
    assert cli.main(["validate", "--site", "lab", "--all", "--truth", str(truth_file)]) == 0


@pytest.mark.parametrize("argv", [
    ["validate", "--site", "../etc", "--all"],              # not a site name
    ["validate", "--site", "nosuch", "--all"],              # no runs folder
    ["validate", "--all"],                                  # --all needs --site
    ["validate", "--site", "lab"],                          # --site without --all and no run folder
    ["validate", "RUN", "--site", "lab", "--all"],          # one run or all of them, not both
])
def test_scan_validate_all_refuses_a_wrong_call(runs_root, truth_file, argv):
    make_run(runs_root / "lab", "20261120_150000", GOOD)
    assert cli.main(argv + ["--truth", str(truth_file)]) == 2


def test_scan_validate_all_refuses_a_site_with_no_scored_run(runs_root, truth_file):
    make_run(runs_root / "lab", "20261120_150000", run_json=state("20261120_150000"))
    assert cli.main(["validate", "--site", "lab", "--all", "--truth", str(truth_file)]) == 2


# --- acc1-index on the reviewed base: no-data rates, the site lock, purge, inventory checks ---

NO_TCP_TRUTH = "version: 1\nhosts:\n  192.0.2.21: {smb_signing: required}\n"


def test_a_rate_with_nothing_to_measure_stays_none_in_the_index(tmp_path):
    f = tmp_path / "t.yml"
    f.write_text(NO_TCP_TRUTH)
    rates = accuracy.rates(accuracy.score([device("192.0.2.21", smb_signing="required")], accuracy.load_truth(f)))
    assert rates["tcp_miss_rate"] is None and rates["tcp_fp_rate"] is None and rates["service_wrong_rate"] is None
    assert rates["smbv1_wrong_rate"] is None                    # the truth says nothing about SMBv1
    assert rates["smb_signing_wrong_rate"] == 0.0 and rates["hosts_miss_rate"] == 0.0


def test_the_trend_prints_no_data_as_n_a_and_never_calls_it_better_or_worse(tmp_path, truth_file):
    site = tmp_path / "lab"
    make_run(site, "20261119_090000", [device("192.0.2.21", smb_signing="required", smbv1=False)])
    make_run(site, "20261120_150000", GOOD)
    no_tcp = tmp_path / "no-tcp.yml"
    no_tcp.write_text(NO_TCP_TRUTH)
    lines = accuracy.trend_lines(accuracy.index_runs(site, accuracy.load_truth(no_tcp)))
    assert "n/a" in lines[1]                                    # tcp has nothing to measure under this truth
    index = accuracy.index_runs(site, accuracy.load_truth(truth_file))
    index["runs"][0]["rates"]["tcp_fp_rate"] = None             # an older run that had no reported port
    text = "\n".join(accuracy.trend_lines(index))
    assert "tcp_fp_rate n/a -> 0% (not comparable)" in text
    assert "better" not in next(line for line in text.splitlines() if "tcp_fp_rate" in line)


def test_the_index_skips_an_inventory_the_checker_refuses(tmp_path, truth_file):
    site = tmp_path / "lab"
    make_run(site, "20261119_090000", ["192.0.2.21"])           # a list, but not of device mappings
    make_run(site, "20261120_150000", GOOD)
    index = accuracy.index_runs(site, accuracy.load_truth(truth_file))
    assert [r["run"] for r in index["runs"]] == ["20261120_150000"]
    assert index["skipped"][0]["run"] == "20261119_090000" and "unreadable" in index["skipped"][0]["reason"]


def test_scan_validate_all_takes_the_site_lock(runs_root, truth_file):
    make_run(runs_root / "lab", "20261120_150000", GOOD)
    lock = acquire(runs_root / "lab", shared=False)             # a purge holding the site
    try:
        assert cli.main(["validate", "--site", "lab", "--all", "--truth", str(truth_file)]) == 2
        assert not (runs_root / "lab" / "accuracy-index.json").exists()
    finally:
        lock.release()
    assert cli.main(["validate", "--site", "lab", "--all", "--truth", str(truth_file)]) == 0


def test_accuracy_index_json_is_derived_and_a_purge_keeps_it_by_name_not_as_unclassified(tmp_path, monkeypatch):
    from datetime import datetime
    from scanengine.site import load_site
    assert purge.classify("accuracy-index.json") == "derived"
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    site = load_site("example")
    site_dir = tmp_path / "example"
    site_dir.mkdir()
    (site_dir / "accuracy-index.json").write_text("{}")
    plan = purge.build_plan(site, site_dir, policy=site.retention, filters={k: None for k in purge.FILTER_KEYS},
                            now=datetime(2027, 6, 1, 12, 0).astimezone())
    assert "accuracy-index.json" not in plan.unclassified
    assert not [e for e in plan.entries if e.site_rel == "accuracy-index.json"]     # never planned for deletion
    assert [k.reason for k in plan.kept if k.site_rel == "accuracy-index.json"] == [purge.NO_AGE]
