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
