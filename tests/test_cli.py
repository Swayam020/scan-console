import json
import shutil

from helpers import nmap_xml, xhost, xport, xscript
from scanengine import cli
from scanengine.run import RunState, StageState


def test_import_harness_rebuilds_inventory(tmp_path, monkeypatch):
    harness = tmp_path / "harness"
    harness.mkdir()
    (harness / "hosts.json").write_text(json.dumps([
        {"ip": "192.0.2.10", "mac": "00:09:0f:00:00:01", "name": "", "seen_by": "tcp+arp"},
        {"ip": "192.0.2.11", "mac": "00:09:0f:00:00:01", "name": "", "seen_by": "arp"}]))
    (harness / "ports.xml").write_text(nmap_xml(xhost("192.0.2.10", ports=xport(22, "ssh"))))
    (harness / "versions.xml").write_text(nmap_xml(xhost("192.0.2.10", ports=xport(22, "ssh", "OpenSSH"),
                                                         hostscripts=xscript("nbstat", "NetBIOS name: FW1, x"))))
    (harness / "wazuh_agents.txt").write_text("")
    config = tmp_path / "config"
    shutil.copytree(cli.CONFIG, config)
    (config / "scope.allow").write_text("192.0.2.0/24\n")
    (config / "scope.deny").write_text("")
    (config / "scope.fragile").write_text("")
    monkeypatch.setattr(cli, "CONFIG", config)
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    assert cli.main(["import-harness", str(harness), "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = (tmp_path / "runs").iterdir()
    devices = json.loads((run_dir / "inventory.json").read_text())
    assert [d["ips"] for d in devices] == [["192.0.2.10", "192.0.2.11"]]
    assert devices[0]["role"] == "linux"
    assert "devices 1" in cli.summary(run_dir)


def test_run_refuses_range_outside_scope(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    shutil.copytree(cli.CONFIG, config)
    (config / "scope.allow").write_text("192.0.2.0/24\n")
    monkeypatch.setattr(cli, "CONFIG", config)
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    assert cli.main(["run", "--range", "198.51.100.0/24", "--profile", "quick", "--no-baseline"]) == 2
    assert "not inside scope.allow" in capsys.readouterr().err


def test_run_refuses_unwritable_baseline_before_creating_a_run(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    shutil.copytree(cli.CONFIG, config)
    (config / "scope.allow").write_text("192.0.2.0/24\n")
    monkeypatch.setattr(cli, "CONFIG", config)
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    monkeypatch.setenv("SCAN_BASELINE_FILE", str(tmp_path / "no-such-dir" / "known-context.md"))
    assert cli.main(["run", "--range", "192.0.2.0/24", "--profile", "quick"]) == 2
    err = capsys.readouterr().err
    assert "is not writable" in err and "--no-baseline" in err
    assert not (tmp_path / "runs").exists()


def test_summary_without_analysis_says_so(tmp_path):
    want = f"run {tmp_path.name}: analysis produced no inventory (see run.json)"
    assert cli.summary(tmp_path) == want
    (tmp_path / "inventory.json").write_text("[]")      # findings.json still missing
    assert cli.summary(tmp_path) == want


def write_analysis(run_dir, devices):
    (run_dir / "inventory.json").write_text(json.dumps(devices))
    (run_dir / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))


def test_summary_says_wazuh_was_not_checked(tmp_path):
    write_analysis(tmp_path, [{"id": "192.0.2.5", "ips": ["192.0.2.5", "192.0.2.6"],
                               "wazuh": None, "wazuh_checked": False}])
    line = cli.summary(tmp_path).splitlines()[0]
    assert line.endswith("· Wazuh agents not checked")
    assert "with Wazuh agent" not in line


def test_summary_counts_agents_when_wazuh_was_checked(tmp_path):
    write_analysis(tmp_path, [{"id": "192.0.2.5", "ips": ["192.0.2.5", "192.0.2.6"],
                               "wazuh": {"id": "6"}, "wazuh_checked": True},
                              {"id": "192.0.2.7", "ips": ["192.0.2.7"], "wazuh": None}])
    line = cli.summary(tmp_path).splitlines()[0]        # the second device has no key: checked
    assert line.endswith("· with Wazuh agent 1 devices / 2 addresses")


def test_rebuild_reports_a_missing_run_json_as_a_message(tmp_path, capsys):
    assert cli.main(["rebuild", str(tmp_path)]) == 2    # no run.json: FileNotFoundError, not a traceback
    err = capsys.readouterr().err
    assert err.startswith("scan:") and "Traceback" not in err


def test_run_reports_a_bad_scope_line_as_a_message(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config"
    shutil.copytree(cli.CONFIG, config)
    (config / "scope.allow").write_text("not-an-ip\n")
    monkeypatch.setattr(cli, "CONFIG", config)
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    assert cli.main(["run", "--range", "192.0.2.0/30"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("scan:") and "scope.allow:1" in err and "Traceback" not in err


def run_state(stages, state="done"):
    return RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83",
                    privileged=True, stages=stages, state=state)


def test_exit_code_is_one_for_a_failed_stage_or_a_stop():
    assert cli.exit_code(run_state({"ports": StageState(state="failed"),
                                    "analyse": StageState(state="done")})) == 1
    assert cli.exit_code(run_state({"ports": StageState(state="stopped")},
                                   state="stopped")) == 1
    assert cli.exit_code(run_state({"discover": StageState(state="done"),
                                    "web": StageState(state="skipped"),
                                    "analyse": StageState(state="done")})) == 0
