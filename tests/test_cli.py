import json
import shutil

from helpers import nmap_xml, xhost, xport, xscript
from scanengine import cli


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
