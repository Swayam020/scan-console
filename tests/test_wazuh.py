import json
import subprocess
import sys

import pytest

from helpers import make_ctx
from scanengine import wazuh
from scanengine.siem import WazuhSiem
from scanengine.stages import wazuh as wazuh_stage
from scanengine.wazuh import (AGENTS_PY, ALERTS_PY, SshRunner, WazuhError, parse_agents,
                              utc_since)

AGENTS = ("0|wazuh-server|127.0.0.1|127.0.0.1|active|253402300799|Amazon Linux\n"
          "6|pc-a|192.0.2.5|any|active|1794475000|Microsoft Windows 11 Pro\n"
          "7|pc-b|192.0.2.9|any|disconnected|1794400000|Microsoft Windows 11 Pro\n")
HOST = "siem-reader@198.51.100.9"          # documentation range; no real host is contacted


def test_parse_agents():
    agents = parse_agents(AGENTS + "garbage line\n")
    assert [a["name"] for a in agents] == ["wazuh-server", "pc-a", "pc-b"]
    assert agents[1] == {"id": "6", "name": "pc-a", "ip": "192.0.2.5", "status": "active",
                         "os": "Microsoft Windows 11 Pro", "last_keepalive": 1794475000}


def test_utc_since_converts_offset():
    assert utc_since("2026-11-12T14:50:00+05:30") == "2026-11-12T09:20:00"


class FakeRunner:
    """Stands in for SshRunner: one canned stdout per script, and the calls it was asked to make."""

    def __init__(self, alerts):
        self.alerts, self.calls = alerts, []

    def __call__(self, script, args):
        self.calls.append((script, args))
        return AGENTS if script == AGENTS_PY else json.dumps(self.alerts)


def test_stage_writes_agents_and_alerts(tmp_path):
    fake = FakeRunner([{"rule": "5710", "level": 5, "description": "sshd", "agent": "pc-a", "count": 2}])
    ctx = make_ctx(tmp_path, siem=WazuhSiem(HOST, tmp_path / "ssh-pass", runner=fake))
    result = wazuh_stage.run(ctx)
    # the register lands as parsed rows, so nothing downstream has to read the Wazuh wire format
    assert json.loads((tmp_path / "wazuh_agents.json").read_text()) == parse_agents(AGENTS)
    summary = json.loads((tmp_path / "wazuh.json").read_text())
    assert summary["agents_active"] == 2 and summary["alerts_from_scan"] == 2
    assert fake.calls[1] == (ALERTS_PY, ["2026-11-12T09:20:00", "192.0.2.6"])
    assert result.counts == {"agents_active": 2, "alerts_from_scan": 2}


def test_stage_failure_is_reported_not_raised(tmp_path):
    def broken(script, args):
        raise WazuhError("credential file missing")
    ctx = make_ctx(tmp_path, siem=WazuhSiem(HOST, tmp_path / "ssh-pass", runner=broken))
    result = wazuh_stage.run(ctx)
    assert result.state == "failed" and "credential" in result.reason


def test_stage_skipped_without_connection(tmp_path):
    assert wazuh_stage.run(make_ctx(tmp_path)).state == "skipped"


def alert(ts, rule="5710"):
    return json.dumps({"timestamp": ts, "agent": {"id": "001", "name": "pc-a", "ip": "192.0.2.9"},
                       "rule": {"id": rule, "level": 5,
                                "description": "sshd: Failed password for user from 192.0.2.50"},
                       "full_log": "Failed password for invalid user from 192.0.2.50 port 52984 ssh2"})


def test_alerts_cutoff_compares_real_times(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("".join(alert(ts) + "\n" for ts in (
        "2026-11-12T14:40:00.000+0530",      # 09:10 UTC: before the window
        "2026-11-12T14:55:00.000+0530",      # 09:25 UTC: inside it
        "2026-11-12T15:42:40.717252984+05:30",  # nanoseconds, colon offset: inside it
        "garbage")))                         # unusable timestamp
    proc = subprocess.run([sys.executable, "-", "2026-11-12T09:20:00", "192.0.2.50", str(path)],
                          input=ALERTS_PY, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    alerts = json.loads(proc.stdout)
    assert len(alerts) == 1 and alerts[0]["count"] == 2 and alerts[0]["agent"] == "pc-a"


def test_ssh_runner_requires_a_host():
    with pytest.raises(TypeError):                      # no default host: it comes from the site
        SshRunner()


def test_ssh_missing_credential_file_is_an_error(tmp_path):
    with pytest.raises(WazuhError) as exc:
        SshRunner(HOST, tmp_path / "missing")("x", [])
    assert "missing" in str(exc.value)


def test_ssh_timeout_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")

    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)

    monkeypatch.setattr(wazuh.subprocess, "run", boom)
    with pytest.raises(WazuhError) as exc:
        SshRunner(HOST, tmp_path / "ssh-pass")("x", [])
    assert "timed out" in str(exc.value)


def test_ssh_nonzero_exit_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        args=[], returncode=255, stdout="", stderr="Permission denied"))
    with pytest.raises(WazuhError) as exc:
        SshRunner(HOST, tmp_path / "ssh-pass")("x", [])
    assert "255" in str(exc.value)


def test_password_stays_out_of_argv_and_env(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs.get("env", {})
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wazuh.subprocess, "run", fake_run)
    assert SshRunner(HOST, tmp_path / "ssh-pass")("x", []) == ""
    assert "s3cret" not in seen["argv"]
    assert all("s3cret" not in str(v) for v in seen["env"].values())


@pytest.mark.parametrize("host", [HOST, "-oProxyCommand=id"])
def test_the_ssh_argv_ends_its_options_before_the_host(tmp_path, monkeypatch, host):
    """`--` sits right before the destination, so even a host that reached here option-shaped
    (site.py refuses one; this is the second wall) is a destination to ssh, never an option."""
    (tmp_path / "ssh-pass").write_text("s3cret")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wazuh.subprocess, "run", fake_run)
    SshRunner(host, tmp_path / "ssh-pass")("x", ["a"])
    argv = seen["argv"]
    at = argv.index(host)
    assert argv[at - 1] == "--" and argv.count("--") == 1
    assert argv[at + 1:] == ["sudo python3 - a"]


def alert_about(address, rule):
    """One in-window alert whose only mention of an address is `address`, in its full_log."""
    return json.dumps({"timestamp": "2026-11-12T14:55:00.000+0530",
                       "agent": {"id": "001", "name": "pc-a", "ip": "192.0.2.9"},
                       "rule": {"id": rule, "level": 5, "description": "sshd: Failed password"},
                       "full_log": f"Failed password for invalid user from {address} port 52984 ssh2"})


def test_an_alert_counts_only_where_the_scanner_address_stands_alone(tmp_path):
    """10.0.0.15 and 110.0.0.1 hold 10.0.0.1 as a substring and are other hosts; only 10.0.0.1
    itself, followed by a non-digit, is the scanner (M2)."""
    path = tmp_path / "alerts.json"
    path.write_text("".join(alert_about(a, r) + "\n" for a, r in (
        ("10.0.0.15", "9001"), ("110.0.0.1", "9002"), ("10.0.0.1", "9003"), ("10.0.0.1:22", "9004"))))
    proc = subprocess.run([sys.executable, "-", "2026-11-12T09:20:00", "10.0.0.1", str(path)],
                          input=ALERTS_PY, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert sorted(a["rule"] for a in json.loads(proc.stdout)) == ["9003", "9004"]
