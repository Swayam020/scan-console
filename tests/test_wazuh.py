import json
import subprocess
import sys
from functools import partial
from datetime import datetime, timedelta, timezone

import pytest

from helpers import make_ctx, make_scope
from scanengine import wazuh
from scanengine.grammar import SIEM_SSH_OPTIONS, Ctx, Refused
from scanengine.guard import SIEM_SSH, WINDOW_ENDED, Guard, Stopped, WindowEnded, siem_ssh_argv
from scanengine.siem import WazuhSiem
from scanengine.stages import wazuh as wazuh_stage
from scanengine.wazuh import (AGENTS_PY, ALERTS_PY, SshRunner, WazuhError, parse_agents,
                              utc_since)

AGENTS = "".join(json.dumps(r) + "\n" for r in (        # AGENTS_PY's wire format: one JSON array per row (NEXT 429)
    [0, "wazuh-server", "127.0.0.1", "127.0.0.1", "active", 253402300799, "Amazon Linux"],
    [6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "Microsoft Windows 11 Pro"],
    [7, "pc-b", "192.0.2.9", "any", "disconnected", 1794400000, "Microsoft Windows 11 Pro"]))
HOST = "siem-reader@198.51.100.9"          # documentation range; no real host is contacted


def unaudited(host):
    """The vetter a caller with no run gets (the doctor's `--probe`): the grammar, no audit line."""
    return partial(siem_ssh_argv, siem_host=host)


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
        SshRunner(HOST, tmp_path / "missing", unaudited(HOST))("x", [])
    assert "missing" in str(exc.value)


def test_ssh_timeout_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")

    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="ssh", timeout=1)

    monkeypatch.setattr(wazuh.subprocess, "run", boom)
    with pytest.raises(WazuhError) as exc:
        SshRunner(HOST, tmp_path / "ssh-pass", unaudited(HOST))("x", [])
    assert "timed out" in str(exc.value)


def test_ssh_nonzero_exit_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        args=[], returncode=255, stdout="", stderr="Permission denied"))
    with pytest.raises(WazuhError) as exc:
        SshRunner(HOST, tmp_path / "ssh-pass", unaudited(HOST))("x", [])
    assert "255" in str(exc.value)


def test_password_stays_out_of_argv_and_env(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs.get("env", {})
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wazuh.subprocess, "run", fake_run)
    assert SshRunner(HOST, tmp_path / "ssh-pass", unaudited(HOST))("x", []) == ""
    assert "s3cret" not in seen["argv"]
    assert all("s3cret" not in str(v) for v in seen["env"].values())


def test_the_ssh_argv_ends_its_options_before_the_host(tmp_path, monkeypatch):
    """`--` sits right before the destination, so the host is only ever a destination to ssh."""
    (tmp_path / "ssh-pass").write_text("s3cret")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wazuh.subprocess, "run", fake_run)
    SshRunner(HOST, tmp_path / "ssh-pass", unaudited(HOST))("x", ["a"])
    argv = seen["argv"]
    at = argv.index(HOST)
    assert argv[at - 1] == "--" and argv.count("--") == 1
    assert argv[at + 1:] == ["sudo python3 -I - a"]


def test_an_option_shaped_host_never_reaches_ssh(tmp_path, monkeypatch):
    """site.py refuses an option-shaped siem.host at load (M1); the grammar is the second wall, and
    it refuses one even when it is the configured host, so ssh is never started with it."""
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", no_network)
    host = "-oProxyCommand=id"
    with pytest.raises(WazuhError) as exc:
        SshRunner(host, tmp_path / "ssh-pass", unaudited(host))("x", ["a"])
    assert "siem.host" in str(exc.value)


# --- GUARD-W: the ssh call goes through the guard's grammar and audit ------------------------------
#
# Every external process goes through the guard. The Wazuh query cannot use `Guard.call` (it needs
# the script on stdin, the SSH_ASKPASS environment and the output back), so the guard vets and
# audits the argv (`Guard.vet_siem`) and SshRunner runs exactly the argv it was handed. Nothing
# here starts ssh: `subprocess.run` is a fake in every test, and a refused call must not reach it.

EXPECTED_ARGV = ["ssh", "-q", "-o", "StrictHostKeyChecking=accept-new",
                 "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
                 "-o", "NumberOfPasswordPrompts=1", "--", HOST,
                 "sudo python3 -I - 2026-11-12T09:20:00 192.0.2.6"]


def no_network(*_a, **_k):
    raise AssertionError("a refused call reached subprocess.run")


def siem_guard(tmp_path, siem_host=HOST):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    ctx = Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")
    # no ssh in tool_paths: the guard's own vetter names the binary, as SshRunner always has
    return Guard(ctx, tmp_path / "audit.jsonl", {}, siem_host=siem_host)


def audit_lines(tmp_path):
    return [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]


def recording_run(seen):
    def fake_run(argv, **kwargs):
        seen.update(argv=argv, input=kwargs.get("input"), env=kwargs.get("env", {}))
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="ok", stderr="")
    return fake_run


def test_the_normal_call_is_allowed_audited_and_run_as_vetted(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    seen = {}
    monkeypatch.setattr(wazuh.subprocess, "run", recording_run(seen))
    guard = siem_guard(tmp_path)
    out = SshRunner(HOST, tmp_path / "ssh-pass", guard.vet_siem)(ALERTS_PY,
                                                                 ["2026-11-12T09:20:00", "192.0.2.6"])
    assert out == "ok"
    assert seen["argv"] == EXPECTED_ARGV
    assert seen["input"] == ALERTS_PY                       # the script still goes on stdin
    assert seen["env"]["SSH_ASKPASS_REQUIRE"] == "force"    # and the askpass method is unchanged
    line, = audit_lines(tmp_path)
    assert line["result"] == "ALLOWED" and line["tool"] == SIEM_SSH == "siem-ssh"
    assert line["args"] == EXPECTED_ARGV[1:] and line["targets"] == [HOST]
    assert line["run"] == "run"
    assert "s3cret" not in json.dumps(line)                 # the password is never audited


def test_a_different_host_is_refused_audited_and_never_run(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", no_network)
    guard = siem_guard(tmp_path)
    other = "siem-reader@198.51.100.10"
    with pytest.raises(WazuhError) as exc:
        SshRunner(other, tmp_path / "ssh-pass", guard.vet_siem)(AGENTS_PY, [])
    assert "siem.host" in str(exc.value)
    line, = audit_lines(tmp_path)
    assert line["result"] == "REFUSED" and line["tool"] == "siem-ssh"
    assert line["args"] == [other] and "siem.host" in line["reason"]


@pytest.mark.parametrize("args", [
    ["-oProxyCommand=id", HOST],                    # an ssh option before the destination
    ["-o", "ProxyCommand=id", HOST],
    ["-q", HOST],                                   # even a forced one: the grammar adds those
    ["--", HOST],
    [HOST, "-oProxyCommand=id"],                    # a script argument shaped like an option
    [HOST, "a\nb"],                                 # or carrying a control character
    [],                                             # no destination at all
])
def test_anything_but_the_host_and_plain_script_args_is_refused(tmp_path, args):
    guard = siem_guard(tmp_path)
    with pytest.raises(Refused):
        guard.vet_siem(args)
    line, = audit_lines(tmp_path)
    assert line["result"] == "REFUSED" and line["args"] == args and line["reason"]


def test_a_site_with_no_siem_host_refuses_every_ssh_call(tmp_path):
    guard = siem_guard(tmp_path, siem_host=None)
    with pytest.raises(Refused) as exc:
        guard.vet_siem([HOST])
    assert "siem.host" in str(exc.value)
    assert audit_lines(tmp_path)[0]["result"] == "REFUSED"


def test_the_forced_options_are_the_ones_ssh_has_always_had():
    """D-11 (pinning, sudo) is not decided here: the grammar forces today's options, unchanged."""
    assert SIEM_SSH_OPTIONS == tuple(EXPECTED_ARGV[1:10])
    assert siem_ssh_argv([HOST], HOST) == [*EXPECTED_ARGV[:12], "sudo python3 -I - "]


def test_the_runner_needs_a_vetter():
    with pytest.raises(TypeError):                      # no ssh call that skips the grammar
        SshRunner(HOST, "ssh-pass")


def alert_about(address, rule):
    """One in-window alert whose only mention of an address is `address`, in its full_log."""
    return json.dumps({"timestamp": "2026-11-12T14:55:00.000+0530",
                       "agent": {"id": "001", "name": "pc-a", "ip": "192.0.2.9"},
                       "rule": {"id": rule, "level": 5, "description": "sshd: Failed password"},
                       "full_log": f"Failed password for invalid user from {address} port 52984 ssh2"})


def test_an_alert_counts_only_where_the_scanner_address_stands_alone(tmp_path):
    """192.0.2.15 and 1192.0.2.1 hold 192.0.2.1 as a substring and are other text; only 192.0.2.1
    itself, followed by a non-digit, is the scanner (M2). RFC 5737 addresses only (NEXT 429 O3)."""
    path = tmp_path / "alerts.json"
    path.write_text("".join(alert_about(a, r) + "\n" for a, r in (
        ("192.0.2.15", "9001"), ("1192.0.2.1", "9002"), ("192.0.2.1", "9003"), ("192.0.2.1:22", "9004"))))
    proc = subprocess.run([sys.executable, "-", "2026-11-12T09:20:00", "192.0.2.1", str(path)],
                          input=ALERTS_PY, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert sorted(a["rule"] for a in json.loads(proc.stdout)) == ["9003", "9004"]


# c7 review, 20 Nov: the SIEM ssh call obeys a Stop and the engagement window exactly as
# `Guard.call` does, so no Wazuh session starts after the operator stopped the run or the window
# closed. Stopped/WindowEnded are not Refused, so they pass through SshRunner to the pipeline.
def test_no_ssh_call_starts_after_a_stop(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", no_network)
    guard = siem_guard(tmp_path)
    guard.stopped = True
    with pytest.raises(Stopped):
        SshRunner(HOST, tmp_path / "ssh-pass", guard.vet_siem)(AGENTS_PY, [])
    line, = audit_lines(tmp_path)
    assert line["result"] == "REFUSED" and line["tool"] == "siem-ssh"
    assert line["reason"] == "run was stopped"


def test_no_ssh_call_starts_after_the_window_ends(tmp_path, monkeypatch):
    (tmp_path / "ssh-pass").write_text("s3cret")
    monkeypatch.setattr(wazuh.subprocess, "run", no_network)
    guard = siem_guard(tmp_path)
    guard.not_after = datetime.now(timezone.utc) - timedelta(seconds=1)
    with pytest.raises(WindowEnded):
        SshRunner(HOST, tmp_path / "ssh-pass", guard.vet_siem)(AGENTS_PY, [])
    line, = audit_lines(tmp_path)
    assert line["result"] == "REFUSED" and line["reason"] == WINDOW_ENDED
