"""R29 (laptop F-a, 23 Nov): ports of a group whose nmap confirmation failed stay in ports.json and
the report (PORTS-FAIL-1) but get no deep probe: no version, web, TLS, SMB or SSH call. F-b: only
a guard refusal or an OS error is a group's failure; a programming error still surfaces.
Synthetic RFC 5737 addresses only."""
import json
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx
from scanengine.grammar import Refused
from scanengine.stages import confirmed_only, ports, ssh, versions

from scanengine.intensity import SCALE
from test_ports_failed_groups import FOUND, handler_for, run_ports
from test_versions_parallel import per_host_handler

OK, STRUGGLING = "192.0.2.2", "192.0.2.3"
TABLE = {OK: [{"port": 22, "proto": "tcp", "service": "ssh"}],
         STRUGGLING: [{"port": 22, "proto": "tcp", "unconfirmed": True},
                      {"port": 443, "proto": "tcp", "unconfirmed": True}]}


def test_confirmed_only_drops_unconfirmed_ports_and_keeps_the_host():
    got = confirmed_only(TABLE)
    assert got == {OK: TABLE[OK], STRUGGLING: []}      # listed, nothing to probe
    assert confirmed_only(None) is None and TABLE[STRUGGLING][0]["unconfirmed"] is True   # no mutation


def test_versions_makes_no_call_to_a_host_whose_confirmation_failed(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps(TABLE))
    guard = FakeGuard(tmp_path, handler=per_host_handler(tmp_path))
    result = versions.run(make_ctx(tmp_path, guard, intensity=SCALE))
    named = {a for _, args in guard.calls for a in args if a.startswith("192.0.2.")}
    assert named == {OK}
    assert result.state == "done" and result.counts["unconfirmed_skipped"] == 1


def test_ssh_targets_skip_unconfirmed_port_22(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps(TABLE))
    assert ssh.targets(make_ctx(tmp_path, FakeGuard(tmp_path))) == [(OK, 22)]


def test_every_deep_stage_reads_ports_json_through_confirmed_only():
    """A stage that reads ports.json and is not the ports stage itself must pass what it read
    through confirmed_only (source check, so a new reader cannot forget it)."""
    stage_dir = Path(ports.__file__).parent
    bad = []
    for path in sorted(stage_dir.glob("*.py")):
        if path.name in ("ports.py", "__init__.py"):
            continue
        text = path.read_text()
        if '"ports.json"' in text and "confirmed_only(" not in text:
            bad.append(path.name)
        reads = text.count('"ports.json"')
        wrapped = text.count("confirmed_only(")
        if reads > wrapped:
            bad.append(f"{path.name}: {reads} reads, {wrapped} confirmed_only")
    assert bad == []


@pytest.mark.parametrize("exc", [TypeError("bug"), KeyError("bug")])
def test_a_programming_error_in_one_group_is_not_a_group_failure(tmp_path, exc):
    base = handler_for(tmp_path, FOUND)

    def handler(tool, args, log):
        if tool == "nmap" and "ports/1.xml" in args:
            raise exc
        return base(tool, args, log)
    with pytest.raises(type(exc)):
        run_ports(tmp_path, handler)


@pytest.mark.parametrize("exc", [Refused("not in scope"), OSError("exec format error")])
def test_a_refusal_or_os_error_is_that_group_s_failure(tmp_path, exc):
    base = handler_for(tmp_path, FOUND)

    def handler(tool, args, log):
        if tool == "nmap" and "ports/1.xml" in args:
            raise exc
        return base(tool, args, log)
    result = run_ports(tmp_path, handler)
    assert result.state == "partial" and result.counts["failed_groups"][0]["group"] == 1
