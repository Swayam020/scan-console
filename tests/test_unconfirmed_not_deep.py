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


def test_every_ports_json_reader_calls_confirmed_only():
    """A module that names ports.json (not the ports stage, which writes it) must call
    confirmed_only: parsed, so a comment or a docstring does not count (review round 1, I2)."""
    import ast

    stage_dir = Path(ports.__file__).parent
    bad = []
    for path in [*sorted(stage_dir.glob("*.py")), stage_dir.parent / "pipeline.py"]:
        if path.name in ("ports.py", "__init__.py"):
            continue
        tree = ast.parse(path.read_text())
        names = any(isinstance(n, ast.Constant) and n.value == "ports.json" for n in ast.walk(tree))
        calls = any(isinstance(n, ast.Call) and getattr(n.func, "id", None) == "confirmed_only"
                    for n in ast.walk(tree))
        if names and not calls:
            bad.append(path.name)
    assert bad == []


def _versions_json(tmp_path, ip, port):
    (tmp_path / "versions.json").write_text(json.dumps({ip: {"ports": [
        {"port": port, "proto": "tcp", "service": "https", "product": "", "scripts": {},
         "cert_sha1": None}], "hostscripts": {}}}))


@pytest.mark.parametrize("with_versions", [False, True])
def test_web_asks_httpx_nothing_about_an_unconfirmed_host(tmp_path, with_versions):
    from helpers import tool_infos
    from scanengine.stages import web
    from test_stages import httpx_then_nuclei

    (tmp_path / "ports.json").write_text(json.dumps(
        {OK: [{"port": 443, "proto": "tcp"}],
         STRUGGLING: [{"port": 443, "proto": "tcp", "unconfirmed": True},
                      {"port": 8080, "proto": "tcp", "unconfirmed": True}]}))
    if with_versions:
        _versions_json(tmp_path, OK, 443)
    guard = httpx_then_nuclei(tmp_path, "")
    web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                     tools=tool_infos("nmap", "nuclei", "httpx")))
    named = " ".join(a for _, args in guard.calls for a in args)
    assert OK in named and STRUGGLING not in named


def test_tls_targets_leave_out_an_unconfirmed_host_without_versions(tmp_path):
    from helpers import tool_infos
    from scanengine.stages import tls

    (tmp_path / "ports.json").write_text(json.dumps(
        {OK: [{"port": 443, "proto": "tcp"}],
         STRUGGLING: [{"port": 465, "proto": "tcp", "unconfirmed": True}]}))
    # .3 never got -sV, so it takes the port-number path (465 is one of its implicit-TLS ports;
    # 443/8443 come through httpx.json instead, which web already filters)
    _versions_json(tmp_path, OK, 443)
    got = tls.targets(make_ctx(tmp_path, FakeGuard(tmp_path), tools=tool_infos("testssl")))
    assert {t[0] for t in got} == {OK}


def test_smb_calls_nxc_only_on_a_confirmed_445(tmp_path):
    from helpers import tool_infos
    from scanengine.stages import smb
    from test_stages import nxc_plays

    (tmp_path / "ports.json").write_text(json.dumps(
        {OK: [{"port": 445, "proto": "tcp"}],
         STRUGGLING: [{"port": 445, "proto": "tcp", "unconfirmed": True}]}))
    guard = nxc_plays(tmp_path)
    smb.run(make_ctx(tmp_path, guard, tools=tool_infos("nxc")))
    named = [a for _, args in guard.calls for a in args if a.startswith("192.0.2.")]
    assert named == [OK]


def test_a_partial_ports_stage_still_gets_estimates_for_the_confirmed_hosts(tmp_path):
    """I1: an upstream `partial` ports stage feeds the estimate (DEPENDS runs the stages), and the
    estimate counts what the stages probe: the hosts with a confirmed port."""
    from scanengine.intensity import TODAY
    from scanengine.pipeline import run_pipeline
    from scanengine.stages import StageResult
    from test_estimate import new_state

    def run(sub, ports_state, table):
        d = tmp_path / sub
        d.mkdir()
        (d / "ports.json").write_text(json.dumps(table))
        # beside it, as the ports stage writes it: the Z0.2 hand-off classifies from both, with
        # the product rules (make_ctx's config_dir is the run folder)
        (d / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": ""} for ip in table]))
        (d / "rules.yml").write_text((Path(ports.__file__).parents[2] / "config" / "rules.yml")
                                     .read_text())

        def discover(ctx):
            return StageResult("done", counts={"targets": 3, "live": 3})

        def ports_stub(ctx):
            return StageResult(ports_state, counts={"hosts": 3, "with_open": len(table)})
        reg = {"discover": discover, "ports": ports_stub,
               "versions": lambda c: StageResult("done", counts={})}
        st = run_pipeline(new_state(["discover", "ports", "versions"]),
                          make_ctx(d, intensity=TODAY), {}, reg)
        return st.stages["versions"].counts

    confirmed = [{"port": 22, "proto": "tcp"}]
    partial = run("p", "partial", {OK: confirmed, "192.0.2.4": confirmed,
                                   STRUGGLING: [{"port": 22, "proto": "tcp", "unconfirmed": True}]})
    done = run("d", "done", {OK: confirmed, "192.0.2.4": confirmed})
    assert partial["estimate_basis"] == "exact" and partial["estimate_s"] == done["estimate_s"] > 0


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
