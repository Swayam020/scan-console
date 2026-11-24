"""ports: a failed confirmation group keeps naabu's ports (PORTS-FAIL-1, R27); pipeline accepts a
partial upstream. Synthetic RFC 5737 addresses only."""
import json
import shutil
import subprocess
from pathlib import Path

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine.intensity import SCALE, TODAY
from scanengine.stages import ports

A, B, C = "192.0.2.2", "192.0.2.3", "192.0.2.4"
LIVE = [{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in (A, B, C)]


def naabu_file(found):
    return "".join(json.dumps({"ip": ip, "port": p, "protocol": "tcp"}) + "\n" for ip, p in found)


def handler_for(tmp_path, found, bad=None, bad_kind="rc"):
    """naabu writes `found`; each nmap group call writes its XML, except the groups in `bad`."""
    bad = bad or set()

    def handler(tool, args, log):
        if tool == "naabu":
            (tmp_path / "naabu.json").write_text(naabu_file(found))
            return 0
        out = args[args.index("-oX") + 1]
        hosts = [a for a in args if a.startswith("192.0.2.")]
        wanted = args[args.index("-p") + 1].split(",")
        if out in bad or "ports.xml" in bad:
            (tmp_path / out).write_text("<nmaprun><host")          # half-written
            if bad_kind == "timeout":
                raise subprocess.TimeoutExpired("nmap", 1)
            return 2
        (tmp_path / out).write_text(nmap_xml(*(
            xhost(h, ports="".join(xport(int(p), "svc") for p in wanted)) for h in hosts)))
        return 0
    return handler


def run_ports(tmp_path, handler, intensity=SCALE):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    # make_ctx's config_dir is the run folder: without rules.yml the stage fails closed (Z3)
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", tmp_path / "rules.yml")
    guard = FakeGuard(tmp_path, handler=handler)
    return ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100}, intensity=intensity,
                              tools=tool_infos("nmap", "naabu")))


FOUND = [(A, 22), (B, 80), (B, 443), (C, 22)]       # groups in port-list order: (22,) -> A,C ; (80,443) -> B


def test_a_failed_group_is_partial_and_keeps_naabus_ports(tmp_path):
    result = run_ports(tmp_path, handler_for(tmp_path, FOUND, bad={"ports/1.xml"}))
    assert result.state == "partial"
    assert "group 1" in result.reason and "nmap exited 2" in result.reason
    assert result.counts["failed_groups"] == [{"group": 1, "hosts": [B], "reason": "nmap exited 2"}]
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert [p["port"] for p in saved[B]] == [80, 443]
    assert all(p["unconfirmed"] is True and p["proto"] == "tcp" for p in saved[B])
    assert {"service", "product", "version", "cpes", "scripts", "cert_sha1"} <= set(saved[B][0])
    assert [p["port"] for p in saved[A]] == [22] and "unconfirmed" not in saved[A][0]
    assert result.counts["open_ports"] == 4 and result.counts["scanner"] == "naabu+nmap"
    assert "auto_fragile_fallback" not in result.counts      # the signature-port call worked
    assert not (tmp_path / "ports" / "1.xml").exists()       # half-written XML is not a result


def test_a_timed_out_group_is_recorded_too(tmp_path):
    result = run_ports(tmp_path, handler_for(tmp_path, FOUND, bad={"ports/0.xml"}, bad_kind="timeout"))
    assert result.state == "partial"
    g, = result.counts["failed_groups"]
    assert g["group"] == 0 and g["hosts"] == [A, C] and "timed out" in g["reason"].lower()


def test_every_group_failing_is_still_partial_with_naabus_data(tmp_path):
    result = run_ports(tmp_path, handler_for(tmp_path, FOUND, bad={"ports/0.xml", "ports/1.xml"}))
    assert result.state == "partial" and len(result.counts["failed_groups"]) == 2
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert {ip: [p["port"] for p in ps] for ip, ps in saved.items()} == {A: [22], B: [80, 443], C: [22]}


def test_today_single_call_failure_still_fails_the_stage(tmp_path):
    result = run_ports(tmp_path, handler_for(tmp_path, FOUND, bad={"ports.xml"}), intensity=TODAY)
    assert result.state == "failed" and result.reason == "nmap exited 2"
    assert "failed_groups" not in result.counts


def test_a_stop_still_propagates_from_a_group(tmp_path):
    import pytest

    from scanengine.guard import Stopped

    def handler(tool, args, log):
        if tool == "naabu":
            (tmp_path / "naabu.json").write_text(naabu_file(FOUND))
            return 0
        raise Stopped("stopped")
    with pytest.raises(Stopped):
        run_ports(tmp_path, handler)
