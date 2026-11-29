"""NEXT 231 (review 462af543 N2; pen 30 Nov): nmap exits 0 but its XML holds no usable result (empty, garbled, an
nmap error, or no entry for a host it was asked about under -Pn). That is a parse or collect problem, never "no host":
the stage says so and is partial (some result stands) or failed (none), never a quiet done with a zero.
Parsing only: no argv, target or guard change. Synthetic RFC 5737 addresses only."""
import json

import pytest

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine.intensity import SCALE, TODAY
from scanengine.parsers import nmap_problem
from scanengine.stages import discover, versions

A, B = "192.0.2.2", "192.0.2.3"
EMPTY, GARBLED = "", "<?xml version='1.0'?><nmaprun><host><status state="
ERROR = ("<?xml version='1.0'?><nmaprun><runstats><finished exit=\"error\" errormsg=\"Failed to open device eth9\"/>"
         "<hosts up=\"0\" down=\"0\" total=\"0\"/></runstats></nmaprun>")


@pytest.mark.parametrize("body, words", [
    (None, "nmap exited 0 but wrote no output"),
    (EMPTY, "nmap exited 0 but its output could not be read"),
    (GARBLED, "nmap exited 0 but its output could not be read"),
    (ERROR, "nmap reported an error: Failed to open device eth9"),
])
def test_the_problem_is_named(tmp_path, body, words):
    p = tmp_path / "x.xml"
    if body is not None:
        p.write_text(body)
    assert nmap_problem(p) == words


def test_a_clean_file_is_no_problem_and_a_missing_asked_host_is(tmp_path):
    p = tmp_path / "x.xml"
    p.write_text(nmap_xml(xhost(A, ports=xport(22, "ssh"))))
    assert nmap_problem(p) is None and nmap_problem(p, expected=[A]) is None
    assert nmap_problem(p, expected=[A, B]) == f"nmap exited 0 but its output has no result for {B}"
    # runstats counted more live hosts than the file lists: hosts were lost on the way
    p.write_text("<?xml version='1.0'?><nmaprun>" + xhost(A) +
                 '<runstats><finished exit="success"/><hosts up="3" down="0" total="3"/></runstats></nmaprun>')
    assert nmap_problem(p) == "nmap counted 3 live host(s) but its output lists 1"


def _ports(tmp_path, table):
    (tmp_path / "ports.json").write_text(json.dumps({ip: [{"port": p} for p in ps] for ip, ps in table.items()}))


@pytest.mark.parametrize("body", [None, EMPTY, GARBLED, ERROR, nmap_xml()])
def test_versions_one_call_rc0_with_nothing_readable_fails_never_done_empty(tmp_path, body):
    _ports(tmp_path, {A: [22], B: [80]})
    guard = FakeGuard(tmp_path, {} if body is None else {"versions.xml": body})
    r = versions.run(make_ctx(tmp_path, guard, intensity=TODAY))
    assert r.state == "failed" and r.counts["probed"] == 0
    assert r.reason.startswith("nmap -sV gave no result: nmap ")
    assert json.loads((tmp_path / "versions.json").read_text()) == {}


def test_versions_one_call_rc0_missing_one_host_is_partial(tmp_path):
    _ports(tmp_path, {A: [22], B: [80]})
    guard = FakeGuard(tmp_path, {"versions.xml": nmap_xml(xhost(A, ports=xport(22, "ssh", "OpenSSH")))})
    r = versions.run(make_ctx(tmp_path, guard, intensity=TODAY))
    assert r.state == "partial" and r.counts["probed"] == 1
    assert r.reason == f"nmap -sV gave no result for 1 of 2 hosts: nmap exited 0 but its output has no result for {B}"


@pytest.mark.parametrize("body", [EMPTY, GARBLED, ERROR, nmap_xml()])
def test_versions_per_host_rc0_unreadable_is_that_hosts_failure(tmp_path, body):
    _ports(tmp_path, {A: [22], B: [80]})

    def handler(tool, args, log):
        ip = next(a for a in args if a.startswith("192.0.2."))
        out = tmp_path / args[args.index("-oX") + 1]
        out.write_text(nmap_xml(xhost(A, ports=xport(22, "ssh", "OpenSSH"))) if ip == A else body)
        return 0
    r = versions.run(make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler), intensity=SCALE))
    assert r.state == "partial" and r.counts["probed"] == 1 and r.counts["failed_hosts"] == 1
    assert r.counts["failed"][0]["ip"] == B and r.counts["failed"][0]["reason"].startswith("nmap ")
    assert not (tmp_path / "versions" / f"{B}.xml").exists()        # not a result: never merged


def _sweep(tmp_path, body):
    def handler(tool, args, log):
        if tool == "nmap" and body is not None:
            (tmp_path / "discover.xml").write_text(body)
        return 0
    return FakeGuard(tmp_path, handler=handler)


@pytest.mark.parametrize("body", [None, EMPTY, GARBLED, ERROR])
def test_discover_rc0_unreadable_is_partial_and_says_so_not_zero_hosts(tmp_path, body):
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, body), tools=tool_infos("nmap")))
    assert r.state == "partial"
    assert r.reason.startswith("the sweep's result could not be read (nmap ")
    assert "0 hosts found" not in r.reason
    assert json.loads((tmp_path / "hosts.json").read_text()) == []


def test_discover_a_clean_empty_sweep_is_still_done_with_zero_hosts(tmp_path):
    clean = ("<?xml version='1.0'?><nmaprun><runstats><finished exit=\"success\"/>"
             "<hosts up=\"0\" down=\"8\" total=\"8\"/></runstats></nmaprun>")
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, clean), tools=tool_infos("nmap")))
    assert r.state == "done" and r.counts["live"] == 0 and r.reason.startswith("0 hosts found")


# --- ports: the confirming nmap call (-Pn) over the hosts naabu found open ports on -------------------------------
from scanengine.stages import ports                                                     # noqa: E402


def _naabu_line(ip, port):
    return json.dumps({"ip": ip, "port": port, "protocol": "tcp"}) + "\n"


def _ports_handler(tmp_path, found, confirm):
    """naabu finds `found`; each confirming nmap call writes `confirm(hosts)` (or nothing for None) and exits 0."""
    def handler(tool, args, log):
        if tool == "naabu":
            out = tmp_path / args[args.index("-o") + 1]
            out.write_text("" if "-p" in args else "".join(_naabu_line(*f) for f in found))
            return 0
        hosts = [a for a in args if a.startswith("192.0.2.")]
        body = confirm(hosts)
        if body is not None:
            (tmp_path / args[args.index("-oX") + 1]).write_text(body)
        return 0
    return FakeGuard(tmp_path, handler=handler)


LIVE2 = [{"ip": A, "mac": "", "seen_by": "tcp"}, {"ip": B, "mac": "", "seen_by": "tcp"}]


def test_ports_one_slot_rc0_confirm_missing_a_host_fails_never_no_open_port(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE2))
    guard = _ports_handler(tmp_path, [(A, 22), (B, 80)], lambda hosts: nmap_xml(xhost(A, ports=xport(22, "ssh"))))
    r = ports.run(make_ctx(tmp_path, guard, tools=tool_infos("nmap", "naabu"), intensity=TODAY))
    assert r.state == "failed" and r.reason == f"nmap exited 0 but its output has no result for {B}"


def test_ports_grouped_rc0_garbled_group_keeps_naabus_ports_unconfirmed(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE2))
    guard = _ports_handler(tmp_path, [(A, 22), (B, 80)],
                           lambda hosts: GARBLED if B in hosts else nmap_xml(xhost(A, ports=xport(22, "ssh"))))
    r = ports.run(make_ctx(tmp_path, guard, tools=tool_infos("nmap", "naabu"), intensity=SCALE))
    assert r.state == "partial"
    assert [g["reason"] for g in r.counts["failed_groups"]] == ["nmap exited 0 but its output could not be read"]
    got = json.loads((tmp_path / "ports.json").read_text())
    assert [p["port"] for p in got[B]] == [80] and got[B][0].get("unconfirmed")
