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
    assert nmap_problem(p, expected=[A, B]) == f"nmap exited 0 but its output has no entry for {B}"
    assert nmap_problem(p, expected=[B]) == "nmap exited 0 but its output has no entry for this host"   # NIT-6
    d = tmp_path / "dir.xml"
    d.mkdir()
    assert nmap_problem(d) == "nmap exited 0 but its output could not be read"                           # NIT-7


# review 94d5bc96 SHOULD-9: nmap's real shape (runstats, a mac address, a hosthint, down hosts left out) is no problem
REAL_SN = ("<?xml version='1.0'?><nmaprun scanner=\"nmap\" args=\"nmap -sn -n 192.0.2.0/24 -oX discover.xml\">"
           f'<host><status state="up" reason="arp-response"/><address addr="{A}" addrtype="ipv4"/>'
           '<address addr="AA:00:00:00:00:01" addrtype="mac" vendor="Lab"/><hostnames/></host>'
           f'<host><status state="up" reason="echo-reply"/><address addr="{B}" addrtype="ipv4"/><hostnames/></host>'
           '<runstats><finished time="1" exit="success" summary="done"/><hosts up="2" down="254" total="256"/></runstats></nmaprun>')
REAL_SV = ("<?xml version='1.0'?><nmaprun scanner=\"nmap\">"
           f'<hosthint><status state="up"/><address addr="{A}" addrtype="ipv4"/></hosthint>'
           + xhost(A, ports=xport(22, "ssh", "OpenSSH")) + xhost(B, ports=xport(80, "http", "nginx")) +
           '<runstats><finished time="1" exit="success"/><hosts up="2" down="0" total="2"/></runstats></nmaprun>')


def test_real_shaped_output_is_no_problem(tmp_path):
    for body, exp in ((REAL_SN, ()), (REAL_SV, (A, B))):
        p = tmp_path / "r.xml"
        p.write_text(body)
        assert nmap_problem(p, expected=exp) is None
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
    assert r.reason == f"nmap -sV gave no result for 1 of 2 hosts: {B} (no entry in nmap's output)"
    # review 94d5bc96 MUST-2 (PARTIAL-1): the same failed-host shape as the per-host path, so the diff skips B
    assert r.counts["failed_hosts"] == 1 and r.counts["failed"] == [{"ip": B, "reason": "no entry in nmap's output"}]
    from scanengine import diff
    from scanengine.run import RunState, StageState
    st = RunState(id="20261120_100000", range="192.0.2.0/29", profile="standard", started="2026-11-20T10:00:00+05:30",
                  scanner_ip="192.0.2.1", privileged=True, state="partial",
                  stages={"versions": StageState(state="partial", counts=r.counts)})
    st.save(tmp_path)
    assert diff.failed_version_hosts(tmp_path) == {B}


def test_versions_one_call_up_over_listed_keeps_the_listed_results(tmp_path):
    # review 94d5bc96 SHOULD-4: runstats counted 2 up but the file lists A only: A's result stands, B is the failure
    _ports(tmp_path, {A: [22], B: [80]})
    body = ("<?xml version='1.0'?><nmaprun>" + xhost(A, ports=xport(22, "ssh", "OpenSSH")) +
            '<runstats><finished exit="success"/><hosts up="2" down="0" total="2"/></runstats></nmaprun>')
    r = versions.run(make_ctx(tmp_path, FakeGuard(tmp_path, {"versions.xml": body}), intensity=TODAY))
    assert r.state == "partial" and r.counts["probed"] == 1 and (tmp_path / "versions.xml").exists()
    assert r.reason == (f"nmap -sV gave no result for 1 of 2 hosts: {B} (no entry in nmap's output); "
                        "nmap counted 2 live host(s) but its output lists 1")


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
def test_discover_rc0_unreadable_with_no_host_at_all_fails(tmp_path, body):
    # review 94d5bc96 MUST-1: a partial with 0 hosts would let ports and versions run on nothing and say "no host"
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, body), tools=tool_infos("nmap")))
    assert r.state == "failed"
    assert r.reason.startswith("the sweep's result could not be read: nmap ")
    assert r.reason.endswith("; no host was listed from ARP or names (missing)")
    assert "0 hosts found" not in r.reason


NEIGH = f"{B} dev eth0 lladdr aa:00:00:00:00:02 REACHABLE\n"


def test_discover_rc0_unreadable_with_an_arp_host_is_partial_and_counts_say_where(tmp_path):
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, GARBLED), tools=tool_infos("nmap"), neigh=NEIGH))
    assert r.state == "partial" and r.counts["live"] == 1
    assert r.reason == ("the sweep's result could not be read in full (nmap exited 0 but its output could not be read); "
                        "1 host(s) listed: 0 from the sweep's readable part, 1 from ARP only, 0 from names (missing)")


def test_discover_an_error_file_that_lists_a_host_counts_it_as_the_sweeps(tmp_path):
    # review 94d5bc96 MUST-3: the readable part's hosts are the sweep's, never "from ARP and names only"
    body = ("<?xml version='1.0'?><nmaprun>" + xhost(A) +
            '<runstats><finished exit="error" errormsg="interrupted"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>')
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, body), tools=tool_infos("nmap")))
    assert r.state == "partial" and r.counts["tcp"] == 1
    assert r.reason == ("the sweep's result could not be read in full (nmap reported an error: interrupted); "
                        "1 host(s) listed: 1 from the sweep's readable part, 0 from ARP only, 0 from names (missing)")


def test_discover_a_clean_empty_sweep_is_still_done_with_zero_hosts(tmp_path):
    clean = ("<?xml version='1.0'?><nmaprun><runstats><finished exit=\"success\"/>"
             "<hosts up=\"0\" down=\"8\" total=\"8\"/></runstats></nmaprun>")
    r = discover.run(make_ctx(tmp_path, _sweep(tmp_path, clean), tools=tool_infos("nmap")))
    assert r.state == "done" and r.counts["live"] == 0 and r.reason.startswith("0 hosts found")

