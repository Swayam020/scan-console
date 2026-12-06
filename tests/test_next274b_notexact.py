"""NEXT 274b (FIX 2 re-review of d1b89c45, two NITs; pen rulings 30 Nov).

(1) proto: vulns.json `version_not_exact` rows carry the port's proto, and report Appendix B keys its note on
(device, port, proto), so an exact tcp port never takes (or hides) the note of an inexact udp port with the same number.
A row with no proto (a FIX 2 run written before 274b) still marks its (device, port) on any proto, as before.
(2) The drawer: CVE rows carry no proto and the feed has no ruled-out rows per device, so the analyst view decides from
the run itself: a run whose vulns step recorded counts.versions_not_exact (the engine that writes the note's record)
gives the note from the rule alone (such a lookup never matches a not-exact port, so a row on that number is another
proto's); a run without it, recorded before the note existed, gives no note (its rows, ruled-out ones too, may be that
port's own). The LAN view gets no stage events and keeps FIX 2's reviewed rule (no note when the device has a row on
that port number; pen ruling A). Synthetic data only: RFC 5737 addresses, CVE-2099-*."""
import json
import subprocess
from pathlib import Path

import pytest

from scanengine import report, vulns
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"
DEV = "192.0.2.53"


def port(n, proto, version, product="Acme Resolver"):
    return {"port": n, "proto": proto, "service": "domain", "product": f"{product} {version}", "version": version,
            "cpes": ["cpe:/a:acme:resolver"]}


def device(*ports):
    return {"id": DEV, "ips": [DEV], "ports": list(ports)}


# --- (1) engine and report ---------------------------------------------------------------------------------------------

def test_the_record_carries_the_ports_proto():
    devs = [device(port(53, "tcp", "9.18.1"), port(53, "udp", "9.x"))]
    assert vulns.version_not_exact(devs) == [{"device": DEV, "port": 53, "proto": "udp", "version": "9.x"}]


def notes(not_exact, *ports):
    _, versions, _ = report._appendices([device(*ports)], not_exact)
    return [(v["port"], v["proto"], v["not_exact"]) for v in versions]


def test_appendix_b_marks_the_udp_port_only():
    got = notes([{"device": DEV, "port": 53, "proto": "udp", "version": "9.x"}],
                port(53, "tcp", "9.18.1"), port(53, "udp", "9.x"))
    assert got == [(53, "tcp", None), (53, "udp", "9.x")]


def test_appendix_b_marks_the_tcp_port_only():
    got = notes([{"device": DEV, "port": 53, "proto": "tcp", "version": "9.x"}],
                port(53, "tcp", "9.x"), port(53, "udp", "9.18.1"))
    assert got == [(53, "tcp", "9.x"), (53, "udp", None)]


def test_a_row_with_no_proto_still_marks_its_port_on_any_proto():
    """A FIX 2 run written before 274b: {device, port, version}, as it read then."""
    got = notes([{"device": DEV, "port": 53, "version": "9.x"}], port(53, "tcp", "9.x"), port(53, "udp", "9.x"))
    assert got == [(53, "tcp", "9.x"), (53, "udp", "9.x")]


@pytest.mark.parametrize("junk", [None, 17, ["udp"], ""])
def test_a_row_whose_proto_is_not_a_word_marks_nothing(junk):
    got = notes([{"device": DEV, "port": 53, "proto": junk, "version": "9.x"}], port(53, "tcp", "9.x"), port(53, "udp", "9.x"))
    assert got == [(53, "tcp", None), (53, "udp", None)]


# --- (2) the drawer -----------------------------------------------------------------------------------------------------

HARNESS = r"""
const [, , root, casesJson] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
console.log(JSON.stringify(JSON.parse(casesJson).map(([p, state, v]) => M.portVersionNote(p, state, v))));
"""
UDP = port(53, "udp", "9.x")
NOTE = "version not exact (9.x): not matched"
TCP_ROW = {"vulns": [{"device": DEV, "port": 53, "cve": "CVE-2099-0001"}], "possible": []}
NO_ROWS = {"vulns": [], "possible": []}


def state(shape, counts=None, stage=True, flag=None):
    """NEXT 278: the page reads the server's `not_exact_recorded` (feedview.not_exact_recorded, the same rule over the run's
    vulns counts), never the stage events; `flag` None derives it from `counts` as the server does."""
    s = {"shape": shape, "coverage": {"vulns": {"word": "checked"}}, "stages": []}
    if stage:
        s["stages"] = [{"name": "ports", "counts": {}}, {"name": "vulns", "counts": counts if counts is not None else {}}]
    s["not_exact_recorded"] = (stage and isinstance(counts, dict) and type(counts.get("versions_not_exact")) is int
                               if flag is None else flag)
    return s


NEW = state("analyst", {"services": 2, "versions_not_exact": 1})
OLD = state("analyst", {"services": 2})


def run(cases, tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "h.mjs").write_text(HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), json.dumps(cases)], env=env, capture_output=True,
                       text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_analyst_a_run_that_recorded_the_count_says_the_note_although_a_tcp_row_shares_the_number(tmp_path):
    assert run([[UDP, NEW, TCP_ROW], [UDP, NEW, NO_ROWS]], tmp_path) == [NOTE, NOTE]


@needs_node
def test_analyst_a_run_recorded_before_the_note_existed_says_nothing(tmp_path):
    """Its ruled-out rows are not in the drawer's device, so 'no rows' there cannot mean 'not matched'."""
    no_stage = state("analyst", stage=False)
    junk = state("analyst", {"versions_not_exact": None})
    assert run([[UDP, OLD, NO_ROWS], [UDP, OLD, TCP_ROW], [UDP, no_stage, NO_ROWS], [UDP, junk, NO_ROWS]], tmp_path) == [""] * 4


@needs_node
def test_analyst_an_exact_or_unmatchable_port_still_says_nothing(tmp_path):
    exact, bare = port(53, "udp", "9.18.1"), {"port": 53, "proto": "udp", "product": "", "version": "9.x", "cpes": []}
    not_ran = {**NEW, "coverage": {"vulns": {"word": "not checked"}}}
    assert run([[exact, NEW, NO_ROWS], [bare, NEW, NO_ROWS], [UDP, not_ran, NO_ROWS]], tmp_path) == [""] * 3


@needs_node
def test_lan_reads_the_server_flag_too(tmp_path):
    """NEXT 278 (pen ruling (a)): FIX 2's LAN-only rule is gone; the LAN view reads the same server flag, so a tcp row no
    longer hides a udp port's note, and a run without the flag says nothing."""
    lan, old = state("lan", stage=False, flag=True), state("lan", stage=False)
    assert run([[UDP, lan, NO_ROWS], [UDP, lan, TCP_ROW], [UDP, old, NO_ROWS], [UDP, old, TCP_ROW]], tmp_path) == [NOTE, NOTE, "", ""]


# --- (3) S1 (the pen's ruling, 30 Nov, after the hv5e rehearsal): no note beside VMSA rows -------------------------------
# A vmsa row (hv5e) is matched from the build the hypervisor read gave, not from the port's version field, so "not
# matched" beside it is false. Rows carry `source` (VulnFinding.to_json, feedview LAN_ROW): the analyst view says the
# note only when no row on that port is a vmsa one. The engine half (version_not_exact leaves the port out) is hv5e's.
HTTPS = port(443, "tcp", "6.X - 8.X")
HTTPS_NOTE = "version not exact (6.X - 8.X): not matched"


def vmsa_row(p, where="vulns"):
    rows = {"vulns": [], "possible": []}
    rows[where] = [{"device": DEV, "port": p, "cve": "CVE-2099-0061", "source": "vmsa"}]
    return rows


@needs_node
def test_analyst_no_note_beside_a_vmsa_row_on_the_port(tmp_path):
    assert run([[HTTPS, NEW, vmsa_row(443)], [HTTPS, NEW, vmsa_row(443, "possible")]], tmp_path) == ["", ""]


@needs_node
def test_analyst_a_vmsa_row_elsewhere_or_an_nvd_row_on_the_port_keeps_the_note(tmp_path):
    nvd = {"vulns": [{"device": DEV, "port": 443, "cve": "CVE-2099-0062", "source": "nvd"}], "possible": []}
    assert run([[HTTPS, NEW, vmsa_row(902)], [HTTPS, NEW, nvd], [HTTPS, NEW, NO_ROWS]], tmp_path) == [HTTPS_NOTE] * 3


@needs_node
def test_lan_no_note_beside_a_vmsa_row_on_the_port(tmp_path):
    lan = state("lan", stage=False, flag=True)
    assert run([[HTTPS, lan, vmsa_row(443)], [HTTPS, lan, NO_ROWS]], tmp_path) == ["", HTTPS_NOTE]
