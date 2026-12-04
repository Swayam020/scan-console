"""NEXT 512 (D10): a normal "filtered" answer is not a failure and not a change.

- nmap's retransmission cap 1 is what a filtered port produces: the port stage records it as
  filtered, not as a give-up; a cap > 1 stays a give-up.
- A port that was open and is now filtered reads "no longer answers (filtered)", never "closed".
- filtered.json is derived data (purge) and an input of inventory/live builds; filtered ports are
  never probed (they stay out of ports.json).

Synthetic RFC 5737 addresses only."""
import json
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine import giveups, inventory, purge
from scanengine.diff import diff
from scanengine.parsers import parse_nmap
from scanengine.run import StageState
from scanengine.stages import ports

A, B = "192.0.2.5", "192.0.2.6"
NMAP_BANNER = "Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-04 10:00 IST\n"
TOOLS = {"nmap": {"version": "7.993"}, "nuclei": {"version": "3.11.1"}}


def test_parse_nmap_keeps_filtered_ports_out_of_the_open_list(tmp_path):
    xml = nmap_xml(xhost(A, ports=xport(22, "ssh") + xport(80, "http", state="filtered")
                         + xport(443, "https", state="closed")))
    (tmp_path / "ports.xml").write_text(xml)
    host = parse_nmap(tmp_path / "ports.xml")[A]
    assert [p["port"] for p in host["ports"]] == [22]             # open only
    assert [(p["port"], p["service"]) for p in host["filtered"]] == [(80, "http")]
    assert [p["port"] for p in host["filtered"]] == [80]          # closed is not filtered


def test_ports_derive_writes_filtered_json_and_never_a_probe_target(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}, {"ip": B}]))
    (tmp_path / "ports.xml").write_text(nmap_xml(
        xhost(A, ports=xport(22, "ssh") + xport(80, "http", state="filtered")),
        xhost(B, ports=xport(443, "https", state="filtered"))))
    result = ports.derive(tmp_path)
    assert result.state == "done"
    saved = json.loads((tmp_path / "ports.json").read_text())
    assert [p["port"] for p in saved[A]] == [22]                   # filtered never reaches a deep stage
    assert saved[B] == []
    filtered = json.loads((tmp_path / "filtered.json").read_text())
    assert {ip: [p["port"] for p in ps] for ip, ps in filtered.items()} == {A: [80], B: [443]}
    assert all(p["port"] != 80 for p in saved[A])
    # re-derive over the same folder is stable, and an open port never appears in filtered.json
    (tmp_path / "ports.xml").write_text(nmap_xml(xhost(A, ports=xport(22, "ssh") + xport(80, "http"))))
    ports.derive(tmp_path)
    assert not (tmp_path / "filtered.json").exists()  # stale filtered data is removed


def test_ports_stage_writes_filtered_json(tmp_path):
    import shutil
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": "", "seen_by": "tcp"}]))
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", tmp_path / "rules.yml")
    xml = nmap_xml(xhost(A, ports=xport(22, "ssh") + xport(80, "http", state="filtered")))

    def handler(tool, args, log):
        if tool == "nmap":
            out = args[args.index("-oX") + 1]
            (tmp_path / out).write_text(xml)
        return 0

    guard = FakeGuard(tmp_path, handler=handler)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap")))
    assert result.state == "done"
    assert [p["port"] for p in json.loads((tmp_path / "ports.json").read_text())[A]] == [22]
    assert [p["port"] for p in json.loads((tmp_path / "filtered.json").read_text())[A]] == [80]


def test_inventory_carries_filtered_ports_without_making_them_open(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}]))
    (tmp_path / "ports.json").write_text(json.dumps({A: [{"port": 22, "proto": "tcp", "service": "ssh"}]}))
    (tmp_path / "filtered.json").write_text(json.dumps(
        {A: [{"port": 80, "proto": "tcp", "service": "http"}, {"port": 22, "proto": "tcp"}]}))
    from helpers import make_scope
    dev, = inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert [p["port"] for p in dev["ports"]] == [22]
    assert [p["port"] for p in dev["filtered_ports"]] == [80]     # 22 is open, not filtered too
    assert "filtered_ports" in __import__("scanengine.samehost", fromlist=["MERGE_RULES"]).MERGE_RULES


def test_inventory_ignores_malformed_filtered_json(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}]))
    (tmp_path / "ports.json").write_text(json.dumps({A: [{"port": 22, "proto": "tcp"}]}))
    (tmp_path / "filtered.json").write_text('{"192.0.2.5": [{"port": "80"}, {"port": 70000}, 3]}')
    from helpers import make_scope
    dev, = inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert [p["port"] for p in dev["filtered_ports"]] == [70000]  # only an int port is a port


# --- the diff -------------------------------------------------------------------------------------

def dev(ports=(), filtered=()):
    return {"id": A, "macs": ["aa:00:00:00:00:01"], "wazuh": None, "wazuh_checked": True,
            "ports": [{"port": p, "proto": "tcp", "product": ""} for p in ports],
            "filtered_ports": [{"port": p, "proto": "tcp", "product": ""} for p in filtered]}


def test_a_port_that_became_filtered_is_not_closed():
    before = [dev(ports=(22, 80, 443))]
    after = [dev(ports=(22, 443), filtered=(80,))]
    change, = diff(before, after)["changes"]
    assert change["closed"] == []
    assert change["filtered"] == [80]
    assert change["opened"] == []


def test_a_port_that_really_closed_is_still_closed():
    before = [dev(ports=(22, 80))]
    after = [dev(ports=(22,))]
    change, = diff(before, after)["changes"]
    assert change["closed"] == [80] and "filtered" not in change


def test_no_filtered_key_when_nothing_became_filtered():
    before = [dev(ports=(22,))]
    after = [dev(ports=(22, 80))]
    change, = diff(before, after)["changes"]
    assert change["opened"] == [80] and "filtered" not in change


# --- the give-up list ------------------------------------------------------------------------------

def test_cap_1_is_not_a_give_up_and_cap_2_is(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}, {"ip": B}]))
    (tmp_path / "ports.log").write_text(
        NMAP_BANNER + f"Warning: {A} giving up on port because retransmission cap hit (1).\n"
        + f"Warning: {B} giving up on port because retransmission cap hit (2).\n")
    counts = giveups.stage_counts(tmp_path, "ports", TOOLS)
    assert counts["gave_up"] == 1
    assert counts["gave_up_hosts"] == [{"ip": B, "tool": "nmap", "cap": 2}]
    assert counts["not_rechecked"] == 1
    assert counts["not_rechecked_hosts"] == [{"ip": A, "tool": "nmap", "cap": 1, "reason": "filtered"}]


def test_cap_1_and_cap_2_on_one_device_is_a_give_up(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}]))
    (tmp_path / "ports.log").write_text(
        NMAP_BANNER + f"Warning: {A} giving up on port because retransmission cap hit (1).\n"
        + f"Warning: {A} giving up on port because retransmission cap hit (2).\n")
    counts = giveups.stage_counts(tmp_path, "ports", TOOLS)
    assert counts["gave_up"] == 1 and "not_rechecked" not in counts
    assert counts["gave_up_hosts"] == [{"ip": A, "tool": "nmap", "cap": 2}]


def test_a_clean_ports_log_has_neither_count(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}]))
    (tmp_path / "ports.log").write_text(NMAP_BANNER + "Nmap done: 1 IP address\n")
    counts = giveups.stage_counts(tmp_path, "ports", TOOLS)
    assert counts == {"gave_up": 0, "gave_up_hosts": []}


def test_report_counts_cap_1_as_not_rechecked_not_a_give_up(tmp_path):
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.report import _scan_gaps, build_context
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {"discover": StageState("done"),
              "ports": StageState("done", counts={
                  "gave_up": 1, "gave_up_hosts": [{"ip": B, "tool": "nmap", "cap": 2}],
                  "not_rechecked": 1,
                  "not_rechecked_hosts": [{"ip": A, "tool": "nmap", "cap": 1, "reason": "filtered"}]}),
              "analyse": StageState("done")}
    ctx = build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW)
    gaps = ctx["scan_gaps"]
    assert gaps["give_up_devices"] == [B]
    assert gaps["give_up_not_rechecked"] == [A]


def test_tcp_filtered_does_not_hide_a_closed_udp_port_on_the_same_number():
    """Review 487653db minor: the closed/filtered split is by (port, proto), not port number."""
    before = [{"id": A, "macs": ["aa:00:00:00:00:01"], "wazuh": None, "wazuh_checked": True,
               "ports": [{"port": 53, "proto": "tcp", "product": ""},
                         {"port": 53, "proto": "udp", "product": ""}]}]
    after = [{"id": A, "macs": ["aa:00:00:00:00:01"], "wazuh": None, "wazuh_checked": True,
              "ports": [],
              "filtered_ports": [{"port": 53, "proto": "tcp", "product": ""}]}]
    change, = diff(before, after)["changes"]
    assert change["filtered"] == [53]            # tcp: the host answered through a filter
    assert change["closed"] == [53]              # udp: really gone (still a closed port)


def test_a_device_in_both_stages_stays_a_give_up():
    """Review 487653db M1: a versions-stage give-up is real even when the same device has a
    ports cap-1 (filtered) row. The exemption is per stage, not per device."""
    from scanengine.report import _scan_gaps
    from scanengine.run import RunState
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"ports": StageState("done", counts={
                               "gave_up": 0, "gave_up_hosts": [],
                               "not_rechecked": 1,
                               "not_rechecked_hosts": [{"ip": A, "tool": "nmap", "cap": 1,
                                                        "reason": "filtered"}]}),
                           "versions": StageState("done", counts={
                               "gave_up": 1, "gave_up_hosts": [{"ip": A, "tool": "nmap", "cap": 1}]})},
                   state="done")
    gaps = _scan_gaps(run)
    assert gaps["give_up_devices"] == [A]
    assert gaps["give_up_not_rechecked"] == [A]


def test_a_versions_stage_cap_1_is_never_reclassified():
    """The versions stage passes no --max-retries, so its cap-1 row is a real give-up."""
    from scanengine.report import _scan_gaps
    from scanengine.run import RunState
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"versions": StageState("done", counts={
                       "gave_up": 1, "gave_up_hosts": [{"ip": B, "tool": "nmap", "cap": 1}]})},
                   state="done")
    gaps = _scan_gaps(run)
    assert gaps["give_up_devices"] == [B]
    assert gaps["give_up_not_rechecked"] == []


def test_an_old_run_with_a_cap_1_row_reads_as_not_rechecked(tmp_path):
    """A run.json written before NEXT 512 holds cap-1 rows in gave_up_hosts."""
    from scanengine.report import _scan_gaps
    from scanengine.run import RunState
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"ports": StageState("done", counts={
                       "gave_up": 2, "gave_up_hosts": [{"ip": A, "tool": "nmap", "cap": 1},
                                                        {"ip": B, "tool": "nmap", "cap": 2}]})}, state="done")
    gaps = _scan_gaps(run)
    assert gaps["give_up_devices"] == [B]
    assert gaps["give_up_not_rechecked"] == [A]


def test_report_renders_both_lines(tmp_path):
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {"discover": StageState("done"),
              "ports": StageState("done", counts={
                  "gave_up": 1, "gave_up_hosts": [{"ip": B, "tool": "nmap", "cap": 2}],
                  "not_rechecked": 1,
                  "not_rechecked_hosts": [{"ip": A, "tool": "nmap", "cap": 1, "reason": "filtered"}]}),
              "analyse": StageState("done")}
    page = render_main(build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW))
    section = page.split("What the scan could not check", 1)[1].split("<h", 1)[0]
    assert "stopped retrying some probes on 1 device" in section
    assert B in section
    assert f"the port did not answer (filtered) on 1 device: {A}" in section
    assert "did not re-check" not in section          # nmap did try: the port did not answer


# --- purge / surfaces ------------------------------------------------------------------------------

def test_filtered_json_is_derived_not_unclassified():
    assert purge.classify("filtered.json") == "derived"
    assert purge.classify("20261204_100000/filtered.json") == "derived"


def test_not_rechecked_hosts_is_named_in_the_hidden_counts():
    from scanengine.run import COUNTS_NOT_SHOWN
    assert "not_rechecked_hosts" in COUNTS_NOT_SHOWN

def test_the_console_says_it_in_client_words():
    """The console must not show the raw `not_rechecked` count key (review minor); the
    not_rechecked_hosts address list stays hidden."""
    from app import views
    counts = {"gave_up": 0, "not_rechecked": 2, "not_rechecked_hosts": [{"ip": A}, {"ip": B}]}
    text = views.counts_text(counts)
    assert "not_rechecked" not in text and "not rechecked" not in text
    assert text == "gave up 0 · the port did not answer (filtered) on 2 devices", text
    assert views.counts_text({"not_rechecked": 1}) == "the port did not answer (filtered) on 1 device"


def test_the_console_count_words_have_a_js_twin():
    from pathlib import Path
    from app import views
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "app.js").read_text()
    assert 'not_rechecked: "the port did not answer (filtered) on {devices}"' in js
    assert views.COUNT_WORDS["not_rechecked"] == "the port did not answer (filtered) on {devices}"
    assert "countWords(key, value)" in js and "!HIDDEN_COUNTS.includes(key)" in js


def test_filtered_diff_entries_stay_out_of_the_lan_shape():
    """LAN-1 (pen): the LAN allow-list gains no field; the filtered list is analyst-only."""
    from app import feedview
    assert feedview.LAN_DIFF_CHANGE == ("id", "opened", "closed")
    assert feedview._PORTS == feedview._list(feedview._obj(feedview.LAN_DIFF_PORT, port=feedview.INT,
                                                           product=feedview.RAW))
    event = {"t": 1, "type": "diff", "diff": {"changes": [
        {"id": A, "opened": [], "closed": [], "filtered": [{"port": 80, "proto": "tcp"}]}]}}
    out = feedview._copy(event, feedview._LAN_EVENT_SHAPES["diff"])
    assert out["diff"]["changes"] == [{"id": A, "opened": [], "closed": []}]
