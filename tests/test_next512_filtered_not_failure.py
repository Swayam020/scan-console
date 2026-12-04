"""NEXT 512 (D10): a normal "filtered" answer is not a closed port.

Fix round r2 (pen ruling NMAP-CAP-512-5D): a cap-1 retransmission-cap row is NOT reclassified:
it stays a give-up exactly as on base, because nmap prints it only after a retransmitted probe was
answered (replies were being dropped), so a filtered port may be open. Only the diff part remains:

- nmap's filtered rows are captured by the ports stage (filtered.json); the ports themselves are
  never probed and never reach ports.json.
- A port that was open and is now filtered reads "no longer answers (filtered)", never "closed"
  and never "not open"; tcp/udp on one number are compared as (port, proto).
- The LAN copy has the base shape and base meaning (a filtered port reads "no longer seen open");
  the analyst Changes page says "no longer answers (filtered)" only when there is one.

Fix round r3: the LAN fold applies only to a row that has filtered ports and survives mixed
str/int port values; the analyst Changes page and the History compare page carry the report's
filtered caveat; the changes tile agrees for one port; filtered.json keeps only the fields its
readers use.

Synthetic RFC 5737 addresses only."""
import json
import re
import shutil
import subprocess
import time
from types import SimpleNamespace
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine import giveups, inventory, purge
from scanengine.diff import diff
from scanengine.parsers import parse_nmap
from scanengine.run import StageState
from scanengine.stages import ports

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
A, B = "192.0.2.5", "192.0.2.6"
NMAP_BANNER = "Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-04 10:00 IST\n"
TOOLS = {"nmap": {"version": "7.993"}, "nuclei": {"version": "3.11.1"}}
CAVEAT = ("A port that no longer answers (filtered) was not seen open in this scan; "
          "a filter or lost replies can hide an open port.")


def test_parse_nmap_keeps_filtered_ports_out_of_the_open_list(tmp_path):
    xml = nmap_xml(xhost(A, ports=xport(22, "ssh") + xport(80, "http", state="filtered")
                         + xport(443, "https", state="closed")))
    (tmp_path / "ports.xml").write_text(xml)
    host = parse_nmap(tmp_path / "ports.xml")[A]
    assert [p["port"] for p in host["ports"]] == [22]             # open only
    assert [(p["port"], p["service"]) for p in host["filtered"]] == [(80, "http")]
    assert [p["port"] for p in host["filtered"]] == [80]          # closed is not filtered


@pytest.mark.parametrize("portid", ["abc", None, "-5", "99999999", "0", "65536", "80.0"])
def test_a_junk_filtered_portid_is_skipped_not_a_crash(tmp_path, portid):
    """Safety MINOR 1: base parsed this file fine (it ignored filtered rows), so a well-formed
    filtered row with a junk portid must still parse, with no invented port."""
    attr = "" if portid is None else f'portid="{portid}"'
    row = f'<port protocol="tcp" {attr}><state state="filtered"/><service name="http"/></port>'
    (tmp_path / "ports.xml").write_text(nmap_xml(xhost(A, ports=xport(22, "ssh") + row)))
    host = parse_nmap(tmp_path / "ports.xml")[A]
    assert [p["port"] for p in host["ports"]] == [22]
    assert host["filtered"] == []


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


@pytest.mark.parametrize("rows", [
    [{"port": 80, "cpes": 5}],                                    # a scalar cpes: not iterable
    [{"port": 80, "proto": None}, {"port": 80, "proto": "tcp"}],  # a non-str proto: unsortable
])
def test_inventory_survives_the_reviewers_junk_filtered_rows(tmp_path, rows):
    """Safety MINOR 2: analyse must not fail on a corrupt derived file."""
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}]))
    (tmp_path / "filtered.json").write_text(json.dumps({A: rows}))
    from helpers import make_scope
    dev, = inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert [(p["port"], p["proto"], p["cpes"]) for p in dev["filtered_ports"]] == [
        (80, "tcp", [])]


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


# --- the give-up list (R1 revert: a cap-1 row stays a give-up) --------------------------------------

def test_cap_1_stays_a_give_up(tmp_path):
    """NMAP-CAP-512-5D: the cap warning is printed only after a retransmitted probe was answered,
    so with --max-retries 1 a cap-1 row is a dropped-replies signal: the base give-up stands."""
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}, {"ip": B}]))
    (tmp_path / "ports.log").write_text(
        NMAP_BANNER + f"Warning: {A} giving up on port because retransmission cap hit (1).\n"
        + f"Warning: {B} giving up on port because retransmission cap hit (2).\n")
    counts = giveups.stage_counts(tmp_path, "ports", TOOLS)
    assert counts["gave_up"] == 2
    assert {r["ip"] for r in counts["gave_up_hosts"]} == {A, B}
    assert "not_rechecked" not in counts and "not_rechecked_hosts" not in counts


def test_a_clean_ports_log_has_no_give_up(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A}]))
    (tmp_path / "ports.log").write_text(NMAP_BANNER + "Nmap done: 1 IP address\n")
    counts = giveups.stage_counts(tmp_path, "ports", TOOLS)
    assert counts == {"gave_up": 0, "gave_up_hosts": []}


def test_report_keeps_the_base_give_up_sentence_for_a_cap_1_row():
    from scanengine.report import _scan_gaps
    from scanengine.run import RunState
    run = RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False,
                   stages={"ports": StageState("done", counts={
                       "gave_up": 1, "gave_up_hosts": [{"ip": A, "tool": "nmap", "cap": 1}]})},
                   state="done")
    gaps = _scan_gaps(run)
    assert gaps["give_up_devices"] == [A]
    assert "give_up_not_rechecked" not in gaps


# --- client words ---------------------------------------------------------------------------------

def test_report_filtered_sentence_is_true_and_names_the_ports(tmp_path):
    """MF2: never "were not open" (an open port whose replies were lost reads filtered); name the
    port(s) and keep the same noun everywhere."""
    import test_report_context as trc
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {"discover": StageState("done"),
              "ports": StageState("done", counts={"gave_up": 0, "gave_up_hosts": []}),
              "analyse": StageState("done")}
    diff_doc = {"previous": "20261110_100000", "new": [], "gone": [],
                "changes": [{"device": A, "opened": [], "closed": [], "filtered": [80, 443],
                             "versions": []}], "agents": None}
    ctx = build_context(plant(tmp_path, stages=stages,
                              artefacts=trc.run_files({"diff.json": diff_doc})),
                        load_site(SITE, root=tmp_path), NOW)
    page = render_main(ctx)
    section = re.search(r'<section[^>]*id="changes".*?(?=<section|</body>)', page, re.S).group(0)
    assert "80, 443 no longer answer (filtered)" in section
    assert ("A port that no longer answers (filtered) was not seen open in this scan; "
            "a filter or lost replies can hide an open port.") in section
    assert "were not open" not in section
    assert "did not re-check" not in section


def test_report_filtered_sentence_agrees_for_one_port(tmp_path):
    import test_report_context as trc
    from test_report_context import NOW, SITE, make_site, plant
    from scanengine.report import build_context, render_main
    from scanengine.site import load_site
    make_site(tmp_path)
    stages = {"discover": StageState("done"),
              "ports": StageState("done", counts={"gave_up": 0, "gave_up_hosts": []}),
              "analyse": StageState("done")}
    diff_doc = {"previous": "20261110_100000", "new": [], "gone": [],
                "changes": [{"device": A, "opened": [], "closed": [], "filtered": [80],
                             "versions": []}], "agents": None}
    ctx = build_context(plant(tmp_path, stages=stages,
                              artefacts=trc.run_files({"diff.json": diff_doc})),
                        load_site(SITE, root=tmp_path), NOW)
    page = render_main(ctx)
    section = re.search(r'<section[^>]*id="changes".*?(?=<section|</body>)', page, re.S).group(0)
    assert "80 no longer answers (filtered)" in section


def test_the_console_does_not_invent_a_filtered_count():
    """R1 removed the not_rechecked count key entirely, so the run page shows no such count."""
    from app import views
    assert not hasattr(views, "COUNT_WORDS") or "not_rechecked" not in views.COUNT_WORDS
    assert "not_rechecked" not in views.counts_text({"gave_up": 0})
    assert "not rechecked" not in views.counts_text({"gave_up": 0})


# --- purge ----------------------------------------------------------------------------------------

def test_filtered_json_is_derived_not_unclassified():
    assert purge.classify("filtered.json") == "derived"
    assert purge.classify("20261204_100000/filtered.json") == "derived"


# --- LAN (MF1): base shape, base meaning ------------------------------------------------------------

def test_filtered_diff_entries_fold_into_closed_in_the_lan_shape():
    """MF1: the LAN allow-list gains no key; a filtered port reads as base's "no longer seen open"."""
    from app import feedview
    assert feedview.LAN_DIFF_CHANGE == ("id", "opened", "closed")
    assert feedview._PORTS == feedview._list(feedview._obj(feedview.LAN_DIFF_PORT, port=feedview.INT,
                                                           product=feedview.RAW))
    event = {"t": 1, "type": "diff", "diff": {"changes": [
        {"id": A, "opened": [], "closed": [], "filtered": [80, 443]}]}}
    analyst = feedview._diff_event(event["diff"], [], lan=False)
    assert analyst["changes"] == [{"id": A, "opened": [], "closed": [],
                                   "filtered": [{"port": 80, "proto": None, "product": None},
                                                {"port": 443, "proto": None, "product": None}]}]
    # the production LAN path: snapshot(lan=True) builds the event through _diff_event first
    lan_event = {"t": 1, "type": "diff",
                 "diff": feedview._diff_event(event["diff"], [], lan=True)}
    out = feedview._copy(lan_event, feedview._LAN_EVENT_SHAPES["diff"])
    assert out["diff"]["changes"] == [{"id": A, "opened": [], "closed": [
        {"port": 80, "proto": None, "product": None},
        {"port": 443, "proto": None, "product": None}]}]
    # the allow-list alone also drops a stray filtered key rather than exposing it
    raw = feedview._copy(event, feedview._LAN_EVENT_SHAPES["diff"])
    assert raw["diff"]["changes"] == [{"id": A, "opened": [], "closed": []}]
    assert "filtered" not in json.dumps(out)


def test_lan_diff_matches_base_for_planted_filtered_and_closed():
    """MF1 / reviewer P1b: LAN JSON equals base for the same input, planted filtered included."""
    from app import feedview
    diff_doc = {"previous": "20261110_100000", "new": [], "gone": [],
                "changes": [{"id": A, "opened": [22], "closed": [21],
                             "filtered": [80, 443], "versions": []}], "agents": None}
    devices = [{"id": A, "ports": [{"port": 22, "proto": "tcp", "product": "OpenSSH"},
                                    {"port": 21, "proto": "tcp", "product": "ftp"},
                                    {"port": 80, "proto": "tcp", "product": "http"},
                                    {"port": 443, "proto": "tcp", "product": "https"}]}]
    # base: every lost port is closed and there is no filtered key
    base_event = {"previous": "20261110_100000", "new": [], "gone": [], "agents": None,
                  "changes": [{"id": A,
                               "opened": [{"port": 22, "proto": "tcp", "product": "OpenSSH"}],
                               "closed": [{"port": 21, "proto": "tcp", "product": "ftp"},
                                          {"port": 80, "proto": "tcp", "product": "http"},
                                          {"port": 443, "proto": "tcp", "product": "https"}]}]}
    got = feedview._copy({"t": 1, "type": "diff", "diff": feedview._diff_event(
        diff_doc, devices, lan=True)}, feedview._LAN_EVENT_SHAPES["diff"])
    assert got["diff"] == base_event


def test_lan_fold_passes_unfiltered_rows_through_in_base_order_and_never_raises():
    """r3 MINOR 1 / reviewer P1d: "LAN JSON equals base for EVERY input".

    A row with no filtered ports must not be touched: base passes the closed list through in the
    order the diff.json holds it (an unsorted [443, 80] stays [443, 80]) and _plain admits string
    ports (a hand-edited [80, "x"] must not be sorted). The expected values below are what base
    5b738c68 produces for these very inputs (reviewer P1d on the base tree)."""
    from app import feedview
    # no filtered key at all: the closed entries keep their order, even mixed str/int
    for closed in ([80, "x"], [443, 80]):
        diff_doc = {"previous": "p", "new": [], "gone": [], "agents": None,
                    "changes": [{"id": A, "opened": [], "closed": closed, "versions": []}]}
        got = feedview._diff_event(diff_doc, [], lan=True)
        assert [e["port"] for e in got["changes"][0]["closed"]] == closed
        assert "filtered" not in got["changes"][0]
    # filtered present: fold, in a type-safe order, and leave the analyst shape alone
    mixed = {"previous": "p", "new": [], "gone": [], "agents": None,
             "changes": [{"id": A, "opened": [], "closed": [80], "filtered": ["https"],
                          "versions": []}]}
    lan = feedview._diff_event(mixed, [], lan=True)
    assert [e["port"] for e in lan["changes"][0]["closed"]] == [80, "https"]
    assert "filtered" not in lan["changes"][0]
    analyst = feedview._diff_event(mixed, [], lan=False)
    assert [e["port"] for e in analyst["changes"][0]["closed"]] == [80]
    assert [e["port"] for e in analyst["changes"][0]["filtered"]] == ["https"]


def test_lan_fold_over_a_planted_snapshot_is_base_for_hand_edited_rows(tmp_path):
    """r3 MINOR 1: the P1d inputs through snapshot(lan=True), the production LAN path."""
    import ui_fixture
    from app.feedview import FileMemo, lan_view, snapshot
    from scanengine.run import RunState
    for extra in ({"closed": [80, "x"]}, {"closed": [80], "filtered": ["https"]},
                  {"closed": [443, 80]}):
        run_dir, _ = ui_fixture.plant(tmp_path / f"r{len(list(tmp_path.iterdir()))}", "full")
        dif = json.loads((run_dir / "diff.json").read_text())
        dif["changes"] = [{"device": "192.0.2.1", "opened": [], "closed": [], "versions": [],
                           **extra}]
        (run_dir / "diff.json").write_text(json.dumps(dif))
        runs_root = run_dir.parents[1]
        status = {"state": "done", "started": None, "finished": None, "stages": {}}
        snap = snapshot(runs_root, run_dir.parent.name, run_dir.name, status,
                        memo=FileMemo(), lan=True, sites_root=tmp_path / "sites")
        view = lan_view(snap)
        event = next(e for e in view["events"] if e.get("type") == "diff")
        row = next(c for c in event["diff"]["changes"] if c["id"] == "192.0.2.1")
        assert "filtered" not in row
        if extra.get("filtered"):
            assert [e["port"] for e in row["closed"]] == [80, None]
        else:
            assert [e["port"] for e in row["closed"]] == [e if isinstance(e, int) else None
                                                          for e in extra["closed"]]


# --- the trimmed derived row ----------------------------------------------------------------------

def test_filtered_json_keeps_only_the_fields_its_readers_use(tmp_path):
    """r3 NIT 2: no scripts/cert/tunnel in filtered.json (reviewer P5: +0.23 ms/host for full rows).

    Readers: inventory._filtered_ports (port, service, product, version, proto, cpes),
    samehost._ports (port, proto), diff._filtered_keys (port, proto), web_compare._for_diff
    (port, proto, product)."""
    cert = ('<script id="ssl-cert" output="..."><table><elem key="sha1">AA:BB</elem></table>'
            '</script>')
    (tmp_path / "ports.xml").write_text(nmap_xml(xhost(
        A, ports=xport(80, "http", product="Example httpd", version="1.2", state="filtered",
                       scripts=cert, cpes=("cpe:/a:example:httpd",)))))
    ports.derive(tmp_path)
    row, = json.loads((tmp_path / "filtered.json").read_text())[A]
    assert set(row) == {"port", "proto", "service", "product", "version", "cpes"}
    assert row == {"port": 80, "proto": "tcp", "service": "http",
                   "product": "Example httpd 1.2", "version": "1.2",
                   "cpes": ["cpe:/a:example:httpd"]}
    # the trimmed row is still what inventory/diff read
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}]))
    (tmp_path / "ports.json").write_text("{}")
    from helpers import make_scope
    dev, = inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert [p["port"] for p in dev["filtered_ports"]] == [80]


# --- the History compare page (MINOR 2: the report's hedge) -----------------------------------------

def test_compare_page_carries_the_filtered_caveat(tmp_path):
    import test_web_compare as twc
    prev = [dict(twc.PREV_SRV, ports=[{"port": 22, "proto": "tcp", "service": "ssh",
                                       "product": "OpenSSH 8.2"},
                                      {"port": 80, "proto": "tcp", "service": "http",
                                       "product": "Example"}])]
    cur = [dict(prev[0], ports=[{"port": 22, "proto": "tcp", "service": "ssh",
                                 "product": "OpenSSH 8.2"}],
                filtered_ports=[{"port": 80, "proto": "tcp", "service": "http",
                                 "product": "Example"}])]
    runs_root, made = twc.build(tmp_path)
    twc.plant(runs_root, twc.PREV_ID, devices=prev)
    twc.plant(runs_root, twc.CUR_ID, devices=cur)
    body = twc.diff_body(made)
    row = twc.device_row(body, "change", "192.0.2.20")
    assert twc.marked_ports(row, "data-filtered") == [80]
    assert twc.marked_ports(row, "data-closed") == []
    assert "No longer answers (filtered)" in row
    assert CAVEAT in body


def test_compare_page_without_filtered_has_no_caveat(tmp_path):
    import test_web_compare as twc
    runs_root, made = twc.build(tmp_path)
    twc.pair(runs_root)
    body = twc.diff_body(made)
    assert CAVEAT not in body
    assert "No longer answers (filtered)" not in body


# --- changes.js in node: no false zero, no crash ---------------------------------------------------

STUB = "export const stopSlot = () => Promise.resolve(null);\n"
HARNESS = r"""
const [, , root, caseJson] = process.argv;
globalThis.document = { querySelectorAll: () => [], createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(root + '/pages/changes.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const box = { innerHTML: '' };
const host = { classList: { add() {}, remove() {} }, set innerHTML(v) {}, querySelector: () => box };
const c = JSON.parse(caseJson);
const ctx = { lan: c.lan, stopFailed: () => false, stopping: () => false, site: 'lab', runId: '20261127_090000',
  sites: [{ site: 'lab', display_name: 'Lab', runs: [{ id: '20261127_090000', state: 'done' }, { id: '20261126_090000', state: 'done' }] }],
  model: { deviceMark: () => ({ level: 'none' }), deviceStatus: () => 'checked', portText: String, totals: () => ({ devices: 1 }) },
  ui: { esc, sevMark: () => '', svgIcon: () => '', nameOf: (v) => v.id, roleLabel: () => '', fmt: String, fmtTime: () => '27 Nov' } };
const dev = { id: '192.0.2.5' };
const feed = { meta: { run: { started: 0 }, scope_known: true, scope: { allow: [] } },
  state: { diff: c.diff, phase: { live: false }, run: { state: 'done' } },
  devices: () => [dev], device: () => dev, on: () => () => {} };
const v = mount(host, feed, ctx);
await new Promise((r) => setTimeout(r, 20));
console.log(JSON.stringify(box.innerHTML));
v.destroy();
process.exit(0);
"""


CASES = {
    # the LAN fold: one filtered-only row reads as the base "no longer seen open" (no crash, no zero)
    "lan_filtered_only": {"lan": True, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [], "closed": [{"port": 80, "proto": "tcp", "product": ""}]}]}},
    # LAN mixed: one port opened, one filtered (folded into closed by the server)
    "lan_mixed": {"lan": True, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [{"port": 22, "proto": "tcp", "product": ""}],
                     "closed": [{"port": 80, "proto": "tcp", "product": ""}]}]}},
    # analyst, old diff.json with no filtered key at all
    "analyst_old_diff": {"lan": False, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [], "closed": [{"port": 80, "proto": "tcp", "product": ""}]}]}},
    # analyst, only a version changed (no port lists): the pre-existing empty-parts crash
    "analyst_versions_only": {"lan": False, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [], "closed": [], "versions": [
            {"port": 22, "before": "OpenSSH 8.2", "after": "OpenSSH 8.9"}]}]}},
    # analyst with a real filtered port
    "analyst_filtered": {"lan": False, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [], "closed": [], "filtered": [{"port": 80, "proto": "tcp", "product": ""}]}]}},
    # analyst with two filtered ports (NIT 1: plural noun and verb)
    "analyst_filtered_two": {"lan": False, "diff": {"previous": "20261126_090000", "new": [], "gone": [],
        "changes": [{"id": A, "opened": [], "closed": [], "filtered": [
            {"port": 80, "proto": "tcp", "product": ""}, {"port": 443, "proto": "tcp", "product": ""}]}]}},
}


@needs_node
def test_changes_page_lan_and_old_diff_have_no_false_filtered_zero(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    (tmp_path / "pages").mkdir()
    for rel in ("pages/changes.js", "pages/unconfirmed.js", "pages/where.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    (tmp_path / "harness.mjs").write_text(HARNESS)
    (tmp_path / "stopslot.mjs").write_text(STUB)
    out = {}
    for name, case in CASES.items():
        path, env = NODE
        r = subprocess.run([path, str(tmp_path / "harness.mjs"), tmp_path.as_uri(), json.dumps(case)],
                           env=env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, (name, r.stderr)
        out[name] = json.loads(r.stdout.strip().splitlines()[-1])

    # LAN: the base reading (no filtered key, no false zero, no crash)
    for name in ("lan_filtered_only", "lan_mixed"):
        page = out[name]
        assert "no longer seen open" in page, name
        assert "no longer answer" not in page and "no longer answers" not in page, name
        assert "(filtered)" not in page, name
        assert "TypeError" not in page and "Ports changed on" not in page, name
    # analyst old diff: no "0 no longer answer (filtered)" anywhere
    old = out["analyst_old_diff"]
    assert "(filtered)" not in old and "0 no longer answer" not in old
    assert "no longer seen open" in old
    # versions-only: no crash, and no false filtered zero
    vers = out["analyst_versions_only"]
    assert "TypeError" not in vers and "Ports changed on" not in vers
    assert "(filtered)" not in vers and "0 no longer answer" not in vers
    # analyst with a filtered port: the phrase appears once, with a port, and no crash
    fil = out["analyst_filtered"]
    assert "No longer answers (filtered)" in fil
    assert "One port no longer answers (filtered)" in fil
    assert ">1</b><span>port no longer answers (filtered)" in fil          # NIT 1 singular
    # r3 MINOR 2: the report's hedge rides along on the analyst page only
    assert CAVEAT in fil
    for name in ("lan_filtered_only", "lan_mixed", "analyst_old_diff", "analyst_versions_only"):
        assert CAVEAT not in out[name], name
    two = out["analyst_filtered_two"]
    assert "Two ports no longer answer (filtered)" in two
    assert ">2</b><span>ports no longer answer (filtered)" in two          # NIT 1 plural
    assert "1 port no longer answers (filtered)" not in two
    assert "TypeError" not in fil