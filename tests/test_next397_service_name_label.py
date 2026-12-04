"""NEXT 397 (client report, "Three points for the management meeting" named a device "jgroups", nmap's service word for
port 7800): a device label is a name the device gave (NetBIOS, RDP, certificate), never a bare service name of one of its own
ports; then the address. One reader (scanengine.devname.best_name) serves every builder of a label. RFC 5737 / example.com.

NEXT 397 follow-up (nit N3): report_plan.name_of on a malformed `tls` string must read the same name as the console
(feed.js bestName/model.js nameOf): a netbios/rdp name still wins, no first-letter label, and the finding writers'
name path is checked by behaviour, not by grepping their source for the word "devname"."""
import json
from datetime import date

import pytest

import test_report_context as trc
from scanengine import devname, report, report_plan, report_vulns
from scanengine.report import build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site

# several makers' services, each a cert common name equal to nmap's word for a port the device itself shows
CASES = [(7800, "jgroups", "JGroups"), (5060, "sip", "Cisco"), (1883, "mqtt", "Moxa"), (8291, "unknown", "MikroTik"),
         (9100, "jetdirect", "HP"), (554, "rtsp", "Hikvision")]


def dev(ip, port, service, cn, vendor="", netbios=None):
    return {"id": ip, "ips": [ip], "vendor": vendor, "role": "server", "fragile": False,
            "names": {"netbios": netbios, "rdp": None, "tls": [cn] if cn else []},
            "ports": [{"port": port, "proto": "tcp", "service": service, "product": "", "version": "", "cpes": []}]}


@pytest.mark.parametrize("port,service,vendor", CASES)
def test_a_certificate_name_equal_to_a_service_of_the_device_is_no_label(port, service, vendor):
    d = dev("192.0.2.21", port, service, service.upper(), vendor)
    assert devname.best_name(d) == ""
    assert report._device_name(d) == "192.0.2.21" == report_vulns._device_name(d)
    assert report_plan.name_of({"id": "192.0.2.21", "names": d["names"], "ports": d["ports"]}) == "192.0.2.21"


def test_a_real_name_survives_and_a_service_word_is_skipped_for_the_next_name():
    d = dev("192.0.2.22", 7800, "jgroups", "jgroups")
    d["names"]["tls"] = ["jgroups", "app22.example.com"]
    assert devname.best_name(d) == "app22.example.com"
    d["names"]["netbios"] = "APP22"
    assert devname.best_name(d) == "APP22"
    # a host named like a service it does not run keeps its name
    assert devname.best_name(dev("192.0.2.23", 22, "ssh", "mqtt")) == "mqtt"


# --- NEXT 397 follow-up (nit N3): a malformed `tls` string reads exactly as the console reads it ----------------------
#
# feed.js bestName guards `tls` with Array.isArray, so a string `tls` is no certificate name at all: a NetBIOS/RDP name
# still wins, and with no such name the console shows the address (never the string's first letter). report_plan.name_of
# must agree on every shape, not only on the well-formed inventory.json the engine writes.

@pytest.mark.parametrize("names,want", [
    ({"netbios": "HOST5", "rdp": None, "tls": "abc"}, "HOST5"),          # a string tls hides no NetBIOS name
    ({"netbios": None, "rdp": None, "tls": "abc"}, "192.0.2.5"),         # and is no first-letter label either
    ({"netbios": None, "rdp": None, "tls": ["jgroups", "app5.example.com"]}, "app5.example.com"),
    ({"netbios": 7, "rdp": None, "tls": ["app5.example.com"]}, "app5.example.com"),   # a non-string name is skipped
    ({"netbios": None, "rdp": None, "tls": ["jgroups"]}, "192.0.2.5"),   # only a service word of its own port: the address
    ({"netbios": None, "rdp": None, "tls": 7}, "192.0.2.5"),             # a tls of another kind is no name either
    ({}, "192.0.2.5"),                                                     # no names at all
    (None, "192.0.2.5"),                                                   # a names value that is not an object
], ids=["string-tls-netbios", "string-tls-alone", "tls-list-next-name", "non-string-netbios", "service-word-only",
        "non-list-tls", "no-names", "names-not-a-dict"])
def test_name_of_reads_a_malformed_tls_exactly_as_the_console_does(names, want):
    d = {"id": "192.0.2.5", "names": names,
         "ports": [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]}
    assert report_plan.name_of(d) == want


def test_name_of_without_a_names_key_reads_the_address():
    d = {"id": "192.0.2.5",
         "ports": [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]}
    assert report_plan.name_of(d) == "192.0.2.5"                       # a missing names key reads as none


# --- NEXT 397 follow-up (nit N3, review nit 4): the finding writers' name path, by behaviour --------------------------
#
# webfind/eol/webkev each store the device name they print in the finding's `devices` list. A device whose only
# certificate name is a service word of its own port must be written with no name (""), so the report's reader
# (report._hit_name) prints its address. The old test only grepped the modules for the word "devname": it passed with a
# dead import, so it could not see a writer reading the raw tls word again.

def writer_dev(ip="192.0.2.24"):
    return {"id": ip, "ips": [ip], "names": {"netbios": None, "rdp": None, "tls": ["jgroups"]},
            "ports": [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]}


def assert_printed_as_address(finding, device):
    """The finding's device name is empty (no service word stored), and the report prints the address, not the word."""
    assert [d["name"] for d in finding["devices"]] == [""]
    # `today` is injected (the suite's fixed NOW): no exception items, so no date-dependent branch is exercised
    point = report._finding_point(report._expand_findings([finding], [device], [], trc.NOW.date())[0])
    assert device["id"] in point and "jgroups" not in point.lower(), point


def test_webfind_writes_no_service_word_as_the_device_name(tmp_path):
    from scanengine import webfind
    d = writer_dev()
    (tmp_path / "nuclei.jsonl").write_text(json.dumps({
        "template-id": "prometheus-metrics", "ip": d["id"], "port": "9090",
        "info": {"name": "Prometheus metrics", "severity": "medium", "tags": ["exposure"]}}) + "\n")
    [f] = [f for f in webfind.apply([], [d], tmp_path) if f["rule"].startswith(webfind.RULE_PREFIX)]
    assert_printed_as_address(f, d)


def test_webkev_writes_no_service_word_as_the_device_name(tmp_path):
    from scanengine import webkev
    d = writer_dev()
    (tmp_path / "nuclei.jsonl").write_text(json.dumps({
        "template-id": "t-cve-2099-0001", "ip": d["id"], "port": "80",
        "info": {"name": "A check", "severity": "high", "classification": {"cve-id": ["CVE-2099-0001"]}}}) + "\n")
    kb = {"kev": "2026-11-10", "web_kev": {"CVE-2099-0001": {"kev": True, "cvss": 9.8}}}
    found, _ = webkev.apply([], [d], tmp_path, kb)
    [f] = [f for f in found if f["rule"] == webkev.RULE]
    assert_printed_as_address(f, d)


def test_eol_writes_no_service_word_as_the_device_name(tmp_path, monkeypatch):
    from scanengine import eol
    table = {"nginx": {"name": "nginx", "match": {"nmap_product": ["nginx"]}, "ends": "end-of-life",
                       "source": "https://endoflife.date/nginx", "verified": True,
                       "cycles": {"1.18": date(2021, 4, 20)}}}
    monkeypatch.setattr(eol, "load", lambda path=None: table)
    d = writer_dev()
    d["ports"] = [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "nginx 1.18.0",
                   "version": "1.18.0", "cpes": []}]
    [f] = [f for f in eol.apply([], [d], tmp_path, "2026-12-01T23:08:31+05:30")
           if f["rule"].startswith(eol.RULE_PREFIX)]
    assert_printed_as_address(f, d)


def test_three_points_never_prints_a_service_word_as_the_device(tmp_path):
    trc.make_site(tmp_path)
    site = load_site(trc.SITE, root=tmp_path)
    d = dev("192.0.2.31", 7800, "jgroups", "jgroups")
    finding = {"rule": "tls-weak", "severity": "high", "title": "TLS service has a known weakness", "action": "Fix it.",
               "devices": [{"id": "192.0.2.31", "name": "jgroups"}]}     # an older findings.json carried the word as the name
    row = {"device": "192.0.2.31", "port": 7800, "cve": "CVE-2026-3101", "cvss": 9.8, "kev": True, "epss": 0.2,
           "confidence": "distro", "status": "vulnerable", "source": "oval"}
    kb = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}
    run = trc.plant(tmp_path, artefacts=trc.run_files({
        "inventory.json": [d], "findings.json": {"findings": [finding], "rule_errors": []},
        "vulns.json": {"vulns": [row], "ruled_out": [], "knowledge_base": kb}}),
        stages={**trc.STAGES, "vulns": StageState(state="done")})
    ctx = build_context(run, site, trc.NOW)
    page = render_main(ctx)
    block = page[page.index("Three points for the management meeting"):]
    block = block[:block.index("</ol>")]
    assert "192.0.2.31" in block and "jgroups" not in block.lower()


from test_l98_js_modules_parse import needs_node  # noqa: E402


@needs_node
def test_the_console_label_skips_a_service_word_too(tmp_path, monkeypatch):
    import ui_fixture
    import test_next395_report_ui_batch as b
    monkeypatch.setattr(b, "FEED_HARNESS", b.FEED_HARNESS.replace("vendor: v.vendor }", "vendor: v.vendor, label: v.label }"))
    inv = __import__("json").loads((ui_fixture.plant(tmp_path / "probe", "full")[0] / "inventory.json").read_text())
    ids = [inv[0]["id"], inv[1]["id"]]

    def edit(rows):
        rows[0]["names"] = {"netbios": None, "rdp": None, "tls": ["jgroups"]}
        rows[0]["ports"] = [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]
        rows[1]["names"] = {"netbios": None, "rdp": None, "tls": ["jgroups", "app.example.com"]}
        rows[1]["ports"] = [{"port": 7800, "proto": "tcp", "service": "jgroups", "product": "", "version": "", "cpes": []}]
    got = b._console(tmp_path, edit, ids)
    assert got[ids[0]]["label"] == ids[0] and got[ids[1]]["label"] == "app.example.com"
