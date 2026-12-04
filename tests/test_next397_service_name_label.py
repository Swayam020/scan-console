"""NEXT 397 (client report, "Three points for the management meeting" named a device "jgroups", nmap's service word for
port 7800): a device label is a name the device gave (NetBIOS, RDP, certificate), never a bare service name of one of its own
ports; then the address. One reader (scanengine.devname.best_name) serves every builder of a label. RFC 5737 / example.com."""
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


def test_the_finding_writers_use_the_same_reader():
    from scanengine import eol, webfind, webkev
    d = dev("192.0.2.24", 7800, "jgroups", "jgroups")
    for mod in (eol, webfind, webkev):
        assert "devname" in open(mod.__file__).read(), mod.__name__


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
