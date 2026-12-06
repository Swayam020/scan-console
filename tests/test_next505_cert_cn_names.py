"""NEXT 505 (4 Dec scan check D1): a TLS certificate CN that is a product or service string must never become the device
NAME in the report tables or findings. Three devices read "AnyDesk Client", a Java clustering word and a SIEM component
name. The name chain is netbios, rdp, then the first cert name (inventory.py:493, certs.py:82, cli.py:1092, eol.py:180,
feed.js:92); one reader (scanengine/devname.best_name) serves every label, and feed.js is its twin. Made-up data only:
RFC 5737 addresses and example.com names."""
import json
import re
from pathlib import Path

import pytest

from scanengine import certs, cli, devname, eol, report, report_plan, report_vulns, rules, webfind, webkev

IP = "192.0.2.40"
# The three reported shapes, plus product vocabulary the scan already holds. Each is a certificate subject a product
# may put on the wire; none is a device name.
PRODUCTS = [
    "AnyDesk Client", "AnyDesk", "anydesk-client", "anydeskclient", "TeamViewer", "RustDesk", "RealVNC",
    "JGroups", "jgroups", "JGroups Cluster", "Wazuh", "Wazuh Manager", "wazuh-manager", "Wazuh Agent",
    "Wazuh Dashboard", "Wazuh Indexer", "Wazuh Server", "Wazuh API", "Wazuh Cluster", "Wazuh REG",
    "Elastic Agent", "Elastic Fleet Server", "Elasticsearch", "Kibana", "Logstash", "Splunk",
    "Splunk Universal Forwarder", "Grafana", "Prometheus", "Apache", "Apache httpd", "Apache Tomcat",
    "Apache Coyote", "Tomcat", "nginx", "nginx/1.18.0", "nginx 1.24.0", "Microsoft-IIS", "IIS", "OpenSSL",
    "OpenSSH", "OpenSSH_8.9p1", "OpenSSH 9.6p1", "Dropbear", "MySQL", "MariaDB", "PostgreSQL",
    "Microsoft SQL Server", "SQL Server", "Oracle Database", "Redis", "MongoDB", "RabbitMQ", "Kafka",
    "ZooKeeper", "VMware", "VMware ESXi", "VMware vCenter", "vCenter Server", "ESXi", "Proxmox",
    "Proxmox Virtual Environment", "Hyper-V", "Docker", "Kubernetes", "etcd", "Portainer", "Nessus",
    "FortiGate", "Sophos", "SonicWall", "pfSense", "OPNsense", "MikroTik", "RouterOS", "UniFi", "Cisco",
    "Cisco IOS", "Juniper", "Palo Alto", "GlobalProtect", "Hikvision", "Dahua", "HP LaserJet", "HPE",
    "Brother", "Canon", "Kyocera", "Ricoh", "Xerox", "Konica Minolta",
]
# Host-name shapes that must keep their names, including the ones the fixtures already carry.
HOSTS = [
    "app.example.com", "fw-hq-01.example.org", "intranet.example.org", "erp.example.org", "printer-01.lab",
    "srv01.lab", "NPI8A2F01", "HOST-01", "a", "xn--exmple-cua.test", "host-52",
    "server1", "db-01.example.com", "192-0-2-40.example.com",
]
# Shapes that are not host names and must never be used as a cert label.
NOT_HOST_SHAPES = [
    "", " ", "bad_host", "host name", "foo..bar", ".leading", "trailing.", "-leading", "trailing-",
    "https://app.example.com", "app.example.com/path", "*.example.com", "user@example.com", "host:443",
    "192.0.2.40", "198.51.100.7", "a" * 64 + ".example.com", "x" * 254, "\tapp.example.com", "app.example.com\n",
    "app.example.com.", "-app.example.com", "app.-example.com", "app.example-.com", "café.example.com",
]
# report_plan/model.js already treat localhost and localhost.* as generated names and show the address; that display
# rule is unchanged by this item. devname keeps the name, and the plan applies its own filter.
LOCALHOST = "localhost.localdomain"


def dev(names, ports=(), ident=IP):
    return {"id": ident, "ips": [ident], "names": {"netbios": None, "rdp": None, "tls": list(names)}, "ports": list(ports)}


def port(number=7070, service="", product=""):
    return {"port": number, "proto": "tcp", "service": service, "product": product, "version": "", "cpes": []}


@pytest.mark.parametrize("name", PRODUCTS)
def test_a_product_certificate_name_is_never_a_device_name(name):
    d = dev([name])
    assert devname.best_name(d) == ""
    assert report._device_name(d) == IP
    assert report_vulns._device_name(d) == IP
    assert report_plan.name_of(d) == IP
    assert certs._dev_name(d) == ""


@pytest.mark.parametrize("name", HOSTS)
def test_a_host_name_certificate_is_still_a_device_name(name):
    d = dev([name])
    assert devname.best_name(d) == name
    assert report._device_name(d) == name
    assert report_plan.name_of(d) == name


@pytest.mark.parametrize("name", NOT_HOST_SHAPES)
def test_a_certificate_name_that_is_not_a_host_shape_is_not_used(name):
    d = dev([name])
    assert devname.best_name(d) == ""
    assert report_plan.name_of(d) == IP


def test_product_and_host_predicates_agree_with_the_name_reader():
    """The two helpers' direct shapes, including non-string and whitespace inputs."""
    for name in PRODUCTS:
        assert devname.is_product_name(name), name
    for name in HOSTS:
        assert devname.looks_like_host_name(name), name
    # a single-label product is host-shaped but still refused by the product list
    for name in ("AnyDesk", "jgroups", "nginx", "Wazuh", "Tomcat", "Docker", "HPE"):
        assert devname.looks_like_host_name(name) and devname.is_product_name(name), name
    for value in (None, 7, b"app.example.com", [], ""):
        assert not devname.is_product_name(value)
        assert not devname.looks_like_host_name(value)


def test_localhost_is_a_host_name_but_the_plan_keeps_its_generated_name_filter():
    """The plan's own GENERATED filter (model.js's twin) already refuses localhost; this item does not change it."""
    d = dev([LOCALHOST])
    assert devname.best_name(d) == LOCALHOST
    assert report_plan.name_of(d) == IP


def test_netbios_and_rdp_are_the_device_s_own_names_and_keep_the_existing_service_word_rule():
    # A host really named like a product keeps its declared name: only certificate names are filtered for products.
    assert devname.best_name(dev(["app.example.com"], ident=IP) | {"names": {"netbios": "AnyDesk Client", "rdp": None,
                                                                           "tls": ["app.example.com"]}}) == "AnyDesk Client"
    d = dev(["app.example.com"])
    d["names"]["rdp"] = "Wazuh Manager"
    assert devname.best_name(d) == "Wazuh Manager"
    # NEXT 397's rule still applies to all names: a service word of the device's own port is no name.
    d = dev(["app.example.com"], ports=[port(7800, "jgroups")])
    d["names"]["netbios"] = "jgroups"
    assert devname.best_name(d) == "app.example.com"


def test_the_next_usable_certificate_name_is_tried_and_a_real_name_wins_over_a_product():
    assert devname.best_name(dev(["AnyDesk Client", "app.example.com"])) == "app.example.com"
    assert devname.best_name(dev(["AnyDesk Client", "app.example.com", "other.example.com"])) == "app.example.com"


def test_rules_stores_the_filtered_name_for_a_finding_hit():
    """rules.evaluate is the writer for every rule finding: the name stored is devname.best_name."""
    product = dev(["AnyDesk Client"])
    host = dev(["app.example.com"])
    assert rules.evaluate([product], [rules.Rule("r", "low", "t", {"name_regex": "AnyDesk"}, "a")])[0]["devices"] == [
        {"id": IP, "name": ""}]
    assert rules.evaluate([host], [rules.Rule("r", "low", "t", {"name_regex": "app.example"}, "a")])[0]["devices"] == [
        {"id": IP, "name": "app.example.com"}]


def test_the_cves_csv_uses_the_address_for_a_product_certificate_name(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "inventory.json").write_text(json.dumps([dev(["AnyDesk Client"])]))
    (run / "vulns.json").write_text(json.dumps({"vulns": [{"device": IP, "port": 7070, "cve": "CVE-2099-0001",
                                                          "status": "vulnerable", "confidence": "distro"}],
                                                "ruled_out": []}))
    text, error = cli.cves_csv(run)
    assert error is None
    assert f"{IP},{IP},7070" in text
    assert "AnyDesk Client" not in text


def test_eol_stores_the_filtered_name(tmp_path, monkeypatch):
    from datetime import date
    monkeypatch.setattr(eol, "load", lambda path=None: {
        "nginx": {"name": "nginx", "match": {"nmap_product": ["nginx"]}, "ends": "end-of-life",
                  "source": "https://example.com/eol", "verified": True, "cycles": {"1.18": date(2021, 4, 20)}}})
    d = dev(["AnyDesk Client"])
    d["ports"] = [{"port": 80, "proto": "tcp", "service": "http", "product": "nginx 1.18.0", "version": "1.18.0",
                   "cpes": []}]
    out = eol.apply([], [d], tmp_path, "2026-12-01T00:00:00+00:00")
    assert out[0]["devices"] == [{"id": IP, "name": ""}]


def test_webfind_stores_the_filtered_name(tmp_path):
    (tmp_path / "nuclei.jsonl").write_text(json.dumps({
        "template-id": "exposed-admin", "ip": IP, "port": 80, "matched-at": f"http://{IP}/",
        "info": {"name": "Exposed admin", "severity": "high", "tags": ["exposure"]}}) + "\n")
    d = dev(["AnyDesk Client"])
    out = webfind.apply([], [d], tmp_path)
    assert out[0]["devices"] == [{"id": IP, "name": ""}]


def test_webkev_stores_the_filtered_name(tmp_path):
    (tmp_path / "nuclei.jsonl").write_text(json.dumps({
        "template-id": "t-cve-2099-0001", "ip": IP, "port": 80, "matched-at": f"http://{IP}/",
        "info": {"name": "A check", "severity": "high", "tags": ["cve"],
                 "classification": {"cve-id": ["CVE-2099-0001"]}}}) + "\n")
    d = dev(["AnyDesk Client"])
    out, warnings = webkev.apply([], [d], tmp_path, {"kev": "2026-12-01", "web_kev": {"CVE-2099-0001": {"kev": True, "cvss": 9.8}}})
    assert warnings == []
    assert out[0]["devices"] == [{"id": IP, "name": ""}]


def test_an_old_finding_that_stored_a_product_name_is_read_again_from_the_device():
    """Reports are rebuilt from older findings.json files: the stored name is not trusted when it is a product string."""
    d = dev(["AnyDesk Client"])
    hit = {"id": IP, "name": "AnyDesk Client"}
    assert report._hit_name(hit, d) == IP
    # a stored product name is dropped even when the device record is missing from this run's inventory
    assert report._hit_name(hit, None) == IP
    # a stored real host name is kept as before
    assert report._hit_name({"id": IP, "name": "app.example.com"}, dev(["other.example.com"])) == "app.example.com"
    # a product name no longer stored by the writers: a blank name falls back to the address
    assert report._hit_name({"id": IP, "name": ""}, dev(["AnyDesk Client"])) == IP


def test_the_console_twin_has_the_same_product_list_and_host_name_rule():
    """feed.js is the console's twin of devname (no node on this VM): pin the list and the two rules textually."""
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "feed.js").read_text()
    block = js[js.index("const PRODUCT_NAMES = ["):js.index("const productKey")]
    names = re.findall(r"'((?:[^'\\]|\\.)*)'", block)
    assert set(names) == set(devname.PRODUCT_NAMES)
    assert len(names) == len(devname.PRODUCT_NAMES), "a duplicate or missing product name in the JS twin"
    # the two predicates and the cert-only application
    assert "const isProductName = (value) =>" in js
    assert "const looksLikeHostName = (value) =>" in js
    assert "looksLikeHostName(x) && !isProductName(x)" in js
    assert "rec.names?.netbios, rec.names?.rdp" in js
    # the JS label regex and the Python label regex are the same shape
    assert r"const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;" in js