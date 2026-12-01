"""NEXT 357: services the scan saw but never turned into a finding (rules only, no probe or port-list change).
Roles are set by hand here: the rules read the role, never a site name or address (UNKNOWN-ENV-30N)."""
from pathlib import Path

import pytest

import re

from scanengine.rules import assign_roles, evaluate, load
from test_rules import device

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
RS = load(CONFIG_RULES)
DB_PORTS = (1433, 3306, 5432, 1521, 27017, 6379)
WEB_PORTS = (80, 443, 8080, 8443)


def fired(role, ports, rule):
    d = device("192.0.2.9", ports=ports, netbios="HOST9")
    d["role"] = role
    return [f for f in evaluate([d], RS.rules) if f["rule"] == rule]


def rule(rid):
    return next(r for r in RS.rules if r.id == rid)


def test_shipped_rules_still_load_clean():
    assert RS.errors == []


# (a) VNC web viewer: already vnc-exposed (medium); pinned so it stays
@pytest.mark.parametrize("role", ["windows", "linux", "unknown"])
def test_5800_is_flagged_by_the_existing_vnc_rule(role):
    assert fired(role, (5800,), "vnc-exposed")


def test_no_vnc_port_no_vnc_finding():
    assert not fired("windows", (80,), "vnc-exposed")


# (c) database port on a device that is not a server
@pytest.mark.parametrize("port", DB_PORTS)
@pytest.mark.parametrize("role", ["network-device"])
def test_database_port_on_a_non_server_device_is_a_finding(role, port):
    assert fired(role, (port,), "database-on-endpoint")


@pytest.mark.parametrize("role", ["printer", "camera", "linux", "domain-controller", "esxi-host", "jump-server", "pam-vault", "windows", "unknown", "apple-computer"])
def test_database_port_on_a_server_or_unjudgeable_role_is_not_this_finding(role):
    assert not fired(role, (3306,), "database-on-endpoint")


def test_non_database_port_on_a_printer_is_not_this_finding():
    assert not fired("printer", (9100, 80), "database-on-endpoint")


def test_database_on_endpoint_is_medium_and_says_open_to_the_scanner_without_overclaiming():
    r = rule("database-on-endpoint")
    assert r.severity == "medium"
    text = (r.title + " " + r.action).lower()
    assert "open to the scanner" in text
    for banned in ("exploit", "vulnerable", "compromis", "breach"):
        assert banned not in text


# VMware authentication daemon on a Windows host
def test_902_on_a_windows_host_is_a_finding_and_is_low():
    assert fired("windows", (902,), "vmware-auth-on-windows")
    assert rule("vmware-auth-on-windows").severity == "low"


@pytest.mark.parametrize("role", ["esxi-host", "linux", "printer", "unknown"])
def test_902_on_another_role_is_not_this_finding(role):
    assert not fired(role, (902,), "vmware-auth-on-windows")


def test_windows_without_902_is_not_flagged():
    assert not fired("windows", (445, 3389), "vmware-auth-on-windows")


# (b) web server on a workstation: no rule (role windows is PC and server alike; apple-computer is read by no rule, NEXT 344)
@pytest.mark.parametrize("role", ["apple-computer", "windows", "printer", "linux", "unknown"])
def test_a_web_port_alone_is_no_finding_on_any_role(role):
    ids = lambda ports: {f["rule"] for f in evaluate([{**device("192.0.2.9", ports=ports), "role": role}], RS.rules)}
    assert ids(WEB_PORTS) == ids(())


def test_new_rules_say_what_was_seen_and_name_no_site():
    for rid in ("database-on-endpoint", "database-on-camera-maker", "database-on-printer-maker", "vmware-auth-on-windows"):
        r = rule(rid)
        text = (r.title + r.action).lower()
        assert "port" in text and "exploit" not in text
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)


# --- end to end: the real role rules, then the finding rules (no hand-set roles) -------------------------------------------
def real(ports, vendor="", unconfirmed=()):
    d = device("192.0.2.9", ports=ports, netbios="HOST9", vendor=vendor)
    for p in d["ports"]:
        if p["port"] in unconfirmed:
            p["unconfirmed"] = True
    assign_roles([d], RS.roles)
    return d, {f["rule"]: f for f in evaluate([d], RS.rules)}


@pytest.mark.parametrize("vendor,ports,role,rule_id", [
    ("Hikvision Digital Technology", (80, 6379), "camera", "database-on-camera-maker"),
    ("Dahua Technology", (80, 5432), "camera", "database-on-camera-maker"),
    ("Axis Communications AB", (1521,), "camera", "database-on-camera-maker"),
    ("Kyocera Document Solutions", (80, 3306), "unknown", "database-on-printer-maker"),
    ("Brother Industries", (9100, 3306), "printer", "database-on-printer-maker"),
    ("HP Inc.", (631, 1433), "printer", "database-on-printer-maker"),
    ("Raysharp Technology", (80, 1433), "unknown", "database-on-camera-maker"),
    ("Canon Inc.", (80, 27017), "unknown", "database-on-printer-maker"),
    ("Ubiquiti Inc", (22, 27017), "network-device", "database-on-endpoint"),
    ("Fortinet, Inc.", (22, 3306), "network-device", "database-on-endpoint"),
])
def test_end_to_end_a_database_port_on_a_maker_identified_device(vendor, ports, role, rule_id):
    d, found = real(ports, vendor)
    assert d["role"] == role
    assert rule_id in found and found[rule_id]["severity"] == "medium"


def test_end_to_end_printer_on_9100_with_3306_and_no_card():
    d, found = real((9100, 3306))
    assert d["role"] == "printer"
    assert "database-on-endpoint" not in found      # a port alone does not make a printer a non-server (review f7ea2677)
    assert not any(r.startswith("database-on-") and r != "database-on-lan" for r in found)


@pytest.mark.parametrize("ports", [(445, 1433, 554), (445, 554, 3306), (22, 3306, 515), (445, 1433, 9100)])
def test_end_to_end_a_server_with_a_one_port_camera_or_printer_role_gets_no_endpoint_finding(ports):
    d, found = real(ports)
    assert d["role"] in ("camera", "printer")
    assert not [r for r in found if r.startswith("database-on-") and r != "database-on-lan"]
    assert "database-on-lan" in found


def test_end_to_end_a_camera_card_on_a_server_port_set_is_still_the_camera_makers_finding():
    # the card is what the rule reads: a Hikvision card with a database port is flagged whatever else is open
    d, found = real((445, 1433), "Hikvision Digital Technology")
    assert "database-on-camera-maker" in found


def test_end_to_end_an_unconfirmed_database_port_marks_the_finding_not_drops_it():
    d, found = real((22, 3306), "Ubiquiti Inc", unconfirmed=(3306,))
    f = found["database-on-endpoint"]
    assert f["unconfirmed_ports"] == [3306] and f["devices"][0]["unconfirmed_ports"] == [3306]


# --- database-on-lan (info) now names Oracle, MongoDB and Redis too ---------------------------------------------------------
@pytest.mark.parametrize("port", DB_PORTS)
@pytest.mark.parametrize("role", ["linux", "windows", "unknown"])
def test_database_on_lan_info_covers_every_database_port(role, port):
    assert fired(role, (port,), "database-on-lan")
    assert rule("database-on-lan").severity == "info"


def test_vmware_wording_is_not_workstation_only():
    text = rule("vmware-auth-on-windows").action
    assert "authentication service" in text and "server" in text.lower()


# --- review r1: a maker rule must not call a PC or server a printer or camera (role guard) ---------------------------------
@pytest.mark.parametrize("vendor,ports,role", [
    ("HP Inc.", (135, 445, 3389, 1433), "windows"),
    ("HP Inc.", (445, 3389, 3306), "windows"),
    ("Hewlett Packard", (22, 5432), "linux"),
    ("Vivotek Inc.", (135, 445, 3389, 1433), "windows"),
    ("Mobotix AG", (22, 5432), "linux"),
])
def test_end_to_end_a_pc_or_server_with_a_maker_card_gets_no_maker_rule(vendor, ports, role):
    d, found = real(ports, vendor)
    assert d["role"] == role
    assert "database-on-printer-maker" not in found and "database-on-camera-maker" not in found
    assert "database-on-lan" in found


def _fragile_regex(fid):
    import yaml
    doc = yaml.safe_load(CONFIG_RULES.read_text())
    return next(f for f in doc["fragile"] if f["id"] == fid)["when"]["vendor_regex"]


@pytest.mark.parametrize("rid,fid", [("database-on-printer-maker", "printer-maker"),
                                     ("database-on-camera-maker", "camera-maker")])
def test_maker_rule_regex_equals_its_fragile_row(rid, fid):
    assert rule(rid).when["vendor_regex"] == _fragile_regex(fid)


def test_end_to_end_a_printer_card_on_a_camera_role_and_a_camera_card_on_a_printer_role_get_the_other_rule_only_by_role():
    d, found = real((554, 3306), "HP Inc.")
    assert d["role"] == "camera" and "database-on-printer-maker" not in found
    d, found = real((9100, 3306), "Vivotek Inc.")
    assert d["role"] == "printer" and "database-on-camera-maker" not in found
