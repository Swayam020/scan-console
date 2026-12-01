"""NEXT 357: services the scan saw but never turned into a finding (rules only, no probe or port-list change).
Roles are set by hand here: the rules read the role, never a site name or address (UNKNOWN-ENV-30N)."""
from pathlib import Path

import pytest

from scanengine.rules import evaluate, load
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
@pytest.mark.parametrize("role", ["windows", "linux", "unknown", "printer"])
def test_5800_is_flagged_by_the_existing_vnc_rule(role):
    assert fired(role, (5800,), "vnc-exposed")


def test_no_vnc_port_no_vnc_finding():
    assert not fired("windows", (80,), "vnc-exposed")


# (c) database port on a device that is not a server
@pytest.mark.parametrize("port", DB_PORTS)
@pytest.mark.parametrize("role", ["printer", "camera", "network-device", "apple-computer"])
def test_database_port_on_a_non_server_device_is_a_finding(role, port):
    assert fired(role, (port,), "database-on-endpoint")


@pytest.mark.parametrize("role", ["linux", "domain-controller", "esxi-host", "jump-server", "pam-vault", "windows", "unknown"])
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


# (b) web server on an endpoint: the roles say Apple computers are endpoints; windows cannot be split by role
@pytest.mark.parametrize("port", WEB_PORTS)
def test_web_port_on_an_apple_computer_is_a_finding_and_is_low(port):
    assert fired("apple-computer", (port,), "web-server-on-endpoint")
    assert rule("web-server-on-endpoint").severity == "low"


@pytest.mark.parametrize("role", ["printer", "camera", "network-device", "linux", "windows", "unknown", "apple-mobile"])
def test_web_port_on_other_roles_is_not_this_finding(role):
    assert not fired(role, (80, 443), "web-server-on-endpoint")


def test_apple_computer_without_a_web_port_is_not_flagged():
    assert not fired("apple-computer", (22, 5000, 7000), "web-server-on-endpoint")


def test_new_rules_say_what_was_seen_and_name_no_site():
    for rid in ("database-on-endpoint", "vmware-auth-on-windows", "web-server-on-endpoint"):
        r = rule(rid)
        text = (r.title + r.action).lower()
        assert "port" in text and "exploit" not in text
        assert not any(ch.isdigit() and "192." in text for ch in text)
