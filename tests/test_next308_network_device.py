"""NEXT 308 (spec docs/superpowers/specs/2026-12-01-network-maker-os-role-design.md, pen rulings 1 Dec, DECIDE-NIGHT-30N 17):
a network or security appliance whose only role evidence is SSH (port 22) read `linux` ("Linux server"): the office run
of 1 Dec had firewall, Wi-Fi and wireless-bridge makers' devices counted as servers missing an agent. One role rule,
`network-device`, directly before `linux`: a narrow list of makers whose cards are, in an office, almost only in network
gear, plus port 22. Plain "Cisco Systems" (UCS servers) and Netgear (ReadyNAS) stay `linux` until role rules can exclude
server ports: NEXT 315 gives them a second rule of their own, with the server ports excluded
(tests/test_next315_role_ports_none.py). Vendor strings are the IEEE registry's own spellings; addresses RFC 5737."""
import re
from pathlib import Path

import pytest
import yaml

from scanengine import earlier_roles, likely_roles, report
from scanengine.rules import assign_roles, evaluate, load, load_layers
from test_rules import CONFIG_RULES, device, rules_file

ROOT = Path(__file__).resolve().parents[1]
FEED_JS = ROOT / "app" / "static" / "ui" / "feed.js"
LIKELY = ROOT / "config" / "likely-roles.yml"


def _role(vendor, ports=(22,), **kw):
    dev = device("192.0.2.40", ports=ports, vendor=vendor, **kw)
    assign_roles([dev], load(CONFIG_RULES).roles)
    return dev["role"]


# tonight's three (pen: pin them), then the rest of the list, each in its registry spelling
NETWORK_GEAR = ["Palo Alto Networks", "Ruckus Wireless", "Cambium Networks Limited", "Cisco Meraki", "Juniper Networks",
                "Mist Systems, Inc.", "Ubiquiti Inc", "Routerboard.com", "Fortinet, Inc.", "Extreme Networks, Inc.",
                "Mimosa Networks", "Sophos Ltd", "SonicWALL", "Sonicwall", "WatchGuard Technologies, Inc.",
                "Check Point Software Technologies Ltd.", "Barracuda Networks, Inc.", "Arista Networks",
                "Peplink International Ltd.", "DrayTek Corp.", "Zyxel Communications Corporation", "CradlePoint, Inc",
                "Stormshield", "TELTONIKA NETWORKS UAB", "UAB TELTONIKA NETWORKS", "Arista Network, Inc.", "Pepwave Limited",
                "PePWave Ltd"]

# makers that also ship server or PC cards, or another maker's near-namesake: they stay `linux` on 22
STAYS_LINUX = ["Cisco SPVTG", "Cisco-Linksys, LLC", "Brocade Communications Systems LLC",
               "Allied Telesis, Inc.", "New H3C Technologies Co., Ltd", "Sangfor Technologies Inc.",
               "Ruijie Networks Co.,LTD", "ASUSTek COMPUTER INC.", "TP-LINK TECHNOLOGIES CO.,LTD.", "Juniper Systems",
               "WatchGuard Video", "UAB \"Teltonika Telematics\"", "Hewlett Packard Enterprise", "Intel Corporate", ""]


@pytest.mark.parametrize("vendor", NETWORK_GEAR)
def test_a_network_makers_card_with_ssh_is_network_gear(vendor):
    assert _role(vendor) == "network-device"


@pytest.mark.parametrize("vendor", STAYS_LINUX)
def test_other_makers_with_ssh_stay_linux(vendor):
    assert _role(vendor) == "linux"


def test_only_devices_that_were_linux_move():
    gear = "Palo Alto Networks"
    assert _role(gear, ports=(22, 445)) == "windows"              # a 445 router stays windows (accepted, ruling 4)
    assert _role(gear, ports=(3389,)) == "windows"
    assert _role(gear, ports=(5060,)) == "unknown"                # an IP phone or a quiet switch: no role, its guess stays
    assert _role(gear, ports=()) == "unknown"
    assert _role(gear, ports=(22, 554)) == "camera"
    assert _role(gear, ports=(22, 9100)) == "printer"
    assert _role(gear, ports=(22,), netbios="BASTION-01") == "jump-server"
    assert _role(gear, ports=(22,), product="OpenSSH for_Windows_9.5") == "windows"


def test_the_network_device_rules_sit_before_the_hyperv_windows_rule_and_linux():
    """NEXT 315 adds a second network-device rule (Cisco Systems, Netgear). NEXT 494 r1 then adds the Hyper-V windows
    rule after both network-device rules (so tiers keep their network role) and before linux."""
    rs = load(CONFIG_RULES).roles
    i = next(i for i, r in enumerate(rs) if r.role == "network-device")
    assert rs[i + 1].role == "network-device"
    assert rs[i + 2].role == "windows" and rs[i + 2].when["ports_all"] == [135, 2179]
    assert rs[i + 3].role == "linux" and rs[i + 3].when == {"ports_any": [22]}
    assert rs[i - 1].role == "windows"
    assert set(rs[i].when) == {"vendor_regex", "ports_any"} and rs[i].when["ports_any"] == [22]
    assert sum(r.role == "network-device" for r in rs) == 2


def test_the_maker_pattern_never_matches_plain_cisco_or_netgear():
    want = next(r for r in load(CONFIG_RULES).roles if r.role == "network-device").when["vendor_regex"]
    for v in ("Cisco Systems, Inc", "Cisco Systems", "CISCO SYSTEMS, INC.", "NETGEAR", "Netgear"):
        assert not re.search(want, v), v
    assert re.search(want, "CISCO MERAKI")                         # the registry's case varies


def test_a_routed_device_with_ssh_stays_linux():
    assert _role("", ports=(22,)) == "linux"                       # no MAC, no maker


def test_an_unconfirmed_22_is_marked_as_for_linux():
    got = {}
    for vendor in ("Palo Alto Networks", "Intel Corporate"):
        dev = device("192.0.2.41", ports=(22, 80), vendor=vendor)
        dev["ports"][0]["unconfirmed"] = True
        assign_roles([dev], load(CONFIG_RULES).roles)
        got[vendor] = (dev["role"], dev.get("role_confirmed"), dev.get("role_unconfirmed_ports"))
    assert got["Palo Alto Networks"] == ("network-device", "unknown", [22])
    assert got["Intel Corporate"] == ("linux", "unknown", [22])


def test_a_site_role_still_wins(tmp_path):
    site = rules_file(tmp_path, "site.yml", "roles:\n  - role: linux\n    when: {vendor_regex: '(?i)palo alto', ports_any: [22]}\n")
    dev = device("192.0.2.42", ports=(22,), vendor="Palo Alto Networks")
    assign_roles([dev], load_layers(CONFIG_RULES, site).roles)
    assert dev["role"] == "linux"


def _findings(dev):
    rs = load(CONFIG_RULES)
    assign_roles([dev], rs.roles)
    return {f["rule"] for f in evaluate([dev], rs.rules)}


def test_no_server_agent_finding_on_network_gear():
    stale = {"name": "old-agent", "status": "disconnected"}
    assert "agent-not-reporting" not in _findings(device("192.0.2.43", ports=(22,), vendor="Ruckus Wireless", wazuh=stale))
    assert "agent-not-reporting" in _findings(device("192.0.2.44", ports=(22,), vendor="Intel Corporate", wazuh=stale))


def test_tier0_by_name_is_unchanged_on_network_gear():
    dev = device("192.0.2.45", ports=(22,), vendor="Palo Alto Networks", netbios="BASTION-01")
    assert "tier0-no-agent" in _findings(dev) and dev["role"] == "jump-server"


def test_coverage_lists_network_gear_host_by_host():
    devs = [device("192.0.2.46", ports=(22,), vendor="Cambium Networks Limited"),
            device("192.0.2.47", ports=(22,), vendor="Intel Corporate")]
    assign_roles(devs, load(CONFIG_RULES).roles)
    cov = report._coverage(devs, {"agents": {"checked": True}}, None, None)
    assert cov["without_agent_other"] == ["192.0.2.46"]
    assert cov["without_agent_by_role"] == {"linux": ["192.0.2.47"]}
    assert "network-device" in report.OTHER_ROLES


def _js_tuple(name):
    m = re.search(rf"const {name} = \[([^\]]*)\]", FEED_JS.read_text())
    return tuple(re.findall(r"'([^']+)'", m.group(1)))


def test_the_role_is_a_network_role_with_its_words_in_python_and_js():
    assert "network-device" in likely_roles.NETWORK_ROLES and "network-device" not in likely_roles.SERVER_ROLES
    assert earlier_roles.ROLE_LABEL["network-device"] == "Network equipment"
    assert "'network-device': 'Network equipment'" in FEED_JS.read_text()


def test_python_and_js_role_classes_are_the_same():
    """Review 2aad247d SHOULD-6: only ROLE_LABEL was pinned (Python into JS); the class lists are pinned both ways now."""
    assert _js_tuple("NETWORK_ROLES") == likely_roles.NETWORK_ROLES
    assert _js_tuple("SERVER_ROLES") == likely_roles.SERVER_ROLES


def _likely_gear():
    rules = yaml.safe_load(LIKELY.read_text())["likely"]
    return next(r for r in rules if r["id"] == "network-gear")["when"]["vendor_any"]


def test_likely_roles_names_mikrotik_by_its_registry_name():
    """Pen ruling 5: likely-roles' `MikroTik` never matched (the registry says Routerboard.com). Aruba stays as it is:
    its cards are registered as Hewlett Packard Enterprise, as HPE's server NICs are."""
    assert "Routerboard.com" in _likely_gear()
    rules, errors = likely_roles.load(LIKELY)
    assert not errors
    dev = device("192.0.2.48", ports=(), vendor="Routerboard.com")
    rule = next(r for r in rules if r.id == "network-gear")
    assert likely_roles.matches(dev, rule.when)


def test_likely_roles_gear_makers_are_on_the_role_rule():
    """The two lists in step (spec §3): each likely-roles network-gear maker is one a network-device role rule names, except
    Aruba (no registry entry of its own). Plain Cisco and Netgear are NEXT 315's rule's (server ports excluded)."""
    wants = [r.when["vendor_regex"] for r in load(CONFIG_RULES).roles if r.role == "network-device"]
    spelled = {"Juniper": "Juniper Networks", "Palo Alto": "Palo Alto Networks", "Ruckus": "Ruckus Wireless",
               "Ubiquiti": "Ubiquiti Inc", "Fortinet": "Fortinet, Inc.", "Extreme Networks": "Extreme Networks, Inc.",
               "Cisco": "Cisco Systems, Inc", "Netgear": "NETGEAR"}
    for name in _likely_gear():
        if name == "Aruba":
            continue
        assert any(re.search(w, spelled.get(name, name)) for w in wants), name


def _offers(vendor, ports, role):
    from scanengine import unclassified
    dev = device("192.0.2.49", ports=ports, vendor=vendor)
    dev["role"] = role
    return [s["role"] for s in unclassified.suggest(dev, load(CONFIG_RULES).roles)]


def test_unclassified_offers_network_device_only_where_its_rule_would_apply():
    """The Unclassified page offers a shipped rule only when pasting it would give the device that role: network-device
    needs both a listed maker and port 22 (review of ac688e48's suite: a maker-less device with 22 was offered it)."""
    assert "network-device" not in _offers("", (22,), "")                       # no maker: linux only
    assert _offers("", (22,), "")[:1] == ["linux"]
    assert "network-device" not in _offers("Cisco Meraki", (), "unknown")        # no 22: the rule would not apply
    assert "network-device" not in _offers("Cisco Meraki", (5060,), "unknown")
    assert "network-device" in _offers("Palo Alto Networks", (22, 445), "windows")   # a site may say otherwise
