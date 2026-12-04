"""A Windows host whose only reachable service is OpenSSH for Windows reads "windows", not "linux" (UI polish finding #3,
pen 28 Nov). The role rules (config/rules.yml, first match wins) had `windows` on 445/3389 only and `linux` on 22, so a
Windows host with 445 and 3389 closed or filtered fell through to "Linux server". nmap's -sV names that SSH
`product="OpenSSH" version="for_Windows_<n>"`, and the parser joins product, version and extrainfo into the port's product
string, so a `product_regex` rule just before `linux` sees it. Synthetic addresses (RFC 5737) and banners only."""
from pathlib import Path

from scanengine.parsers import parse_nmap
from scanengine.rules import assign_roles, load, load_layers
from test_rules import CONFIG_RULES, device, rules_file


def _role(**kw):
    dev = device("192.0.2.30", **kw)
    assign_roles([dev], load(CONFIG_RULES).roles)
    return dev["role"]


def test_openssh_for_windows_alone_is_a_windows_host():
    assert _role(ports=(22,), product="OpenSSH for_Windows_9.5") == "windows"
    assert _role(ports=(22,), product="OpenSSH for_Windows_8.1 protocol 2.0") == "windows"


def test_plain_openssh_alone_stays_linux():
    assert _role(ports=(22,), product="OpenSSH 9.6p1 Ubuntu 3ubuntu13.5") == "linux"
    assert _role(ports=(22,), product="") == "linux"                      # no version probe: port 22 alone, as before


def test_445_with_plain_openssh_is_windows_through_the_earlier_rule():
    rs = load(CONFIG_RULES).roles
    dev = device("192.0.2.31", ports=(22, 445), product="OpenSSH 9.6p1 Ubuntu 3ubuntu13.5")
    assign_roles([dev], rs)
    assert dev["role"] == "windows"
    by_ports = next(i for i, r in enumerate(rs) if r.role == "windows" and r.when == {"ports_any": [445, 3389]})
    assert rs[by_ports + 1].role == "windows" and "product_regex" in rs[by_ports + 1].when     # OpenSSH for Windows
    assert rs[by_ports + 2].role == "network-device"                  # NEXT 308: network gear's SSH
    assert rs[by_ports + 3].role == "network-device"                  # NEXT 315: Cisco Systems / Netgear, no server port
    # NEXT 494 r1: Hyper-V is after the network-device rules, so a network-maker + SSH box keeps its tier role
    assert rs[by_ports + 4].role == "windows" and rs[by_ports + 4].when["ports_all"] == [135, 2179]
    assert rs[by_ports + 5].role == "linux" and rs[by_ports + 5].when == {"ports_any": [22]}


def test_a_site_role_still_wins_over_the_new_rule(tmp_path):
    site = rules_file(tmp_path, "site.yml", "roles:\n  - role: jump-server\n    when: {ports_any: [22]}\n")
    dev = device("192.0.2.32", ports=(22,), product="OpenSSH for_Windows_9.5")
    assign_roles([dev], load_layers(CONFIG_RULES, site).roles)
    assert dev["role"] == "jump-server"


def test_the_parsed_nmap_service_carries_for_windows_in_the_product(tmp_path):
    xml = tmp_path / "versions.xml"
    xml.write_text('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.33" addrtype="ipv4"/>'
                   '<ports><port protocol="tcp" portid="22"><state state="open"/>'
                   '<service name="ssh" product="OpenSSH" version="for_Windows_9.5" extrainfo="protocol 2.0" ostype="Windows">'
                   '<cpe>cpe:/a:openbsd:openssh:for_windows_9.5</cpe></service></port></ports></host></nmaprun>')
    port = parse_nmap(xml)["192.0.2.33"]["ports"][0]
    assert port["product"] == "OpenSSH for_Windows_9.5 protocol 2.0"
    assert _role(ports=(22,), product=port["product"]) == "windows"
