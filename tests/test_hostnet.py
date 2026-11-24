"""scanengine/hostnet.py: the `ip -4` answers on a host with no `ip` (macOS).

The converters are pure text -> text, so they are tested on any host; what they print has to be
read by the parsers the Linux output is read by, which is the whole point of printing it that way.
Synthetic addresses only (RFC 5737)."""
import ipaddress
import subprocess

import pytest

from scanengine import hostnet
from scanengine.parsers import parse_ip_addr, parse_ip_neigh
from scanengine.run import local_ips, parse_route_src, scanner_ip_for

IFCONFIG = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 00:00:5e:00:53:01
\tinet 192.0.2.83 netmask 0xffffff00 broadcast 192.0.2.255
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 198.51.100.7 --> 198.51.100.7 netmask 0xffffffff
"""

ARP = """\
? (192.0.2.1) at 0:0:5e:0:53:a on en0 ifscope [ethernet]
? (192.0.2.9) at 0:0:5e:0:53:c8 on en0 ifscope [ethernet]
? (192.0.2.40) at (incomplete) on en0 ifscope [ethernet]
? (192.0.2.83) at 0:0:5e:0:53:1 on en0 ifscope permanent [ethernet]
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
"""

ROUTE = """\
   route to: 192.0.2.5
destination: 192.0.2.0
       mask: 255.255.255.0
  interface: en0
      flags: <UP,DONE,CLONING>
"""


def test_ifconfig_becomes_the_lines_parse_ip_addr_reads():
    found = parse_ip_addr(hostnet.ifconfig_to_ip_addr(IFCONFIG))
    assert found == {"127.0.0.1": ("lo0", ipaddress.IPv4Network("127.0.0.0/8")),
                     "192.0.2.83": ("en0", ipaddress.IPv4Network("192.0.2.0/24")),
                     "198.51.100.7": ("utun0", ipaddress.IPv4Network("198.51.100.7/32"))}


def test_an_interface_with_no_ipv4_address_prints_no_line():
    assert "gif0" not in hostnet.ifconfig_to_ip_addr(IFCONFIG)
    assert hostnet.ifconfig_to_ip_addr("") == ""


def test_arp_becomes_the_lines_parse_ip_neigh_reads_with_padded_macs():
    wanted = {"192.0.2.1", "192.0.2.9", "192.0.2.40", "192.0.2.83", "192.0.2.255"}
    assert parse_ip_neigh(hostnet.arp_to_ip_neigh(ARP), wanted) == {
        "192.0.2.1": "00:00:5e:00:53:0a", "192.0.2.9": "00:00:5e:00:53:c8"}


def test_incomplete_and_broadcast_entries_dropped_permanent_kept_as_permanent():
    text = hostnet.arp_to_ip_neigh(ARP)
    assert [line.split()[0] for line in text.splitlines()] == ["192.0.2.1", "192.0.2.9", "192.0.2.83"]
    assert text.splitlines()[-1].endswith(" PERMANENT")
    assert "192.0.2.83" not in parse_ip_neigh(text, {"192.0.2.83"})   # discovery never reads it


def test_on_macos_the_route_shim_carries_the_gateway_and_asks_nothing_new(monkeypatch):
    monkeypatch.setitem(globals(), "ROUTE", ROUTE + "    gateway: 192.0.2.1\n")
    asked = planted(monkeypatch)
    out = hostnet.run(["ip", "-4", "route", "get", "203.0.113.1"], capture_output=True, text=True).stdout
    assert out == "203.0.113.1 via 192.0.2.1 dev en0 src 192.0.2.83\n"
    assert asked == [["route", "-n", "get", "203.0.113.1"], ["ifconfig"]]


def test_the_route_line_carries_the_named_interfaces_first_address():
    line = hostnet.route_src_line("192.0.2.5", "en0", IFCONFIG)
    assert parse_route_src(line) == "192.0.2.83"
    assert hostnet.route_src_line("192.0.2.5", "en9", IFCONFIG) == ""     # never guess an address


def test_a_route_gateway_is_printed_as_via_and_the_source_still_reads():
    route = ROUTE + "    gateway: 192.0.2.1\n"
    gw = hostnet.ROUTE_GATEWAY_RE.search(route).group(1)
    line = hostnet.route_src_line("203.0.113.1", "en0", IFCONFIG, gw)
    assert line == "203.0.113.1 via 192.0.2.1 dev en0 src 192.0.2.83\n"
    assert parse_route_src(line) == "192.0.2.83"
    assert hostnet.route_src_line("203.0.113.1", "en0", IFCONFIG) == "203.0.113.1 dev en0 src 192.0.2.83\n"
    assert hostnet.ROUTE_GATEWAY_RE.search(ROUTE) is None


def test_an_alias_on_the_targets_own_subnet_is_the_source_not_the_first_address():
    aliased = IFCONFIG.replace("\tinet 192.0.2.83 netmask 0xffffff00 broadcast 192.0.2.255\n",
                               "\tinet 192.0.2.83 netmask 0xffffff00 broadcast 192.0.2.255\n"
                               "\tinet 203.0.113.5 netmask 0xffffff00 broadcast 203.0.113.255\n")
    assert parse_route_src(hostnet.route_src_line("203.0.113.9", "en0", aliased)) == "203.0.113.5"
    assert parse_route_src(hostnet.route_src_line("198.51.100.9", "en0", aliased)) == "192.0.2.83"


def test_a_zero_netmask_is_a_prefix_of_nothing_not_a_dropped_line():
    text = "utun9: flags=8051<UP,POINTOPOINT,RUNNING> mtu 1380\n\tinet 198.51.100.7 netmask 0x0\n"
    assert parse_ip_addr(hostnet.ifconfig_to_ip_addr(text)) == {
        "198.51.100.7": ("utun9", ipaddress.IPv4Network("0.0.0.0/0"))}


def planted(monkeypatch, platform="darwin"):
    """This host as macOS with the three outputs above, and every argv it was asked recorded."""
    asked = []

    def fake(argv, **kw):
        asked.append(list(argv))
        out = {"ifconfig": IFCONFIG, "arp": ARP, "route": ROUTE}.get(argv[0], "")
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")
    monkeypatch.setattr(hostnet.sys, "platform", platform)
    monkeypatch.setattr(hostnet.subprocess, "run", fake)
    return asked


def test_on_macos_the_engines_own_calls_are_answered_without_ip(monkeypatch):
    asked = planted(monkeypatch)
    assert scanner_ip_for("192.0.2.5") == "192.0.2.83"
    assert local_ips() == {"192.0.2.83", "198.51.100.7"}             # loopback left out, as on Linux
    neigh = hostnet.run(["ip", "-4", "neigh"], capture_output=True, text=True).stdout
    assert parse_ip_neigh(neigh, {"192.0.2.1"}) == {"192.0.2.1": "00:00:5e:00:53:0a"}
    assert all(argv[0] != "ip" for argv in asked)
    assert ["route", "-n", "get", "192.0.2.5"] in asked


def test_on_macos_an_ip_argv_nobody_translated_is_refused(monkeypatch):
    # was "answers nothing"; since the S9 review hostnet refuses any argv but its own ip -4 reads
    asked = planted(monkeypatch)
    with pytest.raises(ValueError, match="hostnet"):
        hostnet.run(["ip", "-6", "rule"], capture_output=True, text=True)
    assert asked == []


def test_on_linux_the_argv_runs_as_it_was_given(monkeypatch):
    asked = planted(monkeypatch, platform="linux")
    hostnet.run(["ip", "-4", "neigh"], capture_output=True, text=True)
    assert asked == [["ip", "-4", "neigh"]]


def test_a_tool_that_is_not_ip_is_never_run(monkeypatch):
    # was "passed through unchanged": hostnet is not a door around the guard (S9 review)
    asked = planted(monkeypatch)
    with pytest.raises(ValueError, match="hostnet"):
        hostnet.run(["getcap", "/usr/bin/nmap"], capture_output=True, text=True)
    assert asked == []


# --- review of the S9 check (23 Nov): hostnet.run is an allowed process module, so it runs only the
# engine's own read-only `ip -4` questions; any other argv (a scan tool, `ip addr add`) is refused

from scanengine import hostnet as _hostnet                            # noqa: E402


@pytest.mark.parametrize("argv", [
    ["nmap", "-sn", "192.0.2.0/24"], ["ip", "addr", "add", "192.0.2.9/24", "dev", "eth0"],
    ["ip", "-4", "route", "add", "default", "via", "192.0.2.1"],
    ["ip", "-4", "route", "get", "192.0.2.9; reboot"], ["ip", "-4", "route", "get", "example.com"],
    ["ip", "-4", "neigh", "flush", "all"], [], ["sh", "-c", "ip -4 neigh"]])
def test_hostnet_run_refuses_anything_but_its_own_ip_reads(argv, monkeypatch):
    monkeypatch.setattr(_hostnet.subprocess, "run", lambda *a, **k: pytest.fail("ran " + repr(a)))
    with pytest.raises(ValueError, match="hostnet"):
        _hostnet.run(argv, capture_output=True, text=True)


@pytest.mark.parametrize("argv", [
    ["ip", "-4", "neigh"], ["ip", "-4", "-o", "addr", "show"], ["ip", "-4", "-o", "addr"],
    ["ip", "-4", "route", "get", "192.0.2.9"]])
def test_hostnet_run_runs_the_engine_s_ip_reads(argv, monkeypatch):
    seen = []
    monkeypatch.setattr(_hostnet.sys, "platform", "linux")
    monkeypatch.setattr(_hostnet.subprocess, "run", lambda a, **k: seen.append(a))
    _hostnet.run(argv, capture_output=True, text=True)
    assert seen == [argv]
