"""Scope proposal from this host's `ip -4` texts (Z0.1). Pure: texts in, Proposal out."""
import subprocess

import pytest

from scanengine import hostnet, scopeprop
from scanengine.scopeprop import Network, propose, scope_token

ROUTE = "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0\n    cache\n"
NEIGH = "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"


def addr(iface, cidr, idx=2):
    return f"{idx}: {iface}    inet {cidr} brd 192.0.2.255 scope global {iface}\\       valid_lft forever\n"


def test_private_subnet_proposed():
    p = propose(addr("eth0", "192.0.2.10/24"), "", "")
    assert p.networks == (Network("192.0.2.0/24", "eth0", "192.0.2.10", None, None, 253, "no-default-route"),)
    assert p.excluded == ()


def test_default_route_on_another_interface():
    route = "203.0.113.1 via 198.51.100.1 dev wg0 src 198.51.100.7 uid 0\n"
    p = propose(addr("eth0", "192.0.2.10/24"), route, NEIGH)
    (net,) = p.networks
    assert net.gateway_ip is None and net.gateway_mac is None
    assert len(p.notes) == 1 and "wg0" in p.notes[0]


def test_gateway_via_outside_the_network_is_not_used():
    route = "203.0.113.1 via 198.51.100.1 dev eth0 src 192.0.2.10\n"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), route, NEIGH).networks
    assert net.gateway_ip is None


def test_token_changes_with_the_gateway():
    base = dict(cidr="192.0.2.0/24", iface="eth0", scanner_ip="192.0.2.10", gateway_ip="192.0.2.1", address_count=253)
    a = Network(gateway_mac="00:00:5e:00:53:01", **base)
    b = Network(gateway_mac="00:00:5e:00:53:02", **base)
    assert scope_token(a) != scope_token(b)
    assert scope_token(a) == scope_token(a) and len(scope_token(a)) == 8
    int(scope_token(a), 16)


def test_gateway_and_mac_read():
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE, NEIGH).networks
    assert net.gateway_ip == "192.0.2.1"
    assert net.gateway_mac == "00:00:5e:00:53:01"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), "", NEIGH).networks
    assert (net.gateway_ip, net.gateway_mac) == (None, None)
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE, "").networks
    assert net.gateway_ip == "192.0.2.1" and net.gateway_mac is None
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE,
                     "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 FAILED\n").networks
    assert net.gateway_mac is None


@pytest.mark.parametrize("iface", ["tailscale0", "utun3", "docker0", "bridge100", "vmnet8", "lxdbr0", "incusbr0",
                                   "mpqemubr0", "cilium_host", "weave", "kube-bridge", "vxlan.calico",
                                   "nerdctl0", "vnet0", "ham0", "wt0", "proton0"])
def test_vpn_container_and_vm_interfaces_excluded(iface):
    p = propose(addr(iface, "192.0.2.10/24"), "", "")
    assert p.networks == ()
    assert [r for _, r in p.excluded] == ["vpn, container or virtual-machine interface"]


@pytest.mark.parametrize("cidr", ["192.0.2.10/32", "192.0.2.10/31"])
def test_tiny_prefix_excluded(cidr):
    p = propose(addr("eth0", cidr), "", "")
    assert p.networks == () and [r for _, r in p.excluded] == ["single address"]


def test_link_local_and_loopback_excluded():
    text = addr("eth1", "169.254.3.4/16") + addr("eth2", "127.0.0.1/8") + addr("lo", "127.0.0.2/8")
    p = propose(text, "", "")
    assert p.networks == ()
    assert dict(p.excluded) == {"eth1 169.254.3.4/16": scopeprop.R_LOCAL, "eth2 127.0.0.1/8": scopeprop.R_LOCAL,
                                "lo 127.0.0.2/8": scopeprop.R_LOCAL}


def test_public_address_excluded(monkeypatch):
    real = scopeprop._is_private
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: False if str(n) == "203.0.113.0/24" else real(n))
    p = propose(addr("eth0", "203.0.113.5/24"), "", "")
    assert p.networks == ()
    assert [r for _, r in p.excluded] == ["public address: external scans use their own path"]


def test_huge_subnet_narrowed(monkeypatch):
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: True)
    p = propose(addr("eth0", "192.0.2.77/16"), "", "")
    (net,) = p.networks
    assert net.cidr == "192.0.2.0/24" and net.address_count == 253
    (note,) = [n for n in p.notes if "narrowed" in n]
    assert "192.0.0.0/16" in note and "/24" in note


def test_slash22_kept_and_slash21_narrowed(monkeypatch):
    monkeypatch.setattr(scopeprop, "_is_private", lambda n: True)
    (n22,) = propose(addr("eth0", "192.0.2.77/22"), "", "").networks
    assert n22.cidr == "192.0.0.0/22" and n22.address_count == 1021
    p = propose(addr("eth0", "192.0.2.77/21"), "", "")
    assert p.networks[0].cidr == "192.0.2.0/24" and p.notes


def test_two_addresses_same_subnet_once():
    text = addr("eth0", "192.0.2.10/24") + addr("eth0", "192.0.2.11/24", 3)
    assert len(propose(text, "", "").networks) == 1


def test_empty_input():
    p = propose("", "", "")
    assert p.networks == () and p.excluded == () and p.notes == ()


def test_read_host_runs_only_allowed_argvs():
    calls = []

    def fake(argv, **kw):
        calls.append(tuple(argv))
        assert hostnet._allowed(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=f"out{len(calls)}", stderr="")

    assert scopeprop.read_host(run=fake) == ("out1", "out2", "out3")
    assert calls == [("ip", "-4", "-o", "addr", "show"), ("ip", "-4", "route", "get", scopeprop.ROUTE_PROBE),
                     ("ip", "-4", "neigh")]


def test_read_host_survives_a_missing_ip():
    def boom(argv, **kw):
        raise OSError("no ip")
    assert scopeprop.read_host(run=boom) == ("", "", "")


def test_gateway_kept_for_a_narrowed_network():
    # a gateway inside the /16 but outside the narrowed /24 cannot be a documentation address:
    # 192.0.0.1 is IANA special-purpose (RFC 6890), never an office address
    route = "203.0.113.1 via 192.0.0.1 dev eth0 src 192.0.2.77\n"
    neigh = "192.0.0.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
    (net,) = propose_private(addr("eth0", "192.0.2.77/16"), route, neigh).networks
    assert net.cidr == "192.0.2.0/24"
    assert (net.gateway_ip, net.gateway_mac) == ("192.0.0.1", "00:00:5e:00:53:01")


def propose_private(*texts):
    mp = pytest.MonkeyPatch()
    mp.setattr(scopeprop, "_is_private", lambda n: True)
    try:
        return propose(*texts)
    finally:
        mp.undo()


def test_no_default_route_note():
    p = propose(addr("eth0", "192.0.2.10/24"), "", "")
    (note,) = p.notes
    assert note.startswith("no default route: no gateway recorded for 192.0.2.0/24")
    assert "a move is detected by the address range only" in note


def test_gateway_off_the_subnet_note():
    route = "203.0.113.1 via 198.51.100.1 dev eth0 src 192.0.2.10\n"
    (note,) = propose(addr("eth0", "192.0.2.10/24"), route, "").notes
    assert "198.51.100.1 is not on 192.0.2.0/24" in note
    assert "a move is detected by the address range only" in note


def test_gateway_off_this_interface_note_says_the_cost():
    route = "203.0.113.1 via 198.51.100.1 dev wlan0 src 198.51.100.10\n"
    (note,) = propose(addr("eth0", "192.0.2.10/24"), route, "").notes
    assert "does not lead through eth0" in note and "address range only" in note


def test_gateway_mac_read_from_its_own_interface_only():
    route = "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10\n"
    neigh = "192.0.2.1 dev wlan0 lladdr 00:00:5e:00:53:99 REACHABLE\n"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), route, neigh).networks
    assert net.gateway_ip == "192.0.2.1" and net.gateway_mac is None
    neigh += "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 STALE\n"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), route, neigh).networks
    assert net.gateway_mac == "00:00:5e:00:53:01"


def test_two_addresses_in_one_huge_subnet_give_one_note():
    text = addr("eth0", "192.0.2.10/16") + addr("eth0", "192.0.2.11/16", 3)
    p = propose_private(text, "", "")
    assert len(p.networks) == 1 and sum("narrowed" in n for n in p.notes) == 1


def test_two_interfaces_both_proposed():
    text = addr("eth0", "192.0.2.10/24") + addr("wlan0", "198.51.100.10/24", 3)
    assert [n.iface for n in propose(text, "", "").networks] == ["eth0", "wlan0"]


@pytest.mark.parametrize("iface", ["en0", "eth0", "enp3s0", "wlan0", "wlp2s0", "br0", "vmbr0", "bond0"])
def test_ordinary_interfaces_are_proposed(iface):
    assert len(propose(addr(iface, "192.0.2.10/24"), "", "").networks) == 1


def test_macos_samples_through_hostnet_shims():
    ifconfig = (
        "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tinet 192.0.2.83 netmask 0xffffff00 broadcast 192.0.2.255\n"
        "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        "\tinet 198.51.100.7 --> 198.51.100.7 netmask 0xffffffff\n"
        "bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tinet 203.0.113.1 netmask 0xffffff00 broadcast 203.0.113.255\n")
    route = "   route to: 203.0.113.1\n  interface: en0\n    gateway: 192.0.2.1\n"
    arp = "? (192.0.2.1) at 0:0:5e:0:53:a on en0 ifscope [ethernet]\n"
    gw = hostnet.ROUTE_GATEWAY_RE.search(route).group(1)
    p = propose(hostnet.ifconfig_to_ip_addr(ifconfig),
                hostnet.route_src_line("203.0.113.1", "en0", ifconfig, gw),
                hostnet.arp_to_ip_neigh(arp))
    (net,) = p.networks
    assert (net.iface, net.gateway_ip, net.gateway_mac) == ("en0", "192.0.2.1", "00:00:5e:00:53:0a")
    assert sorted(l.split()[0] for l, _ in p.excluded) == ["bridge100", "lo0", "utun3"]


def test_permanent_gateway_entry_gives_the_mac():
    neigh = "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 PERMANENT\n"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE, neigh).networks
    assert net.gateway_mac == "00:00:5e:00:53:01"


def test_permanent_entry_for_another_address_changes_nothing():
    base = propose(addr("eth0", "192.0.2.10/24"), ROUTE, NEIGH)
    other = NEIGH + "192.0.2.9 dev eth0 lladdr 00:00:5e:00:53:09 PERMANENT\n"
    assert propose(addr("eth0", "192.0.2.10/24"), ROUTE, other) == base


def test_full_tunnel_vpn_route_with_no_via_is_named_not_called_missing():
    route = "203.0.113.1 dev wg0 table 51820 src 198.51.100.9 uid 0\n"
    (note,) = propose(addr("eth0", "192.0.2.10/24"), route, "").notes
    assert "on wg0) does not lead through eth0" in note and "no default route" not in note


def test_a_route_on_this_interface_with_no_gateway_says_so():
    route = "203.0.113.1 dev eth0 src 192.0.2.10 uid 0\n"
    (note,) = propose(addr("eth0", "192.0.2.10/24"), route, "").notes
    assert note.startswith("the default route on eth0 names no gateway")


def test_a_known_gateway_with_no_mac_yet_gets_the_retry_note():
    route = "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10\n"
    (note,) = propose(addr("eth0", "192.0.2.10/24"), route, "").notes
    assert note == "the gateway 192.0.2.1 is not in the neighbour table yet: retry in a moment"


def test_macos_host_read_end_to_end_binds_the_gateway_mac(monkeypatch):
    import test_hostnet as th
    monkeypatch.setattr(th, "ROUTE", th.ROUTE + "    gateway: 192.0.2.1\n")
    th.planted(monkeypatch)
    net = next(n for n in propose(*scopeprop.read_host()).networks if n.iface == "en0")
    assert (net.gateway_ip, net.gateway_mac) == ("192.0.2.1", "00:00:5e:00:53:0a")


def test_macos_static_arp_gateway_is_read(monkeypatch):
    import test_hostnet as th
    monkeypatch.setattr(th, "ROUTE", th.ROUTE + "    gateway: 192.0.2.1\n")
    monkeypatch.setattr(th, "ARP", "? (192.0.2.1) at 0:0:5e:0:53:a on en0 permanent [ethernet]\n")
    th.planted(monkeypatch)
    net = next(n for n in propose(*scopeprop.read_host()).networks if n.iface == "en0")
    assert net.gateway_mac == "00:00:5e:00:53:0a"


def test_gateway_mac_is_lowercased_at_the_source():
    route = "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10\n"
    neigh = "192.0.2.1 dev eth0 lladdr 00:00:5E:00:53:01 REACHABLE\n"
    (net,) = propose(addr("eth0", "192.0.2.10/24"), route, neigh).networks
    assert net.gateway_mac == "00:00:5e:00:53:01"


def test_wired_and_wifi_on_one_network_keep_the_routed_interface_and_its_gateway():
    """Laptop real-host test 24 Nov (D): a docked laptop lists the wired address first while the
    default route goes through Wi-Fi; the proposal keeps the routed interface, so the gateway binds."""
    text = addr("eth0", "192.0.2.20/24") + addr("wlan0", "192.0.2.30/24", 3)
    route = "203.0.113.1 via 192.0.2.1 dev wlan0 src 192.0.2.30\n"
    neigh = "192.0.2.1 dev wlan0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
    (net,) = propose(text, route, neigh).networks
    assert (net.iface, net.scanner_ip, net.gateway_mac) == ("wlan0", "192.0.2.30", "00:00:5e:00:53:01")


def test_the_kernels_source_address_is_the_scanner_ip():
    """(A) a secondary address listed first does not become scanner_ip."""
    text = addr("eth0", "192.0.2.40/24") + addr("eth0", "192.0.2.10/24", 3)
    route = "203.0.113.1 via 192.0.2.1 dev eth0 src 192.0.2.10\n"
    (net,) = propose(text, route, "").networks
    assert net.scanner_ip == "192.0.2.10"


# -- ONECLICK-4 (a): shared virtual-router MACs (R8 Tier A only) ------------------------------------

SHARED = ["00:00:5e:00:01:01",     # VRRP IPv4 VRID 1, and CARP vhid 1 (the same block)
          "00:00:5e:00:01:ff",
          "00:00:5e:00:02:0a",     # VRRP IPv6
          "00:00:0c:07:ac:01",     # HSRP v1 group 1
          "00:00:0c:9f:f0:01",     # HSRP v2, first and last of the block
          "00:00:0c:9f:ff:ff",
          "00:07:b4:00:01:01",     # GLBP group 1 forwarder 1 (the documented AVF example)
          "00:07:b4:03:ff:02",
          "00:00:5E:00:01:02"]     # capitals: lowercased at the source, still matched
KEPT = ["00:00:5e:00:53:01",       # the documentation block every other test uses
        "00:00:5e:00:03:01",       # the IANA OUI, but not a VRRP sub-block
        "00:00:0c:07:ad:01",       # one past HSRP v1
        "00:00:0c:9f:ef:01",       # just below HSRP v2
        "00:07:b4:10:01:01",       # past GLBP's prefix
        "00:00:0c:12:34:56",       # Cisco hardware
        "00:09:0f:09:c8:e4",       # Tier B (FortiGate HA): not matched, by ruling
        "02:00:00:00:00:01"]       # Tier C (locally administered): not matched, by ruling


@pytest.mark.parametrize("mac", SHARED)
def test_shared_router_mac_records_no_gateway(mac):
    p = propose(addr("eth0", "192.0.2.10/24"), ROUTE, f"192.0.2.1 dev eth0 lladdr {mac} REACHABLE\n")
    (net,) = p.networks
    assert (net.gateway_ip, net.gateway_mac, net.no_gateway_reason) == (None, None, "shared-router-mac")
    assert p.notes == ("the gateway 192.0.2.1 answers with a shared router address (VRRP/HSRP/GLBP): "
                       "no gateway recorded for 192.0.2.0/24 (a move is detected by the address range only)",)


@pytest.mark.parametrize("mac", KEPT)
def test_near_miss_mac_is_kept(mac):
    p = propose(addr("eth0", "192.0.2.10/24"), ROUTE, f"192.0.2.1 dev eth0 lladdr {mac} REACHABLE\n")
    (net,) = p.networks
    assert (net.gateway_ip, net.gateway_mac, net.no_gateway_reason) == ("192.0.2.1", mac, None)
    assert p.notes == ()


@pytest.mark.parametrize("route, reason", [
    ("", "no-default-route"),
    ("203.0.113.1 via 198.51.100.1 dev wg0 src 198.51.100.7 uid 0\n", "route-on-other-interface"),
    ("203.0.113.1 dev eth0 src 192.0.2.10 uid 0\n", "route-without-gateway"),
    ("203.0.113.1 via 198.51.100.1 dev eth0 src 192.0.2.10\n", "gateway-off-subnet"),
    (ROUTE, None),                                     # a gateway with its MAC: no reason
])
def test_no_gateway_reason(route, reason):
    """ONECLICK-4 (c): why no gateway is recorded, one reason per route shape."""
    (net,) = propose(addr("eth0", "192.0.2.10/24"), route, NEIGH).networks
    assert net.no_gateway_reason == reason
    assert reason in scopeprop.NO_GATEWAY_REASONS or (reason is None and net.gateway_mac)


def test_half_read_gateway_has_no_reason():
    """A gateway known by address and not yet in the neighbour table is a retry, not a no-gateway."""
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE, "").networks
    assert net.gateway_ip == "192.0.2.1" and net.no_gateway_reason is None
