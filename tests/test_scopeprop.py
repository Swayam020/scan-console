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
    assert p.networks == (Network("192.0.2.0/24", "eth0", "192.0.2.10", None, None, 253),)
    assert p.excluded == ()


def test_default_route_on_another_interface():
    route = "203.0.113.1 via 198.51.100.1 dev wg0 src 198.51.100.7 uid 0\n"
    p = propose(addr("eth0", "192.0.2.10/24"), route, NEIGH)
    (net,) = p.networks
    assert net.gateway_ip is None and net.gateway_mac is None
    assert p.notes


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
    (net,) = propose(addr("eth0", "192.0.2.10/24"), ROUTE, "192.0.2.1 dev eth0  FAILED\n").networks
    assert net.gateway_mac is None


@pytest.mark.parametrize("iface", ["tailscale0", "utun3", "docker0", "bridge100", "vmnet8"])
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
    assert p.networks == () and len(p.excluded) == 3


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
    assert len(p.notes) == 1 and "192.0.0.0/16" in p.notes[0] and "/24" in p.notes[0]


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
