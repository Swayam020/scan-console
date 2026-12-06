"""NEXT 495a (spec 2026-12-06-passive-listener-design.md §5.1, R3-n2): discover's sweep list moved into
`sweep_addresses`, and the link rule into `link_of`, so cli can build the listener's T and link from the same
one helper the sweep uses. This is the parity test: the new helper equals the old `_sweep_list` body it replaced
(copied verbatim below, as it stood at main 78a492bc), and `_sweep_list`/`_on_link_iface` still delegate to it.

Offline: a real Scope, plain target entries and `ip -4 -o addr show` text. RFC 5737 addresses only."""
import ipaddress
from types import SimpleNamespace

import pytest
from helpers import make_scope

from scanengine.parsers import parse_ip_addr
from scanengine.scope import ip_key, link_edges
from scanengine.stages import discover

LINK = ipaddress.IPv4Network("192.0.2.0/24")
ADDR = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
        "3: eth1    inet 198.51.100.7/25 brd 198.51.100.127 scope global eth1\\       valid_lft forever preferred_lft forever\n")


def target(*addresses):
    """One run target entry: discover only reads `.addresses` from each."""
    return SimpleNamespace(addresses=tuple(addresses))


def old_sweep(scope, target_range, local_ips, links, targets):
    """The pre-495 body of `_name_addresses` + `_sweep_list` (discover.py at 15b4e32d), verbatim in meaning."""
    edges = link_edges(links)
    named = tuple(sorted({a for t in targets for a in t.addresses if scope.allows(a) and a not in edges},
                         key=ip_key))
    hosts = (set(scope.hosts(target_range, exclude=local_ips, links=links)) if target_range else set())
    return sorted((hosts | set(named)) - link_edges(links), key=ip_key)


CASES = [
    # range on the link, one local address excluded, one link edge inside the range: swept once, never twice
    {"target_range": "192.0.2.0/28", "local_ips": {"192.0.2.3"}, "targets": ()},
    # a name that resolved to a link edge is no host; a name and the range name the same address once
    {"target_range": "192.0.2.0/28", "local_ips": set(),
     "targets": (target("192.0.2.0", "192.0.2.5", "192.0.2.9"),)},
    # a name-only run: no range to expand, not an empty range
    {"target_range": "", "local_ips": set(), "targets": (target("192.0.2.20", "198.51.100.9"),)},
    # no range and no names
    {"target_range": "", "local_ips": set(), "targets": ()},
    # a range wider than the link: its own edges stay out
    {"target_range": "198.51.100.0/24", "local_ips": {"198.51.100.7"},
     "targets": (target("198.51.100.255", "198.51.100.8"),)},
]


@pytest.mark.parametrize("case", CASES)
def test_sweep_addresses_matches_the_old_sweep_list_body(case):
    scope = make_scope(["192.0.2.0/24", "198.51.100.0/24"], deny=["192.0.2.7/32"])
    got = discover.sweep_addresses(scope, case["target_range"], case["local_ips"], (LINK,), case["targets"])
    want = old_sweep(scope, case["target_range"], case["local_ips"], (LINK,), case["targets"])
    assert got == want
    assert got == sorted(set(got), key=ip_key)


def test_sweep_addresses_never_sweeps_a_denied_name_address():
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.7/32"])
    got = discover.sweep_addresses(scope, "", set(), (LINK,), (target("192.0.2.7", "192.0.2.8"),))
    assert got == ["192.0.2.8"]


def test_the_stage_sweep_list_delegates_to_the_one_helper():
    scope = make_scope(["192.0.2.0/24"])
    ctx = SimpleNamespace(scope=scope, target_range="192.0.2.0/29", local_ips={"192.0.2.1"},
                          links=(LINK,), targets=(target("192.0.2.6"),))
    assert discover._sweep_list(ctx) == discover.sweep_addresses(
        scope, "192.0.2.0/29", {"192.0.2.1"}, (LINK,), ctx.targets)


# --- link_of: the scanner's entry, when the whole range sits on its subnet ------------------------------------

def test_link_of_returns_the_scanners_interface_and_subnet():
    assert discover.link_of(ADDR, "192.0.2.10", "192.0.2.0/24") == ("eth0", ipaddress.IPv4Network("192.0.2.0/24"))
    assert discover.link_of(ADDR, "198.51.100.7", "198.51.100.64/26") == (
        "eth1", ipaddress.IPv4Network("198.51.100.0/25"))


def test_link_of_is_none_when_the_range_does_not_sit_on_the_scanners_subnet():
    assert discover.link_of(ADDR, "192.0.2.10", "192.0.2.0/23") is None      # wider than the /24
    assert discover.link_of(ADDR, "192.0.2.10", "198.51.100.0/24") is None
    assert discover.link_of(ADDR, "192.0.2.10", "") is None                  # a name-only run
    assert discover.link_of(ADDR, "192.0.2.10", "192.0.2.5/28") is None      # host bits: no range to sit on
    assert discover.link_of(ADDR, None, "192.0.2.0/24") is None
    assert discover.link_of(ADDR, "192.0.2.99", "192.0.2.0/24") is None      # not on any listed interface


def test_on_link_iface_delegates_to_link_of():
    ctx = SimpleNamespace(read_addrs=lambda: ADDR, scanner_ip="192.0.2.10", target_range="192.0.2.0/24")
    assert discover._on_link_iface(ctx) == "eth0"
    assert discover._on_link_iface(SimpleNamespace(read_addrs=lambda: ADDR, scanner_ip="192.0.2.10",
                                                   target_range="192.0.2.0/23")) is None
    assert parse_ip_addr(ADDR)["192.0.2.10"] == ("eth0", ipaddress.IPv4Network("192.0.2.0/24"))


@pytest.mark.parametrize("target_range", ["", "not-a-range", "192.0.2.5/28"])
def test_on_link_iface_reads_no_addresses_for_a_range_that_does_not_parse(target_range):
    """r2 F12: the range is parsed before `ip -4 -o addr show` runs, so a name-only run never reads the host addresses
    and a raising read cannot escape the stage."""
    calls = []

    def read_addrs():
        calls.append(1)
        raise FileNotFoundError("ip")

    ctx = SimpleNamespace(read_addrs=read_addrs, scanner_ip="192.0.2.10", target_range=target_range)
    assert discover._on_link_iface(ctx) is None
    assert calls == []
