"""NEXT 431 (428 out-of-diff, 2 Dec; C6: authority and scope reads of the host's own `ip` answers): Linux lets root name
an interface any word without whitespace, '/' or ':' -- `lladdr`, `inet`, `dev`, `src`, `via` included -- and the readers
that searched a line for a keyword took the interface's name for it:
  * scopeprop._gateway_mac: a gateway behind an interface named `lladdr` was proposed with the MAC "lladdr" (every
    ack path refuses a MAC that is not one, so that side failed closed: safety r0 NIT-2);
  * parsers.parse_ip_neigh_states (discover's neighbour cache): the same for every host behind such an interface,
    the fail-open one: every host whose MAC came from the kernel cache read the MAC "lladdr", merged into one
    device with no vendor, so no vendor-based fragile signature could mark them;
  * run.local_ips: an interface named `inet` gave {'inet'}, so the scanner's own address was not excluded.
Each now reads the line by field position (`ip -4 -o addr`: index, name, "inet", address; `ip -4 neigh`: address, "dev",
name, then "lladdr" and the address at fixed places). The route readers (regexes over `ip route get`) already read the
right fields for such names: pinned here. Text in, RFC 5737 addresses only; no `ip` is run."""
from types import SimpleNamespace

import pytest

from scanengine import parsers, run, scopeprop

MAC, OTHER = "00:00:5e:00:53:01", "00:00:5e:00:53:02"          # RFC 7042 documentation range
KEYWORDS = ["lladdr", "inet", "dev", "src", "via", "brd", "scope", "router", "REACHABLE"]


def addr(n, name, cidr="192.0.2.5/24"):
    return (f"{n}: {name}    inet {cidr} brd 192.0.2.255 scope global {name}\\       valid_lft forever "
            f"preferred_lft forever\n")


def neigh(ip, name, mac=MAC, state="REACHABLE", flags=""):
    return f"{ip} dev {name} lladdr {mac} {flags + ' ' if flags else ''}{state}\n"


def answer(text):
    return lambda argv, **kw: SimpleNamespace(returncode=0, stdout=text.encode())


# --- run.local_ips ---------------------------------------------------------------------------------

@pytest.mark.parametrize("name", KEYWORDS)
def test_local_ips_reads_the_address_whatever_the_interface_is_called(name):
    text = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n" + addr(2, name)
    assert run.local_ips(answer(text)) == {"192.0.2.5"}


def test_local_ips_takes_no_word_for_an_address():
    text = addr(2, "eth0", cidr="inet") + addr(3, "eth1", cidr="198.51.100.7/24")
    assert run.local_ips(answer(text)) == {"198.51.100.7"}


# --- the neighbour table: scopeprop._gateway_mac and parsers.parse_ip_neigh_states -----------------------

@pytest.mark.parametrize("name", KEYWORDS)
def test_the_gateway_mac_is_read_whatever_the_interface_is_called(name):
    assert scopeprop._gateway_mac(neigh("192.0.2.1", name), "192.0.2.1", name) == MAC
    assert scopeprop._gateway_mac(neigh("192.0.2.1", name, flags="router"), "192.0.2.1", name) == MAC


@pytest.mark.parametrize("name", KEYWORDS)
def test_the_neighbour_cache_reads_the_mac_whatever_the_interface_is_called(name):
    got = parsers.parse_ip_neigh_states(neigh("192.0.2.9", name) + neigh("192.0.2.10", name, OTHER, flags="router"),
                                        {"192.0.2.9", "192.0.2.10"})
    assert got == {"192.0.2.9": (MAC, "REACHABLE"), "192.0.2.10": (OTHER, "REACHABLE")}


def test_a_gateway_on_another_interface_named_like_a_keyword_is_not_this_one():
    text = neigh("192.0.2.1", "dev", OTHER) + neigh("192.0.2.1", "eth0")
    assert scopeprop._gateway_mac(text, "192.0.2.1", "eth0") == MAC
    assert scopeprop._gateway_mac(text, "192.0.2.1", "dev") == OTHER
    assert scopeprop._gateway_mac(neigh("192.0.2.1", "lladdr"), "192.0.2.1", "eth0") is None


@pytest.mark.parametrize("line", [
    "192.0.2.1 dev lladdr FAILED\n",                       # no address learned, on an interface named lladdr
    "192.0.2.1 dev lladdr INCOMPLETE\n",
    "192.0.2.1 dev eth0 FAILED lladdr " + MAC + " REACHABLE\n",   # lladdr not where the table prints it
    "192.0.2.1 eth0 lladdr " + MAC + " REACHABLE\n",       # no "dev" where it belongs
    "192.0.2.1 dev eth0 lladdr\n",
    "192.0.2.1 via eth0 lladdr " + MAC + " REACHABLE\n",   # six fields, "dev" not second (safety r0 MINOR-1)
    "192.0.2.1 dev eth0 lladdr REACHABLE\n",                # five fields: no address between (safety r0 NIT-1)
])
def test_a_line_without_an_address_at_its_place_gives_none(line):
    assert scopeprop._gateway_mac(line, "192.0.2.1", "eth0") is None
    assert scopeprop._gateway_mac(line, "192.0.2.1", "lladdr") is None
    assert parsers.parse_ip_neigh_states(line, {"192.0.2.1"}) == {}


def test_propose_records_the_gateways_own_mac_behind_an_interface_named_lladdr():
    p = scopeprop.propose(addr(2, "lladdr"), "192.0.2.77 via 192.0.2.1 dev lladdr src 192.0.2.5 uid 0\n    cache\n",
                          neigh("192.0.2.1", "lladdr"))
    (net,) = p.networks
    assert (net.iface, net.gateway_ip, net.gateway_mac) == ("lladdr", "192.0.2.1", MAC)


# --- the route readers already read the right fields: pinned -------------------------------------------

@pytest.mark.parametrize("name", KEYWORDS + ["192.0.2.9"])
def test_the_route_readers_read_the_route_whatever_the_interface_is_called(name):
    routed = f"192.0.2.77 via 192.0.2.1 dev {name} src 192.0.2.5 uid 0 \n    cache \n"
    direct = f"192.0.2.77 dev {name} src 192.0.2.5 uid 0 \n    cache \n"
    assert scopeprop._route_via(routed) == ("192.0.2.1", name)
    assert scopeprop._route_via(direct) == (None, name)
    assert (run.parse_route_src(routed), run.parse_route_dev(routed)) == ("192.0.2.5", name)
    assert (run.parse_route_src(direct), run.parse_route_dev(direct)) == ("192.0.2.5", name)
