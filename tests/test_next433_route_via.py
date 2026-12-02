"""NEXT 433 (431 safety r0 out-of-diff O1-O3, 2 Dec; C6: the authority leak check and the scanner's own addresses).

O1, the fail-open: `ip -4 route get` prints an IPv4 route whose next hop is IPv6 as `via inet6 fe80::1 dev eth0`.
The readers took `via` only before a dotted quad (scopeprop._VIA_RE), so such a route read as on the link itself:
authority._leaks passed a scope.allow whose ends are routed through that gateway (the same route through an IPv4
gateway is refused). The route is now read by field position (parsers.parse_route_get) and ANY via, whatever its
family or form, is a via: the leak check refuses it. propose reads such a default route as a gateway off the subnet
(no gateway recorded, as for any gateway it cannot bind). The macOS answer prints a gateway that is not on the link
(not a dotted quad, not link#N, not a MAC) as a via too.
O2: a neighbour entry ending ` proto X` (a learned entry) has its state before that pair, not last.
O3: a host whose `ip` cannot be run (OSError) used to raise out of run.local_ips into the CLI and the console; the
scanner's own addresses are now NOT READ, which refuses the run (an empty set would scan this machine itself).
Text in, RFC 5737 addresses and RFC 7042 MACs only; no `ip` is run."""
from types import SimpleNamespace

import pytest

from scanengine import authority, hostnet, parsers, run, scopeprop
from test_run_free_mode import acked  # noqa: F401  (the fixture)

MAC = "00:00:5e:00:53:01"
ADDR = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 192.0.2.5/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n")
NEIGH = f"192.0.2.1 dev eth0 lladdr {MAC} REACHABLE\n"
VIAS = {"inet6": "via inet6 fe80::1", "inet6-global": "via inet6 2001:db8::1", "inet": "via inet 192.0.2.1",
        "quad": "via 192.0.2.1", "odd": "via fe80::1"}


def network():
    p = scopeprop.propose(ADDR, "192.0.2.77 via 192.0.2.1 dev eth0 src 192.0.2.5 uid 0\n    cache\n", NEIGH)
    (net,) = p.networks
    return net


def ends_routed(via: str):
    return lambda ip: f"{ip} {via} dev eth0 src 192.0.2.5 uid 0 \n    cache \n"


# --- O1: any via is a via ---------------------------------------------------------------------------

@pytest.mark.parametrize("via", VIAS.values(), ids=VIAS.keys())
def test_the_leak_check_refuses_a_range_routed_through_any_gateway(via):
    import ipaddress
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR, ends_routed(via))
    assert len(why) == 1 and "routed through the gateway" in why[0]


def test_the_leak_check_still_passes_a_range_on_the_link_itself():
    import ipaddress
    assert authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR,
                            lambda ip: f"{ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n") == []


@pytest.mark.parametrize("via", VIAS.values(), ids=VIAS.keys())
def test_the_route_reader_reads_every_form_of_via(via):
    got = parsers.parse_route_get(f"192.0.2.77 {via} dev eth0 src 192.0.2.5 uid 0 \n    cache \n")
    assert got.via is not None and got.dev == "eth0" and got.src == "192.0.2.5"
    assert scopeprop._route_via(f"192.0.2.77 {via} dev eth0 src 192.0.2.5 uid 0\n")[0] is not None


@pytest.mark.parametrize("name", ["via", "inet6", "dev", "src", "lladdr", "192.0.2.9", "cache"])
def test_a_link_named_like_a_word_is_still_on_the_link(name):
    got = parsers.parse_route_get(f"192.0.2.77 dev {name} src 192.0.2.5 uid 0 \n    cache \n")
    assert (got.via, got.dev, got.src) == (None, name, "192.0.2.5")
    got = parsers.parse_route_get(f"192.0.2.77 via inet6 fe80::1 dev {name} src 192.0.2.5 uid 0 \n")
    assert (got.via, got.dev) == ("fe80::1", name)


@pytest.mark.parametrize("text", [
    "",                                                            # nothing asked / nothing answered
    "192.0.2.77\n",
    "192.0.2.77 frobnicate 3 dev eth0 src 192.0.2.5\n",           # a word this reader does not know before dev
    "192.0.2.77 dev\n",
])
def test_a_route_this_reader_cannot_place_has_no_interface(text):
    got = parsers.parse_route_get(text)
    assert got is None or got.dev is None


def test_a_via_after_a_word_this_reader_does_not_know_is_still_a_via():
    got = parsers.parse_route_get("192.0.2.77 dev eth0 frobnicate via 192.0.2.1 src 192.0.2.5\n")
    assert got.via is not None
    got = parsers.parse_route_get("192.0.2.77 dev eth0 src 192.0.2.5 uid 0 \n    nexthop via inet6 fe80::1\n")
    assert got.via is not None


def test_typed_routes_read_past_their_type():
    got = parsers.parse_route_get("local 192.0.2.5 dev lo table local src 192.0.2.5 uid 0 \n    cache <local> \n")
    assert (got.kind, got.dst, got.via, got.dev, got.src) == ("local", "192.0.2.5", None, "lo", "192.0.2.5")
    got = parsers.parse_route_get("broadcast 192.0.2.255 dev eth0 table local src 192.0.2.5 uid 0 \n")
    assert (got.kind, got.dev) == ("broadcast", "eth0")


def test_the_scanner_route_reads_by_position():
    text = "192.0.2.77 via inet6 fe80::1 dev eth0 src 192.0.2.5 uid 0 \n    cache \n"
    assert (run.parse_route_src(text), run.parse_route_dev(text)) == ("192.0.2.5", "eth0")
    assert run.parse_route_src("192.0.2.77 dev eth0 src bogus uid 0\n") is None


def test_propose_records_no_gateway_for_a_default_route_through_an_ipv6_next_hop():
    p = scopeprop.propose(ADDR, "192.0.2.77 via inet6 fe80::1 dev eth0 src 192.0.2.5 uid 0\n    cache\n", NEIGH)
    (net,) = p.networks
    assert (net.gateway_ip, net.gateway_mac) == (None, None) and net.no_gateway_reason == scopeprop.NG_OFF_SUBNET


def test_propose_survives_a_via_that_is_no_address():
    p = scopeprop.propose(ADDR, "192.0.2.77 via \\xff dev eth0 src 192.0.2.5 uid 0\n", NEIGH)
    (net,) = p.networks
    assert net.gateway_ip is None and net.no_gateway_reason == scopeprop.NG_OFF_SUBNET


@pytest.mark.parametrize("gw,via", [("fe80::1%en0", "fe80::1%en0"), ("2001:db8::1", "2001:db8::1"),
                                    ("192.0.2.1", "192.0.2.1"), ("link#4", None), (MAC, None)])
def test_the_macos_answer_prints_a_gateway_off_the_link_as_a_via(gw, via):
    route = "   route to: 203.0.113.1\ndestination: default\n  interface: en0\n    gateway: " + gw + "\n"
    got = hostnet.route_gateway(route)
    assert got == via


# --- O2: a learned neighbour entry -----------------------------------------------------------------

def test_a_neighbour_entry_ending_in_proto_reads_its_state():
    line = f"192.0.2.1 dev eth0 lladdr {MAC} REACHABLE proto zebra\n"
    assert parsers.neigh_entry(line) == ("192.0.2.1", "eth0", MAC, "REACHABLE")
    assert scopeprop._gateway_mac(line, "192.0.2.1", "eth0") == MAC
    assert parsers.parse_ip_neigh_states(line, {"192.0.2.1"}) == {"192.0.2.1": (MAC, "REACHABLE")}
    assert parsers.neigh_entry("192.0.2.1 dev proto lladdr " + MAC + " STALE\n")[1:] == ("proto", MAC, "STALE")


# --- O3: this machine's own addresses not read --------------------------------------------------------

def test_local_ips_that_cannot_be_read_refuse_instead_of_raising_or_reading_empty():
    def no_ip(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "ip")
    with pytest.raises(run.OwnAddressesUnread) as exc:
        run.local_ips(no_ip)
    assert isinstance(exc.value, ValueError) and "own addresses" in str(exc.value)


# --- 431 critical r1 NIT-1: "dev" second, not anywhere -----------------------------------------------

def test_a_line_with_dev_out_of_its_place_reads_no_entry():
    line = f"192.0.2.1 via dev lladdr {MAC} REACHABLE\n"
    assert parsers.neigh_entry(line) is None
    assert parsers.parse_ip_neigh_states(line, {"192.0.2.1"}) == {}


def _unread():
    raise run.OwnAddressesUnread("this machine's own addresses could not be read (No such file or directory): "
                                 "nothing is scanned, so the scan cannot reach this machine itself")


def test_the_console_refuses_a_scan_and_its_preview_when_its_own_addresses_are_not_read(tmp_path, monkeypatch):
    from test_web_scans import SITE, build, post
    app, launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.local_ips", _unread)
    body = client.get(f"/scans/new?site={SITE}").text
    assert "own addresses could not be read" in body and "in-scope target" not in body
    resp = post(client, app)
    assert resp.status_code == 400 and "own addresses could not be read" in resp.text
    assert launcher.argvs == []


def test_the_cli_refuses_a_run_when_its_own_addresses_are_not_read(acked, monkeypatch, capsys):
    from scanengine import cli
    from test_authorisation import texts
    from test_cli import stub_pipeline
    from test_run_free_mode import A, free_args, no_run, on_host, tmp_path_of
    monkeypatch.setattr(cli, "local_ips", _unread)
    on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "own addresses could not be read" in capsys.readouterr().err
    assert seen == {} and no_run(tmp_path_of(acked))
