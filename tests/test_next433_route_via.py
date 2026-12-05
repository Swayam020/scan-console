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
import json
from types import SimpleNamespace

import pytest

from scanengine import authority, hostnet, parsers, run, scopeprop
from test_quickstart import fresh  # noqa: F401  (a fixture)
from test_run_free_mode import acked  # noqa: F401  (the fixture)
from test_scope_propose_cli import sites  # noqa: F401  (a fixture)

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
                                    ("192.0.2.1", "192.0.2.1"), ("link#4", None), (MAC, MAC)])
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


# --- fix round: safety r0 (2a640b01) MINOR-1, NIT-1..3, out-of-diff OD-1 and OD-2 ---------------------------

UNPLACED = "203.0.113.1 frob 1 via 192.0.2.1 dev eth0 src 192.0.2.5 uid 0\n    cache\n"


def test_minor1_a_default_route_this_reader_cannot_place_is_unread_not_no_route(tmp_path):
    """The base bound the gateway's MAC here; reading it as "no default route" would make it a range-only network
    that an old acknowledgement of a lab with no default route matches. Unread cannot be acknowledged at all."""
    from scanengine.authorisation import AuthorisationError, acknowledge, network_token
    from test_authorisation import NOW, make_site
    p = scopeprop.propose(ADDR, UNPLACED, NEIGH)
    (net,) = p.networks
    assert (net.gateway_ip, net.gateway_mac) == (None, None)
    assert net.no_gateway_reason == scopeprop.NG_UNREAD and scopeprop.NG_UNREAD not in scopeprop.NO_GATEWAY_REASONS
    assert any("default route could not be read" in n and "cannot be acknowledged" in n for n in p.notes)
    site = make_site(tmp_path)
    with pytest.raises(AuthorisationError, match="default route could not be read: this network cannot be acknowledged"):
        acknowledge(site, net, token=network_token(site, net), now=NOW)


def test_minor1_no_answer_at_all_is_still_no_default_route():
    (net,) = scopeprop.propose(ADDR, "", NEIGH).networks
    assert net.no_gateway_reason == scopeprop.NG_NO_ROUTE
    (net,) = scopeprop.propose(ADDR, " \n", NEIGH).networks
    assert net.no_gateway_reason == scopeprop.NG_NO_ROUTE


def test_minor1_an_unread_answer_matches_no_acknowledged_range_only_entry():
    import ipaddress
    from scanengine.authorisation import AckNetwork, matching_entries
    (net,) = scopeprop.propose(ADDR, UNPLACED, NEIGH).networks
    entry = AckNetwork(cidr="192.0.2.0/24", gateway_mac=None, no_gateway_reason=scopeprop.NG_NO_ROUTE,
                       **{k: v for k, v in _ack_fields().items()})
    ack = SimpleNamespace(networks=[entry])
    assert matching_entries(ack, ipaddress.IPv4Network("192.0.2.0/24"), net) == []


def _ack_fields():
    import dataclasses
    from scanengine.authorisation import AckNetwork
    keep = {"cidr", "gateway_mac", "no_gateway_reason"}
    out = {}
    for f in dataclasses.fields(AckNetwork):
        if f.name not in keep:
            out[f.name] = () if f.name in ("deny", "fragile") else None
    return out


def test_nit1_a_macos_gateway_named_by_its_mac_is_a_via():
    route = "   route to: 203.0.113.1\ndestination: default\n  interface: en0\n    gateway: " + MAC + "\n"
    assert hostnet.route_gateway(route) == MAC
    assert hostnet.route_gateway("   route to: 192.0.2.9\n  interface: en0\n") is None   # no gateway line: on the link


@pytest.mark.parametrize("kind", sorted(parsers.ROUTE_TYPES))
def test_nit2_every_route_type_word_is_read_as_the_type(kind):
    got = parsers.parse_route_get(f"{kind} 192.0.2.77 dev eth0 src 192.0.2.5 uid 0 \n    cache \n")
    assert (got.kind, got.dst, got.dev, got.src, got.via) == (kind, "192.0.2.77", "eth0", "192.0.2.5", None)


@pytest.mark.parametrize("key", sorted(parsers.ROUTE_PAIRS - {"via", "dev", "src"}))
def test_nit2_every_known_key_before_dev_is_walked_past(key):
    got = parsers.parse_route_get(f"192.0.2.77 {key} 7 via 192.0.2.1 dev eth0 src 192.0.2.5\n")
    assert (got.via, got.dev, got.src) == ("192.0.2.1", "eth0", "192.0.2.5")


def test_nit2_realm_is_a_known_key():
    assert "realm" in parsers.ROUTE_PAIRS


def test_nit3_an_unread_gateway_is_named_as_such_in_the_refusal():
    import ipaddress
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR,
                           lambda ip: f"{ip} frob 1 dev eth0 src 192.0.2.5 via 192.0.2.1\n")
    assert why and "?" not in why[0]
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR,
                           lambda ip: f"{ip} dev eth0 src 192.0.2.5 uid 0\n    nexthop via 192.0.2.1 dev eth0\n")
    assert len(why) == 1 and "could not read" in why[0] and "gateway ?" not in why[0]


def _answers(argv, rc=0, out=""):
    return SimpleNamespace(returncode=rc, stdout=out.encode())


@pytest.mark.parametrize("rc,out", [(1, ""), (2, ADDR), (0, ""), (0, "garbage\n")],
                         ids=["failed-empty", "failed-with-text", "empty", "no-address"])
def test_od1_ip_that_ran_and_failed_or_named_no_address_is_not_read(rc, out):
    with pytest.raises(run.OwnAddressesUnread, match="own addresses could not be read"):
        run.local_ips(lambda argv, **kw: _answers(argv, rc, out))


def test_od1_a_normal_answer_still_reads_and_loopback_alone_reads_none():
    assert run.local_ips(lambda argv, **kw: _answers(argv, 0, ADDR)) == {"192.0.2.5"}
    lo = ADDR.splitlines(keepends=True)[0]
    assert run.local_ips(lambda argv, **kw: _answers(argv, 0, lo)) == set()


def _kernel(asked):
    """The kernel's answer: this machine's own address is `local` on lo, the link broadcast `broadcast`."""
    def ask(ip):
        asked.append(ip)
        if ip == "192.0.2.5":
            return f"local {ip} dev lo table local src 192.0.2.5 uid 0 \n    cache <local> \n"
        if ip == "192.0.2.255":
            return f"broadcast {ip} dev eth0 table local src 192.0.2.5 uid 0 \n    cache <local,brd> \n"
        return f"{ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n"
    return ask


@pytest.mark.parametrize("allowed", ["192.0.2.255/32", "192.0.2.254/31"])
def test_od2_a_range_holding_the_link_broadcast_is_refused(allowed):
    import ipaddress
    why = authority._leaks(ipaddress.IPv4Network(allowed), network(), ADDR, _kernel([]))
    assert len(why) == 1 and "192.0.2.255" in why[0] and "eth0's broadcast address" in why[0]


@pytest.mark.parametrize("kind", sorted(parsers.ROUTE_TYPES - {"unicast"}))
def test_od2_every_typed_answer_on_the_link_is_refused(kind):
    import ipaddress
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.9/32"), network(), ADDR,
                           lambda ip: f"{kind} {ip} dev eth0 table local src 192.0.2.5 uid 0 \n    cache \n")
    assert len(why) == 1 and f"answered as {kind}, not as one host" in why[0]


def test_od2_a_unicast_answer_is_a_host():
    import ipaddress
    assert authority._leaks(ipaddress.IPv4Network("192.0.2.9/32"), network(), ADDR,
                            lambda ip: f"unicast {ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n") == []


def test_od2_a_normal_run_with_the_scanner_inside_its_allowed_network_still_passes():
    """Pen 2 Dec: the scanner's own address answers `local`; it is never asked, so the type check cannot refuse it.
    NEXT 66b: every usable address is asked now (ascending), own .5 skipped."""
    import ipaddress
    asked = []
    assert authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR, _kernel(asked)) == []
    assert asked == [f"192.0.2.{i}" for i in range(1, 255) if i != 5]
    asked.clear()
    assert authority._leaks(ipaddress.IPv4Network("192.0.2.4/31"), network(), ADDR, _kernel(asked)) == []
    assert asked == ["192.0.2.4"]                                   # .5 is this machine's own: not asked
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.0/24"), network(), ADDR,      # had it been asked, on eth0:
                           lambda ip: f"local {ip} dev eth0 table local src 192.0.2.5 uid 0 \n    cache <local> \n")
    assert len(why) == 1 and "answered as local" in why[0]                               # the type alone refuses it


# --- fix round 2: critical r1 (5c14510a) MINOR-1 and NIT-1 -----------------------------------------------------

def _unread_texts():
    """A host on 192.0.2.0/24 whose default-route answer has a word this reader does not know before `dev`."""
    from test_authorisation import A, texts
    addr, route, neigh = texts(**A)
    return addr, route.replace(" via ", " frob 1 via ", 1), neigh


def test_r1_minor1_the_screen_offers_no_token_and_names_the_cause(tmp_path):
    from scanengine import authorisation
    from test_authorisation import make_site
    site = make_site(tmp_path)
    (net,) = scopeprop.propose(*_unread_texts()).networks
    assert authorisation.route_unread(net)
    text = "\n".join(authorisation.screen(site, net))
    assert "token:" not in text and authorisation.ROUTE_UNREAD in text and "address range only" not in text
    from test_authorisation import A, ack, net as read_net
    acked_now = ack(site, read_net(**A))                       # acknowledged behind its gateway; the route now unread
    assert authorisation.check_ack(acked_now, site, net) == [authorisation.ROUTE_UNREAD]


def test_r1_minor1_the_consoles_quickstart_refuses_before_any_site_is_made(fresh, monkeypatch, capsys):
    from test_quickstart_site_per_network import FLAG, quick_json, writes_nothing
    from test_run_free_mode import on_host
    on_host(monkeypatch, _unread_texts())
    rc, doc, err = quick_json(capsys, *FLAG)
    assert rc == 2 and doc["status"] == "refused" and "default route could not be read" in err
    assert "token" not in json.dumps(doc).lower().replace("_token", "")
    writes_nothing(fresh, doc)


def test_r1_minor1_scope_propose_points_nowhere_and_authorise_refuses_with_no_token(sites, monkeypatch, capsys):
    from scanengine import cli
    from test_scope_propose_cli import propose_cli, site_new
    site_new()
    capsys.readouterr()
    assert propose_cli(monkeypatch, _unread_texts(), "--site", "lab", "--write") == 0
    out = capsys.readouterr().out
    assert "next:" not in out and "token:" not in out and "default route could not be read" in out
    assert "address range only" not in out
    rc = cli.main(["site", "authorise", "--site", "lab"])
    captured = capsys.readouterr()
    assert rc == 2 and "default route could not be read" in captured.err and "token:" not in captured.out


@pytest.mark.parametrize("allowed", ["192.0.2.255/32", "192.0.2.254/31", "192.0.2.0/32", "192.0.2.0/31"])
def test_r1_nit1_the_link_broadcast_or_network_address_is_refused_with_no_route_type(allowed):
    """macOS prints no route type: the arithmetic refuses it on every host."""
    import ipaddress
    why = authority._leaks(ipaddress.IPv4Network(allowed), network(), ADDR,
                           lambda ip: f"{ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n")
    assert len(why) == 1 and "not one host" in why[0] and ("broadcast address" in why[0] or "network address" in why[0])


@pytest.mark.parametrize("allowed", ["192.0.2.9/32", "192.0.2.8/31", "192.0.2.252/30", "192.0.2.0/24"])
def test_r1_nit1_an_ordinary_narrow_or_whole_range_still_passes(allowed):
    import ipaddress
    assert authority._leaks(ipaddress.IPv4Network(allowed), network(), ADDR,
                            lambda ip: f"{ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n") == []
