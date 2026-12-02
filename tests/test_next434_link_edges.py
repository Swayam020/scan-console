"""NEXT 434 (433 critical r1 OD-A + r2 OD-B; C6: which hosts a probe reaches): a run's target list could hold the
broadcast or network address of this machine's own link: a /31 or /32 range (`scan run --range 192.0.2.255/32` on an
acknowledged /24, OD-B), an engagement range holding it (engagement runs never run the leak check, OD-A), or a range
wider than the link. A probe of it reaches every host on the link, denied and fragile included. Now `Scope.hosts`, the
one place every target list is built (scan run, discover's sweep, the console's preview and form), never returns one,
by arithmetic over `run.attached_links` (so a macOS host, which prints no route type, is covered too); `links` is a
required argument, so no caller forgets it. Also the 433 critical r2 nits A-D. RFC 5737 / RFC 7042 data only."""
import ipaddress
from types import SimpleNamespace

import pytest

from helpers import make_scope
from scanengine import authorisation, authority, cli, hostnet, run, scopeprop, sitecover
from scanengine.stages import discover
from test_run_free_mode import acked, free_args, no_run, tmp_path_of  # noqa: F401  (acked is a fixture)

LINK = ipaddress.IPv4Network("192.0.2.0/24")
ADDR = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n")


def link_edges(links):
    from scanengine.scope import link_edges as edges      # RED: a missing name fails each test, not the file
    return edges(links)


def nets(*cidrs):
    return tuple(ipaddress.IPv4Network(c) for c in cidrs)


def fake_ip(text, rc=0):
    return lambda argv, **kw: SimpleNamespace(returncode=rc, stdout=text.encode())


# --- the arithmetic --------------------------------------------------------------------------------------------

def test_a_links_edges_are_its_broadcast_and_network_address():
    assert link_edges(nets("192.0.2.0/24")) == {"192.0.2.0", "192.0.2.255"}
    assert link_edges(nets("192.0.2.252/30", "198.51.100.0/25")) == {"192.0.2.252", "192.0.2.255",
                                                                     "198.51.100.0", "198.51.100.127"}


def test_a_point_to_point_link_has_no_edges():
    """RFC 3021: both addresses of a /31 are hosts; a /32 (a utun, a peer link) is one host."""
    assert link_edges(nets("192.0.2.254/31", "198.51.100.7/32")) == frozenset()


def test_this_machines_links_are_read_from_ip_and_not_read_is_a_refusal():
    assert run.attached_links(fake_ip(ADDR)) == nets("127.0.0.0/8", "192.0.2.0/24")
    with pytest.raises(run.OwnAddressesUnread):
        run.attached_links(fake_ip("", rc=1))


def test_the_macos_answer_gives_the_same_links():
    from test_hostnet import IFCONFIG
    assert run.attached_links(fake_ip(hostnet.ifconfig_to_ip_addr(IFCONFIG))) == nets(
        "127.0.0.0/8", "192.0.2.0/24", "198.51.100.7/32")


# --- Scope.hosts: the one place a target list is built ---------------------------------------------------------

@pytest.mark.parametrize("cidr,want", [("192.0.2.255/32", []), ("192.0.2.0/32", []),
                                       ("192.0.2.254/31", ["192.0.2.254"]), ("192.0.2.0/31", ["192.0.2.1"]),
                                       ("192.0.2.9/32", ["192.0.2.9"])])
def test_a_narrow_range_never_targets_the_links_edges(cidr, want):
    assert make_scope(["192.0.2.0/24"]).hosts(cidr, links=(LINK,)) == want


def test_a_range_wider_than_the_link_keeps_every_host_but_the_links_edges():
    """r0 Minor 3: RFC 5737 only: a /26 link inside a /24 range."""
    got = make_scope(["192.0.2.0/24"]).hosts("192.0.2.0/24", links=nets("192.0.2.64/26"))
    assert "192.0.2.64" not in got and "192.0.2.127" not in got
    assert {"192.0.2.63", "192.0.2.65", "192.0.2.126", "192.0.2.128"} <= set(got) and len(got) == 254 - 2


def test_an_ordinary_range_on_the_link_is_unchanged():
    scope = make_scope(["192.0.2.0/24"])
    assert scope.hosts("192.0.2.0/24", links=(LINK,)) == scope.hosts("192.0.2.0/24", links=())
    assert len(scope.hosts("192.0.2.0/24", links=(LINK,))) == 254


def test_links_is_required():
    with pytest.raises(TypeError):
        make_scope(["192.0.2.0/24"]).hosts("192.0.2.0/24")      # noqa


def test_another_networks_edges_are_not_this_links():
    """[J] only this machine's links: a remote /24's .255 is a router's business (RFC 2644), and a narrowed
    scope.allow's ends are ordinary hosts on the link."""
    scope = make_scope(["192.0.2.0/24", "198.51.100.0/24"])
    assert scope.hosts("198.51.100.255/32", links=(LINK,)) == ["198.51.100.255"]
    assert make_scope(["192.0.2.0/26"]).hosts("192.0.2.63/32", links=(LINK,)) == ["192.0.2.63"]


# --- discover's sweep: a name that resolves to an edge --------------------------------------------------------

def test_the_sweep_drops_a_name_that_resolves_to_the_links_broadcast():
    ctx = SimpleNamespace(scope=make_scope(["192.0.2.0/24"]), target_range="192.0.2.254/31", local_ips=set(),
                          links=(LINK,), targets=[SimpleNamespace(addresses=("192.0.2.255", "192.0.2.77"))])
    assert discover._sweep_list(ctx) == ["192.0.2.77", "192.0.2.254"]      # .255: neither in the range nor by name


# --- scan run: free (OD-B) and engagement (OD-A) ------------------------------------------------------------------

def links_of_this_machine(monkeypatch):
    """The run reads this machine's links through the real reader, over a fake `ip` answer."""
    monkeypatch.setattr(cli, "attached_links", lambda: run.attached_links(fake_ip(ADDR)))


def test_od_b_a_free_run_of_the_links_broadcast_is_refused(acked, monkeypatch, capsys):
    from test_cli import stub_pipeline
    links_of_this_machine(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.255/32")) == 2
    err = capsys.readouterr().err
    assert "no in-scope addresses in that range: 192.0.2.255 is a broadcast or network address" in err
    assert "take it out of the range" in err
    assert seen == {} and no_run(tmp_path_of(acked))


def test_od_b_a_free_run_of_a_31_holding_it_scans_only_the_host(acked, monkeypatch):
    from test_cli import stub_pipeline
    links_of_this_machine(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args("--range", "192.0.2.254/31")) == 0
    ctx = seen["ctx"]
    assert ctx.links == nets("127.0.0.0/8", "192.0.2.0/24")                 # handed to discover
    assert ctx.scope.hosts(ctx.target_range, exclude=ctx.local_ips, links=ctx.links) == ["192.0.2.254"]


def test_a_free_run_of_the_whole_link_is_unchanged(acked, monkeypatch):
    from test_cli import stub_pipeline
    links_of_this_machine(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen["ctx"].target_range == "192.0.2.0/24"


def test_od_a_an_engagement_run_of_the_links_broadcast_is_refused(tmp_path, monkeypatch, capsys):
    from test_cli import EID, SITE, approve, stub_pipeline, use_site
    site = use_site(tmp_path, monkeypatch)
    approve(site, ranges=("192.0.2.128/25",))
    monkeypatch.setattr(cli, "attached_links", lambda: (LINK,))
    seen = stub_pipeline(monkeypatch)
    rc = cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "192.0.2.255/32",
                   "--profile", "quick", "--no-baseline"])
    assert rc == 2 and "192.0.2.255 is a broadcast or network address" in capsys.readouterr().err
    assert seen == {}


def test_od_a_an_engagement_run_of_a_host_on_the_link_still_runs(tmp_path, monkeypatch):
    from test_cli import EID, SITE, approve, stub_pipeline, use_site
    site = use_site(tmp_path, monkeypatch)
    approve(site, ranges=("192.0.2.128/25",))
    monkeypatch.setattr(cli, "attached_links", lambda: (LINK,))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "192.0.2.254/32",
                     "--profile", "quick", "--no-baseline"]) == 0 and seen["ctx"].links == (LINK,)


# --- the console: preview and form ------------------------------------------------------------------------------

def test_the_console_preview_names_the_links_edge_and_leaves_it_out(tmp_path, monkeypatch):
    from datetime import timedelta
    from test_web_scans import EID_WIDE, NOW, SITE, WIDE_RANGE, build, write_engagement
    _app, _launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.attached_links", lambda: nets("192.0.2.0/25"))   # .127 is its broadcast
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(WIDE_RANGE,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    body = client.get(f"/scans/new?site={SITE}").text
    assert "252 in-scope targets in 192.0.2.0/24" in body                 # 254 − the denied .250 − the edge .127
    assert "excluded, link broadcast or network address: 192.0.2.127" in body


def test_the_console_form_refuses_a_range_of_only_the_links_edge(tmp_path, monkeypatch):
    from test_web_scans import build, post
    app, launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.attached_links", lambda: nets("192.0.2.0/30"))    # .3 is its broadcast
    resp = post(client, app, range="192.0.2.3/32")
    assert resp.status_code == 400 and "no in-scope addresses in that range" in resp.text
    assert launcher.argvs == []


# --- 433 critical r2 nits A-D --------------------------------------------------------------------------------

def test_nit_a_the_refusals_acknowledge_gives_itself_are_named_for_what_they_are():
    assert authorisation.ACK_OWN_REFUSALS == (authorisation.GATEWAY_RETRY, authorisation.ROUTE_UNREAD)
    assert not hasattr(authorisation, "READ_AGAIN")


def test_nit_b_an_unread_route_says_what_to_do_and_the_doctor_offers_no_command_that_refuses_it(tmp_path, monkeypatch):
    assert authorisation.ROUTE_UNREAD.startswith(
        "this machine's default route could not be read: this network cannot be acknowledged until it can")
    assert authorisation.ROUTE_UNREAD.endswith("report it")
    from scanengine import doctor
    from test_authorisation import NOW, A, ack, make_site, net
    site = make_site(tmp_path)
    ack(site, net(**A))                                          # a file to judge, so the row is reached
    monkeypatch.setattr(authority, "free_authority", lambda *a, **k: (None, [authorisation.ROUTE_UNREAD]))
    check = doctor._authorisation_check(site, NOW, None)
    assert not check.ok and check.fix == "" and authorisation.ROUTE_UNREAD in check.detail
    monkeypatch.setattr(authority, "free_authority", lambda *a, **k: (None, [authorisation.NOT_ACKNOWLEDGED]))
    assert doctor._authorisation_check(site, NOW, None).fix                 # any other problem keeps its command


def test_nit_c_an_address_reaching_every_host_says_take_it_out_not_narrow():
    from test_next433_route_via import ADDR as ADDR5, network
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.255/32"), network(), ADDR5,
                           lambda ip: f"{ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n")
    assert len(why) == 1 and why[0].endswith(authority.TAKE_OUT) and "narrow" not in why[0]
    why = authority._leaks(ipaddress.IPv4Network("192.0.2.9/32"), network(), ADDR5,
                           lambda ip: f"multicast {ip} dev eth0 src 192.0.2.5 uid 0 \n    cache \n")
    assert len(why) == 1 and why[0].endswith(authority.TAKE_OUT)


def test_nit_d_site_cover_refuses_an_unread_route(tmp_path):
    from test_next433_route_via import _unread_texts
    (net,) = scopeprop.propose(*_unread_texts()).networks
    with pytest.raises(sitecover.CoverRefused) as exc:
        sitecover.covering_sites(tmp_path / "sites", tmp_path / "runs", net)
    assert exc.value.reason == authorisation.ROUTE_UNREAD


# --- security review (13b247f9): a name that resolves to an edge, refused where names are resolved ------------------

def test_a_name_resolving_to_the_links_broadcast_is_refused_at_resolution():
    from scanengine import resolve
    scope = make_scope(["192.0.2.0/24"])
    got = resolve.resolve_targets(["edge.example.com", "both.example.com"], scope,
                                  resolve=lambda n: ["192.0.2.255"] if n.startswith("edge") else ["192.0.2.255", "192.0.2.77"],
                                  resolve_v6=lambda n: [], edges=link_edges((LINK,)))
    assert [(t.name, t.addresses) for t in got.items] == [("both.example.com", ("192.0.2.77",))]
    assert got.items[0].refused == ({"address": "192.0.2.255", "reason": resolve.LINK_EDGE},)
    assert got.refused_names == ({"name": "edge.example.com", "reason": f"{resolve.LINK_EDGE}: 192.0.2.255"},)


def test_discover_never_marks_an_edge_always_live():
    """`_name_addresses` feeds both the sweep and derive's always_live: an edge is dropped in it, not only in the sweep."""
    ctx = SimpleNamespace(scope=make_scope(["192.0.2.0/24"]), links=(LINK,),
                          targets=[SimpleNamespace(addresses=("192.0.2.255", "192.0.2.0", "192.0.2.77"))])
    assert discover._name_addresses(ctx) == ("192.0.2.77",)


def test_a_run_at_a_name_resolving_only_to_the_links_broadcast_is_refused(tmp_path, monkeypatch, capsys):
    from test_cli import GONE, HOST_SCOPES, NAME, approve, stub_pipeline, target_args, use_site
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    approve(site, ranges=[], hosts=(NAME, GONE))
    monkeypatch.setattr(cli, "resolver", lambda name: ["192.0.2.255"])
    monkeypatch.setattr(cli, "attached_links", lambda: (LINK,))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME])) == 2
    assert "a broadcast or network address of this machine's link: 192.0.2.255" in capsys.readouterr().err
    assert seen == {}


# --- safety r0 (2c45c9a3) minors and nits ---------------------------------------------------------------------------

def _unread():
    raise run.OwnAddressesUnread("this machine's own addresses could not be read (test)")


def test_minor1_a_free_run_whose_links_cannot_be_read_is_refused(acked, monkeypatch, capsys):
    from test_cli import stub_pipeline
    monkeypatch.setattr(cli, "attached_links", _unread)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    err = capsys.readouterr().err
    assert "could not be read" in err and "Traceback" not in err and seen == {} and no_run(tmp_path_of(acked))


def test_minor1_an_engagement_run_whose_links_cannot_be_read_is_refused(tmp_path, monkeypatch, capsys):
    from test_cli import EID, SITE, approve, stub_pipeline, use_site
    site = use_site(tmp_path, monkeypatch)
    approve(site, ranges=("192.0.2.128/25",))
    monkeypatch.setattr(cli, "attached_links", _unread)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "192.0.2.128/25",
                     "--profile", "quick", "--no-baseline"]) == 2
    assert "could not be read" in capsys.readouterr().err and seen == {}


def test_minor1_the_console_refuses_when_the_links_cannot_be_read(tmp_path, monkeypatch):
    from datetime import timedelta
    from test_web_scans import EID_WIDE, NOW, SITE, WIDE_RANGE, build, post, write_engagement
    app, launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.attached_links", _unread)
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(WIDE_RANGE,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    body = client.get(f"/scans/new?site={SITE}").text
    assert "could not be read" in body and "in-scope target" not in body
    resp = post(client, app)
    assert resp.status_code == 400 and "could not be read" in resp.text and launcher.argvs == []


def test_minor2_the_same_address_on_two_interfaces_keeps_both_links():
    text = ("1: lo    inet 192.0.2.10/32 scope global lo\\       valid_lft forever\n"
            "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n")
    assert run.attached_links(fake_ip(text)) == nets("192.0.2.0/24", "192.0.2.10/32")
    assert make_scope(["192.0.2.0/24"]).hosts("192.0.2.255/32", links=run.attached_links(fake_ip(text))) == []


def test_nit1_a_range_empty_for_another_reason_never_blames_its_own_ends(tmp_path, monkeypatch, capsys):
    """A /30 link whose one other host is denied: empty because of the deny and the scanner, not the edges."""
    from test_cli import EID, SITE, approve, stub_pipeline, use_site
    site = use_site(tmp_path, monkeypatch)
    approve(site, ranges=("192.0.2.248/30",))
    monkeypatch.setattr(cli, "attached_links", lambda: nets("192.0.2.248/30"))
    monkeypatch.setattr(cli, "local_ips", lambda: {"192.0.2.249"})
    (site.dir / "scope.deny").write_text("192.0.2.250/32\n")
    seen = stub_pipeline(monkeypatch)
    rc = cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "192.0.2.248/30",
                   "--profile", "quick", "--no-baseline"])
    err = capsys.readouterr().err
    assert rc == 2 and seen == {} and "broadcast or network address" not in err


def test_nit1_the_wording_names_only_what_the_edges_removed():
    scope = make_scope(["192.0.2.0/24"])
    assert scope.edges_said("192.0.2.255/32", links=(LINK,)) == (
        ": 192.0.2.255 is a broadcast or network address of this machine's link, which reaches every host on it: "
        "never a target; take it out of the range")
    assert scope.edges_said("192.0.2.254/31", links=(LINK,)) == ""        # .254 is still a target: nothing to say
    assert scope.edges_said("192.0.2.9/32", links=(LINK,)) == ""          # no edge in it
    assert scope.edges_said("192.0.2.255/32", {"192.0.2.255"}, links=(LINK,)) == ""   # empty for another reason


def test_nit2_name_resolution_must_be_told_the_edges():
    from scanengine import resolve
    with pytest.raises(TypeError):
        resolve.resolve_targets(["a.example.com"], make_scope(["192.0.2.0/24"]), resolve=lambda n: [])


def test_nit3_the_console_form_names_the_edge(tmp_path, monkeypatch):
    from test_web_scans import build, post
    app, launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.attached_links", lambda: nets("192.0.2.0/30"))
    resp = post(client, app, range="192.0.2.3/32")
    assert resp.status_code == 400 and "192.0.2.3 is a broadcast or network address" in resp.text


def test_nit5_the_typed_answer_says_not_one_host():
    assert authority.TAKE_OUT == "it is not one host on the link: take it out of scope.allow"
