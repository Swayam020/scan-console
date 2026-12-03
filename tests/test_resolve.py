"""A name target: resolved once, at run start, before any run folder exists. A denied address is
dropped and recorded, IPv6 is recorded as not scanned, and what is left is in scope FOR THAT NAME,
FOR THAT RUN — outside the engagement's ranges and even outside scope.allow, which is the CDN case.
An injected resolver, RFC 2606 names and RFC 5737 addresses: nothing here asks DNS anything.
"""
from helpers import make_scope
from scanengine.hostscope import load_host_patterns
from scanengine.resolve import (DENIED, NOT_PROBED, PRIVATE_OUTSIDE, SCANNER, V6,
                                resolve_targets)
from scanengine.scope import NameMap

NAME = "app.example.com"             # a name an approval covers
GONE = "gone.example.com"            # ... and one with nothing answering for it
NAME_IP = "192.0.2.3"
OTHER_IP = "192.0.2.20"
DENIED_IP = "192.0.2.250"            # every scope here denies it
CDN_IP = "198.51.100.77"             # an address in no site file at all
NOW = "2026-11-16T09:00:00+05:30"    # the injected clock
NO_A = "no IPv4 A record"            # the target-level refusal of a name with no address
SCOPE = ["192.0.2.0/24"]


def a_scope(**over):
    """The site this file resolves names against: one range, one denied address."""
    return make_scope(SCOPE, deny=[f"{DENIED_IP}/32"], **over)


def resolved(names, scope, v4=(), v6=(), **kw):
    """resolve_targets with an injected resolver answering the same for every name; a test that
    needs one answer per name passes `resolve=` itself."""
    kw.setdefault("resolve", lambda name: list(v4))
    kw.setdefault("resolve_v6", lambda name: list(v6))
    kw.setdefault("now", lambda: NOW)
    kw.setdefault("edges", ())          # NEXT 434: required; no link edges unless a test sets them
    return resolve_targets(names, scope, **kw)


# --- the resolution itself -----------------------------------------------------------------

def test_a_name_resolves_to_its_a_records_in_address_order():
    got = resolved([NAME], a_scope(), [OTHER_IP, NAME_IP])
    [target] = got.items
    assert target.name == NAME
    assert target.addresses == (NAME_IP, OTHER_IP)          # ip_key order, not the resolver's
    assert target.refused == ()
    assert target.resolved_at == NOW                        # the injected clock, once per name
    assert got.addresses() == [NAME_IP, OTHER_IP]           # the run's addresses, sorted
    assert got.ok and got.refused_names == ()
    js = target.as_json()                                   # what run.json:targets records
    assert js["name"] == NAME and js["addresses"] == [NAME_IP, OTHER_IP]
    assert js["refused"] == [] and js["resolved_at"] == NOW
    # what the CLI does with the answer: the run's scope gains this map, and nothing else
    run_scope = a_scope().with_names(got.name_map())
    assert run_scope.allows(NAME_IP) and run_scope.allows(OTHER_IP)
    assert list(run_scope.name_addresses.names_for(NAME_IP)) == [NAME]


def test_a_denied_address_is_refused_for_that_name_and_the_name_survives():
    got = resolved([NAME], a_scope(), [DENIED_IP, NAME_IP])
    [target] = got.items
    assert target.addresses == (NAME_IP,)                   # the name lives on its other address
    assert target.refused == ({"address": DENIED_IP, "reason": DENIED},)
    assert DENIED == "scope.deny"                           # the key a run page and an audit read
    assert got.ok and got.refused_names == ()


def test_a_name_whose_only_address_is_denied_is_refused():
    got = resolved([NAME], a_scope(), [DENIED_IP])
    assert [r["name"] for r in got.refused_names] == [NAME]
    assert DENIED in got.refused_names[0]["reason"]         # the CLI says why, on one line
    assert got.items == ()                                  # a name with no address is no target
    assert got.ok is False and got.addresses() == []


def test_no_a_record_refuses_the_name():
    got = resolved([GONE], a_scope(), [])
    assert got.refused_names == ({"name": GONE, "reason": NO_A},)
    assert got.items == () and got.ok is False and got.addresses() == []


def test_ipv6_is_recorded_as_not_scanned():
    got = resolved([NAME], a_scope(), [NAME_IP], v6=["2001:db8::1"])
    [target] = got.items
    assert target.addresses == (NAME_IP,)                   # AAAA records are never scanned
    assert target.refused == ({"address": "2001:db8::1", "reason": V6},)
    assert V6 == "IPv6 not scanned"
    assert got.ok and got.addresses() == [NAME_IP]


def test_the_scope_hosts_entry_that_admitted_the_name_is_recorded(tmp_path):
    """`matched` is the entry's own text, so a run page can say why an unexpected subdomain was
    accepted, and a name the site's file says nothing about carries nothing."""
    hosts = tmp_path / "scope.hosts"
    hosts.write_text("# names this site scans\n*.example.com\napp.example.net\n", encoding="utf-8")
    patterns = load_host_patterns(hosts)
    wildcard = resolved([NAME], a_scope(), [NAME_IP], patterns=patterns).items[0].matched
    exact = resolved(["app.example.net"], a_scope(), [NAME_IP], patterns=patterns).items[0].matched
    assert wildcard == "*.example.com" and exact == "app.example.net"
    assert resolved([NAME], a_scope(), [NAME_IP]).items[0].matched == ""   # no patterns: nothing


# --- what a resolver answer may NOT make a target ---------------------------------------------
# A name approves its public addresses (the CDN case), never a non-public one the site does not
# hold: a wildcard, a poisoned or a split-horizon answer must not aim the run at a metadata service,
# the scanner itself, or an unapproved LAN host.

def test_an_address_no_scanner_may_probe_is_refused_even_inside_scope_allow():
    wide = make_scope(["0.0.0.0/0"], deny=[f"{DENIED_IP}/32"])          # allow says everything
    for bad in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255",
                "240.0.0.1"):
        got = resolved([NAME], wide, [bad, NAME_IP])
        [target] = got.items
        assert target.addresses == (NAME_IP,), bad
        assert target.refused == ({"address": bad, "reason": NOT_PROBED},), bad


def test_a_private_address_outside_scope_allow_is_refused():
    for private in ("10.1.2.3", "172.20.5.5", "192.168.1.1", "100.64.0.9"):
        got = resolved([NAME], a_scope(), [private])
        assert got.items == () and got.ok is False, private
        [refusal] = got.refused_names
        assert refusal["name"] == NAME and private in refusal["reason"]
        assert PRIVATE_OUTSIDE in refusal["reason"]


def test_a_private_address_inside_scope_allow_is_kept_even_for_a_hosts_only_approval():
    """intranet.example.com → 10.0.0.5 is the client's own host when the site lists 10.0.0.0/24;
    the approval named the name, so a range-less engagement still reaches it."""
    scope = make_scope(["10.0.0.0/24"]).narrowed([])
    [target] = resolved([NAME], scope, ["10.0.0.5"]).items
    assert target.addresses == ("10.0.0.5",) and target.refused == ()


def test_the_scanners_own_address_is_refused():
    got = resolved([NAME], a_scope(), [NAME_IP, OTHER_IP], exclude={OTHER_IP})
    [target] = got.items
    assert target.addresses == (NAME_IP,)
    assert target.refused == ({"address": OTHER_IP, "reason": SCANNER},)


# --- what a resolved address may be touched by ------------------------------------------------

def test_a_resolved_address_is_in_scope_for_the_run_even_outside_the_engagement_ranges():
    scope = a_scope().narrowed(["198.51.100.0/25"]).with_names(        # an approval elsewhere
        NameMap(((NAME, (NAME_IP,)),)))
    assert scope.allows(NAME_IP)                            # in scope: for this name, this run
    assert not scope.in_site(NAME_IP)                       # not an address the approval covers
    assert scope.via_name_only(NAME_IP)                     # how a stage tells it is only named
    assert not scope.allows("192.0.2.9")                    # inside allow, outside every limit
    assert sorted(scope.name_addresses.addresses(NAME)) == [NAME_IP]
    assert scope.name_addresses.known(NAME)
    assert not scope.name_addresses.known(GONE)


def test_deny_beats_a_name_address():
    scope = a_scope().with_names(NameMap(((NAME, (DENIED_IP,)),)))
    assert not scope.allows(DENIED_IP)                      # deny wins over any name
    assert not scope.via_name_only(DENIED_IP)


def test_a_name_address_outside_scope_allow_is_allowed_for_the_run_only():
    """The CDN case: the approved bound is the name, so its address may be probed even though no
    site file holds it. A public address is bounded by scope.deny only (scanengine.resolve)."""
    named = a_scope().with_names(NameMap(((NAME, (CDN_IP,)),)))
    assert named.allows(CDN_IP)
    assert not named.in_site(CDN_IP)
    assert named.via_name_only(CDN_IP)
    assert not a_scope().allows(CDN_IP)                     # the same site, this name unrun


def test_a_hosts_only_engagement_allows_no_site_address():
    """An engagement approving names and no range approves no site address at all: an empty
    `narrowed` is `limit=()`, "nothing", not the `limit=None` "everything" of an unlimited scope."""
    scope = make_scope(SCOPE).narrowed([]).with_names(NameMap(((NAME, (NAME_IP,)),)))
    assert scope.allows(NAME_IP)                            # only because a name resolved to it
    assert not scope.allows("192.0.2.9")                    # an unrelated scope.allow address
    assert not scope.in_site(NAME_IP) and not scope.in_site("192.0.2.9")


def test_narrowed_to_nothing_is_not_unlimited():
    assert not make_scope(SCOPE).narrowed([]).allows("192.0.2.9")
    assert make_scope(SCOPE).limit is None                  # None = the whole site scope, as today


def test_a_fragile_resolved_address_is_still_fragile():
    """is_fragile is untouched by the name path: a fragile CDN edge still gets discovery and port
    listing only, wherever its address came from."""
    scope = make_scope(SCOPE, fragile=["192.0.2.50/32"]).with_names(
        NameMap(((NAME, ("192.0.2.50",)),)))
    assert scope.allows("192.0.2.50") and scope.is_fragile("192.0.2.50")
    assert not scope.is_fragile("192.0.2.9")


def test_with_names_leaves_the_scope_it_came_from_untouched():
    scope = make_scope(SCOPE, deny=[f"{DENIED_IP}/32"], fragile=["192.0.2.9/32"])
    s = scope.with_names(NameMap(((NAME, (NAME_IP,)),)))
    assert s.name_addresses.known(NAME)
    assert not scope.name_addresses.known(NAME)             # the site scope gained nothing
    assert scope.name_addresses == NameMap() and scope.allows("192.0.2.9")
    assert (s.allow, s.deny, s.fragile, s.limit) == (scope.allow, scope.deny, scope.fragile,
                                                     scope.limit)
    assert s.is_fragile("192.0.2.9")


def test_a_name_map_rebuilds_from_the_targets_run_json_recorded():
    """`scan rebuild` restores the run's map from run.json:targets rather than resolving again, and
    one malformed record costs it that entry, not the rebuild."""
    names = NameMap.from_json([{"name": NAME, "addresses": [NAME_IP, OTHER_IP]},
                               {"name": GONE},                             # no addresses at all
                               {"addresses": [NAME_IP]},                   # no name
                               "not a target record"])
    assert set(names.addresses(NAME)) == {NAME_IP, OTHER_IP}
    assert list(names.names_for(OTHER_IP)) == [NAME]
    assert names.known(NAME) and not names.known(GONE)
    assert not list(NameMap().addresses(NAME)) and not NameMap().known(NAME)
