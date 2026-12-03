import ipaddress

import pytest

from helpers import make_scope
from scanengine.scope import Scope, ip_key, load_cidrs, parse_ipv4


def test_load_cidrs_skips_comments_and_blanks(tmp_path):
    f = tmp_path / "scope.allow"
    f.write_text("# header\n192.0.2.0/24   # lab\n\n198.51.100.7\n")
    assert load_cidrs(f) == [ipaddress.IPv4Network("192.0.2.0/24"),
                             ipaddress.IPv4Network("198.51.100.7/32")]


def test_missing_file_is_empty(tmp_path):
    assert load_cidrs(tmp_path / "nope") == []


def test_scope_load_reads_three_files(tmp_path):
    (tmp_path / "scope.allow").write_text("192.0.2.0/24\n")
    (tmp_path / "scope.deny").write_text("192.0.2.1/32\n")
    s = Scope.load(tmp_path)
    assert s.allows("192.0.2.9") and not s.allows("192.0.2.1") and s.fragile == ()


@pytest.mark.parametrize("text", ["2886730466", "0xc0.0.2.1", "192.0.2.010", "192.0.2.1/32",
                                  "host.example", "", "192.0.2", " 192.0.2.1", "192.0.2.256"])
def test_parse_ipv4_rejects_non_dotted_quad(text):
    assert parse_ipv4(text) is None


def test_parse_ipv4_accepts_plain_address():
    assert str(parse_ipv4("192.0.2.5")) == "192.0.2.5"


def test_deny_beats_allow():
    s = make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"])
    assert s.allows("192.0.2.2") and not s.allows("192.0.2.1")


def test_outside_allow_refused():
    assert not make_scope(["192.0.2.0/24"]).allows("198.51.100.1")


def test_narrowed_scope_allows_only_inside_its_limit():
    s = make_scope(["192.0.2.0/24"], deny=["192.0.2.18/32"]).narrowed(
        ["192.0.2.16/28", "192.0.2.128/25"])          # an engagement's approved ranges
    assert s.allows("192.0.2.17") and s.allows("192.0.2.200")   # inside allow and inside a limit
    assert not s.allows("192.0.2.18")                 # deny still beats allow, limit or not
    assert not s.allows("192.0.2.9")                  # inside allow, outside every limit
    assert not s.allows("198.51.100.9")               # outside allow, exactly as before


def test_narrowed_leaves_the_site_scope_it_came_from_untouched():
    scope = make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"], fragile=["192.0.2.9/32"])
    s = scope.narrowed(["192.0.2.16/28"])
    assert s.limit == (ipaddress.IPv4Network("192.0.2.16/28"),)
    assert scope.limit is None and scope.allows("192.0.2.9")    # the original is unchanged
    assert (s.allow, s.deny, s.fragile) == (scope.allow, scope.deny, scope.fragile)
    assert s.is_fragile("192.0.2.9")                  # a limit narrows allows, never is_fragile


N = ipaddress.IPv4Network


def test_narrowing_a_narrowed_scope_keeps_the_smaller_of_two_nested_ranges():
    """D-24b: narrowing never widens. A second narrowing intersects the limit already there:
    of two nested ranges the smaller one stands, whichever side it came from."""
    site = make_scope(["192.0.2.0/24"])
    assert site.narrowed(["192.0.2.0/25"]).narrowed(["192.0.2.0/24"]).limit == (N("192.0.2.0/25"),)
    assert site.narrowed(["192.0.2.0/24"]).narrowed(["192.0.2.16/28"]).limit == (N("192.0.2.16/28"),)
    twice = site.narrowed(["192.0.2.16/28"]).narrowed(["192.0.2.0/24"])
    assert twice.allows("192.0.2.17") and not twice.allows("192.0.2.40")


def test_narrowing_to_a_disjoint_range_leaves_nothing():
    s = make_scope(["192.0.2.0/24"]).narrowed(["192.0.2.0/28"]).narrowed(["192.0.2.128/25"])
    assert s.limit == () and not s.allows("192.0.2.5") and not s.allows("192.0.2.200")


def test_narrowing_a_names_only_approval_never_brings_a_range_back():
    names_only = make_scope(["192.0.2.0/24"]).narrowed([])     # an approval of names only
    assert names_only.narrowed(["192.0.2.0/24"]).limit == ()


def test_narrowing_intersects_each_range_and_drops_repeats():
    s = make_scope(["192.0.2.0/24"]).narrowed(["192.0.2.0/26", "192.0.2.128/25"]).narrowed(
        ["192.0.2.0/25", "192.0.2.192/27", "192.0.2.0/26"])
    assert s.limit == (N("192.0.2.0/26"), N("192.0.2.192/27"))


def test_an_unlimited_scope_limits_nothing():
    assert make_scope(["192.0.2.0/24"]).limit is None and make_scope(["192.0.2.0/24"]).allows(
        "192.0.2.9")


def test_hosts_excludes_deny_and_self():
    s = make_scope(["192.0.2.0/29"], deny=["192.0.2.1/32"])
    assert s.hosts("192.0.2.0/29", exclude={"192.0.2.6"}, links=()) == [
        "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]


def test_hosts_refuses_range_outside_allow():
    with pytest.raises(ValueError):
        make_scope(["192.0.2.0/29"]).hosts("192.0.2.0/24", links=())


def test_fragile():
    s = make_scope(["192.0.2.0/24"], fragile=["192.0.2.9/32"])
    assert s.is_fragile("192.0.2.9") and not s.is_fragile("192.0.2.8")


def test_ip_key_sorts_numerically():
    assert sorted(["192.0.2.10", "192.0.2.9"], key=ip_key) == ["192.0.2.9", "192.0.2.10"]


def test_malformed_scope_line_names_file_and_line(tmp_path):
    f = tmp_path / "scope.allow"
    f.write_text("192.0.2.0/24\nnot-an-ip\n")
    with pytest.raises(ValueError, match=r"scope.allow:2"):
        load_cidrs(f)


def test_parse_ipv4_rejects_unicode_digits():
    assert parse_ipv4("192.0.2.١٢٣") is None


def test_hosts_refuses_range_with_host_bits():
    with pytest.raises(ValueError):
        make_scope(["192.0.2.0/24"]).hosts("192.0.2.133/26", links=())


# --- a range is a network, or the line is refused (ONE-LIST #12) ----------------
#
# `IPv4Network(line, strict=False)` used to read `198.51.100.7/24` as `198.51.100.0/24`: 254
# addresses the file never named, scanned and reported as if they had been. Every reader of a range
# is strict now and says both spellings that were meant.


def test_a_bare_address_and_a_slash_32_still_load(tmp_path):
    """One host, written two ways: a bare address is its own /32 and a /32 is already a network
    address, so neither is a widening waiting to happen."""
    f = tmp_path / "scope.allow"
    f.write_text("192.0.2.7\n198.51.100.9/32\n")
    assert load_cidrs(f) == [ipaddress.IPv4Network("192.0.2.7/32"),
                             ipaddress.IPv4Network("198.51.100.9/32")]


def test_a_network_address_still_loads(tmp_path):
    f = tmp_path / "scope.allow"
    f.write_text("192.0.2.0/24   # the office\n198.51.100.128/25\n")
    assert load_cidrs(f) == [ipaddress.IPv4Network("192.0.2.0/24"),
                             ipaddress.IPv4Network("198.51.100.128/25")]


@pytest.mark.parametrize("kind", ["allow", "deny", "fragile"])
def test_a_cidr_with_host_bits_is_refused_not_widened(tmp_path, kind):
    """File, line, the text as written, and the network it would have silently meant — in all three
    scope files, which `Scope.load` reads through this one function."""
    f = tmp_path / f"scope.{kind}"
    f.write_text("# header\n192.0.2.0/24\n198.51.100.7/24\n")
    with pytest.raises(ValueError) as got:
        load_cidrs(f)
    msg = str(got.value)
    assert f"scope.{kind}:3: 198.51.100.7/24 has host bits set" in msg, msg
    assert "write 198.51.100.0/24 (the network) or 198.51.100.7/32 (one host)" in msg, msg


@pytest.mark.parametrize("text,lineno,net,host", [
    ("203.0.113.200/28", 1, "203.0.113.192/28", "203.0.113.200/32"),
    ("203.0.113.7/255.0.0.0", 2, "203.0.0.0/8", "203.0.113.7/32"),
])
def test_the_refusal_names_the_block_the_address_sits_in(tmp_path, text, lineno, net, host):
    """The suggestion is the block the address is in, not the last octet zeroed — and a mask written
    as a mask is read the same way, with the text as typed kept in the message."""
    f = tmp_path / "scope.fragile"
    f.write_text(("" if lineno == 1 else "192.0.2.0/24\n") + f"{text}\n")
    with pytest.raises(ValueError) as got:
        load_cidrs(f)
    msg = str(got.value)
    assert f"scope.fragile:{lineno}: {text} has host bits set" in msg, msg
    assert f"write {net} (the network) or {host} (one host)" in msg, msg


def test_a_host_bit_line_refuses_the_whole_site_scope(tmp_path):
    """The site scope is not built from two of three files: one line with host bits in any of them
    is a scope that does not load at all, so the doctor, the gate and the run all answer with the
    same one sentence (`Scope.load` lets `load_cidrs` raise)."""
    (tmp_path / "scope.allow").write_text("192.0.2.0/24\n")
    (tmp_path / "scope.deny").write_text("192.0.2.250/32\n")
    (tmp_path / "scope.fragile").write_text("192.0.2.50/32\n")
    assert Scope.load(tmp_path).allows("192.0.2.9")
    (tmp_path / "scope.deny").write_text("192.0.2.250/28\n")
    with pytest.raises(ValueError, match=r"scope\.deny:1: 192\.0\.2\.250/28 has host bits set"):
        Scope.load(tmp_path)
