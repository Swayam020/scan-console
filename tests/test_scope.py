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


def test_an_unlimited_scope_limits_nothing():
    assert make_scope(["192.0.2.0/24"]).limit is None and make_scope(["192.0.2.0/24"]).allows(
        "192.0.2.9")


def test_hosts_excludes_deny_and_self():
    s = make_scope(["192.0.2.0/29"], deny=["192.0.2.1/32"])
    assert s.hosts("192.0.2.0/29", exclude={"192.0.2.6"}) == [
        "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]


def test_hosts_refuses_range_outside_allow():
    with pytest.raises(ValueError):
        make_scope(["192.0.2.0/29"]).hosts("192.0.2.0/24")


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
        make_scope(["192.0.2.0/24"]).hosts("192.0.2.133/26")
