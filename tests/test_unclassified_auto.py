"""Z7: advice for a host the scanner judged fragile never says to move it to scope.fragile."""
from test_unclassified import ROLES, VENDOR, device

from scanengine import unclassified

AUTO = frozenset({"192.0.2.9"})
AUTO_SAYS = "treated as fragile automatically"


def advice(dev, auto=frozenset()):
    return [s["because"] for s in unclassified.suggest(dev, ROLES, auto)]


def test_port_nobody_mentions_for_an_auto_host():
    got = advice(device("192.0.2.9", ports=[31337]), AUTO)
    assert got and all(AUTO_SAYS in b and "scope.fragile" not in b for b in got)


def test_vendor_near_miss_for_an_auto_host():
    got = advice(device("192.0.2.9", role="server", vendor=VENDOR), AUTO)
    assert any("shipped" in b and AUTO_SAYS in b for b in got)
    assert not any("scope.fragile" in b for b in got)


def test_name_near_miss_for_an_auto_host():
    dev = device("192.0.2.9", netbios="bastio")          # one character from the jump-server name rule
    got = advice(dev, AUTO)
    near = [b for b in got if "worth reading again" in b]
    assert near and all(AUTO_SAYS in b and "scope.fragile" not in b for b in near)
    assert any("scope.fragile" in b for b in advice(dev))


def test_site_listed_and_other_hosts_keep_the_old_text():
    dev = device("192.0.2.9", ports=[31337])
    assert any("scope.fragile" in b for b in advice(dev))                   # no auto set
    assert any("scope.fragile" in b for b in advice(dev, frozenset({"192.0.2.8"})))  # another host
    vend = device("192.0.2.5", role="server", vendor=VENDOR)
    assert any("scope.fragile excuses it" in b for b in advice(vend, AUTO))


def test_a_two_address_device_is_auto_by_any_address():
    dev = {**device("192.0.2.9", ports=[31337]), "ips": ["192.0.2.8", "192.0.2.9"]}
    assert all(AUTO_SAYS in b for b in advice(dev, frozenset({"192.0.2.8"})))
