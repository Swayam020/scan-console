"""NEXT 535 acceptance (RED): an Apple label only when the card maker (the MAC vendor) is Apple.

Two older NEXT 344 rules in config/likely-roles.yml still label any card "Apple": apple-mac (631 + 7000) and apple-airplay
(5000 + 7000). NEXT 494 r2 made the AirTunes header rules need an Apple card; these two must follow, so an Intel card with
5000+7000 no longer reads "Apple Mac or Apple TV" and then flips to "AirPlay receiver" once the web header is read.
Made-up 192.0.2.x devices, invented MACs, no network."""
import pytest
from test_rules import CONFIG_RULES
from test_next494_id_rules import (APPLE, GLOBAL, PRIVATE, dev, likely_of, role_of, RS, _http, _tier_view,
                                   _tier_device)

from scanengine import likely_roles, tiers

SHAPES = {"5000+7000": (5000, 7000), "631+7000": (631, 7000)}
NON_APPLE = ["Intel Corporate", "Hon Hai Precision Ind. Co.,Ltd.", ""]


def labels(d):
    """Every word the device would show for its identity: the firm role, then the likely label (through the real rules)."""
    role_of(d)
    likely_of(d)
    return f"{d['role']} | {(d.get('role_likely') or {}).get('label', '')}"


@pytest.mark.parametrize("web_header", [False, True], ids=["no-header", "airtunes-header"])
@pytest.mark.parametrize("vendor", NON_APPLE, ids=["intel", "other-maker", "no-card"])
def test_a_non_apple_card_with_5000_and_7000_never_gets_an_apple_label(vendor, web_header):
    d = dev((5000, 7000), vendor)
    if web_header:
        _http(d, "AirTunes/377.40.0")
    assert "apple" not in labels(d).lower(), (vendor, web_header, labels(d))


@pytest.mark.parametrize("web_header", [False, True], ids=["no-header", "any-header"])
@pytest.mark.parametrize("vendor", NON_APPLE, ids=["intel", "other-maker", "no-card"])
def test_a_non_apple_card_with_631_and_7000_never_gets_an_apple_label(vendor, web_header):
    d = dev((631, 7000), vendor)
    if web_header:
        _http(d, "AirTunes/377.40.0")
    assert "apple" not in labels(d).lower(), (vendor, web_header, labels(d))


@pytest.mark.parametrize("ports", SHAPES.values(), ids=SHAPES.keys())
def test_guard_an_apple_card_with_the_same_ports_keeps_the_apple_label(ports):
    assert "apple" in labels(dev(ports, APPLE)).lower()


@pytest.mark.parametrize("ports", SHAPES.values(), ids=SHAPES.keys())
def test_a_randomized_mac_card_with_those_ports_gets_no_apple_label(ports):
    """A private MAC is no Apple evidence (494: Android, Windows and VMs randomise MACs). RED today: the 344 rules
    name no card, so they overclaim Apple."""
    d = dev(ports, "Private MAC (randomized)", macs=(PRIVATE,))
    assert "apple" not in labels(d).lower(), labels(d)


@pytest.mark.parametrize("vendor", [APPLE, "Intel Corporate", "Private MAC (randomized)", ""],
                         ids=["apple", "intel", "randomized", "no-card"])
@pytest.mark.parametrize("ports", SHAPES.values(), ids=SHAPES.keys())
def test_guard_the_likely_label_never_moves_the_tier(ports, vendor):
    """The likely table is labels only: tiers read the firm role list, so assigning role_likely changes nothing."""
    d = _tier_device(ports, vendor)
    before = _tier_view(RS, d)
    likely_roles.assign([d], likely_roles.load(likely_roles.Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml")[0],
                        judged=True, auto_fragile=None, site_fragile=())
    assert _tier_view(RS, d) == before
