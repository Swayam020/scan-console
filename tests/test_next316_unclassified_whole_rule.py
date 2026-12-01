"""NEXT 316 (pen 1 Dec, from the NEXT 308 review): the Unclassified page offers a rule only when pasting it would give the
device that role. Each near miss reads one condition of a rule (a `ports_all` one port short, a `vendor_regex` that matched,
a `name_regex` one character off); every OTHER condition the rule names must hold for the device, as the engine's own
matcher (rules.matches) reads it. NEXT 308 and 315 checked only ports_any and ports_none beside a vendor; a site rule pairing
a maker with ports_all, name_regex or product_regex was still offered when pasting it would do nothing. One check now.
Site rules are hand-built here; addresses RFC 5737, makers invented."""
import pytest

from scanengine import unclassified
from scanengine.rules import RoleRule


def _dev(ports=(), vendor="", netbios=None, product="", role="unknown"):
    return {"id": "192.0.2.70", "ips": ["192.0.2.70"], "vendor": vendor, "role": role,
            "names": {"netbios": netbios, "rdp": None, "tls": []},
            "ports": [{"port": p, "proto": "tcp", "service": "", "product": product} for p in ports]}


def _offered(rule, dev):
    return any(s["role"] == rule.role and s["when"] == rule.when for s in unclassified.suggest(dev, [rule]))


# --- a matched maker: every other condition must hold ---------------------------------------

VENDOR_AND = {
    # (80 alone is one port short: that near miss is offered, with the maker holding: test_one_port_short_...)
    "ports_all": ({"ports_all": [80, 443]}, dict(ports=(80, 443)), dict(ports=(22,))),
    "name_regex": ({"name_regex": "(?i)^kiosk-"}, dict(netbios="KIOSK-01"), dict(netbios="DESK-01")),
    "product_regex": ({"product_regex": "(?i)acmeos", "ports_any": [8080]}, dict(ports=(8080,), product="AcmeOS 2"),
                      dict(ports=(8080,), product="nginx")),
    "ports_any": ({"ports_any": [22]}, dict(ports=(22,)), dict(ports=(80,))),
    "ports_none": ({"ports_any": [22], "ports_none": [111]}, dict(ports=(22,)), dict(ports=(22, 111))),
}


@pytest.mark.parametrize("key", VENDOR_AND)
def test_a_matched_maker_is_offered_only_when_the_rest_of_the_rule_holds(key):
    extra, holds, fails = VENDOR_AND[key]
    rule = RoleRule("kiosk", {"vendor_regex": "(?i)acme kiosks", **extra})
    base = dict(vendor="Acme Kiosks Ltd", role="linux")
    assert _offered(rule, _dev(**{**base, **holds}))
    assert not _offered(rule, _dev(**{**base, **fails}))


# --- one port short: the maker or name beside it must hold -----------------------------------

def test_one_port_short_needs_the_rest_of_the_rule():
    rule = RoleRule("kiosk", {"ports_all": [80, 443], "vendor_regex": "(?i)acme kiosks"})
    assert _offered(rule, _dev(ports=(80,), vendor="Acme Kiosks Ltd"))
    assert not _offered(rule, _dev(ports=(80,), vendor="Other Maker"))
    assert not _offered(rule, _dev(ports=(80,)))                     # no maker at all (a routed device)


def test_one_port_short_with_a_ports_none_port_open_is_not_offered():
    rule = RoleRule("kiosk", {"ports_all": [80, 443], "ports_none": [3389]})
    assert _offered(rule, _dev(ports=(80,)))
    assert not _offered(rule, _dev(ports=(80, 3389)))


# --- one character from a name: the ports beside it must hold --------------------------------

def test_a_near_name_needs_the_rest_of_the_rule():
    rule = RoleRule("kiosk", {"name_regex": "(?i)^kiosk-", "ports_any": [8080]})
    assert _offered(rule, _dev(ports=(8080,), netbios="KIOSC-01"))   # one character off, 8080 open
    assert not _offered(rule, _dev(ports=(22,), netbios="KIOSC-01"))


# --- the plain readers are unchanged, and junk never raises ---------------------------------

def test_a_rule_of_one_condition_is_offered_as_before():
    assert _offered(RoleRule("kiosk", {"ports_any": [8080]}), _dev(ports=(8080,)))
    assert _offered(RoleRule("kiosk", {"ports_all": [80, 443]}), _dev(ports=(80,)))
    assert _offered(RoleRule("kiosk", {"vendor_regex": "(?i)acme"}), _dev(vendor="Acme", role="linux"))
    assert _offered(RoleRule("kiosk", {"name_regex": "(?i)^kiosk-"}), _dev(netbios="KIOSC-01"))


def test_the_page_s_own_device_an_unknown_one_gets_the_maker_offer_only_when_the_rest_holds():
    """Review 6abaa88e SHOULD-1: the console's page shows only devices with no role."""
    rule = RoleRule("kiosk", {"vendor_regex": "(?i)acme kiosks", "name_regex": "(?i)^kiosk-"})
    assert _offered(rule, _dev(vendor="Acme Kiosks Ltd", netbios="KIOSK-01"))
    assert not _offered(rule, _dev(vendor="Acme Kiosks Ltd", netbios="DESK-01"))


JUNK_RULE = RoleRule("kiosk", {"vendor_regex": "(?i)acme", "ports_all": [80, 443], "product_regex": "(?i)acmeos"})


def test_the_junk_cases_control_is_offered():
    assert _offered(JUNK_RULE, _dev(ports=(80,), vendor="Acme", product="AcmeOS 2"))     # one port short, the rest holds


@pytest.mark.parametrize("junk", [{"ports": None}, {"ports": [None, "x"]}, {"vendor": None}, {"ports": [{"port": 80}]}])
def test_a_junk_record_gets_no_offer_and_no_error(junk):
    dev = {**_dev(ports=(80,), vendor="Acme", product="AcmeOS 2"), **junk}
    assert not _offered(JUNK_RULE, dev)                               # and no raise


def test_junk_the_rule_never_reads_changes_nothing():
    dev = {**_dev(ports=(80,), vendor="Acme", product="AcmeOS 2"), "names": None}
    assert _offered(JUNK_RULE, dev)
