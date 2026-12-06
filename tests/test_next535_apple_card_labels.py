"""NEXT 535: the two older NEXT 344 likely-role rules put an Apple word only on an Apple card (494's rule).

apple-mac (631 + 7000) and apple-airplay (5000 + 7000) gained vendor_any [Apple]; a non-Apple, missing or
"Private MAC (randomized)" card gets no Apple word from them. 5000 + 7000 falls to the new neutral
airplay-receiver-ports ("AirPlay receiver"); 631 + 7000 falls through to ipp-only ("Printer or print server (IPP)"),
the neutral label its 631 evidence supports. Table shape: one behaviour, rows as data (BUILDER-PITFALLS 11).
Made-up 192.0.2.x devices, invented MACs; no network."""
from pathlib import Path

import pytest

from scanengine import likely_roles
from test_next494_id_rules import APPLE, GLOBAL, PRIVATE, dev, likely_of, role_of, _http

LIKELY = Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml"

NON_APPLE = ["Intel Corporate", "Hon Hai Precision Ind. Co.,Ltd.", ""]


@pytest.mark.parametrize("ports, vendor, macs, rule, label", [
    # the Apple card keeps both Apple labels
    ((5000, 7000), APPLE, (GLOBAL,), "apple-airplay", "Apple Mac or Apple TV (AirPlay)"),
    ((631, 7000), APPLE, (GLOBAL,), "apple-mac", "Apple computer (Mac)"),
    # non-Apple / no card: the 5000+7000 pair falls to the neutral receiver label
    ((5000, 7000), "Intel Corporate", (GLOBAL,), "airplay-receiver-ports", "AirPlay receiver"),
    ((5000, 7000), "Hon Hai Precision Ind. Co.,Ltd.", (GLOBAL,), "airplay-receiver-ports", "AirPlay receiver"),
    ((5000, 7000), "", (GLOBAL,), "airplay-receiver-ports", "AirPlay receiver"),
    # a private MAC is no Apple evidence: same neutral label, no Apple word
    ((5000, 7000), "Private MAC (randomized)", (PRIVATE,), "airplay-receiver-ports", "AirPlay receiver"),
    # the 631+7000 pair falls through to ipp-only (its neutral 631 label), never an Apple word
    ((631, 7000), "Intel Corporate", (GLOBAL,), "ipp-only", "Printer or print server (IPP)"),
    ((631, 7000), "Hon Hai Precision Ind. Co.,Ltd.", (GLOBAL,), "ipp-only", "Printer or print server (IPP)"),
    ((631, 7000), "", (GLOBAL,), "ipp-only", "Printer or print server (IPP)"),
    ((631, 7000), "Private MAC (randomized)", (PRIVATE,), "ipp-only", "Printer or print server (IPP)"),
], ids=["apple-pair", "apple-mac", "intel-pair", "honhai-pair", "nocard-pair", "private-pair",
        "intel-ipp", "honhai-ipp", "nocard-ipp", "private-ipp"])
def test_each_card_gets_the_label_its_evidence_supports(ports, vendor, macs, rule, label):
    hit = likely_of(dev(ports, vendor, macs))
    assert hit is not None and hit["rule"] == rule, hit
    assert hit["label"] == label
    if vendor != APPLE:
        # the label is the claim; the why may name Apple only in the negation "does not show Apple as the maker"
        assert "apple" not in hit["label"].lower(), hit
        assert "apple" not in hit["why"].lower().replace("does not show apple as the maker", ""), hit


@pytest.mark.parametrize("vendor", NON_APPLE, ids=["intel", "other-maker", "no-card"])
def test_the_airtunes_header_still_wins_on_a_non_apple_card_with_the_pair(vendor):
    """With the header read, 494's airplay-receiver-header is above the port pair: same neutral label, no flip back."""
    d = _http(dev((5000, 7000), vendor), "AirTunes/377.40.0")
    hit = likely_of(d)
    assert hit is not None and hit["rule"] == "airplay-receiver-header", hit
    assert hit["label"] == "AirPlay receiver"


@pytest.mark.parametrize("ports", [(5000, 7000), (631, 7000)])
def test_the_apple_card_rule_never_fires_on_a_private_mac_alone(ports):
    """494 Q1: a private (locally administered) MAC is not Apple evidence, whatever the vendor string says."""
    hit = likely_of(dev(ports, "Private MAC (randomized)", (PRIVATE,)))
    assert hit is None or hit["rule"] not in ("apple-airplay", "apple-mac", "apple-airplay-header"), hit


@pytest.mark.parametrize("ports", [(5000, 7000), (631, 7000)])
def test_the_likely_label_never_changes_the_firm_role(ports):
    for vendor, macs in ((APPLE, (GLOBAL,)), ("Intel Corporate", (GLOBAL,)), ("", (PRIVATE,)), ("", ())):
        d = dev(ports, vendor, macs)
        assert role_of(d) == "unknown"
        likely_of(d)
        assert d["role"] == "unknown"
        assert set(d.get("role_likely") or {}) <= {"rule", "label", "why", "source"}