"""R6 (research/notes/R6-oui-vendor-strings.md): the fragile vendor rows against real IEEE MA-L
organisation names, exactly as oui.csv prints them. Substring hits on other makers' names are
dropped (zte, avm, dell, hewlett, sharp), and makers the registry holds under their own names are
added. Each signature is judged on its own `when`, then the first match over the whole ruleset."""
from pathlib import Path

import pytest

from scanengine.rules import fragile_hit, load

RULES = load(Path(__file__).resolve().parents[1] / "config" / "rules.yml")
WHEN = {s.id: s.when for s in RULES.fragile}


def device(vendor: str, ports=(80, 443)) -> dict:
    return {"ports": [{"port": p, "proto": "tcp"} for p in ports], "macs": ["m"], "vendor": vendor}


def first(vendor: str, ports=(80, 443)) -> str | None:
    """The first built-in signature that fires, in the ruleset's order (classify's own order)."""
    d = device(vendor, ports)
    return next((s.id for s in RULES.fragile if fragile_hit(d, s.when)), None)


@pytest.mark.parametrize("sig,vendor,ports", [
    # substring hits that are not the maker the term names
    ("network-maker", "Shenztech Ltd", ()),
    ("network-maker", "Hella Sonnen- und Wetterschutztechnik GmbH", ()),
    ("network-maker", "Navman New Zealand", ()),
    ("bmc-maker", "Modelleisenbahn GmbH", (80, 443)),
    ("bmc-maker", "DellKing Industrial Co., Ltd", (80, 443)),
    ("bmc-maker", "Italdata Ingegneria dell'Idea S.p.A.", (80, 443)),
    ("printer-maker", "Hewlett Packard Enterprise", (80, 443)),
    ("printer-maker", "Zhuhai Raysharp Technology Co.,Ltd", (80, 443)),
    ("printer-maker", "NewSharp Technology(SuZhou)Co,Ltd", (80, 443)),
    ("printer-maker", "HISHARP", (80, 443)),
])
def test_a_substring_of_another_makers_name_no_longer_fires(sig, vendor, ports):
    assert fragile_hit(device(vendor, ports), WHEN[sig]) is None


@pytest.mark.parametrize("sig,vendor,ports", [
    # the real makers the tightened terms keep
    ("network-maker", "zte corporation", ()),
    ("network-maker", "AVM GmbH", ()),
    ("network-maker", "AVM Audiovisuelles Marketing und Computersysteme GmbH", ()),
    ("bmc-maker", "Dell Inc.", (443,)),
    ("bmc-maker", "Dell EMC", (443,)),
    ("bmc-maker", "Dell Technologies", (443,)),
    ("bmc-maker", "Hewlett Packard Enterprise", (443, 5900)),
    ("printer-maker", "Hewlett Packard", (80,)),
    ("printer-maker", "HP Inc.", (80,)),
    ("printer-maker", "SHARP Corporation", (80,)),
    ("printer-maker", "SHARP CORPORATION", (80,)),
    # makers the registry holds that the rows did not name (R6 §1)
    ("printer-maker", "Oki Electric Industry Co., Ltd.", (80,)),
    ("printer-maker", "FUJIFILM Business Innovation Corp.", (80,)),
    ("printer-maker", "Zhuhai Pantum Electronics Co., Ltd.", (80,)),
    ("printer-maker", "Zebra Technologies Inc.", (80,)),
    ("camera-maker", "Honeywell Video Systems", (80, 8000)),
    ("camera-maker", "Zhuhai Raysharp Technology Co.,Ltd", (80, 8000)),
    ("network-maker", "Digisol Systems Limited", (80,)),
    ("network-maker", "Smartlink Network Systems Limited", (80,)),
    ("network-maker", "Syrotech Networks. Ltd.", (80,)),
    ("network-maker", "Hillstone Networks Inc", (443,)),
    ("network-maker", "Sangfor Technologies Inc.", (443,)),
    ("network-maker", "Edimax Technology Co. Ltd.", (80,)),
    ("network-maker", "PLANET Technology Corporation", (80,)),
    ("network-maker", "TRENDnet, Inc.", (80,)),
    ("network-maker", "Genexis B.V.", (80,)),
    ("network-maker", "UAB TELTONIKA NETWORKS", (80,)),
    ("network-maker", "Shenzhen Skyworth Digital  Technology  CO., Ltd", (80,)),
])
def test_a_real_maker_name_fires(sig, vendor, ports):
    assert fragile_hit(device(vendor, ports), WHEN[sig]) is not None


def test_an_hpe_host_with_only_web_ports_is_a_bmc_not_a_printer():
    """Still fragile, now for the right reason: HPE's OUIs are servers and Aruba gear."""
    assert first("Hewlett Packard Enterprise") == "bmc-maker"


def test_a_raysharp_recorder_is_a_camera():
    assert first("Zhuhai Raysharp Technology Co.,Ltd", (80, 8000)) == "camera-maker"


@pytest.mark.parametrize("vendor", ["Shenzhen All-Smartlink Technology Co.,Ltd.",
                                    "Planet Innovation Pty Ltd"])
def test_a_near_name_is_not_a_network_maker(vendor):
    assert fragile_hit(device(vendor, (80,)), WHEN["network-maker"]) is None


@pytest.mark.parametrize("ports", [(80, 443), (80,), (443, 8080), ()])
def test_the_oui_both_office_printers_and_pcs_carry_is_in_no_maker_row(ports):
    """R6 (d): office printers and Windows PCs both carry this Foxconn-group OUI, so no maker row
    may name it; printers are caught by their ports."""
    d = device("CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.", ports)
    rows = [s.id for s in RULES.fragile if s.id.endswith("-maker") and s.id != "embedded-unknown-maker"]
    assert rows and all(fragile_hit(d, WHEN[r]) is None for r in rows)


@pytest.mark.parametrize("vendor,ports", [
    # R6 review must-fix 1: embedded network/OT gear that the old bare `zte` term caught by
    # accident; dropping it must not loosen their mark (a modem with ssh + TR-069 open, TTL 64)
    ("Aztech Electronics Pte Ltd", (22, 7547)),
    ("Naztec, Inc.", (22, 7547)),
    ("Aztek Networks, Inc.", (22, 7547)),
    ("ZTEC Instruments, Inc.", (22, 7547)),
    # should-fix 2: the embedded row's not-list `dell` must not exclude "dell'Idea" (card readers)
    ("Italdata Ingegneria dell'Idea S.p.A.", (80, 443)),
])
def test_a_maker_the_old_terms_caught_by_accident_stays_fragile(vendor, ports):
    assert first(vendor, ports) is not None


@pytest.mark.parametrize("vendor", ["Dell Inc.", "Dell EMC", "Dell Technologies"])
def test_dell_itself_is_still_excluded_from_the_embedded_row(vendor):
    assert fragile_hit(device(vendor, (80, 443)), WHEN["embedded-unknown-maker"]) is None


# R6 re-review minor 1: every IEEE org the OLD bare terms (zte, avm, dell, hewlett, sharp) matched
# (research/sources/R6-oui-vendor-strings.txt; the zte list is cut at 12 of 13 there), each either
# still fragile on ports its old row fired on, or dropped ON PURPOSE (another maker's name, not
# fragile gear, one OUI each; R6 note + review). A later term change that drops one of the kept
# makers, or an org added to neither list, fails here.
NET, BMC, PRN, CAM, EMB = ("network-maker", "bmc-maker", "printer-maker", "camera-maker",
                          "embedded-unknown-maker")
# org -> (ports its old row fired on, the signature that must catch it now). The signature is
# pinned, not just "some row": on web ports embedded-unknown-maker catches any unknown vendor, so
# a bare "still fragile" would not notice a printer term being dropped (follow-up re-review).
STILL_FRAGILE = {
    "zte corporation": ((22, 7547), NET), "Aztech Electronics Pte Ltd": ((22, 7547), NET),
    "ZTEC Instruments, Inc.": ((22, 7547), NET), "Naztec, Inc.": ((22, 7547), NET),
    "Aztek Networks, Inc.": ((22, 7547), NET),
    "AVM Audiovisuelles Marketing und Computersysteme GmbH": ((22, 7547), NET),
    "AVM GmbH": ((22, 7547), NET), "AVM ELECTRONICS PTE LTD": ((22, 7547), NET),
    "Dell Inc.": ((22, 5900), BMC), "Dell EMC": ((22, 5900), BMC),
    "Dell Technologies": ((22, 5900), BMC), "Dell": ((22, 5900), BMC),
    "Italdata Ingegneria dell'Idea S.p.A.": ((80, 443), EMB),
    "Hewlett Packard Enterprise": ((80, 443), BMC), "Hewlett Packard": ((80, 443), PRN),
    "SHARP Corporation": ((80, 443), PRN), "SHARP CORPORATION": ((80, 443), PRN),
    "SHARP Corporation.": ((80, 443), PRN),
    "Zhuhai Raysharp Technology Co.,Ltd": ((80, 443), CAM),
    "NewSharp Technology(SuZhou)Co,Ltd": ((80, 443), EMB), "HISHARP": ((80, 443), EMB),
}
DROPPED_ON_PURPOSE = {
    "Shenztech Ltd", "PRIZOR VIZTECH LIMITED", "Kaztek Systems",
    "Hella Sonnen- und Wetterschutztechnik GmbH", "Aztek, Inc.", "Aztech Associates Inc.",
    "AZTEQ Mobile", "Navman New Zealand", "Modelleisenbahn GmbH", "DellKing Industrial Co., Ltd",
}
OLD_TERMS = ("zte", "avm", "dell", "hewlett", "sharp")


def test_every_old_match_is_kept_or_dropped_on_purpose():
    orgs = set(STILL_FRAGILE) | DROPPED_ON_PURPOSE
    assert not set(STILL_FRAGILE) & DROPPED_ON_PURPOSE
    assert all(any(t in o.lower() for t in OLD_TERMS) for o in orgs)


@pytest.mark.parametrize("vendor,ports,sig", sorted((v, p, g) for v, (p, g) in STILL_FRAGILE.items()))
def test_an_old_match_that_is_fragile_gear_stays_fragile(vendor, ports, sig):
    assert first(vendor, ports) == sig
