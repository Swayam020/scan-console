"""NEXT 331a (pen 1 Dec, after laptop QA gap #1): a likely rule `pc-maker` for the card of a PC BRAND (Dell, HP Inc, LCFC (Lenovo's
laptops; the bare word Lenovo is in Motorola's and Lenovo's phone makers' names), ASUSTek, Micro-Star, Gigabyte, Acer), beside pc-nic (network-CHIP makers) and with its label "PC, laptop or server": a guess,
never a role, never "Windows". It holds when every open port is a Windows client's (135, 139, 445, 3389, 5040, 5357, 7680) or
none is open; HPE is not a PC brand. It reads no service, so S4 holds: a device the scanner judged fragile gets no label, and a
firewalled on-link Dell or Lenovo (bmc-maker), HP Inc (printer-maker) or ASUSTek (network-maker) with no TCP port open is judged
fragile by the real signatures, so it stays unlabelled; with a Windows client port open it is not fragile and gets the label,
but ASUSTek (network-maker spares only 135 or 3389, which port rules name first) stays fragile whatever else is open.
Addresses RFC 5737; MAC prefixes invented, global (second hex digit 0)."""
from pathlib import Path

import pytest

import test_autofragile as ta
from helpers import make_scope
from scanengine import autofragile, likely_roles
from scanengine.rules import load

REPO = Path(__file__).resolve().parents[1]
TABLE = REPO / "config" / "likely-roles.yml"
MAKERS = {
    "dell": "Dell Inc.", "hpinc": "HP Inc.", "lenovo": "Lenovo", "lcfc": "LCFC(HeFei) Electronics Technology co., ltd",
    "asus": "ASUSTek COMPUTER INC.", "msi": "Micro-Star INTL CO., LTD.", "gigabyte": "GIGA-BYTE TECHNOLOGY CO.,LTD.",
    "acer": "Acer Incorporated", "hpe": "Hewlett Packard Enterprise", "azurewave": "AzureWave Technology Inc.",
    "samsung": "Samsung Electronics Co.,Ltd", "intel": "Intel Corporate", "motorola": "Motorola Mobility LLC, a Lenovo Company",
    "italdata": "Italdata Ingegneria dell'Idea S.p.A.", "hptuners": "HP Tuners LLC", "acerperiph": "ACER PERIPHERALS, INC.",
    "gigacomm": "Giga-byte Communications Inc.", "dellemc": "Dell EMC", "delltech": "Dell Technologies", "acerinc": "Acer Inc.", "acercomp": "Acer Computer(Shanghai) Limited.",
    "dellonly": "Dell",
}
PREFIX = {k: f"0030{i:02X}" for i, k in enumerate(MAKERS)}
OUI = {p: MAKERS[k] for k, p in PREFIX.items()}
BRANDS = ("dell", "hpinc", "lcfc", "asus", "msi", "gigabyte", "acer")
FRAGILE_BRANDS = {"dell": "bmc-maker", "lenovo": "bmc-maker", "hpinc": "printer-maker", "asus": "network-maker"}


def _rules():
    rules, errors = likely_roles.load(TABLE)
    assert not errors
    return rules


def _dev(maker, ports=(), fragile=False):
    return {"id": "192.0.2.80", "ips": ["192.0.2.80"], "role": "unknown", "vendor": MAKERS[maker], "fragile": fragile,
            "macs": [f"00:30:00:00:00:{len(maker):02x}"],
            "ports": [{"port": p, "proto": "tcp", "service": "", "product": ""} for p in ports]}


def _label(d):
    likely_roles.assign([d], _rules(), judged=True, auto_fragile={}, site_fragile=())
    return (d.get("role_likely") or {}).get("rule")


def _judged_fragile(tmp_path, maker, ports):
    """The real signatures (config/rules.yml) on one on-link host with this maker's card: its first signature or None."""
    p = PREFIX[maker]
    ta.write_run(tmp_path, [{"ip": "192.0.2.80", "mac": f"{p[0:2]}:{p[2:4]}:{p[4:6]}:00:00:01", "family": "windows"}],
                 {"192.0.2.80": list(ports)})
    got = autofragile.classify(tmp_path, OUI, make_scope(["192.0.2.0/24"]), load(REPO / "config" / "rules.yml"), extra_only=())
    return (got.get("192.0.2.80") or {}).get("signature")


# --- the rule ------------------------------------------------------------------------------------------------------------

def test_the_rule_reuses_pc_nics_label_and_sits_after_it():
    rules = {r.id: r for r in _rules()}
    ids = [r.id for r in _rules()]
    assert rules["pc-maker"].label == rules["pc-nic"].label == "PC, laptop or server"
    assert ids.index("pc-nic") + 1 == ids.index("pc-maker") < ids.index("phone-or-tv")
    assert "windows" not in rules["pc-maker"].label.lower()
    assert "judgement:" in rules["pc-maker"].source
    assert not likely_roles.PORT_HINTS & set(rules["pc-maker"].when)          # reads no service: S4 applies
    assert rules["pc-maker"].fragile_ok == ()                                   # review 3da01fa6 #2: never lifts S4


@pytest.mark.parametrize("maker", BRANDS)
@pytest.mark.parametrize("ports", [(139,), (5357,), (7680,), (5040, 139)], ids=["139", "5357", "7680", "5040+139"])
def test_a_brand_with_windows_client_ports_is_labelled(maker, ports):
    assert _label(_dev(maker, ports)) == "pc-maker"


@pytest.mark.parametrize("maker", ("lcfc", "msi", "gigabyte", "acer", "acerinc", "acercomp"))
def test_a_brand_no_signature_reads_with_no_port_is_labelled(maker):
    assert _label(_dev(maker)) == "pc-maker"


@pytest.mark.parametrize("maker, ports, want", [
    ("dell", (22,), None),               # not a Windows client shape (and the linux role takes it first in a run)
    ("acer", (80,), None),
    ("gigabyte", (139, 8080), None),     # one other port is enough
    ("hpe", (139,), None),               # HPE is not a PC brand (the pen: HP Inc only)
    ("hpe", (), None),
    ("azurewave", (), None),             # pen (3): AzureWave modules are in IoT gear too
    ("azurewave", (3306,), None),
    ("samsung", (), "phone-or-tv"),      # unchanged
    ("lenovo", (139,), None),            # the bare Lenovo word is not in the list (phones and tablets carry it)
    ("motorola", (139,), None),
    ("italdata", (), None),              # review 3da01fa6: "dell'Idea" holds the word Dell; the rule names Dell's own names
    ("hptuners", (), None),              # "HP Inc", never the bare HP
    ("acerperiph", (), None),            # Acer's peripheral arm, not its PCs
    ("gigacomm", (), None),              # GIGA-BYTE's phone arm
    ("intel", (), "pc-nic"),             # unchanged: the chip maker's rule comes first
    ("dell", (135, 139), "windows-rpc"), # a port rule first, unchanged
])
def test_not_labelled_by_it(maker, ports, want):
    assert _label(_dev(maker, ports)) == want


@pytest.mark.parametrize("maker", ("dellemc", "delltech", "acerinc", "acercomp"))   # delltech: 331a r1 review nit C
def test_the_brands_other_registry_names_are_labelled(maker):
    assert _label(_dev(maker, (139,))) == "pc-maker"


def test_the_one_registrant_named_just_dell_is_left_out():
    """Review 3da01fa6 #1: the names list drops the one prefix registered as plain "Dell" (accepted, a guess)."""
    assert _label(_dev("dellonly", (139,))) is None


def test_a_fragile_device_gets_no_label():
    for maker in BRANDS:
        assert _label(_dev(maker, (139,), fragile=True)) is None, maker


# --- S4 against the real signatures (pen: fragile brands stay fragile) ----------------------------------------------------

@pytest.mark.parametrize("maker", sorted(FRAGILE_BRANDS))
def test_a_firewalled_brand_the_signatures_read_stays_fragile_and_unlabelled(tmp_path, maker):
    assert _judged_fragile(tmp_path, maker, []) == FRAGILE_BRANDS[maker]
    assert _label(_dev(maker, fragile=True)) is None


@pytest.mark.parametrize("maker", [m for m in BRANDS if m != "asus"])
def test_with_a_windows_client_port_no_signature_reads_it(tmp_path, maker):
    assert _judged_fragile(tmp_path, maker, [139]) is None
    assert _label(_dev(maker, (139,))) == "pc-maker"


@pytest.mark.parametrize("ports", [[139], [5040], [5357], [7680], [139, 445]])
def test_asustek_stays_network_maker_fragile_unless_135_or_3389_is_open(tmp_path, ports):
    """network-maker spares a device only with 135 or 3389 open (its ports_none), and then a port rule names it first
    (windows-rpc, the windows role); so on-link the ASUSTek word labels nothing today, kept for a rules change (pen's list)."""
    assert _judged_fragile(tmp_path, "asus", ports) == "network-maker"


@pytest.mark.parametrize("maker", ("lcfc", "msi", "gigabyte", "acer"))
def test_the_others_with_no_port_are_not_fragile(tmp_path, maker):
    assert _judged_fragile(tmp_path, maker, []) is None
