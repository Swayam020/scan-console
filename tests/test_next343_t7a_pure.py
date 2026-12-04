"""NEXT 343 T7a-1, the pure parts in tiers.py (spec v6 §1, v6.1 §A; T6 r2 spec note
docs/superpowers/specs/2026-12-03-343-t6-r2-entry-allowed-amendment.md, pen rulings T6-R1-RULINGS-3D + 3 Dec SHOULD-1):

- EMBEDDED_LIVE: the infrastructure-only ceiling, a built-in constant, False; nothing outside tiers.py assigns it and no
  config, site, engagement, CLI or form key names it (I-CEIL-11).
- embedded_hold(device, signatures, ruleset): the class that holds the device (camera, printer, voip, bmc, or "embedded"
  for a hold with no class), on the signatures alone, before the most-cautious rule (v6.1 A.2: camera-ports + power-maker
  is held, I-CEIL-5); None when nothing holds. HOLD_WHY: A.9's words by class.
- SIGNATURE_CLASS: every built-in fragile_tiers signature id -> its template class or None, both ways.
- earning_class(device, signatures, ruleset, decision, *, hv_confirmed): the ONE class of the signatures that earned the
  decided tier; two or more classes, an unmapped signature, a decision rule other than 3 or a tier with no templates:
  None. Never raises. Pinned crossings: Hikvision 80+9100, Grandstream 554+5060, Fortinet 22+8006 hv-confirmed.
- promoted_class(pattern, tier): after a promotion, the known product's class alone (when it earns that tier).
- template_basis(tier, earned, product_ids): True only when `earned` earns `tier` and every known product's class IS
  `earned` (pen 3 Dec: _device counts a product's pairs by tier, not by earned, so the guard checks they agree).
Documentation addresses only."""
import ast
from pathlib import Path

import pytest

from scanengine import tiers
from scanengine.rules import load
from scanengine.tiers import Decision

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
MAC = "00:20:00:00:00:01"
FORTINET, ZYXEL, TPLINK = "Fortinet, Inc.", "Zyxel Communications Corporation", "TP-LINK TECHNOLOGIES CO.,LTD."
HIKVISION, APC, UBIQUITI = "Hangzhou Hikvision Digital Technology Co.,Ltd.", "American Power Conversion Corp", "Ubiquiti Inc"
GRANDSTREAM, BROTHER, DELL = "Grandstream Networks, Inc.", "Brother Industries, LTD.", "Dell Inc."
YEALINK, ACME, HPINC = "Yealink(Xiamen) Network Technology Co.,Ltd.", "Acme Widgets Ltd", "HP Inc."


def dev(ports, vendor=None, ip="192.0.2.10"):
    """An inventory-shaped device (as tests/test_next343_tiers.py's dev: the keys the rules read)."""
    on_link = vendor is not None
    return {"id": ip, "ips": [ip], "ports": [{"port": p, "proto": "tcp", "product": ""} for p in ports],
            "vendor": vendor if on_link else "", "macs": [MAC] if on_link else [], "os_family_guess": "unix-like",
            "ttl_families": ["unix-like"], "names": {"netbios": None, "rdp": None, "tls": []}, "role": None,
            "hypervisor": None}


def sigs(device):
    from scanengine.autofragile import fragile_hit
    return tuple(s.id for s in RS.fragile if fragile_hit(device, s.when) is not None)


def earned(device, hv=False):
    s = sigs(device)
    return tiers.earning_class(device, s, RS, tiers.decide(device, s, RS, hv_confirmed=hv), hv_confirmed=hv)


# --- the ceiling constant (I-CEIL-11) --------------------------------------------------------------------------------------
def test_the_ceiling_holds_embedded_live_is_false():
    assert tiers.EMBEDDED_LIVE is False


def _py_files():
    for root in ("scanengine", "app"):
        yield from (REPO / root).rglob("*.py")
    yield from REPO.glob("*.py")


def test_nothing_outside_tiers_assigns_embedded_live():
    bad = []
    for f in _py_files():
        if f == REPO / "scanengine" / "tiers.py":
            continue
        text = f.read_text()
        if "EMBEDDED_LIVE" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            targets = []
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
                targets = [node.target]
            for t in targets:
                if (isinstance(t, ast.Attribute) and t.attr == "EMBEDDED_LIVE") or (
                        isinstance(t, ast.Name) and t.id == "EMBEDDED_LIVE"):
                    bad.append(f"{f}:{node.lineno}")
            if isinstance(node, ast.Call) and any(isinstance(a, ast.Constant) and a.value == "EMBEDDED_LIVE"
                                                  for a in node.args):
                bad.append(f"{f}:{node.lineno} (a call naming it)")
    assert not bad, bad


def test_in_tiers_it_is_assigned_once_to_false():
    tree = ast.parse((REPO / "scanengine" / "tiers.py").read_text())
    hits = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "EMBEDDED_LIVE" for t in n.targets)]
    assert len(hits) == 1 and isinstance(hits[0].value, ast.Constant) and hits[0].value.value is False


def test_no_setting_names_the_ceiling():
    """No config, site, engagement, CLI or form key can lift it (v6.1 A.8)."""
    names = ("embedded_live", "embedded-live", "EMBEDDED_LIVE")
    found = []
    for f in [*(REPO / "config").rglob("*"), *(REPO / "app").rglob("*"), *(REPO / "scanengine").rglob("*.py")]:
        if not f.is_file() or f == REPO / "scanengine" / "tiers.py" or f.suffix in (".pyc",):
            continue
        try:
            text = f.read_text()
        except UnicodeDecodeError:
            continue
        if f.suffix != ".py" and any(n in text for n in names):
            found.append(str(f))
        if f.suffix == ".py" and any(f'"{n}"' in text or f"'{n}'" in text or f"--{n}" in text for n in names):
            found.append(str(f))
    assert not found, found


# --- the hold, on the signatures alone (A.2, I-CEIL-1, -5, -14) ---------------------------------------------------------------
@pytest.mark.parametrize("device, held", [
    (dev([80, 554], HIKVISION), "camera"),                 # I-CEIL-1 camera maker
    (dev([80, 554], APC), "camera"),                       # I-CEIL-5: camera-ports + power-maker: held, not truly_fragile
    (dev([22, 554], UBIQUITI), "camera"),                  # I-CEIL-14: network-device role maker with 554
    (dev([22, 554], FORTINET), "camera"),
    (dev([80, 9100], BROTHER), "printer"),
    (dev([80, 5060], YEALINK), "voip"),
    (dev([22, 443], DELL), "bmc"),
    (dev([22], FORTINET), None),                           # I-CEIL-3: network-maker + SSH: not held
    (dev([22, 8006], ACME), None),
    (dev([22, 80], TPLINK), None),
    (dev([631], None), None),                              # 631 alone, off the link: no printer
])
def test_the_hold_names_the_class_that_holds(device, held):
    assert tiers.embedded_hold(device, sigs(device), RS) == held


def test_the_hold_ignores_the_most_cautious_rule():
    device = dev([80, 554], APC)
    assert tiers.decide(device, sigs(device), RS).tier == tiers.TRULY_FRAGILE      # what v6 would give
    assert tiers.embedded_hold(device, sigs(device), RS) == "camera"               # held all the same


def test_two_embedded_classes_still_hold():
    device = dev([554, 5060], GRANDSTREAM)
    assert tiers.embedded_hold(device, sigs(device), RS) in ("camera", "voip", "embedded")


def test_an_unreadable_device_raises_for_the_guard_to_hold():
    with pytest.raises(Exception):
        tiers.embedded_hold({"ports": "x"}, ("camera-ports",), RS)


def test_the_hold_words_are_a9s():
    assert dict(tiers.HOLD_WHY) == {
        "camera": "left alone: camera checks are not switched on yet",
        "printer": "left alone: printer checks are not switched on yet",
        "voip": "left alone: phone checks are not switched on yet",
        "bmc": "left alone: server management card checks are not switched on yet",
        "embedded": "left alone: embedded device checks are not switched on yet",
    }


# --- SIGNATURE_CLASS, both ways against rules.yml fragile_tiers ---------------------------------------------------------------
def test_signature_class_names_exactly_the_built_in_tier_table():
    assert set(tiers.SIGNATURE_CLASS) == set(RS.tiers)
    assert all(v is None or v in tiers.TEMPLATE_CLASSES for v in tiers.SIGNATURE_CLASS.values())


def test_signature_class_is_read_only():
    with pytest.raises(TypeError):
        tiers.SIGNATURE_CLASS["camera-ports"] = "network"


def test_signature_class_pinned_whole():
    assert dict(tiers.SIGNATURE_CLASS) == {
        "printer-ports": "printer", "printer-maker": "printer", "camera-ports": "camera", "camera-maker": "camera",
        "ot-ics-ports": None, "ot-ics-melsec": None, "medical-ports": None, "medical-maker": None, "ot-maker": None,
        "hypervisor-esxi-auth": "hypervisor", "hypervisor-esxi-slp": None, "hypervisor-vcenter": "hypervisor",
        "hypervisor-proxmox": "hypervisor", "bmc-maker": "bmc", "power-maker": None, "voip-maker": "voip",
        "network-bgp": "network", "network-maker": "network", "embedded-ttl": None, "embedded-telnet": None,
        "embedded-unknown-maker": None}


def test_a_class_earns_the_tier_its_rules_yml_row_earns():
    row_tier = {"printer": tiers.EMBEDDED, "embedded": tiers.EMBEDDED, "network": tiers.INFRASTRUCTURE,
                "hypervisor": tiers.INFRASTRUCTURE}
    for sig, cls in tiers.SIGNATURE_CLASS.items():
        if cls is not None:
            assert tiers.CLASS_TIER[cls] == row_tier[RS.tiers[sig]], sig
        else:
            assert RS.tiers[sig] in ("ot_medical", "nothing", "truly_fragile"), sig


# --- earning_class: the ONE class, or nothing ---------------------------------------------------------------------------------
@pytest.mark.parametrize("device, hv, want", [
    (dev([22], FORTINET), False, "network"),
    (dev([22], ZYXEL), False, "network"),
    (dev([22, 8006], ACME), True, "hypervisor"),
    (dev([80, 554], HIKVISION), False, "camera"),          # camera-ports + camera-maker: one class
    (dev([80, 9100], BROTHER), False, "printer"),
    (dev([80, 5060], YEALINK), False, "voip"),
    (dev([22, 443], DELL), False, "bmc"),
    (dev([22, 8006], FORTINET), False, "network"),         # the hypervisor row earned nothing: one class
])
def test_one_earning_class(device, hv, want):
    assert earned(device, hv) == want


@pytest.mark.parametrize("device, hv", [
    (dev([80, 9100], HIKVISION), False),                   # printer-ports + camera-maker
    (dev([554, 5060], GRANDSTREAM), False),                # camera-ports + voip-maker
    (dev([22, 8006], FORTINET), True),                     # hypervisor-proxmox + network-maker
])
def test_the_three_crossings_give_nothing(device, hv):
    assert earned(device, hv) is None


@pytest.mark.parametrize("device", [dev([22, 80], TPLINK), dev([631], None), dev([22, 8006], ACME), dev([22, 502], ACME)])
def test_no_class_when_nothing_was_earned(device):
    assert earned(device) is None                          # rule 4 truly_fragile, or rule 1 OT leave_alone


def test_power_maker_earns_no_class():
    assert earned(dev([80], APC)) is None


def test_an_unmapped_signature_gives_nothing(monkeypatch):
    table = dict(tiers.SIGNATURE_CLASS)
    del table["network-maker"]
    monkeypatch.setattr(tiers, "SIGNATURE_CLASS", table)
    assert earned(dev([22], FORTINET)) is None


def test_a_decision_not_of_rule_3_gives_nothing():
    device = dev([22], FORTINET)
    s = sigs(device)
    for d in (Decision(tiers.INFRASTRUCTURE, 5, "promoted", False), Decision(tiers.TRULY_FRAGILE, 4, "x", True),
              Decision(tiers.LEAVE_ALONE, 1, "x", False), Decision(tiers.EMBEDDED, 3, "x", False)):
        assert tiers.earning_class(device, s, RS, d, hv_confirmed=False) is None


@pytest.mark.parametrize("bad", [None, "x", 3, object()])
def test_earning_class_never_raises(bad):
    assert tiers.earning_class(bad, bad, RS, bad, hv_confirmed=False) is None
    assert tiers.earning_class(dev([22], FORTINET), ("network-maker",), bad, Decision(tiers.INFRASTRUCTURE, 3, "x", False),
                               hv_confirmed=False) is None


# --- after a promotion; the guard's agreement check ------------------------------------------------------------------------
@pytest.mark.parametrize("pattern, tier, want", [
    ("net-fortigate", tiers.INFRASTRUCTURE, "network"), ("hv-esxi", tiers.INFRASTRUCTURE, "hypervisor"),
    ("cam-axis", tiers.EMBEDDED, "camera"), ("prn-hp-ews", tiers.EMBEDDED, "printer"),
    ("cam-axis", tiers.INFRASTRUCTURE, None), ("hv-esxi", tiers.EMBEDDED, None), ("nope", tiers.EMBEDDED, None),
    (None, tiers.EMBEDDED, None), ("cam-axis", None, None),
])
def test_after_a_promotion_the_products_class_alone(pattern, tier, want):
    assert tiers.promoted_class(pattern, tier) == want


@pytest.mark.parametrize("tier, earned_, ids, want", [
    (tiers.INFRASTRUCTURE, "network", (), True),
    (tiers.INFRASTRUCTURE, "network", ("net-fortigate",), True),
    (tiers.INFRASTRUCTURE, "hypervisor", ("hv-esxi",), True),
    (tiers.EMBEDDED, "camera", ("cam-hikvision-server",), True),
    (tiers.EMBEDDED, "printer", ("cam-hikvision-server",), False),      # the pen's pin: a camera product, earned printer
    (tiers.INFRASTRUCTURE, "network", ("hv-esxi",), False),
    (tiers.INFRASTRUCTURE, "hypervisor", ("net-fortigate",), False),
    (tiers.INFRASTRUCTURE, "network", ("net-fortigate", "hv-esxi"), False),
    (tiers.INFRASTRUCTURE, "network", ("no-such-pattern",), False),
    (tiers.INFRASTRUCTURE, None, (), False),
    (tiers.INFRASTRUCTURE, "camera", (), False),
    (tiers.EMBEDDED, "network", (), False),
    (tiers.TRULY_FRAGILE, "network", (), False),
    ("x", "network", (), False),
    (tiers.INFRASTRUCTURE, "network", "net-fortigate", False),         # a str is not a list of ids
    (tiers.INFRASTRUCTURE, "network", None, False),
])
def test_template_basis_needs_the_earning_class_and_every_known_product_to_agree(tier, earned_, ids, want):
    assert tiers.template_basis(tier, earned_, ids) is want


def test_template_basis_never_raises():
    class Boom:
        def __iter__(self):
            raise RuntimeError("x")
    assert tiers.template_basis(tiers.INFRASTRUCTURE, "network", Boom()) is False


def test_a_class_of_another_tier_is_never_the_earning_class(monkeypatch):
    """Mutant A07: even if a class row named another tier's class, earning_class gives nothing."""
    table = dict(tiers.SIGNATURE_CLASS)
    table["network-maker"] = "camera"
    monkeypatch.setattr(tiers, "SIGNATURE_CLASS", table)
    assert earned(dev([22], FORTINET)) is None
