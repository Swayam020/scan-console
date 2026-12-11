"""NEXT 343 T1 (FRAGILE-TIERS-1N, spec v6 §1.2-§1.4, §7): scanengine/tiers.py, the pure tier judgement the guard alone will
call. Shadow mode: FRAGILE_TIERS_ON is False and nothing probes by tier.

What is pinned here:
- §1.3's order (one test walks it rule by rule): forced leave_alone (caller's reason, unreadable signatures, a signature the
  built-in table does not name, OT/medical without fragile_ot_light) > forced truly_fragile (OT/medical under
  fragile_ot_light) > the most cautious earned tier > nothing earned = truly_fragile; then the light-read verdicts (§1.4):
  OT/medical text, then old embedded software, then the one promotion (rule-4 devices only); a tier only moves toward caution.
- I3 (built-in only: a site-layered ruleset is refused, a site signature earns nothing), I6 (port-only signatures earn
  nothing without the guard's own hypervisor record or the network-device role; no server maker counts for a hypervisor
  row), I7 (forced signal and OT text block promotion; old software is judged before promotion), I16 (unknown-network
  fixtures, at least three makers per tier, off-link devices too), the run.json-side half of I1 (a device's recorded
  `hypervisor` and `role` are never read), the T1 half of I5 (FRAGILE_TIERS_ON pinned False), and the importer/purity pin.
- [J, fail closed] a condition a row needs (the network-device role, a printer job port) must hold on the device's full
  port list AND on its confirmed ports alone: an unconfirmed port never raises a tier.
Synthetic RFC 5737 addresses; maker names as the IEEE registry prints them; made-up MACs."""
import ast
import dataclasses
import re
from pathlib import Path

import pytest

from scanengine import tiers
from scanengine.rules import RoleRule, fragile_hit, load, load_layers
from scanengine.tiers import (EMBEDDED, INFRASTRUCTURE, LEAVE_ALONE, TIERS, TRULY_FRAGILE, Decision, Reads,
                              TierError)

REPO = Path(__file__).resolve().parents[1]
CONFIG_RULES = REPO / "config" / "rules.yml"
RS = load(CONFIG_RULES)
MAC = "00:10:00:00:00:01"

NETGEAR = "NETGEAR"
ZYXEL = "Zyxel Communications Corporation"
DRAYTEK = "DrayTek Corp."
UBIQUITI = "Ubiquiti Inc"
JUNIPER = "Juniper Networks"
CISCO = "Cisco Systems, Inc"
TPLINK = "TP-LINK TECHNOLOGIES CO.,LTD."
TENDA = "Tenda Technology Co.,Ltd.Dongguan branch"
DLINK = "D-Link International"
APPLE = "Apple, Inc."
DELL = "Dell Inc."
HPE = "Hewlett Packard Enterprise"
LENOVO = "Lenovo"
SUPERMICRO = "Super Micro Computer, Inc."
HIKVISION = "Hangzhou Hikvision Digital Technology Co.,Ltd."
AXIS = "Axis Communications AB"
BROTHER = "Brother industries, LTD."
HPINC = "HP Inc."
KYOCERA = "KYOCERA Corporation"
YEALINK = "YEALINK(XIAMEN) NETWORK TECHNOLOGY CO.,LTD."
APC = "AMERICAN POWER CONVERSION CORP"
ACME = "Acme Widgets Ltd"                      # a maker no list names


def dev(ports=(), vendor="", on_link=True, unconfirmed=(), families=(), ip="192.0.2.10", **extra) -> dict:
    """An inventory-shaped device (inventory.build's keys that the rules read)."""
    rows = [{"port": p, "proto": "tcp", "product": ""} for p in ports]
    rows += [{"port": p, "proto": "tcp", "product": "", "unconfirmed": True} for p in unconfirmed]
    return {"id": ip, "ips": [ip], "macs": [MAC] if on_link else [], "vendor": vendor if on_link else "",
            "os_family_guess": (families or (None,))[0], "ttl_families": list(families),
            "names": {"netbios": None, "rdp": None, "tls": []}, "ports": rows, "hypervisor": None, "role": None,
            **extra}


def sigs(device, ruleset=RS) -> tuple:
    """The signatures the classifier records for `device` (autofragile.judged_devices' first view), in ruleset order."""
    return tuple(s.id for s in ruleset.fragile if fragile_hit(device, s.when) is not None)


def judge(device, **kw) -> Decision:
    return tiers.decide(device, sigs(device), RS, **kw)


def tier(device, **kw) -> str:
    return judge(device, **kw).tier


# --- shadow mode and the constants ---------------------------------------------------------------------------------

def test_fragile_tiers_are_on():
    """T11 flipped it (shadow mode, I5, was False until then); the doors still read it at call time, so a test of shadow
    behaviour monkeypatches it False."""
    assert tiers.FRAGILE_TIERS_ON is True


def test_the_tiers_deepest_first():
    assert TIERS == ("infrastructure", "embedded", "truly_fragile", "leave_alone")
    assert (INFRASTRUCTURE, EMBEDDED, TRULY_FRAGILE, LEAVE_ALONE) == TIERS


def test_most_cautious_and_cap_only_ever_lower():
    for a in TIERS:
        for b in TIERS:
            got = tiers.cap(a, b)
            assert TIERS.index(got) == max(TIERS.index(a), TIERS.index(b))
            assert tiers.most_cautious([a, b]) == got
    assert tiers.cap(INFRASTRUCTURE, TRULY_FRAGILE) == TRULY_FRAGILE
    assert tiers.cap(LEAVE_ALONE, INFRASTRUCTURE) == LEAVE_ALONE


@pytest.mark.parametrize("bad", ["Infrastructure", "deep", "", None, 0, ["embedded"]])
def test_an_unknown_tier_is_refused_everywhere(bad):
    with pytest.raises(TierError):
        tiers.caution(bad)
    with pytest.raises(TierError):
        tiers.cap(INFRASTRUCTURE, bad)
    with pytest.raises(TierError):
        tiers.cap(bad, LEAVE_ALONE)
    with pytest.raises(TierError):
        tiers.most_cautious([EMBEDDED, bad])


def test_most_cautious_of_nothing_is_refused():
    with pytest.raises(TierError):
        tiers.most_cautious([])


# --- §1.3: the order, pinned rule by rule ----------------------------------------------------------------------------

def test_the_order_of_section_1_3_rule_by_rule():
    """One device gains a stronger signal at each step; each step's rule beats every later one. Rule 6: after the
    decision a tier only moves toward caution, except the one promotion of a rule-4 device."""
    netgear_ssh = dev([22], NETGEAR)
    # rule 3: earned, network-device role -> infrastructure
    d = judge(netgear_ssh)
    assert (d.tier, d.rule) == (INFRASTRUCTURE, 3)
    # rule 3, most cautious of several earning signatures: + a camera port (554 makes the role camera too)
    d = judge(dev([22, 554], NETGEAR))
    assert (d.tier, d.rule) == (EMBEDDED, 3)
    # rule 3 again: power-maker (truly_fragile) beats camera-ports (embedded)
    d = judge(dev([554], APC))
    assert (d.tier, d.rule) == (TRULY_FRAGILE, 3)
    # rule 2 (forced truly_fragile under fragile_ot_light) beats every earned tier: + Modbus 502
    ot = dev([22, 502], NETGEAR)
    d = judge(ot, ot_light=True)
    assert (d.tier, d.rule) == (TRULY_FRAGILE, 2)
    # rule 1 (OT/medical without fragile_ot_light) beats rule 2's opt-in being off and every earned tier
    d = judge(ot)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1)
    # rule 1 (the caller's forced reason) beats the OT opt-in
    d = judge(ot, ot_light=True, forced="excluded: the ports stage's fallback named it")
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1) and "fallback" in d.why
    # rule 4: nothing earned (a consumer router with SSH: role linux) -> truly_fragile, the only promotable one
    d = judge(dev([22], TPLINK))
    assert (d.tier, d.rule, d.promotable) == (TRULY_FRAGILE, 4, True)
    assert not any(judge(x).promotable for x in (netgear_ssh, dev([554], APC)))
    assert not judge(ot, ot_light=True).promotable and not judge(ot).promotable


def test_rule_5_order_ot_text_then_old_software_then_promotion():
    base = judge(dev([22], TPLINK))                       # rule 4, promotable
    product = Reads(product_tier=INFRASTRUCTURE, product_pattern="ssh-example-router")
    # promotion alone: the one move toward depth
    up = tiers.after_reads(base, product)
    assert (up.tier, up.rule) == (INFRASTRUCTURE, 5) and "ssh-example-router" in up.why and not up.promotable
    # old software is judged before promotion: truly_fragile, no promotion
    old = tiers.after_reads(base, Reads(old_software=True, product_tier=INFRASTRUCTURE, product_pattern="p"))
    assert (old.tier, old.rule, old.promotable) == (TRULY_FRAGILE, 5, False)
    # OT/medical text before both: leave_alone (truly_fragile only under fragile_ot_light)
    ot = tiers.after_reads(base, Reads(ot_text=True, old_software=True, product_tier=EMBEDDED, product_pattern="p"))
    assert (ot.tier, ot.rule) == (LEAVE_ALONE, 5)
    ot_light = tiers.after_reads(base, Reads(ot_text=True, product_tier=EMBEDDED, product_pattern="p"), ot_light=True)
    assert (ot_light.tier, ot_light.rule) == (TRULY_FRAGILE, 5)


def test_light_reads_only_ever_lower_an_earned_tier():
    """Rule 6: OT text and old software lower an earned tier; a product match never raises one (not rule 4)."""
    infra = judge(dev([22], NETGEAR))
    assert tiers.after_reads(infra, Reads(old_software=True)).tier == TRULY_FRAGILE
    assert tiers.after_reads(infra, Reads(ot_text=True)).tier == LEAVE_ALONE
    assert tiers.after_reads(infra, Reads(ot_text=True), ot_light=True).tier == TRULY_FRAGILE
    emb = judge(dev([554], HIKVISION))
    assert tiers.after_reads(emb, Reads(product_tier=INFRASTRUCTURE, product_pattern="p")) == emb
    for t in TIERS:
        for r in (Reads(), Reads(ot_text=True), Reads(old_software=True),
                  Reads(product_tier=INFRASTRUCTURE, product_pattern="p")):
            d = Decision(t, 3, "earned", False)
            assert TIERS.index(tiers.after_reads(d, r).tier) >= TIERS.index(t)


def test_leave_alone_never_moves():
    for d in (judge(dev([502], ACME)), judge(dev([22], TPLINK), forced="site scope.fragile")):
        assert d.tier == LEAVE_ALONE
        for r in (Reads(product_tier=INFRASTRUCTURE, product_pattern="p"), Reads(ot_text=True), Reads()):
            assert tiers.after_reads(d, r, ot_light=True).tier == LEAVE_ALONE


def test_a_promotion_needs_a_named_pattern_and_a_deep_tier():
    base = judge(dev([22], TPLINK))
    for r in (Reads(product_tier=INFRASTRUCTURE), Reads(product_tier=INFRASTRUCTURE, product_pattern=" "),
              Reads(product_tier=TRULY_FRAGILE, product_pattern="p"),
              Reads(product_tier=LEAVE_ALONE, product_pattern="p"), Reads(product_tier="deep", product_pattern="p")):
        assert tiers.after_reads(base, r) == base
    assert tiers.after_reads(base, Reads(product_tier=EMBEDDED, product_pattern="cam-x")).tier == EMBEDDED


def test_no_light_read_changes_nothing():
    base = judge(dev([22], TPLINK))
    assert tiers.after_reads(base, None) == base


@pytest.mark.parametrize("reads", [{"product_tier": INFRASTRUCTURE, "product_pattern": "p"}, "infrastructure",
                                   Reads(ot_text="yes"), Reads(ot_text=None), Reads(old_software=1),
                                   Reads(old_software="no"), Reads(product_tier=["infrastructure"], product_pattern="p"),
                                   Reads(product_tier=INFRASTRUCTURE, product_pattern=7)],
                         ids=["mapping", "text", "ot-text-text", "ot-text-none", "old-1", "old-text", "tier-list",
                              "pattern-int"])
def test_light_read_verdicts_that_cannot_be_read_are_leave_alone(reads):
    for base in (judge(dev([22], TPLINK)), judge(dev([22], NETGEAR)), judge(dev([554], HIKVISION))):
        out = tiers.after_reads(base, reads)
        assert (out.tier, out.rule) == (LEAVE_ALONE, 1)


@pytest.mark.parametrize("ot_light", ["yes", 1, None])
def test_ot_text_with_an_opt_in_that_is_not_exactly_true_is_leave_alone(ot_light):
    base = judge(dev([22], TPLINK))
    assert tiers.after_reads(base, Reads(ot_text=True), ot_light=ot_light).tier == LEAVE_ALONE


def test_a_promotable_mark_outside_rule_4_promotes_nothing():
    odd = Decision(TRULY_FRAGILE, 3, "earned", True)
    assert tiers.after_reads(odd, Reads(product_tier=INFRASTRUCTURE, product_pattern="p")) == odd


@pytest.mark.parametrize("decision", [None, ("infrastructure", 4, "x", True), Decision("deep", 4, "x", True),
                                      Decision(INFRASTRUCTURE, 4, "x", "yes")])
def test_a_decision_that_is_not_one_reads_as_leave_alone(decision):
    out = tiers.after_reads(decision, Reads(product_tier=INFRASTRUCTURE, product_pattern="p"))
    assert out.tier == LEAVE_ALONE and out.rule == 1


# --- rule 1: forced leave_alone (every path its own test) -----------------------------------------------------------

def test_a_forced_reason_is_leave_alone():
    d = judge(dev([22], NETGEAR), forced="the auto-fragile set gained it after the plan (versions backstop)")
    assert (d.tier, d.rule, d.promotable) == (LEAVE_ALONE, 1, False) and "backstop" in d.why


@pytest.mark.parametrize("forced", ["", "  ", 0, ["x"]])
def test_a_forced_reason_that_is_not_text_is_still_leave_alone(forced):
    d = tiers.decide(dev([22], NETGEAR), ("network-maker",), RS, forced=forced)
    assert d.tier == LEAVE_ALONE and d.rule == 1


@pytest.mark.parametrize("signatures", [None, (), [], "network-maker", ("network-maker", ""), ("network-maker", 7),
                                        ("network-maker", "network-maker"), {"network-maker": 1}],
                         ids=["none", "empty-tuple", "empty-list", "text", "blank", "not-text", "duplicate", "mapping"])
def test_unreadable_signatures_are_leave_alone(signatures):
    d = tiers.decide(dev([22], NETGEAR), signatures, RS)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1)


def test_a_list_of_signatures_is_read_like_a_tuple():
    assert tiers.decide(dev([22], NETGEAR), ["network-maker"], RS).tier == INFRASTRUCTURE


def test_a_signature_the_built_in_table_does_not_name_is_leave_alone():
    """I3: a site signature (or any id the built-in table lacks) never earns: the device is not judged at all."""
    d = tiers.decide(dev([22], NETGEAR), ("network-maker", "site-bgp"), RS)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1) and "site-bgp" in d.why


@pytest.mark.parametrize("sig, ports", [("ot-ics-ports", [502]), ("ot-ics-ports", [102]), ("ot-ics-ports", [44818]),
                                        ("medical-ports", [104]), ("medical-ports", [2575])])
def test_every_ot_or_medical_device_is_leave_alone_without_the_opt_in(sig, ports):
    """I13 (pure side): forced signal, no fragile_ot_light -> leave_alone; with it, truly_fragile, never more."""
    for vendor in (NETGEAR, HIKVISION, ACME, ""):
        device = dev([22, *ports], vendor)
        assert sig in sigs(device)
        assert (judge(device).tier, judge(device).rule) == (LEAVE_ALONE, 1)
        assert (judge(device, ot_light=True).tier, judge(device, ot_light=True).rule) == (TRULY_FRAGILE, 2)


@pytest.mark.parametrize("ot_light", ["yes", 1, None])
def test_the_ot_opt_in_must_be_exactly_true(ot_light):
    assert judge(dev([502], ACME), ot_light=ot_light).tier == LEAVE_ALONE


def test_a_device_that_cannot_be_judged_is_leave_alone():
    broken = dev([22], NETGEAR)
    del broken["ports"]
    d = tiers.decide(broken, ("network-maker",), RS)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1) and "could not be judged" in d.why
    assert tiers.decide("192.0.2.10", ("network-maker",), RS).tier == LEAVE_ALONE


# --- the ruleset: built-in only, whole, or no judgement at all (every refusal path) ----------------------------------

def test_a_site_layered_ruleset_is_refused(tmp_path):
    """I3: tiers read the built-in ruleset only; site roles go first in a layered set, so it is refused whole."""
    site = tmp_path / "site-rules.yml"
    site.write_text("roles:\n  - role: network-device\n    when: { ports_any: [22] }\n")
    layered = load_layers(CONFIG_RULES, site)
    with pytest.raises(TierError, match="built-in"):
        tiers.decide(dev([22], TPLINK), ("network-maker",), layered)


def test_a_site_layered_ruleset_without_a_site_file_is_the_built_in_one():
    assert tiers.decide(dev([22], NETGEAR), ("network-maker",), load_layers(CONFIG_RULES, None)).tier == INFRASTRUCTURE


def test_a_ruleset_with_no_table_is_refused(tmp_path):
    rs = load(CONFIG_RULES)
    rs.tiers = None
    with pytest.raises(TierError, match="table"):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)


def test_a_ruleset_with_a_tier_error_is_refused():
    rs = load(CONFIG_RULES)
    rs.tier_errors.append("fragile_tiers: something")
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)


def test_a_ruleset_with_a_fragile_error_is_refused():
    rs = load(CONFIG_RULES)
    rs.fragile_error("fragile[0]: something")
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)


def test_a_ruleset_holding_a_non_built_in_signature_is_refused():
    from scanengine.rules import FragileSig
    rs = load(CONFIG_RULES)
    rs.fragile.append(FragileSig("site-extra", {"ports_any": [5020]}, builtin=False))
    rs.tiers = {**rs.tiers, "site-extra": "nothing"}
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)


def test_a_table_that_does_not_name_exactly_the_loaded_signatures_is_refused():
    rs = load(CONFIG_RULES)
    rs.tiers = {k: v for k, v in rs.tiers.items() if k != "power-maker"}
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)
    rs = load(CONFIG_RULES)
    rs.tiers = {**rs.tiers, "power-maker": "infrastructure"}         # a row this device does not even match
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), rs)


def test_an_empty_ruleset_with_an_empty_table_is_refused():
    from scanengine.rules import RuleSet
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), RuleSet(tiers={}))


def test_a_printer_row_without_the_printer_maker_list_is_refused():
    rs = load(CONFIG_RULES)
    rs.fragile = [s for s in rs.fragile if s.id != "printer-maker"]
    rs.tiers = {k: v for k, v in rs.tiers.items() if k != "printer-maker"}
    with pytest.raises(TierError, match="printer-maker"):
        tiers.decide(dev([9100], BROTHER), ("printer-ports",), rs)


@pytest.mark.parametrize("ruleset", [None, {}, "rules.yml"])
def test_something_that_is_not_a_ruleset_is_refused(ruleset):
    with pytest.raises(TierError):
        tiers.decide(dev([22], NETGEAR), ("network-maker",), ruleset)


def test_site_roles_never_raise_a_tier_even_when_smuggled_into_the_roles():
    """I3 belt and braces: a built-in-shaped set whose roles were changed after load is not something tiers can see,
    so the role is judged with the built-in role list the set carries; a test pins that the shipped list puts a TP-Link
    SSH box at linux, and that a role rule added in front changes the judgement (so the site refusal above matters)."""
    rs = load(CONFIG_RULES)
    assert tiers.decide(dev([22], TPLINK), ("network-maker",), rs).tier == TRULY_FRAGILE
    rs.roles.insert(0, RoleRule("network-device", {"ports_any": [22]}))
    assert tiers.decide(dev([22], TPLINK), ("network-maker",), rs).tier == INFRASTRUCTURE


# --- I6: port-only signatures and server makers ----------------------------------------------------------------------

@pytest.mark.parametrize("ports, families, expect", [
    ([902, 443], (), {"hypervisor-esxi-auth"}),
    ([5480], (), {"hypervisor-vcenter"}),
    ([8006], (), {"hypervisor-proxmox"}),
    ([427, 443], (), {"hypervisor-esxi-slp"}),
    ([179], (), {"network-bgp"}),
    ([179], ("network-device",), {"network-bgp", "embedded-ttl"}),
    ([22, 179], (), {"network-bgp"}),
], ids=["902+443", "5480", "8006", "427+443", "179", "179+ttl", "22+179-linux"])
@pytest.mark.parametrize("on_link", [False, True], ids=["off-link", "on-link"])
def test_port_only_signatures_earn_nothing_alone(ports, families, expect, on_link):
    device = dev(ports, ACME, on_link=on_link, families=families)
    assert expect <= set(sigs(device))
    d = judge(device)
    assert (d.tier, d.rule) == (TRULY_FRAGILE, 4)


@pytest.mark.parametrize("vendor", [DELL, HPE, LENOVO, SUPERMICRO])
@pytest.mark.parametrize("ports", [[902, 443], [902, 443, 22], [5480], [8006], [8006, 22]])
def test_a_server_maker_never_counts_for_a_hypervisor_row(vendor, ports):
    """MF7: ESXi runs on every server maker's box; a maker is no hypervisor evidence."""
    d = judge(dev(ports, vendor))
    assert d.tier in (TRULY_FRAGILE, EMBEDDED)
    assert d.tier != INFRASTRUCTURE


@pytest.mark.parametrize("ports, sig", [([902, 443], "hypervisor-esxi-auth"), ([5480], "hypervisor-vcenter"),
                                        ([8006], "hypervisor-proxmox")])
def test_the_guards_own_hypervisor_record_earns_infrastructure(ports, sig):
    device = dev(ports, ACME, on_link=False)
    assert judge(device, hv_confirmed=True).tier == INFRASTRUCTURE
    assert judge(device, hv_confirmed=False).tier == TRULY_FRAGILE


@pytest.mark.parametrize("hv", ["confirmed", 1, None, {"verdict": "confirmed"}])
def test_only_exactly_true_counts_as_the_guards_hypervisor_record(hv):
    assert judge(dev([902, 443], ACME), hv_confirmed=hv).tier == TRULY_FRAGILE


def test_the_slp_row_never_earns_even_with_a_hypervisor_record():
    assert judge(dev([427, 443], ACME), hv_confirmed=True).tier == TRULY_FRAGILE


def test_a_router_maker_with_ssh_and_bgp_is_infrastructure_but_bgp_alone_is_not():
    assert tier(dev([22, 179], JUNIPER)) == INFRASTRUCTURE
    assert tier(dev([179], JUNIPER)) == TRULY_FRAGILE          # no SSH: the role is not network-device
    assert tier(dev([22, 179], ACME)) == TRULY_FRAGILE         # a Linux FRR router: role linux


# --- I1 (run.json side): recorded hypervisor and role are never read -------------------------------------------------

def test_a_recorded_hypervisor_verdict_is_never_read():
    """MF4: run.json `hypervisor` says confirmed (inventory copies it onto the device), the guard saw no read."""
    recorded = {"verdict": "confirmed", "product": {"api_type": "HostAgent", "product_line": "embeddedEsx"}}
    device = dev([902, 443], ACME, hypervisor=recorded)
    assert tier(device) == TRULY_FRAGILE
    # nor does it move the role: a Netgear SSH box whose record says ESXi keeps the network-device judgement
    assert tier(dev([22], NETGEAR, hypervisor=recorded)) == INFRASTRUCTURE


def test_a_recorded_role_is_never_read():
    assert tier(dev([22], TPLINK, role="network-device")) == TRULY_FRAGILE
    assert tier(dev([22], NETGEAR, role="linux")) == INFRASTRUCTURE


def test_decide_does_not_change_the_device():
    device = dev([22, 3306], CISCO, unconfirmed=[9100], hypervisor={"verdict": "confirmed"})
    before = repr(device)
    judge(device)
    assert repr(device) == before


# --- [J] an unconfirmed port never raises a tier ---------------------------------------------------------------------

def test_the_network_role_must_hold_on_the_confirmed_ports_too():
    # SSH seen only unconfirmed: the confirmed ports alone give no role
    assert tier(dev([], NETGEAR, unconfirmed=[22])) == TRULY_FRAGILE


def test_the_network_role_must_hold_on_the_full_ports_too():
    # Cisco Systems with SSH and an unconfirmed MySQL: the full list says server (NEXT 315's ports_none)
    assert tier(dev([22], CISCO)) == INFRASTRUCTURE
    assert tier(dev([22], CISCO, unconfirmed=[3306])) == TRULY_FRAGILE


def test_a_printer_job_port_must_be_confirmed():
    assert tier(dev([9100], ACME)) == EMBEDDED
    assert tier(dev([631], ACME, unconfirmed=[9100])) == TRULY_FRAGILE
    assert tier(dev([515], ACME, on_link=False)) == EMBEDDED


def test_a_udp_port_is_no_printer_job_port():
    device = dev([631], ACME)
    device["ports"].append({"port": 9100, "proto": "udp", "product": ""})
    assert tier(device) == TRULY_FRAGILE


# --- I16: unknown-network fixtures, at least three makers per tier ---------------------------------------------------

INFRA_CASES = [
    ("netgear ssh", dev([22], NETGEAR)),
    ("zyxel ssh", dev([22, 443], ZYXEL)),
    ("draytek ssh", dev([22, 80], DRAYTEK)),
    ("ubiquiti ssh no 554", dev([22, 443], UBIQUITI)),
    ("juniper ssh + bgp", dev([22, 179], JUNIPER)),
    ("cisco ssh, no server port", dev([22, 443], CISCO)),
]
EMBEDDED_CASES = [
    ("ubiquiti ssh + 554", dev([22, 554], UBIQUITI)),
    ("hikvision camera", dev([80, 554], HIKVISION)),
    ("axis camera off-link", dev([554], on_link=False)),
    ("brother printer 9100", dev([80, 9100], BROTHER)),
    ("hp inc printer 631 + web", dev([80, 443, 631], HPINC)),
    ("kyocera web only", dev([80, 443], KYOCERA)),
    ("yealink phone", dev([80, 5060], YEALINK)),
    ("dell idrac web only", dev([443], DELL)),
    ("supermicro ipmi web", dev([80, 443], SUPERMICRO)),
]
TRULY_CASES = [
    ("tp-link consumer router ssh", dev([22, 80], TPLINK)),
    ("tenda router ssh", dev([22, 80], TENDA)),
    ("d-link router ssh", dev([22], DLINK)),
    ("mac sharing a printer (631)", dev([22, 631, 5000, 7000], APPLE)),
    ("server maker 902+443 no read", dev([902, 443], DELL)),
    ("apc ups card", dev([80, 443], APC)),
    ("unknown maker web only", dev([80], ACME)),
    ("netgear off-link ssh (no maker)", dev([22, 179], NETGEAR, on_link=False)),
    ("telnet unix-like", dev([23], ACME, families=("unix-like",))),
]
LEAVE_CASES = [
    ("netgear ssh + modbus", dev([22, 502], NETGEAR)),
    ("siemens-ish s7 off-link", dev([102], on_link=False)),
    ("ethernet/ip", dev([80, 44818], ACME)),
    ("dicom", dev([104], DELL)),
    ("hl7", dev([2575], HPE)),
]


@pytest.mark.parametrize("name, device", INFRA_CASES, ids=[c[0] for c in INFRA_CASES])
def test_unknown_network_infrastructure(name, device):
    assert sigs(device) and tier(device) == INFRASTRUCTURE


@pytest.mark.parametrize("name, device", EMBEDDED_CASES, ids=[c[0] for c in EMBEDDED_CASES])
def test_unknown_network_embedded(name, device):
    assert sigs(device) and tier(device) == EMBEDDED


@pytest.mark.parametrize("name, device", TRULY_CASES, ids=[c[0] for c in TRULY_CASES])
def test_unknown_network_truly_fragile(name, device):
    assert sigs(device) and tier(device) == TRULY_FRAGILE


@pytest.mark.parametrize("name, device", LEAVE_CASES, ids=[c[0] for c in LEAVE_CASES])
def test_unknown_network_leave_alone(name, device):
    assert sigs(device) and tier(device) == LEAVE_ALONE


def test_the_fixtures_cover_at_least_three_makers_per_tier():
    for cases in (INFRA_CASES, EMBEDDED_CASES, TRULY_CASES, LEAVE_CASES):
        assert len({c[1]["vendor"] for c in cases}) >= 3


def test_a_kubernetes_node_with_bgp_is_not_fragile_and_gets_no_tier():
    """I16: after NEXT 339 a node with 179 and a confirmed Kubernetes port matches no signature; were it ever asked
    about, a device with no signature is leave_alone (fail closed)."""
    node = dev([22, 179, 6443, 10250], DELL)
    assert sigs(node) == ()
    assert tiers.decide(node, sigs(node), RS).tier == LEAVE_ALONE


# --- importers and purity ---------------------------------------------------------------------------------------------

TIERS_STRINGS = ("scanengine.tiers", ".tiers", "scanengine/tiers.py")   # a string argument that names the module or its file
DYNAMIC = ("import_module", "__import__", "exec", "eval", "compile")   # a non-constant argument may name any module
CODE_STRINGS = ("exec", "eval", "compile")                             # a constant argument is code: read it too


def _call_name(node: ast.Call) -> str | None:
    """The builtin or import function a call names: a bare name, `importlib.import_module` / `x.__import__` on any
    receiver, or `builtins.exec`; never a method such as re.compile."""
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute) and (f.attr in ("import_module", "__import__", "getattr")
                                         or isinstance(f.value, ast.Name) and f.value.id == "builtins"):
        return f.attr
    return None


def _const_str(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _scan(tree, package: list[str], members: bool) -> set[str]:
    out = set()
    aliases = {"scanengine"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import)   # import scanengine as se
                                for a in n.names if a.name == "scanengine" and a.asname}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package[:len(package) - (node.level - 1)] if node.level else []
            module = ".".join([*base, *((node.module or "").split(".") if node.module else [])])
            out.add(module)
            if members:
                out |= {f"{module}.{a.name}" for a in node.names}
                if module == "scanengine" and any(a.name == "*" for a in node.names):
                    out.add("scanengine.tiers")                 # a star import takes every loaded submodule
        elif not members:
            continue
        elif isinstance(node, ast.Attribute) and node.attr == "tiers" and (
                isinstance(node.value, ast.Name) and node.value.id in aliases
                or isinstance(node.value, ast.Call) and _call_name(node.value) in ("__import__", "import_module")):
            out.add("scanengine.tiers")     # scanengine.tiers / se.tiers / __import__('scanengine').tiers (r2 N1)
        elif isinstance(node, ast.Subscript) and _const_str(node.slice) and node.slice.value in TIERS_STRINGS:
            out.add("scanengine.tiers")                         # sys.modules['scanengine.tiers']
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            args = [*node.args, *(k.value for k in node.keywords)]
            if any(_const_str(a) and a.value in TIERS_STRINGS for a in args):
                out.add("scanengine.tiers")
            if name == "getattr" and len(node.args) >= 2 and _const_str(node.args[1]) and node.args[1].value == "tiers":
                out.add("scanengine.tiers")
            if name in DYNAMIC:
                if not node.args or not _const_str(node.args[0]):
                    out.add("scanengine.tiers")                 # a module or code named at run time: banned
                elif name in CODE_STRINGS:
                    try:
                        out |= _scan(ast.parse(node.args[0].value), package, members)
                    except SyntaxError:
                        out.add("scanengine.tiers")             # code this cannot read is never trusted
    return out


def _imports(path: Path, root: Path = REPO, members: bool = True) -> set[str]:
    """Every module a file imports, by its full dotted name, relative imports resolved against the file's package
    (`from . import tiers` and `from .tiers import x` in scanengine/ are scanengine.tiers). With `members`, also each
    imported name as module.name, and "scanengine.tiers" for every other way in (r0 MINOR-2, r1 MUST-2, as the hvwire
    pin): a call string naming the module, `scanengine.tiers` read as an attribute, getattr(..., 'tiers'), a
    sys.modules key, `from scanengine import *`, any import_module / __import__ / exec / eval / compile whose argument is
    not a constant (none exist in scanengine/ or app/), and a constant exec / eval / compile string read as code. An
    attribute named tiers on anything else (RuleSet.tiers) is not an import and is never counted."""
    return _scan(ast.parse(path.read_text()), list(path.relative_to(root).parent.parts), members)


def test_only_the_guard_may_import_tiers():
    """§1.1: tiers.py is called by the guard only (no stage, the pipeline, the app or the CLI). T4: lightjudge.py too, for
    tiers.Reads alone; tests/test_next343_t4_parsers.py pins that only the guard imports lightjudge. T6 r1 (pen ruling
    2 Dec): tierselect.py too, for the template tables and entry_allowed alone (tests/test_next343_t6_static.py pins that
    tierselect imports nothing else and that only the guard or the fragile stage imports tierselect). T12 (3 Dec):
    tierfilter.py, for the two vendor tables alone. T10 r2 (pen ruling T10-PIN-4D): tierfind.py, for TIERS and
    INFRASTRUCTURE alone (test_tierfind_reads_only_tiers_and_infrastructure_from_tiers)."""
    importers = []
    for root in ("scanengine", "app"):
        for path in sorted((REPO / root).rglob("*.py")):
            if path.name == "tiers.py" and path.parent.name == "scanengine":
                continue
            if "scanengine.tiers" in _imports(path):
                importers.append(path.relative_to(REPO).as_posix())
    assert set(importers) <= {"scanengine/guard.py", "scanengine/lightjudge.py", "scanengine/tierfilter.py",
                                "scanengine/tierselect.py", "scanengine/tierfind.py"}, importers


# T12 (pen ruling 3 Dec): tierfilter.py may import tiers ONLY to read its two vendor tables (v6.1 D.4 scope); the pin
# below holds it to that: no other name of tiers, no function that decides a tier, no other way in.
TIERFILTER_TIERS_READS = frozenset({"MAKER_VENDORS", "PRODUCTS"})
# r0 SHOULD-1 (T12 r1): the dynamic ways round an AST pin, none of which tierfilter needs
TIERFILTER_BANNED_NAMES = frozenset({"globals", "vars", "locals", "__import__", "eval", "exec", "compile", "importlib",
                                     "sys", "__builtins__", "breakpoint"})
TIERFILTER_BANNED_ATTRS = frozenset({"sys", "modules", "__getattribute__", "import_module"})   # r2 NIT-B: os.sys...
TIERFILTER_DUNDERS = frozenset({"__globals__", "__dict__", "__builtins__", "__code__", "__closure__", "__subclasses__",
                                "__mro__", "__bases__", "__class__", "__module__", "__loader__", "__spec__"})
# r0 SHOULD-1 + NIT-4: tierfilter imports exactly these (pure: no process, socket, clock or other scanengine module), and
# only the guard and T6's tierselect import tierfilter.
TIERFILTER_IMPORTS = frozenset({"hashlib", "os", "re", "stat", "dataclasses", "dataclasses.dataclass", "pathlib",
                                "pathlib.Path", "pathlib.PurePosixPath", "yaml", "scanengine", "scanengine.template_safety",
                                "scanengine.tiers", "__future__", "__future__.annotations"})
TIERFILTER_IMPORTERS = frozenset({"scanengine/guard.py", "scanengine/tierselect.py"})


def _bound_name(node) -> str | None:
    """The name a definition, argument, import alias, except clause or match pattern binds (T10 r2: except and match too)."""
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.alias):
        return node.asname
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def _reads_only_problems(source: str, module: str, reads: frozenset, *, getattr_ok: bool, calls_only: bool,
                         prose_ok: bool) -> list[str]:
    """Every way `source` reaches scanengine.<module> other than `from scanengine import <module>` (no alias, once) whose
    name is used only as `<module>.<name>` with <name> in `reads` (T12's tierfilter pin, parameterised for T10's tierfind
    by pen ruling T10-PIN-4D; T12 keeps its exact switches). The switches only tighten: `getattr_ok` False refuses the
    name getattr anywhere (else `getattr(<module>, "<name>"[, default])` with a constant name in `reads` is a read);
    `calls_only` requires each read to be called; `prose_ok` False refuses every string naming the module that is not a
    bare string statement (a docstring), as the importer pin does, where True refuses only a string that is the bare
    name or a dotted/slashed scanengine path to it. Anything this cannot parse fails (ast.parse raises)."""
    tree = ast.parse(source)
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    dotted = f"scanengine.{module}"
    banned_names = TIERFILTER_BANNED_NAMES | (frozenset() if getattr_ok else frozenset({"getattr"}))
    problems, binds = [], 0
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            name = node.module or ""
            if node.level:
                problems.append(f"relative import (level {node.level}) {name!r}")
            elif name == dotted or name.startswith(dotted + "."):
                problems.append(f"from {name} import {[a.name for a in node.names]}")
            elif name != "scanengine" and any(a.name in (module, "*") for a in node.names):
                problems.append(f"from {name} import {module} (another module's {module})")   # r0 SHOULD-1: guard.tiers
            elif name == "scanengine":
                for alias in node.names:
                    if alias.name == "*":
                        problems.append("from scanengine import *")
                    elif alias.name == module:
                        if alias.asname is not None:
                            problems.append(f"{module} imported as {alias.asname}")
                        binds += 1
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == dotted or alias.name.startswith(dotted + ".") or (
                        alias.name == "scanengine" and alias.asname) or (     # T10 r2: `import tiers` binds the name too
                        alias.asname is None and alias.name.split(".")[0] == module):
                    problems.append(f"import {alias.name}" + (f" as {alias.asname}" if alias.asname else ""))
        elif isinstance(node, ast.Attribute) and node.attr == module:
            problems.append(f"an attribute named {module}")
        elif isinstance(node, ast.Attribute) and (node.attr in TIERFILTER_DUNDERS or node.attr in TIERFILTER_BANNED_ATTRS):
            problems.append(f"{node.attr}: a way round the pin")                        # r0 SHOULD-1
        elif isinstance(node, ast.Name) and node.id in banned_names:
            problems.append(f"{node.id}: a way round the pin")
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
              and not (len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str))):
            problems.append(f"getattr with a name built at run time, line {node.lineno}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and (
                node.value.strip() == module or re.search(rf"scanengine[./]{module}\b", node.value)
                or not prose_ok and module in node.value and not isinstance(parent.get(node), ast.Expr)):
            problems.append(f"a string naming the module: {node.value[:40]!r}")   # T12: prose naming tiers.py is fine
        elif isinstance(node, ast.Name) and node.id == module:
            up = parent.get(node)
            read = (isinstance(up, ast.Attribute) and up.value is node and isinstance(up.ctx, ast.Load) and up.attr in reads
                    and (not calls_only or isinstance(parent.get(up), ast.Call) and parent[up].func is up))
            got = (getattr_ok and isinstance(up, ast.Call) and isinstance(up.func, ast.Name) and up.func.id == "getattr"
                   and up.args and up.args[0] is node and 2 <= len(up.args) <= 3 and not up.keywords
                   and isinstance(up.args[1], ast.Constant) and up.args[1].value in reads)
            if not (read or got):
                problems.append(f"{module} used at line {node.lineno} other than to "
                                f"{'call' if calls_only else 'read'} {sorted(reads)}")
        elif _bound_name(node) == module or isinstance(node, (ast.Global, ast.Nonlocal)) and module in node.names:
            problems.append(f"a binding named {module}")
    if binds > 1:
        problems.append(f"{binds} imports of {module} (one only)")
    return problems


def _tierfilter_tiers_problems(source: str) -> list[str]:
    """T12: `from scanengine import tiers` read only as `tiers.<table>` or `getattr(tiers, "<table>"[, default])`, <table>
    in TIERFILTER_TIERS_READS."""
    return _reads_only_problems(source, "tiers", TIERFILTER_TIERS_READS, getattr_ok=True, calls_only=False, prose_ok=True)


def test_tierfilter_reads_only_the_vendor_tables_from_tiers():
    source = (REPO / "scanengine" / "tierfilter.py").read_text()
    assert _tierfilter_tiers_problems(source) == []
    assert "scanengine.tiers" in _imports(REPO / "scanengine" / "tierfilter.py")     # the read the allowance is for


_GOOD_READ = "def f():\n    from scanengine import tiers\n    return getattr(tiers, 'MAKER_VENDORS', None), tiers.PRODUCTS\n"


@pytest.mark.parametrize("source", [
    "from scanengine.tiers import MAKER_VENDORS\n",
    "from scanengine.tiers import entry_allowed\n",
    "from scanengine import tiers as t\nt.decide\n",
    "from scanengine import tiers\ntiers.decide(1)\n",
    "from scanengine import tiers\ntiers.entry_allowed\n",
    "from scanengine import tiers\ngetattr(tiers, 'decide')\n",
    "from scanengine import tiers\nname = 'MAKER_VENDORS'\ngetattr(tiers, name)\n",
    "from scanengine import tiers\ngetattr(tiers, 'PRODUCTS', None, 1)\n",
    "from scanengine import tiers\nx = tiers\n",
    "from scanengine import tiers\nf(tiers)\n",
    "from scanengine import tiers\nvars(tiers)['decide']\n",
    "from scanengine import tiers\ntiers.MAKER_VENDORS = {}\n",
    "from scanengine import tiers\ndef tiers(): pass\n",
    "from . import tiers\ntiers.PRODUCTS\n",
    "from .tiers import PRODUCTS\n",
    "import scanengine.tiers\nscanengine.tiers.PRODUCTS\n",
    "import scanengine as se\nse.tiers.PRODUCTS\n",
    "import scanengine\nscanengine.tiers.PRODUCTS\n",
    "from scanengine import *\n",
    "import importlib\nimportlib.import_module('scanengine.tiers')\n",
    "import sys\nsys.modules['scanengine.tiers'].decide\n",
    "import scanengine\ngetattr(scanengine, 'tiers').decide\n",
    "__import__('scanengine', fromlist=['tiers'])\n",
    "def f(tiers):\n    return tiers.PRODUCTS\n",
    _GOOD_READ + "def g():\n    from scanengine import tiers\n    return tiers.PRODUCTS\n",
])
def test_the_tierfilter_pin_refuses_every_other_way_in(source):
    assert _tierfilter_tiers_problems(source), source


def test_the_tierfilter_pin_allows_the_table_read():
    assert _tierfilter_tiers_problems(_GOOD_READ) == []


@pytest.mark.parametrize("source", [          # T12 r1: the r0 safety review's SHOULD-1 routes (B1 and P6)
    "from scanengine.guard import tiers as _t\n_ = _t.decide\n",
    "from scanengine.lightjudge import tiers\ntiers.decide\n",
    "from scanengine.guard import *\n",
    _GOOD_READ + "globals()['ti' + 'ers']\n",
    "import scanengine\ngetattr(scanengine, 'ti' + 'ers')\n",
    "importlib.import_module('scanengine.ti' + 'ers')\n",
    "sys.modules['scanengine.ti' + 'ers']\n",
    "def f(row):\n    return type(row).__new__.__globals__['decide']\n",
    "def f(row):\n    return row.__class__.__module__\n",
    "def f(o, n):\n    return getattr(o, n)\n",
    "eval('1')\n",
    "import os\nos.sys.modules['scanengine.ti' + 'ers'].decide\n",            # r1 critical NIT-B
    "import dataclasses\ndataclasses.sys\n",
    "def f(x):\n    return object.__getattribute__(x, 'tier')\n",
    "import os\nos.modules\n",
])
def test_the_tierfilter_pin_refuses_the_r0_routes(source):
    assert _tierfilter_tiers_problems(source), source


def test_tierfilter_imports_only_its_set_and_only_the_guard_and_tierselect_import_it():
    path = REPO / "scanengine" / "tierfilter.py"
    assert _imports(path) <= TIERFILTER_IMPORTS, _imports(path) - TIERFILTER_IMPORTS
    importers = {p.relative_to(REPO).as_posix() for root in ("scanengine", "app") for p in sorted((REPO / root).rglob("*.py"))
                 if p != path and any(m == "scanengine.tierfilter" or m.startswith("scanengine.tierfilter.")
                                      for m in _imports(p))}
    assert importers <= TIERFILTER_IMPORTERS, importers


# T10 r2 (pen ruling T10-PIN-4D, 4 Dec): tierfind.py (report side: finding rules from run.json, sends nothing) may import tiers
# ONLY to read TIERS and INFRASTRUCTURE, and lightjudge ONLY to call server_products, ssh_product and is_old (that half is in
# tests/test_next343_t4_parsers.py). Stricter than T12: no getattr at all and no string naming the module outside a docstring.
# [J] It also imports exactly TIERFIND_IMPORTS (allow-only, as T12's TIERFILTER_IMPORTS): no operator, functools, importlib
# or other module that could reach a name an AST pin cannot see.
TIERFIND = REPO / "scanengine" / "tierfind.py"
TIERFIND_TIERS_READS = frozenset({"TIERS", "INFRASTRUCTURE"})
TIERFIND_IMPORTS = frozenset({"__future__", "__future__.annotations", "copy", "datetime", "datetime.datetime", "scanengine",
                              "scanengine.certs", "scanengine.coverage", "scanengine.coverage.run_epoch",
                              "scanengine.lightjudge", "scanengine.textscrub", "scanengine.textscrub.scrub",
                              "scanengine.tiers"})


def _tierfind_tiers_problems(source: str) -> list[str]:
    return _reads_only_problems(source, "tiers", TIERFIND_TIERS_READS, getattr_ok=False, calls_only=False, prose_ok=False)


def test_tierfind_reads_only_tiers_and_infrastructure_from_tiers():
    assert _tierfind_tiers_problems(TIERFIND.read_text()) == []
    assert "scanengine.tiers" in _imports(TIERFIND)                  # the read the allowance is for


def test_tierfind_imports_only_its_set():
    assert _imports(TIERFIND) <= TIERFIND_IMPORTS, _imports(TIERFIND) - TIERFIND_IMPORTS


_TIERFIND_GOOD = ("from scanengine import certs, lightjudge, tiers\n"
                  "def f(d):\n    \"\"\"Docstring prose may name the tiers table.\"\"\"\n"
                  "    return d in tiers.TIERS and d == tiers.INFRASTRUCTURE\n")


def test_the_tierfind_tiers_pin_allows_the_two_reads():
    assert _tierfind_tiers_problems(_TIERFIND_GOOD) == []


# One planted source per refusal path of _reads_only_problems, with the words that path gives (module = tiers).
READS_ONLY_REFUSALS = [
    ("from . import tiers\ntiers.TIERS\n", "relative import"),
    ("from scanengine.tiers import TIERS\n", "from scanengine.tiers import"),
    ("from scanengine.tiers.x import y\n", "from scanengine.tiers.x import"),
    ("from scanengine.guard import tiers\ntiers.TIERS\n", "another module's tiers"),
    ("from scanengine.guard import *\n", "another module's tiers"),
    ("from scanengine import *\n", "from scanengine import *"),
    ("from scanengine import tiers as t\nt.TIERS\n", "tiers imported as t"),
    ("import scanengine.tiers\n", "import scanengine.tiers"),
    ("import scanengine as se\n", "import scanengine as se"),
    ("import tiers\ntiers.TIERS\n", "import tiers"),
    ("import scanengine\nscanengine.tiers.TIERS\n", "an attribute named tiers"),
    ("from scanengine import certs\ncerts.tiers\n", "an attribute named tiers"),
    ("def f(x):\n    return x.__globals__\n", "__globals__: a way round the pin"),
    ("import sys\nsys.modules\n", "modules: a way round the pin"),
    ("globals()\n", "globals: a way round the pin"),
    ("from scanengine import tiers\ngetattr(tiers, 'TI' + 'ERS')\n", "getattr with a name built at run time"),
    ("x = {'tiers': 1}\n", "a string naming the module"),
    ("x = 'scanengine/tiers.py'\n", "a string naming the module"),
    ("from scanengine import tiers\ntiers.decide(1)\n", "tiers used at line 2"),
    ("from scanengine import tiers\nf(tiers)\n", "tiers used at line 2"),
    ("from scanengine import tiers\nx = tiers\n", "tiers used at line 2"),
    ("from scanengine import tiers\ntiers.TIERS = ()\n", "tiers used at line 2"),
    ("def tiers():\n    pass\n", "a binding named tiers"),
    ("def f(tiers):\n    pass\n", "a binding named tiers"),
    ("lambda tiers: 0\n", "a binding named tiers"),
    ("import os as tiers\n", "a binding named tiers"),
    ("try:\n    pass\nexcept Exception as tiers:\n    pass\n", "a binding named tiers"),
    ("match x:\n    case [*tiers]:\n        pass\n", "a binding named tiers"),
    ("match x:\n    case {**tiers}:\n        pass\n", "a binding named tiers"),
    ("match x:\n    case y as tiers:\n        pass\n", "a binding named tiers"),
    ("def f():\n    global tiers\n", "a binding named tiers"),
    ("from scanengine import tiers\ndef f():\n    from scanengine import tiers\n", "2 imports of tiers"),
]


@pytest.mark.parametrize("source,words", READS_ONLY_REFUSALS)
def test_the_tierfind_tiers_pin_refuses_each_way_round_it(source, words):
    assert any(words in p for p in _tierfind_tiers_problems(source)), (source, _tierfind_tiers_problems(source))


@pytest.mark.parametrize("source,words", READS_ONLY_REFUSALS)
def test_the_tierfilter_pin_keeps_refusing_each_way_round_it(source, words):
    """T12's switches over the same routes: the parameterised helper refuses them for tierfilter too (only tightened)."""
    assert any(words in p for p in _tierfilter_tiers_problems(source)), (source, _tierfilter_tiers_problems(source))


@pytest.mark.parametrize("source,words", [            # the T10 switches: stricter than T12, which allows each of these
    ("from scanengine import tiers\ngetattr(tiers, 'TIERS')\n", "getattr: a way round the pin"),
    ("g = getattr\n", "getattr: a way round the pin"),
    ("x = 'see the tiers table'\n", "a string naming the module"),
    ("from scanengine import tiers\ntiers.EMBEDDED\n", "tiers used at line 2 other than to read ['INFRASTRUCTURE', 'TIERS']"),
    ("from scanengine import tiers\ntiers.MAKER_VENDORS\n", "tiers used at line 2"),
])
def test_the_tierfind_tiers_pin_refuses_what_t12_allows(source, words):
    assert any(words in p for p in _tierfind_tiers_problems(source)), (source, _tierfind_tiers_problems(source))


@pytest.mark.parametrize("source", [
    "from scanengine import tiers\ngetattr(tiers, 'MAKER_VENDORS')\n",
    "x = 'see the tiers table'\n",
])
def test_t12_switches_are_unchanged(source):
    assert _tierfilter_tiers_problems(source) == []


@pytest.mark.parametrize("source", ["def f(:\n", "x = 'unterminated\n"])
def test_the_reads_only_pin_fails_closed_on_source_it_cannot_parse(source):
    with pytest.raises(SyntaxError):
        _tierfind_tiers_problems(source)


def _plain_data_problems(source: str, names) -> list[str]:
    """T10-PIN-4D item 3 [J]: each name is bound exactly once, by a top-level `NAME = "text"` or `NAME = (A, B, ...)` whose
    parts are themselves such top-level text constants; nothing else in the file binds it. Reading such a name runs no code
    (no process, socket, file or clock); tiers.py's imports and names are pinned by test_tiers_is_pure."""
    tree = ast.parse(source)
    top = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            top.setdefault(node.targets[0].id, []).append(node.value)
    texts = {k for k, v in top.items() if len(v) == 1 and _const_str(v[0])}
    problems = []
    for name in sorted(names):
        values = top.get(name, [])
        if len(values) != 1:
            problems.append(f"{name}: {len(values)} top-level assignments (one only)")
            continue
        value = values[0]
        if not (_const_str(value) or isinstance(value, ast.Tuple) and value.elts and all(
                _const_str(e) or isinstance(e, ast.Name) and e.id in texts for e in value.elts)):
            problems.append(f"{name}: not literal text or a tuple of text constants (line {value.lineno})")
        stores = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)]
        others = [n for n in ast.walk(tree) if _bound_name(n) == name or isinstance(n, (ast.Global, ast.Nonlocal))
                  and name in n.names or isinstance(n, ast.alias) and n.asname is None and n.name == name]
        if len(stores) != 1 or others:
            problems.append(f"{name}: bound {len(stores) + len(others)} times (once only)")
    return problems


def test_the_tiers_names_tierfind_reads_are_plain_data():
    """T10-PIN-4D item 3: what tierfind reads from tiers is literal text, bound once; at run time exactly a str and a tuple
    of str on a plain module (no property, no module class, no subclass that runs code)."""
    import types
    assert _plain_data_problems((REPO / "scanengine" / "tiers.py").read_text(), TIERFIND_TIERS_READS) == []
    assert type(tiers) is types.ModuleType
    assert type(tiers.INFRASTRUCTURE) is str and type(tiers.TIERS) is tuple and all(type(t) is str for t in tiers.TIERS)


_TEXT = 'EMBEDDED = "embedded"\n'
_TIERS = "TIERS = (INFRASTRUCTURE, EMBEDDED)\n"
_INFRA = 'INFRASTRUCTURE = "infrastructure"\n'


@pytest.mark.parametrize("source,words", [
    (_TEXT + _TIERS + 'INFRASTRUCTURE = open("x").read()\n', "INFRASTRUCTURE: not literal text"),
    (_TEXT + _TIERS + 'import os\nINFRASTRUCTURE = os.environ["T"]\n', "INFRASTRUCTURE: not literal text"),
    (_TEXT + _TIERS + 'import subprocess\nINFRASTRUCTURE = subprocess.check_output(["x"])\n', "INFRASTRUCTURE: not literal"),
    (_TEXT + _TIERS + _INFRA + 'INFRASTRUCTURE = "x"\n', "INFRASTRUCTURE: 2 top-level assignments"),
    (_TEXT + _TIERS, "INFRASTRUCTURE: 0 top-level assignments"),
    (_TEXT + _INFRA + 'TIERS = tuple(open("t").read().split())\n', "TIERS: not literal text"),
    (_TEXT + _INFRA + "TIERS = (INFRASTRUCTURE, now())\n", "TIERS: not literal text"),
    (_TEXT + _INFRA + "TIERS = (INFRASTRUCTURE, OTHER)\n", "TIERS: not literal text"),
    (_TEXT + _INFRA + "TIERS = ()\n", "TIERS: not literal text"),
    (_TEXT + _INFRA + _TIERS + "def f():\n    global TIERS\n", "TIERS: bound"),
    (_TEXT + _INFRA + _TIERS + "def TIERS():\n    pass\n", "TIERS: bound"),
    (_TEXT + _INFRA + _TIERS + "from x import TIERS\n", "TIERS: bound"),
    (_TEXT + _INFRA + _TIERS + "for TIERS in ():\n    pass\n", "TIERS: bound"),
])
def test_the_plain_data_pin_refuses_each_planted_change(source, words):
    got = _plain_data_problems(source, TIERFIND_TIERS_READS)
    assert any(words in p for p in got), (source, got)


def test_the_plain_data_pin_allows_the_literal_tables():
    assert _plain_data_problems(_TEXT + _INFRA + _TIERS, TIERFIND_TIERS_READS) == []


def test_tiers_is_pure():
    """No I/O, no clock, no process, no socket: it imports only these, and names no file or network call."""
    path = REPO / "scanengine" / "tiers.py"
    assert _imports(path, members=False) <= {"dataclasses", "re", "scanengine.rules"}
    tree = ast.parse(path.read_text())
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
        {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    banned = {"open", "Path", "socket", "subprocess", "time", "sleep", "monotonic", "read_text", "write_text", "os",
              "json", "load_layers", "load", "print", "eval", "exec", "__import__"}
    assert not used & banned, used & banned


def test_a_maker_name_without_a_card_is_no_printer_maker():
    """A vendor is a network card's maker: a device with no MAC has none, whatever its record says (fail closed)."""
    device = dev([631], on_link=False)
    device["vendor"] = BROTHER
    assert tier(device) == TRULY_FRAGILE
    assert tier(dev([631], BROTHER)) == EMBEDDED


def test_a_leave_alone_decision_never_moves_even_when_marked_promotable():
    odd = Decision(LEAVE_ALONE, 4, "x", True)
    assert tiers.after_reads(odd, Reads(product_tier=INFRASTRUCTURE, product_pattern="p")) == odd


# --- r1 (review reviews-verbatim/next343-t1-r0-safety-96baff61.md) ---------------------------------------------------

WINDOWS_ROLE = "  - role: windows\n    when: { ports_any: [445, 3389] }\n"


@pytest.mark.parametrize("broken", ["  - role: windows\n    when: { ports_any: [445, 3389, 0] }\n",
                                    "  - role: windows\n    when: { ports_any: [445, 3389], no_such_condition: 1 }\n"],
                         ids=["bad-port", "unknown-condition"])
def test_r1_a_built_in_role_that_fails_to_load_refuses_the_ruleset(tmp_path, broken):
    """MINOR-1: a role rule that fails to load is skipped, so the first-match role is judged on a list with a gap (a Juniper
    box with 22+179+3389 would turn network-device, infrastructure). Any load error in the built-in set refuses it whole."""
    text = CONFIG_RULES.read_text()
    assert text.count(WINDOWS_ROLE) == 1
    path = tmp_path / "rules.yml"
    path.write_text(text.replace(WINDOWS_ROLE, broken))
    rs = load(path)
    assert rs.errors and not rs.fragile_errors and not rs.tier_errors and rs.tiers
    box = dev([22, 179, 3389], JUNIPER)
    assert tiers.decide(box, sigs(box), RS).tier == TRULY_FRAGILE
    with pytest.raises(TierError):
        tiers.decide(box, sigs(box, rs), rs)


@pytest.mark.parametrize("source", [
    "from . import tiers\n", "from .tiers import decide\n", "from .. import tiers\n", "import scanengine.tiers\n",
    "from scanengine import tiers\n", "from scanengine.tiers import decide\n",
    "import importlib\nimportlib.import_module('scanengine.tiers')\n",
    "import importlib\nimportlib.import_module('.tiers', 'scanengine')\n", "__import__('scanengine.tiers')\n",
])
def test_r1_the_importer_pin_sees_every_way_in(tmp_path, source):
    """MINOR-2: relative and dynamic imports are seen (a `from .. import tiers` one level down too)."""
    where = tmp_path / "scanengine" / ("sub" if "from .. " in source else "") / "x.py"
    where.parent.mkdir(parents=True, exist_ok=True)
    where.write_text(source)
    assert "scanengine.tiers" in _imports(where, root=tmp_path), _imports(where, root=tmp_path)


def test_r1_the_importer_pin_does_not_count_a_tiers_attribute(tmp_path):
    where = tmp_path / "scanengine" / "x.py"
    where.parent.mkdir(parents=True)
    where.write_text("from .rules import RuleSet\nx = RuleSet().tiers\ny = {'tiers': 1}.get('tiers')\n")
    assert "scanengine.tiers" not in _imports(where, root=tmp_path)


def test_r1_only_a_truly_fragile_rule_4_decision_is_promoted():
    """NIT-1 (§1.4 rule 3): a hand-made rule-4 decision at another tier never rises."""
    odd = Decision(EMBEDDED, 4, "x", True)
    assert tiers.after_reads(odd, Reads(product_tier=INFRASTRUCTURE, product_pattern="p")) == odd


@pytest.mark.parametrize("device", [None, {}, {"ports": "22", "vendor": ""}, {"ports": [22], "vendor": ""},
                                    {"ports": [{"port": "22"}], "vendor": ""},
                                    {"ports": [{"port": True, "proto": "tcp"}], "vendor": ""}],
                         ids=["none", "empty", "ports-str", "ports-ints", "port-str", "port-bool"])
def test_r1_a_device_that_cannot_be_read_is_leave_alone_even_on_a_plain_row(device):
    """NIT-2: a plain row (camera-ports: embedded) never reads the device, so the device's shape is checked first."""
    d = tiers.decide(device, ("camera-ports",), RS)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1) and "could not be judged" in d.why


@pytest.mark.parametrize("bad", ["int-key", "not-a-signature"])
def test_r1_a_hand_built_ruleset_of_the_wrong_shape_is_a_tier_error(bad):
    """NIT-3: never a TypeError or AttributeError."""
    rs = (dataclasses.replace(RS, tiers={**RS.tiers, 5: "nothing"}) if bad == "int-key"
          else dataclasses.replace(RS, fragile=[*RS.fragile, "camera-ports"]))
    with pytest.raises(TierError):
        tiers.check_ruleset(rs)


def test_r1_an_off_link_vendor_is_never_read():
    """NIT-5: a vendor is a card's maker; with no MAC the network-device role is judged with no vendor, as the printer
    path does (an off-link box whose record names Juniper with 22+179 earns nothing)."""
    box = dev([22, 179], on_link=False)
    box["vendor"] = JUNIPER
    assert tiers.decide(box, ("network-bgp",), RS).tier == TRULY_FRAGILE
    assert tier(dev([22, 179], JUNIPER)) == INFRASTRUCTURE


@pytest.mark.parametrize("reads", [Reads(ot_text=True), Reads(old_software=True), "not reads"],
                         ids=["ot-text", "old-software", "unreadable"])
def test_r1_a_leave_alone_decision_keeps_its_own_reason(reads):
    """A forced leave_alone (an exclusion, a run with no build) is returned as it is: no light-read verdict rewrites its rule
    or its reason in the record."""
    forced = tiers.decide(dev([22], NETGEAR), ("network-maker",), RS, forced="excluded by the site")
    assert tiers.after_reads(forced, reads) == forced


def test_r1_a_device_whose_fields_cannot_be_read_is_leave_alone():
    """A device of the right shape whose maker field is not text: the role rules cannot read it, so it is never guessed."""
    box = dev([22], NETGEAR)
    box["ports"][0]["product"] = 5          # the shape is right; a role rule cannot read the product (r2: vendor=5 is
    d = tiers.decide(box, ("network-maker",), RS)       # now caught by _device_ok, so this reaches decide's except)
    assert (d.tier, d.rule) == (LEAVE_ALONE, 1) and "could not be judged" in d.why



# --- r2 (review reviews-verbatim/next343-t1-r1-critical-e0be5f5c.md) -------------------------------------------------

def _no_vendor(on_link):
    box = dev([22, 179], JUNIPER, on_link=on_link)
    del box["vendor"]
    return box


def _vendor_5_off_link():
    box = dev([22, 179], on_link=False)
    box["vendor"] = 5
    return box


def _macs_text():
    box = dev([22, 179], JUNIPER)
    box["macs"] = MAC
    return box


@pytest.mark.parametrize("make", [lambda: _no_vendor(True), lambda: _no_vendor(False), _vendor_5_off_link, _macs_text],
                         ids=["no-vendor-on-link", "no-vendor-off-link", "vendor-5-off-link", "macs-text"])
@pytest.mark.parametrize("sig", ["network-bgp", "network-maker"])
def test_r2_a_device_with_an_unreadable_vendor_or_macs_is_leave_alone(make, sig):
    """MUST-1: r1's off-link vendor blanking must not hide a missing or unreadable vendor (leave_alone at 96baff61)."""
    d = tiers.decide(make(), (sig,), RS)
    assert (d.tier, d.rule, d.promotable) == (LEAVE_ALONE, 1, False) and "could not be judged" in d.why


@pytest.mark.parametrize("source", [
    "import importlib\nn = 'x'\nimportlib.import_module(n)\n",
    "import importlib\nimportlib.import_module('scanengine.' + 'tiers')\n",
    "import importlib\nt = 'tiers'\nimportlib.import_module(f'scanengine.{t}')\n",
    "name = 'x'\n__import__(name)\n",
    "import scanengine\ngetattr(scanengine, 'tiers')\n",
    "import scanengine\nscanengine.tiers.decide\n",
    "import sys\nsys.modules['scanengine.tiers']\n",
    "import sys\nsys.modules.get('scanengine.tiers')\n",
    "from scanengine import *\n",
    "exec('from scanengine import tiers')\n",
    "eval(\"__import__('scanengine.tiers')\")\n",
    "code = 'x'\nexec(code)\n",
    "exec('this is not ( python')\n",
    # T2, pen ruling on r2 N1 (2 Dec): the reviewer's partial fix
    "import scanengine as se\nse.tiers.decide\n",
    "__import__('scanengine').tiers\n",
    "import importlib\nimportlib.import_module('scanengine').tiers\n",
    "import importlib.util\nimportlib.util.spec_from_file_location('t', 'scanengine/tiers.py')\n",
], ids=["import-module-var", "concat", "f-string", "dunder-import-var", "getattr", "attribute", "sys-modules",
        "sys-modules-get", "star", "exec-const", "eval-const", "exec-var", "exec-unparsable",
        "alias-attribute", "dunder-import-attribute", "import-module-attribute", "file-path"])
def test_r2_the_importer_pin_sees_every_dynamic_way_in(tmp_path, source):
    """MUST-2: a tiers attribute read off scanengine, getattr(..., 'tiers'), a sys.modules key, a star import, and any
    import_module / __import__ / exec / eval / compile whose argument is not a constant (none exist in scanengine/ or app/
    today); a constant exec or eval string is read as code too."""
    where = tmp_path / "scanengine" / "x.py"
    where.parent.mkdir(parents=True)
    where.write_text(source)
    assert "scanengine.tiers" in _imports(where, root=tmp_path), _imports(where, root=tmp_path)


def test_r2_a_constant_exec_of_other_code_is_not_an_import(tmp_path):
    where = tmp_path / "scanengine" / "x.py"
    where.parent.mkdir(parents=True)
    where.write_text("exec('x = 1')\nimport importlib\nimportlib.import_module('json')\n")
    assert "scanengine.tiers" not in _imports(where, root=tmp_path)


def test_t2_a_tiers_attribute_off_other_values_is_not_an_import(tmp_path):
    """N1's fix reads `.tiers` only off scanengine (by any alias) or off an import call: RuleSet.tiers stays legal."""
    where = tmp_path / "scanengine" / "x.py"
    where.parent.mkdir(parents=True)
    where.write_text("from scanengine.rules import load\nimport json as se\nload('r.yml').tiers\nse.tiers\n"
                     "import scanengine.rules as sr\nsr.tiers\n")
    assert "scanengine.tiers" not in _imports(where, root=tmp_path)
