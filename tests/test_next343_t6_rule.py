"""NEXT 343 T6 r1 (pen rulings 2 Dec; v6.1 §D.2, §D.3): scanengine.tiers.entry_allowed(entry, tier, maker, product_ids),
the ONE per-entry rule that tierselect.select uses and the guard's §D.3 check will use (T7b). Pure, never raises; any
input it cannot read is False (fail closed). Every way it refuses has its own test here; the allow paths too.

allowed only if all hold:
- tier is exactly "embedded" or "infrastructure"; maker None or exactly a str; product_ids a tuple, list, frozenset or
  set of exact strs; the entry exactly the §D shape (tests/test_next343_t6_select.py BAD_ENTRIES, PATH_*);
- the entry has a vendor;
- `earned` (r2, pen ruling T6-R1-RULINGS-3D B: a required keyword) is exactly one of the six classes and earns `tier`;
- a maker row counts only if its class IS `earned` and it counts on the vendor alone (not Meraki, Ruckus); a hypervisor
  earning matches no maker row (SHOULD-1(b)); a pattern row counts only if its class earns `tier`;
- a pattern of this tier given (the product is known), on either tier (r2, NIT-3 ruling): (vendor, product) must be one
  of its pairs, the maker adds nothing; else the vendor must be the maker row's;
- embedded: KEV; infrastructure: KEV or high/critical."""
import hashlib
from dataclasses import dataclass

import pytest

from scanengine import tiers

EMB, INFRA = "embedded", "infrastructure"
HIK = "Hangzhou Hikvision Digital Technology Co.,Ltd."


@dataclass(frozen=True)
class T:
    path: str
    sha256: str
    template_id: str
    severity: str
    tags: frozenset
    vendor: str | None
    product: str | None
    kev: bool


_AUTO = object()
_DEFAULT_EARNED = {INFRA: "network", EMB: "camera"}


def auto_earned(tier, maker):
    """T6 r2 (pen ruling T6-R1-RULINGS-3D B): the class that earned the device's tier, when a test does not name it: the
    class of its card's maker row when that row's class earns this tier (the usual case: the card earned it), else
    network for infrastructure, camera for embedded. Tests of `earned` itself pass it explicitly."""
    row = tiers.MAKER_VENDORS.get(maker.strip().lower()) if type(maker) is str else None
    if row is not None and tiers.CLASS_TIER[row.cls] == tier:
        return row.cls
    return _DEFAULT_EARNED.get(tier, "network") if type(tier) is str else "network"


def entry_allowed(*args, earned=_AUTO, **kwargs):
    """tiers.entry_allowed, looked up at call time; `earned` from auto_earned when the test does not give it."""
    if earned is _AUTO:
        tier = args[1] if len(args) > 1 else kwargs.get("tier")
        maker = args[2] if len(args) > 2 else kwargs.get("maker")
        earned = auto_earned(tier, maker)
    return tiers.entry_allowed(*args, earned=earned, **kwargs)


def t(vendor, product=None, severity="critical", kev=True, path="http/cves/2099/CVE-2099-00001.yaml"):
    return T(path=path, sha256=hashlib.sha256(path.encode()).hexdigest(), template_id="CVE-2099-00001",
             severity=severity, tags=frozenset({"cve", "kev"} if kev else {"cve"}), vendor=vendor, product=product,
             kev=kev)


# --- the allow paths -------------------------------------------------------------------------------------------------

def test_allows_embedded_kev_by_maker():
    assert entry_allowed(t("hikvision", "anything"), EMB, HIK, ()) is True


def test_allows_embedded_kev_by_pattern_pair():
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware"), EMB, None, ("cam-hikvision-server",)) is True


def test_allows_infrastructure_kev_of_any_severity_by_maker_with_no_product():
    assert entry_allowed(t("fortinet", "fortiweb", severity="low"), INFRA, "Fortinet, Inc.", ()) is True


@pytest.mark.parametrize("severity", ("high", "critical"))
def test_allows_infrastructure_high_or_critical_by_maker_with_no_product(severity):
    assert entry_allowed(t("fortinet", "fortiweb", severity=severity, kev=False), INFRA, "Fortinet, Inc.", ()) is True


@pytest.mark.parametrize("kev", (True, False), ids=("kev", "not-kev"))
def test_allows_infrastructure_by_pattern_pair(kev):
    assert entry_allowed(t("fortinet", "fortiproxy", kev=kev), INFRA, None, ("net-fortigate",)) is True


def test_keywords_work_too():
    assert entry_allowed(entry=t("vmware", "esxi"), tier=INFRA, maker=None, product_ids=("hv-esxi",)) is True


# --- every refusal path ------------------------------------------------------------------------------------------------

class AlwaysEqual(str):
    """r1 critical NIT-1: a str subclass equal to everything would pass `tier in TEMPLATE_TIERS` and every class gate
    (`CLASS_TIER[row.cls] == tier` through the reflected __eq__); only the exact-str check stops it."""
    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("infrastructure")


@pytest.mark.parametrize("tier", ("truly_fragile", "leave_alone", "", "EMBEDDED", " infrastructure", None, 1,
                                  AlwaysEqual("infrastructure"), AlwaysEqual("embedded")),
                         ids=("truly_fragile", "leave_alone", "empty", "upper", "padded", "none", "int",
                              "always-equal-infrastructure", "always-equal-embedded"))
def test_refuses_a_tier_that_is_not_one_of_the_two(tier):
    assert entry_allowed(t("fortinet", "fortios"), tier, "Fortinet, Inc.", ("net-fortigate",)) is False
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware"), tier, "Fortinet, Inc.", ("net-fortigate",)) is False


class StrSub(str):
    pass


@pytest.mark.parametrize("maker", (5, b"Fortinet, Inc.", ["Fortinet, Inc."], StrSub("Fortinet, Inc.")),
                         ids=("int", "bytes", "list", "str-subclass"))
def test_refuses_a_malformed_maker_even_with_a_product(maker):
    assert entry_allowed(t("fortinet", "fortios"), INFRA, maker, ("net-fortigate",)) is False


@pytest.mark.parametrize("ids", (None, "net-fortigate", (1,), (StrSub("net-fortigate"),), {"net-fortigate": 1}),
                         ids=("none", "str", "member-int", "member-str-subclass", "dict"))
def test_refuses_malformed_product_ids_even_with_a_maker(ids):
    assert entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ids) is False


def test_refuses_an_entry_not_of_the_d_shape():
    assert entry_allowed(object(), INFRA, "Fortinet, Inc.", ()) is False
    assert entry_allowed(None, INFRA, "Fortinet, Inc.", ()) is False


def test_refuses_an_entry_with_no_vendor():
    assert entry_allowed(t(None, "fortios"), INFRA, None, ("net-fortigate",)) is False
    assert entry_allowed(t(None, None), INFRA, "Fortinet, Inc.", ()) is False


def test_refuses_a_vendor_that_is_not_the_makers():
    assert entry_allowed(t("hikvision", "x"), INFRA, "Fortinet, Inc.", ()) is False
    assert entry_allowed(t("fortinet", "x"), EMB, HIK, ()) is False


def test_refuses_an_unknown_maker_with_no_product():
    assert entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet", ()) is False
    assert entry_allowed(t("fortinet", "fortios"), INFRA, None, ()) is False


def test_refuses_a_maker_row_whose_class_earns_the_other_tier():
    assert entry_allowed(t("hpe", "x"), INFRA, "Hewlett Packard Enterprise", ()) is False       # bmc -> embedded
    assert entry_allowed(t("fortinet", "x"), EMB, "Fortinet, Inc.", ()) is False                # network -> infra


@pytest.mark.parametrize("maker,vendor", (("Cisco Meraki", "cisco"), ("Ruckus Wireless", "commscope"),
                                          ("Ruckus Wireless", "ruckuswireless")), ids=("meraki", "ruckus-cs", "ruckus"))
def test_refuses_a_product_only_maker_row_on_the_vendor_alone(maker, vendor):
    assert entry_allowed(t(vendor, "x"), INFRA, maker, ()) is False


def test_refuses_a_pattern_whose_class_earns_the_other_tier():
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware", kev=False), INFRA, None,
                         ("cam-hikvision-server",)) is False
    assert entry_allowed(t("fortinet", "fortios"), EMB, None, ("net-fortigate",)) is False


def test_refuses_an_unknown_pattern_id():
    assert entry_allowed(t("fortinet", "fortios"), INFRA, None, ("net-fortigate2",)) is False


def test_refuses_a_pair_not_of_the_known_product_on_infrastructure():
    """r1 ruling 2: the device's product is known, so another product of the same vendor is refused, KEV or not."""
    assert entry_allowed(t("fortinet", "fortiweb"), INFRA, None, ("net-fortigate",)) is False
    assert entry_allowed(t("fortinet", "fortiweb", kev=False), INFRA, None, ("net-fortigate",)) is False


def test_refuses_the_makers_vendor_when_a_product_is_known_on_infrastructure():
    """r1 ruling 2: the maker adds nothing once a pattern of this tier is given."""
    assert entry_allowed(t("cisco", "ios_xe"), INFRA, "Cisco Systems, Inc", ("net-juniper-jweb",)) is False
    assert entry_allowed(t("asus", "gt-ac2900_firmware"), INFRA, "ASUSTeK COMPUTER INC.", ("hv-proxmox",)) is False


def test_refuses_a_known_pattern_with_no_pair_in_the_tree():
    """net-mikrotik-swos names no (vendor, product) pair (no SwOS template in the tree): a MikroTik card with that title
    gets no template by vendor (the product is known; narrow-only)."""
    assert entry_allowed(t("mikrotik", "routeros"), INFRA, "Routerboard.com", ("net-mikrotik-swos",)) is False


@pytest.mark.parametrize("severity", ("medium", "low", "info", "unknown"))
def test_refuses_infrastructure_non_kev_below_high(severity):
    assert entry_allowed(t("fortinet", "fortios", severity=severity, kev=False), INFRA, "Fortinet, Inc.", ()) is False
    assert entry_allowed(t("fortinet", "fortios", severity=severity, kev=False), INFRA, None, ("net-fortigate",)) is False


@pytest.mark.parametrize("severity", ("critical", "high"))
def test_refuses_embedded_non_kev_whatever_its_severity(severity):
    assert entry_allowed(t("hikvision", "x", severity=severity, kev=False), EMB, HIK, ()) is False
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware", severity=severity, kev=False), EMB, None,
                         ("cam-hikvision-server",)) is False


def test_refuses_on_an_embedded_pattern_pair_of_another_product():
    """NEXT 527 r1 nit 5: a known embedded product refuses a same-vendor other product. Both arms are pinned: the
    other product is refused and the pattern's own product is allowed, so the test can fail."""
    assert entry_allowed(t("hp", "smart_parking_management"), EMB, None, ("prn-hp-ews",)) is False
    assert entry_allowed(t("hp", "laserjet"), EMB, None, ("prn-hp-ews",)) is True
    assert entry_allowed(t("hp", "officejet_pro_8730_m9l80a"), EMB, None, ("cam-axis",)) is False
    # the hold-only rows keep their 65597a00 pairs, so a Hikvision model form still selects only those pairs
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware"), EMB, HIK, ("cam-hikvision-model",)) is True


def test_refuses_and_never_raises_on_an_internal_error(monkeypatch):
    class Boom:
        def get(self, *_a):
            raise RuntimeError("internal")

    monkeypatch.setattr(tiers, "MAKER_VENDORS", Boom())
    assert entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", (), earned="network") is False


def test_returns_exactly_a_bool():
    for args in ((t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ()), (None, None, None, None)):
        assert type(entry_allowed(*args)) is bool


# --- T6 r2 (pen ruling T6-R1-RULINGS-3D): `earned`, the embedded known-product rule ----------------------------------

def test_r2_earned_is_a_required_keyword_with_no_default():
    with pytest.raises(TypeError):
        tiers.entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ())
    with pytest.raises(TypeError):
        tiers.entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", (), "network")


class _AlwaysEqualEarned(str):
    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("network")


@pytest.mark.parametrize("earned", (None, "", "NETWORK", " network", "router", "nothing", "embedded", "infrastructure",
                                    1, b"network", ("network",), _AlwaysEqualEarned("network")),
                         ids=("none", "empty", "upper", "padded", "unknown", "nothing", "a-tier", "the-other-tier",
                              "int", "bytes", "tuple", "always-equal"))
def test_r2_an_unknown_or_unexpected_earned_gives_nothing(earned):
    for e, tier, maker, ids in ((t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ()),
                                (t("fortinet", "fortios"), INFRA, None, ("net-fortigate",)),
                                (t("hikvision", "ds-2cd2032-i_firmware"), EMB, HIK, ("cam-hikvision-server",))):
        assert tiers.entry_allowed(e, tier, maker, ids, earned=earned) is False


@pytest.mark.parametrize("earned,tier", (("hypervisor", EMB), ("network", EMB), ("camera", INFRA), ("printer", INFRA),
                                         ("voip", INFRA), ("bmc", INFRA)))
def test_r2_an_earned_class_of_the_other_tier_gives_nothing(earned, tier):
    """A class earns one tier (CLASS_TIER): an earning that does not give `tier` is no device the guard can have."""
    for e, maker, ids in ((t("fortinet", "fortios"), "Fortinet, Inc.", ("net-fortigate",)),
                          (t("hikvision", "ds-2cd2032-i_firmware"), HIK, ("cam-hikvision-server",))):
        assert tiers.entry_allowed(e, tier, maker, ids, earned=earned) is False


def test_r2_a_maker_row_counts_only_when_its_class_earned_the_tier():
    e = t("fortinet", "fortios")
    assert tiers.entry_allowed(e, INFRA, "Fortinet, Inc.", (), earned="network") is True
    assert tiers.entry_allowed(e, INFRA, "Fortinet, Inc.", (), earned="hypervisor") is False
    h = t("hikvision", "anything")
    assert tiers.entry_allowed(h, EMB, HIK, (), earned="camera") is True
    for other in ("printer", "voip", "bmc"):
        assert tiers.entry_allowed(h, EMB, HIK, (), earned=other) is False


@pytest.mark.parametrize("maker,vendor", (("Cisco Systems, Inc", "cisco"), ("Fortinet, Inc.", "fortinet"),
                                          ("Hewlett Packard Enterprise", "hpe"), ("Dell Inc.", "dell")))
def test_r2_a_hypervisor_earning_never_lets_the_card_maker_count(maker, vendor):
    """SHOULD-1(b): a hypervisor-earned tier (hv read confirmed, no hv-* pattern) gets nothing by its NIC or board maker
    (Cisco UCS no ASA templates); with an hv pattern known, only that pattern's pairs."""
    for kev in (True, False):
        assert tiers.entry_allowed(t(vendor, "x", kev=kev), INFRA, maker, (), earned="hypervisor") is False
        assert tiers.entry_allowed(t(vendor, "x", kev=kev), INFRA, maker, ("hv-esxi",), earned="hypervisor") is False
        assert tiers.entry_allowed(t("vmware", "esxi", kev=kev), INFRA, maker, ("hv-esxi",), earned="hypervisor") is True


def test_r2_a_dell_card_box_that_earned_embedded_by_printer_ports_gets_no_idrac_kev():
    idrac = t("dell", "emc_idrac7", path="http/cves/2018/CVE-2018-1207.yaml")
    assert tiers.entry_allowed(idrac, EMB, "Dell Inc.", (), earned="printer") is False
    assert tiers.entry_allowed(idrac, EMB, "Dell Inc.", (), earned="bmc") is True        # an iDRAC itself still does


def test_r2_an_hp_printer_with_its_pattern_known_gets_no_ilo_kev():
    """NIT-3 ruling: prn-hp-ews known -> only its pairs; the hp maker row adds nothing (no iLO 4, filed under hp)."""
    ilo = t("hp", "integrated_lights-out_4_firmware", path="http/cves/2017/CVE-2017-12542.yaml")
    laserjet = t("hp", "laserjet")
    assert tiers.entry_allowed(ilo, EMB, "HP Inc.", ("prn-hp-ews",), earned="printer") is False
    assert tiers.entry_allowed(laserjet, EMB, "HP Inc.", ("prn-hp-ews",), earned="printer") is True
    assert tiers.entry_allowed(ilo, EMB, "HP Inc.", (), earned="printer") is True       # unknown product: as before


def test_r2_embedded_known_product_takes_only_its_pairs_never_the_makers_other_products():
    other = t("hikvision", "intercom_broadcast_system")
    fw = t("hikvision", "ds-2cd2032-i_firmware")
    assert tiers.entry_allowed(other, EMB, HIK, ("cam-hikvision-server",), earned="camera") is False
    assert tiers.entry_allowed(fw, EMB, HIK, ("cam-hikvision-server",), earned="camera") is True
    assert tiers.entry_allowed(other, EMB, HIK, (), earned="camera") is True
    # a pattern of the other tier does not make the product known (r1 ruling 5 kept)
    assert tiers.entry_allowed(other, EMB, HIK, ("net-fortigate",), earned="camera") is True
