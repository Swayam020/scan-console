"""NEXT 343 T6 r1 (pen rulings 2 Dec; v6.1 §D.2, §D.3): scanengine.tiers.entry_allowed(entry, tier, maker, product_ids),
the ONE per-entry rule that tierselect.select uses and the guard's §D.3 check will use (T7b). Pure, never raises; any
input it cannot read is False (fail closed). Every way it refuses has its own test here; the allow paths too.

allowed only if all hold:
- tier is exactly "embedded" or "infrastructure"; maker None or exactly a str; product_ids a tuple, list, frozenset or
  set of exact strs; the entry exactly the §D shape (tests/test_next343_t6_select.py BAD_ENTRIES, PATH_*);
- the entry has a vendor;
- a maker row counts only if its class earns `tier` and it counts on the vendor alone (not Meraki, Ruckus);
  a pattern row counts only if its class earns `tier`;
- embedded: KEV, and the vendor is the maker row's or (vendor, product) is a counted pattern's pair;
- infrastructure: KEV or high/critical; if a pattern of this tier is given, (vendor, product) must be one of its pairs
  (the maker adds nothing); else the vendor must be the maker row's."""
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


def entry_allowed(*args, **kwargs):
    """tiers.entry_allowed, looked up at call time."""
    return tiers.entry_allowed(*args, **kwargs)


def t(vendor, product=None, severity="critical", kev=True, path="http/cves/2099/CVE-2099-00001.yaml"):
    return T(path=path, sha256=hashlib.sha256(path.encode()).hexdigest(), template_id="CVE-2099-00001",
             severity=severity, tags=frozenset({"cve", "kev"} if kev else {"cve"}), vendor=vendor, product=product,
             kev=kev)


# --- the allow paths -------------------------------------------------------------------------------------------------

def test_allows_embedded_kev_by_maker():
    assert entry_allowed(t("hikvision", "anything"), EMB, HIK, ()) is True


def test_allows_embedded_kev_by_pattern_pair():
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware"), EMB, None, ("cam-hikvision-model",)) is True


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

@pytest.mark.parametrize("tier", ("truly_fragile", "leave_alone", "", "EMBEDDED", " infrastructure", None, 1),
                         ids=("truly_fragile", "leave_alone", "empty", "upper", "padded", "none", "int"))
def test_refuses_a_tier_that_is_not_one_of_the_two(tier):
    assert entry_allowed(t("fortinet", "fortios"), tier, "Fortinet, Inc.", ("net-fortigate",)) is False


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
                         ("cam-hikvision-model",)) is False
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
    """net-cisco-nxos names ("cisco", "nx-os"), which no template carries: a Cisco card with that title gets no Cisco
    template by vendor (the product is known; narrow-only)."""
    assert entry_allowed(t("cisco", "ios_xe"), INFRA, "Cisco Systems, Inc", ("net-cisco-nxos",)) is False


@pytest.mark.parametrize("severity", ("medium", "low", "info", "unknown"))
def test_refuses_infrastructure_non_kev_below_high(severity):
    assert entry_allowed(t("fortinet", "fortios", severity=severity, kev=False), INFRA, "Fortinet, Inc.", ()) is False
    assert entry_allowed(t("fortinet", "fortios", severity=severity, kev=False), INFRA, None, ("net-fortigate",)) is False


@pytest.mark.parametrize("severity", ("critical", "high"))
def test_refuses_embedded_non_kev_whatever_its_severity(severity):
    assert entry_allowed(t("hikvision", "x", severity=severity, kev=False), EMB, HIK, ()) is False
    assert entry_allowed(t("hikvision", "ds-2cd2032-i_firmware", severity=severity, kev=False), EMB, None,
                         ("cam-hikvision-model",)) is False


def test_refuses_on_an_embedded_pattern_pair_of_another_product():
    assert entry_allowed(t("dahuasecurity", "smart_parking_management"), EMB, None, ("cam-dahua-model",)) is False


def test_refuses_and_never_raises_on_an_internal_error(monkeypatch):
    class Boom:
        def get(self, *_a):
            raise RuntimeError("internal")

    monkeypatch.setattr(tiers, "MAKER_VENDORS", Boom())
    assert entry_allowed(t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ()) is False


def test_returns_exactly_a_bool():
    for args in ((t("fortinet", "fortios"), INFRA, "Fortinet, Inc.", ()), (None, None, None, None)):
        assert type(entry_allowed(*args)) is bool
