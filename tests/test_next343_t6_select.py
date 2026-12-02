"""NEXT 343 T6 (FRAGILE-TIERS-1N, spec v6 §2.2-2.4; v6.1 §D): scanengine.tierselect.select, the stage-side narrowing of
the guard's run list of tier templates to one device.

- Narrow-only: every returned entry `is` one of the given entries (identity, never a copy), no duplicates (by identity,
  and by path: the first wins [J]), input order kept within each step, batches of at most 10 (v6 §2.4).
- embedded: KEV entries whose vendor matches the device's OUI maker, or whose (vendor, product) matches the light-read
  pattern's product. infrastructure: those first, then same-vendor entries of severity high or critical (not KEV, not
  already chosen). truly_fragile, leave_alone, and any other or unreadable tier: nothing. Unknown maker and no product:
  nothing.
- Matching is exact after lowercasing (the maker is also stripped: the IEEE registry has trailing blanks [J]); no
  substring, no regex.
- Fail closed: a malformed entry is dropped (never raises); a malformed entries container, maker or product_ids gives
  nothing.
Entries are a local frozen dataclass of the §D TierTemplate shape (tierfilter.py is T12's and does not exist yet).
Test data: example.com only; no addresses are needed."""
import hashlib
from dataclasses import dataclass

import pytest

from scanengine import tierselect
from scanengine.tierselect import select

EMB, INFRA = "embedded", "infrastructure"


@dataclass(frozen=True)
class T:
    """The v6.1 §D TierTemplate shape."""
    path: str
    sha256: str
    template_id: str
    severity: str
    tags: frozenset
    vendor: str | None
    product: str | None
    kev: bool


_N = [0]


def t(vendor, product=None, severity="critical", kev=True, path=None, tags=None):
    _N[0] += 1
    path = path or f"http/cves/2099/CVE-2099-{_N[0]:05d}.yaml"
    if tags is None:
        tags = frozenset({"cve", "kev"} if kev else {"cve"})
    return T(path=path, sha256=hashlib.sha256(path.encode()).hexdigest(), template_id=path.rsplit("/", 1)[-1][:-5],
             severity=severity, tags=tags, vendor=vendor, product=product, kev=kev)


def flat(batches):
    return [e for b in batches for e in b]


def same(got, want):
    """`got` (batches) holds exactly the objects of `want`, in that order, by identity."""
    out = flat(got)
    assert len(out) == len(want), (out, want)
    assert all(a is b for a, b in zip(out, want)), (out, want)


# --- embedded -----------------------------------------------------------------------------------------------------------

def test_embedded_by_maker_keeps_only_that_makers_kev_entries_in_input_order():
    k1 = t("hikvision", "ds-2cd2032-i_firmware")
    other_kev = t("dahuasecurity", "ipc-hum7xxx_firmware")
    not_kev = t("hikvision", "intercom_broadcast_system", kev=False)
    k2 = t("hikvision", "intercom_broadcast_system")
    no_vendor = t(None)
    got = select((k1, other_kev, not_kev, k2, no_vendor), tier=EMB,
                 maker="Hangzhou Hikvision Digital Technology Co.,Ltd.", product_ids=())
    same(got, [k1, k2])


def test_embedded_by_product_pattern_alone_matches_vendor_and_product():
    hit = t("dahuasecurity", "ipc-hum7xxx_firmware")
    same_vendor_other_product = t("dahuasecurity", "smart_parking_management")
    not_kev = t("dahuasecurity", "ipc-hum7xxx_firmware", kev=False)
    got = select([same_vendor_other_product, hit, not_kev], tier=EMB, maker=None, product_ids=("cam-dahua-model",))
    same(got, [hit])


def test_embedded_never_takes_high_or_critical_entries_that_are_not_kev():
    e = [t("hikvision", "ds-2cd2032-i_firmware", severity=s, kev=False) for s in ("critical", "high")]
    assert select(e, tier=EMB, maker="Hangzhou Hikvision Digital Technology Co.,Ltd.",
                  product_ids=("cam-hikvision-model",)) == ()


def test_embedded_maker_and_product_together_is_the_union_in_input_order():
    by_product = t("dahuasecurity", "ipc-hum7xxx_firmware")
    by_maker = t("hikvision", "ds-2cd2032-i_firmware")
    got = select([by_product, by_maker], tier=EMB, maker="Hangzhou Hikvision Digital Technology Co.,Ltd.",
                 product_ids=("cam-dahua-model",))
    same(got, [by_product, by_maker])


# --- infrastructure -----------------------------------------------------------------------------------------------------

def test_infrastructure_kev_first_then_same_vendor_high_and_critical_each_in_input_order():
    hi = t("paloaltonetworks", "expedition", severity="high", kev=False)
    k1 = t("paloaltonetworks", "pan-os")
    med = t("paloaltonetworks", "pan-os", severity="medium", kev=False)
    crit = t("paloaltonetworks", "globalprotect", severity="critical", kev=False)
    k2 = t("paloaltonetworks", "pan-os", severity="medium")         # a KEV entry of any severity counts in step 1
    low, info, unknown = (t("paloaltonetworks", "pan-os", severity=s, kev=False) for s in ("low", "info", "unknown"))
    foreign_kev = t("fortinet", "fortios")
    foreign_crit = t("fortinet", "fortios", kev=False)
    entries = [hi, k1, med, foreign_kev, crit, low, k2, info, unknown, foreign_crit]
    got = select(entries, tier=INFRA, maker="Palo Alto Networks", product_ids=())
    same(got, [k1, k2, hi, crit])


def test_infrastructure_by_product_pattern_alone():
    """FortiGate title, card maker unknown (off-link): KEV fortios first; a KEV entry of the same vendor but another
    product matches neither step (step 2 takes no KEV entry); then the vendor's high/critical non-KEV entries."""
    kev_os = t("fortinet", "fortios")
    kev_web = t("fortinet", "fortiweb")
    crit_web = t("fortinet", "fortiweb", kev=False)
    got = select([crit_web, kev_web, kev_os], tier=INFRA, maker="Unknown vendor", product_ids=("net-fortigate",))
    same(got, [kev_os, crit_web])


def test_infrastructure_union_of_maker_and_product_vendors():
    cisco_kev = t("cisco", "ios_xe")
    junos_kev = t("juniper", "junos")
    cisco_hi = t("cisco", "identity_services_engine", severity="high", kev=False)
    junos_hi = t("juniper", "junos", severity="high", kev=False)
    got = select([cisco_hi, junos_hi, junos_kev, cisco_kev], tier=INFRA, maker="Cisco Systems, Inc",
                 product_ids=("net-juniper-jweb",))
    same(got, [junos_kev, cisco_kev, cisco_hi, junos_hi])


def test_the_named_firewall_example_cve_2025_0108_is_selected_for_a_palo_alto_card():
    """v6.1 §G names CVE-2025-0108 (vendor paloaltonetworks, product pan-os in the pinned tree)."""
    e = T(path="http/cves/2025/CVE-2025-0108.yaml", sha256="0" * 64, template_id="CVE-2025-0108", severity="high",
          tags=frozenset({"cve", "cve2025", "panos", "kev"}), vendor="paloaltonetworks", product="pan-os", kev=True)
    for tier in (EMB, INFRA):
        same(select((e,), tier=tier, maker="Palo Alto Networks", product_ids=()), [e])


# --- tiers that get nothing ---------------------------------------------------------------------------------------------

NO_TIER = {"truly_fragile": "truly_fragile", "leave_alone": "leave_alone", "empty": "", "upper": "EMBEDDED",
           "padded": " infrastructure", "unknown": "deep", "none": None, "int": 1, "bytes": b"embedded",
           "list": ["embedded"]}


@pytest.mark.parametrize("label", sorted(NO_TIER))
def test_any_tier_but_embedded_or_infrastructure_gets_nothing(label):
    e = [t("fortinet", "fortios"), t("fortinet", "fortios", kev=False)]
    assert select(e, tier=NO_TIER[label], maker="Fortinet, Inc.", product_ids=("net-fortigate",)) == ()


@pytest.mark.parametrize("tier", (EMB, INFRA))
@pytest.mark.parametrize("maker", ("unknown", "private", "empty", "none"))
def test_unknown_maker_and_no_product_gets_nothing(tier, maker):
    m = {"unknown": "Unknown vendor", "private": "Private MAC (randomized)", "empty": "", "none": None}[maker]
    e = [t(v, kev=k) for v in ("cisco", "fortinet", "hikvision", "unknown", "unknown vendor", "private mac (randomized)",
                               "") for k in (True, False)]
    assert select(e, tier=tier, maker=m, product_ids=()) == ()


# --- exact matching ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("maker", ("JUNIPER NETWORKS", "juniper networks", "Juniper Networks", " Juniper Networks ",
                                   "Juniper Networks\t"))
def test_maker_matches_after_lowercasing_and_stripping(maker):
    e = t("juniper", "junos")
    same(select([e], tier=EMB, maker=maker, product_ids=()), [e])


@pytest.mark.parametrize("maker", ("Juniper", "Juniper Systems", "Juniper Networks Inc", "Juniper  Networks",
                                   "xJuniper Networks", "Cisco", "Cisco Systems", "Cisco Systems, Inc.x",
                                   "Palo Alto", "Fortinet", "juniper", "Juniper.Networks"))
def test_maker_never_matches_by_substring_prefix_or_pattern(maker):
    e = [t(v) for v in ("juniper", "cisco", "paloaltonetworks", "fortinet")]
    assert select(e, tier=INFRA, maker=maker, product_ids=()) == ()


@pytest.mark.parametrize("vendor", ("cisco_systems", "ciscosystems", "cisco ", " cisco", "cisc", "xcisco", "cisco-meraki",
                                    "cisco.*", ""))
def test_entry_vendor_must_equal_a_table_vendor(vendor):
    assert select([t(vendor)], tier=INFRA, maker="Cisco Systems, Inc", product_ids=()) == ()


def test_entry_vendor_and_product_are_lowercased_before_matching():
    a = t("CISCO", "IOS_XE")
    b = t("Hikvision", "DS-2CD2032-I_FIRMWARE")
    same(select([a], tier=INFRA, maker=None, product_ids=("net-cisco-ios-server",)), [a])
    same(select([b], tier=EMB, maker=None, product_ids=("cam-hikvision-model",)), [b])


@pytest.mark.parametrize("product", ("ios_xe2", "ios-xe", "iosxe", "ios_x", "", None))
def test_entry_product_must_equal_a_pattern_product(product):
    assert select([t("cisco", product)], tier=EMB, maker=None, product_ids=("net-cisco-ios-server",)) == ()
    assert select([t("cisco", product)], tier=INFRA, maker=None, product_ids=("net-cisco-ios-server",)) == ()


def test_entry_with_no_vendor_matches_nothing_but_a_null_product_still_matches_by_maker():
    no_vendor = t(None, "pan-os")
    no_product = t("paloaltonetworks", None)
    same(select([no_vendor, no_product], tier=INFRA, maker="Palo Alto Networks", product_ids=()), [no_product])


def test_a_pattern_id_for_another_tier_counts_for_nothing():
    """[J] a product pattern counts only for the tier it names (lightjudge PROMOTION_PATTERNS): a camera with a FortiGate
    title, or network gear with a camera model title, gets nothing from that pattern."""
    assert select([t("fortinet", "fortios")], tier=EMB, maker=None, product_ids=("net-fortigate",)) == ()
    assert select([t("hikvision", "ds-2cd2032-i_firmware")], tier=INFRA, maker=None,
                  product_ids=("cam-hikvision-model",)) == ()


@pytest.mark.parametrize("pid", ("net-fortigate2", "NET-FORTIGATE", "net-fortigate,hv-esxi", "", "fortinet"))
def test_an_unknown_pattern_id_counts_for_nothing(pid):
    assert select([t("fortinet", "fortios"), t("vmware", "esxi")], tier=INFRA, maker=None, product_ids=(pid,)) == ()


def test_an_unknown_pattern_id_beside_a_known_one_is_ignored():
    e = t("fortinet", "fortios")
    same(select([e], tier=INFRA, maker=None, product_ids=("no-such-pattern", "net-fortigate")), [e])


# --- malformed input -----------------------------------------------------------------------------------------------------

class Raising:
    """Every attribute a TierTemplate has, but reading `kev` raises."""
    path, sha256, template_id, severity = "http/cves/x.yaml", "a" * 64, "x", "critical"
    tags, vendor, product = frozenset({"kev"}), "fortinet", "fortios"

    @property
    def kev(self):
        raise RuntimeError("boom")


class StrSub(str):
    pass


class FrozenSub(frozenset):
    pass


def _good():
    return t("fortinet", "fortios")


def _bad(**over):
    base = _good()
    fields = {k: getattr(base, k) for k in T.__dataclass_fields__}
    fields.update(over)
    return T(**fields)


def _missing(name):
    fields = [k for k in T.__dataclass_fields__ if k != name]
    cls = type(f"No_{name}", (), {})
    obj = cls()
    for k in fields:
        setattr(obj, k, getattr(_good(), k))
    return obj


BAD_ENTRIES = {
    "missing-path": lambda: _missing("path"),
    "missing-sha256": lambda: _missing("sha256"),
    "missing-template_id": lambda: _missing("template_id"),
    "missing-severity": lambda: _missing("severity"),
    "missing-tags": lambda: _missing("tags"),
    "missing-vendor": lambda: _missing("vendor"),
    "missing-product": lambda: _missing("product"),
    "missing-kev": lambda: _missing("kev"),
    "kev-raises": lambda: Raising(),
    "vendor-int": lambda: _bad(vendor=5),
    "vendor-bytes": lambda: _bad(vendor=b"fortinet"),
    "vendor-str-subclass": lambda: _bad(vendor=StrSub("fortinet")),
    "product-int": lambda: _bad(product=7),
    "tags-set": lambda: _bad(tags={"kev"}),
    "tags-list": lambda: _bad(tags=["kev"]),
    "tags-str": lambda: _bad(tags="kev"),
    "tags-frozenset-subclass": lambda: _bad(tags=FrozenSub({"kev"})),
    "tags-non-str-member": lambda: _bad(tags=frozenset({"kev", 3})),
    "kev-int": lambda: _bad(kev=1),
    "kev-str": lambda: _bad(kev="true"),
    "kev-none": lambda: _bad(kev=None),
    "kev-true-without-tag": lambda: _bad(tags=frozenset({"cve"})),
    "kev-false-with-tag": lambda: _bad(kev=False, severity="critical"),
    "severity-int": lambda: _bad(severity=9),
    "severity-unknown-word": lambda: _bad(severity="severe"),
    "severity-none": lambda: _bad(severity=None),
    "severity-upper": lambda: _bad(severity="CRITICAL"),
    "sha256-short": lambda: _bad(sha256="a" * 63),
    "sha256-upper": lambda: _bad(sha256="A" * 64),
    "sha256-not-hex": lambda: _bad(sha256="g" * 64),
    "sha256-int": lambda: _bad(sha256=0),
    "path-empty": lambda: _bad(path=""),
    "path-absolute": lambda: _bad(path="/etc/x.yaml"),
    "path-dotdot": lambda: _bad(path="http/../../x.yaml"),
    "path-backslash": lambda: _bad(path="http\\x.yaml"),
    "path-nul": lambda: _bad(path="http/x\x00.yaml"),
    "path-int": lambda: _bad(path=3),
    "template_id-int": lambda: _bad(template_id=3),
    "none": lambda: None,
    "int": lambda: 42,
    "str": lambda: "http/cves/x.yaml",
    "dict": lambda: {"path": "http/x.yaml", "vendor": "fortinet", "kev": True},
}


@pytest.mark.parametrize("label", sorted(BAD_ENTRIES))
@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_a_malformed_entry_is_dropped_and_never_raises(label, tier):
    a, b = _good(), _good()
    bad = BAD_ENTRIES[label]()
    got = select([a, bad, b], tier=tier, maker="Fortinet, Inc.", product_ids=("net-fortigate",))
    same(got, [a, b])


@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_a_malformed_entry_alone_gives_nothing(tier):
    for label in sorted(BAD_ENTRIES):
        assert select([BAD_ENTRIES[label]()], tier=tier, maker="Fortinet, Inc.", product_ids=("net-fortigate",)) == ()


BAD_CONTAINERS = {"none": lambda: None, "generator": lambda: (x for x in [_good()]), "set": lambda: {_good()},
                  "dict": lambda: {_good(): 1}, "str": lambda: "fortinet", "int": lambda: 3,
                  "frozenset": lambda: frozenset({_good()}), "one-entry": lambda: _good()}


@pytest.mark.parametrize("label", sorted(BAD_CONTAINERS))
def test_entries_not_a_tuple_or_list_gives_nothing(label):
    assert select(BAD_CONTAINERS[label](), tier=INFRA, maker="Fortinet, Inc.", product_ids=("net-fortigate",)) == ()


BAD_MAKERS = {"int": 5, "bytes": b"Fortinet, Inc.", "list": ["Fortinet, Inc."], "tuple": ("Fortinet, Inc.",),
              "str-subclass": StrSub("Fortinet, Inc."), "object": object(), "true": True}


@pytest.mark.parametrize("label", sorted(BAD_MAKERS))
def test_a_malformed_maker_gives_nothing_even_with_a_product(label):
    e = [t("fortinet", "fortios"), t("fortinet", "fortiweb", kev=False)]
    assert select(e, tier=INFRA, maker=BAD_MAKERS[label], product_ids=("net-fortigate",)) == ()


BAD_PRODUCT_IDS = {"none": None, "str": "net-fortigate", "bytes": b"net-fortigate", "int": 1,
                   "dict": {"net-fortigate": 1}, "generator-of-str": "gen", "member-int": (1,),
                   "member-bytes": (b"net-fortigate",), "member-none": (None,), "member-str-subclass": "sub",
                   "list-member-int": ["net-fortigate", 2]}


@pytest.mark.parametrize("label", sorted(BAD_PRODUCT_IDS))
def test_malformed_product_ids_give_nothing_even_with_a_maker(label):
    value = BAD_PRODUCT_IDS[label]
    if label == "generator-of-str":
        value = (x for x in ("net-fortigate",))
    elif label == "member-str-subclass":
        value = (StrSub("net-fortigate"),)
    e = [t("fortinet", "fortios"), t("fortinet", "fortiweb", kev=False)]
    assert select(e, tier=INFRA, maker="Fortinet, Inc.", product_ids=value) == ()


@pytest.mark.parametrize("label", ("tuple", "list", "frozenset", "set", "empty-tuple"))
def test_product_ids_may_be_a_tuple_list_frozenset_or_set(label):
    value = {"tuple": ("net-fortigate",), "list": ["net-fortigate"], "frozenset": frozenset({"net-fortigate"}),
             "set": {"net-fortigate"}, "empty-tuple": ()}[label]
    e = t("fortinet", "fortios")
    same(select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=value), [e])


def test_select_takes_keywords_only():
    with pytest.raises(TypeError):
        select([], INFRA, "Fortinet, Inc.", ())          # noqa: the keyword-only signature is the contract


# --- narrow-only: identity, duplicates, batches ---------------------------------------------------------------------------

def test_every_returned_entry_is_a_given_object_never_an_equal_copy():
    a = t("fortinet", "fortios")
    twin = T(**{k: getattr(a, k) for k in T.__dataclass_fields__})
    assert twin == a and twin is not a
    got = flat(select([twin], tier=INFRA, maker="Fortinet, Inc.", product_ids=()))
    assert len(got) == 1 and got[0] is twin and got[0] is not a


def test_nothing_is_returned_that_was_not_given():
    given = [t("fortinet", "fortios", kev=bool(i % 2), severity=s) for i, s in enumerate(
        ("critical", "high", "medium", "low", "info", "unknown") * 3)]
    ids = {id(e) for e in given}
    for tier in (EMB, INFRA):
        out = flat(select(given, tier=tier, maker="Fortinet, Inc.", product_ids=("net-fortigate",)))
        assert out and all(id(e) in ids for e in out)
        assert len({id(e) for e in out}) == len(out)


def test_the_same_object_given_twice_is_returned_once():
    a = t("fortinet", "fortios")
    same(select([a, a, a], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [a])


def test_two_entries_with_one_path_return_only_the_first():
    a = t("fortinet", "fortios", path="http/cves/2099/CVE-2099-0001.yaml")
    b = t("fortinet", "fortios", path="http/cves/2099/CVE-2099-0001.yaml", severity="high")
    same(select([a, b], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [a])


def test_a_path_chosen_in_step_one_is_not_chosen_again_in_step_two():
    a = t("fortinet", "fortios")
    b = t("fortinet", "fortiweb", kev=False, path=a.path)
    same(select([a, b], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [a])


@pytest.mark.parametrize("n,sizes", ((0, ()), (1, (1,)), (9, (9,)), (10, (10,)), (11, (10, 1)), (20, (10, 10)),
                                     (25, (10, 10, 5))), ids=("n0", "n1", "n9", "n10", "n11", "n20", "n25"))
def test_batches_hold_at_most_ten_in_order(n, sizes):
    e = [t("fortinet", "fortios") for _ in range(n)]
    got = select(e, tier=EMB, maker="Fortinet, Inc.", product_ids=())
    assert type(got) is tuple and all(type(b) is tuple for b in got)
    assert tuple(len(b) for b in got) == sizes
    same(got, e)


def test_infrastructure_batches_are_kev_then_high_cut_into_tens():
    kev = [t("cisco", "ios_xe") for _ in range(7)]
    hi = [t("cisco", "ios", severity="high", kev=False) for _ in range(6)]
    mixed = [x for pair in zip(hi, kev) for x in pair] + kev[6:]
    got = select(mixed, tier=INFRA, maker="Cisco Systems, Inc", product_ids=())
    assert tuple(len(b) for b in got) == (10, 3)
    same(got, kev + hi)


def test_select_is_deterministic():
    e = [t(v, kev=k, severity=s) for v in ("cisco", "juniper") for k in (True, False) for s in ("high", "medium")]
    args = dict(tier=INFRA, maker="Cisco Systems, Inc", product_ids=("net-juniper-jweb",))
    one, two = select(e, **args), select(list(e), **args)
    assert [id(x) for x in flat(one)] == [id(x) for x in flat(two)]


def test_select_never_raises_on_a_mixed_bag():
    bag = [BAD_ENTRIES[k]() for k in sorted(BAD_ENTRIES)] + [_good()]
    for tier in (EMB, INFRA, "truly_fragile", None):
        for maker in ("Fortinet, Inc.", None, 3):
            for pids in ((), ("net-fortigate",), None, "x"):
                out = select(bag, tier=tier, maker=maker, product_ids=pids)
                assert type(out) is tuple
    assert tierselect.BATCH == 10


class _RaisingMeta(type):
    def __eq__(cls, other):
        raise RuntimeError("no comparing me")

    __hash__ = type.__hash__


class OddList(metaclass=_RaisingMeta):
    """Its type cannot even be compared: any check that compares types raises."""


@pytest.mark.parametrize("where", ("entries", "product_ids"))
def test_an_input_whose_type_cannot_be_compared_gives_nothing(where):
    e = [t("fortinet", "fortios")]
    entries, ids = (OddList(), ()) if where == "entries" else (e, OddList())
    assert select(entries, tier=INFRA, maker="Fortinet, Inc.", product_ids=ids) == ()


def test_an_internal_error_gives_nothing_never_an_exception(monkeypatch):
    def boom(*_args):
        raise RuntimeError("internal")

    monkeypatch.setattr(tierselect, "_wanted", boom)
    assert select([t("fortinet", "fortios")], tier=INFRA, maker="Fortinet, Inc.", product_ids=()) == ()
