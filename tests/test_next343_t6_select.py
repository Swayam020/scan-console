"""NEXT 343 T6 (FRAGILE-TIERS-1N, spec v6 §2.2-2.4; v6.1 §D; r1 pen rulings 2 Dec): scanengine.tierselect.select, the
stage-side narrowing of the guard's run list of tier templates to one device.

- Narrow-only: every returned entry `is` one of the given entries (identity, never a copy), no duplicates (by identity,
  and by path: the first wins [J]), input order kept within each step, batches of at most 10 (v6 §2.4).
- Which entries: exactly those tiers.entry_allowed allows (one shared rule, r1 ruling 1); select only orders them: KEV
  first, then the rest (high/critical, infrastructure only), each in input order.
- The rule (tiers.entry_allowed): a maker row or a product row counts only for the tier its class earns (network,
  hypervisor -> infrastructure; camera, printer, voip, bmc -> embedded). embedded: KEV entries whose vendor is the
  maker's, or whose (vendor, product) is a pattern's. infrastructure: KEV or high/critical entries; when a pattern of
  that tier is given, (vendor, product) must be one of its pairs (r1 ruling 2: the maker then adds nothing); else the
  vendor must be the maker's (r1 ruling 3: KEV or not). The corporate-parent rows (Meraki, Ruckus) never count on the
  vendor alone (r1 ruling 4). truly_fragile, leave_alone, and any other or unreadable tier: nothing.
- Matching is exact after lowercasing (the maker is also stripped: the IEEE registry has trailing blanks [J]); no
  substring, no regex.
- Fail closed: a malformed entry is dropped (never raises); a malformed entries container, maker or product_ids gives
  nothing.
Entries are a local frozen dataclass of the §D TierTemplate shape (tierfilter.py is T12's and does not exist yet).
Test data: example.com only; no addresses are needed."""
import hashlib
from dataclasses import dataclass

import pytest

from scanengine import tiers, tierselect
from scanengine.tierselect import select as _select

EMB, INFRA = "embedded", "infrastructure"
HIK = "Hangzhou Hikvision Digital Technology Co.,Ltd."
HIK_FW = "ds-2cd2032-i_firmware"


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
    path = f"http/cves/2099/CVE-2099-{_N[0]:05d}.yaml" if path is None else path
    if tags is None:
        tags = frozenset({"cve", "kev"} if kev else {"cve"})
    return T(path=path, sha256=hashlib.sha256(path.encode()).hexdigest(), template_id=path.rsplit("/", 1)[-1][:-5],
             severity=severity, tags=tags, vendor=vendor, product=product, kev=kev)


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


def select(*args, earned=_AUTO, **kwargs):
    """tierselect.select with `earned` from auto_earned when the test does not give it."""
    if earned is _AUTO:
        earned = auto_earned(kwargs.get("tier"), kwargs.get("maker"))
    return _select(*args, earned=earned, **kwargs)


def allowed(entry, tier, maker, ids, earned=_AUTO):
    """tiers.entry_allowed with `earned` as select's wrapper gives it."""
    return tiers.entry_allowed(entry, tier, maker, ids, earned=auto_earned(tier, maker) if earned is _AUTO else earned)


def flat(batches):
    return [e for b in batches for e in b]


def same(got, want):
    """`got` (batches) holds exactly the objects of `want`, in that order, by identity."""
    out = flat(got)
    assert len(out) == len(want), (out, want)
    assert all(a is b for a, b in zip(out, want)), (out, want)


# a well-formed device of each tier, and an entry it gets
DEVICE = {EMB: dict(maker=HIK, product_ids=("cam-hikvision-model",)),
          INFRA: dict(maker="Fortinet, Inc.", product_ids=("net-fortigate",))}


def good(tier):
    return t("hikvision", HIK_FW) if tier == EMB else t("fortinet", "fortios")


# --- embedded -----------------------------------------------------------------------------------------------------------

def test_embedded_by_maker_keeps_only_that_makers_kev_entries_in_input_order():
    k1 = t("hikvision", HIK_FW)
    other_kev = t("dahuasecurity", "ipc-hum7xxx_firmware")
    not_kev = t("hikvision", "intercom_broadcast_system", kev=False)
    k2 = t("hikvision", "intercom_broadcast_system")
    no_vendor = t(None)
    got = select((k1, other_kev, not_kev, k2, no_vendor), tier=EMB, maker=HIK, product_ids=())
    same(got, [k1, k2])


def test_embedded_by_product_pattern_alone_matches_vendor_and_product():
    hit = t("dahuasecurity", "ipc-hum7xxx_firmware")
    same_vendor_other_product = t("dahuasecurity", "smart_parking_management")
    not_kev = t("dahuasecurity", "ipc-hum7xxx_firmware", kev=False)
    got = select([same_vendor_other_product, hit, not_kev], tier=EMB, maker=None, product_ids=("cam-dahua-model",))
    same(got, [hit])


def test_embedded_never_takes_high_or_critical_entries_that_are_not_kev():
    e = [t("hikvision", HIK_FW, severity=s, kev=False) for s in ("critical", "high")]
    assert select(e, tier=EMB, maker=HIK, product_ids=("cam-hikvision-model",)) == ()


def test_r2_embedded_with_a_product_known_takes_only_its_pairs_never_the_makers():
    """T6 r2 (NIT-3 ruling): a known embedded pattern means its pairs alone, as on infrastructure (r1 it was the union)."""
    by_product = t("dahuasecurity", "ipc-hum7xxx_firmware")
    by_maker = t("hikvision", HIK_FW)
    got = select([by_product, by_maker], tier=EMB, maker=HIK, product_ids=("cam-dahua-model",))
    same(got, [by_product])


# --- infrastructure, no product known: the maker's vendor (network rows) ---------------------------------------------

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


def test_the_named_firewall_example_cve_2025_0108_is_selected_for_a_palo_alto_card_on_infrastructure_only():
    """v6.1 §G names CVE-2025-0108 (vendor paloaltonetworks, product pan-os in the pinned tree). r1 ruling 1: a network
    card counts for infrastructure only; on the embedded tier it is a contradiction and gives nothing."""
    e = T(path="http/cves/2025/CVE-2025-0108.yaml", sha256="0" * 64, template_id="CVE-2025-0108", severity="high",
          tags=frozenset({"cve", "cve2025", "panos", "kev"}), vendor="paloaltonetworks", product="pan-os", kev=True)
    same(select((e,), tier=INFRA, maker="Palo Alto Networks", product_ids=()), [e])
    assert select((e,), tier=EMB, maker="Palo Alto Networks", product_ids=()) == ()
    same(select((e,), tier=INFRA, maker=None, product_ids=()), [])


# --- infrastructure, a product known: vendor AND product (r1 ruling 2) ------------------------------------------------

def test_infrastructure_by_product_pattern_alone_takes_only_its_pairs_kev_first():
    """FortiGate title, card maker unknown (off-link): only the pattern's (vendor, product) pairs, KEV of any severity
    first, then high/critical; another Fortinet product, KEV or not, is never taken."""
    kev_os = t("fortinet", "fortios", severity="medium")
    kev_web = t("fortinet", "fortiweb")
    crit_web = t("fortinet", "fortiweb", kev=False)
    crit_os = t("fortinet", "fortios", kev=False)
    med_os = t("fortinet", "fortios", severity="medium", kev=False)
    got = select([crit_os, crit_web, med_os, kev_web, kev_os], tier=INFRA, maker="Unknown vendor",
                 product_ids=("net-fortigate",))
    same(got, [kev_os, crit_os])


def test_r1_fortiproxy_kev_templates_are_taken_for_a_fortigate_title():
    """r1 ruling 3 (S4): CVE-2022-40684 and CVE-2024-55591 are filed under (fortinet, fortiproxy) in the pinned tree;
    they now come in through net-fortigate's product row."""
    a = t("fortinet", "fortiproxy", path="http/cves/2022/CVE-2022-40684.yaml")
    b = t("fortinet", "fortiproxy", path="http/cves/2024/CVE-2024-55591.yaml")
    same(select([a, b], tier=INFRA, maker=None, product_ids=("net-fortigate",)), [a, b])


def test_r1_a_known_product_means_the_maker_adds_nothing():
    """r1 ruling 2: a Cisco card with a J-Web title gets J-Web's pairs only, none of Cisco's templates."""
    cisco_kev = t("cisco", "ios_xe")
    junos_kev = t("juniper", "junos")
    cisco_hi = t("cisco", "identity_services_engine", severity="high", kev=False)
    junos_hi = t("juniper", "junos", severity="high", kev=False)
    srx = t("juniper", "srx100", severity="critical", kev=False)
    other_juniper = t("juniper", "space", severity="critical", kev=False)
    got = select([cisco_hi, junos_hi, other_juniper, junos_kev, cisco_kev, srx], tier=INFRA,
                 maker="Cisco Systems, Inc", product_ids=("net-juniper-jweb",))
    same(got, [junos_kev, junos_hi, srx])


def test_r1_step_two_takes_kev_entries_of_the_known_products_too():
    """r1 ruling 3: a KEV high/critical entry of the device's own product is taken (in step 1, KEV first)."""
    kev_crit = t("vmware", "esxi")
    crit = t("vmware", "esxi", kev=False)
    same(select([crit, kev_crit], tier=INFRA, maker=None, product_ids=("hv-esxi",)), [kev_crit, crit])


def test_r1_two_known_products_take_both_products_pairs():
    a = t("vmware", "esxi")
    b = t("vmware", "vcenter_server", severity="high", kev=False)
    c = t("vmware", "workstation")
    same(select([c, b, a], tier=INFRA, maker=None, product_ids=("hv-esxi", "hv-vcenter")), [a, b])


def test_r1_an_entry_with_no_product_never_matches_a_known_product():
    assert select([t("fortinet", None)], tier=INFRA, maker="Fortinet, Inc.", product_ids=("net-fortigate",)) == ()


# --- r1 ruling 1: the class gate, the reviewer's cross-class cases ------------------------------------------------------

HP_HPE = (("hp", "integrated_lights-out_4_firmware", "critical", False), ("hpe", "smart_update_manager", "critical", False),
          ("hpe", "officeconnect_1820_j9979a_firmware", "high", False), ("hp", "officejet_pro_8730_m9l80a", "high", False),
          ("hp", "edgeline_infrastructure_manager", "critical", True), ("hpe", "integrated_lights-out_5", "high", True))


def _vmware():
    return [t("vmware", "esxi"), t("vmware", "esxi", kev=False), t("vmware", "esxi", severity="medium", kev=False),
            t("vmware", "vcenter_server"), t(None, None, severity="high", kev=False)]


@pytest.mark.parametrize("maker", ("Hewlett Packard Enterprise", "Dell Inc.", "HP Inc.", "Lenovo",
                                   "Super Micro Computer, Inc."))
def test_r1_esxi_on_a_server_card_gets_only_vmware_esxi(maker):
    """An ESXi host on an HPE (or Dell, HP, Lenovo, Supermicro) card is infrastructure through hv-esxi: no hp/hpe/dell
    entry (iLO, OfficeConnect, the OfficeJet printer, iDRAC, Avamar), only vmware esxi, KEV first."""
    server = [t(*row[:2], severity=row[2], kev=row[3]) for row in HP_HPE]
    server += [t("dell", "emc_idrac7", kev=False), t("dell", "emc_avamar,emc_integrated_data_protection_appliance",
                                                       kev=False), t("dell", "emc_idrac7"),
               t("lenovo", "xclarity"), t("supermicro", "bmc")]
    vm = _vmware()
    got = select(server + vm, tier=INFRA, maker=maker, product_ids=("hv-esxi",), earned="hypervisor")
    same(got, [vm[0], vm[1]])


@pytest.mark.parametrize("maker", ("Hewlett Packard Enterprise", "Dell Inc.", "HP Inc.", "Lenovo",
                                   "Super Micro Computer, Inc."))
def test_r1_a_server_card_on_infrastructure_with_no_pattern_gets_nothing(maker):
    entries = [t(*row[:2], severity=row[2], kev=row[3]) for row in HP_HPE]
    entries += [t("dell", "emc_idrac7", kev=False), t("dell", "emc_idrac7"), t("lenovo", "x"), t("supermicro", "x")]
    entries += _vmware()
    assert select(entries, tier=INFRA, maker=maker, product_ids=()) == ()
    assert select(entries, tier=INFRA, maker=maker, product_ids=(), earned="hypervisor") == ()


def test_r1_a_dell_host_gets_no_idrac_or_avamar_on_infrastructure():
    idrac = t("dell", "emc_idrac7", kev=False, path="http/cves/2018/CVE-2018-1207.yaml")
    avamar = t("dell", "emc_avamar,emc_integrated_data_protection_appliance", kev=False,
               path="http/cves/2018/CVE-2018-1217.yaml")
    for pids in ((), ("hv-esxi",), ("hv-proxmox",), ("hv-vcenter",)):
        for earned in ("network", "hypervisor"):
            assert select([idrac, avamar], tier=INFRA, maker="Dell Inc.", product_ids=pids, earned=earned) == ()


@pytest.mark.parametrize("maker", ("HP Inc.", "ASUSTeK COMPUTER INC."))
def test_r1_a_proxmox_box_on_an_hp_or_asus_board_gets_only_proxmox(maker):
    """hv-proxmox promotes the box: no printer (unauthorized-printer-hp), no iLO 4, no ASUS router KEV
    (CVE-2021-32030), no default login (asus-rtn16-default-login)."""
    printer = t("hp", "officejet_pro_8730_m9l80a", severity="high", kev=False,
                path="http/misconfiguration/hp/unauthorized-printer-hp.yaml")
    ilo = t("hp", "integrated_lights-out_4_firmware", kev=False, path="http/cves/2017/CVE-2017-12542.yaml")
    router = t("asus", "gt-ac2900_firmware", path="http/cves/2021/CVE-2021-32030.yaml")
    login = t("asus", "rt-n16", severity="high", kev=False,
              path="http/default-logins/asus/asus-rtn16-default-login.yaml", tags=frozenset({"default-login"}))
    pve = t("proxmox", "proxmox", severity="high", kev=False)
    got = select([printer, ilo, router, login, pve], tier=INFRA, maker=maker, product_ids=("hv-proxmox",),
                 earned="hypervisor")
    same(got, [pve])


CLASS_CASES = {   # (maker, vendor, the tier its class earns, the other tier)
    "network": ("Fortinet, Inc.", "fortinet", INFRA, EMB),
    "network-zyxel": ("Zyxel Communications Corporation", "zyxel", INFRA, EMB),   # r2: ASUS's row is empty (SHOULD-1(a))
    "camera": (HIK, "hikvision", EMB, INFRA),
    "printer": ("Canon Inc.", "canon", EMB, INFRA),
    "voip": ("Yealink(Xiamen) Network Technology Co.,Ltd.", "yealink", EMB, INFRA),
    "bmc": ("Super Micro Computer, Inc.", "supermicro", EMB, INFRA),
}


@pytest.mark.parametrize("label", sorted(CLASS_CASES))
def test_r1_a_maker_row_counts_only_for_the_tier_its_class_earns(label):
    maker, vendor, right, wrong = CLASS_CASES[label]
    kev, crit = t(vendor, "x"), t(vendor, "x", kev=False)
    assert flat(select([kev, crit], tier=right, maker=maker, product_ids=()))[:1] == [kev]
    assert select([kev, crit], tier=wrong, maker=maker, product_ids=()) == ()


# --- r1 ruling 4: corporate-parent rows never count on the vendor alone ------------------------------------------------

@pytest.mark.parametrize("maker,vendors", (("Cisco Meraki", ("cisco",)),
                                           ("Ruckus Wireless", ("ruckuswireless", "commscope"))),
                         ids=("meraki", "ruckus"))
def test_r1_a_meraki_or_ruckus_card_with_no_product_gets_nothing(maker, vendors):
    entries = [t(v, p, kev=k) for v in vendors for p in ("meraki", "ios_xe", "smartzone", "x") for k in (True, False)]
    for tier in (INFRA, EMB):
        assert select(entries, tier=tier, maker=maker, product_ids=()) == ()


def test_r1_a_meraki_card_with_a_product_gets_that_products_pairs_only():
    ios = t("cisco", "ios_xe")
    asa = t("cisco", "adaptive_security_appliance_software")
    same(select([asa, ios], tier=INFRA, maker="Cisco Meraki", product_ids=("net-cisco-ios-ssh",)), [ios])


def test_r1_other_remapped_rows_still_count_on_the_vendor():
    """Only Meraki and Ruckus lose the vendor-only match: Mist -> juniper stays (NIT-3: justified by the tree)."""
    e = t("juniper", "junos")
    same(select([e], tier=INFRA, maker="Mist Systems, Inc.", product_ids=()), [e])


# --- r1 ruling 5 (S2): the pattern-tier gate, non-KEV high/critical, both directions -----------------------------------

@pytest.mark.parametrize("severity", ("critical", "high"))
@pytest.mark.parametrize("maker", ("none", "unknown"))
def test_r1_a_camera_pattern_on_infrastructure_gives_no_high_or_critical_entry(severity, maker):
    m = {"none": None, "unknown": "Unknown vendor"}[maker]
    e = [t("hikvision", HIK_FW, severity=severity, kev=False), t("hikvision", "other", severity=severity, kev=False)]
    assert select(e, tier=INFRA, maker=m, product_ids=("cam-hikvision-model",)) == ()


@pytest.mark.parametrize("severity", ("critical", "high"))
def test_r1_a_firewall_pattern_on_embedded_gives_no_entry(severity):
    e = [t("fortinet", "fortios", severity=severity, kev=False), t("fortinet", "fortiweb", severity=severity, kev=False),
         t("fortinet", "fortios", severity=severity)]
    assert select(e, tier=EMB, maker=None, product_ids=("net-fortigate",)) == ()


def test_r1_a_pattern_of_the_other_tier_beside_one_of_this_tier_adds_nothing():
    """On infrastructure, a camera pattern next to the FortiGate pattern adds no Hikvision pair (MA18)."""
    hik = t("hikvision", HIK_FW, kev=False)
    hik_kev = t("hikvision", HIK_FW)
    fos = t("fortinet", "fortios", kev=False)
    same(select([hik, hik_kev, fos], tier=INFRA, maker=None, product_ids=("cam-hikvision-model", "net-fortigate")),
         [fos])


def test_r1_a_pattern_of_the_other_tier_does_not_make_the_product_known():
    """A camera title on a Fortinet card counts for nothing: the card's vendor rule applies, as with no pattern."""
    kev, crit = t("fortinet", "fortiweb"), t("fortinet", "fortiweb", kev=False)
    same(select([kev, crit], tier=INFRA, maker="Fortinet, Inc.", product_ids=("cam-hikvision-model",)), [kev, crit])


# --- tiers that get nothing ---------------------------------------------------------------------------------------------

NO_TIER = {"truly_fragile": "truly_fragile", "leave_alone": "leave_alone", "empty": "", "upper": "EMBEDDED",
           "padded": " infrastructure", "unknown": "deep", "none": None, "int": 1, "bytes": b"embedded",
           "list": ["embedded"], "always-equal": None}


class _AlwaysEqual(str):
    """r1 critical NIT-1: equal to every tier and class; only select's and entry_allowed's exact-str checks stop it."""
    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("infrastructure")


NO_TIER["always-equal"] = _AlwaysEqual("infrastructure")


@pytest.mark.parametrize("label", sorted(NO_TIER))
def test_any_tier_but_embedded_or_infrastructure_gets_nothing(label):
    e = [t("fortinet", "fortios"), t("fortinet", "fortios", kev=False), t("hikvision", HIK_FW)]
    assert select(e, tier=NO_TIER[label], maker="Fortinet, Inc.", product_ids=("net-fortigate",)) == ()
    assert select(e, tier=NO_TIER[label], maker=HIK, product_ids=("cam-hikvision-model",)) == ()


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
    same(select([e], tier=INFRA, maker=maker, product_ids=()), [e])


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
    assert select([t("cisco", product)], tier=INFRA, maker=None, product_ids=("net-cisco-ios-server",)) == ()
    assert select([t("hikvision", product)], tier=EMB, maker=None, product_ids=("cam-hikvision-model",)) == ()


def test_entry_with_no_vendor_matches_nothing_but_a_null_product_still_matches_by_maker():
    no_vendor = t(None, "pan-os")
    no_product = t("paloaltonetworks", None)
    same(select([no_vendor, no_product], tier=INFRA, maker="Palo Alto Networks", product_ids=()), [no_product])


def test_a_pattern_id_for_another_tier_counts_for_nothing():
    """[J] a product pattern counts only for the tier its class earns: a camera with a FortiGate title, or network gear
    with a camera model title, gets nothing from that pattern."""
    assert select([t("fortinet", "fortios")], tier=EMB, maker=None, product_ids=("net-fortigate",)) == ()
    assert select([t("hikvision", HIK_FW)], tier=INFRA, maker=None, product_ids=("cam-hikvision-model",)) == ()


@pytest.mark.parametrize("pid", ("net-fortigate2", "NET-FORTIGATE", "net-fortigate,hv-esxi", "", "fortinet"))
def test_an_unknown_pattern_id_counts_for_nothing(pid):
    assert select([t("fortinet", "fortios"), t("vmware", "esxi")], tier=INFRA, maker=None, product_ids=(pid,)) == ()


def test_an_unknown_pattern_id_beside_a_known_one_is_ignored():
    e = t("fortinet", "fortios")
    same(select([e], tier=INFRA, maker=None, product_ids=("no-such-pattern", "net-fortigate")), [e])


# --- r1 ruling 8 (NIT-1): the path is exactly §D.1's -------------------------------------------------------------------

PATH_REFUSED = {
    "newline": "http/cves/x\n.yaml", "trailing-newline": "http/cves/x.yaml\n", "blank": "http/cves/x .yaml",
    "only-blank": " ", "trailing-slash": "http/cves/", "dot": ".", "dot-part": "http/./x.yaml", "empty-part": "http//x.yaml",
    "leading-dot-part": "./x.yaml", "trailing-dot-part": "http/.", "dotdot": "..", "dotdot-part": "http/..",
    "dotdot-inner": "http/../x.yaml", "dotdot-in-name": "http/a..b.yaml", "absolute": "/http/x.yaml", "empty": "",
    "rtl-override": "http/x‮.yaml", "backslash": "http\\x.yaml", "nul": "http/x\x00.yaml", "tab": "http/x\t.yaml",
    "arabic-digit": "http/x١.yaml", "fullwidth-a": "http/ａ.yaml", "colon": "http/x:y.yaml", "tilde": "~/x.yaml",
    "plus": "http/x+y.yaml", "percent": "http/x%2e.yaml",
}
PATH_ACCEPTED = {"plain": "http/cves/2024/CVE-2024-0012.yaml", "one-part": "x.yaml", "upper": "HTTP/X.YAML",
                 "dash-start": "-t", "dash-part": "http/-t", "underscore": "http/a_b-c.d.yaml", "dotfile": "http/.x"}


@pytest.mark.parametrize("label", sorted(PATH_REFUSED))
def test_r1_a_path_outside_the_d1_rule_is_dropped(label):
    e = t("fortinet", "fortios", path=PATH_REFUSED[label])
    assert select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=()) == ()
    assert allowed(e, INFRA, "Fortinet, Inc.", ()) is False


@pytest.mark.parametrize("label", sorted(PATH_ACCEPTED))
def test_r1_a_path_inside_the_d1_rule_is_kept(label):
    """[J] "-t" meets §D.1 (^[A-Za-z0-9._/-]+$): the guard passes dest/<path>, an absolute path, never the bare value."""
    e = t("fortinet", "fortios", path=PATH_ACCEPTED[label])
    same(select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [e])


def test_r1_three_spellings_of_one_file_give_one_entry():
    a, b, c = (t("fortinet", "fortios", path=p) for p in ("http/cves/a.yaml", "http/./cves/a.yaml", "http//cves/a.yaml"))
    same(select([b, c, a], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [a])


def test_r1_every_single_character_is_allowed_exactly_as_the_d1_class_says():
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
    wrong = []
    for cp in [*range(0, 0x3000), 0xfeff, 0xff0e, 0xff0f, 0x1d7ce, 0x10ffff]:
        c = chr(cp)
        if c in "/.":
            continue                    # a separator or a dot alone changes the parts: their own tests above
        e = t("fortinet", "fortios", path=f"http/x{c}y.yaml")
        if allowed(e, INFRA, "Fortinet, Inc.", ()) is not (c in allowed):
            wrong.append(hex(cp))
    assert not wrong, wrong[:20]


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


def _bad(base, **over):
    fields = {k: getattr(base, k) for k in T.__dataclass_fields__}
    fields.update(over)
    return T(**fields)


def _missing(base, name):
    cls = type(f"No_{name}", (), {})
    obj = cls()
    for k in T.__dataclass_fields__:
        if k != name:
            setattr(obj, k, getattr(base, k))
    return obj


BAD_ENTRIES = {
    "missing-path": lambda g: _missing(g, "path"),
    "missing-sha256": lambda g: _missing(g, "sha256"),
    "missing-template_id": lambda g: _missing(g, "template_id"),
    "missing-severity": lambda g: _missing(g, "severity"),
    "missing-tags": lambda g: _missing(g, "tags"),
    "missing-vendor": lambda g: _missing(g, "vendor"),
    "missing-product": lambda g: _missing(g, "product"),
    "missing-kev": lambda g: _missing(g, "kev"),
    "kev-raises": lambda g: Raising(),
    "vendor-int": lambda g: _bad(g, vendor=5),
    "vendor-bytes": lambda g: _bad(g, vendor=g.vendor.encode()),
    "vendor-str-subclass": lambda g: _bad(g, vendor=StrSub(g.vendor)),
    "product-int": lambda g: _bad(g, product=7),
    "product-str-subclass": lambda g: _bad(g, product=StrSub(g.product)),
    "tags-set": lambda g: _bad(g, tags={"kev"}),
    "tags-list": lambda g: _bad(g, tags=["kev"]),
    "tags-str": lambda g: _bad(g, tags="kev"),
    "tags-frozenset-subclass": lambda g: _bad(g, tags=FrozenSub({"kev"})),
    "tags-non-str-member": lambda g: _bad(g, tags=frozenset({"kev", 3})),
    "kev-int": lambda g: _bad(g, kev=1),
    "kev-str": lambda g: _bad(g, kev="true"),
    "kev-none": lambda g: _bad(g, kev=None),
    "kev-true-without-tag": lambda g: _bad(g, tags=frozenset({"cve"})),
    "kev-false-with-tag": lambda g: _bad(g, kev=False, severity="critical"),
    "severity-int": lambda g: _bad(g, severity=9),
    "severity-unknown-word": lambda g: _bad(g, severity="severe"),
    "severity-none": lambda g: _bad(g, severity=None),
    "severity-upper": lambda g: _bad(g, severity="CRITICAL"),
    "severity-str-subclass": lambda g: _bad(g, severity=StrSub("critical")),
    "sha256-short": lambda g: _bad(g, sha256="a" * 63),
    "sha256-long": lambda g: _bad(g, sha256="a" * 65),
    "sha256-upper": lambda g: _bad(g, sha256="A" * 64),
    "sha256-not-hex": lambda g: _bad(g, sha256="g" * 64),
    "sha256-int": lambda g: _bad(g, sha256=0),
    "path-empty": lambda g: _bad(g, path=""),
    "path-absolute": lambda g: _bad(g, path="/etc/x.yaml"),
    "path-dotdot": lambda g: _bad(g, path="http/../../x.yaml"),
    "path-backslash": lambda g: _bad(g, path="http\\x.yaml"),
    "path-nul": lambda g: _bad(g, path="http/x\x00.yaml"),
    "path-int": lambda g: _bad(g, path=3),
    "path-str-subclass": lambda g: _bad(g, path=StrSub(g.path)),
    "template_id-int": lambda g: _bad(g, template_id=3),
    "none": lambda g: None,
    "int": lambda g: 42,
    "str": lambda g: "http/cves/x.yaml",
    "dict": lambda g: {"path": "http/x.yaml", "vendor": g.vendor, "kev": True},
}


@pytest.mark.parametrize("label", sorted(BAD_ENTRIES))
@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_a_malformed_entry_is_dropped_and_never_raises(label, tier):
    a, b = good(tier), good(tier)
    bad = BAD_ENTRIES[label](good(tier))
    got = select([a, bad, b], tier=tier, **DEVICE[tier])
    same(got, [a, b])


@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_a_malformed_entry_alone_gives_nothing(tier):
    for label in sorted(BAD_ENTRIES):
        assert select([BAD_ENTRIES[label](good(tier))], tier=tier, **DEVICE[tier]) == (), label


BAD_CONTAINERS = {"none": lambda g: None, "generator": lambda g: (x for x in [g]), "set": lambda g: {g},
                  "dict": lambda g: {g: 1}, "str": lambda g: "fortinet", "int": lambda g: 3,
                  "frozenset": lambda g: frozenset({g}), "one-entry": lambda g: g}


@pytest.mark.parametrize("label", sorted(BAD_CONTAINERS))
@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_entries_not_a_tuple_or_list_gives_nothing(label, tier):
    assert select(BAD_CONTAINERS[label](good(tier)), tier=tier, **DEVICE[tier]) == ()


BAD_MAKERS = {"int": 5, "bytes": b"Fortinet, Inc.", "list": ["Fortinet, Inc."], "tuple": ("Fortinet, Inc.",),
              "str-subclass": StrSub("Fortinet, Inc."), "object": object(), "true": True}


@pytest.mark.parametrize("label", sorted(BAD_MAKERS))
def test_a_malformed_maker_gives_nothing_even_with_a_product(label):
    e = [t("fortinet", "fortios"), t("fortinet", "fortios", kev=False)]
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


@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_nothing_is_returned_that_was_not_given(tier):
    base = good(tier)
    given = [t(base.vendor, base.product, kev=bool(i % 2), severity=s) for i, s in enumerate(
        ("critical", "high", "medium", "low", "info", "unknown") * 3)]
    ids = {id(e) for e in given}
    out = flat(select(given, tier=tier, **DEVICE[tier]))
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


def test_a_step_two_path_given_first_still_loses_to_the_kev_entry():
    """Steps first, then input order: the KEV entry of a path wins over an earlier high entry of the same path."""
    b = t("fortinet", "fortiweb", kev=False, path="http/cves/2099/CVE-2099-0002.yaml")
    a = t("fortinet", "fortios", path=b.path)
    same(select([b, a], tier=INFRA, maker="Fortinet, Inc.", product_ids=()), [a])


@pytest.mark.parametrize("n,sizes", ((0, ()), (1, (1,)), (9, (9,)), (10, (10,)), (11, (10, 1)), (20, (10, 10)),
                                     (25, (10, 10, 5))), ids=("n0", "n1", "n9", "n10", "n11", "n20", "n25"))
def test_batches_hold_at_most_ten_in_order(n, sizes):
    e = [t("hikvision", HIK_FW) for _ in range(n)]
    got = select(e, tier=EMB, maker=HIK, product_ids=())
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
    e = [t(v, p, kev=k, severity=s) for v, p in (("cisco", "ios"), ("juniper", "junos")) for k in (True, False)
         for s in ("high", "medium")]
    args = dict(tier=INFRA, maker="Cisco Systems, Inc", product_ids=("net-juniper-jweb",))
    one, two = select(e, **args), select(list(e), **args)
    assert flat(one) and [id(x) for x in flat(one)] == [id(x) for x in flat(two)]


def test_select_never_raises_on_a_mixed_bag():
    bag = [BAD_ENTRIES[k](good(INFRA)) for k in sorted(BAD_ENTRIES)] + [good(INFRA)]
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

    monkeypatch.setattr(tierselect, "entry_allowed", boom)
    assert select([t("fortinet", "fortios")], tier=INFRA, maker="Fortinet, Inc.", product_ids=()) == ()


# --- one rule: select chooses exactly what entry_allowed allows ------------------------------------------------------

def _corpus():
    vendors_products = {("fortinet", "fortios"), ("fortinet", "fortiweb"), ("fortinet", None), ("hikvision", HIK_FW),
                        ("hikvision", "other"), ("vmware", "esxi"), ("vmware", "vcenter_server"), ("hp", "laserjet"),
                        ("hp", "integrated_lights-out_4_firmware"), ("hpe", "x"), ("cisco", "ios_xe"), ("cisco", "meraki"),
                        ("asus", "rt-n16"), ("juniper", "junos"), ("dell", "emc_idrac7"), ("proxmox", "proxmox"),
                        (None, None), ("commscope", "x"), ("yealink", "x"), ("dahuasecurity", "ipc-hum7xxx_firmware")}
    return [t(v, p, severity=s, kev=k) for v, p in sorted(vendors_products, key=str)
            for s in ("critical", "high", "medium") for k in (True, False)]


CORPUS_MAKERS = (None, "Unknown vendor", "Fortinet, Inc.", HIK, "Hewlett Packard Enterprise", "HP Inc.", "Cisco Meraki",
                 "Ruckus Wireless", "ASUSTeK COMPUTER INC.", "Dell Inc.", "Mist Systems, Inc.", "Yealink(Xiamen) Network "
                 "Technology Co.,Ltd.")
CORPUS_IDS = ((), ("net-fortigate",), ("hv-esxi",), ("hv-proxmox",), ("cam-hikvision-model",), ("prn-hp-ews",),
              ("net-cisco-ios-ssh",), ("hv-esxi", "cam-hikvision-model"), ("cam-dahua-model", "prn-hp-ews"))


@pytest.mark.parametrize("tier", (EMB, INFRA))
def test_select_chooses_exactly_what_entry_allowed_allows_kev_first(tier):
    corpus = _corpus()
    seen_any = 0
    for maker in CORPUS_MAKERS:
        for ids in CORPUS_IDS:
            out = flat(select(corpus, tier=tier, maker=maker, product_ids=ids))
            want = [e for e in corpus if allowed(e, tier, maker, ids)]
            want = [e for e in want if e.kev] + [e for e in want if not e.kev]
            assert [id(e) for e in out] == [id(e) for e in want], (maker, ids)
            seen_any += bool(out)
    assert seen_any >= 8


class _Shifty:
    """A §D-shaped entry whose fields change after their first read (a stage-side object can do this): select must
    judge the one reading it took, never read the entry again (module doc; kills r1 mutant M32)."""

    def __init__(self, base):
        object.__setattr__(self, "_base", base)
        object.__setattr__(self, "_reads", {})

    def __getattr__(self, name):
        reads = object.__getattribute__(self, "_reads")
        reads[name] = reads.get(name, 0) + 1
        base = object.__getattribute__(self, "_base")
        if reads[name] == 1:
            return getattr(base, name)
        return {"vendor": "example", "kev": False, "severity": "info"}.get(name, getattr(base, name))


def test_r1_select_reads_each_field_once_and_judges_that_reading():
    entry = _Shifty(t("hikvision", HIK_FW))
    got = flat(select([entry], tier=EMB, maker=HIK, product_ids=()))
    assert len(got) == 1 and got[0] is entry
    assert object.__getattribute__(entry, "_reads") == {name: 1 for name in tiers.TEMPLATE_FIELDS}


# --- T6 r2 (pen ruling T6-R1-RULINGS-3D): `earned` reaches entry_allowed; SHOULD-1(a); the two crossings ---------------

def test_r2_select_needs_earned_and_passes_it_on():
    with pytest.raises(TypeError):
        _select([t("fortinet", "fortios")], tier=INFRA, maker="Fortinet, Inc.", product_ids=())
    e = t("fortinet", "fortios")
    same(_select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=(), earned="network"), [e])
    assert _select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=(), earned="hypervisor") == ()
    assert _select([e], tier=INFRA, maker="Fortinet, Inc.", product_ids=(), earned="router") == ()


@pytest.mark.parametrize("earned", ("network", "hypervisor"))
@pytest.mark.parametrize("maker,vendor,path", (
        ("ASUSTeK COMPUTER INC.", "asus", "http/cves/2021/CVE-2021-32030.yaml"),
        ("Huawei Technologies Co.,Ltd", "huawei", "http/cves/2099/huawei.yaml"),
        ("TP-LINK TECHNOLOGIES CO.,LTD.", "tp-link", "http/cves/2099/tplink.yaml"),
        ("New H3C Technologies Co., Ltd", "h3c", "http/cves/2099/h3c.yaml")), ids=("asus", "huawei", "tp-link", "h3c"))
def test_r2_a_board_maker_no_network_device_role_names_gives_nothing_on_infrastructure(maker, vendor, path, earned):
    """SHOULD-1(a): an hv-confirmed box on an ASUS / Huawei / TP-Link / H3C board (8006 or 902+443) gets no router KEV."""
    entries = [t(vendor, "router_firmware", path=path), t(vendor, "x", kev=False)]
    assert select(entries, tier=INFRA, maker=maker, product_ids=(), earned=earned) == ()


def test_r2_cisco_ucs_on_a_hypervisor_earning_gets_no_asa_templates():
    """SHOULD-1(b) through `earned`: Cisco's row is a network-device role row, so only the earning stops it."""
    asa = t("cisco", "adaptive_security_appliance_software")
    asa_hi = t("cisco", "adaptive_security_appliance_software", kev=False)
    esxi = t("vmware", "esxi")
    assert select([asa, asa_hi], tier=INFRA, maker="Cisco Systems, Inc", product_ids=(), earned="hypervisor") == ()
    same(select([asa, asa_hi, esxi], tier=INFRA, maker="Cisco Systems, Inc", product_ids=("hv-esxi",),
                earned="hypervisor"), [esxi])
    same(select([asa, asa_hi], tier=INFRA, maker="Cisco Systems, Inc", product_ids=(), earned="network"), [asa, asa_hi])


def test_r2_an_hp_printer_with_prn_hp_ews_gets_no_ilo_kev():
    ilo = t("hp", "integrated_lights-out_4_firmware", path="http/cves/2017/CVE-2017-12542.yaml")
    lj = t("hp", "laserjet")
    same(select([ilo, lj], tier=EMB, maker="HP Inc.", product_ids=("prn-hp-ews",), earned="printer"), [lj])


def test_r2_a_dell_card_box_that_earned_embedded_by_printer_ports_gets_no_idrac_kev():
    idrac = t("dell", "emc_idrac7", path="http/cves/2018/CVE-2018-1207.yaml")
    assert select([idrac], tier=EMB, maker="Dell Inc.", product_ids=(), earned="printer") == ()
    same(select([idrac], tier=EMB, maker="Dell Inc.", product_ids=(), earned="bmc"), [idrac])
