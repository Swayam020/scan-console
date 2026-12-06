"""NEXT 343 T6 (spec v6 §2.3 "The stage may only narrow it"; v6.1 §D.2, §D.3; r1 pen rulings 2 Dec): the built-in,
reviewed matching tables. They live in scanengine/tiers.py (pure, guard-side: the guard's §D.3 check reads them too);
scanengine/tierselect.py imports them from there.

- MAKER_VENDORS: an OUI maker exactly as the IEEE registry spells it (lowercased, stripped) -> a row: its class, the nuclei
  vendor names (info.metadata.vendor in the pinned tree) and whether it counts on the vendor alone. It covers every
  registry spelling the network-device role rules name, the network-maker signature's makers with templates in the
  pinned tree, and the embedded signatures' makers (camera, printer, BMC, VoIP) with templates. Every key must be a maker
  the built-in rule of its class names. A card maker with no vendor in the tree has an empty row. [J] VMware's and
  Proxmox's cards are no row.
- PRODUCTS: every lightjudge PROMOTION_PATTERNS id -> its class and its (vendor, product) pairs.
- r1 ruling 1 (S1): every row carries a class (network | hypervisor | camera | printer | voip | bmc); a row counts only
  for the tier its class earns (network, hypervisor -> infrastructure; camera, printer, voip, bmc -> embedded).
- r1 ruling 4 (NIT-3): the corporate-parent rows (Meraki -> cisco, Ruckus -> ruckuswireless/commscope) never count on the
  vendor alone.
- r1 ruling 6 (S3): the tables are immutable to ordinary writes: no mutable container is named by either module or
  reachable through the tables' items and rows, and a write raises. A deliberate monkeypatch (a row class's attribute,
  gc) is out of this pin's reach (r1 critical NIT-2).
Both tables are pinned whole here: any edit is a reviewed edit of this file too."""
import gc
import re
from pathlib import Path
from types import MappingProxyType

import pytest

from scanengine import tiers, tierselect
from scanengine.lightjudge import HOLD_MEMORY, HOLD_ONLY_PATTERNS, PROMOTION_PATTERNS
from scanengine.rules import load

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
TREE = Path.home() / "nuclei-templates" / "http"
NET, HV, CAM, PRN, VOIP, BMC = "network", "hypervisor", "camera", "printer", "voip", "bmc"
INFRA, EMB = "infrastructure", "embedded"

# The IEEE MA-L spellings (the registry copy of 24 Nov) that the two network-device role rules match (rules.yml :80-89).
ROLE_SPELLINGS = (
    "Arista Network, Inc.", "Arista Networks", "Arista Networks, Inc.", "Barracuda Networks, Inc.",
    "Cambium Networks Limited", "Check Point Software Technologies", "Check Point Software Technologies Ltd.",
    "Cisco Meraki", "CradlePoint, Inc", "DrayTek Corp.", "Extreme Networks, Inc.", "Fortinet, Inc.", "Juniper Networks",
    "Mimosa Networks", "Mist Systems, Inc.", "Palo Alto Networks", "PePWave Ltd", "Peplink International Ltd.",
    "Pepwave Limited", "Routerboard.com", "Ruckus Wireless", "SonicWALL", "SonicWall", "SonicWall ", "Sonicwall",
    "Sophos Ltd", "Stormshield", "TELTONIKA NETWORKS UAB", "UAB TELTONIKA NETWORKS", "Ubiquiti Inc",
    "WatchGuard Technologies, Inc.", "Zyxel Communications Corporation", "Cisco Systems Inc", "Cisco Systems, Inc",
    "NETGEAR")

EXPECTED_MAKERS = {
    # network: the network-device role rules (infrastructure by card)
    "arista network, inc.": (NET, set()), "arista networks": (NET, set()), "arista networks, inc.": (NET, set()),
    "barracuda networks, inc.": (NET, {"barracuda"}),
    "cambium networks limited": (NET, set()),
    "check point software technologies": (NET, {"checkpoint"}),
    "check point software technologies ltd.": (NET, {"checkpoint"}),
    "cisco meraki": (NET, {"cisco"}),
    "cradlepoint, inc": (NET, set()),
    "draytek corp.": (NET, {"draytek"}),
    "extreme networks, inc.": (NET, {"extremenetworks"}),
    "fortinet, inc.": (NET, {"fortinet"}),
    "juniper networks": (NET, {"juniper"}),
    "mimosa networks": (NET, set()),
    "mist systems, inc.": (NET, {"juniper"}),
    "palo alto networks": (NET, {"paloaltonetworks"}),
    "pepwave ltd": (NET, {"peplink"}), "peplink international ltd.": (NET, {"peplink"}),
    "pepwave limited": (NET, {"peplink"}),
    "routerboard.com": (NET, {"mikrotik"}),
    "ruckus wireless": (NET, {"ruckuswireless", "commscope"}),
    "sonicwall": (NET, {"sonicwall"}),
    "sophos ltd": (NET, {"sophos"}),
    "stormshield": (NET, set()),
    "teltonika networks uab": (NET, {"teltonika"}), "uab teltonika networks": (NET, {"teltonika"}),
    "ubiquiti inc": (NET, {"ui"}),
    "watchguard technologies, inc.": (NET, {"watchguard"}),
    "zyxel communications corporation": (NET, {"zyxel"}),
    "cisco systems inc": (NET, {"cisco"}), "cisco systems, inc": (NET, {"cisco"}),
    "netgear": (NET, {"netgear"}),
    # network: the network-maker signature's makers that no network-device role names: empty (pen ruling T6 r1 SHOULD-1(a));
    # each returns when NEXT 424 (real role changes) adds the vendor to the role
    "tp-link technologies co.,ltd.": (NET, set()), "tp-link systems inc": (NET, set()),
    "tp-link systems inc.": (NET, set()),
    "d-link international": (NET, set()), "d-link corporation": (NET, set()),
    "d-link systems, inc.": (NET, set()), "d-link middle east fzco": (NET, set()),
    "d-link (shanghai) limited corp.": (NET, set()),
    "huawei technologies co.,ltd": (NET, set()), "huawei technologies co., ltd.": (NET, set()),
    "huawei device co., ltd.": (NET, set()),
    "zte corporation": (NET, set()),
    "alcatel-lucent enterprise": (NET, set()),
    "ruijie networks co.,ltd": (NET, set()),
    "allied telesis, inc.": (NET, set()),
    "allied telesis k.k.": (NET, set()),
    "allied telesis, k.k.": (NET, set()),
    "new h3c technologies co., ltd": (NET, set()), "hangzhou h3c technologies co., limited": (NET, set()),
    "tenda technology co.,ltd.dongguan branch": (NET, set()),
    "shen zhen tenda technology co.,ltd": (NET, set()),
    "tenda technology co., ltd.": (NET, set()),
    "cisco-linksys, llc": (NET, set()), "linksys usa, inc": (NET, set()),
    "the linksys group, inc.": (NET, set()),
    "asustek computer inc.": (NET, set()),
    "totolink technology int‘l limited": (NET, set()),
    "trendnet, inc.": (NET, set()),
    "sangfor technologies inc.": (NET, set()),
    # camera makers
    "hangzhou hikvision digital technology co.,ltd.": (CAM, {"hikvision"}),
    "prama hikvision india private limited": (CAM, {"hikvision"}),
    "zhejiang dahua technology co., ltd.": (CAM, {"dahuasecurity", "dahua"}),
    "zhejiang dahua technologyco.,ltd": (CAM, {"dahuasecurity", "dahua"}),
    "axis communications ab": (CAM, set()),
    "zhejiang uniview technologies co.,ltd.": (CAM, {"uniview"}),
    "zhejiang uniview technologies co., ltd.": (CAM, {"uniview"}),
    "vivotek, inc.": (CAM, {"vivotek"}),
    "mobotix ag": (CAM, {"mobotix"}),
    "xiamen milesight iot co., ltd.": (CAM, {"milesight"}),
    # printer makers
    "hp inc.": (PRN, {"hp"}), "hewlett packard": (PRN, {"hp"}),
    "brother industries, ltd.": (PRN, set()),
    "kyocera document solutions inc.": (PRN, {"kyocera"}), "kyocera corporation": (PRN, {"kyocera"}),
    "canon inc.": (PRN, {"canon"}),
    "lexmark international, inc.": (PRN, {"lexmark"}),
    "xerox corporation": (PRN, {"xerox"}),
    "sharp corporation": (PRN, {"sharp"}), "sharp corporation.": (PRN, {"sharp"}),
    # BMC makers
    "dell inc.": (BMC, {"dell"}), "dell emc": (BMC, {"dell"}), "dell": (BMC, {"dell"}), "dell technologies": (BMC, {"dell"}),
    "hewlett packard enterprise": (BMC, {"hpe", "hp"}),
    "lenovo": (BMC, {"lenovo"}),
    "super micro computer, inc.": (BMC, {"supermicro"}),
    # VoIP phone makers
    "polycom": (VOIP, {"polycom"}),
    "yealink(xiamen) network technology co.,ltd.": (VOIP, {"yealink"}),
    "xiamen yealink network technology co.,ltd": (VOIP, {"yealink"}),
    "grandstream networks, inc.": (VOIP, {"grandstream"}), "grandstream networks inc": (VOIP, {"grandstream"}),
    "avaya inc": (VOIP, {"avaya"}), "avaya llc": (VOIP, {"avaya"}),
}
# r1 ruling 4: corporate-parent remaps that count only when a light-read pattern names the product (never by vendor alone)
PRODUCT_ONLY_MAKERS = {"cisco meraki", "ruckus wireless"}
EXPECTED_CLASS_COUNTS = {NET: 61, CAM: 10, PRN: 10, BMC: 7, VOIP: 7}

EXPECTED_PRODUCTS = {
    "net-mikrotik-webfig": (NET, {("mikrotik", "routeros")}),
    "net-mikrotik-swos": (NET, set()),
    "net-mikrotik-ssh": (NET, {("mikrotik", "routeros")}),
    "net-juniper-jweb": (NET, {("juniper", "junos"), ("juniper", "srx100")}),
    "net-fortigate": (NET, {("fortinet", "fortios"), ("fortinet", "fortigate"), ("fortinet", "fortiproxy")}),
    "net-cisco-ios-ssh": (NET, {("cisco", "ios"), ("cisco", "ios_xe")}),
    "net-cisco-ios-server": (NET, {("cisco", "ios"), ("cisco", "ios_xe")}),
    "net-ubiquiti-edgeos": (NET, {("ui", "edgeos")}),
    "net-ubiquiti-edgeswitch": (NET, set()),
    "net-ubiquiti-unifi": (NET, {("ui", "unifi_network_application")}),
    "net-ubiquiti-usg": (NET, set()),
    "net-pfsense": (NET, {("netgate", "pfsense"), ("pfsense", "pfsense")}),
    "net-pfsense-plus": (NET, {("netgate", "pfsense"), ("pfsense", "pfsense")}),
    "net-opnsense": (NET, {("opnsense", "opnsense")}),
    "net-opnsense-short": (NET, {("opnsense", "opnsense")}),
    "hv-esxi": (HV, {("vmware", "esxi")}),
    "hv-vcenter": (HV, {("vmware", "vcenter_server")}),
    "hv-proxmox": (HV, {("proxmox", "proxmox")}),
    "hv-proxmox-api": (HV, {("proxmox", "proxmox")}),
    "prn-hp-ews": (PRN, {("hp", "laserjet"), ("hp", "color_laserjet_pro_mfp_m183_7kw56a"),
                         ("hp", "officejet_pro_8730_m9l80a")}),
    "prn-brother-ews": (PRN, set()),
    "cam-hikvision-server": (CAM, {("hikvision", "ds-2cd2032-i_firmware"),
                                   ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware")}),
    "cam-axis": (CAM, set()),
    # NEXT 527 r1 (MF1): hold-only rows, not PROMOTION_PATTERNS (a test pins the split both ways)
    "cam-hikvision-model": (CAM, {("hikvision", "ds-2cd2032-i_firmware"),
                                  ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware")}),
    "cam-dahua-model": (CAM, {("dahuasecurity", "ipc-hum7xxx_firmware"),
                              ("dahuasecurity", "dh-ipc-hdbw23a0rn-zs_firmware")}),
}
NOT_IN_TREE = set()     # R21 dropped the one pair no template spells (cisco, nx-os) with its pattern
EXPECTED_CLASS_TIER = {NET: INFRA, HV: INFRA, CAM: EMB, PRN: EMB, VOIP: EMB, BMC: EMB}
PATTERN_PREFIX_CLASS = {"net-": NET, "hv-": HV, "prn-": PRN, "cam-": CAM}
# the built-in rules whose makers each class may name (rules.yml roles and fragile signatures)
CLASS_RULES = {NET: ("role:network-device", "network-maker"), CAM: ("camera-maker",), PRN: ("printer-maker",),
               BMC: ("bmc-maker",), VOIP: ("voip-maker",)}


def _rule_regexes(names):
    sigs = {s.id: s for s in RS.fragile}
    out = []
    for name in names:
        if name == "role:network-device":
            out += [r.when["vendor_regex"] for r in RS.roles if r.role == "network-device"]
        else:
            out.append(sigs[name].when["vendor_regex"])
    return [re.compile(x) for x in out]


def test_the_maker_table_is_exactly_the_reviewed_one():
    got = {k: (row.cls, set(row.vendors)) for k, row in tiers.MAKER_VENDORS.items()}
    assert got == EXPECTED_MAKERS
    assert all(type(row.vendors) is frozenset for row in tiers.MAKER_VENDORS.values())


def test_only_the_corporate_parent_rows_are_product_only():
    """r1 ruling 4 (NIT-3): Meraki -> cisco and Ruckus -> commscope stay, but never count on the vendor alone."""
    assert {k for k, row in tiers.MAKER_VENDORS.items() if row.by_vendor is not True} == PRODUCT_ONLY_MAKERS
    assert all(type(row.by_vendor) is bool for row in tiers.MAKER_VENDORS.values())


def test_the_maker_rows_by_class_are_the_reviewed_counts():
    counts = {}
    for row in tiers.MAKER_VENDORS.values():
        counts[row.cls] = counts.get(row.cls, 0) + 1
    assert counts == EXPECTED_CLASS_COUNTS
    assert len(tiers.MAKER_VENDORS) == 95


def test_the_product_table_is_exactly_the_reviewed_one():
    got = {k: (row.cls, set(row.pairs)) for k, row in tiers.PRODUCTS.items()}
    assert got == EXPECTED_PRODUCTS
    assert all(type(row.pairs) is frozenset for row in tiers.PRODUCTS.values())


def test_the_class_to_tier_map_is_exactly_the_ruling():
    """r1 ruling 1: network and hypervisor -> infrastructure; camera, printer, voip, bmc -> embedded."""
    assert dict(tiers.CLASS_TIER) == EXPECTED_CLASS_TIER
    assert tiers.TEMPLATE_CLASSES == frozenset(EXPECTED_CLASS_TIER)


def test_every_row_has_a_known_class_and_its_tier_is_the_class_tier():
    for row in (*tiers.MAKER_VENDORS.values(), *tiers.PRODUCTS.values()):
        assert type(row.cls) is str and row.cls in EXPECTED_CLASS_TIER, row
        assert row.tier == EXPECTED_CLASS_TIER[row.cls], row


def test_tierselect_reads_the_very_tables_of_tiers():
    """One table, one rule: tierselect re-exports tiers' objects, it never holds a copy."""
    assert tierselect.MAKER_VENDORS is tiers.MAKER_VENDORS
    assert tierselect.PRODUCTS is tiers.PRODUCTS
    assert tierselect.entry_allowed is tiers.entry_allowed


@pytest.mark.parametrize("cls", sorted(CLASS_RULES))
def test_every_maker_row_is_a_maker_the_rule_of_its_class_names(cls):
    """A row's class is the built-in rule its spelling meets: a network row is a network-device role or network-maker
    spelling, a camera row a camera-maker spelling, and so on."""
    rxs = _rule_regexes(CLASS_RULES[cls])
    keys = [k for k, row in tiers.MAKER_VENDORS.items() if row.cls == cls]
    assert keys
    for key in keys:
        assert key == key.strip().lower() and key, key
        assert any(rx.search(key) for rx in rxs), (cls, key)


def test_every_vendor_only_network_row_is_a_network_device_role_maker():
    """Pen ruling T6 r1 SHOULD-1(a): a network maker row that counts on its vendor alone must be a maker a built-in
    network-device role names, so it counts only on a box that role made network gear, never on a hypervisor (or other
    infrastructure) host whose board or card happens to be that maker's. Rows outside the role stay empty until NEXT 424."""
    roles = [re.compile(r.when["vendor_regex"]) for r in RS.roles if r.role == "network-device"]
    assert roles
    counted = [k for k, row in tiers.MAKER_VENDORS.items() if row.cls == NET and row.by_vendor is True and row.vendors]
    assert counted
    for key in counted:
        assert any(rx.search(key) for rx in roles), key


@pytest.mark.parametrize("vendor", ("alcatel-lucent", "allied_telesis", "alliedtelesis", "asus", "d-link", "dlink", "h3c",
                                    "huawei", "linksys", "ruijie", "ruijienetworks", "sangfor", "tenda", "tendacn",
                                    "totolink", "tp-link", "trendnet", "zte"))
def test_the_vendors_no_network_device_role_names_are_in_neither_table(vendor):
    """SHOULD-1(a): these 18 nuclei vendor names leave both tables (T12's list scope loses their rows)."""
    assert all(vendor not in row.vendors for row in tiers.MAKER_VENDORS.values())
    assert all(vendor != v for row in tiers.PRODUCTS.values() for v, _ in row.pairs)


def test_no_maker_row_is_a_hypervisor():
    """[J] a card names the hardware, not what runs on it: hypervisors come in only through their light-read patterns."""
    assert all(row.cls != HV for row in tiers.MAKER_VENDORS.values())


def test_the_tables_cannot_be_changed_at_run_time():
    with pytest.raises(TypeError):
        tiers.MAKER_VENDORS["example maker"] = tiers.MAKER_VENDORS["fortinet, inc."]
    with pytest.raises(TypeError):
        tiers.PRODUCTS["net-example"] = tiers.PRODUCTS["net-fortigate"]
    with pytest.raises(TypeError):
        tiers.CLASS_TIER["camera"] = INFRA
    with pytest.raises(TypeError):
        del tiers.MAKER_VENDORS["fortinet, inc."]
    with pytest.raises(AttributeError):
        tiers.PRODUCTS["net-fortigate"].cls = CAM
    with pytest.raises(AttributeError):
        tiers.MAKER_VENDORS["fortinet, inc."].vendors = frozenset({"hikvision"})
    with pytest.raises(AttributeError):
        tiers.MAKER_VENDORS["cisco meraki"].by_vendor = True
    with pytest.raises(AttributeError):
        object.__setattr__(tiers.MAKER_VENDORS["fortinet, inc."], "cls", CAM)    # a tuple row: no frozen bypass
    with pytest.raises(AttributeError):
        tiers.MAKER_VENDORS["fortinet, inc."].vendors.add("hikvision")


MUTABLE = (dict, list, set, bytearray)


def _walk(obj, seen, trail):
    """Every object reachable from a table through its items, rows and members: none may be a mutable container."""
    if id(obj) in seen:
        return
    seen.add(id(obj))
    assert not isinstance(obj, MUTABLE), trail
    if isinstance(obj, MappingProxyType):
        for k, v in obj.items():
            _walk(k, seen, f"{trail}[{k!r}]key")
            _walk(v, seen, f"{trail}[{k!r}]")
    elif isinstance(obj, (tuple, frozenset)):
        for i, x in enumerate(obj):
            _walk(x, seen, f"{trail}.{i}")


TABLES = ("MAKER_VENDORS", "PRODUCTS", "CLASS_TIER")


@pytest.mark.parametrize("name", TABLES)
def test_no_mutable_container_is_reachable_behind_a_table(name):
    table = getattr(tiers, name)
    assert type(table) is MappingProxyType
    _walk(table, set(), name)


@pytest.mark.parametrize("module", ("tiers", "tierselect"))
def test_neither_module_names_a_mutable_container(module):
    """r1 ruling 6 (S3): no module-level dict, list or set exists that a write could go through (r0 wrote through
    tierselect._MAKERS)."""
    mod = {"tiers": tiers, "tierselect": tierselect}[module]
    bad = {k: type(v).__name__ for k, v in vars(mod).items() if not k.startswith("__") and isinstance(v, MUTABLE)}
    assert not bad, bad


@pytest.mark.parametrize("name", TABLES)
def test_the_dict_behind_a_table_is_referenced_by_the_proxy_alone(name):
    """The proxy wraps a dict that no module name holds: its only referrer is the proxy itself ([J] gc can still reach it,
    as it can reach any object; no module name can)."""
    table = getattr(tiers, name)
    inner = [x for x in gc.get_referents(table) if type(x) is dict]
    assert len(inner) == 1
    namespaces = (vars(tiers), vars(tierselect))
    assert all(v is not inner[0] for ns in namespaces for v in ns.values())
    referrers = [r for r in gc.get_referrers(inner[0]) if r is not inner and r is not namespaces]
    assert referrers == [table], [type(r).__name__ for r in referrers]


@pytest.mark.parametrize("spelling", ROLE_SPELLINGS)
def test_every_network_device_role_spelling_has_a_network_row(spelling):
    roles = [re.compile(r.when["vendor_regex"]) for r in RS.roles if r.role == "network-device"]
    assert any(rx.search(spelling) for rx in roles), spelling
    assert tiers.MAKER_VENDORS[spelling.strip().lower()].cls == NET


@pytest.mark.parametrize("maker", ("vmware, inc.", "proxmox server solutions gmbh", "unknown vendor",
                                   "private mac (randomized)", "juniper systems", "commscope", "", "cisco", "juniper"))
def test_these_are_no_maker_rows(maker):
    assert maker not in tiers.MAKER_VENDORS


def test_every_vendor_spelling_is_lowercase_and_bare():
    for row in tiers.MAKER_VENDORS.values():
        for v in row.vendors:
            assert type(v) is str and v and v == v.lower() == v.strip(), v
    for row in tiers.PRODUCTS.values():
        for pair in row.pairs:
            assert type(pair) is tuple and len(pair) == 2
            for x in pair:
                assert type(x) is str and x and x == x.lower() == x.strip(), pair


def test_every_promotion_pattern_has_a_product_row_of_its_own_tier_and_class():
    patterns = {p.id: p.tier for p in PROMOTION_PATTERNS}
    hold_only = {p.id: p.tier for p in HOLD_ONLY_PATTERNS}
    # NEXT 527 r1 MF1: PRODUCTS is the promotion rows plus the HOLD_ONLY rows (guard._hold_class reads the class of a
    # hold id); only the promotion rows are in PROMOTION_PATTERNS, so only they promote or select a template.
    assert not set(patterns) & set(hold_only)
    assert set(tiers.PRODUCTS) == set(patterns) | set(hold_only)
    for pid, row in tiers.PRODUCTS.items():
        assert row.tier == (patterns | hold_only)[pid], pid
        prefix = [c for p, c in PATTERN_PREFIX_CLASS.items() if pid.startswith(p)]
        assert prefix == [row.cls], pid
    assert {row.cls for pid, row in tiers.PRODUCTS.items() if pid in hold_only} == {CAM}


def test_the_hold_only_rows_never_promote():
    """NEXT 527 r1 MF1: no capture (R21), so no promotion and no product id from judge."""
    for row in HOLD_ONLY_PATTERNS:
        assert row.tier == EMB
        assert row.id not in {p.id for p in PROMOTION_PATTERNS}
        assert row.source.startswith("Hikvision" if row.id == "cam-hikvision-model" else "Dahua")
        assert HOLD_MEMORY in row.source
    assert {row.id for row in HOLD_ONLY_PATTERNS} == {"cam-hikvision-model", "cam-dahua-model"}
    assert {row.id for row in PROMOTION_PATTERNS}.isdisjoint({"cam-hikvision-model", "cam-dahua-model"})


def _tree_metadata():
    vendors, pairs = set(), set()
    vline = re.compile(r"^\s+vendor:\s*['\"]?([^'\"\n]*?)['\"]?\s*$", re.M)
    pline = re.compile(r"^\s+product:\s*['\"]?([^'\"\n]*?)['\"]?\s*$", re.M)
    for path in TREE.rglob("*.yaml"):
        text = path.read_text(errors="replace")
        v, p = vline.search(text), pline.search(text)
        if v:
            vendors.add(v.group(1).strip().lower())
            if p:
                pairs.add((v.group(1).strip().lower(), p.group(1).strip().lower()))
    return vendors, pairs


@pytest.mark.skipif(not TREE.is_dir(), reason="the pinned nuclei-templates tree is not on this machine")
def test_every_spelling_is_in_the_pinned_tree():
    vendors, pairs = _tree_metadata()
    for key, row in tiers.MAKER_VENDORS.items():
        assert row.vendors <= vendors, (key, row.vendors - vendors)
    for pid, row in tiers.PRODUCTS.items():
        assert row.pairs - NOT_IN_TREE <= pairs, (pid, row.pairs - pairs)
    assert NOT_IN_TREE.isdisjoint(pairs), "a NOT_IN_TREE spelling is in the tree now: drop it from NOT_IN_TREE"
