"""NEXT 343 T6 (spec v6 §2.3 "The stage may only narrow it"; v6.1 §D): the built-in, reviewed matching tables of
scanengine/tierselect.py.

- MAKER_VENDORS: an OUI maker exactly as the IEEE registry spells it (lowercased, stripped) -> nuclei vendor names
  (info.metadata.vendor in the pinned tree). It covers every registry spelling the network-device role rules name
  (config/rules.yml, the makers that can make a device `infrastructure` by card), the network-maker signature's makers
  with templates in the pinned tree, and the embedded signatures' makers (camera, printer, BMC, VoIP) with templates.
  Every key must be a maker one of those built-in rules names. A card maker with no vendor in the tree has an empty row
  (considered, nothing to match). [J] VMware's and Proxmox's cards are no row: a virtual card names the hypervisor a VM
  runs on, not the product it runs (ESXi and vCenter come in through their light-read patterns).
- PRODUCTS: every lightjudge PROMOTION_PATTERNS id -> its tier and its (vendor, product) pairs. Spellings come from the
  pinned tree (checked below when the tree is present), except NOT_IN_TREE.
Both tables are pinned whole here: any edit is a reviewed edit of this file too."""
import re
from pathlib import Path

import pytest

from scanengine import tierselect
from scanengine.lightjudge import PROMOTION_PATTERNS
from scanengine.rules import load

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
TREE = Path.home() / "nuclei-templates" / "http"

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
    # network-device role rules (infrastructure by card)
    "arista network, inc.": set(), "arista networks": set(), "arista networks, inc.": set(),
    "barracuda networks, inc.": {"barracuda"},
    "cambium networks limited": set(),
    "check point software technologies": {"checkpoint"}, "check point software technologies ltd.": {"checkpoint"},
    "cisco meraki": {"cisco"},
    "cradlepoint, inc": set(),
    "draytek corp.": {"draytek"},
    "extreme networks, inc.": {"extremenetworks"},
    "fortinet, inc.": {"fortinet"},
    "juniper networks": {"juniper"},
    "mimosa networks": set(),
    "mist systems, inc.": {"juniper"},
    "palo alto networks": {"paloaltonetworks"},
    "pepwave ltd": {"peplink"}, "peplink international ltd.": {"peplink"}, "pepwave limited": {"peplink"},
    "routerboard.com": {"mikrotik"},
    "ruckus wireless": {"ruckuswireless", "commscope"},
    "sonicwall": {"sonicwall"},
    "sophos ltd": {"sophos"},
    "stormshield": set(),
    "teltonika networks uab": {"teltonika"}, "uab teltonika networks": {"teltonika"},
    "ubiquiti inc": {"ui"},
    "watchguard technologies, inc.": {"watchguard"},
    "zyxel communications corporation": {"zyxel"},
    "cisco systems inc": {"cisco"}, "cisco systems, inc": {"cisco"},
    "netgear": {"netgear"},
    # network-maker signature makers with templates in the tree
    "tp-link technologies co.,ltd.": {"tp-link"}, "tp-link systems inc": {"tp-link"}, "tp-link systems inc.": {"tp-link"},
    "d-link international": {"dlink", "d-link"}, "d-link corporation": {"dlink", "d-link"},
    "d-link systems, inc.": {"dlink", "d-link"}, "d-link middle east fzco": {"dlink", "d-link"},
    "d-link (shanghai) limited corp.": {"dlink", "d-link"},
    "huawei technologies co.,ltd": {"huawei"}, "huawei technologies co., ltd.": {"huawei"},
    "huawei device co., ltd.": {"huawei"},
    "zte corporation": {"zte"},
    "alcatel-lucent enterprise": {"alcatel-lucent"},
    "ruijie networks co.,ltd": {"ruijie", "ruijienetworks"},
    "allied telesis, inc.": {"alliedtelesis", "allied_telesis"}, "allied telesis k.k.": {"alliedtelesis", "allied_telesis"},
    "allied telesis, k.k.": {"alliedtelesis", "allied_telesis"},
    "new h3c technologies co., ltd": {"h3c"}, "hangzhou h3c technologies co., limited": {"h3c"},
    "tenda technology co.,ltd.dongguan branch": {"tenda", "tendacn"},
    "shen zhen tenda technology co.,ltd": {"tenda", "tendacn"}, "tenda technology co., ltd.": {"tenda", "tendacn"},
    "cisco-linksys, llc": {"linksys"}, "linksys usa, inc": {"linksys"}, "the linksys group, inc.": {"linksys"},
    "asustek computer inc.": {"asus"},
    "totolink technology int‘l limited": {"totolink"},
    "trendnet, inc.": {"trendnet"},
    "sangfor technologies inc.": {"sangfor"},
    # embedded: camera makers
    "hangzhou hikvision digital technology co.,ltd.": {"hikvision"},
    "prama hikvision india private limited": {"hikvision"},
    "zhejiang dahua technology co., ltd.": {"dahuasecurity", "dahua"},
    "zhejiang dahua technologyco.,ltd": {"dahuasecurity", "dahua"},
    "axis communications ab": set(),
    "zhejiang uniview technologies co.,ltd.": {"uniview"}, "zhejiang uniview technologies co., ltd.": {"uniview"},
    "vivotek, inc.": {"vivotek"},
    "mobotix ag": {"mobotix"},
    "xiamen milesight iot co., ltd.": {"milesight"},
    # embedded: printer makers
    "hp inc.": {"hp"}, "hewlett packard": {"hp"},
    "brother industries, ltd.": set(),
    "kyocera document solutions inc.": {"kyocera"}, "kyocera corporation": {"kyocera"},
    "canon inc.": {"canon"},
    "lexmark international, inc.": {"lexmark"},
    "xerox corporation": {"xerox"},
    "sharp corporation": {"sharp"}, "sharp corporation.": {"sharp"},
    # embedded: BMC makers
    "dell inc.": {"dell"}, "dell emc": {"dell"}, "dell": {"dell"}, "dell technologies": {"dell"},
    "hewlett packard enterprise": {"hpe", "hp"},
    "lenovo": {"lenovo"},
    "super micro computer, inc.": {"supermicro"},
    # embedded: VoIP phone makers
    "polycom": {"polycom"},
    "yealink(xiamen) network technology co.,ltd.": {"yealink"}, "xiamen yealink network technology co.,ltd": {"yealink"},
    "grandstream networks, inc.": {"grandstream"}, "grandstream networks inc": {"grandstream"},
    "avaya inc": {"avaya"}, "avaya llc": {"avaya"},
}

INFRA, EMB = "infrastructure", "embedded"
EXPECTED_PRODUCTS = {
    "net-mikrotik-webfig": (INFRA, {("mikrotik", "routeros")}),
    "net-mikrotik-ssh": (INFRA, {("mikrotik", "routeros")}),
    "net-juniper-jweb": (INFRA, {("juniper", "junos"), ("juniper", "srx100")}),
    "net-fortigate": (INFRA, {("fortinet", "fortios"), ("fortinet", "fortigate")}),
    "net-cisco-ios-ssh": (INFRA, {("cisco", "ios"), ("cisco", "ios_xe")}),
    "net-cisco-ios-server": (INFRA, {("cisco", "ios"), ("cisco", "ios_xe")}),
    "net-cisco-nxos": (INFRA, {("cisco", "nx-os")}),
    "net-ubiquiti-edgeos": (INFRA, {("ui", "edgeos")}),
    "net-ubiquiti-unifi": (INFRA, {("ui", "unifi_network_application")}),
    "net-pfsense": (INFRA, {("netgate", "pfsense"), ("pfsense", "pfsense")}),
    "net-opnsense": (INFRA, {("opnsense", "opnsense")}),
    "hv-esxi": (INFRA, {("vmware", "esxi")}),
    "hv-vcenter": (INFRA, {("vmware", "vcenter_server")}),
    "hv-proxmox": (INFRA, {("proxmox", "proxmox")}),
    "hv-proxmox-api": (INFRA, {("proxmox", "proxmox")}),
    "prn-hp-ews": (EMB, {("hp", "laserjet"), ("hp", "color_laserjet_pro_mfp_m183_7kw56a"),
                         ("hp", "officejet_pro_8730_m9l80a")}),
    "prn-brother-ews": (EMB, set()),
    "cam-hikvision-model": (EMB, {("hikvision", "ds-2cd2032-i_firmware"), ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware")}),
    "cam-hikvision-server": (EMB, {("hikvision", "ds-2cd2032-i_firmware"),
                                   ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware")}),
    "cam-axis": (EMB, set()),
    "cam-dahua-model": (EMB, {("dahuasecurity", "ipc-hum7xxx_firmware"),
                              ("dahuasecurity", "dh-ipc-hdbw23a0rn-zs_firmware")}),
}
NOT_IN_TREE = {("cisco", "nx-os")}     # [J] NVD's CPE spelling; no NX-OS template in the pinned tree yet


def _maker_regexes():
    out = [r.when["vendor_regex"] for r in RS.roles if r.role == "network-device"]
    assert len(out) == 2
    sigs = {s.id: s for s in RS.fragile}
    out += [sigs[i].when["vendor_regex"] for i in ("network-maker", "camera-maker", "printer-maker", "bmc-maker",
                                                     "voip-maker")]
    return [re.compile(x) for x in out]


def test_the_maker_table_is_exactly_the_reviewed_one():
    got = {k: set(v) for k, v in tierselect.MAKER_VENDORS.items()}
    assert got == EXPECTED_MAKERS
    assert all(type(v) is frozenset for v in tierselect.MAKER_VENDORS.values())


def test_the_product_table_is_exactly_the_reviewed_one():
    got = {k: (row.tier, set(row.pairs)) for k, row in tierselect.PRODUCTS.items()}
    assert got == EXPECTED_PRODUCTS
    assert all(type(row.pairs) is frozenset for row in tierselect.PRODUCTS.values())


def test_the_tables_cannot_be_changed_at_run_time():
    with pytest.raises(TypeError):
        tierselect.MAKER_VENDORS["example maker"] = frozenset({"cisco"})
    with pytest.raises(TypeError):
        tierselect.PRODUCTS["net-example"] = tierselect.PRODUCTS["net-fortigate"]
    with pytest.raises(AttributeError):
        tierselect.PRODUCTS["net-fortigate"].tier = EMB


@pytest.mark.parametrize("spelling", ROLE_SPELLINGS)
def test_every_network_device_role_spelling_has_a_row(spelling):
    roles = [re.compile(r.when["vendor_regex"]) for r in RS.roles if r.role == "network-device"]
    assert any(rx.search(spelling) for rx in roles), spelling
    assert spelling.strip().lower() in tierselect.MAKER_VENDORS


def test_every_maker_row_is_a_maker_a_built_in_rule_names():
    rxs = _maker_regexes()
    for key in tierselect.MAKER_VENDORS:
        assert key == key.strip().lower() and key, key
        assert any(rx.search(key) for rx in rxs), key


@pytest.mark.parametrize("maker", ("vmware, inc.", "proxmox server solutions gmbh", "unknown vendor",
                                   "private mac (randomized)", "juniper systems", "commscope", "", "cisco", "juniper"))
def test_these_are_no_maker_rows(maker):
    assert maker not in tierselect.MAKER_VENDORS


def test_every_vendor_spelling_is_lowercase_and_bare():
    for vendors in tierselect.MAKER_VENDORS.values():
        for v in vendors:
            assert type(v) is str and v and v == v.lower() == v.strip(), v
    for row in tierselect.PRODUCTS.values():
        for pair in row.pairs:
            assert type(pair) is tuple and len(pair) == 2
            for x in pair:
                assert type(x) is str and x and x == x.lower() == x.strip(), pair


def test_every_promotion_pattern_has_a_product_row_of_its_own_tier():
    patterns = {p.id: p.tier for p in PROMOTION_PATTERNS}
    assert set(tierselect.PRODUCTS) == set(patterns)
    for pid, row in tierselect.PRODUCTS.items():
        assert row.tier == patterns[pid], pid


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
    for key, vs in tierselect.MAKER_VENDORS.items():
        assert vs <= vendors, (key, vs - vendors)
    for pid, row in tierselect.PRODUCTS.items():
        assert row.pairs - NOT_IN_TREE <= pairs, (pid, row.pairs - pairs)
    assert NOT_IN_TREE.isdisjoint(pairs), "a NOT_IN_TREE spelling is in the tree now: drop it from NOT_IN_TREE"
