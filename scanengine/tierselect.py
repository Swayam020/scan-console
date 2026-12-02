"""NEXT 343 T6 (FRAGILE-TIERS-1N, spec v6 §2.2-2.4; amendment v6.1 §D): which of the guard's run-list tier templates one
fragile device gets. "The stage may only narrow it" (v6 §2.3): `select` returns a subset of the entries it is given,
never anything else, and the guard still checks every `-t` against its own run list and re-hashes it (T7b).

Pure: it imports only dataclasses and types (a static test pins it); no file, socket, process, clock or randomness, and
no pattern matching. Only the guard or the fragile stage may import it (stages/fragile.py, T8; a static test pins it).
It never imports tierfilter (T12): it reads any object with the §D TierTemplate attributes (path, sha256, template_id,
severity, tags, vendor, product, kev).

select(entries, *, tier, maker, product_ids) -> tuple of batches, each a tuple of at most BATCH (10) entries:
- `embedded`: the KEV entries whose vendor is one of the device's card maker's vendors (MAKER_VENDORS), or whose
  (vendor, product) is one of its light-read pattern's pairs (PRODUCTS).
- `infrastructure`: those first, then the entries of severity high or critical that are not KEV and not already chosen,
  whose vendor is any of those vendors (the maker's, and each pattern pair's vendor).
- any other tier (truly_fragile, leave_alone, or anything not exactly one of the two names): nothing.
- Each step keeps the input order; one object, or one path, is chosen once (the first wins [J]); the steps' entries are
  then cut into batches of BATCH in that order. Every entry returned `is` one of the entries given.
- Matching: exact equality after lowercasing (the maker is also stripped of outer blanks: the registry has names with a
  trailing blank [J]); never a substring, a prefix or a pattern. A maker that is no row, None, or the OUI table's
  "Unknown vendor"/private MAC words, matches no vendor. A pattern id counts only when its row names the same tier as
  `tier` [J: a camera title on network gear, or a firewall title on a camera, is a contradiction, not an identity];
  an unknown id counts for nothing.
- Fail closed: an entry that is not exactly the §D shape (an attribute missing or unreadable, a str field that is not
  exactly a str, tags not exactly a frozenset of str, kev not exactly a bool or not equal to "kev" in tags, a severity
  not exactly one of SEVERITIES (lowercase, as §D gives it), a sha256 not 64 lowercase hex, a path empty, absolute, with
  a ".." part, a backslash or a NUL) is dropped. `entries` not exactly a tuple or a list, a maker neither None nor
  exactly a str, or product_ids not exactly a tuple, list, frozenset or set of exact strs: nothing at all. Never raises
  (any internal error gives nothing).

The tables are built in and reviewed (tests/test_next343_t6_table.py pins both whole):
- MAKER_VENDORS: an IEEE MA-L maker name as the registry spells it (lowercased, stripped) -> the nuclei vendor names
  (info.metadata.vendor) of the pinned tree. Rows: every registry spelling the network-device role rules name (the
  makers that make a device infrastructure by card; rules.yml roles), the network-maker signature's makers with
  templates in the tree, and the embedded signatures' makers (camera, printer, BMC, VoIP) with templates. An empty row
  is a maker considered with no vendor in the tree. [J] VMware's and Proxmox's cards are no row: a virtual card names
  the hypervisor a VM runs on, not what it runs; ESXi, vCenter and Proxmox come in through their light-read patterns.
- PRODUCTS: every scanengine.lightjudge PROMOTION_PATTERNS id -> its tier and (vendor, product) pairs, spelled as the
  pinned tree spells info.metadata (e.g. CVE-2025-0108: paloaltonetworks, pan-os), except ("cisco", "nx-os") [J: NVD's
  CPE spelling, no template in the tree yet]. A pattern with no product in the tree has no pairs."""
from dataclasses import dataclass
from types import MappingProxyType

EMBEDDED = "embedded"
INFRASTRUCTURE = "infrastructure"
TIERS = frozenset({EMBEDDED, INFRASTRUCTURE})
BATCH = 10                                          # v6 §2.4: at most 10 templates per tier nuclei call
SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})
DEEP_SEVERITIES = frozenset({"high", "critical"})   # infrastructure's second step (v6 §2.2 (c))
FIELDS = ("path", "sha256", "template_id", "severity", "tags", "vendor", "product", "kev")
_HEX = frozenset("0123456789abcdef")
_ID_TYPES = (tuple, list, frozenset, set)


def _m(*vendors: str) -> frozenset:
    return frozenset(vendors)


# --- MAKER_VENDORS ----------------------------------------------------------------------------------------------------
_MAKERS = {
    # network-device role rules (rules.yml roles: SSH on a network or security maker's card); every registry spelling
    "arista network, inc.": _m(), "arista networks": _m(), "arista networks, inc.": _m(),     # no arista vendor in tree
    "barracuda networks, inc.": _m("barracuda"),
    "cambium networks limited": _m(),                                                         # none in tree
    "check point software technologies": _m("checkpoint"),
    "check point software technologies ltd.": _m("checkpoint"),
    "cisco meraki": _m("cisco"),                    # [J] the tree files Meraki under cisco (product meraki)
    "cradlepoint, inc": _m(),                                                                 # none in tree
    "draytek corp.": _m("draytek"),
    "extreme networks, inc.": _m("extremenetworks"),
    "fortinet, inc.": _m("fortinet"),
    "juniper networks": _m("juniper"),
    "mimosa networks": _m(),                                                                  # none in tree
    "mist systems, inc.": _m("juniper"),            # [J] Mist is Juniper's
    "palo alto networks": _m("paloaltonetworks"),
    "pepwave ltd": _m("peplink"), "peplink international ltd.": _m("peplink"), "pepwave limited": _m("peplink"),
    "routerboard.com": _m("mikrotik"),
    "ruckus wireless": _m("ruckuswireless", "commscope"),   # [J] the tree files Ruckus IoT products under commscope
    "sonicwall": _m("sonicwall"),                   # SonicWALL, SonicWall, "SonicWall ", Sonicwall
    "sophos ltd": _m("sophos"),
    "stormshield": _m(),                                                                      # none in tree
    "teltonika networks uab": _m("teltonika"), "uab teltonika networks": _m("teltonika"),
    "ubiquiti inc": _m("ui"),
    "watchguard technologies, inc.": _m("watchguard"),
    "zyxel communications corporation": _m("zyxel"),
    "cisco systems inc": _m("cisco"), "cisco systems, inc": _m("cisco"),
    "netgear": _m("netgear"),
    # network-maker signature makers with templates in the tree (infrastructure only through a light-read product)
    "tp-link technologies co.,ltd.": _m("tp-link"), "tp-link systems inc": _m("tp-link"),
    "tp-link systems inc.": _m("tp-link"),
    "d-link international": _m("dlink", "d-link"), "d-link corporation": _m("dlink", "d-link"),
    "d-link systems, inc.": _m("dlink", "d-link"), "d-link middle east fzco": _m("dlink", "d-link"),
    "d-link (shanghai) limited corp.": _m("dlink", "d-link"),
    "huawei technologies co.,ltd": _m("huawei"), "huawei technologies co., ltd.": _m("huawei"),
    "huawei device co., ltd.": _m("huawei"),
    "zte corporation": _m("zte"),
    "alcatel-lucent enterprise": _m("alcatel-lucent"),
    "ruijie networks co.,ltd": _m("ruijie", "ruijienetworks"),
    "allied telesis, inc.": _m("alliedtelesis", "allied_telesis"),
    "allied telesis k.k.": _m("alliedtelesis", "allied_telesis"),
    "allied telesis, k.k.": _m("alliedtelesis", "allied_telesis"),
    "new h3c technologies co., ltd": _m("h3c"), "hangzhou h3c technologies co., limited": _m("h3c"),
    "tenda technology co.,ltd.dongguan branch": _m("tenda", "tendacn"),
    "shen zhen tenda technology co.,ltd": _m("tenda", "tendacn"),
    "tenda technology co., ltd.": _m("tenda", "tendacn"),
    "cisco-linksys, llc": _m("linksys"), "linksys usa, inc": _m("linksys"), "the linksys group, inc.": _m("linksys"),
    "asustek computer inc.": _m("asus"),
    "totolink technology int‘l limited": _m("totolink"),      # the registry's own quote mark
    "trendnet, inc.": _m("trendnet"),
    "sangfor technologies inc.": _m("sangfor"),
    # embedded: camera-maker
    "hangzhou hikvision digital technology co.,ltd.": _m("hikvision"),
    "prama hikvision india private limited": _m("hikvision"),
    "zhejiang dahua technology co., ltd.": _m("dahuasecurity", "dahua"),
    "zhejiang dahua technologyco.,ltd": _m("dahuasecurity", "dahua"),
    "axis communications ab": _m(),                                                           # none in tree
    "zhejiang uniview technologies co.,ltd.": _m("uniview"), "zhejiang uniview technologies co., ltd.": _m("uniview"),
    "vivotek, inc.": _m("vivotek"),
    "mobotix ag": _m("mobotix"),
    "xiamen milesight iot co., ltd.": _m("milesight"),
    # embedded: printer-maker
    "hp inc.": _m("hp"), "hewlett packard": _m("hp"),
    "brother industries, ltd.": _m(),                                                         # none in tree
    "kyocera document solutions inc.": _m("kyocera"), "kyocera corporation": _m("kyocera"),
    "canon inc.": _m("canon"),
    "lexmark international, inc.": _m("lexmark"),
    "xerox corporation": _m("xerox"),
    "sharp corporation": _m("sharp"), "sharp corporation.": _m("sharp"),
    # embedded: bmc-maker
    "dell inc.": _m("dell"), "dell emc": _m("dell"), "dell": _m("dell"), "dell technologies": _m("dell"),
    "hewlett packard enterprise": _m("hpe", "hp"),  # [J] the tree files iLO 4 under hp, iLO 5 under hpe
    "lenovo": _m("lenovo"),
    "super micro computer, inc.": _m("supermicro"),
    # embedded: voip-maker
    "polycom": _m("polycom"),
    "yealink(xiamen) network technology co.,ltd.": _m("yealink"),
    "xiamen yealink network technology co.,ltd": _m("yealink"),
    "grandstream networks, inc.": _m("grandstream"), "grandstream networks inc": _m("grandstream"),
    "avaya inc": _m("avaya"), "avaya llc": _m("avaya"),
}
MAKER_VENDORS = MappingProxyType(_MAKERS)


# --- PRODUCTS ---------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Product:
    tier: str                   # the tier the lightjudge pattern names
    pairs: frozenset            # {(nuclei vendor, nuclei product)}


def _p(tier: str, *pairs: tuple[str, str]) -> Product:
    return Product(tier, frozenset(pairs))


_HIK = (("hikvision", "ds-2cd2032-i_firmware"), ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware"))   # the tree's spelling
_CISCO_IOS = (("cisco", "ios"), ("cisco", "ios_xe"))    # [J] IOS XE answers with the same SSH and Server words
_PRODUCTS = {
    "net-mikrotik-webfig": _p(INFRASTRUCTURE, ("mikrotik", "routeros")),
    "net-mikrotik-ssh": _p(INFRASTRUCTURE, ("mikrotik", "routeros")),
    "net-juniper-jweb": _p(INFRASTRUCTURE, ("juniper", "junos"), ("juniper", "srx100")),  # [J] srx100: J-Web's CVE
    "net-fortigate": _p(INFRASTRUCTURE, ("fortinet", "fortios"), ("fortinet", "fortigate")),
    "net-cisco-ios-ssh": _p(INFRASTRUCTURE, *_CISCO_IOS),
    "net-cisco-ios-server": _p(INFRASTRUCTURE, *_CISCO_IOS),
    "net-cisco-nxos": _p(INFRASTRUCTURE, ("cisco", "nx-os")),
    "net-ubiquiti-edgeos": _p(INFRASTRUCTURE, ("ui", "edgeos")),
    "net-ubiquiti-unifi": _p(INFRASTRUCTURE, ("ui", "unifi_network_application")),
    "net-pfsense": _p(INFRASTRUCTURE, ("netgate", "pfsense"), ("pfsense", "pfsense")),
    "net-opnsense": _p(INFRASTRUCTURE, ("opnsense", "opnsense")),
    "hv-esxi": _p(INFRASTRUCTURE, ("vmware", "esxi")),
    "hv-vcenter": _p(INFRASTRUCTURE, ("vmware", "vcenter_server")),
    "hv-proxmox": _p(INFRASTRUCTURE, ("proxmox", "proxmox")),
    "hv-proxmox-api": _p(INFRASTRUCTURE, ("proxmox", "proxmox")),
    "prn-hp-ews": _p(EMBEDDED, ("hp", "laserjet"), ("hp", "color_laserjet_pro_mfp_m183_7kw56a"),
                     ("hp", "officejet_pro_8730_m9l80a")),       # [J] the tree's HP printer products, models included
    "prn-brother-ews": _p(EMBEDDED),                                                          # none in tree
    "cam-hikvision-model": _p(EMBEDDED, *_HIK),          # [J] the tree's DS-2CD firmware products
    "cam-hikvision-server": _p(EMBEDDED, *_HIK),
    "cam-axis": _p(EMBEDDED),                                                                 # none in tree
    "cam-dahua-model": _p(EMBEDDED, ("dahuasecurity", "ipc-hum7xxx_firmware"),
                          ("dahuasecurity", "dh-ipc-hdbw23a0rn-zs_firmware")),     # [J] the tree's IPC-H... products
}
PRODUCTS = MappingProxyType(_PRODUCTS)


# --- select -----------------------------------------------------------------------------------------------------------
class _Bad(Exception):
    """An entry that is not exactly the §D shape."""


def _text(value) -> str:
    if type(value) is not str:
        raise _Bad
    return value


def _optional_text(value):
    if value is None:
        return None
    return _text(value).lower()


def _path_ok(path: str) -> bool:
    if not path or path[:1] == "/" or "\\" in path or "\x00" in path:
        return False
    return ".." not in path.split("/")


def _read(entry):
    """(path, severity, vendor, product, kev) of an entry exactly of the §D shape; raises _Bad (or anything else) for
    any other."""
    values = {name: getattr(entry, name) for name in FIELDS}
    path, sha = _text(values["path"]), _text(values["sha256"])
    _text(values["template_id"])
    severity = _text(values["severity"])
    tags, kev = values["tags"], values["kev"]
    if type(tags) is not frozenset or any(type(tag) is not str for tag in tags):
        raise _Bad
    if type(kev) is not bool or kev != ("kev" in tags):
        raise _Bad
    if severity not in SEVERITIES or len(sha) != 64 or not all(c in _HEX for c in sha) or not _path_ok(path):
        raise _Bad
    return path, severity, _optional_text(values["vendor"]), _optional_text(values["product"]), kev


def _wanted(tier, maker, product_ids):
    """(maker vendors, pattern pairs) for a well-formed request; None for anything select must answer with nothing."""
    if type(tier) is not str or tier not in TIERS:
        return None
    if maker is not None and type(maker) is not str:
        return None
    if type(product_ids) not in _ID_TYPES or any(type(pid) is not str for pid in product_ids):
        return None
    vendors = MAKER_VENDORS.get(maker.strip().lower(), frozenset()) if maker is not None else frozenset()
    pairs = frozenset()
    for pid in product_ids:
        row = PRODUCTS.get(pid)
        if row is not None and row.tier == tier:
            pairs = pairs | row.pairs
    return vendors, pairs


def _select(entries, tier, maker, product_ids):
    if type(entries) not in (tuple, list):
        return ()
    wanted = _wanted(tier, maker, product_ids)
    if wanted is None:
        return ()
    maker_vendors, pairs = wanted
    all_vendors = maker_vendors | frozenset(vendor for vendor, _ in pairs)
    readable = []
    for entry in entries:
        try:
            readable.append((entry, _read(entry)))
        except Exception:
            continue                                # fail closed: a malformed entry is dropped
    chosen, seen_ids, seen_paths = [], set(), set()

    def take(entry, path):
        if id(entry) in seen_ids or path in seen_paths:
            return
        seen_ids.add(id(entry))
        seen_paths.add(path)
        chosen.append(entry)

    for entry, (path, _severity, vendor, product, kev) in readable:            # step 1: KEV, maker or product
        if kev and vendor is not None and (vendor in maker_vendors or (vendor, product) in pairs):
            take(entry, path)
    if tier == INFRASTRUCTURE:
        for entry, (path, severity, vendor, _product, kev) in readable:         # step 2: same vendor, high/critical
            if not kev and vendor is not None and vendor in all_vendors and severity in DEEP_SEVERITIES:
                take(entry, path)
    return tuple(tuple(chosen[i:i + BATCH]) for i in range(0, len(chosen), BATCH))


def select(entries, *, tier, maker, product_ids) -> tuple:
    """The batches of tier templates one device gets (module doc). Never raises: anything it cannot read gives ()."""
    try:
        return _select(entries, tier, maker, product_ids)
    except Exception:
        return ()
