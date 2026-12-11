"""NEXT 343 (FRAGILE-TIERS-1N, spec v6 §1): which tier a fragile device gets. Pure: no file, socket, process or clock; the
guard alone calls it (tests/test_next343_tiers.py pins the importers), on the built-in ruleset only (config/rules.yml
`fragile_tiers:` and its role rules; a site-layered set is refused whole, so a site role or signature never raises a tier).

Tiers, deepest to most cautious: infrastructure, embedded, truly_fragile, leave_alone (discovery and the port list only:
today's behaviour for every fragile host). FRAGILE_TIERS_ON is True since T11 (the switch-on); a run still reads a tier
only where its fragile mode (the most cautious of the site, the engagement and `--fragile`) is slow-deep or light-only:
otherwise the CLI builds no tier sources. False (tests monkeypatch it) is shadow mode: no probe reads a tier.

`decide` is §1.3 rules 1-4, in this order (a test pins it):
1. leave_alone, forced: a reason the caller gives (the guard's exclude set, a run with no build, a site `scope.fragile`
   address, an address that turned fragile after the plan); signatures that cannot be read; a signature the built-in table
   does not name; any device that cannot be judged; and every OT/medical device (an `ot_medical` row) unless the site's
   `fragile_ot_light` is exactly True.
2. truly_fragile, forced, under fragile_ot_light: an OT/medical device, whatever else it earns.
3. earned: the most cautious tier among the device's earning signatures (rules.yml `fragile_tiers:` classes).
4. nothing earned: truly_fragile. Only this decision is promotable.
`after_reads` is rule 5 (§1.4), on the guard's own light-read verdicts (judged by T4's tables): OT/medical text first
(leave_alone; truly_fragile under fragile_ot_light), then old embedded software (truly_fragile, no promotion), then the one
promotion of a rule-4 device on a named product pattern. Rule 6: otherwise a tier only moves toward caution.

[J, fail closed] a row's condition (the network-device role, a printer job port) must hold on the device's full port list
AND on its confirmed ports alone, so an unconfirmed port never raises a tier. A device's recorded `hypervisor` (run.json,
copied by inventory) and `role` are never read: the role is judged here from the built-in roles, and hypervisor evidence is
only the guard's own record (`hv_confirmed`).

T3 (§2.1, §2.5, I12, I19): the guard-owned light-read table. READ_TABLE is the frozen (port, kind) allowlist, a snapshot
of today's lists that imports nothing from the web or tls stages, so an edit to a stage's candidates never widens the
guard: a tls-then-http port has a tls and an http pair (the http read is https only where that port's tls read
succeeded: the guard decides), a tls-only port a tls pair alone (never an http GET), an http-only port an http pair alone,
22 an ssh pair. A service name adds only two things: 8008 as http when ports.json names it exactly "http", and ssh on a
port ports.json names exactly "ssh" (then that port gets the ssh read alone [J]). NEVER_PORTS (the fixed list and every
OT/medical signature port) and a device's printing-named ports are never read, on any kind or door. `read_plan` turns one
device's confirmed tcp ports into its reads; anything it cannot read raises TierError (no plan for that device).

T6 (v6.1 §D.2, §D.3; r1 pen rulings 2 Dec; r2 pen rulings T6-R1-RULINGS-3D: `earned`, the class that earned the tier,
a required keyword; network rows only for network-device role makers; a known product means its pairs on both tiers):
the tier-template tables and `entry_allowed`, the ONE per-entry rule that
tierselect.select (stage side) and the guard's own §D.3 check (T7b) both use. Pure, never raises once called (a call that
omits the required `earned` keyword is a TypeError at the call, by design: r2 critical NIT-2) (False on anything it
cannot read). The tables are MappingProxyType over dicts no name holds, of tuple rows: no ordinary write (an item, a
module name, a row) can change what entry_allowed sees (r1 ruling 6); a deliberate monkeypatch (a row class's attribute,
the dict reached through gc, a rebound module global) still can, as it can any Python code (r1 critical NIT-2). Every row
has a class; a row counts only for the tier its class earns."""
import re
from dataclasses import dataclass

from scanengine.rules import TIER_CLASSES, FragileSig, RuleSet, matches

FRAGILE_TIERS_ON = True         # T11: the tiers are on; every door reads it at call time, False = shadow mode

INFRASTRUCTURE = "infrastructure"
EMBEDDED = "embedded"
TRULY_FRAGILE = "truly_fragile"
LEAVE_ALONE = "leave_alone"
TIERS = (INFRASTRUCTURE, EMBEDDED, TRULY_FRAGILE, LEAVE_ALONE)      # deepest first: the index is the caution
PROMOTION_TIERS = (INFRASTRUCTURE, EMBEDDED)                         # what a product pattern may promote to (§1.4 rule 3)
PRINTER_JOB_PORTS = frozenset({9100, 515})                          # LPD, raw printing: 631 alone is no printer
PRINTER_MAKER = "printer-maker"                                     # the signature whose card makers count as printer makers
NETWORK_ROLE = "network-device"


class TierError(Exception):
    """The ruleset (or a tier name) cannot be judged with: the caller makes no plan, so every device stays leave_alone."""


@dataclass(frozen=True)
class Decision:
    tier: str
    rule: int           # the §1.3 rule that decided (1-5)
    why: str
    promotable: bool    # rule 4 only: nothing earned, nothing forced


@dataclass(frozen=True)
class Reads:
    """The guard's own light-read verdicts for one device (§1.4), as T4's tables judge them."""
    ot_text: bool = False                   # OT/medical vendor or product text in a title, header, certificate or banner
    old_software: bool = False              # a banner or Server header 10+ years older than the run
    product_tier: str | None = None         # the tier a matched product pattern names (infrastructure or embedded)
    product_pattern: str | None = None      # that pattern's id, recorded


# --- T3: the light-read table (§2.1) and never-ports (§2.5) --------------------------------------------------------------
SSH, TLS, HTTP = "ssh", "tls", "http"
READ_KINDS = (SSH, TLS, HTTP)
TLS_THEN_HTTP_PORTS = frozenset({443, 8443, 8006, 5480, 4443, 9443, 10443})    # the last five: coverage, not safety [J]
TLS_ONLY_PORTS = frozenset({636, 3269, 465, 993, 995, 990})                     # implicit TLS: never an http GET
HTTP_ONLY_PORTS = frozenset({80, 3000, 5000, 8000, 8080, 8888, 11434, 7860, 8188, 6274, 6333})
SSH_PORTS = frozenset({22})
HTTP_NAMED_PORT, HTTP_NAME = 8008, "http"      # 8008 is read as http only when ports.json names it exactly this
SSH_NAME = "ssh"                               # any other port is read as ssh only when ports.json names it exactly this
READ_TABLE = frozenset({(p, TLS) for p in TLS_THEN_HTTP_PORTS} | {(p, HTTP) for p in TLS_THEN_HTTP_PORTS}
                       | {(p, TLS) for p in TLS_ONLY_PORTS} | {(p, HTTP) for p in HTTP_ONLY_PORTS}
                       | {(p, SSH) for p in SSH_PORTS})
FIXED_NEVER_PORTS = frozenset({9100, 9101, 9102, 9103, 515, 631, 21, 23, 69, 161, 162, 554, 5060, 8291, 4786})
# the built-in ot_medical rows' ports (ot-ics-ports, ot-ics-melsec, medical-ports), frozen here so the door has a floor
# without a ruleset; a test pins it equal to `ot_medical_ports` of config/rules.yml
OT_MEDICAL_PORTS = frozenset({502, 102, 44818, 20000, 2404, 1911, 4911, 9600, 789, 18245, 18246, 4840, 1962, 2455, 1217,
                              20547, 5094, 5006, 5007, 104, 2575, 11112, 2761, 2762})
NEVER_PORTS = FIXED_NEVER_PORTS | OT_MEDICAL_PORTS
NEVER_SERVICES = frozenset({"jetdirect", "ipp", "printer", "pdl-datastream"})   # ports.json names: never read
_PORT_KEYS = ("ports_any", "ports_all", "ports_only")                           # a row's positive port conditions
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")


def _port_ok(port) -> bool:
    return type(port) is int and 1 <= port <= 65535


def _ipv4_ok(ip) -> bool:
    """A canonical dotted quad in ASCII digits only: no name, no leading zero, no space."""
    return type(ip) is str and ip.isascii() and _IPV4.fullmatch(ip) is not None      # exact str: no lying subclass


def table_allows(port, kind, ssh_named: frozenset = frozenset()) -> bool:
    """Whether (port, kind) may ever be a light read: on READ_TABLE, or 8008 as http, or ssh on a port in `ssh_named`
    (the device's ports ports.json names exactly "ssh": `ssh_named_ports`). The door's backstop, the same rule as
    read_plan applied apart from it (pen ruling, r1); a `ssh_named` that is not a frozenset of ports allows nothing."""
    if not _port_ok(port) or not isinstance(kind, str) or kind not in READ_KINDS:
        return False
    if type(ssh_named) is not frozenset or not all(_port_ok(p) for p in ssh_named):
        return False
    return ((port, kind) in READ_TABLE or (kind == HTTP and port == HTTP_NAMED_PORT)
            or (kind == SSH and port in ssh_named))


def ssh_named_ports(device_ports) -> frozenset:
    """The ports a device's ports.json names exactly "ssh" on a confirmed tcp entry (any of its addresses): the ports
    `table_allows` may pass for ssh besides 22. Pure; raises TierError for a record it cannot read."""
    return frozenset(e["port"] for _, e in _device_rows(device_ports)
                     if e.get("proto") == "tcp" and not e.get("unconfirmed") and _service(e) == SSH_NAME)


def ot_medical_ports(ruleset) -> frozenset:
    """Every port a positive condition of a built-in ot_medical row names (TierError if the ruleset cannot be judged)."""
    table = check_ruleset(ruleset)
    out = set()
    for sig in ruleset.fragile:
        if table.get(sig.id) != "ot_medical":
            continue
        for key in _PORT_KEYS:
            value = sig.when.get(key, [])
            if not isinstance(value, list) or not all(_port_ok(p) for p in value):
                raise TierError(f"the {sig.id} row's {key} cannot be read")
            out |= set(value)
    return frozenset(out)


def _service(entry) -> str:
    name = entry.get("service", "")
    if name is None:
        return ""
    if not isinstance(name, str):
        raise TierError("a port's service name is not text")
    return name


def _device_rows(device_ports) -> list[tuple[str, dict]]:
    """(address, entry) for every port entry of the device, after checking the whole record can be read."""
    if not isinstance(device_ports, dict):
        raise TierError("a device's ports must be a mapping of address to port entries")
    rows = []
    for ip, entries in device_ports.items():
        if not _ipv4_ok(ip):
            raise TierError(f"not an IPv4 address: {ip!r}")
        if not isinstance(entries, list):
            raise TierError(f"{ip}: its port entries are not a list")
        for entry in entries:
            if not isinstance(entry, dict) or not _port_ok(entry.get("port")):
                raise TierError(f"{ip}: a port entry cannot be read")
            _service(entry)
            rows.append((ip, entry))
    return rows


def never_ports(device_ports, ruleset) -> frozenset:
    """The ports never read on this device: NEVER_PORTS, the built-in ot_medical rows' ports, and every port any of its
    addresses names jetdirect, ipp, printer or pdl-datastream (any entry: unconfirmed and udp ones too)."""
    named = {e["port"] for _, e in _device_rows(device_ports) if _service(e).strip().lower() in NEVER_SERVICES}
    return NEVER_PORTS | ot_medical_ports(ruleset) | frozenset(named)


def read_plan(device_ports, ruleset) -> tuple:
    """One device's light reads, (ip, port, kind), from its ports.json entries ({address: [entry, ...]}): only entries
    with proto exactly "tcp" and no truthy `unconfirmed` (confirmed_only, R29), each port by READ_TABLE or the two
    service-name rules, minus `never_ports`. Ordered by address, then port, then ssh, tls, http (a port's tls read before
    its http read). Never changes its input; raises TierError for a record or a ruleset it cannot read."""
    never = never_ports(device_ports, ruleset)
    reads = set()
    for ip, entry in _device_rows(device_ports):
        port = entry["port"]
        if entry.get("proto") != "tcp" or entry.get("unconfirmed") or port in never:
            continue
        name = _service(entry)
        if name == SSH_NAME:
            reads.add((ip, port, SSH))
            continue
        kinds = {k for k in READ_KINDS if (port, k) in READ_TABLE}
        if port == HTTP_NAMED_PORT and name == HTTP_NAME:
            kinds.add(HTTP)
        reads |= {(ip, port, k) for k in kinds}
    return tuple(sorted(reads, key=lambda r: (tuple(int(x) for x in r[0].split(".")), r[1], READ_KINDS.index(r[2]))))


def caution(tier) -> int:
    if not isinstance(tier, str) or tier not in TIERS:
        raise TierError(f"not a tier: {tier!r}")
    return TIERS.index(tier)


def most_cautious(tiers) -> str:
    tiers = list(tiers)
    if not tiers:
        raise TierError("no tier to choose from")
    return TIERS[max(caution(t) for t in tiers)]


def cap(tier, ceiling) -> str:
    """`tier` held at or below `ceiling` (the more cautious of the two): it can only lower a tier."""
    return most_cautious([tier, ceiling])


def _forced(why: str) -> Decision:
    return Decision(LEAVE_ALONE, 1, why, False)


def check_ruleset(ruleset) -> dict[str, str]:
    """The table to judge with, after checking the ruleset is the whole built-in one; raises TierError otherwise."""
    if not isinstance(ruleset, RuleSet):
        raise TierError("no ruleset to judge with")
    if ruleset.site:
        raise TierError("a site-layered ruleset: tiers read the built-in rules alone")
    # any load error, a role rule's too (review MINOR-1): a skipped role leaves the first-match role list with a gap
    if ruleset.errors or ruleset.fragile_errors or ruleset.tier_errors:
        raise TierError("the built-in ruleset has errors: "
                        + "; ".join(str(e) for e in [*ruleset.errors, *ruleset.fragile_errors, *ruleset.tier_errors]))
    table = ruleset.tiers
    if not isinstance(table, dict) or not table:
        raise TierError("no fragile_tiers table in the built-in rules")
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in table.items()):
        raise TierError("the fragile_tiers table must map signature ids to class names")
    if not isinstance(ruleset.fragile, list) or any(not isinstance(s, FragileSig) for s in ruleset.fragile):
        raise TierError("the ruleset's signatures cannot be read")
    if any(not s.builtin for s in ruleset.fragile):
        raise TierError("a signature that is not built in is loaded: tiers read the built-in rules alone")
    ids = [s.id for s in ruleset.fragile]
    if sorted(ids) != sorted(table) or len(set(ids)) != len(ids):
        raise TierError("the fragile_tiers table does not name exactly the loaded built-in signatures")
    if any(cls not in TIER_CLASSES for cls in table.values()):
        raise TierError("the fragile_tiers table names an unknown class")
    if "printer" in table.values():
        sig = next((s for s in ruleset.fragile if s.id == PRINTER_MAKER), None)
        rx = sig.when.get("vendor_regex") if sig is not None else None
        if not isinstance(rx, str) or not rx:
            raise TierError(f"a printer row needs the built-in {PRINTER_MAKER} signature's vendor_regex")
    return dict(table)


def _device_ok(device) -> bool:
    """The shape every row may read (review NIT-2): a mapping whose ports are mappings with an int port number, whose
    `vendor` is present and is text or None, and whose `macs`, when present, is a list (r1 review MUST-1: `_views` blanks
    an off-link vendor, so a missing or unreadable one must be caught here, never hidden)."""
    return (isinstance(device, dict) and isinstance(device.get("ports"), list)
            and all(isinstance(p, dict) and type(p.get("port")) is int for p in device["ports"])
            and "vendor" in device and (device["vendor"] is None or isinstance(device["vendor"], str))
            and ("macs" not in device or isinstance(device["macs"], list)))


def _views(device: dict) -> tuple[dict, dict]:
    """The device as the full port list shows it and as its confirmed ports alone show it, with the recorded hypervisor
    verdict and role taken off (never read here), and no vendor without a card: a vendor is a network card's maker
    (review NIT-5, as `_printer`)."""
    full = {**device, "hypervisor": None, "role": None,
            "vendor": device.get("vendor") if device.get("macs") else None}
    confirmed = {**full, "ports": [p for p in full["ports"] if not p.get("unconfirmed")]}
    return full, confirmed


def _role(device: dict, ruleset: RuleSet) -> str:
    return next((r.role for r in ruleset.roles if matches(device, r.when)), "unknown")


def _network_role(device: dict, ruleset: RuleSet) -> bool:
    return all(_role(view, ruleset) == NETWORK_ROLE for view in _views(device))


def _printer(device: dict, ruleset: RuleSet) -> bool:
    _, confirmed = _views(device)
    if {p["port"] for p in confirmed["ports"] if p.get("proto") == "tcp"} & PRINTER_JOB_PORTS:
        return True
    rx = next(s for s in ruleset.fragile if s.id == PRINTER_MAKER).when["vendor_regex"]
    return bool(device.get("macs")) and bool(re.search(rx, device.get("vendor") or ""))


def _earns(cls: str, device: dict, ruleset: RuleSet, hv_confirmed: bool) -> str | None:
    if cls in (EMBEDDED, TRULY_FRAGILE):
        return cls
    if cls == "printer":
        return EMBEDDED if _printer(device, ruleset) else None
    if cls == "network":
        return INFRASTRUCTURE if _network_role(device, ruleset) else None
    if cls == "hypervisor":
        return INFRASTRUCTURE if hv_confirmed is True else None
    if cls == "nothing":
        return None
    raise TierError(f"not a class: {cls!r}")      # ot_medical is decided before; check_ruleset lets nothing else through


def _signatures(signatures) -> tuple[str, ...] | None:
    if not isinstance(signatures, (list, tuple)) or not signatures:
        return None
    if not all(isinstance(s, str) and s.strip() for s in signatures) or len(set(signatures)) != len(signatures):
        return None
    return tuple(signatures)


def decide(device: dict, signatures, ruleset: RuleSet, *, hv_confirmed=False, forced=None,
           ot_light=False) -> Decision:
    """§1.3 rules 1-4 for one device (module doc). `signatures`: its recorded signatures (autofragile.recorded_signatures
    of the guard's own judgement). `hv_confirmed`: the guard's own hypervisor-read record confirmed it (exactly True).
    `forced`: the caller's reason for leave_alone, or None. `ot_light`: the site's fragile_ot_light (exactly True).
    Raises TierError when the ruleset cannot be judged with; any problem with the device itself is leave_alone."""
    table = check_ruleset(ruleset)
    if forced is not None:
        return _forced(f"left alone: {forced}" if isinstance(forced, str) and forced.strip()
                       else "left alone: forced by the guard")
    if not _device_ok(device):
        return _forced("left alone: the device could not be judged (not a readable device record)")
    sigs = _signatures(signatures)
    if sigs is None:
        return _forced("left alone: its signatures cannot be read")
    unknown = [s for s in sigs if s not in table]
    if unknown:
        return _forced(f"left alone: signature {unknown[0]} is not in the built-in tier table")
    ot = [s for s in sigs if table[s] == "ot_medical"]
    if ot:
        if ot_light is True:
            return Decision(TRULY_FRAGILE, 2, f"OT or medical device ({', '.join(ot)}): light reads only "
                                              "(fragile_ot_light)", False)
        return _forced(f"left alone: OT or medical device ({', '.join(ot)})")
    try:
        earned = [(s, t) for s in sigs if (t := _earns(table[s], device, ruleset, hv_confirmed)) is not None]
    except TierError:
        raise
    except Exception as exc:                # a device record this cannot read: never a guess; broad: a device record the tiering cannot read is left alone, never a guess
        return _forced(f"left alone: the device could not be judged ({type(exc).__name__})")
    if not earned:
        return Decision(TRULY_FRAGILE, 4, "truly fragile: no signature earned a deeper tier", True)
    tier = most_cautious(t for _, t in earned)
    by = [s for s, t in earned if t == tier]
    return Decision(tier, 3, f"{tier}: earned by {', '.join(by)}", False)


def _decision_ok(decision) -> bool:
    return (isinstance(decision, Decision) and isinstance(decision.tier, str) and decision.tier in TIERS
            and type(decision.rule) is int and type(decision.promotable) is bool)


def _reads_ok(reads) -> bool:
    return (isinstance(reads, Reads) and type(reads.ot_text) is bool and type(reads.old_software) is bool
            and (reads.product_tier is None or isinstance(reads.product_tier, str))
            and (reads.product_pattern is None or isinstance(reads.product_pattern, str)))


def after_reads(decision: Decision, reads: Reads | None, *, ot_light=False) -> Decision:
    """§1.4 / §1.3 rule 5 on the guard's own light-read verdicts (module doc). None (no light read made) changes nothing;
    a decision or verdicts that cannot be read are leave_alone."""
    if not _decision_ok(decision):
        return _forced("left alone: no readable tier decision")
    if decision.tier == LEAVE_ALONE or reads is None:
        return decision
    if not _reads_ok(reads):
        return _forced("left alone: its light-read verdicts cannot be read")
    if reads.ot_text is True:
        floor = TRULY_FRAGILE if ot_light is True else LEAVE_ALONE
        return Decision(cap(decision.tier, floor), 5, "OT or medical text in a light read", False)
    if reads.old_software is True:
        return Decision(cap(decision.tier, TRULY_FRAGILE), 5, "old embedded software in a light read", False)
    pattern = reads.product_pattern
    if (decision.promotable and decision.rule == 4 and decision.tier == TRULY_FRAGILE
            and reads.product_tier in PROMOTION_TIERS
            and isinstance(pattern, str) and pattern.strip()):
        return Decision(reads.product_tier, 5, f"{reads.product_tier}: product pattern {pattern}", False)
    return decision


# --- T6: the tier-template tables and the one per-entry rule (v6.1 §D.2, §D.3; r1 pen rulings 2 Dec) -----------------
# MAKER_VENDORS: an IEEE MA-L maker name as the registry spells it (lowercased, stripped) -> Maker(class, the nuclei
# vendor names (info.metadata.vendor) of the pinned tree, whether it counts on the vendor alone). Rows: every registry
# spelling the network-device role rules name, the network-maker signature's makers with templates in the tree, and the
# embedded signatures' makers (camera, printer, BMC, VoIP) with templates. An empty row is a maker considered with no
# vendor in the tree. [J] VMware's and Proxmox's cards are no row: a card names the hardware, not what runs on it; ESXi,
# vCenter and Proxmox come in through their light-read patterns (so no maker row is of class hypervisor).
# PRODUCTS: every lightjudge PROMOTION_PATTERNS id -> Product(class, (vendor, product) pairs spelled as the pinned tree
# spells info.metadata); an empty pair set is a product the tree has no template for (SwOS, EdgeSwitch, USG, Brother, Axis).
# NEXT 527 r1 (MF1): the two HOLD_ONLY ids keep their 65597a00 rows too (guard._hold_class reads the class of an
# embedded_hits id); they are not PROMOTION_PATTERNS, so judge never names them and they select no template.
# tests/test_next343_t6_table.py pins both whole, every class and the class -> tier map.
MappingProxyType = type(type.__dict__)    # types.MappingProxyType, named without an import (tiers imports only re,
#                                           dataclasses and rules: tests pin it): a read-only view, no write method
NETWORK, HYPERVISOR, CAMERA, PRINTER, VOIP, BMC = "network", "hypervisor", "camera", "printer", "voip", "bmc"
CLASS_TIER = MappingProxyType({NETWORK: INFRASTRUCTURE, HYPERVISOR: INFRASTRUCTURE,     # r1 ruling 1
                               CAMERA: EMBEDDED, PRINTER: EMBEDDED, VOIP: EMBEDDED, BMC: EMBEDDED})
TEMPLATE_CLASSES = frozenset(CLASS_TIER)
TEMPLATE_TIERS = frozenset({INFRASTRUCTURE, EMBEDDED})
SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})
DEEP_SEVERITIES = frozenset({"high", "critical"})       # infrastructure's second step (v6 §2.2 (c))
TEMPLATE_FIELDS = ("path", "sha256", "template_id", "severity", "tags", "vendor", "product", "kev")
_HEX = frozenset("0123456789abcdef")
_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-")    # §D.1's class
_ID_TYPES = (tuple, list, frozenset, set)


def _field(index: int) -> property:
    return property(lambda self: self[index])


class Maker(tuple):
    """A maker row: a tuple (no write, no frozen-dataclass bypass): class, vendors, by_vendor."""
    __slots__ = ()
    cls, vendors, by_vendor = _field(0), _field(1), _field(2)
    # by_vendor False: a corporate-parent remap that never counts on the vendor alone (r1 ruling 4)

    def __new__(klass, cls: str, vendors: frozenset, by_vendor: bool = True):
        return tuple.__new__(klass, (cls, vendors, by_vendor))

    @property
    def tier(self) -> str:
        return CLASS_TIER[self[0]]


class Product(tuple):
    """A product row: class, pairs ({(nuclei vendor, nuclei product)})."""
    __slots__ = ()
    cls, pairs = _field(0), _field(1)

    def __new__(klass, cls: str, pairs: frozenset):
        return tuple.__new__(klass, (cls, pairs))

    @property
    def tier(self) -> str:
        return CLASS_TIER[self[0]]


class TemplateEntry(tuple):
    """One read of a §D TierTemplate's fields, in TEMPLATE_FIELDS order (tierselect reads each entry once, then asks
    entry_allowed about this reading)."""
    __slots__ = ()
    path, sha256, template_id, severity, tags, vendor, product, kev = (_field(i) for i in range(8))

    def __new__(klass, *values):
        if len(values) != len(TEMPLATE_FIELDS):
            raise TypeError("a TemplateEntry holds exactly the eight §D fields")
        return tuple.__new__(klass, values)


def _net(*vendors: str) -> Maker:
    return Maker(NETWORK, frozenset(vendors))


def _cam(*vendors: str) -> Maker:
    return Maker(CAMERA, frozenset(vendors))


def _prn(*vendors: str) -> Maker:
    return Maker(PRINTER, frozenset(vendors))


def _bmc(*vendors: str) -> Maker:
    return Maker(BMC, frozenset(vendors))


def _voip(*vendors: str) -> Maker:
    return Maker(VOIP, frozenset(vendors))


MAKER_VENDORS = MappingProxyType({
    # network: the network-device role rules (rules.yml roles: SSH on a network or security maker's card)
    "arista network, inc.": _net(), "arista networks": _net(), "arista networks, inc.": _net(),   # no arista vendor
    "barracuda networks, inc.": _net("barracuda"),
    "cambium networks limited": _net(),                                                         # none in tree
    "check point software technologies": _net("checkpoint"),
    "check point software technologies ltd.": _net("checkpoint"),
    "cisco meraki": Maker(NETWORK, frozenset({"cisco"}), False),    # [J] the tree files Meraki under cisco; product only
    "cradlepoint, inc": _net(),                                                                 # none in tree
    "draytek corp.": _net("draytek"),
    "extreme networks, inc.": _net("extremenetworks"),
    "fortinet, inc.": _net("fortinet"),
    "juniper networks": _net("juniper"),
    "mimosa networks": _net(),                                                                  # none in tree
    "mist systems, inc.": _net("juniper"),             # [J] Mist is Juniper's
    "palo alto networks": _net("paloaltonetworks"),
    "pepwave ltd": _net("peplink"), "peplink international ltd.": _net("peplink"), "pepwave limited": _net("peplink"),
    "routerboard.com": _net("mikrotik"),
    "ruckus wireless": Maker(NETWORK, frozenset({"ruckuswireless", "commscope"}), False),   # [J] commscope: product only
    "sonicwall": _net("sonicwall"),                    # SonicWALL, SonicWall, "SonicWall ", Sonicwall
    "sophos ltd": _net("sophos"),
    "stormshield": _net(),                                                                      # none in tree
    "teltonika networks uab": _net("teltonika"), "uab teltonika networks": _net("teltonika"),
    "ubiquiti inc": _net("ui"),
    "watchguard technologies, inc.": _net("watchguard"),
    "zyxel communications corporation": _net("zyxel"),
    "cisco systems inc": _net("cisco"), "cisco systems, inc": _net("cisco"),
    "netgear": _net("netgear"),
    # network: the network-maker signature's makers that no network-device role names (rules.yml roles): empty, so a
    # hypervisor or other host on such a board or card gets nothing by it (pen ruling T6 r1 SHOULD-1(a)); each row
    # returns when NEXT 424 (real role changes) adds the vendor to the role
    "tp-link technologies co.,ltd.": _net(), "tp-link systems inc": _net(),
    "tp-link systems inc.": _net(),
    "d-link international": _net(), "d-link corporation": _net(),
    "d-link systems, inc.": _net(), "d-link middle east fzco": _net(),
    "d-link (shanghai) limited corp.": _net(),
    "huawei technologies co.,ltd": _net(), "huawei technologies co., ltd.": _net(),
    "huawei device co., ltd.": _net(),
    "zte corporation": _net(),
    "alcatel-lucent enterprise": _net(),
    "ruijie networks co.,ltd": _net(),
    "allied telesis, inc.": _net(),
    "allied telesis k.k.": _net(),
    "allied telesis, k.k.": _net(),
    "new h3c technologies co., ltd": _net(), "hangzhou h3c technologies co., limited": _net(),
    "tenda technology co.,ltd.dongguan branch": _net(),
    "shen zhen tenda technology co.,ltd": _net(),
    "tenda technology co., ltd.": _net(),
    "cisco-linksys, llc": _net(), "linksys usa, inc": _net(), "the linksys group, inc.": _net(),
    "asustek computer inc.": _net(),
    "totolink technology int\u2018l limited": _net(),      # the registry's own quote mark
    "trendnet, inc.": _net(),
    "sangfor technologies inc.": _net(),
    # camera: the camera-maker signature
    "hangzhou hikvision digital technology co.,ltd.": _cam("hikvision"),
    "prama hikvision india private limited": _cam("hikvision"),
    "zhejiang dahua technology co., ltd.": _cam("dahuasecurity", "dahua"),
    "zhejiang dahua technologyco.,ltd": _cam("dahuasecurity", "dahua"),
    "axis communications ab": _cam(),                                                           # none in tree
    "zhejiang uniview technologies co.,ltd.": _cam("uniview"), "zhejiang uniview technologies co., ltd.": _cam("uniview"),
    "vivotek, inc.": _cam("vivotek"),
    "mobotix ag": _cam("mobotix"),
    "xiamen milesight iot co., ltd.": _cam("milesight"),
    # printer: the printer-maker signature
    "hp inc.": _prn("hp"), "hewlett packard": _prn("hp"),
    "brother industries, ltd.": _prn(),                                                         # none in tree
    "kyocera document solutions inc.": _prn("kyocera"), "kyocera corporation": _prn("kyocera"),
    "canon inc.": _prn("canon"),
    "lexmark international, inc.": _prn("lexmark"),
    "xerox corporation": _prn("xerox"),
    "sharp corporation": _prn("sharp"), "sharp corporation.": _prn("sharp"),
    # bmc: the bmc-maker signature
    "dell inc.": _bmc("dell"), "dell emc": _bmc("dell"), "dell": _bmc("dell"), "dell technologies": _bmc("dell"),
    "hewlett packard enterprise": _bmc("hpe", "hp"),   # [J] the tree files iLO 4 under hp, iLO 5 under hpe
    "lenovo": _bmc("lenovo"),
    "super micro computer, inc.": _bmc("supermicro"),
    # voip: the voip-maker signature
    "polycom": _voip("polycom"),
    "yealink(xiamen) network technology co.,ltd.": _voip("yealink"),
    "xiamen yealink network technology co.,ltd": _voip("yealink"),
    "grandstream networks, inc.": _voip("grandstream"), "grandstream networks inc": _voip("grandstream"),
    "avaya inc": _voip("avaya"), "avaya llc": _voip("avaya"),
})


def _pr(cls: str, *pairs: tuple[str, str]) -> Product:
    return Product(cls, frozenset(pairs))


_HIK_PAIRS = (("hikvision", "ds-2cd2032-i_firmware"), ("hikvision", "ds-2cd2026g2-iu\\/sl_firmware"))  # tree's spelling
_CISCO_IOS = (("cisco", "ios"), ("cisco", "ios_xe"))    # [J] IOS XE answers with the same SSH and Server words
PRODUCTS = MappingProxyType({
    "net-mikrotik-webfig": _pr(NETWORK, ("mikrotik", "routeros")),
    "net-mikrotik-swos": _pr(NETWORK),                              # [J] SwOS is not RouterOS; no product in tree
    "net-mikrotik-ssh": _pr(NETWORK, ("mikrotik", "routeros")),
    "net-juniper-jweb": _pr(NETWORK, ("juniper", "junos"), ("juniper", "srx100")),   # [J] srx100: J-Web's CVE
    "net-fortigate": _pr(NETWORK, ("fortinet", "fortios"), ("fortinet", "fortigate"),
                         ("fortinet", "fortiproxy")),     # r1 ruling 3: CVE-2022-40684, CVE-2024-55591 are filed so
    "net-cisco-ios-ssh": _pr(NETWORK, *_CISCO_IOS),
    "net-cisco-ios-server": _pr(NETWORK, *_CISCO_IOS),
    "net-ubiquiti-edgeos": _pr(NETWORK, ("ui", "edgeos")),
    "net-ubiquiti-edgeswitch": _pr(NETWORK),                         # [J] EdgeSwitch is not EdgeOS; no product in tree
    "net-ubiquiti-unifi": _pr(NETWORK, ("ui", "unifi_network_application")),
    "net-ubiquiti-usg": _pr(NETWORK),                                # [J] the gateway is not the Network Application
    "net-pfsense": _pr(NETWORK, ("netgate", "pfsense"), ("pfsense", "pfsense")),
    "net-pfsense-plus": _pr(NETWORK, ("netgate", "pfsense"), ("pfsense", "pfsense")),
    "net-opnsense": _pr(NETWORK, ("opnsense", "opnsense")),
    "net-opnsense-short": _pr(NETWORK, ("opnsense", "opnsense")),
    "hv-esxi": _pr(HYPERVISOR, ("vmware", "esxi")),
    "hv-vcenter": _pr(HYPERVISOR, ("vmware", "vcenter_server")),
    "hv-proxmox": _pr(HYPERVISOR, ("proxmox", "proxmox")),
    "hv-proxmox-api": _pr(HYPERVISOR, ("proxmox", "proxmox")),
    "prn-hp-ews": _pr(PRINTER, ("hp", "laserjet"), ("hp", "color_laserjet_pro_mfp_m183_7kw56a"),
                      ("hp", "officejet_pro_8730_m9l80a")),       # [J] the tree's HP printer products, models included
    "prn-brother-ews": _pr(PRINTER),                                                            # none in tree
    "cam-hikvision-server": _pr(CAMERA, *_HIK_PAIRS),
    # NEXT 527 r1 (MF1): the two model forms have no capture, so they are not PROMOTION_PATTERNS; their PRODUCTS rows
    # stay exactly as on 65597a00 for the hold alone (guard._hold_class reads the class of an embedded_hits id: a
    # Hikvision/Dahua model title must still hold "camera"). judge never emits these ids, so they select no template.
    "cam-hikvision-model": _pr(CAMERA, *_HIK_PAIRS),
    "cam-dahua-model": _pr(CAMERA, ("dahuasecurity", "ipc-hum7xxx_firmware"),
                           ("dahuasecurity", "dh-ipc-hdbw23a0rn-zs_firmware")),
    "cam-axis": _pr(CAMERA),                                                                    # none in tree
})


class _Bad(Exception):
    """An entry or a request that is not exactly the §D shape."""


def _text(value) -> str:
    if type(value) is not str:
        raise _Bad
    return value


def _optional_text(value):
    return None if value is None else _text(value).lower()


def _path_ok(path: str) -> bool:
    """§D.1 exactly: ^[A-Za-z0-9._/-]+$, no ".." anywhere [J: as written, not only as a part], no leading or trailing
    "/", no empty or "." part."""
    if not path or ".." in path or not all(c in _PATH_CHARS for c in path):
        return False
    return all(part not in ("", ".") for part in path.split("/"))


def _template(entry):
    """(severity, vendor, product, kev) of an entry exactly of the §D shape; raises for any other."""
    values = tuple(getattr(entry, name) for name in TEMPLATE_FIELDS)
    path, sha, template_id, severity, tags, vendor, product, kev = values
    _text(path), _text(sha), _text(template_id), _text(severity)
    if type(tags) is not frozenset or any(type(tag) is not str for tag in tags):
        raise _Bad
    if type(kev) is not bool or kev != ("kev" in tags):
        raise _Bad
    if severity not in SEVERITIES or len(sha) != 64 or not all(c in _HEX for c in sha) or not _path_ok(path):
        raise _Bad
    return severity, _optional_text(vendor), _optional_text(product), kev


def _device(tier, maker, product_ids, earned):
    """(maker vendors, pattern pairs) that count for this device on this tier; raises _Bad for a malformed request.
    A pattern row counts only for the tier its class earns; a maker row only when its class IS `earned`, the class that
    earned the device's tier (r2, pen ruling T6-R1-RULINGS-3D B; a hypervisor earning matches no maker row). With a
    pattern of this tier given (the product is known), on either tier: the pairs alone (r1 ruling 2, r2 NIT-3 ruling:
    vendor AND product; the maker adds nothing); else the maker row's vendors, unless it is a product-only row (r1
    ruling 4)."""
    if type(tier) is not str or tier not in TEMPLATE_TIERS:
        raise _Bad
    if type(earned) is not str or earned not in TEMPLATE_CLASSES or CLASS_TIER[earned] != tier:
        raise _Bad
    if maker is not None and type(maker) is not str:
        raise _Bad
    if type(product_ids) not in _ID_TYPES or any(type(pid) is not str for pid in product_ids):
        raise _Bad
    pairs, known = frozenset(), False
    for pid in product_ids:
        row = PRODUCTS.get(pid)
        if row is not None and CLASS_TIER[row.cls] == tier:
            pairs, known = pairs | row.pairs, True
    if known:
        return frozenset(), pairs
    row = MAKER_VENDORS.get(maker.strip().lower()) if maker is not None else None
    if row is None or row.by_vendor is not True or row.cls != earned:
        return frozenset(), pairs
    return row.vendors, pairs


def entry_allowed(entry, tier, maker, product_ids, *, earned) -> bool:
    """Whether one tier template may run against one device (v6.1 §D.2, §D.3, signature amended by T6 r2): `entry` of
    the §D TierTemplate shape, `tier` exactly embedded or infrastructure, `maker` the card's OUI maker (None or a str),
    `product_ids` the light-read pattern ids (a tuple, list, frozenset or set of strs), `earned` (required keyword, no
    default) exactly the class that earned the device's tier: network, hypervisor, camera, printer, voip or bmc, and a
    class that earns `tier` (CLASS_TIER). A maker row counts only when its class is `earned`.
    - With a pattern of this tier given (the product is known): (vendor, product) must be one of its pairs.
    - Else: the entry's vendor must be the maker row's.
    - embedded: KEV; infrastructure: KEV, or severity high/critical.
    Matching is exact after lowercasing (the maker also stripped). False for anything it cannot read; never raises once
    called. A call without `earned` (or with it positional) is a TypeError raised by Python at the call, by design: the
    guard cannot forget it (T7b: do not wrap the call expecting a bool for that case)."""
    try:
        vendors, pairs = _device(tier, maker, product_ids, earned)
        severity, vendor, product, kev = _template(entry)
        if vendor is None or not (vendor in vendors or (vendor, product) in pairs):
            return False
        return kev or (tier == INFRASTRUCTURE and severity in DEEP_SEVERITIES)
    except Exception:  # broad: never raises once called: any internal error refuses the template (never a guess)
        return False


# --- T7a-1: the ceiling, the hold and the earning class (v6.1 §A; T6 r2 spec note, pen rulings 3 Dec) ------------------
# v6.1 A.1: the infrastructure-only ceiling. A built-in constant, never a setting: read at call time as
# `tiers.EMBEDDED_LIVE is not True` (anything but the object True holds). Lifting it is a code change under the embedded
# step's own review and Swayam's go (A.8); tests pin that nothing else assigns it and no key names it (I-CEIL-11).
EMBEDDED_LIVE = False
# A.9: a held device's words, by the class that held it ("embedded": a hold no class names)
HOLD_WHY = MappingProxyType({
    CAMERA: "left alone: camera checks are not switched on yet",
    PRINTER: "left alone: printer checks are not switched on yet",
    VOIP: "left alone: phone checks are not switched on yet",
    BMC: "left alone: server management card checks are not switched on yet",
    EMBEDDED: "left alone: embedded device checks are not switched on yet",
})
# The template class each built-in fragile_tiers signature earns with (None: it earns no template tier). Pinned both ways
# against rules.yml fragile_tiers (every id once, no extra key); a signature this does not name gives no class.
SIGNATURE_CLASS = MappingProxyType({
    "printer-ports": PRINTER, "printer-maker": PRINTER, "camera-ports": CAMERA, "camera-maker": CAMERA,
    "ot-ics-ports": None, "ot-ics-melsec": None, "medical-ports": None, "medical-maker": None, "ot-maker": None,
    "hypervisor-esxi-auth": HYPERVISOR, "hypervisor-esxi-slp": None, "hypervisor-vcenter": HYPERVISOR,
    "hypervisor-proxmox": HYPERVISOR, "bmc-maker": BMC, "power-maker": None, "voip-maker": VOIP,
    "network-bgp": NETWORK, "network-maker": NETWORK, "embedded-ttl": None, "embedded-telnet": None,
    "embedded-unknown-maker": None,
})


def embedded_hold(device, signatures, ruleset) -> str | None:
    """v6.1 A.2, on the signatures alone, before and apart from the most-cautious rule: the class of the first signature
    (ruleset order as recorded) whose own row earns `embedded` on this device (camera, printer, voip, bmc; "embedded" when
    that signature has no class), or None when none does. Raises (TierError or any exception) when it cannot judge: the
    guard then leaves the device alone ("ceiling: internal error", A.6)."""
    table = check_ruleset(ruleset)
    if not _device_ok(device):
        raise TierError("the device could not be judged for the hold")
    sigs = _signatures(signatures)
    if sigs is None:
        raise TierError("its signatures cannot be read for the hold")
    for sig in sigs:
        cls = table.get(sig)
        if cls is None:
            raise TierError(f"signature {sig} is not in the built-in tier table")
        if cls != "ot_medical" and _earns(cls, device, ruleset, False) == EMBEDDED:
            return SIGNATURE_CLASS.get(sig) or EMBEDDED
    return None


def earning_class(device, signatures, ruleset, decision, *, hv_confirmed=False) -> str | None:
    """The ONE template class of the signatures that earned `decision`'s tier (T6 r2 spec note, pen 3 Dec): for a rule-3
    decision of a template tier, the SIGNATURE_CLASS values of the signatures whose own row earns that tier on this device
    (as `decide` judged it: the same `hv_confirmed`). Exactly one class, of that tier: it; two or more, a signature with no
    class, any other decision or anything it cannot read: None (no tier template). Never raises."""
    try:
        if not _decision_ok(decision) or decision.rule != 3 or decision.tier not in TEMPLATE_TIERS:
            return None
        table = check_ruleset(ruleset)
        sigs = _signatures(signatures)
        if sigs is None or not _device_ok(device):
            return None
        earning = [s for s in sigs if table.get(s) not in (None, "ot_medical")
                   and _earns(table[s], device, ruleset, hv_confirmed) == decision.tier]
        classes = {SIGNATURE_CLASS.get(s) for s in earning}
        if len(classes) != 1:
            return None
        (cls,) = classes
        return cls if type(cls) is str and CLASS_TIER.get(cls) == decision.tier else None
    except Exception:  # broad: fail closed: an unreadable class gives no decision
        return None


def promoted_class(pattern, tier) -> str | None:
    """After a promotion (§1.4 rule 3): the known product's PRODUCTS class alone, when it earns `tier`; else None."""
    try:
        if type(pattern) is not str or type(tier) is not str:
            return None
        row = PRODUCTS.get(pattern)
        return row.cls if row is not None and CLASS_TIER.get(row.cls) == tier else None
    except Exception:  # broad: fail closed: any internal error gives no class
        return None


def template_basis(tier, earned, product_ids) -> bool:
    """The guard's agreement check before any entry_allowed call (pen 3 Dec): `earned` is a class that earns `tier`, and
    every known product id is a PRODUCTS row whose class IS `earned` (entry_allowed counts a product's pairs by tier, not
    by class, so the guard is where they must agree). False for anything else; never raises."""
    try:
        if type(tier) is not str or tier not in TEMPLATE_TIERS:
            return False
        if type(earned) is not str or earned not in TEMPLATE_CLASSES or CLASS_TIER[earned] != tier:
            return False
        if type(product_ids) not in _ID_TYPES:
            return False
        for pid in product_ids:
            row = PRODUCTS.get(pid) if type(pid) is str else None
            if row is None or row.cls != earned:
                return False
        return True
    except Exception:  # broad: never raises: any internal error refuses the basis
        return False
