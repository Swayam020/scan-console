"""NEXT 343 (FRAGILE-TIERS-1N, spec v6 §1): which tier a fragile device gets. Pure: no file, socket, process or clock; the
guard alone calls it (tests/test_next343_tiers.py pins the importers), on the built-in ruleset only (config/rules.yml
`fragile_tiers:` and its role rules; a site-layered set is refused whole, so a site role or signature never raises a tier).

Tiers, deepest to most cautious: infrastructure, embedded, truly_fragile, leave_alone (discovery and the port list only:
today's behaviour for every fragile host). Shadow mode: FRAGILE_TIERS_ON is False until T11 (the whole-branch final review
and Swayam's go); while it is, no probe reads a tier.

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
only the guard's own record (`hv_confirmed`)."""
import re
from dataclasses import dataclass

from scanengine.rules import TIER_CLASSES, FragileSig, RuleSet, matches

FRAGILE_TIERS_ON = False        # shadow mode: flipping it is T11 alone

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
    except Exception as exc:                # a device record this cannot read: never a guess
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
