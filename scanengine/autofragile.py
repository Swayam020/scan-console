"""Auto-fragile (Z0.2): which live hosts the scanner itself judges fragile, after the ports stage
and before any deep probe, from the open ports, the ping reply and, on-link, the network card's
maker (docs/plans/2026-11-20-z0-auto-fragile-signatures.md, build-ready revision).

Two pure functions, the pipeline's hand-off (Z5) and the ports stage (Z3) call them:
- classify(): {ip: {"signature", "why"}} for every address of every device that matches ANY of
  the ruleset's `fragile:` signatures (rules.py). Fail closed: a broken signature (built-in or
  site), no built-in signature at all, no OUI table while on-link hosts exist, a table that names
  no maker of 5 or more on-link MACs (RZ-11), or a run folder whose
  hosts.json / ports.json cannot be read raises AutoFragileError and classifies nothing.
- extra_ports(): the ports stage's extra call's list (since DQ1 for the hosts the site does not
  list fragile): the profile's extra ports, the site's
  `ports: extra:`, then every port of a built-in signature (35), once each; none for `full` with
  naabu, which lists every port already. A broken ruleset raises: the list would be short.
- own_extra_ports(): the profile's and the site's part of that list alone, no signature port they
  do not name themselves: what a host the site lists fragile gets (DQ1, ports stage).
- classify_strip_ports(): what classification strips (FIX 1's second view): extra_ports() plus the
  Kubernetes NodePort range wherever the ports stage's NodePort call can run (NEXT 347).
- extra_ports_or_why(): the same list from the rules files themselves, never raising: on a ruleset
  that cannot be loaded or checked, (what the ports stage will really scan: the profile's and the
  site's ports alone, the reason). The ports stage (Z3) and the estimate (Z4) both call it, so the
  estimate bills exactly the list the stage scans."""
import json
from pathlib import Path

from scanengine import common_ports, inventory
from scanengine.oui import FIX, PRIVATE, vendor
from scanengine.rules import RuleSet, fragile_hit, load_layers
from scanengine.scope import Scope


UNKNOWN_VENDOR = "Unknown vendor"       # oui.vendor's answer for a MAC the table does not hold
# NEXT 347: Kubernetes' default Service NodePort range (kube-apiserver --service-node-port-range), listed by the ports
# stage only on a host whose listing shows the API server (6443) or the kubelet (10250). Here, not in the ports stage,
# because classify_strip_ports needs them and the ports stage imports this module.
NODEPORT_RANGE = (30000, 32767)
K8S_TRIGGER = (6443, 10250)
TRUNCATED_AT = 5    # RZ-11: this many on-link, non-randomised MACs and no maker: the table is broken


class AutoFragileError(Exception):
    """The classifier cannot judge this run, so it judges no host: the caller fails closed."""


def _check_oui(macs: set[str], oui_table: dict | None) -> None:
    """No table while on-link hosts exist, or a table that names the maker of none of at least
    TRUNCATED_AT real MACs (RZ-11): every maker test would read "unknown", so fail closed. A
    randomised MAC (the locally administered bit, oui.vendor) and one that is not 12 hex digits
    have no maker in any table, so they do not count."""
    if macs and not oui_table:
        raise AutoFragileError("no OUI table, and on-link hosts exist: their makers are unknown "
                               f"(run {FIX})")
    real = [m for m in macs if vendor(m, oui_table or {}) not in (PRIVATE, "")]
    if len(real) >= TRUNCATED_AT and all(vendor(m, oui_table) == UNKNOWN_VENDOR for m in real):
        raise AutoFragileError(f"the OUI table names the maker of none of {len(real)} on-link MACs: "
                               f"truncated or wrong (run {FIX})")


def _check_ruleset(ruleset: RuleSet) -> None:
    if ruleset.fragile_errors:
        raise AutoFragileError("fragile signatures unreadable: " + "; ".join(ruleset.fragile_errors))
    if not any(s.builtin for s in ruleset.fragile):
        raise AutoFragileError("no built-in fragile signature loaded")


def _read(run_dir: Path, name: str, kind: type):
    try:
        data = json.loads((run_dir / name).read_text())
    except (OSError, ValueError) as exc:
        raise AutoFragileError(f"{name} unreadable: {exc}") from exc
    if not isinstance(data, kind):
        raise AutoFragileError(f"{name} unreadable: not a {kind.__name__}")
    return data


def classify(run_dir: Path, oui_table: dict | None, scope: Scope,
             ruleset: RuleSet, *, extra_only) -> dict[str, dict]:
    """Every address of every device a signature matches, with the first matching signature (the
    ruleset's order: built-in, then site) and the facts that fired, plus every matching id (`signatures`). Devices come from
    inventory.build over hosts.json and ports.json, so addresses that share a MAC are one device and
    go together. A device's TTL family is any of its addresses' families.

    `extra_only` (FIX 1 MUST-1, safety-reviewer 238f6397; round 2, the pen's ruling on (c)): a required
    keyword, so no caller judges on the listed ports alone by forgetting it. It is every TCP port the
    ports stage's extra calls send (extra_ports: the profile's, the site's, the common, the signature
    ports). A ports_only signature matches an exact port set, so one such port would take a mark away
    that a shorter listing gives. Each signature is tried on the device as listed, then on it without
    those ports: fragile when either matches. NEXT 418: a device neither view marks is then tried on a
    third view per signature, without only the ports that signature does not name (`_own_view`).
    Dropping ports can only add marks (fails closed); the signature order still decides which one is named. The cost: a site extra that is already a
    top-1000 port is stripped too and can over-mark a maker's device (accepted, fails closed)."""
    out: dict[str, dict] = {}
    for ips, entry in judged_devices(run_dir, oui_table, scope, ruleset, extra_only=extra_only):
        if entry is not None:
            for ip in ips:
                out[ip] = {**entry, "signatures": list(entry["signatures"])}
    return out


def judged_devices(run_dir: Path, oui_table: dict | None, scope: Scope,
                   ruleset: RuleSet, *, extra_only) -> list[tuple[tuple[str, ...], dict | None]]:
    """(its addresses, its classify entry or None) per device: judged_device_records without the device record."""
    return [(ips, entry) for ips, entry, _ in judged_device_records(run_dir, oui_table, scope, ruleset,
                                                                    extra_only=extra_only)]


def judged_device_records(run_dir: Path, oui_table: dict | None, scope: Scope, ruleset: RuleSet, *,
                          extra_only) -> list[tuple[tuple[str, ...], dict | None, dict]]:
    """Every device inventory.build makes of the run, as (its addresses, its classify entry or None): what classify
    flattens per address, and what the guard's hypervisor plan reads (HYPERVISOR-CHECK-30N), so the two never disagree;
    and the device record it judged (inventory.build's device with its ttl families, every port listed): what the guard's
    tier plan decides on (NEXT 343 T7a-1), so the tier and the signatures come from one judgement.
    `extra_only` is classify's (FIX 1), required here too, so the guard's plan judges on the same views (FIX 1's two,
    then NEXT 418's own view for a device neither marks). Raises
    AutoFragileError exactly as classify does."""
    _check_ruleset(ruleset)
    strip = {int(p) for p in (extra_only or ())}
    run_dir = Path(run_dir)
    hosts = _read(run_dir, "hosts.json", list)
    ports = _read(run_dir, "ports.json", dict)
    try:
        listed = {h["ip"] for h in hosts}
        families = {h["ip"]: h.get("os_family_guess") for h in hosts}
        macs = {h["mac"].lower() for h in hosts if h.get("mac")}
    except (TypeError, KeyError, AttributeError) as exc:
        raise AutoFragileError(f"hosts.json unreadable: {exc!r}") from exc
    # every later stage reads ports.json: an address in it that is not judged here is not passed on
    stray = sorted(set(ports) - listed)
    if stray:
        raise AutoFragileError(f"ports.json lists addresses hosts.json does not: {', '.join(stray)}")
    _check_oui(macs, oui_table)
    try:
        devices = inventory.build(run_dir, oui_table or {}, scope)
    except Exception as exc:                  # whatever the build trips on, nothing is judged; broad: whatever the inventory build trips on is one domain error
        raise AutoFragileError(f"devices could not be built: {exc!r}") from exc
    out: list[tuple[tuple[str, ...], dict | None, dict]] = []
    for device in devices:
        judged = {**device, "ttl_families": sorted({families.get(ip) for ip in device["ips"]}
                                                   - {None})}
        dropped = sorted({p.get("port") for p in judged.get("ports") or []
                          if p.get("proto") != "udp" and p.get("port") in strip})
        bare = ({**judged, "ports": [p for p in judged["ports"]
                                     if not (p.get("proto") != "udp" and p.get("port") in strip)]}
                if dropped else None)

        def hit(when):
            """FIX 1's two views: the device as listed, then without the extra-call ports."""
            why = fragile_hit(judged, when)
            if why is None and bare is not None:
                why = fragile_hit(bare, when)
                if why is not None:
                    why += f" (judged without the extra-call ports {stripped_words(dropped)})"
            return why
        # HYPERVISOR-CHECK-30N step 1: every signature is tested and every match recorded (`signatures`, ruleset order);
        # `signature` and `why` stay the first match's for every existing reader (FIX 1: the order still names it)
        hits = [(sig.id, why) for sig in ruleset.fragile if (why := hit(sig.when)) is not None]
        # NEXT 418, the pen's pin: only a device no other view marks is judged this way, so a marked device keeps exactly
        # its signatures (the guard's hypervisor plan and the tiers read them) and the view can only add a mark. It can
        # only add a row with ports_only AND a ports_any / ports_all: a row without ports_only would have matched the
        # listed view (fewer ports never satisfy a ports_any / ports_all; its ports_none ports are kept), and a
        # ports_only row with no positive port condition matches bare first (bare holds fewer ports). Built in, that is
        # embedded-unknown-maker alone: no hypervisor and no ot_medical row (review r0 NIT-2).
        if not hits and dropped:
            hits = [(sig.id, why) for sig in ruleset.fragile if (why := _own_view(judged, dropped, sig.when)) is not None]
        entry = ({"signature": hits[0][0], "why": hits[0][1], "signatures": list(dict.fromkeys(i for i, _ in hits))}
                 if hits else None)
        out.append((tuple(device["ips"]), entry, judged))
    return out


def stripped_words(ports: list[int]) -> str:
    """The stripped ports a `why` names: each one, except the NodePort range's (NEXT 347 r1 nit 6), named once with how
    many ("6443 and 2768 NodePorts in 30000-32767"): every NodePort open would be 2,768 numbers in run.json and the
    report. report._SUFFIXES reads both shapes."""
    low, high = NODEPORT_RANGE
    inside = sum(1 for p in ports if low <= p <= high)
    words = [", ".join(str(p) for p in ports if not low <= p <= high)] if len(ports) > inside else []
    if inside:
        words.append(f"{inside} NodePort{'' if inside == 1 else 's'} in {low}-{high}")
    return " and ".join(words)


def _own_view(judged: dict, dropped: list[int], when: dict) -> str | None:
    """NEXT 418 (fix C, F form; the pen 2 Dec): `when` judged on the device without only the extra-call ports it does not
    name. FIX 1's bare view strips every extra-call port, signature ports too (round 2 (c)), so a ports_only row with a
    ports_any (embedded-unknown-maker) lost its own port: an unknown-maker card with {443, 9443} was judged on {}.
    A port the row names (ports_only / any / all / none) is kept, so a ports_none port is never stripped here (bare does)."""
    named = {n for k in ("ports_only", "ports_any", "ports_all", "ports_none") for n in when.get(k, [])}
    own = sorted(set(dropped) - named)
    if not own or own == dropped:                     # nothing to strip, or the bare view, already tested
        return None
    view = {**judged, "ports": [p for p in judged["ports"] if not (p.get("proto") != "udp" and p.get("port") in own)]}
    why = fragile_hit(view, when)
    return None if why is None else why + f" (judged without the extra-call ports {stripped_words(own)})"


def recorded_signatures(entry) -> tuple[str, ...] | None:
    """A recorded auto-fragile entry's `signatures`, read strictly (HYPERVISOR-CHECK-30N): a non-empty list of distinct
    non-blank strings whose first is the entry's `signature`, as classify writes it; None for anything else (no list: an
    older run, a ports-stage fallback, a failed classification). None never makes a device a candidate for the hypervisor
    read (fail closed); fragility itself never depends on it."""
    if not isinstance(entry, dict):
        return None
    sigs = entry.get("signatures")
    if (not isinstance(sigs, list) or not sigs or not all(isinstance(x, str) and x.strip() for x in sigs)
            or len(set(sigs)) != len(sigs) or sigs[0] != entry.get("signature")):
        return None
    return tuple(sigs)


def signature_ports(ruleset: RuleSet) -> list[int]:
    """Every port in a built-in signature's ports_any / ports_all (list_ports true), once, in order."""
    _check_ruleset(ruleset)
    return list(dict.fromkeys(p for s in ruleset.fragile if s.builtin and s.list_ports
                              for key in ("ports_any", "ports_all") for p in s.when.get(key, [])))


def own_extra_ports(profile: dict, ports_extra, naabu: bool) -> list[int]:
    """The profile's extra ports then the site's `ports: extra:`, once each, in that order; [] for
    a `full` profile with naabu. A signature port is in it only when one of the two names it: the
    list a host the site lists fragile gets (DQ1), and the whole list when the ruleset is broken."""
    if profile.get("top_ports", 100) == "full" and naabu:
        return []
    return list(dict.fromkeys([*(int(p) for p in (profile.get("extra_ports") or [])),
                               *(int(p) for p in (ports_extra or ()))]))


def extra_call_only_ports(profile: dict, ports_extra, naabu: bool) -> list[int]:
    """The ports only the extra call lists beyond the signature ports: the profile's, the site's,
    then the common ports when the profile sets `common_ports: true`; [] for `full` with naabu (no
    extra call). classify judges each device without them too (FIX 1 MUST-1)."""
    if profile.get("top_ports", 100) == "full" and naabu:
        return []
    common = common_ports.ports() if profile.get("common_ports") is True else []
    return list(dict.fromkeys([*own_extra_ports(profile, ports_extra, naabu), *common]))


def extra_ports(profile: dict, ports_extra, ruleset: RuleSet, naabu: bool) -> list[int]:
    """The ports stage's extra list (RZ-4): the profile's, the site's, the common service ports
    when the profile sets `common_ports: true` (FIX 1, scanengine.common_ports), then the signature
    ports; [] for a `full` profile with naabu (it lists 1-65535). `full` without naabu is capped at
    nmap's top 1000, so it needs them. A broken ruleset raises for every profile, `full` too.
    This is the first extra call's list only: a site-fragile host gets own_extra_ports (DQ1), so
    never a common port."""
    _check_ruleset(ruleset)
    if profile.get("top_ports", 100) == "full" and naabu:
        return []
    return list(dict.fromkeys([*extra_call_only_ports(profile, ports_extra, naabu),
                               *signature_ports(ruleset)]))


def nodeport_ports() -> range:
    """Every port of NODEPORT_RANGE, both ends included."""
    return range(NODEPORT_RANGE[0], NODEPORT_RANGE[1] + 1)


def classify_strip_ports(profile: dict, ports_extra, ruleset: RuleSet, naabu: bool) -> list[int]:
    """Every TCP port the ports stage may list beyond the top N, so classify judges each device without them too (FIX 1):
    extra_ports(), then NODEPORT_RANGE (NEXT 347) exactly where the NodePort call can run: with naabu and a non-empty
    extra list (never `full` with naabu, whose top-N call lists 1-65535 itself, so stripping would only over-mark; never
    the nmap-only path, which makes no NodePort call). The range is stripped whether or not a host triggered the call:
    stripping can only add marks (fails closed). A broken ruleset raises, as extra_ports does. The pipeline's classify
    and the guard's two plans all read this one list, so they judge on the same views."""
    only = extra_ports(profile, ports_extra, ruleset, naabu)
    if not (naabu and only):
        return only
    return list(dict.fromkeys([*only, *nodeport_ports()]))


def extra_ports_or_why(profile: dict, ports_extra, config_dir: Path, site_rules: Path | None,
                       naabu: bool) -> tuple[list[int], str | None]:
    """(extra_ports() over load_layers(config_dir/rules.yml, site_rules), None). When that raises
    (an unreadable or missing rules file, a broken built-in or site signature), (the profile's
    extra ports then the site's, once each, or [] for `full` with naabu; "<Error>: <message>"): the
    list the ports stage really scans then, which fails closed on the reason (Z3)."""
    try:
        return extra_ports(profile, ports_extra, load_layers(Path(config_dir) / "rules.yml",
                                                             site_rules), naabu), None
    except Exception as exc:            # fail closed, never a crash: the caller records the reason; broad: fail closed, never a crash: the caller records the reason
        why = f"{type(exc).__name__}: {exc}"
    return own_extra_ports(profile, ports_extra, naabu), why
