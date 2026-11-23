"""Auto-fragile (Z0.2): which live hosts the scanner itself judges fragile, after the ports stage
and before any deep probe, from the open ports, the ping reply and, on-link, the network card's
maker (docs/plans/2026-11-20-z0-auto-fragile-signatures.md, build-ready revision).

Two pure functions, the pipeline's hand-off (Z5) and the ports stage (Z3) call them:
- classify(): {ip: {"signature", "why"}} for every address of every device that matches ANY of
  the ruleset's `fragile:` signatures (rules.py). Fail closed: a broken signature (built-in or
  site), no built-in signature at all, no OUI table while on-link hosts exist, or a run folder whose
  hosts.json / ports.json cannot be read raises AutoFragileError and classifies nothing.
- extra_ports(): the ports stage's one extra call's list: the profile's extra ports, the site's
  `ports: extra:`, then every port of a built-in signature (27), once each; none for `full` with
  naabu, which lists every port already. A broken ruleset raises: the list would be short."""
import json
from pathlib import Path

from scanengine import inventory
from scanengine.rules import RuleSet, fragile_hit
from scanengine.scope import Scope


class AutoFragileError(Exception):
    """The classifier cannot judge this run, so it judges no host: the caller fails closed."""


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
             ruleset: RuleSet) -> dict[str, dict]:
    """Every address of every device a signature matches, with the first matching signature (the
    ruleset's order: built-in, then site) and the facts that fired. Devices come from
    inventory.build over hosts.json and ports.json, so addresses that share a MAC are one device and
    go together. A device's TTL family is any of its addresses' families."""
    _check_ruleset(ruleset)
    run_dir = Path(run_dir)
    hosts = _read(run_dir, "hosts.json", list)
    ports = _read(run_dir, "ports.json", dict)
    try:
        listed = {h["ip"] for h in hosts}
        families = {h["ip"]: h.get("os_family_guess") for h in hosts}
        on_link = any(h.get("mac") for h in hosts)
    except (TypeError, KeyError, AttributeError) as exc:
        raise AutoFragileError(f"hosts.json unreadable: {exc!r}") from exc
    # every later stage reads ports.json: an address in it that is not judged here is not passed on
    stray = sorted(set(ports) - listed)
    if stray:
        raise AutoFragileError(f"ports.json lists addresses hosts.json does not: {', '.join(stray)}")
    if on_link and not oui_table:
        raise AutoFragileError("no OUI table, and on-link hosts exist: their makers are unknown "
                               "(run `scan update-oui`)")
    try:
        devices = inventory.build(run_dir, oui_table or {}, scope)
    except Exception as exc:                  # whatever the build trips on, nothing is judged
        raise AutoFragileError(f"devices could not be built: {exc!r}") from exc
    out: dict[str, dict] = {}
    for device in devices:
        judged = {**device, "ttl_families": sorted({families.get(ip) for ip in device["ips"]}
                                                   - {None})}
        for sig in ruleset.fragile:
            why = fragile_hit(judged, sig.when)
            if why is not None:
                for ip in device["ips"]:
                    out[ip] = {"signature": sig.id, "why": why}
                break
    return out


def signature_ports(ruleset: RuleSet) -> list[int]:
    """Every port in a built-in signature's ports_any / ports_all (list_ports true), once, in order."""
    _check_ruleset(ruleset)
    return list(dict.fromkeys(p for s in ruleset.fragile if s.builtin and s.list_ports
                              for key in ("ports_any", "ports_all") for p in s.when.get(key, [])))


def extra_ports(profile: dict, ports_extra, ruleset: RuleSet, naabu: bool) -> list[int]:
    """The ports stage's extra list (RZ-4): the profile's, the site's, then the signature ports;
    [] for a `full` profile with naabu (it lists 1-65535). `full` without naabu is capped at nmap's
    top 1000, so it needs them. A broken ruleset raises for every profile, `full` too."""
    _check_ruleset(ruleset)
    if profile.get("top_ports", 100) == "full" and naabu:
        return []
    return list(dict.fromkeys([*(int(p) for p in (profile.get("extra_ports") or [])),
                               *(int(p) for p in (ports_extra or ())),
                               *signature_ports(ruleset)]))
