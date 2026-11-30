"""NEXT 270 step 1 (Swayam 30 Nov): what a device no role rule named is likely to be, from data the scan already holds.

The rules are config/likely-roles.yml (data, a source per rule, first match wins). A device whose `role` is "unknown" gets
`role_likely`: {rule, label, why, source}; any other device has none. `role` is never touched: every count, filter, finding rule,
the fragile set and the probe plan keep reading it, so the guess is a label and nothing else (it is assigned in analyse, after
every probe). A table that will not load gives no guess at all (fails closed) and says why in its errors."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

CONDITIONS = {"ports_any", "ports_all", "ports_none", "ports_only", "vendor_any", "mac_private", "mac_prefix_none"}
_PORT_LISTS = ("ports_any", "ports_all", "ports_none", "ports_only")
# S4 (review dd80035e, pen 30 Nov): a rule that reads only the maker never labels a device the scanner judged fragile; the
# maker says who made the card, and a fragile device's guess would sit on the Scope page's fragile list against that judgement
MAKER_ONLY = {"vendor_any"}


@dataclass(frozen=True)
class LikelyRule:
    id: str
    label: str
    why: str
    source: str
    when: dict


def _check(item) -> str | None:
    if not isinstance(item, dict):
        return "an entry must be a mapping"
    for key in ("id", "label", "why", "source"):
        if not isinstance(item.get(key), str) or not item[key].strip():
            return f"{key} is required"
    when = item.get("when")
    if not isinstance(when, dict) or not when:
        return "when must be a non-empty mapping"
    unknown = sorted(set(when) - CONDITIONS)
    if unknown:
        return f"unknown condition(s): {', '.join(unknown)}"
    for key in _PORT_LISTS:
        if key in when and not (isinstance(when[key], list) and all(type(p) is int for p in when[key])):
            return f"{key} must be a list of port numbers"
    for key in ("vendor_any", "mac_prefix_none"):
        if key in when and not (isinstance(when[key], list) and when[key] and all(isinstance(w, str) and w for w in when[key])):
            return f"{key} must be a list of words"
    if "mac_private" in when and when["mac_private"] is not True:
        return "mac_private must be true"
    return None


def load(path: Path) -> tuple[list[LikelyRule], list[str]]:
    """The table's rules and the entries it refused. No file: no rules and no error. A file that will not parse: no rules."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return [], []
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [], [f"{Path(path).name}: not valid YAML ({exc.__class__.__name__}); no likely roles"]
    items = data.get("likely") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return [], [f"{Path(path).name}: no `likely:` list; no likely roles"]
    rules, errors, seen = [], [], set()
    for n, item in enumerate(items, 1):
        why = _check(item) or (f"id {item['id']!r} repeats" if item["id"] in seen else None)
        if why:
            errors.append(f"{Path(path).name} entry {n}: {why}")
            continue
        seen.add(item["id"])
        rules.append(LikelyRule(item["id"], item["label"].strip(), item["why"].strip(), item["source"].strip(), dict(item["when"])))
    return rules, errors


def _private(mac: str) -> bool:
    hexed = mac.replace(":", "").replace("-", "")
    return len(hexed) == 12 and all(c in "0123456789abcdefABCDEF" for c in hexed) and bool(int(hexed[1], 16) & 2)


def matches(device: dict, when: dict) -> bool:
    ports = {p.get("port") for p in device.get("ports") or [] if isinstance(p, dict) and type(p.get("port")) is int}
    macs = [m.lower().replace("-", ":") for m in device.get("macs") or [] if isinstance(m, str) and m]   # 02-42-… is 02:42:…
    vendor = device.get("vendor") if isinstance(device.get("vendor"), str) else ""
    checks = {
        "ports_any": lambda w: bool(ports & set(w)),
        "ports_all": lambda w: set(w) <= ports,
        "ports_none": lambda w: not ports & set(w),
        "ports_only": lambda w: ports <= set(w),
        "vendor_any": lambda w: any(re.search(rf"(?<![A-Za-z0-9]){re.escape(x)}(?![A-Za-z0-9])", vendor, re.IGNORECASE) for x in w),
        "mac_private": lambda _w: bool(macs) and all(_private(m) for m in macs),
        "mac_prefix_none": lambda w: not any(m.startswith(x.lower()) for m in macs for x in w),
    }
    return all(checks[k](v) for k, v in when.items())


def assign(devices: list[dict], rules: list[LikelyRule]) -> None:
    """`role_likely` on each device whose role is unknown (first matching rule), and on no other device."""
    for d in devices:
        d.pop("role_likely", None)
        if (d.get("role") or "unknown") != "unknown":
            continue
        fragile = d.get("fragile") is True
        hit = next((r for r in rules if not (fragile and set(r.when) <= MAKER_ONLY) and matches(d, r.when)), None)
        if hit is not None:
            d["role_likely"] = {"rule": hit.id, "label": hit.label, "why": hit.why, "source": hit.source}
