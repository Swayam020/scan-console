"""NEXT 417: a Medium finding when the same SSH host key is seen on 3 or more devices, or on
2 devices that have different names (a cloned machine image or a firmware default key).

Read-only, after NEXT 401's same-host merge: it uses the host-key fingerprints ssh-audit and
nmap already recorded, and it never fires for a pair 401 already joined into one machine. No
new probe, no change to what is sent on the network. One finding per set of devices that
share keys (a cloned image often shares RSA, ECDSA and ED25519 together). The action lists
devices capped at DEVICES_SHOWN; the finding keeps the full list, and a cap points to the
Findings page."""
from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict

from scanengine.report_plan import GENERATED
from scanengine.scope import ip_key

RULE_PREFIX = "ssh-shared-hostkey:"
SEVERITY = "medium"
DEVICES_SHOWN = 6
MEANS = (
    "That usually means a cloned machine image or a factory-default key. "
    "Anyone who gets the private key from one of them can pose as any of the others."
)
IT = "Regenerate the SSH host keys on each of these devices, then scan again."
FULL_LIST = "The full list is on the Findings page."


def _keys(device: dict) -> frozenset:
    """SHA256 host-key fingerprints already recorded on the device (the same set 401 reads)."""
    return frozenset(
        f for a in device.get("ssh") or [] if isinstance(a, dict)
        for f in a.get("fingerprints") or [] if isinstance(f, str)
    )


def _as_ip(name: str) -> str | None:
    """The address a name stands for, or None. A trailing port or trailing dot is
    stripped first; IPv6 may be written in brackets, with or without a port. The
    result is the parsed form, so expanded and compressed IPv6 compare equal."""
    text = name.strip().lower()
    if not text:
        return None
    if text.endswith("."):
        text = text[:-1]
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        inner, rest = text[1:end], text[end + 1:]
        if rest and not rest.startswith(":"):
            return None
        text = inner
    elif text.count(":") == 1:
        host, port = text.split(":", 1)
        if port.isdigit():
            text = host
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _norm(name: str) -> str:
    """Lowercase. An IP literal or a "*." wildcard is kept whole; every other name keeps
    only its first label (file01.example.com and FILE01 both become file01)."""
    text = name.strip().lower()
    if not text:
        return ""
    addr = _as_ip(name)
    if addr is not None:
        return addr
    if text.startswith("*."):
        return text
    return text.split(".", 1)[0]


def _name_set(device: dict) -> set[str]:
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    values = []
    for kind in ("netbios", "rdp"):
        if isinstance(n.get(kind), str) and n[kind].strip():
            values.append(n[kind])
    for value in n.get("tls") or []:
        if isinstance(value, str) and value.strip() and not GENERATED.search(value):
            values.append(value)
    return {norm for value in values if (norm := _norm(value))}


def _label(device: dict) -> str:
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    for value in (n.get("netbios"), n.get("rdp"), *tls):
        if isinstance(value, str) and value.strip() and not GENERATED.search(value):
            return value.strip()
    return ""


def _ips(device: dict) -> list[str]:
    ips = [ip for ip in (device.get("ips") or [device["id"]]) if isinstance(ip, str)]
    return ips or [device["id"]]


def _display(device: dict) -> str:
    """The Findings table's form: name (ip, ip), with every address of a merged device."""
    name = _label(device) or device["id"]
    return f"{name} ({', '.join(_ips(device))})"


def _order(device_id: str) -> tuple:
    try:
        return (0, ip_key(device_id), "")
    except (ValueError, AttributeError):
        return (1, (), str(device_id))


def _names_differ(a: dict, b: dict) -> bool:
    """Two devices have different names only when their normalised name sets share nothing.
    A device with no name is not 'different'."""
    sa, sb = _name_set(a), _name_set(b)
    return bool(sa and sb and sa.isdisjoint(sb))


def _rule_of(keys: list[str]) -> str:
    """Stable across address changes: the group's sorted host-key fingerprints, not device ids."""
    material = ",".join(sorted(keys))
    return RULE_PREFIX + hashlib.sha1(material.encode()).hexdigest()[:12]


def _finding(holders: list[dict], keys: list[str]) -> dict:
    holders = sorted(holders, key=lambda d: _order(d["id"]))
    n = len(holders)
    shown = [_display(d) for d in holders[:DEVICES_SHOWN]]
    listed = ", ".join(shown)
    if n > DEVICES_SHOWN:
        listed += f", and {n - DEVICES_SHOWN} more. {FULL_LIST}"
    action = f"The same SSH host key was seen on {listed}. {MEANS} {IT}"
    return {
        "rule": _rule_of(keys),
        "severity": SEVERITY,
        "title": f"Same SSH host key on {n} devices",
        "action": action,
        "devices": [{"id": d["id"], "name": _label(d)} for d in holders],
    }


def apply(findings, devices) -> list:
    """findings plus one Medium finding per set of devices that share SSH host keys, when
    the set has 3 or more devices, or 2 devices with different names. A key that lives on
    only one device (including a machine 401 already merged) adds nothing."""
    if not isinstance(findings, list) or not isinstance(devices, list):
        return findings
    holders: dict[str, list[int]] = defaultdict(list)
    for i, device in enumerate(devices):
        if not isinstance(device, dict) or not isinstance(device.get("id"), str):
            continue
        seen = set()
        for key in sorted(_keys(device)):
            if key not in seen:
                holders[key].append(i)
                seen.add(key)
    groups: dict[frozenset[int], list[str]] = defaultdict(list)
    for key, idx in holders.items():
        groups[frozenset(idx)].append(key)
    candidates = []
    for idx_set, keys in groups.items():
        if len(idx_set) < 2:
            continue
        idx = list(idx_set)
        if len(idx) == 2 and not _names_differ(devices[idx[0]], devices[idx[1]]):
            continue
        candidates.append((idx_set, keys))
    extra = []
    for idx_set, keys in candidates:
        # A smaller clone group already covered by a larger firing set is not its own finding.
        if any(idx_set < other for other, _ in candidates):
            continue
        extra.append(_finding([devices[i] for i in idx_set], keys))
    extra.sort(key=lambda f: (_order(f["devices"][0]["id"]), f["rule"]))
    return findings + extra
