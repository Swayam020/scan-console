"""NEXT 417: a Medium finding when the same SSH host key is seen on 3 or more devices, or on
2 devices that have different names (a cloned machine image or a firmware default key).

Read-only, after NEXT 401's same-host merge: it uses the host-key fingerprints ssh-audit and
nmap already recorded, and it never fires for a pair 401 already joined into one machine. No
new probe, no change to what is sent on the network. One finding per shared key; the action
lists devices capped at DEVICES_SHOWN, and the finding keeps the full list for the annex."""
from __future__ import annotations

import hashlib
from collections import defaultdict

from scanengine.report_plan import GENERATED
from scanengine.scope import ip_key


def _keys(device: dict) -> frozenset:
    """SHA256 host-key fingerprints already recorded on the device (the same set 401 reads)."""
    return frozenset(
        f for a in device.get("ssh") or [] if isinstance(a, dict)
        for f in a.get("fingerprints") or [] if isinstance(f, str)
    )


def _names_by_kind(device: dict) -> dict:
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    out = {}
    for kind in ("netbios", "rdp"):
        if isinstance(n.get(kind), str) and n[kind].strip():
            out[kind] = frozenset({n[kind].strip().lower()})
    tls = frozenset(
        x.lower() for x in n.get("tls") or []
        if isinstance(x, str) and x.strip() and not GENERATED.search(x)
    )
    if tls:
        out["tls"] = tls
    return out

RULE_PREFIX = "ssh-shared-hostkey:"
SEVERITY = "medium"
DEVICES_SHOWN = 6
MEANS = (
    "That usually means a cloned machine image or a factory-default key. "
    "Anyone who has that key can pose as any of these devices."
)
IT = "Regenerate the SSH host keys on each of these devices, then scan again."
ANNEX = "The full list is in the annex."


def _label(device: dict) -> str:
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    for value in (n.get("netbios"), n.get("rdp"), *tls):
        if isinstance(value, str) and value.strip() and not GENERATED.search(value):
            return value.strip()
    return ""


def _display(device: dict) -> str:
    name = _label(device)
    return f"{name} ({device['id']})" if name else device["id"]


def _order(device_id: str) -> tuple:
    try:
        return (0, ip_key(device_id), "")
    except (ValueError, AttributeError):
        return (1, (), str(device_id))


def _names_differ(a: dict, b: dict) -> bool:
    """Two devices have different names: 401's same-kind names disagree, or each has a
    display name and those names are not the same."""
    na, nb = _names_by_kind(a), _names_by_kind(b)
    common = set(na) & set(nb)
    if any(na[k] != nb[k] for k in common):
        return True
    la, lb = _label(a).lower(), _label(b).lower()
    return bool(la and lb and la != lb)


def _rule_of(key: str) -> str:
    return RULE_PREFIX + hashlib.sha1(key.encode()).hexdigest()[:12]


def _finding(key: str, holders: list[dict]) -> dict:
    holders = sorted(holders, key=lambda d: _order(d["id"]))
    n = len(holders)
    shown = [_display(d) for d in holders[:DEVICES_SHOWN]]
    listed = ", ".join(shown)
    if n > DEVICES_SHOWN:
        listed += f", and {n - DEVICES_SHOWN} more. {ANNEX}"
    action = f"The same SSH host key was seen on {listed}. {MEANS} {IT}"
    return {
        "rule": _rule_of(key),
        "severity": SEVERITY,
        "title": f"Same SSH host key on {n} devices",
        "action": action,
        "devices": [{"id": d["id"], "name": _label(d)} for d in holders],
    }


def apply(findings, devices) -> list:
    """findings plus one Medium finding per SSH host key shared by 3 or more devices, or
    by 2 devices with different names. A key that lives on only one device (including a
    machine 401 already merged) adds nothing."""
    if not isinstance(findings, list) or not isinstance(devices, list):
        return findings
    holders: dict[str, list[int]] = defaultdict(list)
    for i, device in enumerate(devices):
        if not isinstance(device, dict) or not isinstance(device.get("id"), str):
            continue
        seen = set()
        for key in _keys(device):
            if key not in seen:
                holders[key].append(i)
                seen.add(key)
    extra = []
    for key in sorted(holders):
        idx = holders[key]
        if len(idx) < 2:
            continue
        if len(idx) == 2 and not _names_differ(devices[idx[0]], devices[idx[1]]):
            continue
        extra.append(_finding(key, [devices[i] for i in idx]))
    return findings + extra
