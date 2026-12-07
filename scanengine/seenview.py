"""NEXT 495c: the one analyse loader of the listener's `listen.json` (spec §9.2). Analyse calls `attach` for the
`device["seen"]` label, and the report reads the same rows through `seen_only` for the client line and the annex.
Only `scanengine/listen.py` (the writer) and this module may read listen.json.

The file holds addresses, service types and a rule's class and id, never a name (§7.1). It is read fail-closed: a
missing, unreadable or torn file gives no rows and never an error, and a class or rule id outside the closed vocabulary
is dropped rather than shown. A device that answered the scan is not a "seen-only" device; only a row heard **as a
broadcast ARP sender** (the decoder's `arp` source, R3-n3 included) that discover did not find is one (§9.3).

The asymmetry of §9.2 is intended and must not be "fixed": an actively found NetBIOS name (nbstat) still reaches the
client PDF through devname, while a name merely heard on the network never exists, because the decoder drops every
name with its packet. A hint therefore adds only what a device announced about itself, as a class, never a name.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from stat import S_ISREG

from scanengine import roles

LISTEN_FILE = "listen.json"
# §8.4's closed class vocabulary, the same set as listen.SEEN_CLASSES: a listener row naming anything else gives no hint
SEEN_CLASSES = frozenset({"phone", "tablet", "computer", "printer", "camera", "tv", "speaker", "network",
                          "appliance", "other"})
_RULE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_SIZE_CAP = 64 * 1024 * 1024  # 64 MiB: the largest listen.json the loader will read


def _read(run_dir) -> dict | None:
    """The parsed listen.json document, or None. Never raises; a link, a FIFO, an oversized or corrupt file is None."""
    try:
        path = Path(run_dir) / LISTEN_FILE
        st = os.lstat(path)  # lstat: a FIFO or symlink is refused before any read; a path swapped between the lstat and
        # the read needs write access to the run folder and is not defended (review NIT-5)
        if not S_ISREG(st.st_mode) or st.st_size > _SIZE_CAP:
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001  # broad: a missing, unreadable or torn listen.json is no hints, never the report's error
        return None
    return raw if isinstance(raw, dict) else None


def present(run_dir) -> bool:
    """True when listen.json is a readable regular file shaped like the listener's own (a dict with a devices list):
    the report prints its listener sentence only then (§9.5: a missing or corrupt file shows nothing)."""
    raw = _read(run_dir)
    return raw is not None and isinstance(raw.get("devices"), list)


def load(run_dir) -> list[dict]:
    """listen.json's device rows as `{ip, class, rule, arp}`, in file order and one row per address (a repeated address
    keeps its first row: review NIT-1). `class`/`rule` are both None for a row with no hint or an unknown one; `arp` is
    True when the row was heard as a broadcast ARP sender. Never raises. The rule shape is the one
    config/seen-hints.yml gives its ids; it is never an announced name, because the decoder drops every name with its
    packet (§8.4, review NIT-7)."""
    raw = _read(run_dir)
    rows = raw.get("devices") if raw is not None else None
    if not isinstance(rows, list):
        return []
    out, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        ip = row.get("ip")
        if not isinstance(ip, str) or not _ipv4(ip) or ip in seen:
            continue
        seen.add(ip)
        cls = row.get("class_hint")
        cls = cls if isinstance(cls, str) and cls in SEEN_CLASSES else None
        rule = row.get("hint_reason")
        rule = rule if isinstance(rule, str) and _RULE_ID.fullmatch(rule) else None
        if rule is None:
            cls = None                       # a class is shown only with the rule that gave it
        sources = row.get("sources")
        out.append({"ip": ip, "class": cls, "rule": rule,
                    "arp": isinstance(sources, list) and "arp" in sources})
    return out


def attach(devices, rows) -> None:
    """`device["seen"] = {class, rule}` on a device whose role is unknown and that has no likely role (§9.1); every
    other device loses any stale key. Display only: role, role_likely, names and hosts.json are untouched."""
    facts = {row["ip"]: row for row in rows if row.get("class") and row.get("rule")}
    for device in devices or []:
        if not isinstance(device, dict):
            continue
        device.pop("seen", None)
        if roles.role(device) != roles.UNKNOWN or roles.likely_role(device) is not None:
            continue
        hit = next((facts[ip] for ip in _ips(device) if ip in facts), None)
        if hit is not None:
            device["seen"] = {"class": hit["class"], "rule": hit["rule"]}


def seen_only(rows, devices) -> list[dict]:
    """The rows heard as a broadcast ARP sender whose address no discovered device carries, by address (§9.3)."""
    found = {ip for device in devices or [] if isinstance(device, dict) for ip in _ips(device)}
    return sorted((row for row in rows if row.get("arp") is True and row["ip"] not in found),
                  key=lambda row: ipaddress.IPv4Address(row["ip"]))


def _ips(device) -> list[str]:
    """A device's own address then its other addresses, as strings (the fields inventory.build writes)."""
    return [ip for ip in [device.get("id"), *(device.get("ips") or [])] if isinstance(ip, str)]


def _ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True
