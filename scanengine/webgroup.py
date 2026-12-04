"""NEXT 335 (laptop scan QA gap #6): one web check's nuclei lines on one service fold into one entry. A check such as
http-missing-security-headers writes one line per missing header per URL, so 80 of a run's 101 lines were that one check. Generic
for every check (UNKNOWN-ENV-30N): keyed by (device address, port, check id), never by a check's name or its matcher.

What an entry keeps: the address, the port and how many result lines it stood for. Never a matcher name, a URL, an extracted value
or a request (the raw-data rule, NEXT 361/388)."""
from __future__ import annotations

import ipaddress

from scanengine.scope import ip_key

PLACES_SHOWN = 6        # as webfind.PLACES_SHOWN: then "and N more"


def _port(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def checks(lines: list[dict]) -> int:
    """How many (device address, port, check) a run's parsed nuclei lines (parsers.nuclei_lines) stand for."""
    return len({(h.get("ip"), _port(h.get("port")), h.get("template")) for h in lines})


def _order(entry: dict) -> tuple:
    try:
        key = ip_key(entry["ip"])
    except (ValueError, AttributeError, TypeError):
        key = ()
    port = entry["port"]
    return (key, str(entry["ip"]), port is not None, port or 0)


def services(lines: list[dict]) -> dict[str, dict[str, list[dict]]]:
    """Per address, per check: [{ip, port, results}], by port (no port first)."""
    counts: dict[tuple, int] = {}
    for h in lines:
        key = (h["ip"], h["template"], _port(h.get("port")))
        counts[key] = counts.get(key, 0) + 1
    out: dict[str, dict[str, list[dict]]] = {}
    for (ip, template, port), n in counts.items():
        out.setdefault(ip, {}).setdefault(template, []).append({"ip": ip, "port": port, "results": n})
    for per in out.values():
        for entries in per.values():
            entries.sort(key=_order)
    return out


def merge(values: list) -> dict[str, list[dict]]:
    """Two addresses' maps as one device's (the same-machine merge rules): each check's entries joined, by address then port."""
    out: dict[str, list[dict]] = {}
    for v in values:
        for template, entries in (v or {}).items():
            out.setdefault(template, []).extend(entries or [])
    return {t: sorted(e, key=_order) for t, e in sorted(out.items())}


def _usable(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    ip = entry.get("ip")
    try:
        if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
            return False
    except ValueError:
        return False
    port, n = entry.get("port"), entry.get("results")
    return (port is None or (_port(port) is not None and 1 <= port <= 65535)) and _port(n) is not None and n >= 1


def where(entries, device_id: str) -> str:
    """Where one check matched on one device, as the report's Appendix C and the host page say it: "port 80 (2 results),
    port 443 (3 results), 192.0.2.11 port 8080". The address is named only when it is not the device's own; a line with no
    port reads "no port recorded". A hand-edited inventory: anything not of the shape is left out, never shown raw."""
    if not isinstance(entries, list):
        return ""
    parts = []
    for e in entries:
        if not _usable(e):
            continue
        place = f"port {e['port']}" if e["port"] is not None else "no port recorded"
        if e["ip"] != device_id:
            place = f"{e['ip']} {place}"
        if e["results"] > 1:
            place += f" ({e['results']} results)"
        parts.append(place)
    shown = ", ".join(parts[:PLACES_SHOWN])
    return shown + (f", and {len(parts) - PLACES_SHOWN} more" if len(parts) > PLACES_SHOWN else "")
