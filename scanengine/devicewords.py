"""Words analyse adds to a device after every role step (pen approval of the report/UI batch, 2 Dec; C3, display only).

- NEXT 395: the device whose MAC is the gateway the run's authorisation recorded (run.json authorisation.gateway_mac,
  D-24a) gets `gateway`: "Firewall or router (<maker>), this network's gateway", or its named role's words before ", this
  network's gateway". No recorded gateway MAC (an engagement run, an older run.json, no gateway): no device gets it; never a
  guess from addresses or ports.
- NEXT 406: a maker the alias table lists gets a display-only `brand` (Aditya Infotech registers the CP Plus brand); the
  device's `vendor` (the IEEE registry name every rule and fragile signature reads) is never changed.
- NEXT 408: a device whose likely role is network gear (likely_roles `network-gear`) and that has no open TCP port gets its
  reason extended: it answers but no management port answers from this network. NEXT 510 (D8): the scan cannot know how the
  device is managed from here, so the words claim only what was observed; the earlier "likely cloud-managed" overclaimed.

Nothing here writes `role`, `vendor`, `fragile`, `macs` or `ports`; the console carries `gateway` and `brand` in the
analyst view only (feedview's role patch; LAN_PATCH does not list them)."""
from __future__ import annotations

import re

from scanengine.earlier_roles import label_of
from scanengine.oui import PRIVATE
from scanengine.roles import UNKNOWN

WORDS_MAX = 160
BRANDS = ((re.compile(r"(?i)^aditya infotech\b"), "CP Plus"),        # CP Plus (Dahua-family OEM) registers as Aditya Infotech
          (re.compile(r"(?i)^prama hikvision\b"), "Hikvision"))      # Hikvision's Indian arm
NO_MAKER = frozenset({"", PRIVATE, "Unknown vendor"})
GEAR_RULE = "network-gear"
NO_MANAGEMENT = ("it answers on the network but closed every TCP port the scan tried, so no management port answers from "
                 "this network")


def brand_of(vendor) -> str | None:
    """The display brand of a card maker the alias table lists, else None."""
    if not isinstance(vendor, str):
        return None
    return next((b for rx, b in BRANDS if rx.search(vendor.strip())), None)


def _maker(d: dict) -> str:
    vendor = d.get("vendor") if isinstance(d.get("vendor"), str) else ""
    vendor = "" if vendor in NO_MAKER else vendor
    brand = d.get("brand")
    if brand and vendor:
        return f"{brand}, card maker {vendor}"
    return vendor


def _gateway_mac(record) -> str | None:
    auth = record.get("authorisation") if isinstance(record, dict) else None
    mac = auth.get("gateway_mac") if isinstance(auth, dict) else None
    return mac.strip().lower() if isinstance(mac, str) and mac.strip() else None


def _gateway_words(d: dict) -> str:
    role = d.get("role")
    if isinstance(role, str) and role not in (UNKNOWN, "network-device", ""):
        head = label_of(role)
    else:
        maker = _maker(d)
        head = f"Firewall or router ({maker})" if maker else "Firewall or router"
    return f"{head}, this network's gateway"[:WORDS_MAX]


def apply(devices: list, record) -> list:
    """`devices` (analyse's list, after every role step) with the display words added in place; returned for chaining."""
    gw = _gateway_mac(record)
    for d in devices if isinstance(devices, list) else []:
        if not isinstance(d, dict):
            continue
        brand = brand_of(d.get("vendor"))
        if brand:
            d["brand"] = brand
        if gw and gw in [m.lower() for m in d.get("macs") or [] if isinstance(m, str)]:
            d["gateway"] = _gateway_words(d)
        lk = d.get("role_likely")
        tcp = [p for p in d.get("ports") or [] if isinstance(p, dict) and p.get("proto", "tcp") == "tcp"]
        if isinstance(lk, dict) and lk.get("rule") == GEAR_RULE and not tcp and d.get("role", UNKNOWN) == UNKNOWN:
            why = lk.get("why") if isinstance(lk.get("why"), str) else ""
            d["role_likely"] = {**lk, "why": f"{NO_MANAGEMENT}; {why}" if why else NO_MANAGEMENT}
    return devices
