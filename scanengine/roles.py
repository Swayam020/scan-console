"""The role one device has, in the one place the product decides it (M7, the hosts page's rule).

A device's role is a fact the run wrote into `inventory.json` (`scanengine/inventory.py`), and the
one question every reader of that file asks of it is what to show when the run wrote nothing: a
null, an empty string, a list, or a file written before devices carried roles at all. That answer —
the word `unknown` — is the whole of this module, and it is the same answer the hosts table filters
on (`app/web_hosts.py`), the KPI counts (`app/rundata.py`, `scanengine/report.py`), the statistics
row counts (`scanengine/rulestats.py`: `unknown_roles`) and the unclassified list answers
(`scanengine/unclassified.py`: `unknown`).

It lives on the engine's side of the line because three of those four readers are engine code that a
`scan report` or a `scan rebuild` runs with no console and no web framework in the process: reaching
into `app.web_hosts` for it pulled FastAPI into the engine, and made the reader of a run folder
depend on a page nobody was looking at."""

UNKNOWN = "unknown"          # the product's own word for a device nothing recognised

# NEXT 496: why a device's role is `unknown`, in the order the reasons are tried (first match wins).
# Fixed client-facing words: no raw tool text, one reason per device. The summary counts per reason
# in this same order, so the four always read the same way round.
NO_OPEN_PORTS = "no open ports"
RANDOM_MAC = "randomised MAC (privacy)"
FRAGILE_NOT_PROBED = "fragile: not probed"
SERVICES_NO_RULE = "services seen, no matching rule"
UNKNOWN_REASONS = (NO_OPEN_PORTS, RANDOM_MAC, FRAGILE_NOT_PROBED, SERVICES_NO_RULE)
PRIVATE_MAC_VENDOR = "Private MAC (randomized)"     # scanengine.oui.PRIVATE (kept as a literal: no import cycle)

# the discover stage's TTL hint (scanengine/stages/discover.py), spelled out for a table cell:
# a family the reply's TTL suggests, printed as the guess it is and never over a role a rule,
# a stage or an agent did settle
TTL_GUESS_LABELS = {"unix-like": "Unix-like (TTL guess)", "windows": "Windows family (TTL guess)",
                    "network-device": "Network device (TTL guess)"}


def role(device: dict) -> str:
    """The role the rules assigned; a run that assigned none, or an inventory that predates roles,
    says `unknown` — which is a role of its own, and filterable as one.

    The reading of the field is the one the console already used: a null, a list, an empty string or
    no key at all is no role (`app/web_hosts.py`: `_text`), and this is the only place that decides
    what the absence shows as, so a KPI and a filter can never be counting different devices."""
    value = device.get("role")
    return value if isinstance(value, str) and value else UNKNOWN


def role_or_guess(device: dict) -> str:
    """What one table cell shows where `role` would say `unknown` and the ping's TTL hinted a
    family: the hint, labelled a guess. Only the cell — every count, filter and rule keeps reading
    `role`, so a hinted device stays the unknown it is."""
    shown = role(device)
    if shown != UNKNOWN:
        return shown
    return TTL_GUESS_LABELS.get(device.get("os_family_guess")) or UNKNOWN


def _open_port_numbers(device: dict) -> set[int]:
    """The usable port numbers a device answered on. An inventory holds a list of port records;
    a record that is not a mapping, or a port that is not a whole number, is no open port."""
    ports = device.get("ports")
    if not isinstance(ports, list):
        return set()
    return {p["port"] for p in ports if isinstance(p, dict) and type(p.get("port")) is int}


def _randomised_mac(device: dict) -> bool:
    """True when the device's card address is a private (locally administered) one, or the OUI
    reader already recorded it as one. The bit is the second hex digit's 0x2 (IEEE 802): exactly
    the rule `scanengine.oui.vendor` and `likely_roles._private` use."""
    if device.get("vendor") == PRIVATE_MAC_VENDOR:
        return True
    macs = device.get("macs")
    for mac in macs if isinstance(macs, list) else []:
        if not isinstance(mac, str):
            continue
        hexed = mac.replace(":", "").replace("-", "").lower()
        if len(hexed) == 12 and all(c in "0123456789abcdef" for c in hexed) and int(hexed[1], 16) & 2:
            return True
    return False


def unknown_reason(device: dict) -> str | None:
    """NEXT 496: why this device's role is `unknown`, or None when a rule named it.

    One reason per device, first match wins, in the order the brief names:
      1. no open ports             — no usable port record at all (whatever the cause);
      2. randomised MAC (privacy)  — a locally administered MAC, or the OUI reader's private-MAC word;
      3. fragile: not probed       — the fragile flag: only discovery and port listing;
      4. services seen, no matching rule — it answered, and no role rule's conditions held.
    A device with a real role has no reason. Deterministic and read-only; every surface calls this
    one function, so the report, the console and the feed can never give two answers."""
    if role(device) != UNKNOWN:
        return None
    if not _open_port_numbers(device):
        return NO_OPEN_PORTS
    if _randomised_mac(device):
        return RANDOM_MAC
    if device.get("fragile") is True:
        return FRAGILE_NOT_PROBED
    return SERVICES_NO_RULE


def unknown_reason_counts(devices) -> list[tuple[str, int]]:
    """[(reason, count)] for the unknown devices, in UNKNOWN_REASONS order, zero counts left out.
    The summary's per-reason counts, in place of one bare unknown total."""
    counts = {reason: 0 for reason in UNKNOWN_REASONS}
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        reason = unknown_reason(device)
        if reason is not None:
            counts[reason] += 1
    return [(reason, counts[reason]) for reason in UNKNOWN_REASONS if counts[reason]]


def unknown_reason_tally(devices) -> dict[str, int]:
    """Every reason's count, zero included, in a fixed key order — for the feed and KPI payloads."""
    out = {reason: 0 for reason in UNKNOWN_REASONS}
    for reason, n in unknown_reason_counts(devices):
        out[reason] = n
    return out


def likely_role(device: dict) -> dict | None:
    """NEXT 270 (review dd80035e M1, pen 30 Nov): the console's own reader of the likely role (scanengine/likely_roles.py), for a
    device no role rule named: {rule, label, why, source} as text, or None (a real role, no guess, or a torn one with no label).
    `role_or_guess` above (the old hosts page and the analyst) never shows it. NEXT 168 R2 (Swayam LIKELY-IN-REPORT-30N): the
    report shows its label (short) and why, never the rule or source, behind report.SHOW_LIKELY_ON_MAIN; counts read `role`."""
    likely = device.get("role_likely")
    if role(device) != UNKNOWN or not isinstance(likely, dict) or not isinstance(likely.get("label"), str) or not likely["label"]:
        return None
    return {k: likely[k] if isinstance(likely.get(k), str) else "" for k in ("rule", "label", "why", "source")}
