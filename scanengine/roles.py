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
# r1 (product review 0e9f7403 minor 4): the locally administered bit is also how a virtual NIC is
# addressed (QEMU/KVM 52:54:00, Docker 02:42, VirtualBox 0a:00:27), so it is not proof of a privacy
# address. One word for a random-looking local MAC, one for a known virtual one.
RANDOM_MAC = "locally assigned MAC (privacy or virtual)"
VIRTUAL_MAC = "locally assigned MAC (virtual)"
FRAGILE_NOT_PROBED = "fragile: not probed"
SERVICES_NO_RULE = "services seen, no matching rule"
UNKNOWN_REASONS = (NO_OPEN_PORTS, RANDOM_MAC, VIRTUAL_MAC, FRAGILE_NOT_PROBED, SERVICES_NO_RULE)
PRIVATE_MAC_VENDOR = "Private MAC (randomized)"     # scanengine.oui.PRIVATE (kept as a literal: no import cycle)
# The virtual prefixes config/likely-roles.yml excludes from its private-MAC guess (pen 30 Nov).
VIRTUAL_MAC_PREFIXES = ("525400", "0242", "0a0027")
# The area_words words that prove this run's own ports stage listed the devices' ports. A
# "recorded by an import" word is NOT one: an imported file proves only what it lists, and another
# device's ports prove nothing about this device (pen ruling on fix r1). NEXT 496 r2 (safety review
# minor 1): this predicate IS area_words' own answer, so the report, the unknowns page and the
# console cannot disagree about a partial ports stage or a live run.
from scanengine.area_words import CHECKED, PARTLY, coverage_words  # noqa: E402 (below the constants)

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
    a record that is not a mapping, or a port that is not a whole number, is no open port.

    A JSON number written as 22.0 is read as the whole number it is: the engine writes ints, but
    a hand-edited/imported file may hold a float, and the console's feed.js mirror cannot tell the
    two apart (JSON.parse gives 22 for both). A bool is not a number here, and neither is 22.5."""
    ports = device.get("ports")
    if not isinstance(ports, list):
        return set()
    return {p["port"] for p in ports if isinstance(p, dict)
            and (type(p.get("port")) is int
                 or type(p.get("port")) is float and p["port"].is_integer())}


def _mac_hexes(device: dict) -> list[str]:
    """The device's card addresses as bare lower-case hex, when the shape is one. The same three
    spellings the console's feed.js mirror accepts: colon, dash and dotted (0011.2233.4455)."""
    macs = device.get("macs")
    return [h for h in (str(m).replace(":", "").replace("-", "").replace(".", "").lower()
                        for m in (macs if isinstance(macs, list) else []) if isinstance(m, str))
            if len(h) == 12 and all(c in "0123456789abcdef" for c in h)]


def _randomised_mac(device: dict) -> bool:
    """True when the device's card address is a private (locally administered) one, or the OUI
    reader already recorded it as one. The bit is the second hex digit's 0x2 (IEEE 802): exactly
    the rule `scanengine.oui.vendor` and `likely_roles._private` use."""
    if device.get("vendor") == PRIVATE_MAC_VENDOR:
        return True
    return any(int(h[1], 16) & 2 for h in _mac_hexes(device))


def _virtual_mac(device: dict) -> bool:
    """A locally administered MAC a known virtual NIC prefix names (QEMU/KVM, Docker,
    VirtualBox): the bit says "locally assigned", these prefixes say "virtual"."""
    return any(h.startswith(VIRTUAL_MAC_PREFIXES) for h in _mac_hexes(device)
               if int(h[1], 16) & 2)


def _stage_dicts(stages) -> dict:
    """run.json's stages as plain `{name: {"state", "reason"}}` for `area_words`. RunState holds
    StageState objects; a caller may pass the dict shape (feedview's status, a run.json read, a
    test). Anything else is no stages at all."""
    if not isinstance(stages, dict):
        return {}
    out = {}
    for name, entry in stages.items():
        if isinstance(entry, dict):
            out[name] = entry
        else:
            state = getattr(entry, "state", None)
            if state is not None:
                out[name] = {"state": state, "reason": getattr(entry, "reason", None)}
    return out


def ports_were_checked(run_state, stages) -> bool:
    """Did this run's own ports stage list the devices' ports? The one predicate for the report,
    the unknowns page and the console (NEXT 496 r1 must-fix 1; r2 minor 1).

    It is `area_words.coverage_words(run_state, stages)["ports"]` — the very rule that draws the
    console's "Open ports" word — so a partial ports stage counts the same on both surfaces, and
    so does a live run whose ports stage is done. Fail closed: a failed, stopped, interrupted,
    skipped or absent ports stage — and an imported run, whose file records what a harness found
    rather than a scan of this device — proves nothing about an empty port list. A run state the
    coverage table does not know (failed, unreadable) makes every area "not checked".

    `stages` is run.json's mapping in either shape (RunState StageState objects or plain dicts)."""
    if not isinstance(run_state, str):
        return False
    return coverage_words(run_state, _stage_dicts(stages))["ports"]["word"] in (CHECKED, PARTLY)


def unknown_reason(device: dict, ports_checked: bool = False) -> str | None:
    """NEXT 496: why this device's role is `unknown`, or None when a rule named it (or nothing
    proves the first answer).

    One reason per device, first match wins, in the order the brief names:
      1. no open ports             — the ports stage finished (or partly finished) this run, the
                                     device is not fragile (fragile gets port listing only, r1) and
                                     no usable port record came back;
      2. locally assigned MAC (privacy or virtual) / (virtual) — a locally administered MAC, or
                                     the OUI reader's private-MAC word; a known virtual NIC prefix
                                     (QEMU/KVM, Docker, VirtualBox) says "virtual" instead;
      3. fragile: not probed       — the fragile flag: only discovery and port listing;
      4. services seen, no matching rule — it answered, and no role rule's conditions held.
    `ports_checked` is `ports_were_checked(...)`: the default is fail closed, so a caller with no
    run state can never claim "no open ports" (r1 must-fix 1). A device with a real role has no
    reason. Deterministic and read-only; every surface calls this one function, so the report, the
    console and the feed can never give two answers."""
    if role(device) != UNKNOWN:
        return None
    ports = _open_port_numbers(device)
    if not ports:
        if ports_checked and device.get("fragile") is not True:
            return NO_OPEN_PORTS
        # no proof that this device's ports were listed (failed/stopped/skipped/interrupted stage,
        # an import, or the fragile flag): no reason rather than a false one; the caller may still
        # know the MAC, which says nothing about ports
        if not _randomised_mac(device):
            return FRAGILE_NOT_PROBED if device.get("fragile") is True else None
    if _randomised_mac(device):
        return VIRTUAL_MAC if _virtual_mac(device) else RANDOM_MAC
    if device.get("fragile") is True:
        return FRAGILE_NOT_PROBED
    return SERVICES_NO_RULE


def unknown_reason_counts(devices, ports_checked: bool = False) -> list[tuple[str, int]]:
    """[(reason, count)] for the unknown devices, in UNKNOWN_REASONS order, zero counts left out.
    The summary's per-reason counts, in place of one bare unknown total. `ports_checked` is the
    run's `ports_were_checked` (same for every device: one ports stage per run)."""
    counts = {reason: 0 for reason in UNKNOWN_REASONS}
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        reason = unknown_reason(device, ports_checked)
        if reason is not None:
            counts[reason] += 1
    return [(reason, counts[reason]) for reason in UNKNOWN_REASONS if counts[reason]]


def likely_role(device: dict) -> dict | None:
    """NEXT 270 (review dd80035e M1, pen 30 Nov): the console's own reader of the likely role (scanengine/likely_roles.py), for a
    device no role rule named: {rule, label, why, source} as text, or None (a real role, no guess, or a torn one with no label).
    `role_or_guess` above (the old hosts page and the analyst) never shows it. NEXT 168 R2 (Swayam LIKELY-IN-REPORT-30N): the
    report shows its label (short) and why, never the rule or source, behind report.SHOW_LIKELY_ON_MAIN; counts read `role`."""
    likely = device.get("role_likely")
    if role(device) != UNKNOWN or not isinstance(likely, dict) or not isinstance(likely.get("label"), str) or not likely["label"]:
        return None
    return {k: likely[k] if isinstance(likely.get(k), str) else "" for k in ("rule", "label", "why", "source")}
