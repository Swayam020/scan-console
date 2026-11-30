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


def likely_role(device: dict) -> dict | None:
    """NEXT 270 (review dd80035e M1, pen 30 Nov): the console's own reader of the likely role (scanengine/likely_roles.py), for a
    device no role rule named: {rule, label, why, source} as text, or None (a real role, no guess, or a torn one with no label).
    `role_or_guess` above (the old hosts page and the analyst) never shows it. NEXT 168 R2 (Swayam LIKELY-IN-REPORT-30N): the
    report shows its label (short) and why, never the rule or source, behind report.SHOW_LIKELY_ON_MAIN; counts read `role`."""
    likely = device.get("role_likely")
    if role(device) != UNKNOWN or not isinstance(likely, dict) or not isinstance(likely.get("label"), str) or not likely["label"]:
        return None
    return {k: likely[k] if isinstance(likely.get(k), str) else "" for k in ("rule", "label", "why", "source")}
