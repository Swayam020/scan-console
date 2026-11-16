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


def role(device: dict) -> str:
    """The role the rules assigned; a run that assigned none, or an inventory that predates roles,
    says `unknown` — which is a role of its own, and filterable as one.

    The reading of the field is the one the console already used: a null, a list, an empty string or
    no key at all is no role (`app/web_hosts.py`: `_text`), and this is the only place that decides
    what the absence shows as, so a KPI and a filter can never be counting different devices."""
    value = device.get("role")
    return value if isinstance(value, str) and value else UNKNOWN
