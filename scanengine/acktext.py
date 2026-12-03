"""The one sentence that says what authorised a free run (D-24a, ONECLICK Task 5), read from the
`authorisation` record run.json holds (scanengine.authority): the report's cover and the console's
Settings page print it, so the two cannot word it differently."""
from datetime import datetime


def sentence(record: dict | None) -> str | None:
    """None for a run with no acknowledgement (an engagement run, an import, a run.json older than
    schema 1.3). A record with no gateway MAC adds that the network was recognised by its range."""
    if not isinstance(record, dict):
        return None
    at = str(record.get("at") or "")
    try:
        when = datetime.fromisoformat(at).date().isoformat()
    except ValueError:
        when = at or "an unrecorded date"
    text = (f"Authorised by a one-time acknowledgement on {when} by {record.get('by_user') or 'an unrecorded user'} "
            f"on {record.get('on_host') or 'an unrecorded host'} (free/internal use).")
    if record.get("gateway_mac") is None:
        reason = record.get("no_gateway_reason")
        text += (" The network was recognised by its address range only"
                 + (f" ({reason})." if reason else "."))
    return text
