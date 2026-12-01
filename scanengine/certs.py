"""NEXT 353 step 1: TLS certificate findings from data the scan already holds: the `tls` object httpx -tls-grab wrote on each https
web service (parsers._tls_object keeps six strings and two flags; inventory puts it on the device's `http` row). No probe, no argv.

Pen rulings: one finding per kind per (device + URL). `expired` = a low finding (it joins the plan; its rule has no "kev", so it
is never a Fix first item). `expiring in < 30 days`, `self-signed`, `name mismatch` are info and annex only: NOT findings, so
never in the plan, never in a count, never in the client feed; they go to findings.json `cert_notes` for the annex. Dates are
compared with the run's START (run.json), never the wall clock; a date that cannot be read is "not checked" (never fine, never
expired). Words hedge: the certificate the scanner was shown. A fragile device is skipped (it gets no web probe, so no row)."""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone

from scanengine.coverage import run_epoch

RULE_EXPIRED = "tls-cert-expired"
SOON_DAYS = 30
NOTES_ROWS_MAX = 500
NAME_MAX = 100
NOT_DONE_KEY = "Certificate key size: not checked."
NOT_DONE_NONWEB = "Certificates on non-web TLS ports (e.g. RDP, mail, databases): not checked."
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _plural(n: int) -> str:
    return f"{n} web service" + ("" if n == 1 else "s")


def not_done_nodata(n: int) -> str:
    return f"Certificates on {_plural(n)}: not checked, the web check returned no certificate data for {'it' if n == 1 else 'them'}."


def not_done_dates(n: int) -> str:
    return (f"Certificate dates on {_plural(n)}: not checked, a date could not be read or the scan's start time was not recorded.")


def _epoch(value) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    try:
        return int((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
    except (OverflowError, OSError, ValueError):
        return None


def _day(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")


def _name(raw) -> str:
    return _CONTROL.sub(" ", raw)[:NAME_MAX].strip() if isinstance(raw, str) else ""


def _dev_name(d: dict) -> str:
    n = d.get("names") if isinstance(d.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    return next((x for x in (n.get("netbios"), n.get("rdp"), *tls) if isinstance(x, str) and x), "")


def _expired_finding(dev: dict, url: str) -> dict:
    return {"rule": RULE_EXPIRED, "severity": "low",
            "title": "A web service showed a certificate past its end date",
            "action": ("The certificate the scanner was shown by this web service had passed its end date when the scan started. "
                       "Renew or replace it, then scan again to confirm."),
            "url": url, "devices": [{"id": dev["id"], "name": _dev_name(dev)}]}


def apply(findings, devices, started) -> tuple:
    """(findings plus one `tls-cert-expired` per (device, URL) whose certificate had ended by `started`; the annex block
    {read, https, dates_unread, rows} or None when `findings` is not a list; the warnings to add)."""
    if not isinstance(findings, list):
        return findings, None, []
    start = run_epoch(started)
    out, rows = [], []
    https = read = unread = 0
    seen = set()
    for d in devices if isinstance(devices, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str) or d.get("fragile") is True:
            continue
        for h in d.get("http") if isinstance(d.get("http"), list) else []:
            url = h.get("url") if isinstance(h, dict) else None
            if not isinstance(url, str) or not url.lower().startswith("https://") or (d["id"], url) in seen:
                continue
            seen.add((d["id"], url))
            https += 1
            t = h.get("tls")
            if not isinstance(t, dict) or not t:
                continue
            read += 1
            kinds, text = [], []
            end = _epoch(t.get("not_after"))
            if start is None or end is None:
                unread += 1
            elif end < start:
                out.append(_expired_finding(d, url))
                kinds.append("expired")
                text.append(f"the certificate the scanner was shown ended on {_day(end)}, before this scan started")
            elif end - start < SOON_DAYS * 86400:
                days = math.ceil((end - start) / 86400)
                kinds.append("expiring")
                text.append(f"the certificate the scanner was shown ends on {_day(end)}, in {days} day{'' if days == 1 else 's'} from the scan start")
            if t.get("self_signed") is True:
                kinds.append("self-signed")
                text.append("the certificate the scanner was shown is self-signed")
            if t.get("mismatched") is True:
                cn = _name(t.get("subject_cn"))
                kinds.append("name mismatch")
                text.append(f"the certificate names {cn}, not the address the scan used" if cn else
                            "the certificate names a different host, not the address the scan used")
            if kinds and len(rows) < NOTES_ROWS_MAX:
                rows.append({"device": d["id"], "name": _dev_name(d), "url": url, "kinds": kinds, "text": text,
                             "not_after": _day(end) if end is not None else None})
    warns = [NOT_DONE_KEY, NOT_DONE_NONWEB]
    if https - read:
        warns.append(not_done_nodata(https - read))
    if unread:
        warns.append(not_done_dates(unread))
    return list(findings) + out, {"https": https, "read": read, "dates_unread": unread, "rows": rows}, warns


TEXT_MAX = 400


def _int(v) -> int:
    return v if type(v) is int and v >= 0 else 0


def annex_block(notes) -> dict:
    """NEXT 353: what annex C prints about certificates, from findings.json `cert_notes` (None on an older run). {rows: the
    info notes (device, name, url, kinds, text: bounded, control characters out; the template escapes them), not_checked: the
    lines for what we do not read}. Never a finding or a count; no row means no table, and the standing lines always print."""
    n = notes if isinstance(notes, dict) else {}
    rows = []
    for r in n.get("rows") if isinstance(n.get("rows"), list) else []:
        if not isinstance(r, dict) or len(rows) >= NOTES_ROWS_MAX:
            continue
        text = [_CONTROL.sub(" ", t)[:TEXT_MAX] for t in r.get("text", []) if isinstance(t, str)] if isinstance(r.get("text"), list) else []
        kinds = [k for k in r.get("kinds", []) if isinstance(k, str)] if isinstance(r.get("kinds"), list) else []
        if kinds:
            rows.append({"device": _name(r.get("device")), "name": _name(r.get("name")), "url": _name(r.get("url")),
                         "kinds": [_name(k) for k in kinds], "text": text})
    lines = [NOT_DONE_KEY, NOT_DONE_NONWEB]
    if _int(n.get("https")) - _int(n.get("read")) > 0:
        lines.append(not_done_nodata(_int(n["https"]) - _int(n["read"])))
    if _int(n.get("dates_unread")):
        lines.append(not_done_dates(_int(n["dates_unread"])))
    return {"rows": rows, "not_checked": lines}
