"""NEXT 353 step 1: TLS certificate findings from data the scan already holds: the `tls` object httpx -tls-grab wrote on each https
web service (parsers._tls_object keeps six strings and two flags; inventory puts it on the device's `http` row). No probe, no argv.

Pen rulings: one finding per kind per (device + URL). `expired` = a low finding (it joins the plan; its rule has no "kev", so it
is never a Fix first item). `expiring in < 30 days`, `self-signed`, `name mismatch` are info and annex only: NOT findings, so
never in the plan, never in a count, never in the client feed; they go to findings.json `cert_notes` for the annex. Dates are
compared with the run's START (run.json), never the wall clock; a date that cannot be read is "not checked" (never fine, never
expired). Words hedge: the certificate the scanner was shown. A fragile device is skipped (it gets no web probe, so no row)."""
from __future__ import annotations

import math
from datetime import datetime, timezone
from urllib.parse import urlsplit

from scanengine.coverage import run_epoch
from scanengine.textscrub import scrub

RULE_EXPIRED = "tls-cert-expired"
SOON_DAYS = 30
NOTES_ROWS_MAX = 500
NAME_MAX = 100
NOT_DONE_KEY = "Certificate key size: not checked."
NOT_DONE_NONWEB = "Certificates on non-web TLS ports (e.g. RDP, mail, databases): not checked."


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
    return scrub(raw)[:NAME_MAX].strip()


def _dev_name(d: dict) -> str:
    n = d.get("names") if isinstance(d.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    return next((x for x in (n.get("netbios"), n.get("rdp"), *tls) if isinstance(x, str) and x), "")


def _where(url) -> str:
    """host:port of a service URL, nothing else (no scheme, credentials, path or query), scrubbed and bounded; "" for
    a URL that cannot be split (NEXT 390: a hand-edited "https://[..." costs its address, never the analyse or report)
    or anything but a string."""
    try:
        return _name(urlsplit(url).netloc.rpartition("@")[2]) if isinstance(url, str) else ""
    except ValueError:
        return ""


def _expired_finding(dev: dict, url: str) -> dict:
    # title and action stay generic: the plan merges every finding of a rule into one item and reads the first one's words;
    # the service is carried in `where` (printed per finding in the report's findings section and in annex C)
    where = _where(url)
    return {"rule": RULE_EXPIRED, "severity": "low",
            "title": "A web service showed a certificate past its end date",
            "action": ("The certificate the scanner was shown by this web service had passed its end date when the scan started. "
                       "Renew or replace it, then scan again to confirm."),
            # NEXT 390 (353 r2 n3): no host means no url (never a bare "https://"); the finding and its device stand
            **({"url": "https://" + where} if where else {}), "where": where,
            "devices": [{"id": dev["id"], "name": _dev_name(dev)}]}


def apply(findings, devices, started) -> tuple:
    """(findings plus one `tls-cert-expired` per (device, URL) whose certificate had ended by `started`; the annex block
    {read, https, dates_unread, rows, past_end, past_end_total} or None when `findings` is not a list). A row and a
    past-end entry name the service by `where` (host:port) only, never the URL (NEXT 390, 353 r2 n1); past_end is cut
    at NOTES_ROWS_MAX and past_end_total says how many there were (n2). `expired` is a finding and is never a notes row;
    the rows hold only the info kinds (expiring, self-signed, name mismatch) and no certificate text: annex_block words them."""
    if not isinstance(findings, list):
        return findings, None
    start = run_epoch(started)
    out, rows, past = [], [], []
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
            kinds, days = [], None
            end = _epoch(t.get("not_after"))
            if start is None or end is None:
                unread += 1
            elif end < start:
                out.append(_expired_finding(d, url))
                past.append({"device": d["id"], "where": _where(url)})
            elif end - start < SOON_DAYS * 86400:
                days = 0 if end - start < 86400 else math.ceil((end - start) / 86400)
                kinds.append("expiring")
            if t.get("self_signed") is True:
                kinds.append("self-signed")
            if t.get("mismatched") is True:
                kinds.append("name mismatch")
            if kinds and len(rows) < NOTES_ROWS_MAX:
                rows.append({"device": d["id"], "name": _dev_name(d), "where": _where(url), "kinds": kinds,
                             "end": end if "expiring" in kinds else None, "days": days})
    return list(findings) + out, {"https": https, "read": read, "dates_unread": unread, "rows": rows,
                                  "past_end": past[:NOTES_ROWS_MAX], "past_end_total": len(past)}


def _int(v) -> int:
    return v if type(v) is int and v >= 0 else 0


def _utc_day(epoch: int) -> str:
    return _day(epoch) + " UTC"


def _words(kind: str, end, days, day) -> str | None:
    if kind == "expiring":
        if days == 0:
            return "the certificate the scanner was shown expires within a day of the scan start" + (f" ({day(end)})" if end is not None else "")
        if isinstance(days, int) and end is not None:
            return f"the certificate the scanner was shown ends on {day(end)}, in {days} day{'' if days == 1 else 's'} from the scan start"
        return "the certificate the scanner was shown ends within 30 days of the scan start"
    if kind == "self-signed":
        return "the certificate the scanner was shown is self-signed"
    if kind == "name mismatch":      # no certificate name is printed: the same words for every device
        return "the certificate names a different host, not the address the scan used"
    return None


def annex_block(notes, day=None) -> dict:
    """NEXT 353: what annex C prints about certificates, from findings.json `cert_notes` (None on an older run). {rows: the
    info notes (device, name, where: host:port, kinds, text: scrubbed, bounded; the template escapes them), not_checked: the
    lines for what we do not read, https: the https services seen, past_end, past_end_more: how many past-end services the
    cut list leaves out}. An older findings.json (NEXT 390: a row with the raw `url`, no `where`; no past_end_total) is read
    the same way: its url is cut to host:port here. `day(epoch)` words a date (the site's zone in the report; UTC by default).
    Never a finding or a count; no row means no table, and the standing lines always print. `expired` is a finding, so a row
    never carries it (an older findings.json that did is cleaned here)."""
    day = day or _utc_day
    n = notes if isinstance(notes, dict) else {}
    rows = []
    for r in n.get("rows") if isinstance(n.get("rows"), list) else []:
        if not isinstance(r, dict) or len(rows) >= NOTES_ROWS_MAX:
            continue
        kinds = [k for k in r.get("kinds", []) if k in ("expiring", "self-signed", "name mismatch")] if isinstance(r.get("kinds"), list) else []
        end = r.get("end") if type(r.get("end")) is int else None
        days = r.get("days") if type(r.get("days")) is int and r.get("days") >= 0 else None
        text = [t for t in (_words(k, end, days, day) for k in kinds) if t]
        if kinds:
            where = _name(r["where"]) if isinstance(r.get("where"), str) else _where(r.get("url"))
            rows.append({"device": _name(r.get("device")), "name": _name(r.get("name")), "where": where,
                         "kinds": kinds, "text": text})
    lines = [NOT_DONE_KEY, NOT_DONE_NONWEB]
    if _int(n.get("https")) - _int(n.get("read")) > 0:
        lines.append(not_done_nodata(_int(n["https"]) - _int(n["read"])))
    if _int(n.get("dates_unread")):
        lines.append(not_done_dates(_int(n["dates_unread"])))
    past = [{"device": _name(p.get("device")), "where": _name(p.get("where"))} for p in n.get("past_end", [])[:NOTES_ROWS_MAX]
            if isinstance(p, dict)] if isinstance(n.get("past_end"), list) else []
    total = n.get("past_end_total")
    more = total - len(past) if type(total) is int and total > len(past) else 0
    return {"rows": rows, "not_checked": lines, "https": _int(n.get("https")), "past_end": past, "past_end_more": more}
