"""NEXT 353: TLS certificate findings from data the scan already holds: step 1, the `tls` object httpx -tls-grab wrote on each
https web service (parsers._tls_object keeps six strings and two flags; inventory puts it on the device's `http` row); step 2
(pen 353-DESIGN-3D, option A), the ssl-cert table nmap's -sV default scripts write on every TLS port it sees (parsers._cert:
dates, key type and bits, self-signed; inventory `certs`, never for a fragile address). No probe, no argv change, 0 s.
SPEC 353-S2: where neither read a whole certificate, the tls stage's testssl --server-defaults read (tls.json "certs", same
shape) is appended after nmap's rows and fills only what they left empty (_cert_rows / _merged).

Pen rulings: one finding per kind per (device + URL). `expired` = a low finding (it joins the plan; its rule has no "kev", so it
is never a Fix first item). `expiring in < 30 days`, `self-signed`, `name mismatch` are info and annex only: NOT findings, so
never in the plan, never in a count, never in the client feed; they go to findings.json `cert_notes` for the annex. Dates are
compared with the run's START (run.json), never the wall clock; a date that cannot be read is "not checked" (never fine, never
expired). Words hedge: the certificate the scanner was shown. A fragile device is skipped (it gets no web probe, so no row)."""
from __future__ import annotations

import math
from datetime import datetime, timezone
from urllib.parse import urlsplit

from scanengine import devname
from scanengine.coverage import run_epoch
from scanengine.textscrub import scrub

RULE_EXPIRED = "tls-cert-expired"
RULE_WEAK_KEY = "tls-cert-weak-key"
RSA_MIN_BITS = 2048
EC_MIN_BITS = 224
KEY_TYPES_SIZED = frozenset({"rsa", "ec"})          # weak below a size: read only with an int size
KEY_TYPES_FIXED = frozenset({"dsa", "ed25519", "ed448"})   # dsa: weak at any size; ed25519/ed448: never weak; dh, unknown: not checked
SOON_DAYS = 30
NOTES_ROWS_MAX = 500
NAME_MAX = 100
NOT_DONE_KEY = "Certificate key size: not checked."
NOT_DONE_NONWEB = "Certificates on non-web TLS ports (e.g. RDP, mail, databases): not checked."   # an older findings.json only
NOT_DONE_FRAGILE = "Certificates on fragile devices: not checked; fragile devices get no TLS probe."
# NEXT 343 T10: a run that read sensitive devices lightly (run.json `fragile`) has certificates from those reads, so the line says
# where they were and were not read instead of "no TLS probe"
NOT_DONE_FRAGILE_TIER = ("Certificates on fragile devices: read only where a light read of a sensitive device reached a TLS service "
                         "(one handshake, nothing sent after it); every other fragile device or service: not checked.")


def _plural(n: int, kind: str = "web") -> str:
    return f"{n} {kind} service" + ("" if n == 1 else "s")


def _them(n: int) -> str:
    return "it" if n == 1 else "them"


def not_done_nocert(n: int) -> str:
    return f"Certificates on {_plural(n, 'TLS')}: not checked, the scan returned no certificate data for {_them(n)}."


def not_done_nokey(n: int) -> str:
    return f"Certificate key size on {_plural(n, 'TLS')}: not checked, the scan returned no key size for {_them(n)}."


def not_done_nodata(n: int) -> str:
    return f"Certificates on {_plural(n)}: not checked, the web check returned no certificate data for {'it' if n == 1 else 'them'}."


def not_done_dates(n: int, kind: str = "web") -> str:
    return (f"Certificate dates on {_plural(n, kind)}: not checked, a date could not be read or the scan's start time was not recorded.")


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
    return devname.best_name(d)


def _where(url) -> str:
    """host:port of a service URL, nothing else (no scheme, credentials, path or query), scrubbed and bounded; "" for
    a URL that cannot be split (NEXT 390: a hand-edited "https://[..." costs its address, never the analyse or report)
    or anything but a string."""
    try:
        return _name(urlsplit(url).netloc.rpartition("@")[2]) if isinstance(url, str) else ""
    except ValueError:
        return ""


def _date_verdict(t: dict, start: int | None) -> tuple[str | None, int | None, int | None]:
    """("unread" | "expired" | "expiring" | None, end epoch, days) for one certificate's not_after, against the run START only."""
    end = _epoch(t.get("not_after"))
    if start is None or end is None:
        return "unread", end, None
    if end < start:
        return "expired", end, None
    if end - start < SOON_DAYS * 86400:
        return "expiring", end, 0 if end - start < 86400 else math.ceil((end - start) / 86400)
    return None, end, None


def _expired_finding(dev: dict, where: str, url: bool = False) -> dict:
    # title and action stay generic (NEXT 353 step 2: web and non-web services alike): the plan merges every finding of a rule
    # into one item and reads the first one's words; the service is carried in `where` (the report's findings section and annex C)
    return {"rule": RULE_EXPIRED, "severity": "low",
            "title": "A service showed a certificate past its end date",
            "action": ("The certificate the scanner was shown by this service had passed its end date when the scan started. "
                       "Renew or replace it, then scan again to confirm."),
            # NEXT 390 (353 r2 n3): no host means no url (never a bare "https://"); the finding and its device stand.
            # An nmap row (a non-web port) never has a url.
            **({"url": "https://" + where} if url and where else {}), "where": where,
            "devices": [{"id": dev["id"], "name": _dev_name(dev)}]}


def key_note(key_type: str, bits: int | None) -> str | None:
    """The weak-key words for an allow-listed type and an int (pen 353-DESIGN-3D: rsa/dsa < 2048, ec < 224, any dsa); None
    when the key is not weak or its size was not read."""
    if key_type == "dsa":
        return ("DSA key" + (f" of {bits} bits" if bits is not None else "")
                + "; DSA is retired for TLS certificates at any length")
    if key_type == "rsa" and bits is not None and bits < RSA_MIN_BITS:
        return f"RSA key of {bits} bits; {RSA_MIN_BITS} bits is the current minimum"
    if key_type == "ec" and bits is not None and bits < EC_MIN_BITS:
        return f"elliptic-curve key of {bits} bits; {EC_MIN_BITS} bits is the current minimum"
    return None


def _weak_finding(dev: dict, where: str, note: str) -> dict:
    return {"rule": RULE_WEAK_KEY, "severity": "low",
            "title": "A service showed a certificate with a weak key",
            "action": ("The certificate the scanner was shown by this service has a key weaker than current guidance (2048 bits "
                       "for RSA, 224 bits for elliptic curves; DSA is retired). Replace it with a stronger key, then scan again "
                       "to confirm."),
            "where": where, "key_note": note,
            "devices": [{"id": dev["id"], "name": _dev_name(dev)}]}


def _url_port(url: str) -> int | None:
    try:
        return urlsplit(url).port or 443
    except ValueError:
        return None


def _key_read(c: dict) -> tuple[str, int | None] | None:
    """(type, bits) when the key was judged: rsa/ec with an int size, or a type whose size does not matter (dsa: weak at any
    size; ed25519/ed448: never weak); None otherwise ("not checked"), a key type that is not a string included (a list or
    dict would make the set tests raise, 353-S2 r1 SFH 5)."""
    ktype, bits = c.get("key_type"), c.get("key_bits")
    ktype = ktype if isinstance(ktype, str) else None
    bits = bits if type(bits) is int and 0 < bits <= 65536 else None
    if ktype in KEY_TYPES_FIXED or (ktype in KEY_TYPES_SIZED and bits is not None):
        return ktype, bits
    return None


def cert_read(c) -> bool:
    """SPEC 353-S2 (R2-4): certs holds this certificate whole: a readable end date and a key it can judge (_key_read). The
    tls stage's gap test, so "gap" means exactly "certs would print not checked"."""
    return isinstance(c, dict) and _epoch(c.get("not_after")) is not None and _key_read(c) is not None


def _merged(held: dict, later: dict) -> dict:
    """SPEC 353-S2 (R2-2, R2-3): a later row of the same (address, port) fills only what the held one left empty. A date
    certs cannot read (_epoch None: missing, empty, impossible, not a string) takes the later row's when that one reads
    (r1 SFH 6: the gap test's own notion, R2-4); the key (type and bits, one field: a type from one certificate and a size from
    another would be a false statement) when the held one cannot be judged and the later one can; self_signed only when the
    held one is not a bool (nmap's True/False counts as read). A new dict: the device's own row is never changed."""
    out = dict(held)
    for k in ("not_before", "not_after"):
        if _epoch(out.get(k)) is None and _epoch(later.get(k)) is not None:
            out[k] = later[k]
    if _key_read(out) is None and _key_read(later) is not None:
        out["key_type"], out["key_bits"] = later.get("key_type"), later.get("key_bits")
    if not isinstance(out.get("self_signed"), bool) and isinstance(later.get("self_signed"), bool):
        out["self_signed"] = later["self_signed"]
    return out


def _cert_rows(d: dict) -> dict[tuple[str, int], dict]:
    """The device's cert rows (inventory `certs`: nmap's ssl-cert rows, then the tls stage's testssl reads, SPEC 353-S2), one
    per (address, port), merged in list order field by field (_merged: the ONE merge site), only for an address of this
    device and a real port number: anything else is dropped, never printed."""
    ips = {ip for ip in d.get("ips") if isinstance(ip, str)} if isinstance(d.get("ips"), list) else set()
    out: dict[tuple[str, int], dict] = {}
    for r in d.get("certs") if isinstance(d.get("certs"), list) else []:
        if not isinstance(r, dict) or not isinstance(r.get("cert"), dict):
            continue
        ip, port = r.get("ip"), r.get("port")
        if ip in ips and type(port) is int and 0 < port < 65536:
            held = out.get((ip, port))
            out[(ip, port)] = dict(r["cert"]) if held is None else _merged(held, r["cert"])
    return dict(sorted(out.items()))


def _url_host(url: str) -> str:
    """The URL's host, lower case, for matching (never printed: `where` is the printed form)."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def apply(findings, devices, started) -> tuple:
    """(findings plus one `tls-cert-expired` per (device, URL) of an https service, and per (device, address:port) of any other
    TLS port nmap read, whose certificate had ended by `started`, plus one `tls-cert-weak-key` per (device, address:port);
    the annex block {read, https, dates_unread, rows, past_end, past_end_total, tls, nocert, nokey} or None when `findings`
    is not a list). A row and a past-end entry name the service by `where` (host:port) only, never the URL (NEXT 390, 353 r2
    n1); past_end is cut at NOTES_ROWS_MAX and past_end_total says how many there were (n2). `expired` is a finding and is
    never a notes row; the rows hold only the info kinds (expiring, self-signed, name mismatch) and no certificate text.
    NEXT 353 step 2: on a port httpx read a certificate for, httpx's dates and flags win (it may carry the name's cert);
    nmap's row adds only the key size there, so one port never gets two expired findings (r1: per address and port; a row
    for a name covers its port on every address). tls/nocert/nokey count the device's TLS services, per (host, port): an
    https row, an nmap cert row, or inventory's `tls_ports` (ssl tunnel, https/ssl* name), without a certificate / key size."""
    if not isinstance(findings, list):
        return findings, None
    start = run_epoch(started)
    out, rows, past = [], [], []
    https = read = unread = 0
    tls_total = nocert = nokey = 0
    seen = set()

    def note(d, where, kinds, end, days):
        if kinds and len(rows) < NOTES_ROWS_MAX:
            rows.append({"device": d["id"], "name": _dev_name(d), "where": where, "kinds": kinds,
                         "end": end if "expiring" in kinds else None, "days": days})

    for d in devices if isinstance(devices, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str) or d.get("fragile") is True:
            continue
        ips = {ip for ip in d.get("ips") if isinstance(ip, str)} if isinstance(d.get("ips"), list) else set()
        # r1 (SHOULD-2): keyed by (host, port). An https row's host is an address of this device or a name; a name row cannot
        # say which address answered, so its read covers that port on every address ("*")
        tls_keys, cert_keys, key_keys, httpx_keys = set(), set(), set(), set()
        for h in d.get("http") if isinstance(d.get("http"), list) else []:
            url = h.get("url") if isinstance(h, dict) else None
            if not isinstance(url, str) or not url.lower().startswith("https://") or (d["id"], url) in seen:
                continue
            seen.add((d["id"], url))
            https += 1
            where, port = _where(url), _url_port(url)
            host = _url_host(url)
            key = (host, port) if host and port is not None else None
            if key is not None:
                tls_keys.add(key)
            t = h.get("tls")
            if not isinstance(t, dict) or not t:
                continue
            read += 1
            if key is not None:
                cert_keys.add(key)
                httpx_keys.add(key if host in ips else ("*", port))
            kinds = []
            verdict, end, days = _date_verdict(t, start)
            if verdict == "unread":
                unread += 1
            elif verdict == "expired":
                out.append(_expired_finding(d, where, url=True))
                past.append({"device": d["id"], "where": where})
            elif verdict == "expiring":
                kinds.append("expiring")
            if t.get("self_signed") is True:
                kinds.append("self-signed")
            if t.get("mismatched") is True:
                kinds.append("name mismatch")
            note(d, where, kinds, end, days)
        for (ip, port), c in _cert_rows(d).items():
            where = f"{ip}:{port}"
            tls_keys.add((ip, port))
            cert_keys.add((ip, port))
            k = _key_read(c)
            if k is not None:
                key_keys.add((ip, port))
                words = key_note(*k)
                if words is not None:
                    out.append(_weak_finding(d, where, words))
            if (ip, port) in httpx_keys or ("*", port) in httpx_keys:
                continue                                    # httpx wins the dates and flags on this port
            kinds = []
            verdict, end, days = _date_verdict(c, start)
            if verdict == "unread":
                unread += 1
            elif verdict == "expired":
                out.append(_expired_finding(d, where))
                past.append({"device": d["id"], "where": where})
            elif verdict == "expiring":
                kinds.append("expiring")
            if c.get("self_signed") is True:
                kinds.append("self-signed")
            note(d, where, kinds, end, days)
        for t in d.get("tls_ports") if isinstance(d.get("tls_ports"), list) else []:
            ip, port = (t.get("ip"), t.get("port")) if isinstance(t, dict) else (None, None)
            if ip in ips and type(port) is int and 0 < port < 65536:
                tls_keys.add((ip, port))
        tls_total += len(tls_keys)
        nocert += len(tls_keys - cert_keys)
        nokey += len(tls_keys - key_keys)
    return list(findings) + out, {"https": https, "read": read, "dates_unread": unread, "rows": rows,
                                  "past_end": past[:NOTES_ROWS_MAX], "past_end_total": len(past),
                                  "tls": tls_total, "nocert": nocert, "nokey": nokey}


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
    if type(n.get("tls")) is int:          # NEXT 353 step 2: every TLS port is read, so the lines are counts
        lines = [line(_int(n.get(k))) for k, line in (("nocert", not_done_nocert), ("nokey", not_done_nokey)) if _int(n.get(k))]
        if _int(n.get("dates_unread")):
            lines.append(not_done_dates(_int(n["dates_unread"]), "TLS"))
        lines.append(NOT_DONE_FRAGILE_TIER if n.get("tier_read") is True else NOT_DONE_FRAGILE)
    else:                                   # an older findings.json (step 1: web services only) keeps its own words
        lines = [NOT_DONE_KEY, NOT_DONE_NONWEB]
        if _int(n.get("https")) - _int(n.get("read")) > 0:
            lines.append(not_done_nodata(_int(n["https"]) - _int(n["read"])))
        if _int(n.get("dates_unread")):
            lines.append(not_done_dates(_int(n["dates_unread"])))
    past = [{"device": _name(p.get("device")), "where": _name(p.get("where"))} for p in n.get("past_end", [])[:NOTES_ROWS_MAX]
            if isinstance(p, dict)] if isinstance(n.get("past_end"), list) else []
    total = n.get("past_end_total")
    more = total - len(past) if type(total) is int and total > len(past) else 0
    # r1 NIT: the heading names the source the file was built from: an older findings.json read web services only
    return {"rows": rows, "not_checked": lines, "https": _int(n.get("https")), "tls": _int(n.get("tls")), "past_end": past,
            "past_end_more": more, "source": "scan" if type(n.get("tls")) is int else "web check"}
