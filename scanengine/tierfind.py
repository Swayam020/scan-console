"""NEXT 343 T10 (FRAGILE-TIERS-1N, spec v6 T10): finding rules over the light reads of tiered devices, from run.json
`fragile.devices[]` (spec 5.3) and nothing else: no probe, 0 s. A run with no such record (every run before the `fragile` stage
is switched on, or a plan error) changes nothing: `apply` returns what it was given.

The record read here, per device: `ips`, `tier`, `reads[]`; each read `{ip, port, kind: ssh|tls|http, ok, banner (ssh), server
(http), cert: {not_after, key_type, key_bits} (tls)}`, the facts the guard's light reads already return (lightwire, lightjudge
`cert_facts`). Only a read with `ok` true, a port 1-65535 and an address the device itself holds counts; anything else is ignored.

Rules (one finding per rule, device and `ip:port`; every row's source is in SOURCES):
- tier-mgmt-interface-reachable (low): an infrastructure device answered a light read (SSH, TLS or web) from the scanner's
  network [J]: a management page or login is reachable from wherever the scanner sat. Says nothing about the internet.
- tier-old-embedded-server (medium): the Server header or SSH banner names a product that lightjudge.OLD_SOFTWARE's settled rows
  call 10 or more years old at the run's start. A product with no row is never reported.
- tls-cert-expired and tls-cert-weak-key (low): certs.py's own findings and thresholds (NEXT 353), reused, so one wording and one
  key rule. A certificate ending within 30 days is an annex note (cert_notes), never a finding (NEXT 353 ruling).
Dates are read against the run's start only; an unreadable date or no run start is "not checked" (counted in `dates_unread`).
Every word a device supplied is scrubbed and bounded. `cert_notes["tier_read"]` is set when tier data was read, so the annex
line "Certificates on fragile devices: not checked" is replaced by the true one."""
from __future__ import annotations

import copy
from datetime import datetime

from scanengine import certs, lightjudge, tiers
from scanengine.coverage import run_epoch
from scanengine.textscrub import scrub

LIGHT_READS_STEP = "light reads"        # the literal step name T8 must write in steps_run / steps_skipped
FRAGILE_SHAPE = """run.json `fragile` as T8 must write it (tierfind reads it, tierwords words it):
{"budget_minutes": int,                  # site fragile_budget_minutes
 "devices": [{"ips": [str], "tier": infrastructure|embedded|truly_fragile|leave_alone, "why": str,
              "steps_run": [str],         # step names actually run; the light-read step is the literal "light reads"
              "steps_skipped": [{"step": str, "reason": str}],   # e.g. {"step": "light reads", "reason": "run stopped"}
              "reads": [{"ip", "port", "kind": ssh|tls|http, "ok", "banner"|"server"|"cert"}]}]}
A device counts as only looked at lightly when "light reads" is in steps_run and no other step is; any other name is a deeper check."""
RULE_MGMT = "tier-mgmt-interface-reachable"
RULE_OLD_SERVER = "tier-old-embedded-server"
KINDS = ("ssh", "tls", "http")
PRODUCT_MAX = 40

SOURCES = {
    RULE_MGMT: ("CISA BOD 23-02 (2023), Mitigating the Risk from Internet-Exposed Management Interfaces (supports the "
                "principle only: it binds US federal agencies and is about internet exposure); NSA Network Infrastructure "
                "Security Guidance (2022), management plane: keep management on its own network (from memory, pen to verify)"),
    RULE_OLD_SERVER: ("the light-read judge's OLD_SOFTWARE table, the settled rows only (pen ruling 343-T4): each row carries "
                      "its own source note; a product with no row is never reported"),
    certs.RULE_EXPIRED: ("NEXT 353 pen ruling (scanengine/certs.py): expired is a low finding; RFC 5280 section 4.1.2.5, the "
                         "certificate validity period"),
    certs.RULE_WEAK_KEY: ("NEXT 353 pen 353-DESIGN-3D thresholds (certs.key_note); NIST SP 800-131A Rev. 2, RSA below 2048 bits "
                          "is disallowed for new use; NIST SP 800-57 Part 1 Rev. 5 table 2 (from memory, pen to verify)"),
}


def _mgmt_finding(where: str) -> dict:
    return {"rule": RULE_MGMT, "severity": "low",
            "title": "A network device's management service answered from the scanner's network",
            "action": ("The scanner's network could open a management service on this device (a web page, a TLS service or an "
                       "SSH login). Allow management access only from a dedicated management network or named administrator "
                       "addresses, then scan again to confirm."),
            "where": where, "devices": []}


def _old_finding(where: str) -> dict:
    return {"rule": RULE_OLD_SERVER, "severity": "medium",
            "title": "A device's embedded server software is 10 or more years old",
            "action": ("The server software this device announced was first released 10 or more years before this scan. Old "
                       "embedded servers are rarely patched: update the device's firmware or replace it, or keep it off "
                       "networks that do not need it, then scan again to confirm."),
            "where": where, "devices": []}


def devices(rec) -> list | None:
    """The valid devices of run.json's `fragile.devices[]`, or None when the run has no such record (absent, an error record, not
    a list). A device needs a list of string addresses and a known tier; the rest is dropped."""
    frag = rec.get("fragile") if isinstance(rec, dict) else None
    items = frag.get("devices") if isinstance(frag, dict) else None
    if not isinstance(items, list):
        return None
    out = []
    for d in items:
        if (isinstance(d, dict) and isinstance(d.get("ips"), list) and d["ips"] and all(isinstance(i, str) for i in d["ips"])
                and d.get("tier") in tiers.TIERS):
            out.append(d)
    return out


def reads_of(d: dict) -> list[dict]:
    """The device's usable reads: ok, a known kind, a real port, an address of this device. Never raises."""
    ips = set(d["ips"])
    out = []
    for r in d.get("reads") if isinstance(d.get("reads"), list) else []:
        if (isinstance(r, dict) and r.get("ok") is True and r.get("kind") in KINDS and r.get("ip") in ips
                and type(r.get("port")) is int and 0 < r["port"] < 65536):
            out.append(r)
    return out


def _run_date(started):
    try:
        return datetime.fromisoformat(started)
    except (TypeError, ValueError):
        return None


def _product_words(read: dict) -> list:
    """The (product, version) tokens a read announced: a web read's Server header, an SSH read's identification line."""
    if read["kind"] == "http":
        return lightjudge.server_products(read.get("server"))
    if read["kind"] == "ssh":
        banner = read.get("banner")
        banner = banner.encode("latin-1", "replace") if isinstance(banner, str) else banner
        got = lightjudge.ssh_product(banner)
        return [got] if got else []
    return []


def _inventory_index(inventory) -> dict:
    """address -> its inventory device (the first that holds it), for the ids the findings name."""
    who = {}
    for d in inventory if isinstance(inventory, list) else []:
        if isinstance(d, dict) and isinstance(d.get("id"), str) and isinstance(d.get("ips"), list):
            for ip in d["ips"]:
                if isinstance(ip, str):
                    who.setdefault(ip, d)
    return who


def _old_findings(read: dict, where: str, inv, ip: str, port: int, run_date, add) -> None:
    """One tier-old-embedded-server finding when the read names a product OLD_SOFTWARE calls old at the run date."""
    for product, version in _product_words(read):
        if lightjudge.is_old(product, version, run_date):
            label = scrub(f"{product} {version}" if version else product, PRODUCT_MAX)
            add(_old_finding(f"{where} ({label})"), inv, ip, port, RULE_OLD_SERVER)
            break


def _count_unread_once(seen: set, notes: dict | None, ident: str, ip: str, port: int) -> None:
    key = (certs.RULE_EXPIRED, ident, ip, port)
    if notes is None or key in seen:
        return
    seen.add(key)
    notes["dates_unread"] += 1


def _count_expired(notes: dict | None, added: bool, ident: str, where: str) -> None:
    if not added or notes is None:
        return
    notes["past_end_total"] += 1
    if len(notes["past_end"]) < certs.NOTES_ROWS_MAX:
        notes["past_end"].append({"device": ident, "where": where})


def _note_expiring_once(seen: set, notes: dict | None, ident: str, name: str, ip: str, port: int, where: str,
                        end, days) -> None:
    key = (certs.SOON_DAYS, ident, ip, port)
    if notes is None or key in seen:
        return
    seen.add(key)
    if len(notes["rows"]) < certs.NOTES_ROWS_MAX:
        notes["rows"].append({"device": ident, "name": name, "where": where, "kinds": ["expiring"],
                              "end": end, "days": days})


def _cert_findings(cert: dict, inv, ident: str, name: str, ip: str, port: int, where: str, start, notes: dict | None,
                   seen: set, add) -> None:
    """certs.py's own key and date rules, reused, plus the annex notes a tier read earns."""
    stub = {"id": ident, "names": {"netbios": name}}
    keyed = certs._key_read(cert)
    if keyed is not None and (words := certs.key_note(*keyed)) is not None:
        add(certs._weak_finding(stub, where, words), inv, ip, port, certs.RULE_WEAK_KEY)
    verdict, end, days = certs._date_verdict(cert, start)
    if verdict == "unread":
        _count_unread_once(seen, notes, ident, ip, port)
    elif verdict == "expired":
        _count_expired(notes, add(certs._expired_finding(stub, where), inv, ip, port, certs.RULE_EXPIRED), ident, where)
    elif verdict == "expiring":
        _note_expiring_once(seen, notes, ident, name, ip, port, where, end, days)


def _read_findings(d: dict, read: dict, inv, ident: str, name: str, run_date, start, notes: dict | None, seen: set,
                   add) -> None:
    """The findings and notes one usable read earns."""
    ip, port = read["ip"], read["port"]
    where = f"{ip}:{port}"
    if d["tier"] == tiers.INFRASTRUCTURE:
        add({**_mgmt_finding(where)}, inv, ip, port, RULE_MGMT)
    if run_date is not None:
        _old_findings(read, where, inv, ip, port, run_date, add)
    cert = read.get("cert") if read["kind"] == "tls" and isinstance(read.get("cert"), dict) else None
    if cert is not None:
        _cert_findings(cert, inv, ident, name, ip, port, where, start, notes, seen, add)


def apply(findings, inventory, rec, cert_notes, started) -> tuple:
    """(findings plus this module's, cert_notes with the tier certificate rows added). Nothing changes, and the same objects
    come back, when `rec` has no tier record. `cert_notes` None is left None (no annex block to add to)."""
    tiered = devices(rec)
    if not tiered or not isinstance(findings, list):
        return findings, cert_notes
    who = _inventory_index(inventory)
    start, run_date = run_epoch(started), _run_date(started)
    out, seen = [], set()
    # work on a copy: a raise midway leaves the caller's cert_notes exactly as it was (the annex must not claim tier certs were read)
    notes = copy.deepcopy(cert_notes) if isinstance(cert_notes, dict) else None
    if notes is not None:
        notes["tier_read"] = True
        notes.setdefault("rows", [])
        notes.setdefault("past_end", [])
        notes.setdefault("past_end_total", 0)
        notes.setdefault("dates_unread", 0)

    def add(finding, inv, ip, port, rule):
        key = (rule, inv["id"] if inv else ip, ip, port)
        if key in seen:
            return False
        seen.add(key)
        ident = inv["id"] if inv else ip
        name = (certs._dev_name(inv) if inv else "") or ident
        out.append({**finding, "where": finding["where"] or f"{ip}:{port}", "devices": [{"id": ident, "name": name}]})
        return True

    for d in tiered:
        inv = next((who[ip] for ip in d["ips"] if ip in who), None)
        ident = inv["id"] if inv else d["ips"][0]
        name = (certs._dev_name(inv) if inv else "") or ident
        for r in reads_of(d):
            _read_findings(d, r, inv, ident, name, run_date, start, notes, seen, add)
    return list(findings) + out, (notes if notes is not None else cert_notes)
