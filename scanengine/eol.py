"""NEXT 403 (pen rulings 403-RULINGS, 2 Dec): software past its vendor's end of life is a finding.

Read-only analysis of what the scan already recorded; no probe, no fetch. The dates come from the pinned table
scanengine/vulnkb/eol.yml (dated and sourced in its header). A version counts only when a tool recorded it whole:
- nmap: a confirmed port whose product is one the table names and whose version is "MAJOR.MINOR[.PATCH...]";
- nuclei: the table's detection template (kubernetes-version) with an extracted "v1.29.15"-shaped value;
- the hypervisor read: a confirmed host of the table's product line, with its own version (and build).
Never an OS guess, a version-less service or CPE, or a fuzzy match. One finding per (product, cycle), listing its devices;
medium, high when the end-of-life date is more than HIGH_AFTER_DAYS before the run started (the finding says which and
why). A run with no readable start gets none: there is no date to judge against."""
from __future__ import annotations

import re
from datetime import date, datetime
from pathlib import Path

import yaml

from scanengine import devname
from scanengine.parsers import RUN_ID_TEXT, nuclei_lines
from scanengine.scope import ip_key

TABLE = Path(__file__).resolve().parent / "vulnkb" / "eol.yml"
RULE_PREFIX = "end-of-life:"
HIGH_AFTER_DAYS = 365
PLACES_SHOWN = 6
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
CYCLE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}")
MISREAD = re.compile(r"kev|banner|smb")          # words report_plan / plan.js / services.js act on in a rule id
MATCH_KINDS = ("nmap_product", "nuclei_template", "hypervisor_product_line")
ENDS = ("end-of-life", "general-support")       # what the date ends: upstream releases, or the vendor's general support
NMAP_VERSION = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})(?:\.[0-9]{1,6}){0,3}")
TAG_VERSION = re.compile(r"v?([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,6}(?:[-+][A-Za-z0-9.-]{1,40})?")
# 564: nmap reports a MariaDB server as product "MariaDB" ("10.6.12", "10.6.12-MariaDB-0ubuntu0.22.04.1") or as product
# "MySQL" with the replication-compat prefix: "5.5.5-10.3.39-MariaDB-0+deb10u1". A version carrying the -MariaDB tag is the
# MariaDB cycle behind the prefix, whichever product name nmap printed, never MySQL 5.5.
MARIADB_NAME = "MariaDB"
MARIADB_VERSION = re.compile(r"(?:5\.5\.5-)?([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,6}-MariaDB(?:-[A-Za-z0-9.+~:-]{1,60})?")   # ":" for mariadb.org apt builds (564a r1 nit 1)


class EolTableError(ValueError):
    """eol.yml is not the shape this module reads (a reviewed file: a bad one fails loudly, at once)."""


def load_all(path: Path | None = None) -> dict:
    """Every product of the table, verified or not, checked: {slug: {name, match, source, verified, cycles}}."""
    try:
        raw = yaml.safe_load(Path(path or TABLE).read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise EolTableError(f"eol.yml: not YAML ({type(exc).__name__})") from None
    products = raw.get("products") if isinstance(raw, dict) else None
    if not isinstance(products, dict):
        raise EolTableError("eol.yml: no `products` mapping")
    out = {}
    for slug, p in products.items():
        if not isinstance(slug, str) or not SLUG.fullmatch(slug) or MISREAD.search(slug):
            raise EolTableError(f"eol.yml: product id {slug!r} is not a plain slug")
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"].strip():
            raise EolTableError(f"eol.yml: {slug} has no name")
        match = p.get("match")
        if not isinstance(match, dict) or len(match) != 1 or next(iter(match)) not in MATCH_KINDS:
            raise EolTableError(f"eol.yml: {slug} needs exactly one match of {MATCH_KINDS}")
        (kind, value), = match.items()
        if kind == "nmap_product":
            ok = isinstance(value, list) and bool(value) and all(isinstance(v, str) and v.strip() for v in value)
        else:
            ok = isinstance(value, str) and value.strip() != ""
        if not ok:
            raise EolTableError(f"eol.yml: {slug} {kind} must be " + ("a list of names" if kind == "nmap_product" else "a name"))
        if p.get("ends") not in ENDS:
            raise EolTableError(f"eol.yml: {slug} needs ends: {' | '.join(ENDS)}")
        source = p.get("source")
        if not isinstance(source, str) or not source.startswith("https://"):
            raise EolTableError(f"eol.yml: {slug} has no https source")
        if not isinstance(p.get("verified"), bool):
            raise EolTableError(f"eol.yml: {slug} needs verified: true|false")
        cycles = p.get("cycles")
        if not isinstance(cycles, dict) or not cycles:
            raise EolTableError(f"eol.yml: {slug} has no cycles")
        for c, d in cycles.items():
            if not isinstance(c, str) or not CYCLE.fullmatch(c) or not isinstance(d, date) or isinstance(d, datetime):
                raise EolTableError(f"eol.yml: {slug} cycle {c!r} needs a 'MAJOR.MINOR' key and a date")
        out[slug] = {"name": p["name"].strip(), "match": dict(match), "ends": p["ends"], "source": source,
                     "verified": p["verified"], "cycles": dict(cycles)}
    return out


def load(path: Path | None = None) -> dict:
    """The products whose dates have been checked (`verified: true`); an unverified product is never read."""
    return {k: v for k, v in load_all(path).items() if v["verified"]}


def _start(started) -> date | None:
    try:
        return datetime.fromisoformat(started).date()
    except (TypeError, ValueError):
        return None


def _nmap_name(port: dict) -> str | None:
    """nmap's own product name: parsers joins product, version and extrainfo into `product`, so the name is what stands
    before " <version>" (followed by the end or a space); None when the record does not read that way."""
    product, version = port.get("product"), port.get("version")
    if not isinstance(product, str) or not isinstance(version, str) or not version:
        return None
    name, sep, rest = product.partition(" " + version)
    return name if sep and (not rest or rest.startswith(" ")) else None


def _nmap_read(port: dict) -> tuple[str, str] | None:
    """(product name, "MAJOR.MINOR") of the exact version nmap recorded on a port, or None: the name as _nmap_name reads
    it; a version tagged -MariaDB (see MARIADB_VERSION) counts as the MariaDB cycle under the MariaDB name."""
    name, version = _nmap_name(port), port.get("version")
    if name is None or not isinstance(version, str):
        return None
    m = MARIADB_VERSION.fullmatch(version)
    if m and name in (MARIADB_NAME, "MySQL"):
        return MARIADB_NAME, f"{int(m[1])}.{int(m[2])}"
    m = NMAP_VERSION.fullmatch(version)
    return (name, f"{int(m[1])}.{int(m[2])}") if m else None


def _seen(devices: list, run_dir: Path, table: dict) -> list[tuple[str, str, str, str]]:
    """(slug, cycle, device id, where + the recorded version) for every exact version the run recorded."""
    by_ip = {ip: d for d in devices for ip in d.get("ips") or []}
    out = []
    nmap = {n: slug for slug, p in table.items() for n in p["match"].get("nmap_product") or []}
    lines = {p["match"]["hypervisor_product_line"]: slug for slug, p in table.items()
             if "hypervisor_product_line" in p["match"]}
    for d in devices:
        for port in d.get("ports") or []:
            read = _nmap_read(port)
            slug = nmap.get(read[0]) if read else None
            if slug and not port.get("unconfirmed"):
                out.append((slug, read[1], d["id"], f"{d['id']}:{port.get('port')} ({port['version']})"))
        hv = d.get("hypervisor") if isinstance(d.get("hypervisor"), dict) else {}
        prod = hv.get("product") if isinstance(hv.get("product"), dict) else {}
        slug = lines.get(prod.get("product_line"))
        m = NMAP_VERSION.fullmatch(prod.get("version") or "") if isinstance(prod.get("version"), str) else None
        if slug and m and hv.get("verdict") == "confirmed":
            build = prod.get("build")
            shown = prod["version"] + (f", build {build}" if isinstance(build, str) and build.isdigit() else "")
            out.append((slug, f"{int(m[1])}.{int(m[2])}", d["id"], f"{d['id']} ({shown})"))
    templates = {p["match"]["nuclei_template"]: slug for slug, p in table.items() if "nuclei_template" in p["match"]}
    if templates:
        try:
            hits, _ = nuclei_lines(Path(run_dir) / "nuclei.jsonl")
        except OSError:
            hits = []
        for h in hits:
            if not isinstance(h.get("template"), str) or not isinstance(h.get("ip"), str):
                continue                                  # review r0 S2: a line whose fields are not text is no record
            slug, dev = templates.get(h["template"]), by_ip.get(h["ip"])
            values = h.get("extracted") if isinstance(h.get("extracted"), list) else []
            # review r0 S3: incremental web copies an earlier run's hit (carried_from); it counts, and says which run read it
            # (product r1 S1: checked_in, else carried_from, as inventory reads it; the run id shape parsers keeps)
            checked = (h.get("checked_in") or h["carried_from"]) if isinstance(h.get("carried_from"), str) else None
            told = f", as checked in run {checked}" if isinstance(checked, str) and RUN_ID_TEXT.fullmatch(checked) else ""
            for v in values:
                m = TAG_VERSION.fullmatch(v) if isinstance(v, str) else None
                if slug and dev and m:
                    where = f"{h['ip']}:{h['port']}" if isinstance(h.get("port"), int) else h["ip"]
                    out.append((slug, f"{int(m[1])}.{int(m[2])}", dev["id"], f"{where} ({v}{told})"))
    return out


def _finding(slug: str, cycle: str, ended: date, start: date, rows: list, p: dict, names: dict) -> dict:
    late = (start - ended).days > HIGH_AFTER_DAYS
    ids = sorted({r[0] for r in rows}, key=ip_key)
    places = list(dict.fromkeys(r[1] for r in rows))
    shown = ", ".join(places[:PLACES_SHOWN]) + (f", and {len(places) - PLACES_SHOWN} more" if len(places) > PLACES_SHOWN
                                                 else "")
    why = (f"High: that date is more than {HIGH_AFTER_DAYS} days before this scan started ({start.isoformat()})." if late
           else f"Medium: that date is less than {HIGH_AFTER_DAYS} days before this scan started ({start.isoformat()}); "
                "it becomes high once it is more.")
    # review r0 S4: never "no fix exists": a distribution may backport fixes, and ESXi's date ends general support only
    ends = (f"reached the end of general support on {ended.isoformat()} ({p['source']}): its maker ships no regular "
            "fixes for it any more" if p["ends"] == "general-support" else
            f"reached its upstream end of life on {ended.isoformat()} ({p['source']}): its maker ships no fixes for it any "
            "more (a Linux distribution may still patch its own build)")
    action = f"{p['name']} {cycle} {ends}. Seen on {shown}. Upgrade to a supported release, then scan again. {why}"
    return {"rule": f"{RULE_PREFIX}{slug}-{cycle}", "severity": "high" if late else "medium",
            "title": f"End-of-life software: {p['name']} {cycle}", "action": action,
            "devices": [{"id": i, "name": names.get(i, "")} for i in ids]}


def apply(findings, devices: list, run_dir: Path, started) -> list:
    """findings plus one end-of-life finding per (product, cycle) a device runs past its end-of-life date as of the run's
    start. No readable start, no table entry, or a cycle whose date is still ahead: nothing added."""
    start = _start(started)
    if not isinstance(findings, list) or start is None or not isinstance(devices, list):
        return findings
    table = load()
    devs = [d for d in devices if isinstance(d, dict) and isinstance(d.get("id"), str)]
    names = {}
    for d in devs:
        names[d["id"]] = devname.best_name(d)
    grouped: dict[tuple, list] = {}
    for slug, cycle, dev, where in _seen(devs, run_dir, table):
        ended = table[slug]["cycles"].get(cycle)
        if ended is not None and ended <= start:
            grouped.setdefault((slug, cycle), []).append((dev, where))
    out = [_finding(slug, cycle, table[slug]["cycles"][cycle], start, rows, table[slug], names)
           for (slug, cycle), rows in sorted(grouped.items())]
    return list(findings) + out
