"""`scan export-cves`: one CSV row per CVE the lookup decided.

Moved verbatim from scanengine/cli.py (NEXT 520, move only). `cves_csv` is the one builder
behind the command and the console's /cves.csv download; the command itself stays in cli.py
because tests monkeypatch `cli.cves_csv`.
"""


import csv
import io
import json
from pathlib import Path

from scanengine import devname, report_plan, report_vulns, vulns


CVES_CSV_COLUMNS = ("ip", "hostname", "port", "product", "cve", "cvss", "severity", "kev",
                    "epss", "tier", "status", "release", "fixed_version")


FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")   # a value a spreadsheet would run (OWASP)


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _cves_num(value) -> str:
    """A CVSS or an EPSS as text, and empty for the row that has neither: no invented zero."""
    return str(value) if _is_num(value) else ""


def _cves_cell(value) -> str:
    """One CSV cell — quoting is the `csv` module's — with the guard on the value itself, so a
    banner of `=cmd` lands as `'=cmd` and a reader can still read the banner."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in FORMULA_STARTS else text


def _cves_sort_key(row: dict) -> tuple:
    """ip, then port, then the tier order, then CVSS descending — an unknown CVSS last within its
    tier — then the CVE id, so two equal rows still land in one order every time."""
    cvss, port = row.get("cvss"), row.get("port")
    return (report_vulns.addr_key(row.get("device") or ""), port or 0,
            report_vulns.TIERS.index(report_vulns.tier(row)),
            0 if _is_num(cvss) else 1, -(float(cvss) if _is_num(cvss) else 0.0),
            str(row.get("cve") or ""))


def _cves_inventory(run_dir: Path) -> tuple[dict, dict]:
    """This run's inventory as the two lookups the CSV needs: device id to the name that
    inventory gave it (the order the report reads, netbios then rdp then a TLS name then the id),
    and (device, port) to the product string of the service the row matched. A missing or
    unreadable inventory costs the rows their names, not the rows."""
    try:
        devices = json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        devices = []
    by_id = {d["id"]: d for d in devices if isinstance(d, dict) and "id" in d} \
        if isinstance(devices, list) else {}
    names, products = {}, {}
    for dev_id, d in by_id.items():
        names[dev_id] = devname.best_name(d) or dev_id
        for p in d.get("ports") or []:
            if isinstance(p, dict):
                products[(dev_id, p.get("port"))] = \
                    p.get("product") or p.get("service") or "unknown"
    return names, products


def cves_csv(run_dir: Path) -> tuple[str | None, str | None]:
    """(csv, refusal): every CVE this run's lookup decided as CSV text — `vulns.json`'s own rows
    and its `ruled_out` rows alike, sorted by ip, port, tier order and CVSS descending — or the
    one line saying why there is no CSV at all: a header over no rows would read as a lookup that
    decided nothing, when this run did no looking up. The tier and the severity band are
    `report_vulns`'s own, a KEV reads `yes` or `no` (`not checked` when the KB was loaded without a
    CISA known-exploited list, NEXT 374), an unknown CVSS and an absent EPSS are empty,
    and the release and fixed version stand on the ruled-out rows alone. `scan export-cves`
    writes the text to stdout or to `--out`; the console's `/cves.csv` route serves it as a
    download; both call this, so the rows are built once."""
    rows = vulns.load_vulns(run_dir)
    # the engine's own name for the file, the one the console's download route reads too
    where = run_dir / vulns.VULNS_JSON
    if rows is None:
        return None, (f"{where}: no CVE results to export — this run wrote no "
                      f"{vulns.VULNS_JSON}")
    if rows is vulns.UNREADABLE:
        return None, (f"{where}: no CVE results to export — this run wrote it "
                      f"and it cannot be read")
    names, products = _cves_inventory(run_dir)
    # NEXT 374: a KB loaded without a CISA known-exploited list answers no row's KEV with "no"
    kev_unlisted = report_plan.kev_list_missing(vulns.load_kb_as_of(run_dir))
    kev_no = report_vulns.KEV_NOT_CHECKED if kev_unlisted else "no"
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CVES_CSV_COLUMNS)
    # NEXT 168 R5 NIT-2: a ruled_out-list row is tiered ruled out (report_vulns.ruled_out_rows); r5c (review fd5ef6d6 NIT-B) the
    # status column keeps the row's own word, so a torn vulns.json still shows what it said
    raw_ruled = [r for r in vulns.load_ruled_out(run_dir) or [] if isinstance(r, dict)]
    checked_ruled = report_vulns.ruled_out_rows(raw_ruled)
    status_of = {id(n): r.get("status") for r, n in zip(raw_ruled, checked_ruled, strict=True)}
    checked = [*rows, *checked_ruled]
    for r in sorted(checked, key=_cves_sort_key):
        dev = str(r.get("device") or "")
        port = r.get("port")
        writer.writerow([_cves_cell(v) for v in (
            dev, names.get(dev, dev), None if port is None else str(port),
            products.get((dev, port), "unknown"), str(r.get("cve") or ""),
            _cves_num(r.get("cvss")), report_vulns.band(r.get("cvss")),
            "yes" if r.get("kev") else kev_no, _cves_num(r.get("epss")),
            report_vulns.tier(r), str(status_of.get(id(r), r.get("status")) or ""),
            r.get("release"), r.get("fixed_version"))])
    return out.getvalue(), None
