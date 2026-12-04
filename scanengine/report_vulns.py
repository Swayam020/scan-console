"""The report's CVE section from vulns.json (the vulns step) and the inventory.

Presentation only: the rows' confidence and status come from scanengine.vulnkb.model and are
shown as they are. A banner-confidence row is labelled "not confirmed" everywhere; nothing here
can raise a row's confidence. "Vulnerable, no fix released" rows are labelled. Every no-fix row is counted
and shown in the cards and the main tables, and Appendix G also lists them in one place; a row with
no CVSS is "CVSS unknown" (unknown never becomes low). "Distro-patched,
unverified" rows (a distro-named banner the distro has most likely patched) never reach the cards or
the main tables: they are counted and listed in Appendix H, one row per device, port and product
with every CVE id of that group, so a banner with 168 matches is one row and not 168 (item G1).
The count that announces Appendix H stays the number of CVE rows, grouped or not. Long tables show
the first TABLE_CAP rows and a count of the rest. The KB's feed dates (vulns.json
knowledge_base.line) are shown.

Beside the findings, the tiers say what became of every CVE the lookup decided: `tiers` counts
them per verdict, `checked` is those four counts added and `hosts` lays the same CVEs out per host
and service, so the ones a distro backport rules out are shown as that decision (with the release
and the package version that decided it) instead of vanishing. A `possible` or `ruled_out` row is
never called a vulnerability here and joins none of the tables, cards or totals above; it counts in
its tier alone. `ruled_out_recorded` is what separates the run that wrote vulns.json's `ruled_out`
key from the older one that wrote no such key: not recorded, which is not none ruled out. A
ruled-out group states every release and package version that decided one of its CVEs (`fixed`, one
entry per pair, each with the ids that version decided), never one version for the group; and
`appendix_ruled` in this context is the same groups walked over every host the lookup decided
anything about, capped at APPENDIX_CAP like the other appendix lists. The uncapped copy of those
tables, and of the per-host view, lives in the `annex` block so the technical annex can list every
row the main pages leave out (NEXT 469).
"""
from scanengine import devname
from scanengine.scope import ip_key
from scanengine.text import plural
from scanengine.vulnkb.model import (BANNER_ONLY, DISPUTED, NOFIX, NOT_SERVER, POSSIBLE_STATUSES,
                                     RULED_OUT, UNVERIFIED)
from scanengine.vulnkb.nvd import NVD_NOTICE_TOU
from scanengine.vulns import UNREADABLE, VULNS_JSON

TIERS = ("confirmed", "likely", "possible", "ruled_out")
TABLE_CAP = 25
# the CVEs-by-host view's rows per host (ONE-LIST #11): the highest first, the rest counted and pointed at the CSV export
HOST_ROW_CAP = 10
APPENDIX_CAP = 200
# The three caps above apply to the main pages, the console, the feed and the export. The annex
# ignores them and prints the uncapped `annex` copy (NEXT 469).
SEVERITY_BANDS = ("critical", "high", "medium", "low", "unknown")
NOTICES = (NVD_NOTICE_TOU, "EPSS data: FIRST.org",
           "Known-exploited flags: CISA Known Exploited Vulnerabilities catalog.")


def _text(value) -> str:
    """String(value || '') as the console's helpers read a port field (a falsy value reads empty)."""
    if value is True:
        return "true"
    return str(value or "")


def product_name(port) -> str:
    """model.js productName: the port's product without the version, else its service name."""
    if not isinstance(port, dict):
        return ""
    prod, ver = _text(port.get("product")).strip(), _text(port.get("version")).strip()
    at = prod.find(ver) if ver else -1
    name = prod[:at].strip() if at > 0 else prod
    return name or _text(port.get("service")).strip()


def short_product(port, service: bool = True) -> str:
    """NEXT 506: model.js shortProduct: product + first version word, once ("OpenSSH 9.6p1").
    `service=False` is NEXT 397's rule for a plan title: a port with no product reads by its
    number, never nmap's guess from the port number. The package/build string stays in the annex."""
    if not isinstance(port, dict):
        return ""
    prod, ver = _text(port.get("product")).strip(), _text(port.get("version")).strip()
    at = prod.find(ver) if ver else -1
    name = (prod[:at].strip() if at > 0 else prod) or (_text(port.get("service")).strip() if service else "")
    first = ver.split()[0] if ver.split() else ""
    if not name:
        return first
    return name if not first or first.lower() in name.lower() else f"{name} {first}"


def product_text(port) -> str:
    """catalog.js productText (NEXT 506 r1): a service's product as the page prints it, underscores read
    as spaces ("OpenSSH for_Windows_9.5 protocol 2.0" -> "OpenSSH for Windows 9.5 protocol 2.0"), the
    version added only when the product does not already hold it. Used as the plan's fallback title
    when two raw package strings share one short form: the full package string tells them apart."""
    if not isinstance(port, dict):
        return ""
    def tidy(value) -> str:
        return " ".join(_text(value).replace("_", " ").split())
    prod, ver = tidy(port.get("product")), tidy(port.get("version"))
    if not prod:
        return ver
    return prod if not ver or ver.lower() in prod.lower() else f"{prod} {ver}"


def _top_product_short(rows, product: str, short_of) -> str:
    """NEXT 506 r1 (review 4e50552f MF1): the top-product card's headline for a by_product group.
    The grouping key is the bare product, so a version is shown only when every row's short form is the
    same one ("nginx" on two devices both 1.18.0); a group of 1.18.0 and 1.24.0 reads the bare product,
    never one device's version. `short_of` is prod_short, so a header-disclosed row keeps its own name."""
    shorts = {short_of(r) for r in rows}
    if len(shorts) == 1:
        return next(iter(shorts))
    return product


def addr_key(ip) -> tuple:
    """An address sorts by number (192.0.2.9 before 192.0.2.10), as Appendix A does; an id that is
    not an IPv4 address sorts after every address, by its text, instead of failing the report."""
    try:
        return (0, ip_key(str(ip)))
    except ValueError:
        return (1, str(ip))


# VULN-ACCURACY-29N: why a possible row is listed apart, one plain reason per code; the console's
# catalog.js `POSSIBLE_WHY` carries the same words. KEV banner-only rows are listed first.
POSSIBLE_REASONS = {
    "kev_banner_only": "known exploited, version banner only: check first",
    "banner_only": "version banner only, vendor backports not checked: possible, needs a check",
    # NEXT 461: the version came from the web server's response (a Server header or a tech entry,
    # which can also read the served page), not a version probe
    "banner_header_only": "version seen in the web server's response, exploitability not proven",
    "not_server": "affects the SSH client programs, not this SSH server",
    "disputed": "disputed in NVD: the vendor does not accept it as a flaw",
    "unverified": "the distribution has most likely patched it; not confirmed",
}
REASON_ORDER = tuple(POSSIBLE_REASONS)
POSSIBLE_SHORT = {"kev_banner_only": "known exploited, version banner only",
                  "banner_only": "version banner only", "banner_header_only": "response version only",
                  "not_server": "SSH client-side only",
                  "disputed": "disputed in NVD", "unverified": "distro-patched, unverified"}


def reason_of(row: dict) -> str | None:
    """The reason code of a possible row (None for any other tier). A banner row from before the
    banner-only status (an older vulns.json says 'vulnerable') reads as banner only too."""
    if tier(row) != "possible":
        return None
    status = row.get("status")
    if status == NOT_SERVER:
        return "not_server"
    if status == DISPUTED:
        return "disputed"
    if status == UNVERIFIED:
        return "unverified"
    # NEXT 461: a header-disclosed version keeps its own reason even when the KB marks it known
    # exploited: the group still sorts KEV-first and carries the KEV ids (461-DESIGN-3D ruling 2)
    if row.get("disclosed_in") == "http-header":
        return "banner_header_only"
    return "kev_banner_only" if row.get("kev") else "banner_only"


def possible_by_reason(rows: list[dict]) -> dict:
    """How many possible rows sit apart for each reason, in `REASON_ORDER`."""
    out = dict.fromkeys(REASON_ORDER, 0)
    for r in rows:
        k = reason_of(r)
        if k is not None:
            out[k] += 1
    return out


def label(row: dict) -> str:
    confidence, status = row.get("confidence"), row.get("status")
    if status in (NOT_SERVER, DISPUTED):
        return f"{confidence}, {status}"
    if confidence == "banner":
        if status == UNVERIFIED:
            return "banner, distro-patched, unverified"
        return ("response version only, possible" if row.get("disclosed_in") == "http-header"
                else "banner only, possible")
    if status == NOFIX:
        return f"{confidence}, no fix released"
    return str(confidence)


def band(cvss) -> str:
    if not isinstance(cvss, (int, float)) or isinstance(cvss, bool):
        return "unknown"
    return ("critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4
            else "low" if cvss > 0 else "unknown")


def tier(row: dict) -> str:
    """The one verdict of one checked CVE, read off what the lookup itself decided: the ruled-out
    row by its status (the way `scanengine.vulns.load_ruled_out` hands it over), every set-apart
    status (unverified, banner only, client-side, disputed: `POSSIBLE_STATUSES`) as possible, a
    distro or authenticated row as present on the host. A banner row is possible whatever its
    status says (VULN-ACCURACY-29N: no device reads critical or high from banner-only evidence;
    an older vulns.json still says 'vulnerable' there). "likely" is what is left, which today only a
    product-build (vmsa) row reaches. Never re-decided here."""
    status = row.get("status")
    if status == RULED_OUT:
        return "ruled_out"
    if status in POSSIBLE_STATUSES or row.get("confidence") == "banner":
        return "possible"
    if row.get("confidence") in ("distro", "authenticated"):
        return "confirmed"
    return "likely"


def _tier_counts(rows: list[dict]) -> dict:
    """One tier per verdict, each with its count and its own bands over the five severities. These
    counts join no risk total: a possible or a ruled-out row is counted and never called a
    vulnerability."""
    out = {t: {"count": 0, "by_severity": dict.fromkeys(SEVERITY_BANDS, 0)} for t in TIERS}
    for r in rows:
        t = out[tier(r)]
        t["count"] += 1
        t["by_severity"][band(r.get("cvss"))] += 1
    return out


def ruled_out_rows(ruled_out: list | None) -> list[dict]:
    """vulns.json's `ruled_out` rows, each ruled out whatever its own status says (NEXT 168 R5; review 455c096e NIT-2: the one
    reader for the report, the analyst's device CVE panel and the CSV export, so a torn row reads ruled out in all three, as
    vuln_totals counts it)."""
    return [{**r, "status": RULED_OUT} for r in ruled_out or [] if isinstance(r, dict)]


def _tiles(totals: dict) -> dict:
    """The tier tiles' figures from vuln_totals, read with model.js totals()'s arithmetic (confirmed = matches - likely, both a
    dash when likely is out of range). vuln_totals always writes `likely` and whole counts, where the console's other branches
    (no `likely` key, a float) never arise (review 455c096e NIT-5)."""
    matches, likely = totals.get("matches"), totals.get("likely")
    ok = all(type(n) is int for n in (matches, likely)) and 0 <= likely <= matches
    return {"confirmed": matches - likely if ok else None, "likely": likely if ok else None,
            "possible": totals.get("possible"), "ruled_out": totals.get("ruled_out")}


def vuln_totals(rows: list[dict], devices: list[dict], ruled_out: list[dict] | None) -> dict:
    """The one count of the CVE section, which the report, the console and the feed all read. The
    headline is every confirmed and likely row, a no-fix row included; `possible` rows stand apart
    and are never called a vulnerability; a ruled-out row (by status, or from `ruled_out`) counts in
    no headline figure. KEV counts rows, not distinct ids. Counted only through `tier()` and
    `band()`. `ruled_out` is None when the run recorded no such key."""
    head = [r for r in rows if tier(r) in ("confirmed", "likely")]
    possible = [r for r in rows if tier(r) == "possible"]
    by_status = [r for r in rows if tier(r) == "ruled_out"]    # a ruled-out row inside `rows` itself
    by_severity = dict.fromkeys(SEVERITY_BANDS, 0)
    for r in head:
        by_severity[band(r.get("cvss"))] += 1
    return {"devices_found": len(devices),
            "devices_matched": len({r.get("device") for r in head}),
            "matches": len(head), "cves": len({r.get("cve") for r in head}),
            "kev": sum(1 for r in head if r.get("kev")),
            # NEXT 263: the likely part of the headline, through tier() (hvcheck 5e's product-build rows); it replaced
            # the old banner-in-head count, which tier() made always 0 (every banner row reads possible)
            "likely": sum(1 for r in head if tier(r) == "likely"),
            "by_severity": by_severity, "possible": len(possible),
            "possible_kev": sum(1 for r in possible if r.get("kev")),
            "ruled_out": (None if ruled_out is None and not by_status
                          else len(ruled_out or []) + len(by_status))}


def _score(cvss) -> float:
    return float(cvss) if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else 0.0


def _max(values):
    nums = [v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return max(nums) if nums else None


CVSS_UNKNOWN = "CVSS unknown"
# NEXT 248 (pen 30 Nov): NVD's 0.0 is a real score (CVSS severity "None"), not a missing one: still the "unknown" band (no band
# of its own), but its label says so, in the console's words (app/static/ui/model.js ZERO_WORD)
ZERO_LABEL = "CVSS 0.0: no impact rated"


def _known(cvss) -> bool:
    return isinstance(cvss, (int, float)) and not isinstance(cvss, bool)


def cvss_label(cvss) -> str:
    return CVSS_UNKNOWN if not _known(cvss) else ZERO_LABEL if cvss == 0 else str(cvss)


def cvss_text(cvss) -> str:
    """A score in a sentence: "CVSS 7.5", ZERO_LABEL or "CVSS unknown"."""
    return CVSS_UNKNOWN if not _known(cvss) else ZERO_LABEL if cvss == 0 else f"CVSS {cvss}"


def _capped(rows: list, cap: int) -> dict:
    return {"rows": rows[:cap], "more": max(0, len(rows) - cap)}


def _full(rows: list) -> dict:
    """The annex's copy of a table: the same `{rows, more}` shape as `_capped`, with every row and
    `more` 0 so a later reader cannot mistake this for a short list."""
    return {"rows": list(rows), "more": 0}


def _device_name(device: dict) -> str:
    return devname.best_name(device) or device["id"]


def _stage_counts(stage) -> dict:
    """The vulns step's own counts, as run.json holds them; {} for a run that recorded none."""
    counts = stage.counts if stage is not None else None
    return counts if isinstance(counts, dict) else {}


def vulns_context(rows: list[dict] | None, devices: list[dict], stage,
                  kb_as_of: str | None = None,
                  ruled_out: list[dict] | None = None, kev_unlisted: bool = False) -> dict | None:
    """None for a run from before the vulns step (no stage, no vulns.json): no section at all.
    `UNREADABLE` rows get a section that says the results cannot be read, which is a different fact
    from a lookup that did not happen. `ruled_out` is the run's own `ruled_out` rows, or None when
    it wrote no such key: either way they are decided negatives, so they join no table and no total,
    and only the tiers and the per-host view carry them."""
    if rows is None and stage is None:
        return None
    status = stage.state if stage is not None else "done"
    if rows is UNREADABLE:
        # the run wrote vulns.json and this reader cannot parse it: a section that says so, never
        # the "not looked up" of a step that skipped (audit item 13)
        reason = stage.reason if stage is not None and stage.reason else None
        return {"status": "unreadable", "unreadable": True, "kb_as_of": None,
                "note": VULNS_JSON if reason is None else f"{VULNS_JSON} ({reason})",
                "notices": list(NOTICES)}
    if rows is None:
        return {"status": status if status != "done" else "failed",
                "note": (stage.reason if stage is not None and stage.reason
                         else "vulns.json is missing or unreadable"),
                "kb_as_of": None, "notices": list(NOTICES)}
    by_id = {d["id"]: d for d in devices if isinstance(d, dict) and "id" in d}
    ports = {(d["id"], p.get("port")): p for d in by_id.values() for p in d.get("ports") or []}
    product = {(d["id"], p.get("port")): p.get("product") or p.get("service") or "unknown"
               for d in by_id.values() for p in d.get("ports") or []}
    unverified = [r for r in rows if tier(r) == "possible"]    # Appendix H: every set-apart row
    shown = [r for r in rows if tier(r) in ("confirmed", "likely")]
    nofix = [r for r in shown if r.get("status") == NOFIX]
    totals = vuln_totals(rows, devices, ruled_out)
    # every CVE the lookup decided, the ones a distro backport rules out among them: only the
    # tiers and the per-host view below count all of them
    # NEXT 168 R5: a row of the `ruled_out` list is ruled out whatever its own status says, as vuln_totals counts it (an older
    # or torn row with no status, or another one, read Confirmed on the tiles and the host view while the console said ruled out)
    checked = [*rows, *ruled_out_rows(ruled_out)]

    def name(dev_id):
        d = by_id.get(dev_id)
        return _device_name(d) if d else dev_id

    def prod(r):
        # NEXT 461 (review 461-R1-3D MUST-1): a header-disclosed row names the product the response
        # showed ("PHP 8.4.26"), never the nmap port's product: an "Apache httpd" port must not label
        # a header PHP group, and two header products on one port are two named groups.
        if r.get("disclosed_in") == "http-header" and isinstance(r.get("disclosed_as"), str) \
                and r["disclosed_as"]:
            return r["disclosed_as"]
        return product.get((r.get("device"), r.get("port")), "unknown")

    def prod_short(r):
        """NEXT 506: the same product for a headline, product + first version word once.
        A header-disclosed row already names the product its response showed."""
        if r.get("disclosed_in") == "http-header" and isinstance(r.get("disclosed_as"), str) \
                and r["disclosed_as"]:
            return r["disclosed_as"]
        return short_product(ports.get((r.get("device"), r.get("port")))) or "unknown"

    # by device (one row per device and port)
    groups: dict[tuple, list[dict]] = {}
    for r in shown:
        groups.setdefault((r.get("device"), r.get("port")), []).append(r)
    by_device = []
    for (dev, port), rs in groups.items():
        counts = dict.fromkeys(SEVERITY_BANDS, 0)
        for r in rs:
            counts[band(r.get("cvss"))] += 1
        by_device.append({"id": dev, "name": name(dev), "port": port, "product": prod(rs[0]),
                          "by_severity": counts, "count": len(rs),
                          "cvss_sum": round(sum(_score(r.get("cvss")) for r in rs), 1),
                          "max_cvss": _max(r.get("cvss") for r in rs),
                          "max_cvss_label": cvss_label(_max(r.get("cvss") for r in rs)),
                          "kev": any(r.get("kev") for r in rs),
                          "confidence": sorted({label(r) for r in rs})})
    by_device.sort(key=lambda g: (-g["cvss_sum"], -g["count"], str(g["id"]), g["port"] or 0))

    # by product
    prods: dict[str, list[dict]] = {}
    for r in shown:
        prods.setdefault(prod(r), []).append(r)
    by_product = [{"product": p, "devices": len({r.get("device") for r in rs}),
                   "cves": len({r.get("cve") for r in rs}), "max_cvss": _max(r.get("cvss") for r in rs),
                   "max_cvss_label": cvss_label(_max(r.get("cvss") for r in rs)),
                   "kev": any(r.get("kev") for r in rs), "confidence": sorted({label(r) for r in rs})}
                  for p, rs in prods.items()]
    by_product.sort(key=lambda g: (-g["devices"], -g["cves"], -_score(g["max_cvss"]), g["product"]))

    # by CVE
    cves: dict[str, list[dict]] = {}
    for r in shown:
        cves.setdefault(r.get("cve"), []).append(r)
    by_cve = [{"cve": c, "products": sorted({prod(r) for r in rs}),
               # NEXT 506: the same product for a headline, product + first version word once; the
               # full package string stays in products, which the annex prints
               "products_short": sorted({prod_short(r) for r in rs}),
               "cvss": _max(r.get("cvss") for r in rs),
               "cvss_label": cvss_label(_max(r.get("cvss") for r in rs)), "epss": _max(r.get("epss") for r in rs),
               "kev": any(r.get("kev") for r in rs), "devices": len({r.get("device") for r in rs}),
               "confidence": sorted({label(r) for r in rs})} for c, rs in cves.items()]
    by_cve.sort(key=lambda g: (-_score(g["cvss"]), not g["kev"], -_score(g["epss"]), str(g["cve"])))

    per_device: dict[str, list[dict]] = {}
    for r in shown:
        per_device.setdefault(r.get("device"), []).append(r)
    ranked = sorted(per_device.items(), key=lambda kv: (-sum(_score(r.get("cvss")) for r in kv[1]),
                                                       -len(kv[1]), str(kv[0])))
    worst = ranked[0] if ranked else None
    cards = {
        "worst_device": None if worst is None else {
            "id": worst[0], "name": name(worst[0]),
            "cvss_sum": round(sum(_score(r.get("cvss")) for r in worst[1]), 1),
            "count": len(worst[1])},
        "top_product": None if not by_product else {
            **{k: by_product[0][k] for k in ("product", "devices", "cves")},
            # NEXT 506 (review 4e50552f MF1): the card is a headline, but by_product groups the bare
            # product: name a version only when every row of the group has the same short form, else
            # the bare product the card showed before (the annex keeps the full package string)
            "product": _top_product_short(prods[by_product[0]["product"]],
                                               by_product[0]["product"], prod_short)},
        "worst_cve": None if not by_cve else {
            **{k: by_cve[0][k] for k in ("cve", "cvss", "epss", "kev", "confidence")},
            "cvss_text": cvss_text(by_cve[0]["cvss"])}}
    def place(r):
        return (str(r.get("device")), r.get("port") or 0, str(r.get("cve")))

    def listed(rs):
        return [{"id": r.get("device"), "name": name(r.get("device")),
                 "port": r.get("port"), "product": prod(r), "cve": r.get("cve"),
                 "cvss": r.get("cvss"), "cvss_label": cvss_label(r.get("cvss")),
                 "kev": bool(r.get("kev")), "confidence": label(r)}
                for r in sorted(rs, key=place)]

    def unverified_groups(rs):
        """Appendix H's rows: one per device, port, product and reason (`reason_of`), so a
        distro-named banner carrying 168 CVEs is a group of 168 ids and not 168 rows (item G1).
        Groups are ordered by the reason (known exploited first), the KEVs they carry, then by
        their highest CVSS, then in device order (`place`)."""
        grouped: dict[tuple, list[dict]] = {}
        for r in rs:
            grouped.setdefault((r.get("device"), r.get("port"), prod(r), reason_of(r)), []).append(r)
        ordered = []
        for (dev, port_, product, why), group in grouped.items():
            kev = sorted({str(r.get("cve")) for r in group if r.get("kev")})
            top = _max(r.get("cvss") for r in group)
            # a group holding a known-exploited CVE leads whatever its reason (as on main), then
            # the reason order (critical-reviewer V7, 29 Nov)
            order = (0 if kev else 1, REASON_ORDER.index(why), -len(kev), -_score(top), min(place(r) for r in group),
                     (str(dev), port_ or 0, str(product)))
            by_score = sorted(group, key=lambda r: (-_score(r.get("cvss")), str(r.get("cve"))))
            row = {"id": dev, "name": name(dev), "port": port_, "product": product,
                   "count": len(group), "max_cvss_label": cvss_label(top), "kev": kev,
                   "reason": POSSIBLE_REASONS[why],
                   "cves": [str(r.get("cve")) for r in by_score]}
            ordered.append((order, row))
        ordered.sort(key=lambda kv: kv[0])
        return [row for _, row in ordered]

    def service_rows(rs):
        """One service's confirmed and likely rows: a KEV outranks any tier and any CVSS, then the
        tier order, then the CVSS."""
        def order(r):
            return (not r.get("kev"), TIERS.index(tier(r)), -_score(r.get("cvss")),
                    str(r.get("cve")))
        return [{"cve": r.get("cve"), "cvss": r.get("cvss"),
                 "cvss_label": cvss_label(r.get("cvss")), "kev": bool(r.get("kev")),
                 "epss": r.get("epss"), "tier": tier(r),
                 # a KEV row the not-on-server or disputed rule would have set apart stays counted,
                 # with this warning beside it (model.WARN_NOT_SERVER / WARN_DISPUTED)
                 "warning": r.get("warning")} for r in sorted(rs, key=order)]

    def cap_rows(services) -> int:
        """Keep a host's HOST_ROW_CAP most important table rows across its services, in
        `service_rows`' own order (a KEV first, then the tier, then the CVSS, then the id), and say
        how many went. The ones cut stay in the CVE CSV export and in the tables above. The groups
        are one line each and are never cut."""
        def order(r):
            return (not r["kev"], TIERS.index(r["tier"]), -_score(r["cvss"]), str(r["cve"]))
        every = sorted((r for s in services for r in s["rows"]), key=order)
        keep = {id(r) for r in every[:HOST_ROW_CAP]}
        for s in services:
            s["rows"] = [r for r in s["rows"] if id(r) in keep]
        return max(0, len(every) - HOST_ROW_CAP)

    def possible_group(rs):
        """A service's unverified rows, Appendix H's shape in small: a count, the highest CVSS and
        the ids, so a service carrying 168 of them is still one line."""
        top = _max(r.get("cvss") for r in rs)
        by_score = sorted(rs, key=lambda r: (-_score(r.get("cvss")), str(r.get("cve"))))
        return {"count": len(rs), "max_cvss_label": cvss_label(top),
                "kev": sorted({str(r.get("cve")) for r in rs if r.get("kev")}),
                "reasons": [POSSIBLE_REASONS[k] for k in REASON_ORDER
                            if any(reason_of(r) == k for r in rs)],
                "cves": [str(r.get("cve")) for r in by_score]}

    def ruled_group(rs):
        """The CVEs a distro backport rules out on one service, with every release and package
        version that decided one of them: a decided negative, so no CVSS of its own is shown beside
        it. One entry per (release, fixed_version) and no one version for the group, because the
        OVAL row that fixed one of these CVEs is not the row that fixed the next."""
        by_fix: dict[tuple, list[str]] = {}
        for r in rs:
            by_fix.setdefault((r.get("release"), r.get("fixed_version")),
                              []).append(str(r.get("cve")))
        return {"count": len(rs),
                "fixed": [{"release": release, "fixed_version": version, "cves": sorted(cves)}
                          for (release, version), cves in
                          sorted(by_fix.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1])))],
                "cves": sorted(str(r.get("cve")) for r in rs)}

    def hosts_rows():
        """One row per host the lookup decided anything about (`checked`, the ruled-out rows
        included), its services in (port, product) order — one line per product, so a port holding
        an nmap product and a header product prints both — each standing on its rows or on its two
        groups alone: a host with nothing but unverified or nothing but ruled-out CVEs is still a
        host the lookup looked at. Hosts are ordered by what a reader would look at first — KEVs,
        then the verdicts, worst first — then by device id. Uncapped: the host table caps this
        list, and Appendix I walks all of it, because the hosts it exists for are the ones this
        sort puts last."""
        per_host: dict[str, list[dict]] = {}
        every_row: dict[str, list[dict]] = {}       # the host's whole checked set: its counts and KEV badge
        for r in checked:
            every_row.setdefault(r.get("device"), []).append(r)
            per_host.setdefault(r.get("device"), []).append(r)
        out = []
        for dev, rs in per_host.items():
            # review r1 MUST-2: one service per (port, product), so a header product never takes the
            # port's nmap name (or the first row's product) for a whole line in Appendix I
            per_service: dict[tuple, list[dict]] = {}
            for r in rs:
                per_service.setdefault((r.get("port"), prod(r)), []).append(r)
            services = []
            for (port_, product), prs in sorted(per_service.items(),
                                                key=lambda kv: (kv[0][0] or 0, str(kv[0][1]))):
                by_tier = {t: [r for r in prs if tier(r) == t] for t in TIERS}
                poss, ruled = by_tier["possible"], by_tier["ruled_out"]
                services.append({"port": port_, "product": product,
                                 "rows": service_rows(by_tier["confirmed"] + by_tier["likely"]),
                                 "possible": possible_group(poss) if poss else None,
                                 "ruled_out": ruled_group(ruled) if ruled else None})
            # a KEV the distro ruled out gives this host no badge: that row is the negative the
            # distro decided, and no KEV count here is a claim that the host is exposed
            # counts read the host's whole checked set, as the tier tiles do; the KEV badge counts
            # its confirmed and likely rows only, as the headline does. HOST_ROW_CAP is applied
            # later on a copy for the main pages; this list keeps every service row for the annex.
            alls = every_row[dev]
            kev = sum(1 for r in alls if r.get("kev") and tier(r) in ("confirmed", "likely"))
            out.append({"id": dev, "name": name(dev), "kev": kev,
                        "counts": {t: sum(1 for r in alls if tier(r) == t) for t in TIERS},
                        "services": services, "more": 0})
        out.sort(key=lambda h: (-h["kev"], -h["counts"]["confirmed"], -h["counts"]["likely"],
                                -h["counts"]["possible"], addr_key(h["id"])))
        return out

    def appendix_ruled(hosts):
        """Appendix I's rows: one per host and service with a group the distro rules
        out, walked off the uncapped `hosts_rows()` in that list's own order — the hosts with
        nothing but decided negatives are exactly the ones the capped table sorts away."""
        return [{"id": h["id"], "name": h["name"], "port": s["port"],
                 "product": s["product"], "ruled_out": s["ruled_out"]}
                for h in hosts for s in h["services"] if s["ruled_out"]]

    def hosts_for_main(full):
        """A copy of the per-host view with HOST_ROW_CAP applied, so the annex can keep every
        service row while the main pages and the console still see the short list."""
        out = []
        for h in full:
            services = [{**s, "rows": list(s["rows"])} for s in h["services"]]
            more = cap_rows(services)
            out.append({**h, "services": services, "more": more})
        return out

    hosts_full = hosts_rows()
    hosts_main = hosts_for_main(hosts_full)
    nofix_all = listed(nofix)
    unverified_all = unverified_groups(unverified)
    ruled_all = appendix_ruled(hosts_full)

    return {"status": status, "note": stage.reason if stage is not None else None,
            "total": len(rows), "shown": totals["matches"], "totals": totals,
            "unverified": totals["possible"], "possible_kev": totals["possible_kev"],
            "kb_as_of": kb_as_of,
            # NEXT 374: the KB was loaded without a CISA known-exploited list (report_plan.kev_list_missing), so no row's
            # KEV answer is a "no" and the count is not 0: every place prints KEV_NOT_CHECKED instead
            "kev_unlisted": bool(kev_unlisted),
            "kev_note": KEV_NOT_CHECKED_LINE if kev_unlisted else None,      # NEXT 379: the worst CVE line
            "kev_annex_note": KEV_ANNEX_NOTE if kev_unlisted else None,       # NEXT 379: the annex says why
            # why each possible row is apart (VULN-ACCURACY-29N); the console counts the same
            # codes off the rows (catalog.js possibleWhy), so the LAN totals keep their keys
            "possible_by_reason": possible_by_reason(rows),
            # no service had a product string or a CPE to match, so the empty tables below are not
            # a negative finding about the network (audit item 12)
            "nothing_to_match": _stage_counts(stage).get("services") == 0,
            "devices": totals["devices_matched"], "kev": totals["kev"], "cards": cards,
            # every CVE the lookup decided, with its verdict beside it: the four tiers counted,
            # all four added, and the run's own answer about its `ruled_out` key
            "tiers": _tier_counts(checked), "checked": len(checked),
            # NEXT 168 R5 (PLAN §2, RED 6): p4's tile figures, the engine's one count read as app/static/ui/model.js totals()
            # reads it: confirmed = matches - likely, both None ("—") when likely is out of range, which the engine never writes
            "tiles": _tiles(totals),
            "ruled_out_recorded": ruled_out is not None,
            # the per-host view, capped like every other table for the main pages, the console,
            # the feed and the export. The annex key is the same tables with every row (NEXT 469).
            "hosts": _capped(hosts_main, TABLE_CAP),
            # The capped appendix_* keys are kept for the fallback annex path (a context with no
            # `annex` copy, including older or failed results) and for tests; render_annex with an
            # annex block does not read them.
            "appendix_ruled": _capped(ruled_all, APPENDIX_CAP),
            "by_device": _capped(by_device, TABLE_CAP), "by_product": _capped(by_product, TABLE_CAP),
            "by_cve": _capped(by_cve, TABLE_CAP),
            "appendix_nofix": _capped(nofix_all, APPENDIX_CAP),
            "appendix_unverified": _capped(unverified_all, APPENDIX_CAP),
            "annex": {
                "hosts": _full(hosts_full),
                "by_device": _full(by_device),
                "by_product": _full(by_product),
                "by_cve": _full(by_cve),
                "appendix_nofix": _full(nofix_all),
                "appendix_unverified": _full(unverified_all),
                "appendix_ruled": _full(ruled_all),
            },
            "notices": list(NOTICES)}


def _tier_lead(v: dict) -> str | None:
    """The clause that leads the CVE point when the run counted its tiers: every CVE the lookup
    decided, with its verdict. A run that wrote no `ruled_out` key says nothing about ruled-out CVEs
    and nothing about zero either: not recorded is not none ruled out."""
    if "checked" not in v or not v.get("tiers"):
        return None
    n = {t: v["tiers"][t]["count"] for t in TIERS}
    # "likely" is named only when a row reached it (an older run's file): the lookup writes none today
    likely = f"{n['likely']} likely, " if n["likely"] else ""
    lead = (f"Checked {plural(v['checked'], 'CVE')} against the services found: "
            f"{n['confirmed']} confirmed, {likely}"
            f"{n['possible']} possible (listed apart, not counted)")
    if v.get("ruled_out_recorded"):
        lead += f", {n['ruled_out']} ruled out by distro fixes"
    return lead


KEV_NOT_CHECKED = "not checked"   # NEXT 374: a CVE's KEV answer when no CISA known-exploited list was loaded
# NEXT 379 (374 SHOULD-2): the one reason, and the sentences built from it (report_main.KEV_MISSING_WORDS, model.js twins)
KEV_MISSING_REASON = "no CISA known-exploited list loaded"
KEV_NOT_CHECKED_LINE = f"known-exploited {KEV_NOT_CHECKED}: {KEV_MISSING_REASON}"
KEV_ANNEX_NOTE = (f"Known exploited (CISA KEV) columns: {KEV_NOT_CHECKED} for every CVE without a KEV mark, because "
                  f"{KEV_MISSING_REASON.replace(' loaded', ' was loaded')} for this scan.")    # 379 review NIT-2


def summary_point(v: dict | None) -> str | None:
    if not v or v.get("status") != "done" or "shown" not in v:
        return None
    # NEXT 379: a positive count is shown even then (only a broken KB has both: KEV rows and no dated list)
    # NEXT 499: this point counts confirmed/likely CVE rows (the same CVE on two devices is 2), not the cover's
    # per-CVE-per-device figure, so the noun says "match": "N known-exploited matches" is not the cover's figure
    kev = (KEV_NOT_CHECKED_LINE if v.get("kev_unlisted") and not v.get("kev")
           else f"{plural(v['kev'], 'known-exploited match', 'known-exploited matches')}")
    text = f"{plural(v['shown'], 'CVE')} matched on {plural(v['devices'], 'device')} ({kev})"
    lead = _tier_lead(v)
    if lead:
        # the verdict on every CVE the lookup looked at comes first; what it counted as a finding
        # is the second thing a reader of this line learns
        text = f"{lead}; {text}"
    if v.get("unverified"):
        text += f"; {v['unverified']} possible, listed apart in Appendix H"
        why = v.get("possible_by_reason") or {}
        parts = [f"{why[k]} {POSSIBLE_SHORT[k]}" for k in REASON_ORDER if why.get(k)]
        if parts:
            text += f" ({'; '.join(parts)})"
        # every known-exploited possible row is named, also one the distro most likely patched
        # (critical-reviewer V7); when the split above already names them all, once is enough
        if (v.get("possible_kev") or 0) > why.get("kev_banner_only", 0):
            text += f"; {v['possible_kev']} of them known exploited: check those first"
    return text
