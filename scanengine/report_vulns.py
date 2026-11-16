"""The report's CVE section from vulns.json (the vulns step) and the inventory.

Presentation only: the rows' confidence and status come from scanengine.vulnkb.model and are
shown as they are. A banner-confidence row is labelled "not confirmed" everywhere; nothing here
can raise a row's confidence. "Vulnerable, no fix released" rows are labelled. When the site's
`vulns.hide_low_nofix` is on (the default), an Ubuntu no-fix row with a known CVSS under 7 is
left out of the cards and the main tables, counted, and listed in Appendix G instead; one with no
CVSS stays in the main tables as "CVSS unknown" (unknown never becomes low). "Distro-patched,
unverified" rows (a distro-named banner the distro has likely patched) never reach the cards or
the main tables: they are counted and listed in Appendix H, one row per device, port and product
with every CVE id of that group, so a banner with 168 matches is one row and not 168 (item G1).
The count that announces Appendix H stays the number of CVE rows, grouped or not. Long tables show
the first TABLE_CAP rows and a count of the rest. The KB's feed dates (vulns.json
knowledge_base.line) are shown.
"""
from scanengine.text import plural
from scanengine.vulnkb.model import NOFIX, UNVERIFIED
from scanengine.vulnkb.nvd import NVD_NOTICE_TOU
from scanengine.vulns import UNREADABLE, VULNS_JSON

TABLE_CAP = 25
APPENDIX_CAP = 200
NOFIX_HIDE_BELOW = 7.0
SEVERITY_BANDS = ("critical", "high", "medium", "low", "unknown")
NOTICES = (NVD_NOTICE_TOU, "EPSS data: FIRST.org",
           "Known-exploited flags: CISA Known Exploited Vulnerabilities catalog.")


def label(row: dict) -> str:
    confidence, status = row.get("confidence"), row.get("status")
    if confidence == "banner":
        return ("banner, distro-patched, unverified" if status == UNVERIFIED
                else "banner (not confirmed)")
    if status == NOFIX:
        return f"{confidence}, no fix released"
    return str(confidence)


def band(cvss) -> str:
    if not isinstance(cvss, (int, float)) or isinstance(cvss, bool):
        return "unknown"
    return ("critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4
            else "low" if cvss > 0 else "unknown")


def _score(cvss) -> float:
    return float(cvss) if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else 0.0


def _max(values):
    nums = [v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return max(nums) if nums else None


CVSS_UNKNOWN = "CVSS unknown"


def _known(cvss) -> bool:
    return isinstance(cvss, (int, float)) and not isinstance(cvss, bool)


def hidden(row: dict, hide_low_nofix: bool) -> bool:
    cvss = row.get("cvss")
    return (hide_low_nofix and row.get("status") == NOFIX and _known(cvss)
            and cvss < NOFIX_HIDE_BELOW)


def cvss_label(cvss) -> str:
    return str(cvss) if _known(cvss) else CVSS_UNKNOWN


def _capped(rows: list, cap: int) -> dict:
    return {"rows": rows[:cap], "more": max(0, len(rows) - cap)}


def _device_name(device: dict) -> str:
    n = device.get("names") or {}
    return n.get("netbios") or n.get("rdp") or (n.get("tls") or [""])[0] or device["id"]


def _stage_counts(stage) -> dict:
    """The vulns step's own counts, as run.json holds them; {} for a run that recorded none."""
    counts = stage.counts if stage is not None else None
    return counts if isinstance(counts, dict) else {}


def vulns_context(rows: list[dict] | None, devices: list[dict], stage,
                  hide_low_nofix: bool, kb_as_of: str | None = None) -> dict | None:
    """None for a run from before the vulns step (no stage, no vulns.json): no section at all.
    `UNREADABLE` rows get a section that says the results cannot be read, which is a different fact
    from a lookup that did not happen."""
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
    product = {(d["id"], p.get("port")): p.get("product") or p.get("service") or "unknown"
               for d in by_id.values() for p in d.get("ports") or []}
    unverified = [r for r in rows if r.get("status") == UNVERIFIED]
    rest = [r for r in rows if r.get("status") != UNVERIFIED]
    shown = [r for r in rest if not hidden(r, hide_low_nofix)]
    low_nofix = [r for r in rest if hidden(r, hide_low_nofix)]

    def name(dev_id):
        d = by_id.get(dev_id)
        return _device_name(d) if d else dev_id

    def prod(r):
        return product.get((r.get("device"), r.get("port")), "unknown")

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
            k: by_product[0][k] for k in ("product", "devices", "cves")},
        "worst_cve": None if not by_cve else {
            k: by_cve[0][k] for k in ("cve", "cvss", "epss", "kev", "confidence")}}
    def place(r):
        return (str(r.get("device")), r.get("port") or 0, str(r.get("cve")))

    def listed(rs):
        return _capped([{"id": r.get("device"), "name": name(r.get("device")),
                         "port": r.get("port"), "product": prod(r), "cve": r.get("cve"),
                         "cvss": r.get("cvss"), "cvss_label": cvss_label(r.get("cvss")),
                         "kev": bool(r.get("kev")), "confidence": label(r)}
                        for r in sorted(rs, key=place)], APPENDIX_CAP)

    def unverified_groups(rs):
        """Appendix H's rows: one per device, port and product, so a distro-named banner carrying
        168 CVEs is a group of 168 ids and not 168 rows (item G1). Groups are ordered by the KEVs
        they carry, then by their highest CVSS, then in device order (`place`)."""
        grouped: dict[tuple, list[dict]] = {}
        for r in rs:
            grouped.setdefault((r.get("device"), r.get("port"), prod(r)), []).append(r)
        ordered = []
        for (dev, port_, product), group in grouped.items():
            kev = sorted({str(r.get("cve")) for r in group if r.get("kev")})
            top = _max(r.get("cvss") for r in group)
            order = (-len(kev), -_score(top), min(place(r) for r in group),
                     (str(dev), port_ or 0, str(product)))
            by_score = sorted(group, key=lambda r: (-_score(r.get("cvss")), str(r.get("cve"))))
            row = {"id": dev, "name": name(dev), "port": port_, "product": product,
                   "count": len(group), "max_cvss_label": cvss_label(top), "kev": kev,
                   "cves": [str(r.get("cve")) for r in by_score]}
            ordered.append((order, row))
        ordered.sort(key=lambda kv: kv[0])
        return _capped([row for _, row in ordered], APPENDIX_CAP)
    return {"status": status, "note": stage.reason if stage is not None else None,
            "total": len(rows), "shown": len(shown), "hidden_nofix": len(low_nofix),
            "unverified": len(unverified), "kb_as_of": kb_as_of,
            # no service had a product string or a CPE to match, so the empty tables below are not
            # a negative finding about the network (audit item 12)
            "nothing_to_match": _stage_counts(stage).get("services") == 0,
            "devices": len({r.get("device") for r in shown}),
            "kev": len({r.get("cve") for r in shown if r.get("kev")}),
            "banner": sum(1 for r in shown if r.get("confidence") == "banner"),
            "hide_low_nofix": hide_low_nofix, "cards": cards,
            "by_device": _capped(by_device, TABLE_CAP), "by_product": _capped(by_product, TABLE_CAP),
            "by_cve": _capped(by_cve, TABLE_CAP),
            "appendix_nofix": listed(low_nofix), "appendix_unverified": unverified_groups(unverified),
            "notices": list(NOTICES)}


def summary_point(v: dict | None) -> str | None:
    if not v or v.get("status") != "done" or "shown" not in v:
        return None
    text = (f"{plural(v['shown'], 'CVE')} matched on {plural(v['devices'], 'device')} "
            f"({v['kev']} known-exploited); "
            f"{v['banner']} from service banners only, not confirmed")
    if v.get("unverified"):
        text += f"; {v['unverified']} unverified, see Appendix H"
    if v["hidden_nofix"]:
        text += f"; {plural(v['hidden_nofix'], 'Ubuntu no-fix CVE')} below CVSS 7 in Appendix G"
    return text
