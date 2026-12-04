"""NEXT 354: a confirmed web-check (nuclei template) hit for a CVE that the run's knowledge base lists as known-exploited
(CISA KEV) becomes a finding, so it counts in the report's "Known-exploited CVEs, counted per device" figure and in Fix first.

The knowledge base decides, never the template's own tag (pen ruling 1). The vulns step has the store open, so it records
{cve: {kev, cvss}} for the CVEs the web hits name (`kb_part`, like hvwords.slp_kev); analyse reads that record once, before
findings.json is written (`apply`). A run whose KB has no KEV list gets no finding and one "not done" line: unknown is not
missed (W3). Words: the check matched and the device answered the way an affected device does; the score is NVD's, labelled so."""
from __future__ import annotations

from pathlib import Path

from scanengine.parsers import TAGS_MAX, nuclei_lines

RULE = "web-template-kev"                  # contains "kev": report_plan.KEV and plan.js mark the item known-exploited
TAG_MAX = TAGS_MAX                         # for the tests
NOT_DONE = ("Known-exploited check of the web checks' CVE matches: not done, no CISA known-exploited list in this scan's "
            "vulnerability data.")
LEVELS = ("critical", "high", "medium", "low")
NOT_DONE_SOME = ("Known-exploited check of the web checks' CVE matches: not done for some CVEs, no record of them in this "
                "scan's vulnerability data.")
CARRIED_SHOWN = 6                    # ids named in the carried-forward sentence; the rest are counted
CARRIED = "found in an earlier scan, carried forward"


def _hits(run_dir: Path) -> list[dict]:
    try:
        got, _ = nuclei_lines(Path(run_dir) / "nuclei.jsonl")
    except OSError:
        return []
    return [h for h in got if h.get("cve_ids") and h.get("ip")]


def kb_part(store, kb: dict | None, run_dir: Path) -> dict:
    """{"web_kev": {cve: {"kev": bool, "cvss": float|None}}} for the CVEs this run's web hits name, when the KB has KEV loaded
    (kb["kev"] dated); else {}: no KEV list, no record, and `apply` says the check was not done."""
    if not (isinstance(kb, dict) and kb.get("kev")):
        return {}
    out = {}
    for cve in sorted({c for h in _hits(run_dir) for c in h["cve_ids"]}):
        rec = store.get_cve(cve)
        score = getattr(rec, "cvss_score", None)
        ok = isinstance(score, (int, float)) and not isinstance(score, bool) and not getattr(rec, "rejected", False)
        out[cve] = {"kev": bool(store.is_kev(cve)), "cvss": float(score) if ok else None}
    return {"web_kev": out} if out else {}


def _band(cvss) -> str | None:
    """report_plan.level_of's bands (not imported: report_plan imports the vulns module this one serves)."""
    if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not cvss > 0:
        return None
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def _rating(cvss, template_levels: list[str]) -> tuple[str, str]:
    """(severity, the sentence saying where it came from): NVD's score first, then the template's own level, else medium."""
    nvd = _band(cvss)
    if nvd:
        return nvd, f"NVD rating {cvss} ({nvd})."
    if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) and cvss == 0:
        zero = "NVD gives it no severity score (0.0)"
    else:
        zero = "No NVD rating is held for it"
    own = [x for x in LEVELS if x in template_levels]
    if own:
        return own[0], f"{zero}, so this uses the check's own rating ({own[0]})."
    return "medium", f"{zero} and the check gave none, so this is rated medium because it is on that list."


def _finding(cve: str, rec: dict, rows: list[dict], devices: dict, names: dict) -> dict:
    all_carried: dict[str, bool] = {}         # device -> every hit that names it was carried (one pass: no scan of rows per device)
    for h in rows:
        for d in devices.get(h["ip"], ()):
            all_carried[d] = all_carried.get(d, True) and bool(h.get("carried_from"))
    ids = sorted(all_carried)
    sev, why = _rating(rec.get("cvss"), [str(h.get("severity") or "").lower() for h in rows])
    old = [i for i in ids if all_carried[i]]
    many = len(ids) > 1
    # NEXT 379 (354 nits): the plan may drop devices from this item (S1), so never 'these devices' over what is listed
    action = (f"The check for {cve} matched on {'each device named here' if many else 'this device'}: it answered the way an affected "
              f"device does. This flaw is on CISA's list of vulnerabilities attackers already use. {why} "
              "Update or replace the affected software as its vendor advises, then scan again to confirm.")
    if old:
        shown = ", ".join(old[:CARRIED_SHOWN]) + (f", and {len(old) - CARRIED_SHOWN} more" if len(old) > CARRIED_SHOWN else "")
        where = ("this device" if len(old) == 1 and len(ids) == 1 else old[0] if len(old) == 1
                 else "every device named here" if len(old) == len(ids) else f"{len(old)} of the devices this check matched on ({shown})")
        action += f" On {where} this was {CARRIED} (it was not re-checked in this scan)."
    return {"rule": RULE, "severity": sev, "title": f"The check for {cve} matched: a flaw attackers already use",
            "action": action, "cve": cve, "devices": [{"id": i, "name": names.get(i, "")} for i in ids]}


def apply(findings, devices: list, run_dir: Path, kb: dict | None) -> tuple[list, list[str]]:
    """(findings with one web-template-kev finding per known-exploited CVE any device's web check matched, the warnings to add).
    Hits on an address no device owns are dropped. No usable KEV record: no finding, NOT_DONE, only when a hit names a CVE."""
    if not isinstance(findings, list):
        return findings, []
    by_ip: dict = {}
    names: dict = {}
    for d in devices if isinstance(devices, list) else []:
        if isinstance(d, dict) and isinstance(d.get("id"), str):
            for ip in d.get("ips") or []:
                by_ip.setdefault(ip, set()).add(d["id"])
            n = d.get("names") if isinstance(d.get("names"), dict) else {}
            names[d["id"]] = next((x for x in (n.get("netbios"), n.get("rdp"), *(n.get("tls") or [])) if x), "")
    hits = [h for h in _hits(run_dir) if h["ip"] in by_ip]
    if not hits:
        return findings, []
    known = kb.get("web_kev") if isinstance(kb, dict) and kb.get("kev") else None
    if not isinstance(known, dict):
        return findings, [NOT_DONE]
    out, missing = [], False
    by_cve: dict[str, list] = {}        # one pass over the hits, not one per CVE
    for h in hits:
        for c in h["cve_ids"]:
            by_cve.setdefault(c, []).append(h)
    for cve in sorted(by_cve):
        rec = known.get(cve)
        if not isinstance(rec, dict) or type(rec.get("kev")) is not bool:
            missing = True
        elif rec["kev"]:
            out.append(_finding(cve, rec, by_cve[cve], by_ip, names))
    return list(findings) + out, [NOT_DONE_SOME] if missing else []
