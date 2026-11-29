"""The Fix-first plan for the report (NEXT 168, plan sections 1 and 8 C2): a line-for-line port of the console's ONE plan,
app/static/ui/pages/plan.js `buildPlan`, plus the reach count fix.js `planData` draws its headline from. The console and the
report must rank the same fixes in the same order, so tests/test_report_plan_parity_node.py runs the real chain (feedview
snapshot, feed.js, model.js, plan.js, fix.js) in node on one fixture run and compares it with this module, item by item.

Order (Swayam 24 Nov: "Confirmed first"): 1 confirmed known-exploited, 2 confirmed critical/high, 3 not-confirmed
known-exploited, 4 the rest, by level. Ties: level, then confirmed before not confirmed, then devices reached.

Read from the run's own files only (inventory.json, findings.json, the vulnerability rows): no figure is invented. "Open
problems" in the report is `len(build_plan(...).items)`, the count the console's Home shows (home.js: buildPlan(...).length).
Text stays as the engine wrote it: the console's loopback clientText is the identity without the analyst bundle, and the
report v1 prints titles and actions verbatim."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanengine.rules import SEVERITIES

LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0, "info": 0, "none": -1}
FIX_LINE = "Update the affected product to a version that fixes this CVE."   # model.js FIX_LINE
REACH_CAP = 6                                                                # fix.js: items.slice(0, 6)
GENERATED = re.compile(r"auto_generated|_certificate$|^localhost(\.|$)|^(default|self-signed)\b", re.I)   # model.js
BANNER = re.compile(r"banner", re.I)
KEV = re.compile(r"kev", re.I)


def rank_of(level) -> int:
    return LEVEL_RANK.get(level, 0) if isinstance(level, str) else 0


def level_of(cvss) -> str:
    """model.js levelOf: the report's CVSS bands; no score (or not a number) is 'unknown'."""
    if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not cvss > 0:
        return "unknown"
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def tier_of(row: dict) -> str:
    """catalog.js tierOf."""
    if row.get("status") == "fixed by distro backport":
        return "ruled_out"
    if row.get("status") == "distro-patched, unverified":
        return "possible"
    if row.get("confidence") in ("distro", "authenticated"):
        return "confirmed"
    return "likely"


def name_of(rec: dict) -> str:
    """feed.js bestName/refresh + model.js nameOf: a device's short name, else its address."""
    names = rec.get("names") if isinstance(rec.get("names"), dict) else {}
    tls = names.get("tls") if isinstance(names.get("tls"), list) else []
    best = names.get("netbios") or names.get("rdp") or (tls[0] if tls else "") or ""
    ip = rec.get("id")
    label = best or ip
    if label and label != ip and not GENERATED.search(str(label)) and len(str(label)) <= 40:
        return label
    return ip


@dataclass
class Item:
    key: str
    kind: str                       # 'finding' | 'vuln'
    level: str
    sure: bool
    kev: bool
    title: str
    text: str
    devs: dict = field(default_factory=dict)        # device id -> short name, in the order first met
    cves: list = field(default_factory=list)         # insertion-ordered set
    prods: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    sure_at: str | None = None


@dataclass
class Plan:
    items: list
    info: list

    def reach(self, cap: int = REACH_CAP) -> dict:
        """fix.js planData: the cumulative devices the first `cap` fixes reach, and every device the plan names."""
        seen: dict = {}
        steps = []
        for it in self.items[:cap]:
            add = 0
            for d in it.devs:
                if d not in seen:
                    seen[d] = True
                    add += 1
            steps.append({"key": it.key, "add": add, "cum": len(seen)})
        everyone = {d for it in self.items for d in it.devs}
        return {"steps": steps, "all": len(everyone)}


def _severity(value) -> str:
    """feedview._severity then feed.js severityKey: one of the engine's severities, else 'unknown' (never dropped)."""
    return value if isinstance(value, str) and value in SEVERITIES else "unknown"


def build_plan(devices: list, findings: list, rows: list) -> Plan:
    """plan.js buildPlan over the run's inventory, findings and vulnerability rows (the headline rows: confirmed + likely)."""
    by_id = {d.get("id"): d for d in devices or [] if isinstance(d, dict)}
    by_key: dict[str, Item] = {}
    info: dict[str, Item] = {}
    for f in findings or []:                                        # rule findings
        if not isinstance(f, dict):
            continue
        sev = _severity(f.get("severity"))
        key = f"f:{f.get('rule') or f.get('title')}"
        tgt = info if sev == "info" else by_key
        it = tgt.get(key) or Item(key=key, kind="finding", level=sev, sure=True, kev=bool(KEV.search(f.get("rule") or "")),
                                  title=str(f.get("title") or ""), text=str(f.get("action") or ""))
        for d in f.get("devices") or []:
            dv = by_id.get(d.get("id"))
            it.devs[d.get("id")] = name_of(dv) if dv else (d.get("name") or d.get("id"))
        tgt[key] = it
    for r in rows or []:                                            # CVE matches grouped by the fix that clears them
        if not isinstance(r, dict) or tier_of(r) not in ("confirmed", "likely"):
            continue
        v = by_id.get(r.get("device"))
        if v is None:
            continue
        p = next((x for x in v.get("ports") or [] if x.get("port") == r.get("port")), None)
        prod = (" ".join(str(x) for x in (p.get("product"), p.get("version")) if x) or p.get("service") or "") if p else ""
        key = f"v:{prod or 'the affected software'}"
        lv = level_of(r.get("cvss"))
        it = by_key.get(key) or Item(key=key, kind="vuln", level="unknown", sure=False, kev=False, title="", text=FIX_LINE)
        if rank_of(lv) > rank_of(it.level):
            it.level = lv
        it.kev = it.kev or bool(r.get("kev"))
        if tier_of(r) == "confirmed":
            it.sure_at = lv if rank_of(lv) > rank_of(it.sure_at or "unknown") else (it.sure_at or lv)
        it.devs[v.get("id")] = name_of(v)
        if r.get("cve") not in it.cves:
            it.cves.append(r.get("cve"))
        if prod and prod not in it.prods:
            it.prods.append(prod)
        it.rows.append(r)
        by_key[key] = it
    for it in by_key.values():
        if it.kind == "vuln":
            it.sure = bool(it.sure_at) and rank_of(it.sure_at) >= rank_of(it.level)
    vuln_devs = {d for it in by_key.values() if it.kind == "vuln" for d in it.devs}
    for k, it in list(by_key.items()):                              # a banner-only finding covered by the CVE matches
        if it.kind == "finding" and BANNER.search(it.key) and it.devs and all(d in vuln_devs for d in it.devs):
            del by_key[k]
    for it in by_key.values():
        if it.kind == "finding" and BANNER.search(it.key):
            it.sure = False
    items = list(by_key.values())
    for it in items:
        if it.kind == "vuln":
            pr, n = it.prods, len(it.cves)
            head = (" and ".join(pr[:2]) + (f" and {len(pr) - 2} more" if len(pr) > 2 else "")) if pr else "Affected software"
            it.title = f"{head}: {n} {'known vulnerability' if n == 1 else 'known vulnerabilities'}"

    def tier(x: Item) -> int:
        return 1 if x.kev and x.sure else 2 if x.sure and rank_of(x.level) >= 3 else 3 if x.kev else 4
    items.sort(key=lambda x: (tier(x), -rank_of(x.level), -int(x.sure), -len(x.devs)))     # stable, as Array.sort
    return Plan(items=items, info=list(info.values()))
