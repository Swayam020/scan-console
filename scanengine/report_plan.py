"""The Fix-first plan for the report (NEXT 168, plan sections 1 and 8 C2): a line-for-line port of the console's ONE plan,
app/static/ui/pages/plan.js `buildPlan`, plus the reach count fix.js `planData` draws its headline from. The console and the
report must rank the same fixes in the same order, so tests/test_report_plan_parity_node.py runs the real chain (feedview
snapshot, feed.js, model.js, plan.js, fix.js) in node on fixture runs and compares it with this module, item by item.

Order (Swayam 24 Nov: "Confirmed first"): 1 confirmed known-exploited, 2 confirmed critical/high, 3 not-confirmed
known-exploited, 4 the rest, by level. Ties: level, then confirmed before not confirmed, then devices reached.

Read from the run's own files only (inventory.json, findings.json, the vulnerability rows): no figure is invented. "Open
problems" in the report is `len(build_plan(...).items)`, the count the console's Home shows (home.js: buildPlan(...).length).
Text stays as the engine wrote it: the console's loopback clientText is the identity without the analyst bundle, and the
report v1 prints titles and actions verbatim."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanengine import devname, report_vulns
from scanengine.rules import SEVERITIES

LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0, "info": 0, "none": -1}
FIX_LINE = "Update the affected product to a version that fixes this CVE."   # model.js FIX_LINE
FIX_LINE_MANY = "Update the affected product to a version that fixes these CVEs."   # model.js FIX_LINE_MANY (item 4 #23)
# NEXT 325: a confirmed row whose status says no fix is released yet is never told to update (model.js NOFIX_*, fixLine)
NOFIX_WATCH = ("watch the operating system vendor's security notices, and limit who can reach the service until a fix is "
               "out.")
NOFIX_LINE = f"No fix is released yet for this CVE: {NOFIX_WATCH}"
NOFIX_LINE_MANY = f"No fix is released yet for these CVEs: {NOFIX_WATCH}"
REACH_CAP = 6                                                                # fix.js: items.slice(0, 6)
# model.js GENERATED; JS `$` is the string's end (\Z here) and JS `\b` is ASCII (re.ASCII)
GENERATED = re.compile(r"auto_generated|_certificate\Z|^localhost(\.|\Z)|^(default|self-signed)\b", re.I | re.ASCII)
BANNER = re.compile(r"banner", re.I)
KEV = re.compile(r"kev", re.I)


def is_no_fix(row: dict) -> bool:
    """model.js isNoFix: a confirmed row whose status says no fix is released yet (frame.js cveFixLines' NOFIX)."""
    return tier_of(row) == "confirmed" and row.get("status") == report_vulns.NOFIX


def fix_line(rows: list) -> str:
    """model.js fixLine: what to do about one plan group, from its rows. No no-fix row: FIX_LINE (one CVE) or FIX_LINE_MANY;
    every row no-fix: NOFIX_LINE or NOFIX_LINE_MANY; some: update where a fix is released and name how many CVEs have a
    no-fix row (on at least one device)."""
    cves, nofix = [], []
    for r in rows:
        if r.get("cve") not in cves:
            cves.append(r.get("cve"))
        if is_no_fix(r) and r.get("cve") not in nofix:
            nofix.append(r.get("cve"))
    n, k = len(cves), len(nofix)
    if not k:
        return FIX_LINE_MANY if n > 1 else FIX_LINE
    if all(is_no_fix(r) for r in rows):
        return NOFIX_LINE_MANY if n > 1 else NOFIX_LINE
    which = ("this CVE has" if n == 1 else "each of these CVEs has" if k == n
             else f"{k} of these {n} CVEs {'has' if k == 1 else 'have'}")
    return f"Update the affected product where a fix is released; {which} no fix released yet on at least one device: {NOFIX_WATCH}"


WEB_KEV_RULE = "web-template-kev"              # webkev.RULE (plan.js WEB_KEV_RULE)
KEV_CONFIRMED_RULE = "vuln-kev-confirmed"     # plan.js KEV_CONFIRMED_RULE: the rule finding over the confirmed kev rows


def kev_list_missing(kb) -> bool:
    """plan.js/model.js kevListMissing: the run's knowledge base was loaded (an object) but holds no CISA KEV list, so a count of
    known-exploited problems is "not checked", never 0. No KB object at all is the existing "vulnerability lookup not run" case."""
    return isinstance(kb, dict) and not kb.get("kev")


def kev_fixes(items: list) -> int:
    """plan.js items.kevFixes: the plan's fixes that clear a flaw attackers already use (NEXT 325b: a group or the
    vuln-kev-confirmed finding with no fix released is no such fix, nor is a group whose kev rows all lack one).
    NEXT 641a r4: only confirmed-tier KEV (confirmedKev) counts, not possible (banner-only)."""
    return sum(1 for it in items if it.kevfix)


def kev_held(items: list) -> int:
    """plan.js items.kevHeld: confirmed KEV plan problems with no fix released yet for their known-exploited flaws.
    NEXT 641a r4: only confirmed-tier KEV (confirmedKev) counts, not possible (banner-only) ones."""
    return sum(1 for it in items if it.confirmedKev and not it.kevfix)


def kev_possible(items: list) -> int:
    """plan.js items.kevPossible: the plan's possible-tier (likely, or a version banner alone) KEV items that a fix clears,
    each item in at most one bucket (NEXT 641a r4/r5: a confirmed-tier KEV item is is-for or held, never possible; a banner
    item whose KEV rows all have no fix released is in no bucket)."""
    return sum(1 for it in items if it.possibleKev)


def _kev_fixable(row: dict) -> bool:
    """A KEV row a fix clears: any row but one whose status says no fix is released yet (NEXT 641a r5). is_no_fix checks
    the tier too; a likely or banner row keeps no-fix status here, so a possible KEV with no fix is in no bucket."""
    return row.get("status") != report_vulns.NOFIX


def kev_pair_set(items: list, extra=()) -> set:
    """NEXT 366: plan.js items.kevPairs: the known-exploited CVEs the plan represents, each counted once per device.

    Not the fix-line count: a CVE on two devices is 2, two CVEs on one device are 2, and the
    vuln-kev-confirmed finding + the version group for one CVE on one device is 1. `extra` carries
    (device, CVE) pairs the banner drop removed from a plan item: the CVE is still on that device.

    A finding that names no CVE (vuln-kev-confirmed / vuln-kev-banner, which the engine raises over
    the very rows the plan groups) adds nothing where a row already counts its flaw; any other KEV
    finding is its own flaw once per device.
    """
    extra = set(extra)
    rows = set()
    for it in items:
        for r in it.rows:
            if r.get("kev"):
                rows.add((r.get("device"), r.get("cve") or f"row:{it.key}"))
    out = set(rows) | extra
    covered = {d for d, _ in out}
    row_rules = {f"f:{KEV_CONFIRMED_RULE}", "f:vuln-kev-banner"}
    for it in items:
        if not (it.kev and it.kind == "finding"):
            continue
        for d in it.devs:
            if it.cves:
                out.add((d, it.cves[0]))
            elif it.key in row_rules:
                if d not in covered:
                    out.add((d, f"finding:{it.key}"))
            else:
                out.add((d, f"finding:{it.key}"))
    return out


def kev_pairs(items: list, extra=()) -> int:
    """The count the figure prints: len(kev_pair_set)."""
    return len(kev_pair_set(items, extra))


def rank_of(level) -> int:
    return LEVEL_RANK.get(level, 0) if isinstance(level, str) else 0


def level_of(cvss) -> str:
    """model.js levelOf: the report's CVSS bands; no score (or not a number) is 'unknown'."""
    if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not cvss > 0:
        return "unknown"
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def tier_of(row: dict) -> str:
    """catalog.js tierOf: report_vulns.tier, the one rule (R0 carry, VULN-ACCURACY-29N: every set-apart status and any banner
    row is possible, so a banner-only CVE is no plan item, as on the console)."""
    return report_vulns.tier(row)


def name_of(rec: dict) -> str:
    """feed.js bestName/refresh + model.js nameOf: a device's short name, else its address."""
    # NEXT 397 follow-up (nit N3): devname.best_name is the one reader, called unconditionally. It already treats a
    # malformed string `tls` as no certificate name (as feed.js bestName's Array.isArray guard does), so a NetBIOS/RDP
    # name still wins; the old first-letter quirk for a string tls was a parity artefact of the old JS and is gone there.
    best = devname.best_name(rec)
    ip = rec.get("id")
    label = best or ip
    if label and label != ip and not GENERATED.search(str(label)) and len(str(label).encode("utf-16-le")) // 2 <= 40:   # JS length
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
    prods: list = field(default_factory=list)       # NEXT 506: short title forms, one per raw product key
    # NEXT 506 r1 (review 4e50552f minor): the full product text per raw key (productText), the
    # fallback title when two raw package strings share one short form
    fulls: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    sure_at: str | None = None
    nofix: bool = False            # NEXT 325b: a CVE group whose every row has no fix released yet
    kevfix: bool = False           # NEXT 325b r1: making it fixes a flaw attackers already use (plan.js it.kevfix)
    confirmedKev: bool = False      # NEXT 641a r4: any KEV row is confirmed-tier (vs possible/banner-only)
    possibleKev: bool = False       # NEXT 641a r5: a possible-tier KEV row a fix clears, and not a confirmed-tier item (plan.js it.possibleKev)


@dataclass
class Plan:
    items: list
    info: list
    kev_pairs: int = 0            # NEXT 366/499: the known-exploited CVEs, counted per device (plan.js items.kevPairs)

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


def _port_text(value) -> str:
    """model.js portText: a port number as text, else an em dash."""
    return str(value) if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else "\u2014"


def _js(value) -> str:
    """String(value) as JS gives it, for the keys and words the plan builds from engine values."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _text(value) -> str:
    """model.js clientText's identity: String(s ?? '')."""
    return "" if value is None else _js(value)


def plan_inputs(run, devices, rows, vctx) -> tuple[list, list]:
    """What the console's plan sees of a run, from its files, with feedview's own gates (app/feedview.py snapshot):
    - a device is a dict with a string id; its ports are the dict entries of its port list;
    - a port's service/product/version and the device's names reach the plan only when the host is not fragile and the
      versions step is shown (finished done/partial, or the run records no stages / is an import); otherwise a port is
      its number and protocol only (the ports step shown), or nothing;
    - vulnerability rows reach it only when the vulns step is missing or done/partial AND the vulnerability context gave
      totals (`vctx`, the vulns_context answer the caller already has, or None when it failed); else none: no CVE fix the
      console does not show.
    `run` is the run's RunState (scanengine.run): its state and each stage's state word are read here, so a caller cannot
    hand in the wrong shape and lose the gates silently (step-2 re-read S1): a stage that is not a StageState is refused."""
    stage_states = {}
    for name, st in run.stages.items():
        if not isinstance(getattr(st, "state", None), str):
            raise TypeError(f"plan_inputs: stage {name!r} is not a StageState")
        stage_states[name] = st.state
    run_state = run.state
    rows_ok = isinstance(vctx, dict) and isinstance(vctx.get("totals"), dict)
    def shown(stage):
        st = stage_states.get(stage)
        if st is None:
            return run_state == "imported" or not stage_states
        return st in ("done", "partial")
    out = []
    for d in devices or []:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str):
            continue
        ports = [p for p in d.get("ports") or [] if isinstance(p, dict)]
        fragile = d.get("fragile") is True
        view = {"id": d["id"], "fragile": fragile, "names": None, "ports": []}
        if not fragile and ports and shown("versions"):
            view["ports"] = [{k: p.get(k) for k in ("port", "proto", "service", "product", "version")} for p in ports]
            view["names"] = d.get("names")
        elif ports and shown("ports"):
            view["ports"] = [{"port": p.get("port"), "proto": p.get("proto")} for p in ports]
        out.append(view)
    vstate = stage_states.get("vulns")
    ran = vstate is None or vstate in ("done", "partial")
    shown_rows = [r for r in rows if isinstance(r, dict)] if (ran and rows_ok and isinstance(rows, list)) else []
    return out, shown_rows


def _severity(value) -> str:
    """feedview._severity then feed.js severityKey: one of the engine's severities, else 'unknown' (never dropped)."""
    return value if isinstance(value, str) and value in SEVERITIES else "unknown"


def _same(a, b) -> bool:
    """JS ===: a bool is never a number."""
    return type(a) is type(b) and a == b if isinstance(a, bool) or isinstance(b, bool) else a == b


def build_plan(devices: list, findings: list, rows: list) -> Plan:
    """plan.js buildPlan over the plan's view of the run (`plan_inputs`: devices and rows as the console sees them) and the
    findings. Rows are filtered to the headline rows (confirmed + likely) here, as feed.js does."""
    by_id = {d.get("id"): d for d in devices or [] if isinstance(d, dict)}
    by_key: dict[str, Item] = {}
    info: dict[str, Item] = {}
    _finding_items(findings, rows, by_id, by_key, info)
    _row_items(rows, by_id, by_key)
    _sure_from_rows(by_key)
    vuln_devs = _covered_vuln_devices(by_key, rows, by_id)
    _drop_covered_banners(by_key, vuln_devs)
    items = list(by_key.values())
    _set_item_text(items, rows)
    _disambiguate_titles(items)
    items.sort(key=lambda x: (_tier(x), -rank_of(x.level), -int(x.sure), -len(x.devs)))     # stable, as Array.sort
    banner_pairs = _banner_pairs(rows, by_id)
    return Plan(items=items, info=list(info.values()), kev_pairs=len(kev_pair_set(items, banner_pairs)))


def _tier(x: Item) -> int:
    return 1 if x.kev and x.sure else 2 if x.sure and rank_of(x.level) >= 3 else 3 if x.kev else 4


def _finding_items(findings, rows, by_id, by_key, info) -> None:
    """plan.js buildPlan's rule-finding pass: one item per rule (per CVE where the finding names one)."""
    # NEXT 354 S1: a device whose confirmed/likely kev row lists a CVE is already in that CVE's vuln item; a web-template-kev
    # finding for the same CVE skips it (plan.js kevRows)
    kev_rows = {(r.get("device"), r.get("cve")) for r in rows or [] if isinstance(r, dict) and r.get("kev")
                and r.get("device") in by_id and tier_of(r) in ("confirmed", "likely")}
    for f in findings or []:                                        # rule findings
        if not isinstance(f, dict):
            continue
        sev = _severity(f.get("severity"))
        key = f"f:{_js(f.get('rule') or f.get('title'))}"
        if isinstance(f.get("cve"), str):                           # NEXT 354: one plan item per CVE (plan.js: f.cve)
            key += f":{f['cve']}"
        tgt = info if sev == "info" else by_key
        it = tgt.get(key) or Item(key=key, kind="finding", level=sev, sure=True,
                                  kev=bool(KEV.search(_js(f.get("rule")) if f.get("rule") else "")),
                                  title=_text(f.get("title")), text=_text(f.get("action")))
        # NEXT 641a r5: web-template-kev and vuln-kev-confirmed findings have confirmedKev=True
        if it.kev and not BANNER.search(it.key):
            it.confirmedKev = True
        skip = isinstance(f.get("cve"), str) and f.get("rule") == WEB_KEV_RULE
        for d in f.get("devices") or []:
            d = d if isinstance(d, dict) else {}                    # JS reads d.id of a non-object as undefined
            if skip and (d.get("id"), f["cve"]) in kev_rows:
                continue
            dv = by_id.get(d.get("id"))
            it.devs[d.get("id")] = name_of(dv) if dv else (d.get("name") or d.get("id"))
        # NEXT 366: a rule finding about one CVE (web-template-kev) carries that CVE in the plan item, so the
        # per-CVE/device figure reads it without matching the title; the JS twin's cves set holds it too
        if isinstance(f.get("cve"), str) and f["cve"] not in it.cves:
            it.cves.append(f["cve"])
        if it.devs or not skip:                                     # S1: every device covered by a kev row: no item
            tgt[key] = it


def _row_items(rows, by_id, by_key) -> None:
    """plan.js buildPlan's CVE-row pass: group confirmed/likely CVE matches by the fix that clears them."""
    for r in rows or []:                                            # CVE matches grouped by the fix that clears them
        if not isinstance(r, dict) or tier_of(r) not in ("confirmed", "likely"):
            continue
        v = by_id.get(r.get("device"))
        if v is None:
            continue
        p = next((x for x in v.get("ports") or [] if _same(x.get("port"), r.get("port"))), None)
        # NEXT 397: a port with no product reads by its number, never nmap's service name (on such a port it is often only nmap's
        # guess from the port number, "jgroups" for 7800); twin of plan.js. The key/group keeps the raw product; the title
        # shows it once (NEXT 506: prods).
        prod = (" ".join(_js(x) for x in (p.get("product"), p.get("version")) if x) or f"Service on port {_port_text(p.get('port'))}"
                ) if p else ""
        shown = (report_vulns.short_product(p, service=False) or f"Service on port {_port_text(p.get('port'))}") if p else ""
        # NEXT 506 r1: the full product text for this raw key, the fallback when its short collides
        full = (report_vulns.product_text(p) or f"Service on port {_port_text(p.get('port'))}") if p else ""
        key = f"v:{prod or 'the affected software'}"
        lv = level_of(r.get("cvss"))
        it = by_key.get(key) or Item(key=key, kind="vuln", level="unknown", sure=False, kev=False, title="", text=FIX_LINE)
        if rank_of(lv) > rank_of(it.level):
            it.level = lv
        it.kev = it.kev or bool(r.get("kev"))
        # NEXT 641a r4: confirmedKev = any KEV row is confirmed-tier
        if r.get("kev") and tier_of(r) == "confirmed":
            it.confirmedKev = True
        if tier_of(r) == "confirmed":
            it.sure_at = lv if rank_of(lv) > rank_of(it.sure_at or "unknown") else (it.sure_at or lv)
        it.devs[v.get("id")] = name_of(v)
        if r.get("cve") not in it.cves:
            it.cves.append(r.get("cve"))
        # paired: fulls[i] is the full product text of prods[i] (the fallback title), never misaligned
        if shown and shown not in it.prods:
            it.prods.append(shown)
            it.fulls.append(full)
        it.rows.append(r)
        by_key[key] = it


def _sure_from_rows(by_key) -> None:
    """A vuln item is confirmed when a confirmed row reaches the item's own level."""
    for it in by_key.values():
        if it.kind == "vuln":
            it.sure = bool(it.sure_at) and rank_of(it.sure_at) >= rank_of(it.level)


def _covered_vuln_devices(by_key, rows, by_id) -> set:
    """Devices whose CVE matches cover the banner-only finding (same software)."""
    # a device with CVE matches in the plan covers its banner-only finding (the same software); NEXT 354 MF2 + NEXT 379: a kept
    # web check hit covers it only when it names every banner-only KEV CVE on that device (another CVE is another flaw)
    vuln_devs = {d for it in by_key.values() if it.kind == "vuln" for d in it.devs}
    web_cves: dict = {}
    for it in by_key.values():
        if it.key.startswith(f"f:{WEB_KEV_RULE}:"):
            for d in it.devs:
                web_cves.setdefault(d, set()).add(it.key[len(f"f:{WEB_KEV_RULE}:"):])
    banner_cves: dict = {}
    for r in rows or []:
        if (isinstance(r, dict) and r.get("kev") and r.get("confidence") == "banner" and r.get("device") in by_id
                and tier_of(r) == "possible"):                     # plan.js reads v.possible (379 review SHOULD-1)
            banner_cves.setdefault(r.get("device"), set()).add(r.get("cve"))
    vuln_devs |= {d for d, cves in web_cves.items() if banner_cves.get(d) and banner_cves[d] <= cves}
    return vuln_devs


def _drop_covered_banners(by_key, vuln_devs) -> None:
    """Drop a banner-only finding its covered devices no longer need; the rest stay, un-confirmed."""
    for k, it in list(by_key.items()):                              # a banner-only finding covered by the CVE matches
        if it.kind == "finding" and BANNER.search(it.key) and it.devs and all(d in vuln_devs for d in it.devs):
            del by_key[k]
    for it in by_key.values():
        if it.kind == "finding" and BANNER.search(it.key):
            it.sure = False
            it.confirmedKev = False  # NEXT 641a r4: banner-only KEV is not confirmed-tier


def _set_item_text(items, rows) -> None:
    """Titles, fix lines, nofix/kevfix flags for the plan items (plan.js twin)."""
    for it in items:
        if it.kind == "vuln":
            pr, n = it.prods, len(it.cves)
            if it.text == FIX_LINE:                                 # plan.js: one CVE or many (item 4 #23), no fix released (325)
                it.text = fix_line(it.rows)
            it.nofix = bool(it.rows) and all(is_no_fix(r) for r in it.rows)   # plan.js it.nofix
            it.kevfix = any(r.get("kev") and tier_of(r) == "confirmed" and not is_no_fix(r) for r in it.rows)   # NEXT 641a: only confirmed-tier KEV counts as "attackers already use"
            # NEXT 641a r5: possible = a likely-tier (the only non-confirmed tier a row item holds) KEV row a fix clears,
            # and only when the item has no confirmed-tier KEV row (one bucket per item)
            it.possibleKev = (it.kev and not it.confirmedKev
                              and any(r.get("kev") and tier_of(r) != "confirmed" and _kev_fixable(r) for r in it.rows))
            head = (" and ".join(pr[:2]) + (f" and {len(pr) - 2} more" if len(pr) > 2 else "")) if pr else "Affected software"
            it.title = f"{head}: {n} {'known vulnerability' if n == 1 else 'known vulnerabilities'}"
        else:
            if it.key == f"f:{KEV_CONFIRMED_RULE}":                    # r1 MUST-1: its rows are the confirmed kev rows
                kr = [r for r in rows or [] if isinstance(r, dict) and r.get("device") in it.devs and r.get("kev")
                      and tier_of(r) == "confirmed"]
                it.nofix = bool(kr) and all(is_no_fix(r) for r in kr)
                # NEXT 641a r4: vuln-kev-confirmed has confirmedKev=True
                it.confirmedKev = bool(kr)
            elif it.kev and not BANNER.search(it.key):
                # NEXT 641a r4: other non-banner KEV findings (web-template-kev) have confirmedKev=True
                it.confirmedKev = True
            elif it.kev:                                               # NEXT 641a r5: the banner-only KEV finding is possible
                kr = [r for r in rows or [] if isinstance(r, dict) and r.get("device") in it.devs and r.get("kev")
                      and tier_of(r) == "possible"]
                # ... unless every banner KEV row behind it says no fix is released yet: then it is in no bucket
                it.possibleKev = not kr or any(_kev_fixable(r) for r in kr)
            # NEXT 641a r4: only confirmed-tier KEV (confirmedKev) counts as "attackers already use"
            it.kevfix = it.confirmedKev and not it.nofix


def _disambiguate_titles(items) -> None:
    """NEXT 506 r1 (review 4e50552f minor): two raw package strings can share one short title
    ("OpenSSH 9.6p1" for 3ubuntu13.15 and 3ubuntu13.14). An item whose short form is another item's
    falls back to its full product text at that position, so the two lines never read identically
    (plan.js twin). Grouping/keys are untouched."""
    short_count: dict[str, int] = {}
    for it in items:
        if it.kind == "vuln":
            for s in it.prods:
                short_count[s] = short_count.get(s, 0) + 1
    for it in items:
        if it.kind != "vuln":
            continue
        titles = [full if short_count.get(short, 0) > 1 and full else short
                  for short, full in zip(it.prods, it.fulls, strict=True)]
        head = (" and ".join(titles[:2]) + (f" and {len(titles) - 2} more" if len(titles) > 2 else ""
                                            )) if titles else "Affected software"
        it.title = f"{head}: {len(it.cves)} {'known vulnerability' if len(it.cves) == 1 else 'known vulnerabilities'}"


def _banner_pairs(rows, by_id) -> set:
    """NEXT 366: a banner-only KEV row whose banner item was dropped above is still one KEV CVE on its device. Only rows that
    can actually raise vuln-kev-banner count (its rule reads confidence=banner and a non-set-apart status: not ruled out,
    not unverified/client-side/disputed), matching the rule's own gates."""
    return {(r.get("device"), r.get("cve")) for r in rows or []
            if isinstance(r, dict) and r.get("kev") and r.get("cve") and r.get("confidence") == "banner"
            and r.get("device") in by_id and r.get("status") != report_vulns.RULED_OUT
            and not (r.get("status") in report_vulns.POSSIBLE_STATUSES
                     and r.get("status") != report_vulns.BANNER_ONLY)}
