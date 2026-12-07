"""The main report's own figures (NEXT 168 report v2, plan sections 1, 7, 8 and 9): what pages 1-8 add to today's context,
counted from the same run files, never typed in.

- `plan`: the console's one Fix-first plan (report_plan, gated as feedview gates it), its count of open problems (Home's
  count: one per fix), the known-exploited count when the vulnerability check ran, the reach line fix.js draws, and Home's
  headline cases word for word.
- `areas`: the eight areas (area_words, the console's own answer, with all three stage files).
- `glance`: the page-2 figures, each with what it means for the reader (Swayam 29 Nov 16:51: every number says what it
  is, why it matters, what to do).
- `network`: page 6, the devices by the site's scope ranges, each with its name, address, type and worst problem; a
  fragile device says why it was left alone; a device the vulnerability check did not reach is never shown as fine.

Titles and actions are in client words (plan section 9, S3: client_text, as on the LAN console); the verbatim words stay
beside them (`title_raw`) for the annex."""
from __future__ import annotations

import re
from collections import Counter
from datetime import date, datetime
from pathlib import Path

from scanengine import report_plan
from scanengine.area_words import CHECKED, NOT_CHECKED, PARTLY, PLAIN_REASON, RECORDED, _not_checked_reason, area_words
from scanengine.client_words import client_text
from scanengine.scope import parse_ipv4
from scanengine.earlier_roles import NOT_IDENTIFIED, label_of
from scanengine import roles as role_rules
from scanengine.roles import UNKNOWN, likely_role, unknown_reason
from scanengine.unclassified import device_role
from scanengine import report_vulns
from scanengine.report_vulns import _device_name
from scanengine.vulns import UNREADABLE

WORDS = ("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve")
SHORT = ("stopped", "partial", "interrupted", "failed")            # home.js SHORT_WORD's keys
STOP_NOTE = {"stopped": "The scan was stopped before it finished. The results are partial.",    # feed.js notes
             "interrupted": "The scan was interrupted before it finished. The results are partial."}
# the eight areas a scan checks, in the design's order, with the words a reader knows them by (the SIEM is apart: optional)
AREAS = (("devices", "Finding devices"), ("ports", "Open ports"), ("services", "Services and versions"),
         ("smb", "Windows file sharing"), ("web", "Web pages"), ("tls", "Encryption (SSL / TLS)"),
         ("ssh", "Remote sign-in (SSH)"), ("vulns", "Known vulnerabilities"))
LEVEL_WORD = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unknown": "No score"}
WORST_ORDER = ("critical", "high", "medium", "low", "unknown", "nothing", "nothing_partly", "not_fully",
               "fragile", "unchecked")
WORST_WORD = {**LEVEL_WORD, "nothing": "Nothing found", "nothing_partly": "Nothing found in what was checked",
              "not_fully": "Not fully checked", "fragile": "Left alone", "unchecked": "Not checked"}
# what a level means for the reader, and what to do: the report's own plain words (new in v2, plan section 9)
LEVEL_MEANS = {
    "critical": "An attacker who reaches this device could take it over or reach its data. Fix it first.",
    "high": "A serious weakness an attacker could use. Fix it soon.",
    "medium": "A weakness that helps an attacker who is already inside the network. Plan the fix.",
    "low": "A small weakness. Fix it when convenient.",
    "info": "Low risk on its own; act on it if it is not meant to be there.",
    "unknown": "The vulnerability lists give it no score yet. Check it with the vendor's advice.",
}
# a rule whose level text would misread it (review 9c37341d item 7, the pen: level text + this override until a per-rule
# `means:` field exists): the SIEM-agent rules are monitoring gaps, and say so in section 6's own words
SIEM_MEANS = "A device the SIEM does not see cannot raise an alert when it is attacked."
MEANS_BY_RULE = dict.fromkeys(("tier0-no-agent", "agent-not-reporting", "agent-status-unknown", "windows-no-agent"),
                              SIEM_MEANS)
KEV_MEANS = "Attackers are already using this flaw (it is on CISA's list of known exploited vulnerabilities)."
# NEXT 641a r6 (pen ruling): a possible-KEV fix (report_plan.possibleKev, not confirmedKev) says it may be on the list;
# an item in no KEV bucket says neither sentence
POSSIBLE_KEV_MEANS = "It may be a flaw attackers already use (not confirmed)."
# NEXT 317 (pen 1 Dec, DECIDE-NIGHT-30N 22): what Confirmed means, one string (catalog.js CONFIRMED_WORDS is the twin, pinned
# py == js). Every confirmed row today is `distro`: the package build the service's banner reports, which the vendor's security
# data lists as affected; nothing reads what is installed, so no Confirmed sentence says "installed" (only an inside-read source
# could; tests/test_next317_confirmed_words.py fails the day one is written). CONFIRMED_SHORT: the same claim for a tight slot.
CONFIRMED_WORDS = "the operating system vendor's own security data lists the exact package build the service reports as affected"
CONFIRMED_SHORT = "the vendor's security data lists this exact build as affected"
SURE_MEANS = f"Confirmed: {CONFIRMED_WORDS}."
# NEXT 168 R1 (a) (pen 30 Nov, VULN-ACCURACY-29N): "likely" is a product's own build read from the device (report_vulns.tier:
# product-build -> likely); a banner alone is possible and never counted. The one source of the Likely words: LIKELY_MEANS,
# p3's side note, p5's head and p5's Likely tile all print LIKELY_WORDS.
LIKELY_WORDS = "the product's own build was read from the device, and that build is one the flaw affects"
LIKELY_MEANS = f"Likely, not confirmed: {LIKELY_WORDS}; nothing was tried against it."
# a rule finding that rests on a banner (report_plan.BANNER, today vuln-kev-banner): the possible side, in Appendix H's words
BANNER_MEANS = ("Possible, not confirmed: only the version the service announces matches the flaw, and a vendor fix that "
                "keeps the version number would make this match wrong; check it on the host first.")
FRAGILE_MEANS = ("Found and port-listed only, never probed for versions, SMB, web, TLS or SSH: what its open ports "
                 "show is reported; anything a probe would find is not known.")
FRAGILE_NO_REASON = "left alone on purpose; the reason was not recorded for this run"


def num_word(n: int) -> str:
    return WORDS[n] if 0 <= n < len(WORDS) else str(n)


def _pl(n, one, many):
    return one if n == 1 else many


def _stages(run) -> dict:
    return {k: {"state": s.state, "reason": s.reason} for k, s in run.stages.items()}


def _vulns_file_problem(run_dir: Path, rows):
    """vulns.json as feedview judges it: None when usable, else (state, reason) in its words."""
    if not (run_dir / "vulns.json").is_file():
        return ("missing", "vulns.json is missing")
    if rows is UNREADABLE:
        return ("unreadable", "vulns.json is not readable yet")
    return None


def areas_of(run, run_dir: Path, devices: list, rows, vctx) -> dict:
    """The console's area answer for this run: area_words with every AREA_FILE entry (inventory and findings were read,
    or there is no report at all), the vulnerability file as read, and whether its results gave totals."""
    totals = vctx.get("totals") if isinstance(vctx, dict) else None
    return area_words(run.state, _stages(run), devices=devices, findings_read=True,
                      matches_known=isinstance(totals, dict) and totals.get("matches") is not None,
                      file_problems={"inventory.json": None, "findings.json": None,
                                     "vulns.json": _vulns_file_problem(run_dir, rows)})


def held_words(n: int, k: int, h: int) -> str:
    """plan.js heldWords (NEXT 325b r1): the known-exploited plan problems with no fix released yet, after the kev sentence."""
    if not h:
        return ""
    if k:
        return f" {num_word(h)} more, already used by attackers, {_pl(h, 'has', 'have')} no fix released yet."
    lead = (("It is for a flaw" if n == 1 else f"{'Both' if n == 2 else 'All'} are for flaws") if h == n
            else f"{num_word(h)} {_pl(h, 'is for a flaw', 'are for flaws')}")
    return f" {lead} attackers already use; no fix is released yet."


def _headline(run_state: str, ran: bool, findings: list, n: int, k: int, h: int = 0, kp: int = 0) -> dict:
    """home.js headline() for an ended run: `lead` + highlighted `hl` + `rest` (one highlighted phrase per page).
    kp (NEXT 641a): count of possible-KEV items (banner-only) for the optional clause."""
    if run_state in STOP_NOTE:
        first = STOP_NOTE[run_state].split(".")[0] + "."
        words = first.split(" ")
        return {"lead": " ".join(words[:3]) + " ", "hl": " ".join(words[3:]), "rest": ""}
    if not ran and not findings:
        return {"lead": "This scan did not check for problems.", "hl": "", "rest": ""}
    if not n:
        return {"lead": ("Nothing to fix was found in what was checked." if run_state in SHORT
                         else "Nothing to fix was found."), "hl": "", "rest": ""}
    first = f"{num_word(n)} {_pl(n, 'fix', 'fixes')} from this scan."
    second = ("" if not k else (" It is for a flaw attackers already use." if n == 1 else
                                f" {'Both' if n == 2 else 'All'} are for flaws attackers already use.") if k == n
              else f" {num_word(k)} {_pl(k, 'is for a flaw', 'are for flaws')} attackers already use.")
    # NEXT 641a r4: plural "One/Two/N may be" for possible KEV
    possible_clause = ("" if not kp else f" {num_word(kp)} {_pl(kp, 'may be for a flaw', 'may be for flaws')}"
                       f" attackers already use (not confirmed).")
    return {"lead": "", "hl": first, "rest": second + held_words(n, k, h) + possible_clause}


def finding_means(rule, level) -> str:
    """What a finding means for the reader: its rule's own line where the level would misread it, else its level's; a
    rule that rests on a banner (plan.js `sure`: report_plan.BANNER) also says the match is possible, not confirmed."""
    out = MEANS_BY_RULE.get(rule) or LEVEL_MEANS.get(level, LEVEL_MEANS["unknown"])
    return f"{out} {BANNER_MEANS}" if isinstance(rule, str) and report_plan.BANNER.search(rule) else out


def _means(it) -> str:
    """A fix's plain line: what its level (or rule) means, whether attackers already use the flaw, and how sure the match
    is: a CVE match says confirmed or likely; a rule finding that rests on a banner (plan.js `sure` false) says possible."""
    out = [MEANS_BY_RULE.get(it.key[2:]) if it.kind == "finding" else None]
    out = [out[0] or LEVEL_MEANS.get(it.level, LEVEL_MEANS["unknown"])]
    # NEXT 641a r4: only confirmed KEV says "Attackers are already using this flaw"; r6 (pen): a possible-KEV item says it
    # may be one instead; an item in no KEV bucket says neither (review 3166e8a4 minor 2)
    if it.confirmedKev:
        out.append(KEV_MEANS)
    elif it.possibleKev:
        out.append(POSSIBLE_KEV_MEANS)
    if it.kind == "vuln" or not it.sure:
        out.append(SURE_MEANS if it.sure else LIKELY_MEANS if it.kind == "vuln" else BANNER_MEANS)
    return " ".join(out)


def unchecked_why(run_state: str, vulns_area: dict, stop_words: bool) -> str:
    """model.js uncheckedWhy: why the vulnerability check has no result, one clause, lower case, no full stop. Its last
    branch ("ended before ...") is stop wording: page 2 only (the pen, 29 Nov, M6); elsewhere `stop_words` False reads
    the plain "did not check" instead."""
    state = (vulns_area or {}).get("state")
    if state == "missing":
        return "the check for known vulnerabilities left no result"
    if run_state == "partial" and state == "failed":
        return "the check for known vulnerabilities could not finish"
    if run_state in ("done", "partial", "imported") or not stop_words:
        return "this scan did not check for known vulnerabilities"
    return "this scan ended before the check for known vulnerabilities ran"


def _finding_counts(items: list, findings: list) -> tuple[int, int, int]:
    # NEXT 509 r1 (review minor 2): "covered" is not total - plan items. build_plan keys finding items
    # by rule(+cve), so two findings under one key are ONE plan item while both are still counted
    # as findings; subtracting the item count called the merged one "covered by a software fix".
    # Account for every finding record: an info one is not a problem; a non-info one is either on
    # its own plan item, shares a plan item with another finding (merged), or has no finding item at
    # all (covered by a software fix, the only other thing the plan builds).
    finding_keys = {it["key"] for it in items if it["kind"] == "finding"}
    info_findings = 0
    covered_findings = 0
    represented = 0
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        if f.get("severity") == "info":
            info_findings += 1
            continue
        key = f"f:{report_plan._js(f.get('rule') or f.get('title'))}"
        if isinstance(f.get("cve"), str):
            key += f":{f['cve']}"
        if key in finding_keys:
            represented += 1
        else:
            covered_findings += 1
    # one plan item per key: the extra records under a shared key are the merged ones
    merged_findings = max(0, represented - len(finding_keys))
    return info_findings, covered_findings, merged_findings


def plan_of(run, devices: list, findings: list, rows, vctx, areas: dict, kb=None) -> dict:
    ran = areas["vulns"]["word"] in (CHECKED, PARTLY)                    # model.js matchingRan
    view, shown = report_plan.plan_inputs(run, devices, rows, vctx)
    plan = report_plan.build_plan(view, findings, shown)
    n = len(plan.items)
    # NEXT 325b: k counts the fixes that clear a known-exploited flaw (p2 "Start at the top", the headline), h the known-
    # exploited problems with no fix released yet; NEXT 366: the p1 figure "Known-exploited CVEs, counted per device"
    # counts a known-exploited CVE once per device, not the k/h fix-line counts
    k = report_plan.kev_fixes(plan.items) if ran else 0
    h = report_plan.kev_held(plan.items) if ran else 0
    kp = report_plan.kev_possible(plan.items) if ran else 0  # NEXT 641a: possible KEV count for the optional clause
    kev_pairs = plan.kev_pairs if ran else 0
    # R1 A1 (v1's action table, §9b item 12): a finding about SIEM agents and no device counts its agents, never "0 devices"
    agents: dict = {}
    for f in findings or []:
        if isinstance(f, dict) and not f.get("devices") and isinstance(f.get("agents"), list):
            key = f"f:{report_plan._js(f.get('rule') or f.get('title'))}"
            agents[key] = agents.get(key, 0) + len(f["agents"])
    items = [{"key": it.key, "kind": it.kind, "level": it.level, "level_word": LEVEL_WORD.get(it.level, "No score"),
              "sure": it.sure, "kev": it.kev, "title": client_text(it.title), "text": client_text(it.text),
              "title_raw": it.title, "means": _means(it), "devices": list(it.devs.values()),
              "device_ids": [d for d in it.devs if isinstance(d, str)],
              "cves": len([c for c in it.cves if c]),
              "agents": agents.get(it.key) if it.kind == "finding" and not it.devs else None} for it in plan.items]
    # NEXT 581 (defect 7): ONE by-level source for every "open problems by level" bar and the
    # management-points sentence: the plan's items (a software fix is one of them, a finding is not).
    by_level = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for it in items:
        if it["level"] in by_level:
            by_level[it["level"]] += 1
    no_score = n - sum(by_level.values())
    reach = plan.reach()
    steps, everyone = reach["steps"], reach["all"]
    line = None
    if steps:
        cum = steps[-1]["cum"]
        first = "The first fix reaches" if len(steps) == 1 else f"The first {len(steps)} fixes reach"
        # NEXT 581 (defect 8): "devices that need attention" and the fragile panel's "16 devices" were
        # the same number for different sets; the reach line now names its set (a device with an open
        # problem), and the panel names its own (fragile devices, port-listed only).
        line = f"{first} {cum} of the {everyone} {_pl(everyone, 'device', 'devices')} with an open problem"
    # NEXT 509 (D6): "13 fixes / open problems" against "12 findings from this scan's rules" are two
    # units, not a miscount: the plan groups a product's CVEs into one software fix and leaves the
    # information-only findings out; the Findings page lists every rule finding, information included.
    rule_fixes = sum(1 for it in plan.items if it.kind == "finding")
    total_findings = len(findings or [])
    info_findings, covered_findings, merged_findings = _finding_counts(items, findings)
    counts = {"fixes": n, "rule_fixes": rule_fixes, "software_fixes": n - rule_fixes,
              "findings": total_findings, "info_findings": info_findings,
              "covered_findings": covered_findings, "merged_findings": merged_findings}
    notes = []
    if info_findings:
        notes.append(f"{info_findings} information-only {_pl(info_findings, 'finding', 'findings')} not "
                     f"counted as {('a problem' if info_findings == 1 else 'problems')}")
    if covered_findings:
        notes.append(f"{covered_findings} {_pl(covered_findings, 'finding is', 'findings are')} covered by a "
                     "software fix above and not counted again")
    if merged_findings:
        notes.append(f"{merged_findings} {_pl(merged_findings, 'finding is', 'findings are')} on a fix line "
                     "shared with another finding from this scan's rules")
    count_line = (f"{n} open problems: {rule_fixes} from this scan's rules and {n - rule_fixes} software "
                  f"{_pl(n - rule_fixes, 'fix', 'fixes')}; {total_findings} findings from this scan's rules"
                  + (f" ({'; '.join(notes)})" if notes else "") + ".")
    # NEXT 509 r1 (review minor 1): the cover stat's short label, from the same numbers (the template
    # never reads the counts map). Only when the two counts differ: when they agree the plain
    # "open problems" label is the shorter, same answer (no "12 ... and 0 software fixes").
    count_differs = total_findings != n
    count_short = (f"{rule_fixes} from the scan's rules and {n - rule_fixes} software "
                   f"{_pl(n - rule_fixes, 'fix', 'fixes')}" if ran and count_differs else None)
    # NEXT 366: "Known-exploited CVEs, counted per device" is the per-CVE-per-device count; k/h remain the
    # fix-line counts for the headline, p2's "Start at the top" and the held sentence
    return {"ran": ran, "items": items, "count": n, "by_level": by_level, "no_score": no_score,
            "counts": counts, "count_line": count_line,
            "count_short": count_short, "count_differs": count_differs,
            "kev": kev_pairs if ran else None, "kev_fixes": k if ran else None,
            "kev_words": KEV_MISSING_WORDS,
            # NEXT 354 M2: KB loaded, no CISA list: not 0; NEXT 379: a positive count is shown (a broken KB has both)
            "kev_unlisted": bool(ran and report_plan.kev_list_missing(kb) and not kev_pairs),
            "unchecked_why": None if ran else unchecked_why(run.state, areas.get("vulns"), True),
            "unchecked_plain": None if ran else unchecked_why(run.state, areas.get("vulns"), False),
            "reach": {"steps": steps, "all": everyone, "line": line},
            "headline": _headline(run.state, ran, findings, n, k, h, kp)}


def _worst_by_device(plan: dict) -> dict:
    worst: dict = {}
    for it in plan["items"]:
        for d in it["device_ids"]:
            lv = it["level"] if it["level"] in LEVEL_WORD else "unknown"
            if d not in worst or WORST_ORDER.index(lv) < WORST_ORDER.index(worst[d]):
                worst[d] = lv
    return worst


def not_reached(scan_gaps) -> frozenset:
    """The addresses the run's later checks did not reach (report section 7 "What the scan could not check"): version
    detection failed on them (no product, so nothing to match), or their port group's confirmation failed (no version,
    web, TLS, SMB or SSH check). NEXT 624c2: a device the self-fix rule left quiet in an acted run is not reached
    either (§7.4). Such a device in no fix reads "not checked", never "nothing found"."""
    if not isinstance(scan_gaps, dict):
        return frozenset()
    out = {h.get("ip") for h in scan_gaps.get("version_hosts") or [] if isinstance(h, dict)}
    out |= {ip for g in scan_gaps.get("port_groups") or [] if isinstance(g, dict) for ip in g.get("hosts") or []}
    out |= set(scan_gaps.get("quiet_ips") or [])
    return frozenset(ip for ip in out if isinstance(ip, str))


def cut_short(scan_gaps) -> frozenset:
    """NEXT 624c2 (§7.4:378): the addresses a run cut the rate of, then stopped early. A device in no fix reads
    "not fully checked", never "nothing found"; only an acted self-fix record puts an address here."""
    got = scan_gaps.get("cut_short_ips") if isinstance(scan_gaps, dict) else None
    return frozenset(ip for ip in got or [] if isinstance(ip, str))


def partly_reached(scan_gaps) -> frozenset:
    """The addresses where the port or version check stopped retrying some probes (section 7: "some of their ports may
    be missing"): such a device in no fix reads "nothing found in what was checked", never a plain "nothing found"."""
    got = scan_gaps.get("give_up_devices") if isinstance(scan_gaps, dict) else None
    return frozenset(ip for ip in got or [] if isinstance(ip, str))


def _no_fix_word(fragile: bool, ips: list, gaps: frozenset, vulns_word: str, partly: frozenset = frozenset(),
                 cut_short: frozenset = frozenset()) -> str:
    """A device in no fix: left alone (fragile), not checked (a later check did not reach it, or the vulnerability check
    did not run), not fully checked (the scan stopped testing it early, §7.4), or nothing found (in what was checked,
    when that check was only partly done)."""
    if fragile:
        return "fragile"
    if any(ip in gaps for ip in ips) or vulns_word not in (CHECKED, PARTLY):
        return "unchecked"
    if any(ip in cut_short for ip in ips):
        return "not_fully"
    return "nothing" if vulns_word == CHECKED and not any(ip in partly for ip in ips) else "nothing_partly"


# NEXT 168 R2 (NEXT 270 + the NEXT 299 words; Swayam LIKELY-IN-REPORT-30N; pen 1 Dec 00:14): a device no role rule named that
# config/likely-roles.yml gave a likely role reads "Partially identified" with a plain short name and the table's reason. Twin of
# next299's app/static/ui/model.js GUESS_NAMES (the singular) and GUESS_CAPTION: change both together (and tell ui-4). The rule
# id and its source are never shown; every count keeps reading roles.role, so a guessed device is still an unknown one.
# NEXT 496: the summary's per-reason order (roles.UNKNOWN_REASONS), one place for the template
UNKNOWN_REASON_ORDER = role_rules.UNKNOWN_REASONS

GUESS_HEADING = "Partially identified"
GUESS_CAPTION = "Type read from the network card's maker, its open ports or an earlier scan, not confirmed"   # pen 13.2: 302c words, twin of model.js
GUESS_NAMES = (("Personal device", "Personal devices", "Personal device"),
               ("PC, laptop or server", "PCs, laptops or servers", "PC, laptop or server"),
               ("Network equipment", "Network gear", "Network gear"),
               ("Apple device", "Apple devices", "Apple device"),
               ("Phone or TV", "Phones or TVs", "Phone or TV"))

# NEXT 495c (spec §9.1): "Seen" is a proof word of its own, defined once here and mirrored in app/static/ui/model.js
# (SEEN, SEEN_MEANS, SEEN_CLASS_WORDS; a node test pins them equal). It means only that the device announced this about
# itself: the listener read a group-addressed frame, and the label never sends the device a packet. No name is kept or
# shown, and the hint never changes a role, a count or a finding (§9.2, §9.4).
SEEN = "Seen"
SEEN_MEANS = "the device announced this about itself; nothing was checked"
# §8.4's closed class vocabulary, each as (one, many) client words; "tablet" reads as the phone/tablet pair, and a hint
# with no class (or an unknown one) reads as "device". Twin of model.js SEEN_CLASS_WORDS.
SEEN_CLASS_WORDS = {
    "phone": ("phone or tablet", "phones or tablets"),
    "tablet": ("phone or tablet", "phones or tablets"),
    "computer": ("computer", "computers"),
    "printer": ("printer", "printers"),
    "camera": ("camera", "cameras"),
    "tv": ("TV", "TVs"),
    "speaker": ("speaker", "speakers"),
    "network": ("network device", "network devices"),
    "appliance": ("appliance", "appliances"),
    "other": ("device", "devices"),
}
_SEEN_CLASS_ORDER = ("phone", "computer", "printer", "camera", "tv", "speaker", "network", "appliance", "other")
SEEN_ONLY_WORD = "seen only by listening, not tested"      # §9.3's annex phrase, verbatim


def _a(noun: str) -> str:
    return f"an {noun}" if noun[:1].lower() in "aeiou" else f"a {noun}"


def seen_words(cls) -> str:
    """§9.1: the console and report cell's words for a hint, e.g. "announces a printer service (seen, not checked)"."""
    return f"announces {_a(SEEN_CLASS_WORDS.get(cls, SEEN_CLASS_WORDS['other'])[0])} service (seen, not checked)"


def seen_class_word(cls) -> str:
    """One hint's class as the annex's class column says it: a singular class word, "device" when the row has no class
    or an unknown one. (The client line's parenthesis is a different place: it omits classless rows, review NIT-1.)"""
    return SEEN_CLASS_WORDS[cls][0] if cls in SEEN_CLASS_WORDS else SEEN_CLASS_WORDS["other"][0]


def seen_class_list(classes) -> str:
    """§9.3: the client line's classes, e.g. "2 phones or tablets, 1 printer": one count per class word (phone and tablet
    together), in a fixed order. Classless rows are not counted here: the lead already counts every row as a device, so a
    mixed line's parenthesis covers its classed rows only (review NIT-1). Empty when no row has a class, so an all-classless
    line carries no redundant "(2 devices)"."""
    known = [cls for cls in classes if cls in SEEN_CLASS_WORDS]
    if not known:
        return ""
    counts = Counter("phone" if cls == "tablet" else cls for cls in known)
    parts = []
    for cls in _SEEN_CLASS_ORDER:
        if counts[cls]:
            one, many = SEEN_CLASS_WORDS[cls]
            parts.append(f"{counts[cls]} {one if counts[cls] == 1 else many}")
    return ", ".join(parts)


def seen_only_sentence(rows) -> str:
    """§9.3's one client line, the reviewer's default wording: "3 more devices announced themselves on the network but
    did not answer the scan; they were not tested (2 phones or tablets, 1 printer)"."""
    n = len(rows)
    one = n == 1
    lead = (f"{n} more {'device' if one else 'devices'} announced {'itself' if one else 'themselves'} on the network "
            f"but did not answer the scan; {'it was' if one else 'they were'} not tested")
    classes = seen_class_list([row.get("class") for row in rows])
    return f"{lead} ({classes})" if classes else lead


def seen_only_block(rows) -> dict | None:
    """Page 6's one line and Appendix A's rows for the devices heard only by listening (§9.3), or None when there are
    none. The rows carry an address and a class word only: there is no name to carry."""
    rows = [row for row in rows or [] if isinstance(row, dict) and isinstance(row.get("ip"), str)]
    if not rows:
        return None
    return {"count": len(rows), "sentence": seen_only_sentence(rows), "only": SEEN_ONLY_WORD,
            "rows": [{"ip": row["ip"], "kind": seen_class_word(row.get("class"))} for row in rows]}


# §9.5: the client method note prints fixed words chosen by reason id, never a §5.2 reason text and never a tool name.
# MINOR-1: only the sentence the spec gives is printed ("… not used this time: the scan link is not an Ethernet network",
# §9.5 verbatim); the eight other skip phrases and every "stopped early" phrase the first round added were builder words,
# so every other reason and every stopped/paused/unknown state prints nothing (the brief's "shows less" default).
LISTEN_USED = "Listening for devices was used this time."     # MUST-FIX-2(d): no "Seen:" clause
_LISTEN_SKIP = {"no-link": "the scan link is not an Ethernet network"}     # §9.5's own example


def listener_note(summary, data_ok: bool = False) -> str | None:
    """§9.5: run.json's short listen summary as the client method note, in fixed words only — the reason id picks the
    sentence and its `text` is never read. A missing or corrupt listen.json (`data_ok` False) and an unknown state or
    reason print nothing; stopped and paused print nothing (fail closed: less is shown)."""
    if not isinstance(summary, dict) or summary.get("setting") is not True:
        return None
    state = summary.get("state")
    if state in ("listening", "done"):
        return LISTEN_USED if data_ok else None     # no data file: no listener sentence
    rid = summary.get("reason")
    why = _LISTEN_SKIP.get(rid) if state == "skipped" and isinstance(rid, str) else None
    return f"Listening for devices was not used this time: {why}." if why and data_ok else None


GUESS_LABEL_MAX = 120     # r2c (review e173e520 MINOR-1): a label is cut before any pattern reads it, so its cost stays linear


# Pen 1 Dec (DECIDE-NIGHT-30N 13.1): a device no rule named reads the console's words (NOT_IDENTIFIED, from earlier_roles), not
# the role key "unknown" (roles.UNKNOWN stays the key every count and filter reads; only what the page prints changes)


def role_word(role):
    """A role as the client reads it (pen DECIDE-NIGHT-30N 19, option A): the console's words (earlier_roles.label_of, the twin of
    feed.js ROLE_LABEL), a site role's id said as words, "Not identified yet" for unknown. Display only: every count and group keys on
    the role id."""
    if role == UNKNOWN:
        return NOT_IDENTIFIED
    # only a role id is said as words: a TTL hint ("Windows family (TTL guess)", roles.role_or_guess) is already words and passes
    return label_of(role) if isinstance(role, str) and _ROLE_ID.fullmatch(role) else role


_ROLE_ID = re.compile(r"[a-z0-9][a-z0-9_-]*")


def guess_one(label: str) -> str:
    """The short singular name of a likely-role label: a listed one's, else the label with its brackets dropped."""
    for prefix, _, one in GUESS_NAMES:
        if label.startswith(prefix):
            return one
    return " ".join(re.sub(r"\([^()]*\)", " ", label[:GUESS_LABEL_MAX]).split())


def maker_words(device: dict) -> str:
    """NEXT 406: the card maker as the annex prints it, with the display brand devicewords gave it ("Aditya Infotech Ltd. (CP
    Plus brand)"); the vendor alone, else ""."""
    vendor = device.get("vendor") if isinstance(device.get("vendor"), str) else ""
    brand = device.get("brand") if isinstance(device.get("brand"), str) else ""
    return f"{vendor} ({brand[:40]} brand)" if vendor and brand else vendor


def gateway_words(device: dict) -> str | None:
    """NEXT 395: devicewords' words for the device behind the run's acknowledged gateway MAC, else None."""
    words = device.get("gateway")
    return words[:160] if isinstance(words, str) and words.strip() else None


def type_guess(device: dict) -> dict | None:
    """{name, why} for a device with a likely role and no real one (roles.likely_role), else None."""
    lk = likely_role(device)
    if lk is None:
        return None
    name = guess_one(lk["label"])
    return {"name": name, "why": lk["why"]} if name else None


def unknown_heading(total: int, covered: int | None = None) -> str:
    """NEXT 496 r1 (review must-fix 2): the label over the per-reason rows, so they are read as a
    breakdown of "Not identified yet" and never as device types of their own. When a device has no
    proven reason (its ports were not checked), the heading says how many of the unknown ones the
    rows account for, so the counts stay honest."""
    one = total == 1
    if covered is None or covered == total:
        return f"Why {total} {'device is' if one else 'devices are'} not identified"
    return f"Why {covered} of the {total} devices are not identified"


def network_of(devices: list, plan: dict, allow: tuple, fragile_why, run_range: str | None,
               gaps: frozenset = frozenset(), vulns_word: str = NOT_CHECKED, partly: frozenset = frozenset(),
               partly_left: dict | None = None, ports_checked: bool = False,
               cut_short: frozenset = frozenset()) -> dict:
    """Page 6: each device once, in the first scope range that holds its first address (else "Other addresses"), with
    its worst problem: the worst level of the fixes it is in, whether or not it is fragile (a rule can match what its
    open ports show). A fragile device also carries its reason; one in no fix reads "left alone". Any other device in no
    fix reads by `_no_fix_word`, never fine where it was not checked.
    NEXT 229 (R1): a device with a fragile and a normal address (`partly_left`: its id -> the addresses left alone, from
    kpis["partly"]) had its other addresses probed, so it is not "left alone": it is in neither the fragile list nor the
    glance count, its worst is read as any other device's (in no fix: "in what was checked"), and its row names the address
    that was left alone."""
    partly_left = partly_left or {}
    worst = _worst_by_device(plan)
    groups: dict = {}
    order = [str(n) for n in allow] or [run_range or "This run's range"]
    roles: Counter = Counter()
    unknown_reasons: Counter = Counter()
    fragile = []
    for d in devices:
        ips = [ip for ip in d.get("ips") or [d["id"]] if isinstance(ip, str)]
        addr = parse_ipv4(ips[0]) if ips else None
        net = next((str(n) for n in allow if addr is not None and addr in n), None) if allow else order[0]
        key = net or "Other addresses"
        role = device_role(d)
        roles[role] += 1
        left = partly_left.get(d["id"])
        # NEXT 229: a device with one fragile address and one probed address is not "left alone";
        # NEXT 496 r2 (safety review minor 2): its reason is read with the same per-address
        # fragile answer, so the row cannot say "only its fragile address ... was left alone
        # (port-listed only)" beside "No role — fragile: not probed".
        is_fragile = d.get("fragile") is True and not left
        reason_of = unknown_reason({**d, "fragile": is_fragile}, ports_checked)
        if role == UNKNOWN and reason_of is not None:
            unknown_reasons[reason_of] += 1
        why = (fragile_why(d) or FRAGILE_NO_REASON) if is_fragile else None
        # r1b (review 3368759f SHOULD-1, pen: MUST): an address left alone was never probed, so a partly-fragile device in no
        # fix reads "Nothing found in what was checked", never a plain "Nothing found"
        w = worst.get(d["id"]) or _no_fix_word(is_fragile, ips, gaps, vulns_word, partly | frozenset(left or ()),
                                               cut_short)
        if is_fragile:
            fragile.append({"id": d["id"], "name": _device_name(d), "role": role, "why": why, "worst": w,
                            "worst_word": WORST_WORD[w]})
        groups.setdefault(key, []).append({"id": d["id"], "ips": ips, "name": _device_name(d), "role": role,
                                           "role_why": reason_of,
                                           "guess": None if gateway_words(d) else type_guess(d), "gateway": gateway_words(d), "fragile": is_fragile,
                                           "worst": w, "worst_word": WORST_WORD[w], "why": why, "left": left or []})
    keys = [k for k in order if k in groups] + [k for k in groups if k not in order]
    out = []
    for k in keys:
        rows = sorted(groups[k], key=lambda r: WORST_ORDER.index(r["worst"]))
        counts = Counter(r["worst"] for r in rows)
        # NEXT 509 (D6): "left alone" in by_worst is only the fragile devices with no finding; the
        # KPI counts every fragile device, including one a rule matched. Name the difference beside
        # the area line so 7 and 18 are not read as two answers to one question.
        frag_rows = [r for r in rows if r["fragile"]]
        with_level = sum(1 for r in frag_rows if r["worst"] in LEVEL_WORD)
        no_level = len(frag_rows) - with_level
        note = None
        if frag_rows:
            if with_level and no_level:
                note = (f"{with_level} of the {len(frag_rows)} fragile devices here have a finding and are counted at "
                        f"that level above; {no_level} had no finding and are counted as left alone.")
            elif with_level:
                note = (f"all {with_level} of the fragile devices here have a finding and are counted at that level "
                        "above, so no device is counted as left alone in this line.")
            else:
                note = f"all {no_level} fragile devices here had no finding and are counted as left alone."
        out.append({"range": k, "devices": rows, "count": len(rows),
                    "by_worst": [{"worst": w, "word": WORST_WORD[w], "n": counts[w]} for w in WORST_ORDER if counts[w]],
                    "fragile_total": len(frag_rows), "fragile_with_level": with_level,
                    "fragile_no_level": no_level, "fragile_note": note})
    with_level = sum(1 for f in fragile if f["worst"] in LEVEL_WORD)
    # r1 must-fix 2: the role rows above are the whole device count; the reasons are a breakdown of
    # the unknown role, never extra device types. `unknown_heading` says how many of the unknown
    # ones a proven reason covers (an unproven one has none).
    return {"areas": out, "roles": roles.most_common(), "fragile": fragile, "fragile_means": FRAGILE_MEANS,
            "fragile_with_level": with_level, "fragile_no_level": len(fragile) - with_level,
            "unknown_reasons": [(r, unknown_reasons[r]) for r in UNKNOWN_REASON_ORDER if unknown_reasons[r]],
            "unknown_heading": unknown_heading(roles.get(UNKNOWN, 0), sum(unknown_reasons.values()))}


KEV_MISSING_WORDS = f"Not checked: {report_vulns.KEV_MISSING_REASON}"     # model.js KEV_MISSING_WORDS
# NEXT 366/499: the "Known-exploited CVEs, counted per device" figure's unit is one known-exploited CVE on one
# device, not a fix line
# (NEXT 325b r2's "open problems" wording counted fix lines: the same CVE on two devices read 2 there, and one CVE
# reached by two fixes read 2 as well). The label and the "means" below say exactly what is counted.
KEV_FIGURE_MEANS = (
    "Each CVE on CISA's list of known exploited vulnerabilities, counted once per device: the same CVE on two devices "
    "counts 2, two different CVEs on one device count 2; a CVE is counted once however many checks found it. Confirmed "
    "ones are at the top of the plan; possible ones, matched from a version banner alone, are included in this count and "
    "also listed in Appendix H, because a vendor may have patched them without changing the version."
)


def unknown_type_sentence(kpis: dict) -> str:
    """NEXT 496: the devices row's caption. The bare unknown count, then one count per reason in
    the fixed order; a run that labelled every device keeps the old zero sentence (it is a KPI that
    should fall run over run)."""
    total = kpis.get("unknown_role", 0)
    if not isinstance(total, int) or isinstance(total, bool) or total <= 0:
        return "0 of them could not be given a type yet."
    counts = kpis.get("unknown_reason_counts") or []
    if not counts:
        return f"{total} of them could not be given a type yet."
    return (f"{total} of them could not be given a type yet: " +
            "; ".join(f"{n} {reason}" for reason, n in counts) + ".")


def _fragile_glance_note(network: dict, kpis: dict) -> str:
    """NEXT 509 (D6): the "Left alone on purpose" figure counts every fragile device; a fragile
    device a rule matched is still counted at that level in Your network, so the two pages can read
    differently. NEXT 581 (real-report QA SF6): each count names its unit -- a wholly fragile device
    (every address left alone) is a different set from a device with a fragile address among several,
    so the wholly count and the partly count never share the same words."""
    n = len(network["fragile"])                         # wholly fragile devices: every address left alone
    levelled = network.get("fragile_with_level", 0)
    parts = []
    if n:
        parts.append(f"{n} wholly fragile {'device' if n == 1 else 'devices'} (every address left "
                     f"alone): {levelled} with a finding, counted at that level in Your network; "
                     f"{n - levelled} with none.")
    if kpis.get("partly_fragile"):
        # NEXT 509 r1 (review minor 3): "were checked" overclaims on a quick profile and a failed
        # versions step, which probe nothing. The only thing the run always shows is that the
        # fragile rule did not hold those other addresses back.
        k = kpis["partly_fragile"]
        more = " more" if n else ""
        parts.append(f"{k}{more} {'device' if k == 1 else 'devices'} {'has' if k == 1 else 'have'} a "
                     f"fragile address but {'is' if k == 1 else 'are'} not wholly fragile; the fragile "
                     f"rule did not hold back {'its' if k == 1 else 'their'} other "
                     f"{'address' if k == 1 else 'addresses'}.")
    return " ".join(parts)


def glance_of(kpis: dict, plan: dict, network: dict) -> list[dict]:
    """Page 2's figures. A figure the run could not count reads "Not checked", never 0."""
    n_frag = len(network["fragile"])
    return [
        {"key": "devices", "value": kpis["devices"], "label": "Devices found",
         "means": ("Every device that answered inside the range this scan was given; " +
                   unknown_type_sentence(kpis))},
        {"key": "open", "value": plan["count"], "label": "Open problems",
         "means": ("One line per fix on the next page: a weak setting, or software with known vulnerabilities, "
                   "on one or more devices." if plan["ran"] else
                   "Findings from the scan's rules only; software flaws were not checked in this scan.")},
        {"key": "kev", "value": plan["kev"] if plan["ran"] and not plan.get("kev_unlisted") else None,
         "word": "Not checked" if plan.get("kev_unlisted") or not plan["ran"] else None,
         "label": "Known-exploited CVEs, counted per device",
         "means": (KEV_MISSING_WORDS + "." if plan.get("kev_unlisted") else
                   KEV_FIGURE_MEANS if plan["ran"] else plan["unchecked_why"][0].upper() + plan["unchecked_why"][1:] + ".")},
        {"key": "internet", "value": None, "word": "Not checked", "label": "Answer from the internet",
         "means": "No outside scan on this console: this scan looked from inside the network only."},
        {"key": "fragile", "value": n_frag, "label": "Left alone on purpose",
         "means": FRAGILE_MEANS + ((" " + _fragile_glance_note(network, kpis))
                                    if (n_frag or kpis.get("partly_fragile")) else "")},
    ]


def area_rows(areas: dict, run_state: str) -> dict:
    """Page 2's checked / not checked lists, each with the LAN console's plain sentence (feedview _lan_coverage), never
    the stage's raw reason (that names tools, paths, exceptions: it is for the analyst)."""
    out = {"checked": [], "partly": [], "recorded": [], "not_checked": []}
    for key, label in AREAS:
        a = areas.get(key) or {"word": NOT_CHECKED, "reason": None, "state": None}
        why = (None if a["word"] == CHECKED else PLAIN_REASON["recorded"] if a["word"] == RECORDED
               else _not_checked_reason(run_state, a.get("state"), a.get("reason")))
        row = {"key": key, "label": label, "word": a["word"], "why": why}
        out[{CHECKED: "checked", PARTLY: "partly", RECORDED: "recorded"}.get(a["word"], "not_checked")].append(row)
    return out


KEV_FIRST_TITLE = "Fix these first: actively exploited"
KEV_FIRST_MEANS = (
    "These CVEs are on CISA's list of known exploited vulnerabilities. "
    "That means the flaw is exploited somewhere in the world, not that it is proven on this device."
)
KEV_FIRST_EMPTY = "None of the matched CVEs are on CISA's list of known exploited vulnerabilities."
KEV_FIRST_CHECK = (
    "Where a note follows a device, the flaw was not confirmed there "
    "(for example, the version was read from a banner only); confirm it on the device before treating it as present."
)
KEV_FIRST_ANNEX = "More detail per device is in the annex."
KEV_FIRST_CAP_CVES = 8
KEV_FIRST_CAP_DEVICES = 6


def kev_first_of(rows, devices, areas, kb) -> dict | None:
    """NEXT 465: the Fix-first page block for CVE matches whose KB row carries the CISA KEV flag.

    None when the vulns check did not run, or when `kb` is not a dict with a KEV list date
    (those cases already have other wording). When the check ran and the list is present, the
    block is always shown: the KEV CVEs, or one plain line if none matched. A possible-tier
    KEV row is labelled from report_vulns.reason_of / POSSIBLE_SHORT, never counted as
    confirmed (VULN-ACCURACY-29N). The template caps the list at KEV_FIRST_CAP_CVES CVEs and
    KEV_FIRST_CAP_DEVICES devices; this context keeps the full lists.
    """
    if (areas.get("vulns") or {}).get("word") not in (CHECKED, PARTLY):
        return None
    if not isinstance(kb, dict) or report_plan.kev_list_missing(kb):
        return None
    if rows is UNREADABLE or not isinstance(rows, list):
        return None

    by_id = {d["id"]: d for d in devices if isinstance(d, dict) and "id" in d}
    groups: dict[str, list] = {}
    for row in rows:
        if not row.get("kev"):
            continue
        if report_vulns.tier(row) not in ("confirmed", "likely", "possible"):
            continue
        cve = str(row.get("cve") or "")
        groups.setdefault(cve, []).append(row)

    items = []
    for cve, matches in groups.items():
        devices_out = []
        seen = set()
        for row in matches:
            dev = row.get("device")
            reason = report_vulns.reason_of(row)
            label = report_vulns.POSSIBLE_SHORT[reason] if reason else None
            check = report_vulns.tier(row) == "possible"
            if dev in seen:
                if not check:
                    for d in devices_out:
                        if d["id"] == dev:
                            d["check_first"] = False
                            d["label"] = None
                continue
            seen.add(dev)
            rec = by_id.get(dev)
            name = _device_name(rec) if rec is not None else str(dev or "")
            devices_out.append({
                "id": dev,
                "name": name,
                "check_first": check,
                "label": label,
            })
        check_first = bool(devices_out) and all(d["check_first"] for d in devices_out)
        scores = [row.get("cvss") for row in matches if isinstance(row.get("cvss"), (int, float))]
        items.append({
            "cve": cve,
            "check_first": check_first,
            "devices": devices_out,
            "cvss": max(scores) if scores else None,
        })

    def _cvss(item):
        n = item["cvss"]
        return float(n) if isinstance(n, (int, float)) else -1.0

    items.sort(key=lambda it: (it["check_first"], -_cvss(it), str(it["cve"])))
    shown = items[:KEV_FIRST_CAP_CVES]
    explain = any(d.get("label") for it in shown for d in it["devices"][:KEV_FIRST_CAP_DEVICES])
    return {
        "title": KEV_FIRST_TITLE,
        "means": KEV_FIRST_MEANS,
        "items": items,
        "empty_line": None if items else KEV_FIRST_EMPTY,
        "check_line": KEV_FIRST_CHECK if explain else None,
        "annex": KEV_FIRST_ANNEX if items else None,
        "cap_cves": KEV_FIRST_CAP_CVES,
        "cap_devices": KEV_FIRST_CAP_DEVICES,
    }

FEED_AGES_HEADING = "Vulnerability feed age on the scan day"
DATE_UNKNOWN = "date unknown"
SAME_DAY = "same day as the scan"
FEED_CHECK_STALE_DAYS = 7          # NEXT 470: a week of failed refreshes = the refresh is broken
STALE = "stale"
FEED_CHECK_STALE_WARNING = (
    f"Knowledge base not checked for over {FEED_CHECK_STALE_DAYS} days: newer vulnerabilities may "
    "be missing from this report."
)
FEED_LABELS = (("nvd", "NVD"), ("oval", "OVAL"), ("kev", "KEV"), ("epss", "EPSS"))


def _site_tz(site):
    tz = getattr(site, "tz", None) if site is not None else None
    return tz() if callable(tz) else None


def _as_date(value, tz=None) -> date | None:
    """A calendar date from a knowledge-base stamp or the run start. Unreadable
    values are None (the cover then says date unknown); a zoned datetime is
    converted to `tz` when one is given, so the day matches the stamps the
    report already prints."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if "T" in text:
            dt = datetime.fromisoformat(text)
            if tz is not None and dt.tzinfo is not None:
                dt = dt.astimezone(tz)
            return dt.date()
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _feed_date(kb, key, tz=None) -> date | None:
    if not isinstance(kb, dict):
        return None
    val = kb.get(key)
    if key == "oval" and isinstance(val, dict):
        if not val:
            return None
        dates = []
        for v in val.values():
            d = _as_date(v, tz)
            if d is None:
                return None
            dates.append(d)
        return min(dates)
    return _as_date(val, tz)


def _age_words(days: int) -> str:
    if days == 1:
        return "1 day old"
    return f"{days} days old"


def feed_ages_of(kb, started, site=None) -> dict:
    """The cover's feed-age block (NEXT 439): NVD, OVAL, KEV and EPSS, each as
    calendar days from the knowledge-base date to the run's own date in the
    site's zone, never now. NEXT 470: a feed is also marked stale when the KB's
    last successful CHECK of it is more than FEED_CHECK_STALE_DAYS calendar days
    before the run's date (the refresh is broken) — never because the feed's own
    data date is old — and the block then carries one warning line. No stamp (a
    KB written before 470, or a vulns.json without `checked`), a future one, or
    no run start: not stale. r1: a stamp, or a `checked` value, that cannot be
    read fails closed: stale. A missing, unreadable, or future date, or a run
    with no start date to measure against, is date unknown. OVAL is stored per release; if any release
    has no date, OVAL is date unknown, otherwise the age is the oldest dated
    release."""
    tz = _site_tz(site)
    run_day = _as_date(started, tz)
    checked = kb.get("checked") if isinstance(kb, dict) else None
    unreadable_all = checked is not None and not isinstance(checked, dict)
    feeds = []
    any_stale = False
    for key, label in FEED_LABELS:
        day = _feed_date(kb, key, tz)
        if day is None or run_day is None:
            words = DATE_UNKNOWN
        else:
            days = (run_day - day).days
            if days < 0:
                words = DATE_UNKNOWN
            elif days == 0:
                words = SAME_DAY
            else:
                words = _age_words(days)
        stamp = checked.get(key) if isinstance(checked, dict) else None
        check_day = _as_date(stamp, tz)
        if unreadable_all or (stamp is not None and check_day is None):
            stale = True                 # r1: a check we cannot read is no check: fail closed
        else:
            stale = (check_day is not None and run_day is not None
                     and (run_day - check_day).days > FEED_CHECK_STALE_DAYS)
        any_stale = any_stale or stale
        if stale:
            words = f"{words}, {STALE}"
        feeds.append({"key": key, "label": label, "stale": stale, "words": words})
    return {"heading": FEED_AGES_HEADING, "feeds": feeds,
            "warning": FEED_CHECK_STALE_WARNING if any_stale else None}
