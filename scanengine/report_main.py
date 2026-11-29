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

from collections import Counter
from pathlib import Path

from scanengine import report_plan
from scanengine.area_words import CHECKED, NOT_CHECKED, PARTLY, RECORDED, area_words
from scanengine.client_words import client_text
from scanengine.scope import parse_ipv4
from scanengine.unclassified import device_role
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
WORST_ORDER = ("critical", "high", "medium", "low", "unknown", "nothing", "fragile", "unchecked")
WORST_WORD = {**LEVEL_WORD, "nothing": "Nothing found", "fragile": "Left alone", "unchecked": "Not checked"}
# what a level means for the reader, and what to do: the report's own plain words (new in v2, plan section 9)
LEVEL_MEANS = {
    "critical": "An attacker who reaches this device could take it over or reach its data. Fix it first.",
    "high": "A serious weakness an attacker could use. Fix it soon.",
    "medium": "A weakness that helps an attacker who is already inside the network. Plan the fix.",
    "low": "A small weakness. Fix it when convenient.",
    "info": "Worth knowing; nothing here needs fixing on its own.",
    "unknown": "The vulnerability lists give it no score yet. Check it with the vendor's advice.",
}
KEV_MEANS = "Attackers are already using this flaw (it is on CISA's list of known exploited vulnerabilities)."
SURE_MEANS = "Confirmed: the installed software version is one the flaw affects."
LIKELY_MEANS = ("Likely, not confirmed: the version the service announces matches the flaw; nothing was tried "
                "against it, and a vendor fix that keeps the version number would make this match wrong.")
FRAGILE_MEANS = ("Found and port-listed only, never probed for versions, SMB, web, TLS or SSH, so there is no result "
                 "for it either way. Its safety rests on the network around it.")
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


def _headline(run_state: str, ran: bool, findings: list, n: int, k: int) -> dict:
    """home.js headline() for an ended run: `lead` + highlighted `hl` + `rest` (one highlighted phrase per page)."""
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
    return {"lead": "", "hl": first, "rest": second}


def _means(it) -> str:
    out = [LEVEL_MEANS.get(it.level, LEVEL_MEANS["unknown"])]
    if it.kev:
        out.append(KEV_MEANS)
    if it.kind == "vuln":
        out.append(SURE_MEANS if it.sure else LIKELY_MEANS)
    return " ".join(out)


def plan_of(run, devices: list, findings: list, rows, vctx, areas: dict) -> dict:
    ran = areas["vulns"]["word"] in (CHECKED, PARTLY)                    # model.js matchingRan
    view, shown = report_plan.plan_inputs(run, devices, rows, vctx)
    plan = report_plan.build_plan(view, findings, shown)
    n = len(plan.items)
    k = sum(1 for it in plan.items if it.kev) if ran else 0
    items = [{"key": it.key, "kind": it.kind, "level": it.level, "level_word": LEVEL_WORD.get(it.level, "No score"),
              "sure": it.sure, "kev": it.kev, "title": client_text(it.title), "text": client_text(it.text),
              "title_raw": it.title, "means": _means(it), "devices": list(it.devs.values()),
              "device_ids": [d for d in it.devs if isinstance(d, str)],
              "cves": len([c for c in it.cves if c])} for it in plan.items]
    reach = plan.reach()
    steps, everyone = reach["steps"], reach["all"]
    line = None
    if steps:
        cum = steps[-1]["cum"]
        line = (f"The first {len(steps)} {_pl(len(steps), 'fix reaches', 'fixes reach')} {cum} of {everyone} "
                f"{_pl(everyone, 'device that needs', 'devices that need')} attention")
    return {"ran": ran, "items": items, "count": n, "kev": k if ran else None,
            "reach": {"steps": steps, "all": everyone, "line": line},
            "headline": _headline(run.state, ran, findings, n, k)}


def _worst_by_device(plan: dict) -> dict:
    worst: dict = {}
    for it in plan["items"]:
        for d in it["device_ids"]:
            lv = it["level"] if it["level"] in LEVEL_WORD else "unknown"
            if d not in worst or WORST_ORDER.index(lv) < WORST_ORDER.index(worst[d]):
                worst[d] = lv
    return worst


def network_of(devices: list, plan: dict, allow: tuple, fragile_why, run_range: str | None) -> dict:
    """Page 6: each device once, in the first scope range that holds its first address (else "Other addresses"), with
    its worst problem. A fragile device is "left alone" with its reason; a device in no fix reads "nothing found" only
    when the vulnerability check ran, else "not checked" (never shown as fine)."""
    worst = _worst_by_device(plan)
    groups: dict = {}
    order = [str(n) for n in allow] or [run_range or "This run's range"]
    roles: Counter = Counter()
    fragile = []
    for d in devices:
        ips = [ip for ip in d.get("ips") or [d["id"]] if isinstance(ip, str)]
        addr = parse_ipv4(ips[0]) if ips else None
        net = next((str(n) for n in allow if addr is not None and addr in n), None) if allow else order[0]
        key = net or "Other addresses"
        role = device_role(d)
        roles[role] += 1
        if d.get("fragile") is True:
            w = "fragile"
            why = fragile_why(d) or FRAGILE_NO_REASON
            fragile.append({"id": d["id"], "name": _name(d), "role": role, "why": why})
        else:
            w, why = worst.get(d["id"]) or ("nothing" if plan["ran"] else "unchecked"), None
        groups.setdefault(key, []).append({"id": d["id"], "ips": ips, "name": _name(d), "role": role,
                                           "worst": w, "worst_word": WORST_WORD[w], "why": why})
    keys = [k for k in order if k in groups] + [k for k in groups if k not in order]
    out = []
    for k in keys:
        rows = sorted(groups[k], key=lambda r: WORST_ORDER.index(r["worst"]))
        counts = Counter(r["worst"] for r in rows)
        out.append({"range": k, "devices": rows, "count": len(rows),
                    "by_worst": [{"worst": w, "word": WORST_WORD[w], "n": counts[w]} for w in WORST_ORDER if counts[w]]})
    return {"areas": out, "roles": roles.most_common(), "fragile": fragile, "fragile_means": FRAGILE_MEANS}


def _name(d: dict) -> str:
    n = d.get("names") if isinstance(d.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    return n.get("netbios") or n.get("rdp") or (tls[0] if tls else "") or d["id"]


def glance_of(kpis: dict, plan: dict, network: dict) -> list[dict]:
    """Page 2's figures. A figure the run could not count reads "Not checked", never 0."""
    n_frag = len(network["fragile"])
    return [
        {"key": "devices", "value": kpis["devices"], "label": "Devices found",
         "means": (f"Every device that answered inside the range you approved; {kpis['unknown_role']} of them could "
                   f"not be given a type yet.")},
        {"key": "open", "value": plan["count"], "label": "Open problems",
         "means": "One line per fix on the next page: a weak setting, or software with known vulnerabilities, "
                  "on one or more devices."},
        {"key": "kev", "value": plan["kev"] if plan["ran"] else None, "word": None if plan["ran"] else "Not checked",
         "label": "Already used by attackers",
         "means": ("Fixes for flaws on CISA's list of known exploited vulnerabilities: do these first."
                   if plan["ran"] else "The check for known vulnerabilities did not run in this scan.")},
        {"key": "internet", "value": None, "word": "Not checked", "label": "Answer from the internet",
         "means": "No outside scan on this console: this scan looked from inside the network only."},
        {"key": "fragile", "value": n_frag, "label": "Left alone on purpose", "means": FRAGILE_MEANS},
    ]


def area_rows(areas: dict) -> dict:
    """Page 2's checked / not checked lists, with the reason in client words."""
    out = {"checked": [], "partly": [], "recorded": [], "not_checked": []}
    for key, label in AREAS:
        a = areas.get(key) or {"word": NOT_CHECKED, "reason": None}
        why = client_text(a.get("reason")) if a.get("reason") else None
        row = {"key": key, "label": label, "word": a["word"], "why": why}
        out[{CHECKED: "checked", PARTLY: "partly", RECORDED: "recorded"}.get(a["word"], "not_checked")].append(row)
    return out
