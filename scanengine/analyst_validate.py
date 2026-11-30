"""The analyst's validator (M4b Task 3): the only path from a model answer to analyst.md.

Every check is structural and holds on any network (Ruling M4b-1) — nothing here knows what a
good answer for one client looks like. An item survives only if it cites facts that exist, names
no address outside the facts it cites, and (per section) combines >= 2 facts, ranks a real finding,
explains a real gap, or proposes a rule that parses, is new and matches a device. Lists the reader
relies on are completed or computed here: a finding the model left unranked is appended, and a
rule proposal's matching devices come from `rules.matches`, never from the model. Whatever a
hostile hostname talked the model into (Ruling M4b-2) has to pass the same checks.
"""
import json
import re
from pathlib import Path

from scanengine import coverage as cov
from scanengine import rules
from scanengine.analyst import PRODUCT_RULES

SECTIONS = ("summary", "chains", "priorities", "gaps", "rule_proposals")
TEXT_FIELDS = {"summary": ("text",), "chains": ("title", "text"),
               "priorities": ("why", "first_step"), "gaps": ("text",),
               "rule_proposals": ("why",),
               "ai_cited": ("text",)}     # NEXT 168 R6: a cited AI note (scanengine/ai_cited.py); not an analyst section
MAX_TEXT = 1200
MAX_SUMMARY = 5
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# A fact id written inline ("(G:1)", "P:445/tcp"): an id the item cites is a label, not a number.
CITE = re.compile(r"\b[A-Z]:[^\s,;()\[\]]+")
# Links, images, URLs, e-mail and tags: an injected instruction could hide run data in a URL a
# markdown viewer fetches (Ruling M4b-2). Advice never needs one, so any item carrying one goes.
LINKISH = re.compile(r"\]\(|!\[|<[a-zA-Z/!]|[a-zA-Z][a-zA-Z0-9+.-]*:(?://|[^\s]*@)|javascript:|"
                     r"www\.|\S+@\S+\.\w")


class AnalystError(Exception):
    pass


def _parse(raw: str) -> dict:
    text = (raw or "").split("</think>")[-1].strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.S)
    if fenced:
        text = fenced.group(1)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise AnalystError(f"the answer is not JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise AnalystError("the answer is not a JSON object")
    for key in SECTIONS:
        if not isinstance(data.get(key, []), list):
            raise AnalystError(f"the answer's {key!r} is not a list")
    return data


def _allowed_ips(cites: list[str], index: dict) -> set[str]:
    """Every address the cited facts mention: a sentence may only name these."""
    found = set()
    for c in cites:
        found |= set(IPV4.findall(c + " " + json.dumps(index[c]["data"])))
    return found


def _allowed_numbers(cites: list[str], index: dict) -> set[str]:
    """Every number the cited facts hold, addresses taken out first so their octets do not count."""
    text = IPV4.sub(" ", " ".join(json.dumps(index[c]["data"]) for c in cites))
    return set(re.findall(r"\d+", text))


def _common(item, section: str, index: dict, run_ips: set[str]) -> tuple[dict | None, str | None]:
    """The checks every item passes: an object, its text fields text, valid citations, and no
    address outside this run or outside the facts it cites. Returns (cleaned item, None) or
    (None, reason)."""
    if not isinstance(item, dict):
        return None, "not an object"
    cites = item.get("cites")
    if not isinstance(cites, list) or not cites:
        return None, "no citation"
    if not all(isinstance(c, str) for c in cites):
        return None, "unknown citation (not a fact id)"
    unknown = [c for c in cites if c not in index]
    if unknown:
        return None, f"unknown citation {unknown[0]!r}"
    out = {"cites": list(dict.fromkeys(cites))}
    allowed = _allowed_ips(out["cites"], index)
    numbers = _allowed_numbers(out["cites"], index)
    for key in TEXT_FIELDS[section]:
        value = item.get(key)
        if not isinstance(value, str) or not value.strip():
            return None, f"{key} is not text"
        if LINKISH.search(value):
            return None, f"{key} carries a link or markup"
        bare = CITE.sub(lambda m: " " if m.group().rstrip(".:") in out["cites"] else m.group(), value)
        for number in re.findall(r"\d+", IPV4.sub(" ", bare)):
            if number not in numbers:
                return None, f"{key} states the number {number}, which the cited facts do not hold"
        for ip in IPV4.findall(value):
            if ip not in run_ips:
                return None, f"names {ip}, which is not in this run"
            if ip not in allowed:
                return None, f"names {ip}, which is not in the cited facts"
        out[key] = value.strip()[:MAX_TEXT]
    return out, None


def _proposal(item: dict, kept: dict, existing: list, devices: list[dict]) -> str | None:
    """None if the proposed rule may be shown (and fills kept["rule"], kept["matches"])."""
    rule = item.get("rule")
    if not isinstance(rule, dict):
        return "invalid: no rule object"
    parsed = rules._parse({"rules": [rule]})
    if parsed.errors or not parsed.rules:
        return f"invalid: {parsed.errors[0] if parsed.errors else 'not a rule'}"
    new = parsed.rules[0]
    for text in (new.id, new.title, new.action):
        if LINKISH.search(text) or IPV4.search(text):
            return "invalid: the rule's text carries a link, markup or an address"
    if new.id in cov.FLEET_RULES:
        return f"already exists (id {new.id})"
    for old in existing:
        if old.id == new.id:
            return f"already exists (id {old.id})"
        if old.when == new.when:
            return f"already exists (same condition as {old.id})"
    matches = [d["id"] for d in devices if rules.matches(d, new.when)]
    if not matches:
        return "matches no device in this run"
    kept["rule"] = {"id": new.id, "severity": new.severity, "title": new.title, "when": new.when,
                    "action": new.action}
    kept["matches"] = matches
    return None


def validate(raw: str, pack: dict, devices: list[dict], site_rules: Path | None) -> dict:
    """The kept items per section plus `dropped` [{section, reason, item}] — see module doc."""
    data = _parse(raw)
    index = pack["index"]
    run_ips = {ip for d in devices for ip in d.get("ips", [d.get("id")]) if isinstance(ip, str)}
    existing = rules.load_layers(PRODUCT_RULES, site_rules).rules
    result = {key: [] for key in SECTIONS}
    dropped = []

    def drop(section, reason, item):
        dropped.append({"section": section, "reason": reason, "item": str(item)[:300]})

    for section in SECTIONS:
        for item in data.get(section, []):
            kept, reason = _common(item, section, index, run_ips)
            if reason is None and section == "chains" and len(kept["cites"]) < 2:
                reason = "a chain must combine at least two facts"
            if reason is None and section == "gaps" and not any(c.startswith("G:") for c in kept["cites"]):
                reason = "does not cite a gap fact"
            if reason is None and section == "priorities":
                finding = item.get("finding")
                rank = item.get("rank")
                if not (isinstance(finding, str) and finding.startswith("F:") and finding in index):
                    reason = f"no such finding {finding!r}"
                elif any(p["finding"] == finding for p in result["priorities"]):
                    reason = f"{finding} ranked twice"
                elif not isinstance(rank, int) or isinstance(rank, bool):
                    reason = "rank is not a number"
                else:
                    kept |= {"finding": finding, "rank": rank, "title": index[finding]["data"]["title"]}
            if reason is None and section == "rule_proposals":
                reason = _proposal(item, kept, existing, devices)
            if reason is None and section == "summary" and len(result["summary"]) >= MAX_SUMMARY:
                reason = f"more than {MAX_SUMMARY} summary lines"
            if reason:
                drop(section, reason, item)
            else:
                result[section].append(kept)

    result["priorities"].sort(key=lambda p: p["rank"])
    for n, p in enumerate(result["priorities"], 1):  # 1..n: a dropped rank leaves no hole
        p["rank"] = n
    ranked = {p["finding"] for p in result["priorities"]}
    tried = {d["item"] for d in dropped if d["section"] == "priorities"}
    for fid, fact in index.items():                 # every finding is in the list, ranked or not
        if fid.startswith("F:") and fid not in ranked:
            note = ("ranked by the analyst, but its reasoning was dropped by validation"
                    if any(fid in t for t in tried) else "not ranked by the analyst")
            result["priorities"].append({"finding": fid, "rank": None, "title": fact["data"]["title"],
                                         "note": note, "cites": [fid]})
    result["dropped"] = dropped
    return result


def render_markdown(result: dict, meta: dict) -> str:
    """analyst.md: the kept items with their citations, under the advisory label."""
    cite = lambda c: " ".join(f"[{x}]" for x in c)   # noqa: E731
    out = [f"# Analyst notes — run {meta['run_id']}", "",
           "*Automated analysis, checked against this scan's data; the run's findings are the "
           "record.* "      # analyst.md is the audit artefact: it keeps the model and the drops
           f"Model {meta['model']}, {meta['generated']}; items dropped by validation: "
           f"dropped: {len(result['dropped'])}.", ""]
    if result["summary"]:
        out += ["## Summary", ""] + [f"- {s['text']} {cite(s['cites'])}" for s in result["summary"]] + [""]
    if result["chains"]:
        out += ["## Risks that combine findings", ""]
        for c in result["chains"]:
            out += [f"### {c['title']}", "", f"{c['text']} {cite(c['cites'])}", ""]
    out += ["## Remediation order", ""]
    for p in result["priorities"]:
        if p["rank"] is None:
            out.append(f"- {p['title']} [{p['finding']}] — {p['note']}")
        else:
            out.append(f"{p['rank']}. **{p['title']}** [{p['finding']}] — {p['why']} "
                       f"First step: {p['first_step']} {cite(p['cites'])}")
    out.append("")
    if result["gaps"]:
        out += ["## What this run could not see", ""] + [f"- {g['text']} {cite(g['cites'])}"
                                                         for g in result["gaps"]] + [""]
    if result["rule_proposals"]:
        out += ["## Proposed rules (validated; a person decides)", ""]
        for r in result["rule_proposals"]:
            out += [f"- `{r['rule']['id']}` ({r['rule']['severity']}): {r['rule']['title']} — would "
                    f"match {', '.join(r['matches'])}. {r['why']} {cite(r['cites'])}",
                    f"  `when: {json.dumps(r['rule']['when'])}`"]
        out.append("")
    return "\n".join(out)
