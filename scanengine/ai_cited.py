"""NEXT 168 R6 (PLAN §2 "AI-cited slots, reserved"; AI-PROGRAM-30N steps 6-7): the report's two places for cited AI notes,
and the checks a note passes before either prints it. Nothing writes the record yet; with none, the report is unchanged.

The record is the run folder's `ai_cited.json`: a list of {"finding": "F:<rule>" | null, "text": str, "cites": [fact id]}.
The facts are the analyst's own (analyst.facts_of), built from the report's context. A note is kept only if it passes the
analyst validator's checks (analyst_validate._common: an object, its text text, every citation one of this run's facts, no
number and no address the cited facts do not hold, no link or markup) and these: no severity word, since the AI proposes,
cites or drops, may only tighten, and never sets a count or a severity; a `finding` that is null or one of this run's
findings, with at most one note per finding; at most MAX_GENERAL notes without one. A refused note is not printed and
nothing says an AI looked: the page reads as if the record were not there. A record that is missing, not a plain file,
unreadable, not a list, or keeps no note is None: no slot at all (a damaged note must not cost the reader the report)."""
import json
import re
from pathlib import Path

from scanengine import analyst
from scanengine.analyst_validate import _common
from scanengine.report import is_plain_file

RECORD = "ai_cited.json"
MAX_GENERAL = 5
SEVERITY = re.compile(r"\b(?:critical|high|medium|low|info|informational|severity|severe)\b", re.I)


def _devices(run_dir: Path) -> list[dict]:
    return [d for d in analyst._read_inventory(Path(run_dir)) if isinstance(d, dict) and "id" in d]


def index_of(ctx: dict, run_dir: Path, site) -> dict:
    """This run's fact index, as the analyst cites it."""
    return analyst.facts_of(ctx, _devices(run_dir), site)["index"]


def validate(notes: list, index: dict, run_dir: Path) -> tuple[list[dict], list[dict]]:
    """(kept notes, refused [{reason, item}]), in record order."""
    run_ips = {ip for d in _devices(run_dir) for ip in d.get("ips", [d.get("id")]) if isinstance(ip, str)}
    kept, refused, noted = [], [], set()
    for item in notes:
        out, reason = _common(item, "ai_cited", index, run_ips)
        finding = item.get("finding") if isinstance(item, dict) else None
        if reason is None and SEVERITY.search(out["text"]):
            reason = "states a severity word (the AI never sets a severity)"
        if reason is None and finding is not None and not (
                isinstance(finding, str) and finding.startswith("F:") and finding in index):
            reason = f"no such finding {finding!r}"
        if reason is None and finding is not None and finding in noted:
            reason = f"{finding} noted twice"
        if reason is None and finding is None and sum(1 for k in kept if k["finding"] is None) >= MAX_GENERAL:
            reason = f"more than {MAX_GENERAL} notes for page 8"
        if reason:
            refused.append({"reason": reason, "item": str(item)[:300]})
            continue
        if finding is not None:
            noted.add(finding)
        kept.append({"finding": finding, "text": out["text"], "cites": out["cites"]})
    return kept, refused


def for_report(run_dir: Path, ctx: dict, site) -> dict | None:
    """{"by_finding": {rule: [note]}, "general": [note]} for the two slots, or None (see the module doc)."""
    path = Path(run_dir) / RECORD
    if not is_plain_file(path):
        return None
    try:
        notes = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(notes, list) or not notes:
        return None
    kept, _refused = validate(notes, index_of(ctx, run_dir, site), run_dir)
    if not kept:
        return None
    by_finding: dict[str, list] = {}
    for n in kept:
        if n["finding"] is not None:
            by_finding.setdefault(n["finding"][2:], []).append(n)
    return {"by_finding": by_finding, "general": [n for n in kept if n["finding"] is None]}
