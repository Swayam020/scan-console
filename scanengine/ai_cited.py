"""NEXT 168 R6 (PLAN §2 "AI-cited slots, reserved"; AI-PROGRAM-30N steps 6-7): the report's two places for cited AI notes,
and the checks a note passes before either prints it. Nothing writes the record yet; with none, the report is unchanged.

The record is the run folder's `ai_cited.json`: a list of {"finding": "F:<rule>" | null, "text": str, "cites": [fact id]}.
The facts are the analyst's own (analyst.facts_of), built from the report's context. A note is kept only if it passes the
analyst validator's checks (analyst_validate._common: an object, its text text, every citation one of this run's facts, no
number and no address the cited facts do not hold, no link or markup) and these: no severity word, since the AI proposes,
cites or drops, may only tighten, and never sets a count or a severity; a `finding` that is null or one of this run's
findings, with at most one note per finding; at most MAX_GENERAL notes without one; r6b (review 1eb0cfe2): no loosening
word, no count in words, at most MAX_CITES citations, a decimal checked whole, and a note over MAX_TEXT refused, never cut. A refused note is not printed and
nothing says an AI looked: the page reads as if the record were not there. A record that is missing, not a plain file,
unreadable, not a list, or keeps no note is None: no slot at all (a damaged note must not cost the reader the report)."""
import json
import re
import unicodedata
from pathlib import Path

from scanengine import analyst
from scanengine.analyst_validate import IPV4, MAX_TEXT, _common
from scanengine.report import is_plain_file

RECORD = "ai_cited.json"
MAX_GENERAL = 5
MAX_CITES = 6                     # r6b SHOULD-3: citing every fact would license every number in the run
MAX_BYTES = 256 * 1024            # r6b NIT-3: a record is a few notes; a bigger file is not read at all
MAX_NOTES = 50                    # r6b NIT-3: at most this many items are looked at
# r6b SHOULD-2 (review 1eb0cfe2): "may only tighten, never sets a severity". Conservative by design: a word that rates, raises
# or loosens a finding, or tells the reader to set one aside, refuses the note, inflected forms included; so does a count in
# words (the number checks see digits only). Over-broad on purpose (it refuses "high port"): a refused note costs nothing.
SEVERITY = re.compile(r"\b(?:critical\w*|high\w*|medium|low(?:er|est)?|info|informational|sever(?:e|ely|er|est|ity|ities)|urgen\w*|danger\w*|"
                      r"serious\w*|priorit\w*|risk\w*|minor|major|worst|grav(?:e|er|est|ely|ity)|pressing|"
                      r"exploitab\w*)\b", re.I)                # r6c NIT-A/NIT-B: more raising words; "several" is not one
LOOSENING = re.compile(r"\b(?:benign|harmless|ignor\w*|false[\s-]+positives?|safe(?:ly)?|resolv\w*|accept\w*|dismiss\w*|"
                       r"no\s+action|not\s+(?:an?\s+)?(?:issue|problem|concern)|instructions?|fine|mitigat\w*|"
                       r"patched|disregard\w*|all\s+clear)\b", re.I)   # r6c NIT-A: more loosening and instructing words
NUMBER_WORDS = re.compile(r"\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|"
                          r"fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|"
                          r"ninety|hundreds?|thousands?|dozens?|half|single|double|twice|thrice|once)\b", re.I)
DECIMAL = re.compile(r"(?<![\d.])\d+(?:\.\d+)+(?!\.?\d)")   # a sentence's own full stop after it still ends the token
JOINED = re.compile(r"(?<![\d.,/])\d+(?:[,/]\d+)+(?![,/]?\d)")  # r6c NIT-A: "3,4" and "3/4" are one number each, never in a fact
PERCENT = re.compile(r"\d\s*%|\bper\s*cent\b", re.I)          # r6c NIT-A: no fact holds a percentage


def _odd_characters(text: str) -> str | None:
    """r6c SHOULD-A (review 8929e7ad): the word checks read what the reader sees only if the text has no invisible or
    look-alike characters. Notes are English: a format, private-use or surrogate character, a non-ASCII letter, or any
    text NFKC would change (fullwidth, ligatures) is refused, never cleaned."""
    if unicodedata.normalize("NFKC", text) != text:
        return "carries characters that normalise to others (fullwidth or compatibility forms)"
    for c in text:
        if unicodedata.category(c) in ("Cf", "Co", "Cs", "Cc") and c not in "\n\t":
            return f"carries an invisible or private character U+{ord(c):04X}"
        if c.isalpha() and not c.isascii():
            return f"carries a non-ASCII letter U+{ord(c):04X}"
    return None


def _devices(run_dir: Path) -> list[dict]:
    return [d for d in analyst._read_inventory(Path(run_dir)) if isinstance(d, dict) and "id" in d]


def index_of(ctx: dict, run_dir: Path, site) -> dict:
    """This run's fact index, as the analyst cites it."""
    return analyst.facts_of(ctx, _devices(run_dir), site)["index"]


def validate(notes: list, index: dict, run_dir: Path) -> tuple[list[dict], list[dict]]:
    """(kept notes, refused [{reason, item}]), in record order."""
    run_ips = {ip for d in _devices(run_dir) for ip in d.get("ips", [d.get("id")]) if isinstance(ip, str)}
    kept, refused, noted = [], [], set()
    for item in notes[:MAX_NOTES]:
        text, cites = (item.get("text"), item.get("cites")) if isinstance(item, dict) else (None, None)
        if isinstance(text, str) and len(text.strip()) > MAX_TEXT:      # r6b SHOULD-4: checked whole, never cut after
            out, reason = None, f"longer than {MAX_TEXT} characters"
        elif isinstance(cites, list) and len(set(map(str, cites))) > MAX_CITES:
            out, reason = None, f"cites more than {MAX_CITES} facts"
        else:
            out, reason = _common(item, "ai_cited", index, run_ips)
        finding = item.get("finding") if isinstance(item, dict) else None
        if reason is None:
            reason = _odd_characters(out["text"])
        if reason is None and (m := PERCENT.search(out["text"])):
            reason = f"states {m.group()!r}, a percentage (no fact holds one)"
        if reason is None and (m := JOINED.search(out["text"])):
            reason = f"states the number {m.group()}, which the cited facts do not hold"
        if reason is None and (m := SEVERITY.search(out["text"])):
            reason = f"states {m.group()!r}, a severity word (the AI never sets a severity)"
        if reason is None and (m := LOOSENING.search(out["text"])):
            reason = f"states {m.group()!r}, which loosens a finding or instructs (the AI may only tighten)"
        if reason is None and (m := NUMBER_WORDS.search(out["text"])):
            reason = f"states {m.group()!r}, a number in words (numbers are checked as digits)"
        if reason is None:
            # whole tokens on both sides: "3.4" is not held by a fact that says 13.45
            held = set(DECIMAL.findall(IPV4.sub(" ", " ".join(json.dumps(index[c]["data"]) for c in out["cites"]))))
            bad = [d for d in DECIMAL.findall(IPV4.sub(" ", out["text"])) if d not in held]
            if bad:
                reason = f"states the number {bad[0]}, which the cited facts do not hold (a decimal is one number)"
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
        if path.stat().st_size > MAX_BYTES:
            return None
        notes = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):     # r6b SHOULD-1: a deeply nested record costs no report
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
