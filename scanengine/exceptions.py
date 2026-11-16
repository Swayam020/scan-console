"""sites/NAME/exceptions.yml -> accepted risks and false positives (spec §8d site loop :479-482).

One item per finding the site has accepted: the rule id, the device (the inventory id, which is that
device's first address, `scanengine/inventory.py:269`), the decision, the reason, the approver and the
expiry. The finding keeps its row in `findings.json` and only shows as "accepted until DATE", and an
expired item annotates nothing, so the finding reappears by itself: nothing here deletes or rewrites.

One bad item costs one exception, never the file — the shape of `scanengine/rules.py:116-148`: `_parse`
collects its problems and keeps every item it could read, and a document whose top level is not a
mapping is one problem and no items. Every problem line names the file by name, never by path: the
lines go onto a page several people read, and the site folder is where a client's names are.

No file but the one asked for is read, and no rule id is guessed: `known_rules` is the caller's union of
the ids in `config/rules.yml`, the ids in the site's `rules.yml` and `coverage.FLEET_RULES`
(`scanengine/coverage.py:27-30`). An id it was not given is a problem line, not a drop — the site may
write that rule next week, the tolerance `scanengine/rules.py:169-173` shows for `disable:`.

That union is `known_rule_ids` here, because more than one reader needs it and two copies drifted to
slightly different answers: it is what the findings page (`app/rundata.py`), the report and the doctor
all check a site's ids against. `problem_lines` puts the two together — a site folder in, the problem
lines out, exactly as the findings page reads them — so a command that only has to *say* what is wrong
with a site's file cannot invent a second reading of it.
"""
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

from scanengine import rules
from scanengine.coverage import FLEET_RULES
from scanengine.rules import NOT_A_MAPPING

EXCEPTIONS_FILE = "exceptions.yml"
# The site's own rule layer, the second layer `known_rule_ids` reads beside the product's.
RULES_FILE = "rules.yml"
# The product's rules, the first layer of every site's (`scanengine/analyst.py:19` names the same
# file for the same reason: a proposal, an exception and a report all ask "can this site fire it").
PRODUCT_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
EXCEPTIONS_KEY = "exceptions"
DECISIONS = ("accepted-risk", "false-positive")
KEYS = ("rule", "device", "decision", "reason", "approver", "expires")
NOT_PARSEABLE = "not parseable as YAML"           # a file no document can be read out of
NOT_A_LIST = "exceptions must be a list of items"
EXPIRES_WANTED = "expires must be a date, like 2026-12-31"
# The one id refused rather than questioned: that finding carries `devices: []` and an `agents` list
# (`scanengine/coverage.py:137-148`), so there is no device for an exception to attach to.
FLEET_PROBLEM = "the fleet finding names agents, not devices, so an exception does not apply"


@dataclass(frozen=True)
class Accepted:
    rule: str
    device: str
    decision: str
    reason: str
    approver: str
    expires: date


def _expiry(value):
    """The item's expiry as a date, or None. A timestamp is refused, not truncated, the way
    `scanengine/engagement.py:62-65` refuses one where a date is wanted: a site writes a day."""
    if isinstance(value, datetime) or not isinstance(value, date):
        return None
    return value


def _problem(item: dict) -> str | None:
    """Why this item cannot hold its finding down, or None. One problem per item, the way
    `rules._parse` reports one, in the order a reader can act on it: the finding this id can never
    speak of first, then sign it, then the decision, then the date it runs to.

    The fleet check comes before the missing-keys one because a site that read the fleet finding's own
    wording (`scanengine/coverage.py:137-148`: agents, not devices) writes no `device:` at all, and
    "missing device" would tell it to add the one key that cannot exist: an item is refused for that
    rule whatever else it lacks, and the line it deserves is the one that says why."""
    if item.get("rule") in FLEET_RULES:
        return FLEET_PROBLEM                        # no device can carry this rule's exception
    missing = [k for k in KEYS if not item.get(k)]
    if missing:
        return f"missing {missing[0]}"              # an acceptance nobody signed holds nothing down
    if item["decision"] not in DECISIONS:
        return f"decision must be one of {', '.join(DECISIONS)}"
    return None if _expiry(item["expires"]) else EXPIRES_WANTED


def _parse(raw: dict, name: str, known_rules: set[str] | None) -> tuple[list[Accepted], list[str]]:
    items: list[Accepted] = []
    problems: list[str] = []
    entries = raw.get(EXCEPTIONS_KEY) or []
    if not isinstance(entries, list):
        return items, [f"{name}: {NOT_A_LIST}"]
    for i, item in enumerate(entries):
        if not isinstance(item, dict):
            problems.append(f"{name}: exceptions[{i}]: {NOT_A_MAPPING}")
            continue
        rule = str(item.get("rule") or "?")        # a rule-less item is still worth pointing at
        problem = _problem(item)
        if problem:
            problems.append(f"{name}: exceptions[{i}] ({rule}): {problem}")
            continue
        if known_rules is not None and rule not in known_rules:
            # kept, and only questioned: the site may add this rule to its own rules.yml next week
            problems.append(f"{name}: exceptions[{i}] ({rule}): unknown rule id {rule!r}")
        items.append(Accepted(rule, str(item["device"]), str(item["decision"]), str(item["reason"]),
                              str(item["approver"]), _expiry(item["expires"])))
    return items, problems


def _read(path: Path, known_rules: set[str] | None) -> tuple[list[Accepted], list[str]]:
    """One file's items and problems. Never raises, and a file that is not there is neither: every
    site starts without an exceptions file, so that is no gap (`scanengine/doctor.py:517-527`)."""
    name = path.name
    if not path.is_file():
        return [], []
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError):    # unreadable, or no document in it: the file says nothing
        return [], [f"{name}: {NOT_PARSEABLE}"]
    if not isinstance(raw, dict):       # a list, a string, a number: the file holds no exceptions
        return [], [f"{name}: {NOT_A_MAPPING}"]
    return _parse(raw, name, known_rules)


def load(path: Path | None) -> tuple[list[Accepted], list[str]]:
    """The accepted risks in one file, with no rule-id check to make: the caller holding the rule
    ids — every caller holding a site folder — goes through for_site, which has them to hand."""
    if path is None:
        return [], []
    return _read(Path(path), None)


def for_site(site_dir: Path, known_rules: set[str] | None = None) -> tuple[list[Accepted], list[str]]:
    """A site folder's own `exceptions.yml` (spec §8d :479-482); a folder without one is no items and
    no problems. `known_rules` is the caller's union of every rule id this site can fire; None asks
    nothing of any id."""
    return _read(Path(site_dir) / EXCEPTIONS_FILE, known_rules)


def known_rule_ids(site_dir: Path, product_rules: Path | None = None) -> set[str]:
    """Every rule id one site can fire, which is what its `exceptions.yml` is checked against: the
    product's rules, the site's own on top of them, and the fleet ids that are no rules.yml rule at
    all (`scanengine/analyst.py:121-131` builds the same union to keep a proposal from duplicating
    them). A site `rules.yml` that will not read costs only its own ids, and a product file it cannot
    read leaves the fleet ids, so this answers what it can and is never a gap — the reading the
    findings page, the report and the doctor all three owe the same site.

    `product_rules` is a seam for a caller holding its own product layer (a test's copied `config/`);
    by default it is the shipped `config/rules.yml`."""
    default = Path(product_rules) if product_rules is not None else PRODUCT_RULES
    own = Path(site_dir) / RULES_FILE
    try:
        got = rules.load_layers(default, own if own.is_file() else None)
    except (OSError, ValueError, yaml.YAMLError):   # a site layer that is not YAML
        try:
            got = rules.load(default)
        except (OSError, ValueError, yaml.YAMLError):    # no product rules to ask either
            return set(FLEET_RULES)
    return set(FLEET_RULES) | {r.id for r in got.rules}


def problem_lines(site_dir: Path, product_rules: Path | None = None) -> list[str]:
    """A site folder's `exceptions.yml` problems, read the way the findings page reads them — the
    loader's lines, with every rule id the site can fire handed to the unknown-id check, so a page, a
    report and `scan doctor` say one thing about one file (`sites/example/exceptions.yml`: the run page
    and `scan doctor` print one line per unreadable item). Only the lines: a caller that also wants the
    items that DID read goes through `for_site`, which needs the site folder for nothing else.

    No file, no items, no lines (`_read`), because every site starts without one: this is a command's
    annotation material, never a gap, and it never raises. The rule layers are read only once a file
    asks — the same order `app/rundata.py:147-154` keeps, so a site with no exceptions file costs no
    parsing at all."""
    site_dir = Path(site_dir)
    if not (site_dir / EXCEPTIONS_FILE).is_file():
        return []
    return for_site(site_dir, known_rule_ids(site_dir, product_rules))[1]


def status(items, rule: str, device: str, today: date) -> dict | None:
    """The annotation for this rule on this device, or None. Both are compared exactly, `device` being
    the inventory id. `expires >= today`: an exception covers the date the site itself wrote and lapses
    the morning after, with no other action (`:481`). Two items for one rule and device: the later
    expiry wins, so the fresher decision stands whichever order the file lists them in."""
    held = [i for i in items if i.rule == rule and i.device == device and i.expires >= today]
    top = max(held, key=lambda i: i.expires, default=None)
    if top is None:
        return None
    return {"decision": top.decision, "until": top.expires, "approver": top.approver,
            "reason": top.reason}


def named_devices(finding) -> list[str] | None:
    """The devices a finding names, as the inventory ids `status` matches on, or None for a finding
    an exception cannot speak of: no `devices` list, or an entry with no id in it, and — E4, the
    `all([])` trap — a finding that names no device at all, which is the device-less fleet finding
    (`scanengine/coverage.py:137-148`): "every device is excepted" is vacuously true of it, and it
    would otherwise accept itself out of every page that shows it."""
    hits = finding.get("devices") if isinstance(finding, dict) else None
    if not isinstance(hits, list) or not hits:
        return None
    ids = [str(h["id"]) for h in hits if isinstance(h, dict) and h.get("id")]
    return ids if len(ids) == len(hits) else None


def accepted(items, finding, today: date) -> dict | None:
    """What these exceptions say of one finding as of `today`, or None: the annotation a page puts
    beside a row the site has signed off, and nothing else — the finding keeps its place in the
    list, because an exception annotates and never rewrites. `status` answers for one device, this
    for a whole finding, and it is the one rule both readers apply: the console's findings page
    (through `app.rundata.accepted`) and the report's section 2 ask this, so they cannot disagree.

    One item is one rule on one device, so a finding is accepted only when EVERY device it names is
    excepted for its rule and still in date; where the devices' items disagree, the acceptance that
    lapses first is the one shown, so a page never promises a date the site has not covered. Some
    but not all of them gives the same answer with `partial` true, which is not an acceptance and
    counts as none. Expired items hold nothing down (`status`)."""
    ids = named_devices(finding)
    if ids is None or not items:
        return None
    rule = str(finding.get("rule") or "")
    held = [h for h in (status(items, rule, d, today) for d in ids) if h is not None]
    if not held:
        return None
    top = min(held, key=lambda h: h["until"])
    return {"decision": top["decision"], "until": top["until"], "approver": top["approver"],
            "partial": len(held) != len(ids)}
