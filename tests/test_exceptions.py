"""`scanengine/exceptions.py`: the site's `exceptions.yml` — accepted risk / false positive per rule
+ device, with reason, approver and expiry (spec §8d site loop `:479-482`, plan Task 11). A finding
keeps its row in `findings.json` and only shows as "accepted until DATE", and an expired exception
reappears by itself: nothing here deletes or rewrites anything, so the two things pinned hardest
below are that one bad item costs one exception — the rest of the file still loads, the way
`scanengine/rules.py:116-148` keeps the good rules when one entry is broken — and that `status`
lapses on the day after the date the site itself wrote (`expires >= today` holds on that date).

The module reads no files of its own: `known_rules` is the caller's union of `config/rules.yml`, the
site's `rules.yml` and `coverage.FLEET_RULES` (`scanengine/coverage.py:27-30`), so an id it has never
heard of is a problem line and NOT a drop — a site may write that rule next week, the same tolerance
`scanengine/rules.py:169-173` shows for `disable:`. One id is dropped, for its own reason: a
`fleet-agent-dark-*` finding carries `devices: []` and an `agents` list
(`scanengine/coverage.py:137-148`), so there is no device for an exception to attach to.

Files are planted under a `tmp_path` site folder — never `sites/example/` — and the only addresses
are RFC 5737 ones, matching the inventory id, which is a device's first address
(`scanengine/inventory.py:269`). Problem lines name the file, never the machine's absolute path: a
gap line is printed on a page several people read, and the site folder is where a client's names are.
"""
from datetime import date

import yaml

from scanengine.coverage import FLEET_RULES, RULE_IN
from scanengine.exceptions import (Accepted, DECISIONS, EXCEPTIONS_FILE, FLEET_PROBLEM, KEYS,
                                   for_site, load, status)
from scanengine.rules import NOT_A_MAPPING

PRINTER = "printer-on-lan"          # a real product rule id (config/rules.yml:104)
KNOWN = {PRINTER, "ssh-weak-algorithms"}
OK = date(2026, 12, 1)
MISSING = object()                  # a key to leave out of an item altogether


def one(**over):
    """One well-formed item; `key=MISSING` means "omit that key from the file entirely"."""
    base = {"rule": PRINTER, "device": "192.0.2.50", "decision": "accepted-risk",
            "reason": "Owner accepts it: an office printer with no data on it",
            "approver": "A. Reviewer", "expires": OK}
    base.update(over)
    return {k: v for k, v in base.items() if v is not MISSING}


def planted(tmp_path, *items):
    """A site folder under tmp_path holding an `exceptions.yml` with these items: the file's path."""
    return raw(tmp_path, yaml.safe_dump({"exceptions": list(items)}))


def raw(tmp_path, text):
    d = tmp_path / "lab-site"
    d.mkdir(parents=True, exist_ok=True)
    f = d / EXCEPTIONS_FILE
    f.write_text(text)
    return f


def test_constants_are_the_ones_the_plan_names():
    assert EXCEPTIONS_FILE == "exceptions.yml"
    assert DECISIONS == ("accepted-risk", "false-positive")
    assert KEYS == ("rule", "device", "decision", "reason", "approver", "expires")


def test_a_well_formed_file_loads_both_items_with_no_problem(tmp_path):
    f = planted(tmp_path, one(), one(rule="ssh-weak-algorithms", device="198.51.100.7",
                                     decision="false-positive", expires=date(2027, 1, 15)))
    items, problems = load(f)
    assert problems == []
    assert [type(i) for i in items] == [Accepted, Accepted]
    assert [(i.rule, i.device, i.decision) for i in items] == [
        (PRINTER, "192.0.2.50", "accepted-risk"),
        ("ssh-weak-algorithms", "198.51.100.7", "false-positive")]
    assert [(i.approver, i.expires) for i in items] == [("A. Reviewer", OK),
                                                        ("A. Reviewer", date(2027, 1, 15))]
    assert items[0].reason.startswith("Owner accepts it")     # the reason repeated back in reports


def test_a_missing_file_is_no_items_and_no_problem(tmp_path):
    """Every site starts without an exceptions file, and `scan doctor` must not call that a gap:
    these two lists are what it turns into checks (`scanengine/doctor.py:517-527`)."""
    assert load(tmp_path / EXCEPTIONS_FILE) == ([], [])


def test_a_top_level_list_is_the_mapping_problem_and_no_items(tmp_path):
    """The product's own words for it (`scanengine/rules.py:31`, as `load` uses them at `:147`)."""
    f = raw(tmp_path, f"- rule: {PRINTER}\n")
    items, problems = load(f)
    assert items == []
    assert problems == [f"{EXCEPTIONS_FILE}: {NOT_A_MAPPING}"]


def test_a_missing_approver_drops_only_that_item(tmp_path):
    """An acceptance nobody signed is the one nobody will defend later, so it does not load — but
    the site's other exceptions still do, and the line says which item and what was missing."""
    f = planted(tmp_path, one(), one(rule="ssh-weak-algorithms", approver=MISSING))
    items, problems = load(f)
    assert [i.rule for i in items] == [PRINTER]
    assert len(problems) == 1
    assert problems[0].startswith(f"{EXCEPTIONS_FILE}: exceptions[1] (ssh-weak-algorithms):")
    assert "approver" in problems[0]


def test_a_decision_outside_the_two_is_refused_by_name(tmp_path):
    """`wontfix` reads like a third verdict the product does not have; the line offers the two it
    does, in the order the plan spells them."""
    f = planted(tmp_path, one(decision="wontfix"))
    items, problems = load(f)
    assert items == []
    assert len(problems) == 1
    assert f"exceptions[0] ({PRINTER})" in problems[0]
    assert "decision must be one of accepted-risk, false-positive" in problems[0]


def test_a_non_date_expiry_drops_the_item_and_names_its_rule(tmp_path):
    """`expires: not-a-date` can never lapse, and an exception that cannot lapse retires a finding
    for good, so it is refused; the line names the rule so the site can find the item."""
    f = planted(tmp_path, one(expires="not-a-date"))
    items, problems = load(f)
    assert items == []
    assert len(problems) == 1
    assert f"exceptions[0] ({PRINTER})" in problems[0]
    assert "expires" in problems[0]


def test_an_unknown_rule_id_stays_in_the_items_with_a_problem_line(tmp_path):
    """The site may add that rule to its own rules.yml next week, so the acceptance is kept and the
    id only questioned — `scanengine/rules.py:169-173` is the same tolerance for `disable:`."""
    f = planted(tmp_path, one(rule="camera-on-lan"))
    items, problems = for_site(f.parent, KNOWN)
    assert [i.rule for i in items] == ["camera-on-lan"]
    assert len(problems) == 1
    assert "unknown rule id" in problems[0] and "camera-on-lan" in problems[0]


def test_a_fleet_rule_is_dropped_because_that_finding_names_agents(tmp_path):
    """The one id refused rather than questioned: a `fleet-agent-dark-*` finding has `devices: []`
    and an `agents` list (`scanengine/coverage.py:137-148`), so no device can carry the exception —
    and it is a known id, so the line must not call it unknown either."""
    f = planted(tmp_path, one(rule=RULE_IN))
    items, problems = for_site(f.parent, KNOWN | set(FLEET_RULES))
    assert items == []
    assert problems == [f"{EXCEPTIONS_FILE}: exceptions[0] ({RULE_IN}): the fleet finding names "
                        f"agents, not devices, so an exception does not apply"]
    assert "unknown rule id" not in problems[0]


def test_a_fleet_rule_with_no_device_still_gets_the_fleet_line(tmp_path):
    """A site that read the fleet finding's own wording — it names agents, not devices
    (`scanengine/coverage.py:137-148`) — writes no `device:` at all, and the missing-keys check would
    tell it to add the one key that cannot exist. The rule is therefore asked first: a fleet item gets
    the fleet line whatever else it lacks, because no amount of filling in makes an exception attach to
    a finding that names no device (`scanengine/exceptions.py`: `FLEET_PROBLEM`)."""
    f = planted(tmp_path, one(rule=RULE_IN, device=MISSING))
    items, problems = for_site(f.parent, KNOWN | set(FLEET_RULES))
    assert items == []
    assert problems == [f"{EXCEPTIONS_FILE}: exceptions[0] ({RULE_IN}): {FLEET_PROBLEM}"]
    assert "missing device" not in problems[0]
    # and the same answer when the item is thin in more than that one way: the fleet line is the whole
    # of what this item can be told, not the first of a list of fixes it cannot complete
    f2 = planted(tmp_path / "second", one(rule=RULE_IN, device=MISSING, reason=MISSING))
    assert for_site(f2.parent, KNOWN | set(FLEET_RULES))[1] == [
        f"{EXCEPTIONS_FILE}: exceptions[0] ({RULE_IN}): {FLEET_PROBLEM}"]


def test_for_site_reads_the_site_folder_and_a_folder_without_one_is_silent(tmp_path):
    f = planted(tmp_path, one(), one(rule="ssh-weak-algorithms", device="198.51.100.7"))
    items, problems = for_site(f.parent, KNOWN)
    assert [i.rule for i in items] == [PRINTER, "ssh-weak-algorithms"]
    assert problems == []
    empty = tmp_path / "no-exceptions"
    empty.mkdir()
    assert for_site(empty, KNOWN) == ([], [])


def test_status_holds_on_its_own_expiry_date_and_lapses_the_next_day(tmp_path):
    """An exception covers its own expiry date and lapses the morning after, so the finding it held
    down reappears by itself with no other action (spec §8d `:481`)."""
    items, _ = load(planted(tmp_path, one()))
    assert status(items, PRINTER, "192.0.2.50", OK) == {
        "decision": "accepted-risk", "until": OK, "approver": "A. Reviewer",
        "reason": "Owner accepts it: an office printer with no data on it"}
    assert status(items, PRINTER, "192.0.2.50", OK.replace(day=2)) is None


def test_the_later_expiry_wins_for_the_same_rule_and_device(tmp_path):
    """Two decisions for one host and one rule: the fresher one stands, whichever order the file
    lists them in, so re-approving a shorter term cannot silently cut a longer one already held."""
    longer = one(decision="false-positive", expires=date(2026, 12, 20))
    for order in ([one(), longer], [longer, one()]):
        items, problems = load(planted(tmp_path, *order))
        assert problems == []
        got = status(items, PRINTER, "192.0.2.50", date(2026, 12, 5))
        assert got["decision"] == "false-positive" and got["until"] == date(2026, 12, 20)


def test_status_compares_rule_and_device_exactly(tmp_path):
    """The device is the inventory id, a device's first address (`scanengine/inventory.py:269`):
    another of the same host's addresses, another host or another rule is no match."""
    items, _ = load(planted(tmp_path, one()))
    today = OK.replace(day=10)
    assert status(items, PRINTER, "192.0.2.51", today) is None
    assert status(items, "ssh-weak-algorithms", "192.0.2.50", today) is None


def test_every_problem_line_names_the_file_never_the_absolute_path(tmp_path):
    bad = [[one(approver=MISSING)], [one(decision="wontfix")], [one(expires="not-a-date")],
           [one(reason=MISSING)], [one(rule="camera-on-lan")]]
    files = [planted(tmp_path / str(i), *items) for i, items in enumerate(bad)]
    files.append(raw(tmp_path / "5", "- rule: x\n"))      # a document that is not a mapping
    for f in files:
        _, problems = for_site(f.parent, KNOWN)
        assert problems, f
        for line in problems:
            assert EXCEPTIONS_FILE in line, line
            assert str(f) not in line and str(f.parent) not in line, line
            assert not line.startswith("/"), line
