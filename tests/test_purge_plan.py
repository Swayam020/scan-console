"""`scanengine/purge.py` part 3: what one purge would take, and the hash of that promise (M7b Task 8).

`build_plan` reads a site's run-data folder and answers three questions at once: the files this
site's policy ages out (`entries`, one per file, each carrying the rule line the dry run prints, its
class, its age and the size the delete re-checks); what the plan refused, with why (`kept` — one line
for a whole protected run rather than one per file of it, plus one per file of a class this site
never purges); and the files it knows no class for (`unclassified`, listed whatever the operator's
filters say, because the operator is owed the "we left this alone" line). `plan_hash` covers the
tree, the policy and the filters and nothing else — no `now`, no age — so a dry run and an apply a
day apart over an unchanged tree agree, and `write_plan` leaves that promise on disk the way
`run.json` is written: a `.tmp`, then `os.replace`.

The planted site is six runs of two profiles — one 399 days old (past raw and past derived), two past
raw's 90 including one at exactly 90, one at 59 (past nothing), and the newest run of each profile,
which `keep_last` holds — each holding a raw pair, a derived file, its `run.json` and an
unclassified stray, beside three site-level engine logs (one for a planned run, one for a kept run,
one whose run folder is gone) and an `audit.jsonl` a purge never touches. Synthetic site `lab` under
`tmp_path`, RFC 5737 addresses only, no network, nothing deleted.
"""
import dataclasses
import hashlib
import json
from datetime import datetime, timedelta

from pathlib import Path

import pytest

from helpers import plant_run
from scanengine import purge
from scanengine.run import RUN_ID_RE
from scanengine.site import load_site
from test_site import make_site, site_config

SITE = "lab"
LOCAL = datetime.now().astimezone().tzinfo      # run_id_time reads an id as local wall time
NOW = datetime(2026, 4, 20, 12, tzinfo=LOCAL)   # every planted run is measured against this
WEEK = timedelta(days=7)
NO_FILTER = {"older_than_days": None, "class": None, "run": None}

# One file of each class this site ages out, one it knows nothing about, and the record `run.json`
# that `plant_run` itself writes — so every branch of the classifier is on the same tree.
RAW_FILES = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.5_443.log": "tls 192.0.2.5:443\n"}
DERIVED_FILES = {"inventory.json": "[]\n"}
STRAY_FILES = {"notes.txt": "an operator note no class covers\n"}
PLANTED = {**RAW_FILES, **DERIVED_FILES, **STRAY_FILES}

RETENTION = {"raw_days": 90, "derived_days": 365, "record_days": None, "keep_last": 1}

# The six runs: two profiles, and one of each profile too new for any rule but the quota.
OLD = "20250317_120000"        # 399 d, full   → raw and derived
A = "20260110_120000"          # 100 d, quick  → raw
B = "20260120_120000"          #  90 d, full   → raw, at the boundary exactly
C = "20260220_120000"          #  59 d, quick  → nothing yet
D = "20260410_120000"          #  10 d, quick  → the newest quick: keep_last holds it
E = "20260415_120000"          #   5 d, full   → the newest full: keep_last holds it
SIX = ((OLD, "full"), (A, "quick"), (B, "full"), (C, "quick"), (D, "quick"), (E, "full"))

GONE = "20250101_120000"       # a run folder this purge already took: only its log is left
LOG_A = f".{A}.engine.log"     # 100 d, its run is on the plan, so this is an entry of its own
LOG_D = f".{D}.engine.log"     # its run is kept, so this is kept with it, inside that run's one line
LOG_GONE = f".{GONE}.engine.log"     # 474 d, no folder to age it or to protect it
LOGS = {LOG_A: "a\n", LOG_D: "d\n", LOG_GONE: "gone\n"}
AUDIT = "audit.jsonl"
ROTATED = "audit-20261114T000000Z-1.jsonl"        # a rotation: `never` by glob, not by name

# What the 90-day raw / 365-day derived / keep-records policy selects out of that tree: two raw files
# per aged run, the 399-day run's derived file, and the two engine logs no run folder protects.
EXPECTED = {f"{OLD}/ports.xml", f"{OLD}/tls/192.0.2.5_443.log", f"{OLD}/inventory.json",
            f"{A}/ports.xml", f"{A}/tls/192.0.2.5_443.log",
            f"{B}/ports.xml", f"{B}/tls/192.0.2.5_443.log", LOG_A, LOG_GONE}
# Every run's stray, the run folders' and the site's own, whatever the run's age or protection.
UNCLASSIFIED = {f"{r}/notes.txt" for r, _ in SIX} | {"notes.md"}


def rid(year, month, day, hh=12):
    """A run id at local midday, the shape `scanengine/run.py:13` writes."""
    return datetime(year, month, day, hh, 0, 0).strftime("%Y%m%d_%H%M%S")


def days_before(run_id, at=NOW):
    """How old an id is at `at`, counted off the two dates alone — the same arithmetic the module
    does, done independently here so an age in a plan is a number, not a tautology."""
    stamp = datetime.strptime(run_id[:15], "%Y%m%d_%H%M%S").replace(tzinfo=LOCAL)
    return (at - stamp).days


def make_lab(tmp_path, **retention):
    """The loaded `lab` site, its `retention:` block as the caller gives it."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention=dict(retention)))
    return load_site(SITE, root=root)


def runs_at(tmp_path):
    """The site's run-data folder, where the run folders go (`runs/<site>` in production)."""
    d = tmp_path / "runs" / SITE
    d.mkdir(parents=True, exist_ok=True)
    return d


def six_runs(tmp_path, **retention):
    """The planted site, and its run-data folder: six runs of two profiles, three site-level engine
    logs, an audit log with one rotation, and a site-level stray. Returns (site, site_dir)."""
    site = make_lab(tmp_path, **(retention or RETENTION))
    site_dir = runs_at(tmp_path)
    for run_id, profile in SIX:
        plant_run(site_dir, run_id, profile=profile, files=dict(PLANTED))
    for name, body in LOGS.items():
        (site_dir / name).write_text(body, encoding="utf-8")
    (site_dir / AUDIT).write_text('{"action":"guard"}\n', encoding="utf-8")
    (site_dir / ROTATED).write_text('{"action":"guard"}\n', encoding="utf-8")
    (site_dir / "notes.md").write_text("a site-level stray\n", encoding="utf-8")
    return site, site_dir


def build(site, site_dir, *, now=NOW, filters=NO_FILTER, policy=None):
    """`build_plan` as Task 11 will call it: the site's own policy, this filter triple, this instant."""
    return purge.build_plan(site, site_dir, policy=policy or site.retention, filters=filters,
                            now=now)


def plan_at(site, site_dir, *, now=NOW, older_than_days=None, cls=None, run=None):
    """`build_plan` with the site's own policy and one filter at a time."""
    return build(site, site_dir, now=now,
                 filters={"older_than_days": older_than_days, "class": cls, "run": run})


def planned(plan):
    """{site_rel: Entry} — a duplicate entry for one path cannot hide in a dict built from a list."""
    return {e.site_rel: e for e in plan.entries}


def kept_by(plan):
    """{site_rel: Kept}."""
    return {k.site_rel: k for k in plan.kept}


# --- 1: the plan itself -------------------------------------------------------------------------

def test_the_plan_names_exactly_the_aged_out_files_one_entry_each(tmp_path):
    site, site_dir = six_runs(tmp_path)
    plan = plan_at(site, site_dir)
    got = planned(plan)
    assert set(got) == EXPECTED
    assert len(plan.entries) == len(EXPECTED)                  # one entry each, no file twice
    assert [e.site_rel for e in plan.entries] == sorted(got)   # the plan is sorted by site_rel
    assert not (site_dir / ".purge-plan.json").exists()        # a builder writes nothing


def test_an_entry_carries_its_rule_its_age_its_size_and_its_run(tmp_path):
    site, site_dir = six_runs(tmp_path)
    got = planned(plan_at(site, site_dir))
    assert days_before(OLD) == 399 and days_before(B) == 90 and days_before(C) == 59
    for rel in (f"{OLD}/ports.xml", f"{OLD}/tls/192.0.2.5_443.log", f"{A}/ports.xml",
                f"{B}/ports.xml", f"{B}/tls/192.0.2.5_443.log", LOG_A, LOG_GONE):
        assert got[rel].cls == "raw" and got[rel].rule == "raw>90d", rel
    assert got[f"{OLD}/inventory.json"].cls == "derived"
    assert got[f"{OLD}/inventory.json"].rule == "derived>365d"
    assert got[f"{A}/ports.xml"].age_days == 100               # the age that satisfied the rule
    assert got[f"{B}/ports.xml"].age_days == 90                # the boundary itself selects
    assert got[LOG_GONE].age_days == days_before(GONE)         # an orphan log ages by its own id
    assert got[f"{A}/ports.xml"].run_id == A
    assert got[f"{OLD}/inventory.json"].run_id == OLD
    assert got[LOG_A].run_id == A                              # a site-level log names its own run
    assert got[LOG_GONE].run_id == GONE                        # ... even when that folder is gone
    assert got[f"{A}/ports.xml"].size_bytes == len(RAW_FILES["ports.xml"])
    assert got[f"{OLD}/inventory.json"].size_bytes == len(DERIVED_FILES["inventory.json"])
    assert got[LOG_GONE].size_bytes == len(LOGS[LOG_GONE])


def test_the_plan_lists_what_it_refused_once_per_run_and_once_per_never_file(tmp_path):
    site, site_dir = six_runs(tmp_path)
    plan = plan_at(site, site_dir)
    kept = kept_by(plan)
    # two whole runs the quota holds, and one line for each unprotected run's record: 6 lines in all
    assert set(kept) == {D, E} | {f"{r}/run.json" for r in (OLD, A, B, C)}
    assert len(plan.kept) == 6
    # a run the quota holds is one line for the whole folder, not one per file of it ...
    for run_id, profile in ((D, "quick"), (E, "full")):
        assert kept[run_id].cls == "run"
        assert kept[run_id].reason.startswith("keep_last 1 of profile ")
        assert profile in kept[run_id].reason
    assert not [k for k in kept if k.startswith(f"{D}/")]      # its five files are not five lines
    assert LOG_D not in kept                                   # ... and its engine log is inside it
    assert LOG_D not in planned(plan)
    # ... while a class this site never purges is one line per file of it, at any age
    for run_id in (OLD, A, B, C):
        assert kept[f"{run_id}/run.json"].cls == "record"
        assert kept[f"{run_id}/run.json"].reason == "record is never purged"


def test_an_unclassified_file_is_listed_and_never_planned_and_a_never_file_is_in_no_list(tmp_path):
    site, site_dir = six_runs(tmp_path)
    plan = plan_at(site, site_dir)
    assert set(plan.unclassified) == UNCLASSIFIED
    assert plan.unclassified == sorted(plan.unclassified)
    assert not set(plan.unclassified) & set(planned(plan))     # kept, and printed, never purged
    lists = set(planned(plan)) | set(kept_by(plan)) | set(plan.unclassified)
    # the audit log and its rotation are neither planned, nor kept-with-a-reason, nor unknown
    assert AUDIT not in lists and ROTATED not in lists
    assert not [name for name in lists if name.startswith("audit")]


# --- 2: the age boundary, and the three filters, as exact sets -----------------------------------

def test_the_class_age_boundary_is_inclusive(tmp_path):
    site = make_lab(tmp_path, **RETENTION)
    site_dir = runs_at(tmp_path)
    at90, at89, newest = rid(2026, 1, 20), rid(2026, 1, 21), rid(2026, 1, 22)
    for run_id in (at90, at89, newest):
        plant_run(site_dir, run_id, profile="quick", files=dict(PLANTED))
    assert days_before(at90) == 90 and days_before(at89) == 89
    got = planned(plan_at(site, site_dir))
    assert set(got) == {f"{at90}/ports.xml", f"{at90}/tls/192.0.2.5_443.log"}
    assert got[f"{at90}/ports.xml"].age_days == 90             # age == days selects ...
    assert not [r for r in got if r.startswith(f"{at89}/")]    # ... and one day short selects nothing


def test_older_than_is_a_floor_on_top_of_the_class_age_never_a_widening(tmp_path):
    site, site_dir = six_runs(tmp_path)
    whole = planned(plan_at(site, site_dir))
    assert set(planned(plan_at(site, site_dir, older_than_days=0))) == set(whole)   # adds nothing
    mid = planned(plan_at(site, site_dir, older_than_days=200))
    assert set(mid) == {f"{OLD}/ports.xml", f"{OLD}/tls/192.0.2.5_443.log",
                        f"{OLD}/inventory.json", LOG_GONE}     # only what is 200 days old or past
    far = planned(plan_at(site, site_dir, older_than_days=9999))
    assert set(far) <= set(whole)                              # a filter never widens a plan ...
    assert not far                                             # ... and here it narrows it to none


def test_older_than_9999_days_selects_everything_the_policy_would_when_all_of_it_is_older(tmp_path):
    """The floor reading, asserted where it can be: every file the policy ages out here is past even
    9999 days, so the floor excludes nothing the policy would have taken."""
    site = make_lab(tmp_path, **RETENTION)
    site_dir = runs_at(tmp_path)
    ancient = rid(1998, 1, 1)                                  # 10336 days old, the older of two
    plant_run(site_dir, ancient, profile="full", files=dict(PLANTED))
    plant_run(site_dir, rid(2026, 4, 15), profile="full", files=dict(PLANTED))
    assert days_before(ancient) == 10336
    whole = planned(plan_at(site, site_dir))                   # the newer run is the quota's
    assert set(whole) == {f"{ancient}/ports.xml", f"{ancient}/tls/192.0.2.5_443.log",
                          f"{ancient}/inventory.json"}
    assert set(planned(plan_at(site, site_dir, older_than_days=9999))) == set(whole)
    assert set(planned(plan_at(site, site_dir, older_than_days=200))) == set(whole)
    assert not planned(plan_at(site, site_dir, older_than_days=20000))


def test_a_class_filter_cannot_take_a_file_of_another_class(tmp_path):
    site = make_lab(tmp_path, raw_days=90, derived_days=365, record_days=30, keep_last=1)
    site_dir = runs_at(tmp_path)
    old, newest = rid(2025, 3, 17), rid(2026, 4, 10)   # 399 days old, and the newer run, one profile
    for run_id in (old, newest):
        plant_run(site_dir, run_id, profile="quick", files=dict(PLANTED))
    whole = planned(plan_at(site, site_dir))                   # this policy ages all three classes
    assert set(whole) == {f"{old}/ports.xml", f"{old}/tls/192.0.2.5_443.log",
                          f"{old}/inventory.json", f"{old}/run.json"}
    assert whole[f"{old}/run.json"].cls == "record"
    assert whole[f"{old}/run.json"].rule == "record>30d"
    assert whole[f"{old}/inventory.json"].rule == "derived>365d"
    raw_only = planned(plan_at(site, site_dir, cls="raw"))
    assert set(raw_only) == {f"{old}/ports.xml", f"{old}/tls/192.0.2.5_443.log"}
    assert f"{old}/run.json" not in raw_only                   # --class raw never takes run.json
    record_only = planned(plan_at(site, site_dir, cls="record"))
    assert set(record_only) == {f"{old}/run.json"}             # --class record never takes ports.xml
    assert set(planned(plan_at(site, site_dir, cls="derived"))) == {f"{old}/inventory.json"}
    assert not planned(plan_at(site, site_dir, cls="never"))   # a class the plan lists nothing of


def test_a_run_filter_limits_the_plan_to_that_folder_and_its_engine_log(tmp_path):
    site, site_dir = six_runs(tmp_path)
    everything = plan_at(site, site_dir)
    one = plan_at(site, site_dir, run=A)
    assert set(planned(one)) == {f"{A}/ports.xml", f"{A}/tls/192.0.2.5_443.log", LOG_A}
    assert all(e.run_id == A for e in one.entries)
    assert LOG_GONE not in planned(one)                        # another run's log is not this one's
    assert not planned(plan_at(site, site_dir, run=C))         # a folder with nothing due, nothing
    assert not planned(plan_at(site, site_dir, run=D))         # a folder the quota holds, nothing
    # the "we left this alone" lists survive the filter: the operator is owed all of them
    assert one.unclassified == everything.unclassified
    assert set(kept_by(one)) == set(kept_by(everything))


def test_a_run_with_no_readable_run_json_is_a_refusal_not_an_empty_plan(tmp_path):
    """Task 11 prints this and exits 2: rule 5 holds such a run whole anyway, so an empty plan
    would read as "nothing to do" where the operator asked about one named folder."""
    site, site_dir = six_runs(tmp_path)
    husk = rid(2026, 3, 1)
    plant_run(site_dir, husk, profile="full", files=dict(PLANTED))
    (site_dir / husk / "run.json").unlink()
    with pytest.raises(ValueError) as got:
        plan_at(site, site_dir, run=husk)
    assert husk in str(got.value)
    with pytest.raises(ValueError):
        plan_at(site, site_dir, run=rid(2020, 1, 1))           # a folder that is not there at all
    assert kept_by(plan_at(site, site_dir))[husk].reason == "unreadable run.json"


# --- 3: the invariants, the hash, and the plan file ----------------------------------------------

def test_every_entry_is_a_site_relative_path_of_a_class_a_policy_can_age_out(tmp_path):
    site, site_dir = six_runs(tmp_path)
    for e in plan_at(site, site_dir).entries:
        parts = e.site_rel.split("/")
        assert ".." not in parts and not e.site_rel.startswith("/")
        assert e.cls in ("raw", "derived", "record")
        assert e.run_id is None or RUN_ID_RE.fullmatch(e.run_id)
        assert (len(parts) == 2 and RUN_ID_RE.fullmatch(parts[0])
                or len(parts) == 3 and RUN_ID_RE.fullmatch(parts[0]) and f"{parts[1]}/"
                in purge.RAW_DIRS
                or len(parts) == 1 and purge.ENGINE_LOG_RE.fullmatch(e.site_rel)), e.site_rel


def test_a_raw_file_deep_under_a_run_folder_is_a_plan_entry_and_not_a_broken_invariant(tmp_path):
    """`classify` is depth-agnostic and `site_files` walks a whole run folder, so a netexec
    certificate under the raw `.nxc/` folder and a stage log in a folder of that stage's own are
    ordinary candidates: the invariant admits any depth from a run id down, because anything shallower
    than that is a tree the engine never wrote."""
    site, site_dir = six_runs(tmp_path)
    deep = (".nxc/certs/notary.pem", "web/sub/x.log")
    for rel in deep:
        f = site_dir / A / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("raw bytes, deep in the tree\n", encoding="utf-8")
    by_rel = planned(plan_at(site, site_dir))                    # raises if the invariant disagrees
    assert {f"{A}/{rel}" for rel in deep} <= set(by_rel)
    assert all(by_rel[f"{A}/{rel}"].cls == "raw" for rel in deep)
    assert all(by_rel[f"{A}/{rel}"].run_id == A for rel in deep)     # it belongs to that run, as ever


@pytest.mark.parametrize("rel", ["../x", "20261113_133041/../escape.txt", "/abs/ports.xml",
                                 "20261113_133041/audit.jsonl"])
def test_a_plan_entry_that_is_not_a_site_relative_path_under_a_run_is_a_value_error(tmp_path, rel):
    """A broken invariant is a bug in this module, and a bug is answered like every other refusal:
    `cli.py:615-616` turns a ValueError into one line and exit 2, where a bare `assert` was a
    traceback the CLI never caught — and one that stopped being checked at all under `python -O`.
    The fourth case is the class half of the same rule: a plan may not name a `never` file."""
    site, site_dir = six_runs(tmp_path)
    bad = dataclasses.replace(plan_at(site, site_dir),
                              entries=[purge.Entry(site_rel=rel, run_id=None, cls="raw",
                                                   size_bytes=1, rule="raw>90d", age_days=100)])
    with pytest.raises(ValueError, match=f"purge plan invariant broken: {rel}$"):
        purge._assert_plan(bad)


def test_the_hash_covers_the_tree_the_policy_and_the_filters_and_nothing_else(tmp_path):
    site, site_dir = six_runs(tmp_path)
    plan = plan_at(site, site_dir)
    payload = {"version": 1, "site": SITE, "policy": dataclasses.asdict(site.retention),
               "filters": NO_FILTER,
               "entries": sorted([e.site_rel, e.cls, e.size_bytes] for e in plan.entries)}
    assert plan.plan_hash == hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert plan.filters == NO_FILTER and plan.site == SITE
    assert purge.plan_hash(plan) == purge.plan_hash(plan_at(site, site_dir))   # two builds, one tree


def test_the_hash_survives_a_week_because_neither_now_nor_age_is_in_it(tmp_path):
    site, site_dir = six_runs(tmp_path)
    now, later = plan_at(site, site_dir), plan_at(site, site_dir, now=NOW + WEEK)
    assert [e.site_rel for e in later.entries] == [e.site_rel for e in now.entries]
    assert [e.age_days for e in later.entries] == [e.age_days + 7 for e in now.entries]
    assert later.plan_hash == now.plan_hash                    # the ages moved, the promise did not


def test_the_hash_moves_with_one_more_entry_one_changed_size_one_policy_number_one_filter(tmp_path):
    site, site_dir = six_runs(tmp_path)
    first = plan_at(site, site_dir)
    assert build(site, site_dir, filters={}).plan_hash == first.plan_hash
    assert build(site, site_dir, filters=dict(NO_FILTER)).plan_hash == first.plan_hash
    (site_dir / A / "discover.xml").write_text("<nmaprun/>\n")             # one more raw file
    added = plan_at(site, site_dir)
    assert set(planned(added)) == set(EXPECTED) | {f"{A}/discover.xml"}
    assert added.plan_hash != first.plan_hash                              # one entry added
    (site_dir / B / "ports.xml").write_text("<nmaprun/>and more bytes\n")  # the same set, one size
    resized = plan_at(site, site_dir)
    assert set(planned(resized)) == set(planned(added))
    assert resized.plan_hash != added.plan_hash                            # one size changed
    knob = dataclasses.replace(site.retention,
                               audit_max_bytes=site.retention.audit_max_bytes + 1)
    widened = build(site, site_dir, policy=knob)                    # a number no rule reads ...
    assert set(planned(widened)) == set(planned(resized))           # ... changes no entry ...
    assert widened.plan_hash != resized.plan_hash                   # ... and still the whole hash
    assert plan_at(site, site_dir, cls="raw").plan_hash != first.plan_hash
    assert plan_at(site, site_dir, older_than_days=0).plan_hash != first.plan_hash
    assert purge.plan_hash(first) == first.plan_hash                # the hash is the plan's, re-run


def test_write_plan_leaves_one_plan_file_that_loads_back_with_the_same_hash(tmp_path):
    site, site_dir = six_runs(tmp_path)
    plan = plan_at(site, site_dir)
    f = purge.write_plan(site_dir, plan)
    assert f == site_dir / ".purge-plan.json" and f.is_file()
    doc = json.loads(f.read_text(encoding="utf-8"))
    assert set(doc) == {"site", "plan_hash", "ts", "policy", "filters", "entries"}
    assert doc["site"] == SITE and doc["plan_hash"] == plan.plan_hash
    assert doc["policy"] == dataclasses.asdict(site.retention)
    assert doc["filters"] == NO_FILTER
    assert [e["site_rel"] for e in doc["entries"]] == [e.site_rel for e in plan.entries]
    assert [e["size_bytes"] for e in doc["entries"]] == [e.size_bytes for e in plan.entries]
    assert purge.write_plan(site_dir, plan) == f                           # overwritten, not added
    left = sorted(p.name for p in site_dir.iterdir() if "purge-plan" in p.name)
    assert left == [".purge-plan.json"]                                    # no `.tmp` survived
    after = plan_at(site, site_dir)              # the plan file is a `never` file: it plans nothing
    assert after.plan_hash == plan.plan_hash
    assert [e.site_rel for e in after.entries] == [e.site_rel for e in plan.entries]
    assert ".purge-plan.json" not in set(planned(after)) | set(kept_by(after)) | set(after.unclassified)


# == NEXT 209(a), NEXT 168 R8 (review a3a6ec11 MINOR-1) ============================================================================

def test_every_page_the_report_writes_is_a_record_never_unclassified():
    """The report writes report.html/.pdf and the annex (scanengine/report.py annex_paths): each name is a record, so a site's
    record_days ages the annex out with the report it belongs to, never keeps it forever as unclassified."""
    from scanengine import report
    for name in ("report.html", "report.pdf", report.ANNEX_HTML, report.ANNEX_PDF,
                 *(p.name for p in report.annex_paths(Path("/x")))):
        assert purge.classify(name) == "record", name


def test_a_record_purge_takes_the_annex_with_the_report_and_leaves_no_folder_behind(tmp_path):
    """Review a3a6ec11 probe: with record_days 30, keep_last 1, the old run's annex goes in the same plan as its report and
    run.json, and a second plan finds nothing of that run left (no folder kept as an unreadable run)."""
    from helpers import plant_run
    site = make_lab(tmp_path, raw_days=90, derived_days=365, record_days=30, keep_last=1)
    site_dir = runs_at(tmp_path)
    pages = {"report.html": "<p>192.0.2.5</p>", "report.pdf": "%PDF", "annex.html": "<p>192.0.2.5 raw</p>", "annex.pdf": "%PDF"}
    for r in (OLD, E):
        plant_run(site_dir, r, profile="full", files=pages)
    plan = purge.build_plan(site, site_dir, policy=site.retention, filters=NO_FILTER, now=NOW)
    gone = {e.site_rel for e in plan.entries}
    assert {f"{OLD}/{n}" for n in pages} | {f"{OLD}/run.json"} <= gone
    assert not any(u.startswith(OLD) for u in plan.unclassified) and not any(n.startswith(E) for n in gone)
    for e in plan.entries:
        (site_dir / e.site_rel).unlink()
    # the apply's own last step (scanengine/purge_delete.py, D8): the run folder goes when nothing is left in it
    for d in sorted((p for p in (site_dir / OLD).rglob("*") if p.is_dir()), key=lambda p: -len(p.parts)):
        if not any(d.iterdir()):
            d.rmdir()
    assert [p for p in (site_dir / OLD).rglob("*")] == []        # before 209(a): annex.html and annex.pdf were left here
    (site_dir / OLD).rmdir()
    again = purge.build_plan(site, site_dir, policy=site.retention, filters=NO_FILTER, now=NOW)
    assert not any(k.site_rel.startswith(OLD) for k in again.kept) and not any(e.site_rel.startswith(OLD) for e in again.entries)
