"""`scanengine/purge_delete.py`: the delete half of `scan purge` (M7b Task 9).

`check` answers one question about one planned file, and answers it before a single byte goes: may
these exact bytes go? `os.lstat` must succeed and say a regular file — a symlink fails the `S_ISREG`
test on the *lstat*, so a link is never followed, the same stance as `scanengine/site.py:69-73` and
the `O_NOFOLLOW` open of `scanengine/grammar.py:356-357`; `st_nlink == 1`, because a second name for
those bytes keeps them; `os.path.realpath` inside the site, because a path is not a location; and
`st_size` equal to the size the plan promised, because the tree may have moved since the dry run. Any
failure keeps the file, printed and counted under its keep reason.

`apply` works the plan deepest path first: rotate the audit log first, so the purge lines land below
the handover line (Task 2), then drain the trash (`expire_trash`, whose own rules are Task 10's), then
per file `check` → hash the bytes → unlink → one `purge` line; then an emptied run subdirectory is
`rmdir`'d and a run folder that is now empty with it (D8), while a folder still holding anything is a
husk and says so in one printed line. A file `check` refused is not silence: it is one printed line and
one `purge_keep` line carrying its reason, so the log alone says what this purge left and why. One
`purge_summary` line closes the run. A per-file failure — a
read-only directory, a file that vanished between the plan and the apply — aborts nothing: it is
counted and printed, and it is what makes the command exit 1 (Task 11).

The planted site is the synthetic `lab` under `tmp_path`: two runs of one profile, one 399 days old
and one the `keep_last 1` quota holds, an audit log with one rotation of its own, and a site-level raw
file no run folder ages out. RFC 5737 addresses only, no network, and every byte deleted is inside
`tmp_path`. Trash itself is Task 10's (`tests/test_purge_trash.py`): here `trash=False` throughout, so
what a delete takes is an `unlink` and nothing else.
"""
import dataclasses
import hashlib
import json
import os
import pathlib
from datetime import datetime, timezone

import pytest

from helpers import plant_run
from scanengine import auditlog, purge, purge_delete
from scanengine.site import load_site
from test_site import make_site, site_config

SITE = "lab"
LOCAL = datetime.now().astimezone().tzinfo      # run_id_time reads an id as local wall time
NOW = datetime(2026, 4, 20, 12, tzinfo=LOCAL)   # every planted run is measured against this
OPERATOR = "soc-analyst"                        # what --operator will hand down (Task 11)
RETENTION = {"raw_days": 90, "derived_days": 365, "record_days": None, "keep_last": 1}
RECORDS_TOO = {**RETENTION, "record_days": 30}  # a policy that ages out a run's own record

OLD = "20250317_120000"        # 399 d: past raw's 90 and past derived's 365
NEW = "20260415_120000"        #   5 d, the newest of its profile: keep_last holds it whole

# One file of each aged-out class, one the plan knows no class for, and the `run.json` the helper
# itself writes — so a delete has a raw subdirectory, a stray and a record to leave behind or take.
RAW_FILES = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.1_443.log": "tls 192.0.2.1:443\n"}
DERIVED_FILES = {"inventory.json": "[]\n"}
STRAY_FILES = {"notes.txt": "an operator note no class covers\n"}
PLANTED = {**RAW_FILES, **DERIVED_FILES, **STRAY_FILES}
NEW_TREE = {f"{NEW}/{n}" for n in (*PLANTED, "run.json", "tls/192.0.2.1_443.log")}

AUDIT = "audit.jsonl"
SEED = '{"action":"guard"}\n'                   # the one line in the log when a purge starts
ROTATED = "audit-20261114T000000Z-1.jsonl"      # a rotation: a `never` file, never a candidate
SITE_LOG = "discover.log"                       # site-level raw, with no run folder to age it

PLANNED = {f"{OLD}/ports.xml", f"{OLD}/tls/192.0.2.1_443.log", f"{OLD}/inventory.json"}
PLAN_FILE = ".purge-plan.json"                  # the dry run's own file, which apply never writes
PURGE_KEYS = {"ts", "action", "site", "run", "path", "class", "bytes", "sha256", "rule", "operator",
              "plan_hash", "trash"}
SUMMARY_KEYS = {"ts", "action", "site", "files", "bytes", "kept", "failed", "plan_hash", "trash"}
# A keep's own line: the same instant, the same site and the same name behind it as a delete's, and
# the reason in place of a hash — nothing went, so there is no byte to claim.
KEEP_KEYS = {"ts", "action", "site", "run", "file", "reason", "operator"}


def make_lab(tmp_path, **retention):
    """The loaded `lab` site, its `retention:` block as the caller gives it."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention=dict(retention)))
    return load_site(SITE, root=root)


def planted(tmp_path, *, files=PLANTED, **retention):
    """The planted site and its run-data folder: two runs of one profile, an audit log with one
    rotation beside it, and a site-level raw file. `files` is each run's own tree, so a case that
    needs a folder that can end up empty can leave the stray out. Returns (site, site_dir)."""
    site = make_lab(tmp_path, **(retention or RETENTION))
    site_dir = tmp_path / "runs" / SITE
    site_dir.mkdir(parents=True)
    for run_id in (OLD, NEW):
        plant_run(site_dir, run_id, profile="quick", files=dict(files))
    (site_dir / AUDIT).write_text(SEED, encoding="utf-8")
    (site_dir / ROTATED).write_text(SEED, encoding="utf-8")
    (site_dir / SITE_LOG).write_text("nmap went nowhere\n", encoding="utf-8")
    return site, site_dir


def plan_at(site, site_dir):
    """The plan a dry run would have printed: the site's own policy, no filters, this instant."""
    return purge.build_plan(site, site_dir, policy=site.retention,
                            filters={"older_than_days": None, "class": None, "run": None}, now=NOW)


def apply(site_dir, plan, *, policy, trash=False, operator=OPERATOR):
    """`apply` as Task 11 will call it, always pinned to the same `now`."""
    return purge_delete.apply(site_dir, plan, policy=policy, now=NOW, operator=operator,
                              trash=trash)


def hand_plan(site, site_dir, *entries):
    """A plan of exactly these hand-built entries. Some entries a delete must refuse could never come
    out of `build_plan`, which asserts its own paths (`purge.py:583-599`), so they are built here."""
    empty = dataclasses.replace(plan_at(site, site_dir), entries=[])
    joined = dataclasses.replace(empty, entries=sorted(entries, key=lambda e: e.site_rel))
    return dataclasses.replace(joined, plan_hash=purge.plan_hash(joined))


def with_site_level(plan, site_dir):
    """The plan plus one site-level entry, `run_id` None: the raw file beside the run folders, which
    the builder keeps for want of an age (`purge.py:443`) and a hand-built plan can still name."""
    entry = purge.Entry(site_rel=SITE_LOG, run_id=None, cls="raw",
                        size_bytes=(site_dir / SITE_LOG).stat().st_size, rule="raw>90d", age_days=399)
    joined = dataclasses.replace(plan, entries=sorted([*plan.entries, entry],
                                                     key=lambda e: e.site_rel))
    return dataclasses.replace(joined, plan_hash=purge.plan_hash(joined))


def saved(site_dir, plan):
    """{site_rel: the bytes as they stand before the delete} — every audited sha256 re-verifies here."""
    return {e.site_rel: (site_dir / e.site_rel).read_bytes() for e in plan.entries}


def tree(site_dir):
    """{site-relative path: sha256} of every non-link file under the site dir. Two of these answer
    "exactly the planned set went, and nothing else moved" as one assertion."""
    return {p.relative_to(site_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(site_dir.rglob("*")) if p.is_file() and not p.is_symlink()}


def unchanged(site_dir, before):
    """True when every file but the audit log still hashes as it did in `before`. The log is the one
    file an apply writes to, and it gains a line every time, so a "nothing else moved" assertion
    cannot name it: one apply adds to the log and touches no other byte."""
    after = tree(site_dir)
    return (set(after) == set(before)
            and all(after[p] == before[p] for p in after if p != AUDIT))


def audit_lines(site_dir, *, skip=1):
    """What this apply wrote to the audit log, minus the line the fixture planted — and, after a
    rotation, everything: the log is a new file then, so there is nothing to skip."""
    body = (site_dir / AUDIT).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in body[skip:]]


def purge_lines(lines):
    return [line for line in lines if line["action"] == "purge"]


def keep_lines(lines):
    """The lines a keep wrote: one per entry `check` refused, the reason beside the path."""
    return [line for line in lines if line["action"] == "purge_keep"]


# --- check: what one planned file is allowed to be -----------------------------------------------

def test_check_answers_none_for_a_plain_file_and_a_reason_for_everything_else(tmp_path):
    _, site_dir = planted(tmp_path)
    here = site_dir / OLD / "ports.xml"
    assert purge_delete.check(site_dir, f"{OLD}/ports.xml", here.stat().st_size) is None
    assert purge_delete.check(site_dir, f"{OLD}/ports.xml", here.stat().st_size + 1)  # a moved size
    assert purge_delete.check(site_dir, f"{OLD}/gone.xml", 0)          # gone between plan and apply
    assert purge_delete.check(site_dir, f"{OLD}/tls", 0)               # a folder is no file
    assert purge_delete.check(site_dir, "notes.md", 0)                 # not there at all


def test_a_site_rel_that_walks_out_of_the_site_is_refused_and_audited(tmp_path):
    """A plan line is a site-relative path, and `..` makes it somebody else's: the bytes at the far
    end of `<run id>/../` are not this site's to delete, whoever they belong to. The refusal is one
    line in the log — a purge that kept a file it had planned to take is a purge a reader can only
    second-guess from the log, so the keep is stated there, with its reason, as it is on stdout."""
    site, site_dir = planted(tmp_path)
    outside = site_dir.parent / "escape.txt"           # `runs/escape.txt`, beside the site folder
    outside.write_text("not this site's bytes\n", encoding="utf-8")
    size = outside.stat().st_size
    rel = f"{OLD}/../../escape.txt"                    # through the site's own run folder, and out
    assert purge_delete.check(site_dir, rel, size)     # a keep reason, never None
    entry = purge.Entry(site_rel=rel, run_id=OLD, cls="raw", size_bytes=size,
                        rule="raw>90d", age_days=399)
    got = apply(site_dir, hand_plan(site, site_dir, entry), policy=site.retention)
    assert got.files == 0 and got.kept == 1 and got.failed == 0
    assert outside.is_file() and outside.read_text(encoding="utf-8") == "not this site's bytes\n"
    lines = audit_lines(site_dir)
    assert not purge_lines(lines)                                   # a keep deletes nothing
    assert [line["action"] for line in lines if line["action"] != "purge_summary"] == ["purge_keep"]
    keeps = keep_lines(lines)                                       # ... and it is audited, once
    assert len(keeps) == 1, keeps
    keep = keeps[0]
    assert set(keep) == KEEP_KEYS, keep                             # no byte fields: nothing went
    assert (keep["file"], keep["reason"]) == (rel, purge_delete.OUTSIDE)
    assert keep["site"] == SITE and keep["run"] == OLD and keep["operator"] == OPERATOR
    stamp = datetime.fromisoformat(keep["ts"])                      # one purge, one instant
    assert stamp.astimezone(timezone.utc) == NOW.astimezone(timezone.utc)
    assert lines[-1]["kept"] == 1 == got.kept                       # counted, as it always was


# --- apply: the delete, the audit lines, and nothing else ----------------------------------------

def test_apply_deletes_exactly_the_planned_set_and_nothing_else(tmp_path):
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    assert {e.site_rel for e in plan.entries} == PLANNED   # 399 days of raw and derived, nothing else
    before, body = tree(site_dir), saved(site_dir, plan)
    got = apply(site_dir, plan, policy=site.retention)
    after = tree(site_dir)
    assert set(before) - set(after) == PLANNED                    # the plan's set, and only it
    assert set(after) == set(before) - PLANNED                    # ... and nothing appeared
    assert all(after[path] == before[path]
               for path in after if path != AUDIT)   # ... and nothing else changed
    assert got.files == 3 == len(body) and got.kept == 0 and got.failed == 0
    assert got.bytes == sum(len(b) for b in body.values())
    assert (site_dir / OLD / "run.json").is_file()               # a record this policy never purges
    assert (site_dir / OLD / "notes.txt").is_file()              # a stray this plan knows no class for
    assert {p for p in after if p.startswith(NEW)} == NEW_TREE   # the held run is untouched
    assert {AUDIT, ROTATED, SITE_LOG} <= set(after)              # a never file, an unknown one
    assert not (site_dir / PLAN_FILE).exists()                   # apply writes no plan file


def test_the_audit_log_gains_one_line_per_deleted_file_and_then_the_summary(tmp_path):
    site, site_dir = planted(tmp_path)
    plan = with_site_level(plan_at(site, site_dir), site_dir)
    body = saved(site_dir, plan)
    assert len(body) == 4 and SITE_LOG in body                   # three of a run, one beside them
    got = apply(site_dir, plan, policy=site.retention)
    lines = audit_lines(site_dir)
    assert len(lines) == len(body) + 1                  # N purge lines plus the summary, no more
    assert [line["action"] for line in lines] == [*(["purge"] * len(body)), "purge_summary"]
    entries = {e.site_rel: e for e in plan.entries}
    for line in lines[:-1]:
        assert set(line) == PURGE_KEYS
        assert line["site"] == SITE and line["operator"] == OPERATOR
        assert line["path"] in entries                  # path is the plan's own site_rel
        assert line["class"] == entries[line["path"]].cls
        assert line["rule"] == entries[line["path"]].rule
        assert line["run"] == entries[line["path"]].run_id
        assert line["bytes"] == len(body[line["path"]])
        assert line["sha256"] == hashlib.sha256(body[line["path"]]).hexdigest()
        assert line["plan_hash"] == plan.plan_hash and line["trash"] is False
        stamp = datetime.fromisoformat(line["ts"])      # one purge, one instant, the log's own format
        assert stamp.astimezone(timezone.utc) == NOW.astimezone(timezone.utc)
    summary = lines[-1]                                 # and it is the last line of the log
    assert set(summary) == SUMMARY_KEYS
    assert summary["site"] == SITE and summary["plan_hash"] == plan.plan_hash
    assert summary["files"] == len(body) == got.files
    assert summary["bytes"] == sum(len(b) for b in body.values()) == got.bytes
    assert summary["kept"] == 0 == summary["failed"] and summary["trash"] is False


def test_a_site_level_entry_is_audited_with_a_null_run(tmp_path):
    """Roadmap §5 :147-148: a purge line names the run whose file went, and null for one of a site's
    own — a reader must be able to tell the two apart without re-deriving it from the path."""
    site, site_dir = planted(tmp_path)
    plan = with_site_level(plan_at(site, site_dir), site_dir)
    apply(site_dir, plan, policy=site.retention)
    lines = purge_lines(audit_lines(site_dir))
    by_path = {line["path"]: line for line in lines}
    assert by_path[SITE_LOG]["run"] is None
    assert {line["run"] for line in lines} == {OLD, None}
    assert "null" in (site_dir / AUDIT).read_text(encoding="utf-8")     # null on the line, not "None"
    assert not (site_dir / SITE_LOG).exists()


def test_a_rotation_hands_over_first_and_the_summary_still_comes_last(tmp_path):
    """Rotation before anything else (Task 2), so the new log opens with the handover line naming the
    file that was moved, and closes with this purge's summary: one readable file per purge."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    body = saved(site_dir, plan)
    small = dataclasses.replace(site.retention, audit_max_bytes=8)  # the planted log is 18 bytes
    got = apply(site_dir, plan, policy=small)
    lines = audit_lines(site_dir, skip=0)              # a new log: nothing in it predates the purge
    assert [line["action"] for line in lines] == ["audit_rotate", *(["purge"] * len(body)),
                                                  "purge_summary"]
    handover = lines[0]
    assert handover["prev_bytes"] == len(SEED)
    assert handover["prev_sha256"] == hashlib.sha256(SEED.encode("utf-8")).hexdigest()
    # the rotation and the deletes are one purge at one instant: every line carries the same moment
    assert datetime.fromisoformat(handover["ts"]) == datetime.fromisoformat(lines[1]["ts"])
    rotated = sorted(p.name for p in site_dir.glob(auditlog.ROTATED_GLOB))
    assert len(rotated) == 2 and handover["prev"] in rotated and ROTATED in rotated
    assert lines[-1]["files"] == 3 == got.files


# --- the bytes go hashed, not read, and not only three segments deep --------------------------------

DEEP_FILES = {".nxc/certs/notary.pem": "an nxc cert, four segments deep\n",
              "web/sub/x.log": "a stage log in a folder of the stage's own\n"}


@pytest.mark.parametrize("trash", [False, True])
def test_a_raw_file_deeper_than_a_run_s_raw_directory_is_planned_and_taken(tmp_path, trash):
    """`classify` is depth-agnostic and `site_files` walks a whole run folder, so a raw file at four
    or five segments is an ordinary plan line: a netexec certificate under the raw `.nxc/` folder, a
    stage log in a folder of that stage's own. The plan's own invariant is the only thing that has to
    agree, and it is a refusal, never a bare `assert`: an AssertionError escaping here is a traceback
    where the operator was owed one line and exit 2."""
    site, site_dir = planted(tmp_path, files={**PLANTED, **DEEP_FILES})
    plan = plan_at(site, site_dir)                      # an unfixed invariant raised right here
    entries = {e.site_rel: e for e in plan.entries}
    deep = {f"{OLD}/{rel}" for rel in DEEP_FILES}
    assert deep <= set(entries)                                         # planned, whatever the depth
    assert {entries[rel].cls for rel in deep} == {"raw"}                # both of them, as raw
    got = apply(site_dir, plan, policy=site.retention, trash=trash)
    assert got.failed == 0 and got.kept == 0
    assert deep <= {line["path"] for line in purge_lines(audit_lines(site_dir))}
    for rel in sorted(deep):
        assert not (site_dir / rel).exists()                            # and both of them left


def test_a_purge_hashes_a_file_it_cannot_read_whole(tmp_path, monkeypatch):
    """One run's raw XML is tens of megabytes, so an apply that read each planned file whole before
    unlinking it cost the site its own memory to audit it: the digest is taken as a stream, the same
    1 MiB pass `auditlog.rotate` hashes a rotated log with, and the size off the `lstat` the checks
    already trusted. Hashed before it goes, exactly as before: what the line claims is the bytes."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    body = saved(site_dir, plan)                        # the bytes, read while reading is still allowed

    def no_whole_file(*_a, **_kw):
        raise AssertionError("apply read a planned file into memory")

    monkeypatch.setattr(pathlib.Path, "read_bytes", no_whole_file)
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 3 and got.kept == 0 and got.failed == 0
    lines = purge_lines(audit_lines(site_dir))
    assert len(lines) == 3
    for line in lines:                                  # every claim re-verifies against the original
        assert line["sha256"] == hashlib.sha256(body[line["path"]]).hexdigest()
        assert line["bytes"] == len(body[line["path"]])
    assert all(not (site_dir / rel).exists() for rel in body)           # hashed, then gone


# --- the checks, on real bytes, in the middle of a delete ----------------------------------------

def test_a_symlinked_ports_xml_is_kept_with_its_reason_and_its_target_survives(tmp_path, capsys):
    """The file a plan promised became a link to somewhere else, of the same size and all: what would
    have gone is the target's bytes, which are not the ones this run wrote, so this file stays, the
    link is never followed, and its target is left standing while the rest of the plan is deleted."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    link, target = site_dir / OLD / "ports.xml", tmp_path / "outside" / "ports.xml"
    target.parent.mkdir(parents=True)
    body = link.read_text(encoding="utf-8")
    target.write_text(body, encoding="utf-8")
    link.unlink()
    os.symlink(target, link)
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 2 and got.kept == 1 and got.failed == 0
    assert link.is_symlink()                                       # never followed, never unlinked
    assert target.read_text(encoding="utf-8") == body              # and its target is untouched
    assert link.read_text(encoding="utf-8") == body                # the link still reads through
    deleted = {line["path"] for line in purge_lines(audit_lines(site_dir))}
    assert deleted == PLANNED - {f"{OLD}/ports.xml"}                # everything else in the plan went
    assert f"{OLD}/ports.xml" in capsys.readouterr().out           # kept, and printed under its reason
    assert [(l["file"], l["reason"]) for l in keep_lines(audit_lines(site_dir))] == [
        (f"{OLD}/ports.xml", purge_delete.NOT_A_FILE)]              # ... and audited under it too


def test_a_file_with_a_second_name_outside_the_site_is_kept(tmp_path):
    site, site_dir = planted(tmp_path)
    outside = tmp_path / "outside" / "elsewhere.xml"
    outside.parent.mkdir(parents=True)
    outside.write_text(RAW_FILES["ports.xml"], encoding="utf-8")
    held = site_dir / OLD / "ports.xml"
    held.unlink()
    os.link(outside, held)                     # two names, one inode: the other one is not here
    assert held.stat().st_nlink == 2
    got = apply(site_dir, plan_at(site, site_dir), policy=site.retention)
    assert got.files == 2 and got.kept == 1
    assert held.is_file() and outside.is_file() and held.stat().st_nlink == 2
    assert not (site_dir / OLD / "inventory.json").exists()        # its neighbours still went


def test_a_file_that_changed_size_after_the_plan_was_built_is_kept(tmp_path):
    """The plan promised these bytes; these are not them, so the file is not the file the operator
    agreed to. Keeping it is the only answer that does not delete bytes nobody hashed."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    grew = site_dir / OLD / "ports.xml"
    grew.write_text("<nmaprun/> and more bytes\n", encoding="utf-8")
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 2 and got.kept == 1
    assert grew.read_text(encoding="utf-8") == "<nmaprun/> and more bytes\n"
    assert not (site_dir / OLD / "inventory.json").exists()
    assert audit_lines(site_dir)[-1]["kept"] == 1        # counted in the summary, not in the files


# --- D8: an emptied folder goes, a husk stays and says so ----------------------------------------

def test_a_run_subdirectory_that_empties_is_removed(tmp_path):
    site, site_dir = planted(tmp_path)
    apply(site_dir, plan_at(site, site_dir), policy=site.retention)
    assert not (site_dir / OLD / "tls").is_dir()          # its one raw log went, so the folder goes
    assert (site_dir / NEW / "tls").is_dir()              # a held run's is not even looked at


def test_a_run_subdirectory_another_process_wrote_into_is_left(tmp_path):
    """A file written after the plan was built is on no plan, so the folder holding it is not empty,
    so it stays: a purge removes folders it emptied and nothing else."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    late = site_dir / OLD / "tls" / "192.0.2.9_443.log"
    late.write_text("tls 192.0.2.9:443\n", encoding="utf-8")       # written after the dry run
    apply(site_dir, plan, policy=site.retention)
    assert (site_dir / OLD / "tls").is_dir()
    assert [p.name for p in (site_dir / OLD / "tls").iterdir()] == [late.name]
    assert (site_dir / OLD / "run.json").is_file()


def test_a_run_folder_left_empty_by_a_record_purge_is_removed(tmp_path, capsys):
    """No stray in this tree, so a record purge that takes the record leaves nothing behind, and D8's
    other half applies: an empty folder is removed, quietly, with no husk to explain."""
    site, site_dir = planted(tmp_path, files={**RAW_FILES, **DERIVED_FILES}, **RECORDS_TOO)
    plan = plan_at(site, site_dir)
    assert f"{OLD}/run.json" in {e.site_rel for e in plan.entries}  # a record purge takes the record
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 4 == len(plan.entries)
    assert not (site_dir / OLD).exists()                            # an empty folder is removed
    assert (site_dir / NEW).is_dir()
    assert f"husk: {OLD}" not in capsys.readouterr().out            # nothing survived, so no line


def test_a_husk_that_still_holds_a_stray_stays_and_says_so(tmp_path, capsys):
    site, site_dir = planted(tmp_path, **RECORDS_TOO)
    got = apply(site_dir, plan_at(site, site_dir), policy=site.retention)
    assert got.files == 4
    assert [p.name for p in (site_dir / OLD).iterdir()] == ["notes.txt"]   # one file, nothing else
    assert f"husk: {OLD} keeps 1 file(s) this plan will not touch" in capsys.readouterr().out
    # and the folder is now a run with no readable run.json, which the keep rules hold whole (rule 5),
    # so a second purge cannot make it a candidate; the listings never saw it (manager.py:400-403).
    held = purge.protected(site_dir, purge.run_dirs(site_dir, now=NOW), site=site, now=NOW)
    assert held[OLD] == "unreadable run.json"


# --- idempotence, a failure of one's own, and trash's two answers --------------------------------

def test_two_applies_in_a_row_delete_the_planned_set_and_then_nothing(tmp_path):
    """Roadmap §5 :152: a purge run twice does what it did the first time, which is nothing the second.
    The second apply carries a plan rebuilt from the tree, as `--apply` does (Task 12), and then the
    first plan itself is applied again — a plan whose files are all gone deletes nothing, either."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    first = apply(site_dir, plan, policy=site.retention)
    assert first.files == 3
    settled = tree(site_dir)
    assert [line["action"] for line in audit_lines(site_dir)] == [*(["purge"] * 3), "purge_summary"]
    again = apply(site_dir, plan_at(site, site_dir), policy=site.retention)
    assert again.files == 0 and again.kept == 0 and again.failed == 0
    assert unchanged(site_dir, settled)                  # a second apply changes only the log
    lines = audit_lines(site_dir)
    assert len(lines) == 5 and [line["action"] for line in lines[4:]] == ["purge_summary"]
    assert lines[-1]["files"] == 0 and lines[-1]["bytes"] == 0      # one summary line per apply
    stale = apply(site_dir, plan, policy=site.retention)            # the same plan, now a week stale
    assert stale.files == 0
    assert unchanged(site_dir, settled)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores a directory's write bit")
def test_one_unlink_that_fails_is_counted_and_stops_nothing(tmp_path, capsys):
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    tls = site_dir / OLD / "tls"
    (tls / "192.0.2.1_443.log").chmod(0o400)
    tls.chmod(0o500)                          # an unlink is the directory's permission to give
    try:
        got = apply(site_dir, plan, policy=site.retention)
    finally:
        tls.chmod(0o700)
    assert got.files == 2 and got.failed == 1                       # it failed, and it was alone to
    assert got.bytes == len(PLANTED["ports.xml"]) + len(PLANTED["inventory.json"])
    assert (tls / "192.0.2.1_443.log").is_file()                    # the file that could not go stayed
    assert not (site_dir / OLD / "ports.xml").exists()              # its neighbours all went
    assert not (site_dir / OLD / "inventory.json").exists()
    assert f"{OLD}/tls/192.0.2.1_443.log" in capsys.readouterr().out  # printed, not swallowed
    summary = audit_lines(site_dir)[-1]
    assert summary["failed"] == 1 and summary["files"] == 2          # and counted, for the exit code


def test_trash_true_is_a_move_and_a_delete_of_the_planned_set(tmp_path):
    """Task 10's answer, in full in `tests/test_purge_trash.py`: a `trash=True` purge takes the whole
    planned set — a move, not a keep — and every line it writes says so. The delete half's own answers
    (the checks, the counts, the summary) are the same ones made above of an `unlink`."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    got = apply(site_dir, plan, policy=site.retention, trash=True)
    assert got.files == 3 and got.kept == 0 and got.failed == 0
    assert all(not (site_dir / e.site_rel).exists() for e in plan.entries)
    lines = audit_lines(site_dir)
    assert [line["action"] for line in lines] == [*(["purge"] * 3), "purge_summary"]
    assert all(line["trash"] is True for line in lines)             # every line, the summary included
    assert (site_dir / purge.TRASH).is_dir()                        # parked, not unlinked


def test_trash_false_is_a_plain_unlink_and_leaves_no_trash_folder(tmp_path):
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    got = apply(site_dir, plan, policy=site.retention, trash=False)
    assert got.files == 3
    assert all(not (site_dir / e.site_rel).exists() for e in plan.entries)
    assert not (site_dir / purge.TRASH).exists()                    # unlinked, not parked
    assert all(line["trash"] is False for line in audit_lines(site_dir))


def test_a_purge_drains_the_trash_it_may_not_have_filled(tmp_path, monkeypatch):
    """Expiry runs whether or not this purge used the trash, so a site that later sets
    `trash: false` still sheds the trash it left behind. The body's own rules are Task 10's
    (`tests/test_purge_trash.py`); what is pinned here is the call and the three arguments it takes —
    the cap, the instant, and the name the emptied day's audit line has to carry, since the site's own
    audit log is the only place a reader can find out which site lost a day of trash."""
    site, site_dir = planted(tmp_path)
    seen = []
    monkeypatch.setattr(purge_delete, "expire_trash",
                        lambda _site_dir, **kw: seen.append(kw) or [])
    apply(site_dir, plan_at(site, site_dir), policy=site.retention, trash=False)
    apply(site_dir, plan_at(site, site_dir), policy=site.retention, trash=True)
    assert seen == [{"trash_days": site.retention.trash_days, "now": NOW, "site": SITE}] * 2


def test_expire_trash_on_a_site_that_has_never_trashed_empties_no_folder(tmp_path):
    """No trash folder at all is the ordinary state of a site that has never purged with trash on: the
    expiry needs no existence check from its caller and names no folder it emptied."""
    _, site_dir = planted(tmp_path)
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == []


def test_the_operator_falls_back_to_the_environment_and_never_crashes(tmp_path, monkeypatch):
    """`--operator` else `$USER` else `unknown`: a `purge` line always names somebody, and a stripped
    environment (a cron entry with no USER at all) is no reason for a purge to raise. The name is read
    off a `purge` line, because that is the line that carries one (Task 9's step 2); the summary line
    of step 4 names nobody, so the second apply takes a file the site still has — its own raw log, the
    one no run folder ages out — to make the fallback readable off the log as well."""
    site, site_dir = planted(tmp_path)
    monkeypatch.setenv("USER", "soc-bot")
    apply(site_dir, plan_at(site, site_dir), policy=site.retention, operator=None)
    first = purge_lines(audit_lines(site_dir))
    assert len(first) == 3 and all(line["operator"] == "soc-bot" for line in first)
    monkeypatch.delenv("USER")                          # a cron entry with no environment at all
    apply(site_dir, with_site_level(plan_at(site, site_dir), site_dir),
          policy=site.retention, operator=None)         # raises nothing; the log's own file goes
    lines = audit_lines(site_dir)                 # 3 + 1 purge lines, one summary per apply
    summaries = [line for line in lines if line["action"] == "purge_summary"]
    assert len(summaries) == 2 and len(lines) == 6
    assert all("operator" not in line for line in summaries)   # the summary names no one
    by_path = {line["path"]: line for line in purge_lines(lines)}
    assert by_path[f"{OLD}/ports.xml"]["operator"] == "soc-bot"    # the first apply: $USER
    assert by_path[SITE_LOG]["operator"] == "unknown"              # the second: neither, so unknown
    assert not (site_dir / SITE_LOG).exists()
