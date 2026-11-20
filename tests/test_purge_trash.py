"""`scanengine/purge_delete.py`: the trash a purge moves into, and the day it leaves again (M7b
Task 10; the checks, the delete and the audit lines are Task 9's).

Trash is on by default (D3): a purge parks a file instead of ending it unless the site says
`trash: false`. A parked file goes to `<site>/.trash/<YYYY-MM-DD>/<run id or "_site">/<basename>`:
the day the purge ran, so expiry is a folder name and no file's `st_mtime` is trusted (D10); the run
folder the file lived in, or `_site` for one that lived beside the run folders and so in none; and
the basename alone, so a `tls/` and an `ssh/` log of one name are two files rather than an
overwrite. The move is `os.rename` and it never overwrites (D7): a name taken is a file the trash
still owes an audit line, so a second same-day purge of one path lands beside the first as `-2`, up
to `-100`, and a hundred taken names keep the source file where it is — an audit line claiming bytes
the trash has just lost would be a lie. Cross-device is answered the same way as full: `EXDEV` keeps
that file, printed and counted `failed`, because a silent copy would move data that may not leave the
host. The audit line is Task 9's `purge` line with `trash: true`, so the `sha256` a reader re-checks
is the bytes now sitting in the trash folder.

Expiry is the other half, and it reads folder names only: a dated folder older than the site's
`trash_days` has its files removed and itself `rmdir`'d if it is then empty, never a non-empty one —
a file somebody dropped into it keeps that day's folder alive with a printed note, and a folder whose
name is no date at all is left and printed too. A purge drains the trash whether or not it filled
any, so a site that turns the trash off still sheds what it left behind.

The planted site is the synthetic `lab` under `tmp_path`: the same two runs of Task 9, one 399 days
old and one held by `keep_last 1`, plus a site-level engine log belonging to the old run and a
site-level log that belongs to no run at all. RFC 5737 addresses only, no network, and every byte
moved or removed is inside `tmp_path`.
"""
import errno
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from helpers import plant_run
from scanengine import purge, purge_delete
from scanengine.site import load_site
from test_site import make_site, site_config

SITE = "lab"
LOCAL = datetime.now().astimezone().tzinfo      # run_id_time reads an id as local wall time
NOW = datetime(2026, 4, 20, 12, tzinfo=LOCAL)   # every planted run is measured against this
DAY = NOW.strftime("%Y-%m-%d")                  # a purge names its trash folder its own local day
OPERATOR = "soc-analyst"                        # what --operator will hand down (Task 11)
RETENTION = {"raw_days": 90, "derived_days": 365, "record_days": None, "keep_last": 1}

OLD = "20250317_120000"        # 399 d: past raw's 90 and past derived's 365
NEW = "20260415_120000"        #   5 d, the newest of its profile: keep_last holds it whole

# Two raw tools' logs of one basename, so the trash's own naming is the thing under test, one raw
# XML, one derived, and the `run.json` the helper writes (a record this policy never ages out).
TLS = "tls/192.0.2.1_443.log"
SSH = "ssh/192.0.2.1_443.log"
BASE = "192.0.2.1_443.log"
PAIR = {TLS: "tls 192.0.2.1:443\n", SSH: "ssh 192.0.2.1:22\n"}
PLANTED = {**PAIR, "ports.xml": "<nmaprun/>\n", "inventory.json": "[]\n"}
PORTS_ONLY = {"ports.xml": "<nmaprun/>\n"}
TLS_ONLY = {TLS: "tls 192.0.2.1:443\n"}
ENGINE_LOG = f".{OLD}.engine.log"               # site-level raw, naming the run that wrote it
PLANNED = {f"{OLD}/{rel}" for rel in PLANTED} | {ENGINE_LOG}   # four of a run, one beside the runs

AUDIT = "audit.jsonl"
SEED = '{"action":"guard"}\n'                   # the one line in the log when a purge starts
SITE_LOG = "discover.log"                       # site-level raw, in no run folder and no plan
ENGINE_BODY = "nmap 192.0.2.0/29 finished\n"    # a site-level engine log's bytes
MOVED = "bytes an earlier purge parked\n"       # what a planted trash folder holds

TRASH = purge.TRASH                             # ".trash", a never folder whole (purge.py:70)
SITE_TRASH = "_site"                            # the folder for a file that lived in no run folder
NAME_2 = "192.0.2.1_443-2.log"                  # the same basename, bumped once (D7)
PORTS_2, PORTS_3 = "ports-2.xml", "ports-3.xml"
OTHER_DAY = "2026-04-19"                        # a trash folder is named for the `date` it is given
DAY_8 = (NOW - timedelta(days=8)).strftime("%Y-%m-%d")   # past trash_days 7: due to be emptied
DAY_7 = (NOW - timedelta(days=7)).strftime("%Y-%m-%d")   # exactly at the cap: not older than it
DAY_1 = (NOW - timedelta(days=1)).strftime("%Y-%m-%d")   # yesterday: kept
DAY_10 = (NOW - timedelta(days=10)).strftime("%Y-%m-%d")  # 10 d of trash, two files in it
DAY_400 = (NOW - timedelta(days=400)).strftime("%Y-%m-%d")   # a site that never expires its trash

EXPIRE_KEYS = {"ts", "action", "site", "day", "files", "bytes"}   # an emptied day's audit line

PURGE_KEYS = {"ts", "action", "site", "run", "path", "class", "bytes", "sha256", "rule", "operator",
              "plan_hash", "trash"}


def make_lab(tmp_path, **retention):
    """The loaded `lab` site, its `retention:` block as the caller gives it."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention=dict(retention)))
    return load_site(SITE, root=root)


def bare(tmp_path):
    """An empty run-data folder for a site: enough for a trash target or a dated folder to be built
    in, and nothing for a plan to select."""
    site_dir = tmp_path / "runs" / SITE
    site_dir.mkdir(parents=True)
    return site_dir


def planted(tmp_path, *, runs=(OLD, NEW), files=PLANTED, engine_log=True, **retention):
    """The planted site and its run-data folder: the runs asked for, a one-line audit log, a
    site-level engine log belonging to the old run and a site-level raw file belonging to no run.
    `files` is each run's own tree. Returns (site, site_dir)."""
    site = make_lab(tmp_path, **(retention or RETENTION))
    site_dir = bare(tmp_path)
    for run_id in runs:
        plant_run(site_dir, run_id, profile="quick", files=dict(files))
    (site_dir / AUDIT).write_text(SEED, encoding="utf-8")
    if engine_log:
        (site_dir / ENGINE_LOG).write_text(ENGINE_BODY, encoding="utf-8")
    (site_dir / SITE_LOG).write_text("nmap went nowhere\n", encoding="utf-8")
    return site, site_dir


def plan_at(site, site_dir):
    """The plan a dry run would have printed: the site's own policy, no filters, this instant."""
    return purge.build_plan(site, site_dir, policy=site.retention,
                            filters={"older_than_days": None, "class": None, "run": None}, now=NOW)


def apply(site_dir, plan, *, policy, trash=True):
    """`apply` as Task 11 will call it, always pinned to the same `now`, trash on as the site says."""
    return purge_delete.apply(site_dir, plan, policy=policy, now=NOW, operator=OPERATOR,
                              trash=trash)


def saved(site_dir, plan):
    """{site_rel: the bytes as they stand before the purge} — every audited sha256 re-verifies here."""
    return {e.site_rel: (site_dir / e.site_rel).read_bytes() for e in plan.entries}


def trashed(site_dir):
    """{path under `.trash`: the bytes parked there} for the whole trash, keyed inside it. One of
    these answers "exactly these files were parked, and they are exactly those bytes"."""
    root = site_dir / TRASH
    if not root.is_dir():
        return {}
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file()}


def tree(site_dir):
    """{site-relative path: sha256} of every file under the site dir, the trash's own included."""
    return {p.relative_to(site_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(site_dir.rglob("*")) if p.is_file()}


def audit_lines(site_dir, *, skip=1):
    """What this apply wrote to the audit log, minus the line the fixture planted."""
    body = (site_dir / AUDIT).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in body[skip:]]


def purge_lines(lines):
    return [line for line in lines if line["action"] == "purge"]


def written(site_dir):
    """Every line of the site's audit log. The expiry's own cases plant no log at all, so the file a
    pass leaves holds that pass's lines and nothing else, and a pass that wrote nothing leaves no
    file: `OSError` here is the answer "nothing was audited", which is one of the answers."""
    try:
        body = (site_dir / AUDIT).read_text(encoding="utf-8")
    except OSError:
        return []
    return [json.loads(line) for line in body.splitlines()]


def dated(site_dir, day, *, files=("ports.xml",), extra=()):
    """A dated trash folder as a move leaves it: one run folder of parked files, plus the names in
    `extra` dropped straight into the dated folder itself. Returns the dated folder."""
    day_dir, folder = site_dir / TRASH / day, site_dir / TRASH / day / OLD
    folder.mkdir(parents=True)
    for name in files:
        (folder / name).write_text(MOVED, encoding="utf-8")
    for name in extra:
        (day_dir / name).write_text("somebody dropped this in\n", encoding="utf-8")
    return day_dir


# --- the target folder: dated, per run, and never taken twice ------------------------------------

def test_trash_dir_is_the_dated_folder_of_the_run_that_lost_the_file(tmp_path):
    """`<site>/.trash/<date>/<run id>/<basename>`, the parents made rather than assumed, and the date
    the caller gave: a purge's folder is the day it ran, not the day a file was written."""
    site_dir = bare(tmp_path)
    got = purge_delete.trash_dir(site_dir, date=OTHER_DAY, run_id=OLD, site_rel=f"{OLD}/{TLS}")
    assert got == site_dir / TRASH / OTHER_DAY / OLD / BASE     # the raw directory is not repeated
    assert got.parent.is_dir()                                  # ... and it exists, empty, already
    assert not any(got.parent.iterdir())                        # naming a target moves nothing


def test_a_file_that_lived_in_no_run_folder_trashes_under_site(tmp_path):
    """`run_id` None is a site's own file, and no run folder held it: `_site` is where its bytes wait,
    so it cannot collide with one run's log of the same name."""
    site_dir = bare(tmp_path)
    got = purge_delete.trash_dir(site_dir, date=DAY, run_id=None, site_rel=SITE_LOG)
    assert got == site_dir / TRASH / DAY / SITE_TRASH / SITE_LOG
    assert got.parent.is_dir()


def test_a_taken_name_bumps_and_the_file_it_bumps_over_is_left(tmp_path):
    """D7: the plain name belongs to the purge that got here first, so this one takes `-2`, then
    `-3`, and the bytes already parked keep their exact contents."""
    site_dir = bare(tmp_path)
    args = {"date": DAY, "run_id": OLD, "site_rel": f"{OLD}/ports.xml"}
    first = purge_delete.trash_dir(site_dir, **args)
    first.write_text(MOVED, encoding="utf-8")                   # a purge an hour ago took this name
    second = purge_delete.trash_dir(site_dir, **args)
    assert second == first.with_name(PORTS_2)
    second.write_text(MOVED, encoding="utf-8")
    assert purge_delete.trash_dir(site_dir, **args) == first.with_name(PORTS_3)
    assert first.read_text(encoding="utf-8") == MOVED           # never overwritten on the way
    assert (first.parent / PORTS_2).read_text(encoding="utf-8") == MOVED


def test_a_hundred_taken_names_keep_the_file_rather_than_overwriting(tmp_path, capsys):
    """The bump stops at `-100`. Overwriting a parked file would leave the audit line that claims it
    naming bytes that exist nowhere, so a full folder is answered the way a failed move is: the
    source stays where it is, printed, counted, and audited nothing."""
    site, site_dir = planted(tmp_path, files=PORTS_ONLY, engine_log=False)
    plan = plan_at(site, site_dir)
    assert {e.site_rel for e in plan.entries} == {f"{OLD}/ports.xml"}
    taken = site_dir / TRASH / DAY / OLD
    taken.mkdir(parents=True)
    for n in [""] + [f"-{n}" for n in range(2, 101)]:           # ports.xml and ports-2..-100.xml
        (taken / f"ports{n}.xml").write_text(MOVED, encoding="utf-8")
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 0 and got.kept == 1 and got.failed == 0
    assert (site_dir / OLD / "ports.xml").is_file()             # the source was neither moved nor
    assert f"kept: {OLD}/ports.xml" in capsys.readouterr().out  # copied: printed with its reason
    assert not purge_lines(audit_lines(site_dir))               # a keep leaves no line claiming bytes
    assert [p.read_text(encoding="utf-8") for p in sorted(taken.iterdir())] == [MOVED] * 100


# --- a purge that moves: the audit line's bytes are the parked ones ------------------------------

def test_trash_moves_the_planned_set_and_audits_the_bytes_it_moved(tmp_path):
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    assert {e.site_rel for e in plan.entries} == PLANNED        # 399 days of raw and derived
    before, body = tree(site_dir), saved(site_dir, plan)
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 5 == len(body) and got.kept == 0 and got.failed == 0
    assert all(not (site_dir / rel).exists() for rel in PLANNED)     # nothing left where it was
    parked = trashed(site_dir)
    assert set(parked) == {                                     # the dated folder of the old run ...
        f"{DAY}/{OLD}/ports.xml", f"{DAY}/{OLD}/inventory.json",
        f"{DAY}/{OLD}/{BASE}", f"{DAY}/{OLD}/{NAME_2}",          # ... two of them, one basename ...
        f"{DAY}/{SITE_TRASH}/{ENGINE_LOG}"}                      # ... and the site's own log
    assert sorted(parked.values()) == sorted(body.values())     # ... holding exactly those bytes
    left = {p: h for p, h in tree(site_dir).items() if not p.startswith(TRASH + "/")}
    assert set(left) == set(before) - PLANNED                   # nothing else left the site ...
    assert all(left[p] == before[p] for p in left if p != AUDIT)  # ... and nothing else was touched
    lines = audit_lines(site_dir)
    assert [line["action"] for line in lines] == [*(["purge"] * 5), "purge_summary"]
    for line in lines[:-1]:
        assert set(line) == PURGE_KEYS and line["trash"] is True
        assert line["sha256"] == hashlib.sha256(body[line["path"]]).hexdigest()
    assert lines[-1]["trash"] is True and lines[-1]["files"] == 5


def test_a_second_purge_the_same_day_leaves_two_files_and_two_honest_lines(tmp_path):
    """D7, and the reason for it: two purges of one path on one day leave two files, matching the two
    audit lines that claim them. Overwriting would leave the first line naming bytes that are nowhere
    any more, and a purge log that lies about a byte is worse than one that kept it."""
    site, site_dir = planted(tmp_path, files=TLS_ONLY, engine_log=False)
    plan = plan_at(site, site_dir)
    assert {e.site_rel for e in plan.entries} == {f"{OLD}/{TLS}"}
    body = saved(site_dir, plan)
    assert apply(site_dir, plan, policy=site.retention).files == 1
    for rel, data in body.items():              # the same rel written again, and purged again today
        path = site_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    assert apply(site_dir, plan, policy=site.retention).files == 1
    folder = site_dir / TRASH / DAY / OLD
    assert sorted(p.name for p in folder.iterdir()) == sorted([BASE, NAME_2])
    lines = purge_lines(audit_lines(site_dir))
    assert len(lines) == 2 and all(line["trash"] is True for line in lines)
    assert sorted(line["sha256"] for line in lines) == sorted(         # neither line claims a file
        hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir())  # the trash has lost


def test_a_tls_and_an_ssh_log_of_one_name_do_not_collide_in_the_trash(tmp_path):
    """Only the basename goes into the dated run folder, so two raw tools' logs of one name are two
    parked files rather than one overwrite, and the run id in the path is what keeps each audit line
    honest about its own bytes."""
    site, site_dir = planted(tmp_path, files=PAIR, engine_log=False)
    plan = plan_at(site, site_dir)
    body = saved(site_dir, plan)
    assert apply(site_dir, plan, policy=site.retention).files == 2
    folder = site_dir / TRASH / DAY / OLD
    assert sorted(p.name for p in folder.iterdir()) == sorted([BASE, NAME_2])
    assert {p.read_bytes() for p in folder.iterdir()} == set(body.values())   # both bodies, neither
    lines = purge_lines(audit_lines(site_dir))                   # over the other's
    assert len(lines) == 2 and {line["run"] for line in lines} == {OLD}
    assert {line["path"] for line in lines} == {f"{OLD}/{TLS}", f"{OLD}/{SSH}"}   # the plan's paths


def test_a_site_level_engine_log_lands_under_site(tmp_path):
    """The folder is where the file lived, not which run its name records: a site-level engine log
    lives beside the run folders, in none of them, so it waits under `_site` — while its audit line
    still names the run the log's own name carries."""
    site, site_dir = planted(tmp_path, runs=())                 # its run is long gone; the log is not
    plan = plan_at(site, site_dir)
    assert {e.site_rel for e in plan.entries} == {ENGINE_LOG}   # the only thing due in this site
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 1 and got.kept == 0
    assert not (site_dir / ENGINE_LOG).exists()
    assert trashed(site_dir) == {f"{DAY}/{SITE_TRASH}/{ENGINE_LOG}": ENGINE_BODY.encode("utf-8")}
    line = purge_lines(audit_lines(site_dir))[0]
    assert line["path"] == ENGINE_LOG and line["run"] == OLD and line["trash"] is True


def test_the_trash_is_never_the_next_purges_plan(tmp_path):
    """A parked file is raw data sitting in a `never` folder: the next purge skips it whole, so a
    purge can never eat its own trash and a trash folder only ever shrinks by expiry."""
    site, site_dir = planted(tmp_path)
    apply(site_dir, plan_at(site, site_dir), policy=site.retention)
    parked = {f"{TRASH}/{k}" for k in trashed(site_dir)}
    assert parked and all(purge.classify(p) == "never" for p in parked)
    assert plan_at(site, site_dir).entries == []                # nothing else in the site is due ...
    assert {p for p in tree(site_dir) if p.startswith(TRASH + "/")} == parked  # ... and the trash is


def test_exdev_keeps_that_file_deletes_its_neighbours_and_counts_it_failed(tmp_path, monkeypatch,
                                                                          capsys):
    """No silent cross-device copy: a move that cannot be a rename leaves the file where it is,
    printed and counted `failed` — data that may not leave the host is not copied to it — while the
    rest of the plan goes round exactly as it was doing."""
    site, site_dir = planted(tmp_path)
    plan = plan_at(site, site_dir)
    real = os.rename

    def cross_device(src, dst, *args, **kwargs):
        if str(src).endswith(f"{OLD}/{SSH}"):
            raise OSError(errno.EXDEV, "cross-device link not permitted")
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "rename", cross_device)
    got = apply(site_dir, plan, policy=site.retention)
    assert got.files == 4 and got.kept == 0 and got.failed == 1
    assert (site_dir / OLD / SSH).is_file()                     # the file that could not move stayed
    assert not (site_dir / OLD / TLS).exists()                  # its neighbours all went
    assert [k for k in trashed(site_dir) if k.endswith(BASE)] == [f"{DAY}/{OLD}/{BASE}"]
    assert f"{OLD}/{SSH}" in capsys.readouterr().out            # printed, not swallowed
    lines = purge_lines(audit_lines(site_dir))
    assert f"{OLD}/{SSH}" not in {line["path"] for line in lines}   # and no line claims it
    assert audit_lines(site_dir)[-1]["failed"] == 1             # counted, for the exit code


# --- expiry: a dated folder older than the site's trash_days -------------------------------------

def test_an_expired_folder_is_emptied_and_a_recent_one_is_left(tmp_path):
    """The whole rule is a folder name against `trash_days`: 8 days of trash goes, 1 day of it stays,
    and a folder exactly at the cap is not yet older than it — an age errs towards keeping."""
    site_dir = bare(tmp_path)
    due = dated(site_dir, DAY_8, files=("ports.xml", "inventory.json"))
    at_the_cap = dated(site_dir, DAY_7)
    yesterday = dated(site_dir, DAY_1)
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == [DAY_8]
    assert not due.exists()                                     # its files went, then the empty folder
    for still in (at_the_cap, yesterday):
        assert (still / OLD / "ports.xml").is_file()            # a day of trash kept is a day kept


def test_an_expired_folder_holding_a_stray_survives_and_says_so(tmp_path, capsys):
    """Never a non-empty directory: the files this trash parked are removable, a file somebody else
    dropped into the folder is not, and the folder that no `rmdir` can take is announced rather than
    left for a reader to conclude that the disk space came back."""
    site_dir = bare(tmp_path)
    day = dated(site_dir, DAY_8, extra=("README",))
    purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE)
    assert day.is_dir() and (day / "README").is_file()          # the stray, and the folder holding it
    assert DAY_8 in capsys.readouterr().out                     # named, so it can be found again


def test_a_folder_that_is_not_a_date_is_left_alone_and_printed(tmp_path, capsys):
    """`.trash/bananas` says nothing about its own age, so nothing here may remove it: a name that is
    no date is no verdict, and the pass goes on to empty the folders whose names do say."""
    site_dir = bare(tmp_path)
    junk = site_dir / TRASH / "bananas" / OLD
    junk.mkdir(parents=True)
    (junk / "ports.xml").write_text(MOVED, encoding="utf-8")
    due = dated(site_dir, DAY_8)
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == [DAY_8]
    assert not due.exists()
    assert (junk / "ports.xml").is_file()                       # untouched, whatever it is
    assert "bananas" in capsys.readouterr().out


@pytest.mark.parametrize("trash", [False, True])
def test_a_purge_drains_the_trash_it_may_not_have_filled(tmp_path, trash):
    """Expiry runs first and unconditionally, so a site that later sets `trash: false` still sheds the
    trash it left behind, and only a purge that moves something makes a folder for today."""
    site, site_dir = planted(tmp_path)
    due = dated(site_dir, DAY_8)
    assert apply(site_dir, plan_at(site, site_dir), policy=site.retention,
                 trash=trash).files == 5
    assert not due.exists()
    assert (site_dir / TRASH / DAY).is_dir() is trash


def test_expire_trash_on_a_site_with_no_trash_names_no_folder_it_emptied(tmp_path):
    """A site that has never trashed has no folder, needs no existence check from its caller, and
    empties nothing — the answer a purge of a brand-new site gets before it deletes a single byte."""
    site_dir = bare(tmp_path)
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == []


def test_a_site_that_never_expires_its_trash_keeps_a_400_day_old_folder(tmp_path):
    """`retention: {trash_days: null}`: no cap at all. A dated folder is not compared against a None,
    because `None` is the absence of a cap and not a very small one, and every reading of this rule
    errs towards keeping: a folder of 400 days stands, and so does an apply over it."""
    site_dir = bare(tmp_path)
    due = dated(site_dir, DAY_400, files=("ports.xml", "inventory.json"))
    assert purge_delete.expire_trash(site_dir, trash_days=None, now=NOW, site=SITE) == []
    assert due.is_dir()                                          # the folder, and every byte in it
    assert sorted(p.name for p in (due / OLD).iterdir()) == ["inventory.json", "ports.xml"]
    assert written(site_dir) == []                               # nothing went, so nothing was audited


# --- what an emptied day costs: an audit line of its own -------------------------------------------

def test_an_emptied_day_is_audited_with_its_own_name_its_file_count_and_its_bytes(tmp_path):
    """Bytes the trash parked are bytes this pass ends, so they are worth the same one line a delete
    is worth: one per day it emptied, naming the site, the day, and the count and size of the files as
    they were before the removals — a reader can add the day's lines back up and get the space back."""
    site_dir = bare(tmp_path)
    dated(site_dir, DAY_10, files=("ports.xml", "inventory.json"))
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == [DAY_10]
    lines = written(site_dir)
    assert len(lines) == 1, lines
    line = lines[0]
    assert set(line) == EXPIRE_KEYS, line
    assert line["action"] == "trash_expire" and line["site"] == SITE and line["day"] == DAY_10
    assert line["files"] == 2                                    # counted, and sized, before the unlink
    assert line["bytes"] == 2 * len(MOVED.encode("utf-8"))
    assert datetime.fromisoformat(line["ts"]).astimezone(timezone.utc) == NOW.astimezone(timezone.utc)


def test_a_day_inside_the_window_is_left_and_audits_nothing(tmp_path):
    """The other half of the rule, and the reason the line is worth having: a day that is not yet old
    enough loses nothing, so it writes nothing, and the log a reader opens says only what went."""
    site_dir = bare(tmp_path)
    kept = dated(site_dir, DAY_1, files=("ports.xml", "inventory.json"))
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == []
    assert written(site_dir) == []
    assert (kept / OLD / "ports.xml").is_file()                  # a day of trash kept is a day kept


def test_a_day_a_stray_keeps_alive_audits_nothing_it_did_not_lose(tmp_path):
    """The files that survive are not this expiry's loss, so they are not in its line: the day is
    announced on stdout, as today, and the log carries no byte total that a reader could reconcile."""
    site_dir = bare(tmp_path)
    dated(site_dir, DAY_10, extra=("README",))
    assert purge_delete.expire_trash(site_dir, trash_days=7, now=NOW, site=SITE) == []
    assert written(site_dir) == []
