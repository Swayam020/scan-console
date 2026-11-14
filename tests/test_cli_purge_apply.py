"""`scan purge --apply` (M7b Task 12): an apply spends the plan a dry run printed, and nothing else.

`--apply` recomputes the plan under the site's exclusive lock and holds itself to the promise the dry
run left in `.purge-plan.json`: no dry run, no permission to delete; a stored hash that no longer
matches the tree or the policy is refused naming both hashes and deleting nothing, because a set
nobody printed is not the set anybody agreed to (roadmap §5 :141-142). What an apply then does is
`purge_delete.apply` (Tasks 9-10) under that same lock — the delete, one `purge` audit line per file
that went, and the one `purge_summary` line — and only once that summary is written does the plan
file go, so a plan is spent by the apply that carried it out.

The planted site is the synthetic `lab` under `tmp_path`: two runs of one profile, one 200 days old
and one the site's `keep_last 1` quota holds, an audit log that already carries one guard line, and
trash off (the trash is Task 10's own story, and here a delete is one `unlink` and nothing else).
Sites and runs are both under `tmp_path` through `SCAN_SITES_DIR` / `SCAN_RUNS_DIR`, so the command
reads and deletes nothing outside it; ages come off the real clock, because the command reads
`datetime.now()` itself. RFC 5737 addresses only, no network, no real tools.
"""
import json
from datetime import datetime, timedelta

import pytest
import yaml

from helpers import plant_run
from scanengine import cli, purge
from scanengine.site import load_site
from scanengine.sitelock import LOCK_FILE
from test_purge_delete import PURGE_KEYS, SUMMARY_KEYS
from test_site import make_site, site_config

SITE = "lab"
OPERATOR = "soc-analyst"                        # what --operator hands down to every audit line
# 30-day raw: this site is under the 180d compliance floor (Task 1), so every refusal here also has a
# `scan: warning:` line to be told apart from. Records are the product's `null`: never purged.
RETENTION = {"raw_days": 30, "derived_days": 365, "record_days": None, "keep_last": 1,
             "trash": False}
RAW = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.5_443.log": "tls 192.0.2.5:443\n"}
DERIVED = {"inventory.json": "[]\n"}            # 200 d old, but derived is kept for 365
STRAY = {"notes.txt": "an operator note no class covers\n"}
PLANTED = {**RAW, **DERIVED, **STRAY}
AUDIT = "audit.jsonl"
SEED = '{"action":"guard"}\n'                   # one line in the log before any purge ran
NO_FILTER = {"older_than_days": None, "class": None, "run": None}


def ago(days):
    """A run id `days` days before this instant: a plan's ages come from the run id and the clock the
    command itself reads, which is the real one here."""
    return (datetime.now().astimezone() - timedelta(days=days)).strftime("%Y%m%d_%H%M%S")


OLD, NEW = ago(200), ago(1)                     # the aged-out run, and the one keep_last holds
PLANNED = {f"{OLD}/{name}" for name in RAW}     # the two raw files, and nothing else of this tree
# What survives a purge of that run: the record nothing ages out, the derived file not yet due, and
# the stray this plan knows no class for.
SURVIVORS = {f"{OLD}/run.json", f"{OLD}/inventory.json", f"{OLD}/notes.txt"}


@pytest.fixture
def site(tmp_path, monkeypatch):
    """The loaded `lab`, with its site folder and its run-data root both under `tmp_path`: that is
    how the CLI is pointed at a tree other than this repo's."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention=dict(RETENTION)))
    monkeypatch.setenv("SCAN_SITES_DIR", str(root))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    return load_site(SITE, root=root)


@pytest.fixture
def site_dir(site, tmp_path):
    """This site's run-data folder as an operator would find it: the two runs, and one guard line
    already in the audit log."""
    d = tmp_path / "runs" / SITE
    d.mkdir(parents=True)
    for run_id in (OLD, NEW):
        plant_run(d, run_id, profile="quick", files=dict(PLANTED))
    (d / AUDIT).write_text(SEED, encoding="utf-8")
    return d


def purge_args(*more):
    return ["purge", "--site", SITE, *more]


def dry_run():
    """`scan purge --site lab`: the plan printed, and the plan written."""
    return cli.main(purge_args())


def apply(*more):
    """`scan purge --site lab --apply --operator …`, the operator every audit line must carry."""
    return cli.main(purge_args("--apply", "--operator", OPERATOR, *more))


def tree(site_dir) -> dict:
    """Every path under the site's run-data folder and its size, the site lock excepted: the command
    takes that lock itself and leaves the file behind, so it is what a purge does and not run data a
    refused apply must not touch."""
    return {p.relative_to(site_dir).as_posix(): ("dir" if p.is_dir() else p.stat().st_size)
            for p in sorted(site_dir.rglob("*")) if p.name != LOCK_FILE}


def audit(site_dir) -> list[dict]:
    """The site's audit log, oldest line first."""
    return [json.loads(line) for line in (site_dir / AUDIT).read_text().splitlines()]


def stored(site_dir) -> str:
    """The hash the plan file promises, which is what an apply re-checks itself against."""
    return json.loads((site_dir / purge.PLAN_FILE).read_text())["plan_hash"]


def current_hash(site, site_dir) -> str:
    """The hash this tree and this policy hash to right now, computed the way the command computes
    it. No age and no instant is in a plan hash, so minutes after a dry run only an edited policy can
    move it."""
    return purge.build_plan(site, site_dir, policy=site.retention, filters=NO_FILTER,
                            now=datetime.now().astimezone()).plan_hash


def edit_raw_days(tmp_path, days):
    """Rewrite the site's own `retention:` block the way an operator edits site.yml, and reload it."""
    cfg = site_config(SITE, retention={**RETENTION, "raw_days": days})
    (tmp_path / "sites" / SITE / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return load_site(SITE, root=tmp_path / "sites")


def refusal(capsys) -> str:
    """The one line a refusal is, with the compliance-floor warning dropped: a warning is a site's
    choice about its own ages (Task 1), never a reason to refuse."""
    err = capsys.readouterr().err
    assert "Traceback" not in err, err
    return "\n".join(l for l in err.splitlines() if not l.startswith("scan: warning:"))


# --- an apply deletes the plan, and no more ------------------------------------------------------

def test_an_apply_deletes_exactly_the_planned_set_and_audits_each_file(site, site_dir, capsys):
    """Two raw files of the aged run and nothing else: the derived file is not yet due, the record is
    never purged, the stray has no class, and the newer run is the one keep_last holds."""
    assert dry_run() == 0
    promised = stored(site_dir)
    capsys.readouterr()
    assert apply() == 0
    assert f"applied: {len(PLANNED)} files" in capsys.readouterr().out
    lines = audit(site_dir)
    assert lines[0] == {"action": "guard"}                     # a purge appends, it never rewrites
    purged = [l for l in lines if l["action"] == "purge"]
    assert {l["path"] for l in purged} == PLANNED              # one line per file that went
    for line in purged:
        assert set(line) == PURGE_KEYS, line
        assert (line["operator"], line["trash"], line["plan_hash"]) == (OPERATOR, False, promised)
    assert lines[-1]["action"] == "purge_summary"
    assert {k: lines[-1][k] for k in ("site", "files", "kept", "failed", "plan_hash")} == {
        "site": SITE, "files": len(PLANNED), "kept": 0, "failed": 0, "plan_hash": promised}
    for rel in PLANNED:
        assert not (site_dir / rel).exists()
    left = {k for k in tree(site_dir) if k.startswith(f"{OLD}/")}
    assert left == SURVIVORS                                   # nothing else of that run went


def test_an_apply_with_no_dry_run_before_it_is_refused_and_deletes_nothing(site, site_dir, capsys):
    before = tree(site_dir)
    assert apply() == 2
    assert "dry run" in refusal(capsys)                        # one line, and no traceback
    assert tree(site_dir) == before
    assert (site_dir / AUDIT).read_text() == SEED              # not even a summary line was written


def test_an_apply_of_a_site_nobody_has_ever_dry_runned_refuses_before_opening_the_tree(
        site, tmp_path, capsys):
    """A site with a folder full of ancient raw and no plan file has no permission to delete any of
    it: the refusal comes first, and one file is neither read nor hashed."""
    d = tmp_path / "runs" / SITE
    d.mkdir(parents=True)
    plant_run(d, OLD, profile="quick", files=dict(PLANTED))
    before = tree(d)
    assert apply() == 2
    assert tree(d) == before


# --- the plan file is a promise, and it is spent once --------------------------------------------

def test_an_apply_removes_the_plan_file_only_after_the_summary_line(site, site_dir, capsys):
    assert dry_run() == 0
    assert (site_dir / purge.PLAN_FILE).is_file()
    capsys.readouterr()
    assert apply() == 0
    lines = audit(site_dir)
    assert lines[-1]["action"] == "purge_summary"              # the summary went down first …
    assert not (site_dir / purge.PLAN_FILE).exists()           # … and only then the promise


def test_a_second_apply_needs_a_second_dry_run_and_then_takes_nothing(site, site_dir, capsys):
    """Roadmap §5 :152: a purge run twice does what the first did, which is nothing the second time.
    The first apply spent the plan, so the second apply is only reached after a fresh dry run, and
    that dry run can already see there is nothing left to take."""
    assert dry_run() == 0
    assert apply() == 0
    capsys.readouterr()
    assert apply() == 2                                        # the plan file went with the plan
    assert dry_run() == 0
    assert "totals: 0 files" in capsys.readouterr().out        # the raw went with the first apply
    assert apply() == 0
    assert "applied: 0 files, 0 bytes" in capsys.readouterr().out
    summaries = [l for l in audit(site_dir) if l["action"] == "purge_summary"]
    assert [s["files"] for s in summaries] == [len(PLANNED), 0]    # the empty apply is still audited
    assert set(summaries[-1]) == SUMMARY_KEYS


def test_an_apply_after_the_policy_was_edited_refuses_naming_both_hashes(site, site_dir, tmp_path,
                                                                        capsys):
    """A number in site.yml moved, so the plan on disk promises a policy nobody stands under now:
    refused, naming the hash it holds and the hash it would need, and deleting nothing."""
    assert dry_run() == 0
    before, promised = tree(site_dir), stored(site_dir)
    edited = edit_raw_days(tmp_path, 45)                       # the same two files either way
    current = current_hash(edited, site_dir)
    assert current != promised
    capsys.readouterr()
    assert apply() == 2
    said = capsys.readouterr()
    both = said.out + "\n" + said.err
    assert f"plan changed (stored {promised} ≠ current {current})" in both
    assert "run the dry run again" in both
    assert tree(site_dir) == before                            # nothing deleted, …
    assert (site_dir / purge.PLAN_FILE).is_file()              # … the plan kept for the next dry run
    assert (site_dir / AUDIT).read_text() == SEED              # … and no audit line at all


def test_an_apply_after_an_unclassified_file_appeared_still_applies(site, site_dir, capsys):
    """One more file this plan knows no class for changes no entry, so it changes no hash: the apply
    the operator agreed to still stands, and the new file is simply left where it is."""
    assert dry_run() == 0
    promised = stored(site_dir)
    (site_dir / "notes.md").write_text("a note no class covers\n", encoding="utf-8")
    capsys.readouterr()
    assert apply() == 0
    assert f"(plan {promised})" in capsys.readouterr().out     # the same promise the dry run printed
    purged = [l for l in audit(site_dir) if l["action"] == "purge"]
    assert {l["path"] for l in purged} == PLANNED
    assert (site_dir / "notes.md").is_file()                   # the unknown file is kept, and printed
