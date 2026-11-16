"""`scan purge`'s own output (M7b Task 11): what an operator reads before agreeing to delete anything.

An apply is only ever the dry run's delete, so the dry run is where a person decides. That makes the
lines it prints part of the contract: one line per file it would take, carrying the site-relative path
exactly as the plan names it, with the rule and the age that selected it, so the set can be checked
against the policy instead of trusted; a header saying this site's own numbers back from `site.yml`;
the compliance floor warned about once, by number, and never as a refusal; one line and exit 2 for every
way the command can be asked wrongly, with no traceback and nothing written; and a plan file that
repeats the same set and the same hash however many times the dry run is run, because that file is the
promise `--apply` holds itself to (Task 12).

The plant is the synthetic `lab` under `tmp_path` with `SCAN_SITES_DIR`/`SCAN_RUNS_DIR` pointed at it,
so the command touches nothing outside it: two runs of one profile, one 200 days old and one that
`keep_last 1` holds, the aged one carrying three raw files — one of them a raw tool's own working
directory four path segments deep — a derived file not yet due and a stray no class covers. Ages come
off the real clock, because the command reads `datetime.now()` itself. RFC 5737 addresses only, no
network, no tools.
"""
import json
import re
from datetime import datetime, timedelta

import pytest

from helpers import plant_run
from scanengine import cli, purge
from scanengine.site import load_site
from scanengine.sitelock import LOCK_FILE, acquire
from test_site import make_site, site_config

SITE = "lab"
# 30-day raw is under the 180d compliance floor, so this site's dry run also prints a warning line; the
# product defaults (raw 90d, derived 365d, record null, keep_last 3, trash on for 7d) are the second
# header pinned here, and a `trash_days: null` site whose raw alone has an age is the third.
RETENTION = {"raw_days": 30, "derived_days": 365, "record_days": None, "keep_last": 1,
             "trash": False}
AT_FLOOR = {"raw_days": 180, "derived_days": None, "record_days": None, "keep_last": 1,
            "trash": False}
RAW = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.5_443.log": "tls 192.0.2.5:443\n",
       ".nxc/certs/notary.pem": "-----BEGIN\n"}
DERIVED = {"inventory.json": "[]\n"}             # 200 d old, but derived is kept for 365
STRAY = {"notes.txt": "an operator note no class covers\n"}
PLANTED = {**RAW, **DERIVED, **STRAY}
FLOOR_30 = "scan: warning: site lab keeps raw 30d, under the 180d compliance floor"
FLOOR_90 = "scan: warning: site lab keeps raw 90d, under the 180d compliance floor"
UNCLASSIFIED = "unclassified (kept: this plan knows no class for it)"


def ago(days):
    """A run id `days` before this instant: a plan's ages come from the run id and the clock the
    command itself reads, which here is the real one."""
    return (datetime.now().astimezone() - timedelta(days=days)).strftime("%Y%m%d_%H%M%S")


OLD, NEW = ago(200), ago(1)                     # the aged-out run, and the one keep_last holds
ENTRY = {f"{OLD}/{name}": ("raw", 200, len(b), "raw>30d") for name, b in RAW.items()}
PLANTED_TREE = ({f"{r}/{n}" for r in (OLD, NEW) for n in PLANTED}
                | {f"{r}/run.json" for r in (OLD, NEW)})
RULE_RE = re.compile(r"^(?:raw|derived|record)>\d+d$")


@pytest.fixture
def plant(tmp_path, monkeypatch):
    """A `lab` site and its run-data root, both under `tmp_path`, with the two runs planted: a factory,
    so one test can ask for one policy and get every other fact the same. One site per test, because
    `make_site` writes a site folder and does not overwrite one."""
    def make(retention=RETENTION):
        root = tmp_path / "sites"
        cfg = site_config(SITE) if retention is None else site_config(SITE, retention=retention)
        make_site(root, SITE, config=cfg)
        monkeypatch.setenv("SCAN_SITES_DIR", str(root))
        monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
        site_dir = tmp_path / "runs" / SITE
        site_dir.mkdir(parents=True)
        for run_id in (OLD, NEW):
            plant_run(site_dir, run_id, profile="quick", files=dict(PLANTED))
        return load_site(SITE, root=root), site_dir
    return make


def purge_args(*more):
    return ["purge", "--site", SITE, *more]


def dry_run(capsys, *more):
    """`scan purge --site lab`, as the exit code and the two streams the operator saw."""
    code = cli.main(purge_args(*more))
    got = capsys.readouterr()
    return code, got.out, got.err


def entries_of(out):
    """The dry run's entry lines as it prints them: six fields separated by two spaces — the run, the
    site-relative path, the class, the age, the size, the rule — collected whole. Every line of that
    shape is in the answer, so the set is compared as a set and not substring-checked, and a plan that
    quietly grew, shrank or lost a number cannot slip past."""
    got = {}
    for line in out.splitlines():
        parts = line.split("  ")
        if len(parts) == 6 and RULE_RE.fullmatch(parts[5]):
            assert re.fullmatch(r"\d{8}_\d{6}", parts[0]), line         # every entry names its run
            assert int(parts[3]) >= 0 and int(parts[4]) >= 0, line      # an age and a size, not "--"
            got[parts[1]] = (parts[2], int(parts[3]), int(parts[4]), parts[5])
    return got


def tree(site_dir):
    """Every file under the site's run-data folder, site-relative: a refusal has to leave this exactly
    as it found it, plan file and all. The folders a run's own raw directories made are not counted,
    because a refusal that wrote no file cannot have made one."""
    return {p.relative_to(site_dir).as_posix() for p in site_dir.rglob("*") if p.is_file()}


# --- the lines a person reads ------------------------------------------------------------------------

def test_a_dry_run_prints_one_line_per_file_it_would_take_and_the_set_is_exactly_that_set(
        plant, capsys):
    """The three raw files of the aged run are the whole plan, each on its own line with its age, its
    size and the rule that selected it — including the one four path segments deep, named exactly as the
    plan names it, because that is how an apply looks it up. What it refused is lines too: the held run
    once for its whole folder, and its `run.json` on its own under the product's own `record_days:
    null`. The note no class covers is listed under its own heading, and the totals add up to the
    lines."""
    _, site_dir = plant()
    code, out, err = dry_run(capsys)
    assert code == 0
    assert entries_of(out) == ENTRY
    assert f"{OLD}  {OLD}/.nxc/certs/notary.pem  raw  200  11  raw>30d" in out
    assert [l for l in out.splitlines() if l.startswith("kept: ")] == [
        f"kept: {OLD}/run.json  record  record is never purged",       # the product's own D3 default,
        f"kept: {NEW}  run  keep_last 1 of profile quick"]             # and a held run is one line
    lines = out.splitlines()
    assert UNCLASSIFIED in lines
    after = [l for l in lines[lines.index(UNCLASSIFIED) + 1:] if not l.startswith(("totals:",
                                                                                   "plan:"))]
    assert after == [f"{OLD}/notes.txt", f"{NEW}/notes.txt"]           # every unknown, oldest first
    assert [l for l in lines if l.startswith("totals:")][0] == (
        f"totals: 3 files, {sum(v[2] for v in ENTRY.values())} bytes, "
        f"1 runs protected, 2 unclassified")
    assert lines[-1] == f"plan: {site_dir / purge.PLAN_FILE}"           # what an apply will spend


# --- the header, the floor, and the trash switch ------------------------------------------------------

@pytest.mark.parametrize("retention,header", [
    (RETENTION, "purge: site lab · policy raw>30d derived>365d record=keep keep_last=1 trash=off "
                "audit_max=8MiB"),
    (None, "purge: site lab · policy raw>90d derived>365d record=keep keep_last=3 trash=on(7d) "
           "audit_max=8MiB"),
    ({"raw_days": 30, "derived_days": None, "record_days": None, "keep_last": 1, "trash": True,
      "trash_days": None},
     "purge: site lab · policy raw>30d derived=keep record=keep keep_last=1 trash=on(never expires) "
     "audit_max=8MiB"),
], ids=["site-says-30d", "product-defaults", "trash-never-expires"])
def test_the_header_is_this_sites_policy_as_loaded(plant, capsys, retention, header):
    """`raw>30d` for a site that says 30 and `raw>90d` for one that says nothing, `record=keep` and
    `derived=keep` for a class with no age at all, and the trash three ways: off, on for a week, on and
    never draining. One line, first: an operator reads the policy before the first file, and the numbers
    are the site's own, not the defaults this command could have assumed."""
    plant(retention)
    code, out, _ = dry_run(capsys)
    assert code == 0
    assert out.splitlines()[0] == header


@pytest.mark.parametrize("retention,warn", [
    (RETENTION, FLOOR_30),                                        # a site that chose 30 days of raw
    (AT_FLOOR, None),                                             # at the floor, so nothing to say
    (None, FLOOR_90),                                             # the product's own 90d raw
], ids=["raw-30-under", "raw-180-at-floor", "product-default-90-under"])
def test_the_floor_warning_names_the_number_under_it_and_refuses_nothing(plant, capsys, retention,
                                                                        warn):
    """Keeping less than six months of raw is a decision and not a mistake, so it is warned about once,
    on stderr, by number, and the plan is printed anyway: the only cost of a short keep is the warning.
    Note what the product's own default does — `raw_days: 90` is itself under the 180d floor, so a site
    that never mentioned retention gets the line too, naming 90 — and that a site at 180 with no derived
    age at all gets no line whatsoever."""
    plant(retention)
    code, out, err = dry_run(capsys)
    assert code == 0 and out.splitlines()[0].startswith("purge: site lab ")
    assert err.splitlines() == ([] if warn is None else [warn])
    assert "Traceback" not in err


@pytest.mark.parametrize("retention,flag,wanted", [
    (dict(RETENTION), "--trash", "trash=on(7d)"),                 # site off, operator says park them
    ({**RETENTION, "trash": True}, "--no-trash", "trash=off"),    # site on, operator says delete
], ids=["site-off-flag-on", "site-on-flag-off"])
def test_the_trash_flag_overrides_the_sites_own_setting_in_the_header(plant, capsys, retention, flag,
                                                                     wanted):
    """The header states the effective answer, because what it tells the operator is what an apply would
    do with the bytes, not what `site.yml` happens to say. A dry run deletes nothing either way, so this
    line is the only place the switch is visible before an apply — which is why it is pinned both
    directions, and why the site's own value does not survive the flag."""
    plant(retention)
    code, out, _ = dry_run(capsys, flag)
    assert code == 0
    line = out.splitlines()[0]
    assert wanted in line
    assert line.count("trash=") == 1                  # the site's own answer is not in it as well


# --- refusals, and the plan file that survives them ----------------------------------------------------

@pytest.mark.parametrize("argv,line", [
    (purge_args("--older-than", "3w"),
     "--older-than '3w' is not an age: a whole number and a d, like 90d"),
    (purge_args("--class", "bogus"), "unknown --class 'bogus'; choose from raw, derived, record"),
    (purge_args("--run", "not-an-id"),
     "--run 'not-an-id' is not a run id: 20261112_145000, or 20261112_145000-2 for a second run in "
     "the same second"),
    (["purge", "--site", "nosite"], "nosite"),
], ids=["older-than-weeks", "class-unknown", "run-not-an-id", "site-unknown"])
def test_a_wrongly_asked_purge_is_one_line_and_exit_two(plant, capsys, argv, line):
    """Every wrong ask is one line on stderr, exit 2, no traceback and nothing written: a bad age unit,
    a class no policy knows, a run folder name the engine would never write, and a site that is not
    there. The first three are refused before the site is even locked, so a mistyped flag cannot stall
    on a busy site either, and none of them leaves a plan file an apply could mistake."""
    _, site_dir = plant()
    assert cli.main(argv) == 2
    got = capsys.readouterr()
    assert line in got.err and "Traceback" not in got.err
    assert len(got.err.strip().splitlines()) == 1, got.err
    if argv[2] == "nosite":            # the load failure is load_site's own line, prefixed by the CLI
        assert got.err.startswith("scan: ") and ": no site folder '" in got.err
    else:
        assert got.err.strip() == line
    assert got.out == ""
    assert tree(site_dir) == PLANTED_TREE                 # nothing written, in any of the four shapes


def test_a_site_another_purge_holds_is_refused_and_no_plan_file_is_written(plant, capsys):
    """An exclusive lock is another purge, or a scan, in this site, and a dry run never waits: a plan
    built against a tree somebody is still writing would promise files that are still growing. One line
    naming who refused, exit 2, and the only new file in the site is the lock this call itself opened —
    no plan file, so an apply that runs after it cannot mistake a plan nobody printed under the lock."""
    _, site_dir = plant()
    held = acquire(site_dir, shared=False)
    try:
        code = cli.main(purge_args())
    finally:
        held.release()
    got = capsys.readouterr()
    assert code == 2
    assert got.err == f"site {SITE} is busy: another purge or a scan holds {site_dir / LOCK_FILE}\n"
    assert got.out == ""
    assert tree(site_dir) == PLANTED_TREE | {LOCK_FILE}
    assert dry_run(capsys)[0] == 0                        # the site is free, so asking again works


def test_two_dry_runs_print_the_same_plan_twice_and_leave_one_plan_file(plant, capsys):
    """The dry run prints no timestamp and its hash covers no age, so the same tree prints the same
    lines in the same order and promises the same hash twice, and the plan file is one file that is
    overwritten rather than one more file to choose between. That file is the promise `--apply`
    re-checks (Task 12), so two runs of the same question have to leave one answer."""
    _, site_dir = plant()
    code, out, err = dry_run(capsys)
    assert code == 0 and err.splitlines() == [FLOOR_30]
    first = json.loads((site_dir / purge.PLAN_FILE).read_text(encoding="utf-8"))
    assert dry_run(capsys)[1] == out                      # the same lines, in the same order
    second = json.loads((site_dir / purge.PLAN_FILE).read_text(encoding="utf-8"))
    assert second["plan_hash"] == first["plan_hash"]
    assert [e["site_rel"] for e in second["entries"]] == [e["site_rel"] for e in first["entries"]]
    assert second["filters"] == {"older_than_days": None, "class": None, "run": None}
    assert sorted(p.name for p in site_dir.rglob("*") if p.name.startswith(".purge-plan")) == [
        purge.PLAN_FILE]                                  # one plan file, and no `.tmp` of either
