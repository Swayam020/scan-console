"""A site that purges nothing, and the trash that never expires: the two `null`s of `retention:`.

Two policies a site can write that nothing else here exercises:

* `retention: {trash_days: null}` — "keep the trash forever". The knob is a `never` key like the three
  class ages (`scanengine/site.py:163-167`), so an apply must read it as "expire nothing" and not as a
  number: `expire_trash` compares a dated folder's own day against the cap, and `None` is no cap.
  `apply` drains the trash on every run, so an apply of such a site that read its cap as a number died
  on a TypeError — a traceback, not a refusal — on every purge, from the first one.
* `retention: {raw_days: null, derived_days: null, record_days: null}` — the policy written into our
  own sites: a class with no age is never a candidate, so a plan of a site this old has no entries at
  all and an apply deletes nothing. Six runs of 400 days are planted so that is a fact about the
  policy and not about the tree being young.

The dry run's header is pinned here too, because `trash=on(Noned)` is what an unfixed header said and
the line is what an operator reads before agreeing to a plan.

The planted site is the synthetic `lab` under `tmp_path`, its site folder and its run-data root both
under it through `SCAN_SITES_DIR` / `SCAN_RUNS_DIR`. The command reads `datetime.now()` itself, once per call
(`scanengine/cli.py` cmd_purge), and the apply names its trash folder by that instant's local day
(`purge_delete.apply`). TEST NEXT 176 (the midnight flake): the trash-forever tests freeze that clock (`clock`,
`scanengine.cli.datetime` patched, test only) and take DAY from the same instant the apply read, at, just past and
across a faked midnight; a module-level DAY taken at import named the wrong folder when a run crossed midnight.
RFC 5737 addresses only, no network, no real tools, nothing deleted outside `tmp_path`.
"""
import json
from datetime import datetime, timedelta

import pytest

from helpers import plant_run
from scanengine import cli, purge, purge_delete
from scanengine.site import DEFAULT_RETENTION, Retention, load_site
from scanengine.sitelock import LOCK_FILE
from test_site import make_site, site_config

SITE = "lab"
OPERATOR = "soc-analyst"
AUDIT = "audit.jsonl"
SEED = '{"action":"guard"}\n'
NO_FILTER = {"older_than_days": None, "class": None, "run": None}
RAW = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.5_443.log": "tls 192.0.2.5:443\n"}
DERIVED = {"inventory.json": "[]\n"}
STRAY = {"notes.txt": "an operator note no class covers\n"}
PLANTED = {**RAW, **DERIVED, **STRAY}
# TEST NEXT 176: the instants the frozen clock is set to, local and naive as datetime.now() returns them; a June day,
# so no zone's daylight-saving change falls on it
EVE = datetime(2026, 6, 15, 23, 59, 59, 999999)          # the last instant of 15 June
MIDNIGHT = datetime(2026, 6, 16, 0, 0, 0)                 # the first of 16 June
JUST_AFTER = datetime(2026, 6, 16, 0, 0, 0, 1)


def day_of(at) -> str:
    """The trash folder an apply at `at` makes: its local day, in purge_delete.TRASH_DATE."""
    return at.astimezone().strftime(purge_delete.TRASH_DATE)


def ago(days, minutes=0, at=None):
    """A run id `days` and `minutes` before `at` (default: this instant on the real clock, which the
    command reads unless `clock` froze it; tests/test_cli_purge_apply.py:39 does the same)."""
    return ((at or datetime.now()).astimezone()
            - timedelta(days=days, minutes=minutes)).strftime("%Y%m%d_%H%M%S")


class Clock:
    """What `scanengine.cli.datetime.now()` returns while the `clock` fixture is in force: `at`, set
    before each command."""

    def __init__(self, at):
        self.at = at


@pytest.fixture
def clock(request, monkeypatch):
    """Freeze the clock the command reads (cmd_purge's `datetime.now()`), test only: a datetime whose
    now() is `clock.at` (with a tz: that instant in it); every other datetime use is the real class's.
    It starts at the test's `at` parameter when it has one (so the fixture's run ages are off it), else EVE."""
    callspec = getattr(request.node, "callspec", None)
    c = Clock(callspec.params.get("at", EVE) if callspec else EVE)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return c.at if tz is None else c.at.astimezone(tz)

    monkeypatch.setattr(cli, "datetime", Frozen)
    return c


def make_lab(tmp_path, monkeypatch, **retention):
    """The loaded `lab`, both of its roots under `tmp_path`, with this site's `retention:` block."""
    root = tmp_path / "sites"
    make_site(root, SITE, config=site_config(SITE, retention=dict(retention)))
    monkeypatch.setenv("SCAN_SITES_DIR", str(root))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    return load_site(SITE, root=root)


def runs_at(tmp_path):
    """This site's run-data folder, made rather than assumed (`runs/<site>` in production)."""
    d = tmp_path / "runs" / SITE
    d.mkdir(parents=True, exist_ok=True)
    return d


def tree(site_dir) -> dict:
    """Every path under the site's run-data folder and its size, the purge's own three artefacts
    excepted — the log it appends to, the lock it takes and the plan file an apply spends: all three
    are what a purge does, and none of them is run data it must leave alone."""
    skip = {AUDIT, LOCK_FILE, purge.PLAN_FILE}
    return {p.relative_to(site_dir).as_posix(): ("dir" if p.is_dir() else p.stat().st_size)
            for p in sorted(site_dir.rglob("*")) if p.name not in skip}


def audit(site_dir) -> list[dict]:
    """The site's audit log, oldest line first."""
    return [json.loads(line) for line in (site_dir / AUDIT).read_text().splitlines()]


# --- trash_days: null — the trash keeps its bytes, and an apply survives ---------------------------

@pytest.fixture
def trash_forever(tmp_path, monkeypatch, clock):
    """A site that purges raw at 30 days, parks it in the trash, and never expires that trash; two
    runs of one profile, one 200 days old, one the quota holds; their ages off the frozen clock."""
    site = make_lab(tmp_path, monkeypatch, raw_days=30, derived_days=365, keep_last=1,
                    trash=True, trash_days=None)
    d = runs_at(tmp_path)
    old = ago(200, at=clock.at)         # once: two calls a clock-second apart name two different runs (NEXT 111)
    for run_id in (old, ago(1, at=clock.at)):
        plant_run(d, run_id, profile="quick", files=dict(PLANTED))
    (d / AUDIT).write_text(SEED, encoding="utf-8")
    return site, d, old


def test_trash_days_null_loads_as_never_and_leaves_the_other_knobs_alone(tmp_path, monkeypatch):
    """A written null on this knob means "never", not the product's 7 days, and it says nothing about
    whether a purge parks files at all."""
    got = make_lab(tmp_path, monkeypatch, trash_days=None).retention
    assert got.trash_days is None
    assert isinstance(got, Retention)
    assert got.trash is DEFAULT_RETENTION.trash                    # parking, just never draining
    assert got.trash_days != DEFAULT_RETENTION.trash_days          # 7 days is not forever
    for knob in ("raw_days", "derived_days", "record_days", "keep_last", "audit_max_bytes"):
        assert getattr(got, knob) == getattr(DEFAULT_RETENTION, knob)


@pytest.mark.parametrize("at", [EVE, MIDNIGHT, JUST_AFTER], ids=["eve", "midnight", "just-after"])
def test_a_purge_of_a_site_whose_trash_never_expires_runs_twice_and_parks_everything(
        at, clock, trash_forever, capsys):
    """`scan purge --site lab` twice, each time dry then `--apply`: both applies exit 0 (an unfixed
    `expire_trash` raised a TypeError comparing a folder's day against None, and a TypeError is no CLI
    refusal), the second dry run because the first apply took the whole plan, and the bytes the first
    apply parked are still in `.trash` — nothing here had a cap to expire against. TEST NEXT 176: on
    the frozen clock, at the last instant of a day, at midnight and just past it; DAY is the day of the
    instant the apply read."""
    _site, site_dir, old = trash_forever
    assert clock.at == at                                          # the runs were planted off this instant too
    DAY = day_of(at)
    assert cli.main(["purge", "--site", SITE]) == 0
    said = capsys.readouterr().out
    assert "trash=on(never expires)" in said, said                 # the header, not `trash=on(Noned)`
    assert "Noned" not in said
    assert cli.main(["purge", "--site", SITE, "--apply", "--operator", OPERATOR]) == 0
    parked = {p for p in tree(site_dir) if p.startswith(f"{purge.TRASH}/{DAY}/{old}/")}
    assert parked == {f"{purge.TRASH}/{DAY}/{old}/ports.xml",
                      f"{purge.TRASH}/{DAY}/{old}/192.0.2.5_443.log"}
    assert [l for l in audit(site_dir) if l["action"] == "purge"]           # audited, as parked
    assert not [l for l in audit(site_dir) if l["action"] == "trash_expire"]   # nothing expired
    capsys.readouterr()
    assert cli.main(["purge", "--site", SITE]) == 0                # the second pass, dry then apply
    assert "totals: 0 files" in capsys.readouterr().out            # the raw is already parked
    assert cli.main(["purge", "--site", SITE, "--apply", "--operator", OPERATOR]) == 0
    err = capsys.readouterr().err
    assert "Traceback" not in err, err
    for rel in parked:                                             # and every parked byte is there
        assert (site_dir / rel).is_file()


def test_the_header_of_a_purge_that_deletes_prints_no_trash_cap(tmp_path, monkeypatch, capsys):
    """`trash: false` says the bytes end here, so the trash's age is nobody's business: no token at
    all, `never` or otherwise."""
    make_lab(tmp_path, monkeypatch, raw_days=30, trash=False, trash_days=None)
    runs_at(tmp_path)
    assert cli.main(["purge", "--site", SITE]) == 0
    said = capsys.readouterr().out
    assert "trash=off" in said and "never expires" not in said, said


def test_the_header_of_a_site_with_a_real_trash_cap_still_prints_it(tmp_path, monkeypatch, capsys):
    """The other half of the same line: an int keeps today's reading, `trash=on(7d)`, so a reader can
    still tell a 14-day trash from a 7-day one before agreeing to the plan."""
    make_lab(tmp_path, monkeypatch, raw_days=30, trash=True, trash_days=14)
    runs_at(tmp_path)
    assert cli.main(["purge", "--site", SITE]) == 0
    assert "trash=on(14d)" in capsys.readouterr().out


# --- every class null: a site that purges nothing, at 400 days -------------------------------------

@pytest.fixture
def never_anything(tmp_path, monkeypatch):
    """Six runs of one profile, 400 days old, of a site whose three classes are all `null`: nothing in
    this tree is a candidate whatever its age, and the newest run (`ids[0]`, the fewest minutes ago) is
    the only one keep_last sees."""
    site = make_lab(tmp_path, monkeypatch, raw_days=None, derived_days=None, record_days=None,
                    keep_last=1)
    d = runs_at(tmp_path)
    ids = [ago(400, minutes=n) for n in range(6)]
    for run_id in ids:
        plant_run(d, run_id, profile="quick", files=dict(PLANTED))
    (d / AUDIT).write_text(SEED, encoding="utf-8")
    return site, d, ids


def test_a_site_whose_every_class_is_null_plans_no_entries_at_all(never_anything):
    """`build_plan` over 400-day-old raw with `raw_days: null`: no entries, and one kept line per file
    of a class this site never purges (`purge.py:555-557`), so the dry run still says why."""
    site, site_dir, ids = never_anything
    plan = purge.build_plan(site, site_dir, policy=site.retention, filters=NO_FILTER,
                            now=datetime.now().astimezone())
    assert plan.entries == []
    # every class refused by name, the held run named once for itself rather than file by file
    assert {k.cls for k in plan.kept if k.cls != purge.RUN_CLASS} == {"raw", "derived", "record"}
    assert [k.site_rel for k in plan.kept if k.cls == purge.RUN_CLASS] == [ids[0]]   # the newest, whole
    kept = {k.site_rel for k in plan.kept}
    for run_id in ids[1:]:                                # every raw and derived file, refused
        assert f"{run_id}/ports.xml" in kept and f"{run_id}/inventory.json" in kept
    assert f"{ids[0]}/ports.xml" not in kept              # the held run is one line, not one per file
    assert plan.unclassified == sorted(f"{r}/notes.txt" for r in ids)  # the strays, oldest first


def test_a_dry_run_of_a_site_that_purges_nothing_says_so_and_an_apply_deletes_nothing(
        never_anything, capsys):
    """The same site through the command: `totals: 0 files`, an apply that exits 0, and every planted
    byte still where it was — a site that wrote null three times does not lose its 400-day raw."""
    _site, site_dir, ids = never_anything
    assert cli.main(["purge", "--site", SITE]) == 0
    said = capsys.readouterr().out
    assert "totals: 0 files" in said, said
    assert "raw=keep" in said and "derived=keep" in said and "record=keep" in said, said
    before = tree(site_dir)
    assert len([p for p in before if p.endswith("ports.xml")]) == len(ids)   # 6 runs of raw, on disk
    assert cli.main(["purge", "--site", SITE, "--apply", "--operator", OPERATOR]) == 0
    assert tree(site_dir) == before                                   # nothing moved, nothing went
    assert not (site_dir / purge.PLAN_FILE).exists()                   # the apply spent the plan
    assert [l for l in audit(site_dir) if l["action"] == "purge"] == []
    summaries = [l for l in audit(site_dir) if l["action"] == "purge_summary"]
    assert [s["files"] for s in summaries] == [0]                      # and the log says nothing went


def test_next176_an_apply_past_midnight_parks_under_its_own_day_not_the_dry_runs(clock, trash_forever, capsys):
    """TEST NEXT 176: the dry run at the last instant of 15 June, the apply just past midnight. The apply names the trash
    folder by the instant it read itself (16 June); nothing is parked under the dry run's day, and the plan, whose hash
    holds no `now`, is still the apply's to spend. The second pass, on 16 June, finds nothing left to park."""
    _site, site_dir, old = trash_forever
    clock.at = EVE
    assert cli.main(["purge", "--site", SITE]) == 0
    clock.at = JUST_AFTER
    assert cli.main(["purge", "--site", SITE, "--apply", "--operator", OPERATOR]) == 0
    assert day_of(EVE) != day_of(JUST_AFTER)
    files = tree(site_dir)
    trash = {p for p, size in files.items() if p.startswith(f"{purge.TRASH}/") and size != "dir"}
    assert trash == {f"{purge.TRASH}/{day_of(JUST_AFTER)}/{old}/ports.xml",
                     f"{purge.TRASH}/{day_of(JUST_AFTER)}/{old}/192.0.2.5_443.log"}
    assert not (site_dir / purge.TRASH / day_of(EVE)).exists()
    capsys.readouterr()
    assert cli.main(["purge", "--site", SITE]) == 0
    assert "totals: 0 files" in capsys.readouterr().out
