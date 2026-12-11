"""`scanengine/purge.py` part 1: what a site folder holds, what class each file is, and how old a
run is (M7b Task 6).

Classification is pattern-first (D2): a file is **raw** if it matches a raw pattern or the raw name
list, **derived** or **record** only if it is on that explicit name list, and anything else is
**unclassified** — kept, and printed. The audit log and its rotations, the lock, the plan file and
the trash are **never** purged. `site_files` enumerates a site from disk; `run_dirs` enumerates its
run folders and works out each one's age from the run id and `run.json` alone — never `st_mtime`,
so a tree copied or restored with `cp -a` ages exactly as the original did.

Synthetic site `lab`, RFC 5737 addresses only, everything planted under `tmp_path`.
"""
import json
import os
import time
from datetime import datetime

import pytest

from helpers import plant_run
from scanengine import purge
from scanengine.run import RUN_ID_RE, RunState

SITE = "lab"
RUN = "20261113_133041"                        # matches scanengine.run.RUN_ID_RE
LOCAL = datetime.now().astimezone().tzinfo      # run_id_time reads an id as local time

# Every file the plan's §1 table names, as a run-relative path, with the class it gives it. The
# `.log` / `.xml` / `.tmp` bulk is raw by pattern, the output a tool handed us is raw by name, and
# a raw tool's whole working directory (`.nxc/`) is raw by its prefix.
RAW = ("discover.xml", "discover.log", "ports.xml", "ports.log", "naabu.json", "naabu.log",
       "naabu-extra.json", "naabu-extra-fragile.json", "ports-extra-fragile.failed.xml",
       "naabu-extra-nodeports.json", "naabu-extra-nodeports.log", "ports-k8s.xml", "ports-k8s.log",
       "versions.xml", "versions.log", "smb.log", "httpx.json", "httpx.log",
       "web-pass-a.log", "web-pass-b.log", "nuclei-pass-a.jsonl", "nuclei-pass-b.jsonl",
       "nuclei.jsonl", "nuclei-carried.jsonl", "run.json.tmp", "vulns.json.tmp",
       "arp.txt", "tool-pgids", "engine.pid", "engine.start", ".nxc/hosts.db", ".tool-config/nuclei/config.yaml", ".tool-config/uncover/provider-config.yaml",
       "tls/targets.txt", "tls/testssl-mass.log", "tls/192.0.2.1_443.log",
       "tls/192.0.2.1_443.json", "ssh/192.0.2.1_22.log", "wazuh_agents.txt",
       "wazuh_agents.json", "winreg/192.0.2.20.log", "winreg/192.0.2.20.json")
# Derived and record are explicit names and nothing else, so a new tool's JSON is never deleted by
# accident: inventory.json, findings.json and diff.json are derived, not records (D3), and
# vulns.stale.json is a set-aside vulns.json, so it takes that file's class.
DERIVED = ("hosts.json", "ports.json", "versions.json", "smb.json", "winreg.json",
           "patch-plan.json", "tls.json", "ssh.json",
           "wazuh.json", "web-services.json", "inventory.json", "findings.json", "diff.json",
           "vulns.json", "vulns.stale.json", "analyst.json", "analyst.md", "analyst.raw.txt",
           "analyst.status")
RECORD = ("run.json", "report.html", "report.pdf", "annex.html", "annex.pdf")     # NEXT 209(a): the technical annex is a record too
EXPECTED = dict([(n, "raw") for n in RAW] + [(n, "derived") for n in DERIVED]
                + [(n, "record") for n in RECORD])

# A stray file, a `web/` directory no stage writes yet, a hand-placed logo: kept, and printed.
UNCLASSIFIED = ("notes.txt", "web/raw.txt", "m3-host-129.png")
# The audit log and its rotations, the lock, the plan file, the trash: a purge never touches these.
NEVER = ("audit.jsonl", "audit-20261114T000000Z-1.jsonl", ".purge-plan.json", ".purge.lock",
         ".trash/2026-11-01/x.log")


def stamp(y, m, d, hh=0, mm=0):
    """An offset-aware ISO stamp at local wall time, the shape scanengine/run.py:67-68 writes."""
    return datetime(y, m, d, hh, mm, tzinfo=LOCAL).isoformat()


def at(y, m, d, hh=12):
    """A purge's `now`, at local midday: an hour either side of a DST shift changes no age here."""
    return datetime(y, m, d, hh, tzinfo=LOCAL)


def run_dirs_at(site_dir, now):
    """`run_dirs` with an explicit `now`. The brief's signature names only `site_dir`, so take
    whichever shape the implementation declares for the age's reference time."""
    try:
        return list(purge.run_dirs(site_dir, now=now))
    except TypeError:
        return list(purge.run_dirs(site_dir, now))


def ages(site_dir, now):
    """{run id: RunDir} as of `now`."""
    return {r.id: r for r in run_dirs_at(site_dir, now)}


def plant_at(site, rel, body="planted\n"):
    """One of the site's own files, beside the run folders (a `web/…` key makes the directory)."""
    path = site / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def engine_log_run_id(name):
    """The run id out of a site-level engine log's name, read here without purge: the rule under
    purge.ENGINE_LOG_RE, and what lets a purge age that log with the run it belongs to."""
    got = name.removeprefix(".").removesuffix(".engine.log")
    return got if RUN_ID_RE.fullmatch(got) else None


@pytest.fixture
def full_site(tmp_path):
    """One run folder planted with one file of every class §1 names; run.json comes from helper."""
    site = tmp_path / SITE
    plant_run(site, RUN, files={rel: "planted\n" for rel in EXPECTED if rel != "run.json"})
    return site


# --- 1: the table, file for file -----------------------------------------------------------------

@pytest.mark.parametrize("rel,want", sorted(EXPECTED.items()))
def test_every_file_the_table_names_classifies_as_the_table_says(full_site, rel, want):
    assert purge.classify(rel) == want
    found = dict(purge.site_files(full_site))
    site_rel = f"{RUN}/{rel}"          # a site_files key is site-relative, so the run id leads
    assert site_rel in found                                    # the enumeration found it, and …
    assert found[site_rel].resolve() == (full_site / RUN / rel).resolve()  # … at exactly that path


@pytest.mark.parametrize("rel,want", sorted(EXPECTED.items()))
def test_a_run_folder_relative_path_classifies_the_same_way(full_site, rel, want):
    """`20261113_133041/tls/192.0.2.1_443.log` is raw as `tls/192.0.2.1_443.log` is: the raw
    directory rule reads the path after the run id, not the whole site-relative path."""
    assert purge.classify(f"{RUN}/{rel}") == want


def test_site_files_enumerates_the_planted_folder_exactly(full_site):
    # a key is the path relative to the SITE dir, so a run folder's file is led by its run id
    assert sorted(rel for rel, _ in purge.site_files(full_site)) == sorted(f"{RUN}/{n}"
                                                                          for n in EXPECTED)


# --- 2: the engine log beside the run folders ----------------------------------------------------

def test_the_site_level_engine_log_is_raw_and_comes_back_as_a_site_level_entry(tmp_path):
    site = tmp_path / SITE
    plant_run(site, RUN, files={"ports.xml": "<nmaprun/>"})
    log = f".{RUN}.engine.log"                # app/manager.py:256 writes exactly this name
    plant_at(site, log, "engine output\n")
    plant_at(site, f"{log}.bak", "older engine output\n")
    found = dict(purge.site_files(site))
    assert log in found                                  # a site-level entry, not a run folder's
    assert found[log].resolve() == (site / log).resolve()
    assert purge.classify(log) == "raw"
    assert purge.ENGINE_LOG_RE.fullmatch(log)             # the pattern is the exact name …
    assert purge.ENGINE_LOG_RE.fullmatch(f"{log}.bak") is None   # … and not a prefix
    assert purge.classify(f"{log}.bak") == "unclassified"        # kept, and printed
    assert f"{log}.bak" in found
    assert engine_log_run_id(log) == RUN              # the run id is readable out of the name
    assert engine_log_run_id(f"{log}.bak") is None


# --- 3: strays are kept, never-names are never deletable -----------------------------------------

@pytest.mark.parametrize("rel", UNCLASSIFIED)
def test_a_file_nobody_has_heard_of_is_unclassified_and_so_is_kept(full_site, rel):
    assert purge.classify(rel) == "unclassified"


@pytest.mark.parametrize("rel", NEVER)
def test_the_audit_log_the_lock_the_plan_and_the_trash_are_never(rel):
    assert purge.classify(rel) == "never"


@pytest.fixture
def stray_site(tmp_path):
    """A site with one run, the strays beside it, and the never-files beside those."""
    site = tmp_path / SITE
    plant_run(site, RUN, files={"ports.xml": "<nmaprun/>"})
    for rel in UNCLASSIFIED + NEVER:
        plant_at(site, rel)
    return site


def test_site_files_keeps_the_strays_and_returns_no_never_file(stray_site):
    found = dict(purge.site_files(stray_site))
    assert f"{RUN}/ports.xml" in found                     # the run's own file is enumerated too
    assert "notes.txt" in found                            # a site-level stray is kept, and printed
    assert "m3-host-129.png" in found
    assert all(purge.classify(rel) != "never" for rel in found)   # the never rule is the skip rule
    for rel in NEVER:
        assert rel not in found                                 # none of them reaches the plan
    assert not [rel for rel in found if rel.startswith(".trash/")]


# --- 4: what counts as a run folder --------------------------------------------------------------

def test_run_dirs_skips_everything_that_is_not_a_run_folder(tmp_path):
    site = tmp_path / SITE
    planted = plant_run(site, RUN, files={"ports.xml": "<nmaprun/>"})
    (site / "notes").mkdir()                                     # a directory, but not a run id
    (site / ".trash").mkdir()                                    # never purged, never a run
    (site / ".purge.lock").write_text("")                        # a file, and sitelock's own name
    (site / "20261113_133041-not-an-id").mkdir()                 # RUN_ID_RE will not fullmatch it
    (site / "20251225_010203").mkdir()                           # a run folder, no run.json at all
    (site / "20250101_000000").symlink_to(planted, target_is_directory=True)   # a symlinked run
    got = ages(site, at(2026, 11, 14))
    assert sorted(got) == ["20251225_010203", RUN]
    assert got[RUN].dir.resolve() == planted.resolve()    # the folder itself, a real directory
    assert got[RUN].profile == "quick"
    assert got[RUN].state is not None and got[RUN].state.state == "done"
    assert got["20251225_010203"].state is None      # a purge must still see a run with no run.json


# --- 5: age, from the id and the stamps, never from the filesystem -------------------------------

def test_a_run_with_only_its_id_ages_by_that_id(tmp_path):
    site = tmp_path / SITE
    plant_run(site, "20260101_000000", files={"ports.xml": "<nmaprun/>"})
    got = ages(site, at(2026, 4, 1))                              # 1 Jan to 1 Apr 2026: 90 days
    assert got["20260101_000000"].age_days == 90
    assert got["20260101_000000"].age_basis == "run_id"


def test_a_later_finished_stamp_ages_the_run_younger(tmp_path):
    """The basis is the latest of the three sources, so every odd stamp errs towards keeping."""
    site = tmp_path / SITE
    plant_run(site, "20260101_000000", finished=stamp(2026, 1, 11))
    got = ages(site, at(2026, 1, 21))
    assert got["20260101_000000"].age_days == 10                  # 20 days by the id alone
    assert got["20260101_000000"].age_basis == "finished"


def test_a_started_stamp_that_is_not_a_date_falls_back_to_the_id(tmp_path):
    site = tmp_path / SITE
    plant_run(site, "20260101_000000", started="not-a-date")
    got = ages(site, at(2026, 4, 1))
    assert got["20260101_000000"].age_days == 90
    assert got["20260101_000000"].age_basis == "run_id"


def test_a_started_stamp_a_year_in_the_future_protects_the_run(tmp_path):
    """An import-harness run's `--started` is caller-supplied (scanengine/cli.py:359-361): a bogus
    one must protect the run rather than purge a week's data, and an age is never negative."""
    site = tmp_path / SITE
    plant_run(site, "20260101_000000", started=stamp(2027, 1, 1))
    got = ages(site, at(2026, 4, 1))
    assert got["20260101_000000"].age_days == 0
    assert got["20260101_000000"].age_basis == "started"


def test_run_id_time_reads_the_ids_own_15_characters():
    assert purge.run_id_time(RUN) == datetime(2026, 11, 13, 13, 30, 41)
    # a `-2` collision suffix ages exactly as the id it collided with does
    assert purge.run_id_time(f"{RUN}-2") == purge.run_id_time(RUN)


# --- 6: the cp -a case ---------------------------------------------------------------------------

def move_times(site, days):
    """Push every file the purge can see `days` into the past (or future): a copy, a restore, a
    tarball unpacked without its times — mtimes change and nothing else does."""
    then = time.time() + days * 86400
    for _, path in purge.site_files(site):
        os.utime(path, ns=(int(then * 1e9), int(then * 1e9)))


def snapshot(site, now):
    return ({r.id: (r.age_days, r.age_basis) for r in run_dirs_at(site, now)},
            sorted((rel, purge.classify(rel)) for rel, _ in purge.site_files(site)))


def test_mtime_is_never_an_age_basis(tmp_path):
    site = tmp_path / SITE
    plant_run(site, RUN, files={"ports.xml": "<nmaprun/>", "tls/targets.txt": "192.0.2.5\n",
                                "run.json.tmp": "{}", "report.html": "<html/>"})
    now = at(2026, 11, 14)
    before = snapshot(site, now)
    move_times(site, -730)                       # mtimes two years back, as a restore leaves them
    assert snapshot(site, now) == before              # no age moved, and no class moved either
    move_times(site, +365)                                       # and again, a year forward
    assert snapshot(site, now) == before


# --- 7: the planted helper -----------------------------------------------------------------------

def test_a_planted_folder_round_trips_through_runstate(tmp_path):
    site = tmp_path / SITE
    run_dir = plant_run(site, RUN, files={"ports.xml": "<nmaprun/>"},
                        state="partial", profile="full", engagement="2026-11-lab")
    got = RunState.load(run_dir)
    assert got.id == RUN
    assert got.state == "partial"
    assert got.profile == "full"
    assert got.engagement == "2026-11-lab"
    assert got.site == SITE                                      # the folder's own site name
    assert (run_dir / "run.json").exists()                       # saved, not left as run.json.tmp
    assert (run_dir / "ports.xml").read_text() == "<nmaprun/>"


def test_planting_writes_a_bytes_body_and_an_extra_run_json_key(tmp_path):
    site = tmp_path / SITE
    run_dir = plant_run(site, RUN, files={"tls/192.0.2.1_443.json": b'{"now": null}'},
                        extra={"ranges": ["192.0.2.0/28"]})
    assert (run_dir / "tls/192.0.2.1_443.json").read_bytes() == b'{"now": null}'
    raw = json.loads((run_dir / "run.json").read_text())
    assert raw["ranges"] == ["192.0.2.0/28"]           # a key the test chose, and RunState did not
    assert RunState.load(run_dir).profile == "quick"            # and the state it wrote still loads


# -- NEXT 105 MINOR-1: a raw tool folder with only empty subfolders is swept bottom-up, so no husk is left ------

def test_sweep_removes_a_raw_folder_of_empty_subfolders_and_the_run_folder_with_it(tmp_path, capsys):
    from scanengine import purge_delete
    site = tmp_path / "site"
    run = site / "20261125_100000"
    for sub in (".tool-config/nuclei", ".tool-config/httpx", ".tool-config/uncover", ".nxc/certs"):
        (run / sub).mkdir(parents=True)
    purge_delete._sweep(site, run.name)
    assert not run.exists() and "husk" not in capsys.readouterr().out


def test_sweep_keeps_a_subfolder_that_still_holds_a_file_and_says_husk(tmp_path, capsys):
    from scanengine import purge_delete
    site = tmp_path / "site"
    run = site / "20261125_100000"
    (run / ".tool-config" / "nuclei").mkdir(parents=True)
    (run / ".tool-config" / "httpx").mkdir()
    (run / ".tool-config" / "nuclei" / "kept.txt").write_text("x")
    purge_delete._sweep(site, run.name)
    assert (run / ".tool-config" / "nuclei" / "kept.txt").is_file() and not (run / ".tool-config" / "httpx").exists()
    assert "husk" in capsys.readouterr().out


# -- the sweep never follows a link out of the run folder (delete code: pinned against followlinks=True) -----------

def _linked_run(tmp_path):
    """A run folder whose raw dirs hold links to folders OUTSIDE it: an empty one, one with a file, one with an empty
    folder two levels down; one link at the top of a raw dir, one nested in a raw dir, and one raw dir that is itself a link."""
    out = tmp_path / "outside"
    (out / "empty").mkdir(parents=True)
    (out / "full").mkdir()
    (out / "full" / "keep.txt").write_text("x")
    (out / "deep" / "deeper" / "empty").mkdir(parents=True)
    (out / "tls_target" / "sub" / "empty").mkdir(parents=True)
    site = tmp_path / "site"
    run = site / "20261125_100000"
    for d in (".nxc", "ssh", ".tool-config/x"):
        (run / d).mkdir(parents=True)
    (run / ".nxc" / "link_empty").symlink_to(out / "empty", target_is_directory=True)
    (run / "ssh" / "link_full").symlink_to(out / "full", target_is_directory=True)
    (run / ".tool-config" / "x" / "link_deep").symlink_to(out / "deep", target_is_directory=True)
    (run / "tls").symlink_to(out / "tls_target", target_is_directory=True)        # the raw dir itself is a link
    return site, run, out


def test_sweep_never_follows_a_link_out_of_the_run_folder(tmp_path, capsys):
    from scanengine import purge_delete
    site, run, out = _linked_run(tmp_path)
    before = sorted(str(p.relative_to(out)) for p in out.rglob("*"))
    purge_delete._sweep(site, run.name)
    assert sorted(str(p.relative_to(out)) for p in out.rglob("*")) == before           # not one outside folder touched
    assert (out / "deep" / "deeper" / "empty").is_dir() and (out / "empty").is_dir()
    assert (out / "full" / "keep.txt").is_file() and (out / "tls_target" / "sub" / "empty").is_dir()
    assert run.is_dir()                                                                # the links keep it a husk
    assert (run / ".nxc" / "link_empty").is_symlink() and (run / "tls").is_symlink()
    assert "husk" in capsys.readouterr().out
