import dataclasses
import json
import os
import stat
from datetime import datetime
from types import SimpleNamespace

import pytest

from scanengine.run import (RUN_SCHEMA, RunState, StageState, local_ips, new_run_dir, parse_route_src,
                            private_mkdir, scanner_ip_for)


def test_save_load_round_trip(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83",
                     privileged=False, stages={"discover": StageState(state="done", counts={"live": 3})})
    state.save(tmp_path)
    loaded = RunState.load(tmp_path)
    assert loaded == state and not (tmp_path / "run.json.tmp").exists()


def test_load_gives_the_new_fields_defaults_so_m1_run_json_still_loads(tmp_path):
    (tmp_path / "run.json").write_text(json.dumps({
        "id": "20261112_145000", "range": "192.0.2.0/24", "profile": "quick",
        "started": "2026-11-12T14:50:00+05:30", "scanner_ip": "192.0.2.83",
        "privileged": False, "stages": {"discover": {"state": "done", "reason": None, "started": None,
                                                     "finished": None, "progress": None,
                                                     "counts": {"live": 3}}},
        "state": "running", "finished": None}))
    loaded = RunState.load(tmp_path)
    assert loaded.site == "" and loaded.engagement is None and loaded.scope_sha256 is None
    assert loaded.tools == {}                    # an old run recorded no tool versions: not "0"
    assert loaded.stages["discover"].counts == {"live": 3}


def test_load_ignores_an_unknown_top_level_key(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={}, site="example", engagement="2026-11-office-lan",
                     scope_sha256="3f1c")
    state.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw["future_field"] = {"a": 1}          # written by a newer version of the tool
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path) == state


def test_new_fields_round_trip(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="standard",
                     started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83", privileged=True,
                     stages={"discover": StageState(state="queued")},
                     site="example", engagement="2026-11-office-lan", scope_sha256="3f1c")
    state.save(tmp_path)
    assert RunState.load(tmp_path) == state


def test_the_new_fields_are_the_last_fields_of_the_dataclass():
    # each new field is APPENDED, so a run.json written by an older version still loads:
    # `pre_run_gaps` (the doctor's gate), then the two `targets*` fields scanengine.resolve records
    # and `ports_extra` (the site's optional `ports:` block), then D-23, the resolved intensity and
    # Z0.2's auto-fragile set (schema 1.2), then D-24a's free-run `authorisation` (1.3), then GIVEUP-1's `scan_link` (1.4), then NEXT 236's `free_run_hours` (1.5), then HYPERVISOR-CHECK-30N's `hypervisor` and NEXT 168 R4's `hypervisor_signatures` (1.6), then NEXT 343 T7a-1's `fragile_tiers` (the guard's tier plan record), then NEXT 495's `listen` (1.8, the passive listener's short summary), then NEXT 343 T8's `fragile`, `fragile_settings` (1.9), then NEXT 624c2's `self_fix` (1.10, the classifier's record),
    # the most recent
    assert [f.name for f in dataclasses.fields(RunState)][-26:] == [
        "site", "engagement", "scope_sha256", "tools", "full_web", "ranges",
        "engagement_checksum", "pre_run_gaps", "targets", "targets_refused", "ports_extra", "engine_commit",
        "profile_definition", "profile_sha256", "intensity", "auto_fragile", "authorisation", "scan_link", "free_run_hours",
        "hypervisor", "hypervisor_signatures", "fragile_tiers", "listen", "fragile", "fragile_settings", "self_fix"]


def test_the_profile_record_round_trips_and_an_older_run_json_reads_none(tmp_path):
    """D-23: a run.json written before profile_definition / profile_sha256 existed still loads, with None."""
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={}, site="example",
                     profile_definition={"stages": ["discover", "ports"], "top_ports": 100},
                     profile_sha256="e" * 64)
    state.save(tmp_path)
    back = RunState.load(tmp_path)
    assert back.profile_definition == {"stages": ["discover", "ports"], "top_ports": 100}
    assert back.profile_sha256 == "e" * 64
    raw = json.loads((tmp_path / "run.json").read_text())
    del raw["profile_definition"], raw["profile_sha256"]
    (tmp_path / "run.json").write_text(json.dumps(raw))
    older = RunState.load(tmp_path)
    assert older.profile_definition is None and older.profile_sha256 is None


def test_the_engine_commit_round_trips_and_an_older_run_json_reads_none(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={}, site="example", engine_commit="b" * 40)
    state.save(tmp_path)
    assert RunState.load(tmp_path).engine_commit == "b" * 40
    raw = json.loads((tmp_path / "run.json").read_text())
    raw.pop("engine_commit")                       # a run.json written before engines recorded themselves
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).engine_commit is None


def test_the_approval_checksum_round_trips(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={}, site="example", engagement="2026-11-office-lan",
                     engagement_checksum="a" * 64)
    state.save(tmp_path)
    assert RunState.load(tmp_path).engagement_checksum == "a" * 64
    raw = json.loads((tmp_path / "run.json").read_text())
    raw.pop("engagement_checksum")                 # a run.json written before engagements were hashed
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).engagement_checksum is None


def test_an_old_run_json_without_ranges_loads_as_none(tmp_path):
    RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
             started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
             stages={}).save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw.pop("ranges")
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).ranges is None


def test_an_old_run_json_without_full_web_loads_as_off(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={})
    state.save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw.pop("full_web")
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).full_web is False


def test_pre_run_gaps_round_trip(tmp_path):
    """M7 Task 9: the gaps a run did not block on are run.json's own, so the run page and the report's
    method section can say what this host could not do. Two strings, in the order the run recorded
    them, and nothing else about the state moved."""
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                     stages={}, site="example",
                     pre_run_gaps=["no environment descriptor: run scan doctor --detect",
                                   "started despite: not found on PATH (~/.local/bin first)"])
    state.save(tmp_path)
    assert RunState.load(tmp_path) == state
    assert RunState.load(tmp_path).pre_run_gaps == state.pre_run_gaps


def test_an_old_run_json_without_pre_run_gaps_loads_as_no_gaps(tmp_path):
    """A run.json written before the key existed (every run of every earlier milestone) loads
    unchanged, with no gaps: `load` defaults an absent key and drops one it does not know, so the
    readers added in Task 10 never have to say "this run recorded nothing" and "no gaps" apart."""
    RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
             started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
             stages={}).save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw.pop("pre_run_gaps")
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).pre_run_gaps == []
    # and a run that saw no gap writes the empty list, so the key is always there for a reader
    RunState(id="20261112_145001", range="192.0.2.0/24", profile="quick",
             started="2026-11-12T14:51:00+05:30", scanner_ip=None, privileged=False,
             stages={}).save(tmp_path)
    assert json.loads((tmp_path / "run.json").read_text())["pre_run_gaps"] == []


def test_tools_round_trip_and_default_to_empty(tmp_path):
    state = RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83", privileged=True,
                     stages={}, tools={"nmap": {"path": "/usr/bin/nmap", "version": "7.95",
                                                "privileged": True}})
    state.save(tmp_path)
    assert RunState.load(tmp_path) == state
    assert json.loads((tmp_path / "run.json").read_text())["tools"] == {
        "nmap": {"path": "/usr/bin/nmap", "version": "7.95", "privileged": True}}
    plain = RunState(id="20261112_145001", range="192.0.2.0/24", profile="quick",
                     started="2026-11-12T14:51:00+05:30", scanner_ip=None, privileged=False,
                     stages={})
    plain.save(tmp_path)
    assert json.loads((tmp_path / "run.json").read_text())["tools"] == {}


def test_new_run_dir_adds_suffix_on_clash(tmp_path):
    now = datetime(2026, 11, 12, 14, 50, 0)
    assert new_run_dir(tmp_path, now).name == "20261112_145000"
    assert new_run_dir(tmp_path, now).name == "20261112_145000-2"


# --- run and site folders are the client's data: owner-only (SAFE3, architect review 20 Nov) ---

@pytest.fixture
def open_umask():
    """umask 000 for one test, so a folder that comes out 0700 is the engine's doing, not the
    machine's default umask quietly taking the group and other bits off."""
    old = os.umask(0)
    try:
        yield
    finally:
        os.umask(old)


def mode_of(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_new_run_dir_is_owner_only(tmp_path, open_umask):
    run_dir = new_run_dir(tmp_path, datetime(2026, 11, 12, 14, 50, 0))
    assert mode_of(run_dir) == 0o700
    assert mode_of(new_run_dir(tmp_path, datetime(2026, 11, 12, 14, 50, 0))) == 0o700   # "-2" too


def test_new_run_dir_makes_a_missing_site_folder_owner_only_and_leaves_an_existing_one(
        tmp_path, open_umask):
    tmp_path.chmod(0o755)                            # the runs root: not the engine's to change
    site_runs = tmp_path / "lab"
    new_run_dir(site_runs, datetime(2026, 11, 12, 14, 50, 0))
    assert mode_of(site_runs) == 0o700               # the engine made it: owner-only
    assert mode_of(tmp_path) == 0o755                # it existed: untouched
    other = tmp_path / "other"
    other.mkdir(mode=0o750)                          # a site folder someone else made, as made
    new_run_dir(other, datetime(2026, 11, 12, 14, 50, 0))
    assert mode_of(other) == 0o750


def test_private_mkdir_refuses_an_existing_leaf_unless_exist_ok(tmp_path, open_umask):
    leaf = tmp_path / "a" / "b"
    private_mkdir(leaf)
    assert mode_of(tmp_path / "a") == 0o700 and mode_of(leaf) == 0o700    # each one it made
    with pytest.raises(FileExistsError):
        private_mkdir(leaf)
    leaf.chmod(0o755)
    private_mkdir(leaf, exist_ok=True)               # there already: left exactly as it was
    assert mode_of(leaf) == 0o755


def test_the_site_lock_makes_a_missing_site_folder_owner_only(tmp_path, open_umask):
    from scanengine import sitelock
    with sitelock.acquire(tmp_path / "lab", shared=True):
        pass
    assert mode_of(tmp_path / "lab") == 0o700
    existing = tmp_path / "old"
    existing.mkdir(mode=0o755)
    with sitelock.acquire(existing, shared=True):
        pass
    assert mode_of(existing) == 0o755                # not created here: not chmodded here


def test_the_audit_log_makes_a_missing_site_folder_owner_only(tmp_path, open_umask):
    from scanengine import auditlog
    auditlog.append(tmp_path / "lab" / auditlog.AUDIT, {"result": "NOTED"})
    assert mode_of(tmp_path / "lab") == 0o700


def test_parse_route_src():
    assert parse_route_src("192.0.2.1 dev wlo1 src 192.0.2.83 uid 1000\n    cache") == "192.0.2.83"
    assert parse_route_src("RTNETLINK answers: Network is unreachable") is None


def test_scanner_ip_for_uses_ip_route():
    fake = lambda cmd, **kw: SimpleNamespace(stdout="192.0.2.5 dev eth0 src 192.0.2.83 uid 1000")  # noqa: E731
    assert scanner_ip_for("192.0.2.5", run=fake) == "192.0.2.83"


def test_local_ips_parses_ip_addr_and_leaves_out_loopback():
    out = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
           "3: wlo1    inet 192.0.2.83/24 brd 192.0.2.255 scope global wlo1\n")
    fake = lambda cmd, **kw: SimpleNamespace(returncode=0, stdout=out)  # noqa: E731
    assert local_ips(run=fake) == {"192.0.2.83"}     # loopback is governed by scope.allow alone


def test_private_mkdir_refuses_a_leaf_that_is_not_a_folder_even_with_exist_ok(tmp_path, open_umask):
    """c7 review, 20 Nov: as Path.mkdir(exist_ok=True) does. A dangling symlink is the case that
    reached the race branch every time (exists() follows the link and says no)."""
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "nowhere")
    with pytest.raises(FileExistsError):
        private_mkdir(link, exist_ok=True)


# --- SCH1-min: run.json carries a schema_version ------------------------------------------------
# A file with no schema_version is v1 and loads exactly as before; a newer minor (keys this engine
# does not know yet) loads; a newer MAJOR is refused with one line naming the file, its version
# and the one this engine reads, never misread.

def _state(**over) -> RunState:
    return RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                    started="2026-11-12T14:50:00+05:30", scanner_ip=None, privileged=False,
                    stages={"discover": StageState(state="done")}, **over)


def _write_version(run_dir, version, **extra):
    raw = json.loads((run_dir / "run.json").read_text())
    raw["schema_version"] = version
    raw.update(extra)
    (run_dir / "run.json").write_text(json.dumps(raw))


def test_save_writes_the_schema_version_this_engine_reads(tmp_path):
    from scanengine.run import RUN_SCHEMA
    _state().save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    assert raw["schema_version"] == RUN_SCHEMA == "1.10"
    assert list(raw)[0] == "schema_version"               # first, so a reader sees it before anything
    assert RunState.load(tmp_path) == _state()


def test_a_run_json_without_schema_version_is_v1_and_loads_as_today(tmp_path):
    _state(site="example").save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    del raw["schema_version"]                             # every run.json written before SCH1
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path) == _state(site="example")


def test_a_newer_minor_loads_and_its_new_keys_are_ignored(tmp_path):
    _state().save(tmp_path)
    _write_version(tmp_path, "1.10", future_field={"a": 1})
    assert RunState.load(tmp_path) == _state()


def test_a_newer_major_is_refused_naming_the_file_and_both_versions(tmp_path):
    import pytest
    from scanengine.run import SchemaError
    _state().save(tmp_path)
    _write_version(tmp_path, "2.0", stages=["a v2 shape this engine cannot read"])
    with pytest.raises(SchemaError) as exc:
        RunState.load(tmp_path)
    msg = str(exc.value)
    assert str(tmp_path / "run.json") in msg and "2.0" in msg and RUN_SCHEMA in msg, msg
    assert "\n" not in msg
    assert issubclass(SchemaError, ValueError)            # every caller's `except ValueError` holds


def test_a_malformed_schema_version_is_refused_not_guessed(tmp_path):
    import pytest
    from scanengine.run import SchemaError
    _state().save(tmp_path)
    for bad in ("two", "1", "1.0.0", "", 2, 1.5, None, True, " 1.0"):
        _write_version(tmp_path, bad)
        with pytest.raises(SchemaError, match="schema_version") as exc:
            RunState.load(tmp_path)
        assert str(tmp_path / "run.json") in str(exc.value)


def test_an_older_or_equal_version_loads(tmp_path):
    _state().save(tmp_path)
    for ok in ("1.0", "0.9"):
        _write_version(tmp_path, ok)
        assert RunState.load(tmp_path) == _state()


def test_a_run_json_that_is_not_an_object_is_still_a_load_error(tmp_path):
    import pytest
    (tmp_path / "run.json").write_text("[]")
    with pytest.raises((TypeError, ValueError, KeyError)):    # what every caller already catches
        RunState.load(tmp_path)


def test_a_1_0_file_still_loads_with_intensity_none(tmp_path):
    _state().save(tmp_path)
    raw = json.loads((tmp_path / "run.json").read_text())
    raw["schema_version"] = "1.0"
    del raw["intensity"]                                  # a run.json written before schema 1.1
    (tmp_path / "run.json").write_text(json.dumps(raw))
    assert RunState.load(tmp_path).intensity is None
    assert RunState.load(tmp_path) == _state()


def test_intensity_round_trips(tmp_path):
    state = _state()
    state.intensity = {"web_rps": 50, "preset": "today", "preset_explicit": True}
    state.save(tmp_path)
    assert RunState.load(tmp_path).intensity == state.intensity
