"""`scanengine/rulestats.py`: what each rule did in this run, written into the run folder beside
`findings.json` as `rule-stats.json` (spec §8d product loop `:483-485`, plan Task 15).

The file is rows of **counts only** — "never hostnames" is the spec's own words, and it is the point
of the leak test at the bottom: a run folder is treated as sensitive and this is the one artefact
meant to be exported and summed across runs, so no address, device name or agent name may reach it.
Every figure comes from the findings and the inventory this run wrote; nothing is typed in.

The three columns of an exception say three different things (`scanengine/exceptions.py`): a device
hit the site has accepted counts in `accepted`, one it called a false positive in `false_positive`,
and one whose expiry has lapsed in `expired` and in no other column — that last one is the row that
reads "was accepted, came back", which is the drift the site is shown rather than a finding that
silently changed shape. The device is still named and the rule still fired, so `devices` and `fired`
do not move with the exceptions.

A `fleet-agent-dark-*` finding names no device (`scanengine/coverage.py:137-148`), so its row's
device columns are 0 by construction and its size goes in `agents`, read from the finding's own
`count`; no accepted/FP column of one of those rows can ever be non-zero (E4) — the loader already
refuses an item naming a fleet rule, and this module never asks one.

`analyse()` is the only writer, so both paths get the file: the pipeline's analyse call, and
`scan rebuild` / `scan import-harness`, which add an artefact to a folder that predates it. A
rebuild of the same run twice writes the same numbers, because the file is a derived artefact (E9).

Three answers are kept apart the way `app/rundata.py:52` and `scanengine/vulns.py:41-52` already
keep them: no file (`None`, a run that never reached analyse), a file that parses (a dict), and a
file this run wrote that this reader cannot parse (`UNREADABLE`) — never counted as a run whose
every rule fired nothing.

The second half (plan Task 16) reads those files back across a site's runs: `aggregate` sums one
site's run folders into one row per rule and keeps the two silences — an old run that wrote no file,
and a file nobody can parse — as the lists they are, never as zeroes; `export_rows` is the same over
several sites, one row per rule per site; `fp_rate` is the column an operator sorts by; and
`assert_no_hostnames` is the guard that keeps this export the counts-only artefact the spec promises.
"""
import argparse
import json
import shutil
from datetime import date, datetime
from pathlib import Path

import pytest
import yaml

from helpers import make_ctx, plant_run as plant_run_data
from scanengine import cli
from scanengine.coverage import RULE_IN
from scanengine.exceptions import EXCEPTIONS_FILE, Accepted
from scanengine.pipeline import run_pipeline
from scanengine.rulestats import (STATS_FILE, UNREADABLE, VERSION, aggregate, assert_no_hostnames,
                                  count, export_rows, fp_rate, read, write)
from scanengine.run import RunState, StageState
from scanengine.site import load_site
from scanengine.stages import StageResult
from test_report_context import make_site

CONFIG = Path(__file__).resolve().parents[1] / "config"
SITE = "lab"
OTHER = "other"                     # a second site's run folder, for the export
RUN = "20261113_090000"
MID_RUN = "20261112_090000"         # an earlier run of the same site, by id
OLD_RUN = "20261111_090000"         # and an earlier one again
TORN = "{"                          # a rule-stats.json whose write never finished
STARTED = "2026-11-13T09:00:00+05:30"
PRINTER = "printer-on-lan"          # a real product rule id (config/rules.yml:104)
DATABASE = "database-on-lan"        # config/rules.yml:109, fired by the planted 3306
FLEET = RULE_IN                     # "fleet-agent-dark-inscope" (coverage.py:28)
TODAY = date(2026, 11, 13)          # the day these counts are struck, never read off a clock
IN_FORCE = date(2026, 12, 31)       # an exception still holding on TODAY
LAPSED = date(2020, 1, 31)          # one that lapsed long before it
FAR = date(2030, 12, 31)            # the site file's expiry: past any machine's real today


def device(ip, *, role="linux", name="", ips=None, tls=()) -> dict:
    """One inventory record as `scanengine/inventory.build` writes it: the id is the first address
    (`inventory.py:269`), which is what an exception's `device` is matched on."""
    return {"id": ip, "ips": list(ips or [ip]), "macs": ["aa:00:00:00:00:01"], "vendor": "",
            "names": {"netbios": name, "rdp": None, "tls": list(tls)}, "ports": [],
            "smb_signing": None, "wazuh": None, "wazuh_checked": False, "web": [],
            "fragile": False, "role": role, "evidence": []}


def roleless(ip, **kw) -> dict:
    """A record from an inventory written before roles were assigned: no `role` key at all."""
    record = device(ip, **kw)
    del record["role"]
    return record


def hit(ip, name="") -> dict:
    """One device a finding names, as `rules.evaluate` writes it (`rules.py:261`)."""
    return {"id": ip, "name": name}


def finding(rule, severity, hits, **extra) -> dict:
    return {"rule": rule, "severity": severity, "title": "A finding", "action": "Do the thing",
            "devices": list(hits)} | extra


def dark_agents(n=12) -> list[dict]:
    """The agents of a fleet finding, with the names and addresses its row must not carry."""
    return [{"id": str(i), "name": f"agent-{i}", "ip": f"192.0.2.{20 + i}",
             "status": "disconnected", "last_keepalive": 1794400000 - i, "age_days": 3,
             "scope": "in"} for i in range(n)]


def fleet_finding(size=12) -> dict:
    """A fleet finding as `scanengine/coverage.py:137-148` writes it: no device, the size in
    `count`, the evidence in `agents`."""
    return finding(FLEET, "medium", [], count=size, agents=dark_agents(size),
                   classified_with={"scope_sha256": "ab" * 32, "ranges": None})


DEVICES = [device("192.0.2.50", role="printer", name="PRN01"),
           device("192.0.2.51", role="unknown", name="SRV01",
                  ips=["192.0.2.51", "198.51.100.7"], tls=["srv01.lab"]),
           roleless("198.51.100.9", name="ADMIN01")]        # an inventory that predates roles

FINDINGS = [finding(PRINTER, "low", [hit("192.0.2.50", "PRN01")]), fleet_finding()]


def excepted(ip, decision="accepted-risk", expires=IN_FORCE, rule=PRINTER) -> Accepted:
    """One loaded exception item, the way `exceptions.for_site` hands them to `analyse`."""
    return Accepted(rule, ip, decision, "Owner accepts it: a shared printer",
                    "A. Reviewer", expires)


def rows(stats: dict) -> dict:
    """The file's rows by rule id, so no test depends on their order."""
    return {r["rule"]: r for r in stats["rules"]}


# --- the file's shape -----------------------------------------------------------------------------

def test_the_shape_is_the_one_the_plan_prints_key_for_key():
    """One rule that fired on a device the site called a false positive, and one fleet rule: the
    dict the plan prints, key for key (only its numbers are this corpus's)."""
    stats = count(FINDINGS, DEVICES, [excepted("192.0.2.50", "false-positive")], TODAY,
                  site=SITE, run_id=RUN)
    got = rows(stats)                                   # the rows, by rule id
    stats.pop("rules")                                  # so what follows is the header alone
    generated = stats.pop("generated")
    assert datetime.fromisoformat(generated)               # a stamp a reader can date the file by
    assert stats == {"version": 1, "site": SITE, "run": RUN, "unknown_roles": 2, "devices": 3}
    assert got == {
        PRINTER: {"rule": PRINTER, "severity": "low", "fired": 1, "devices": 1,
                  "accepted": 0, "false_positive": 1, "expired": 0},
        FLEET: {"rule": FLEET, "severity": "medium", "fired": 1, "devices": 0, "agents": 12,
                "accepted": 0, "false_positive": 0, "expired": 0}}


def test_a_finding_with_one_excepted_device_and_one_not_is_one_accepted_of_two_devices():
    """Half a finding excepted is not the finding excepted: the row counts the device that is and
    the device that is not (`exceptions.status` answers per device, never per finding)."""
    stats = count([finding(PRINTER, "low", [hit("192.0.2.50"), hit("198.51.100.9")])],
                  DEVICES, [excepted("192.0.2.50")], TODAY, site=SITE, run_id=RUN)
    assert rows(stats)[PRINTER] == {
        "rule": PRINTER, "severity": "low", "fired": 1, "devices": 2,
        "accepted": 1, "false_positive": 0, "expired": 0}


def test_an_expired_exception_lands_in_expired_and_in_no_other_column():
    """The drift a site has to see: the acceptance lapsed, so the finding is live again — and the
    row still says the rule fired on the device it named, which is what tells a reader this one came
    back rather than never having been excepted at all (`status`: `expires >= today`)."""
    stats = count([finding(PRINTER, "low", [hit("192.0.2.50")])], DEVICES,
                  [excepted("192.0.2.50", expires=LAPSED)], TODAY, site=SITE, run_id=RUN)
    assert rows(stats)[PRINTER] == {
        "rule": PRINTER, "severity": "low", "fired": 1, "devices": 1,
        "accepted": 0, "false_positive": 0, "expired": 1}


def test_unknown_roles_counts_a_null_a_blank_an_absent_key_and_an_unknown():
    """The same rule as the console's Devices role filter (`scanengine/roles.py`: `role`), reached by
    importing that one function rather than restating it: a run that gave roles to one device of
    five has four unclassified devices, not none."""
    five = [device("192.0.2.10", role=None), device("192.0.2.11", role="unknown"),
            device("192.0.2.12", role=""), roleless("192.0.2.13"),
            device("192.0.2.14", role="printer")]
    stats = count([], five, [], TODAY, site=SITE, run_id=RUN)
    assert stats["unknown_roles"] == 4 and stats["devices"] == 5


def test_a_rule_that_fired_nothing_appears_in_no_row():
    """Rows come from findings, not from the rule set: a rule this network matched nowhere is not a
    zero to export, and a run whose every rule was silent has no rows at all."""
    stats = count([finding(PRINTER, "low", [hit("192.0.2.50")])], DEVICES, [], TODAY,
                  site=SITE, run_id=RUN)
    assert [r["rule"] for r in stats["rules"]] == [PRINTER]
    assert count([], DEVICES, [], TODAY, site=SITE, run_id=RUN)["rules"] == []


def test_a_fleet_finding_reports_its_agents_and_no_device_columns():
    """E4: the fleet finding names agents, not devices, so the per-device columns are 0 however the
    site feels about it — and the item this site wrote against the fleet rule (which the loader
    already refused, `exceptions.FLEET_PROBLEM`) puts a number in neither of them."""
    stats = count([fleet_finding()], DEVICES, [excepted("192.0.2.50", rule=FLEET)], TODAY,
                  site=SITE, run_id=RUN)
    assert rows(stats)[FLEET] == {
        "rule": FLEET, "severity": "medium", "fired": 1, "devices": 0, "agents": 12,
        "accepted": 0, "false_positive": 0, "expired": 0}


def test_the_written_file_is_counts_only_no_address_no_name(tmp_path):
    """The whole corpus carries RFC 5737 addresses, NetBIOS names, a TLS name, MACs and twelve agent
    names, and none of it reaches the file: counts only, never hostnames (spec §8d `:483-485`)."""
    text = write(tmp_path, count(FINDINGS, DEVICES, [excepted("192.0.2.50")], TODAY,
                                 site=SITE, run_id=RUN)).read_text()
    for leaked in ("192.0.2.", "198.51.100.", "PRN01", "SRV01", "ADMIN01", "srv01.lab",
                   "agent-0", "agent-11", "aa:00:00", "disconnected", "Owner accepts it"):
        assert leaked not in text, leaked


# --- writing it, reading it back ----------------------------------------------------------------

def test_write_then_read_gives_the_same_dict_back(tmp_path):
    """The atomic write (`run.py:65-68`'s pattern) leaves one file and no temp behind, and what it
    wrote is what the reader hands back: the figures an export sums are these ones."""
    stats = count(FINDINGS, DEVICES, [], TODAY, site=SITE, run_id=RUN)
    path = write(tmp_path, stats)
    assert STATS_FILE == "rule-stats.json"
    assert path == tmp_path / STATS_FILE
    assert json.loads(path.read_text()) == stats
    assert read(tmp_path) == stats
    assert not (tmp_path / (STATS_FILE + ".tmp")).exists()


def test_no_file_is_none_and_a_half_written_one_is_unreadable(tmp_path):
    """Three answers, three facts (audit item 6, the shape `app/rundata.py:107-120` and
    `scanengine/vulns.py:41-52` keep apart): a run that never reached analyse has no statistics, and
    a run killed mid-write has statistics nobody can read. Neither is a run of zero statistics."""
    assert read(tmp_path) is None                          # no file: the run never got this far
    assert read(tmp_path / "no-such-run") is None          # and not even a run folder
    (tmp_path / STATS_FILE).write_text("{")                 # truncated: the write did not finish
    unreadable = read(tmp_path)
    assert unreadable is UNREADABLE
    assert unreadable is not None and unreadable != {}     # not "no file", not "no statistics"


# --- both write paths, one writer ----------------------------------------------------------------

def write_scan(run_dir: Path) -> None:
    """What a scan left that the analysis reads: a printer (9100 -> role printer, so
    printer-on-lan) and a database host (3306 -> role unknown, so database-on-lan)."""
    (run_dir / "hosts.json").write_text(json.dumps(
        [{"ip": "192.0.2.50", "mac": "aa:00:00:00:00:01", "seen_by": "tcp"},
         {"ip": "192.0.2.51", "mac": "", "seen_by": "tcp"}]))
    (run_dir / "ports.json").write_text(json.dumps(
        {"192.0.2.50": [{"port": 9100, "proto": "tcp", "service": "jetdirect", "product": ""}],
         "192.0.2.51": [{"port": 3306, "proto": "tcp", "service": "mysql", "product": ""}]}))


def plant_site(tmp_path, monkeypatch, exceptions=None) -> Path:
    """A site folder under tmp_path — never this repo's `sites/` — with the ranges the planted scan
    is in, an `exceptions.yml` when the test has one, and both roots redirected under tmp_path."""
    d = make_site(tmp_path / "sites", name=SITE)
    (d / "scope.allow").write_text("192.0.2.0/24\n")
    (d / "scope.deny").write_text("192.0.2.250/32\n")
    if exceptions is not None:
        (d / EXCEPTIONS_FILE).write_text(yaml.safe_dump({"exceptions": exceptions}))
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "sites"))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    return d


def site_item(device_id, rule=PRINTER, expires=FAR) -> dict:
    """One `exceptions.yml` item as the site writes it: a date, never a timestamp."""
    return {"rule": rule, "device": device_id, "decision": "accepted-risk",
            "reason": "Owner accepts it: a shared printer on the user VLAN",
            "approver": "A. Reviewer", "expires": expires}


def plant_run(tmp_path) -> Path:
    """One finished run folder of that site, scanned and analysed before this file existed."""
    run_dir = tmp_path / "runs" / SITE / RUN
    run_dir.mkdir(parents=True)
    write_scan(run_dir)
    RunState(id=RUN, range="192.0.2.0/29", profile="standard", started=STARTED,
             scanner_ip="192.0.2.6", privileged=False,
             stages={"discover": StageState(state="done"), "analyse": StageState(state="done")},
             state="done", finished=STARTED, site=SITE).save(run_dir)
    return run_dir


def expect_both_rules(stats: dict) -> None:
    """The figures this corpus must produce on either path, exceptions included: one run's numbers
    cannot depend on which command wrote them."""
    assert stats["version"] == 1 and stats["site"] == SITE and stats["run"] == RUN
    assert stats["devices"] == 2 and stats["unknown_roles"] == 1     # 192.0.2.51 got no role
    got = rows(stats)
    assert set(got) == {PRINTER, DATABASE}
    assert got[PRINTER] == {"rule": PRINTER, "severity": "low", "fired": 1, "devices": 1,
                            "accepted": 1, "false_positive": 0, "expired": 0}
    assert got[DATABASE] == {"rule": DATABASE, "severity": "info", "fired": 1, "devices": 1,
                             "accepted": 0, "false_positive": 0, "expired": 0}


def test_a_live_run_writes_the_file_beside_the_findings(tmp_path, monkeypatch):
    """The pipeline path: analyse writes it next to `inventory.json` and `findings.json`, and it has
    already counted this site's `exceptions.yml` — a report or an export reads the run folder alone
    and never has to load a site to know what the site had accepted."""
    run = tmp_path / "runs" / SITE / RUN
    run.mkdir(parents=True)
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")   # make_ctx uses run_dir as config_dir
    write_scan(run)
    plant_site(tmp_path, monkeypatch, exceptions=[site_item("192.0.2.50")])
    state = RunState(id=RUN, range="192.0.2.0/29", profile="standard", started=STARTED,
                     scanner_ip="192.0.2.6", privileged=False,
                     stages={"discover": StageState(), "analyse": StageState()},
                     site=SITE, finished=STARTED)
    ctx = make_ctx(run)
    ctx.site = load_site(SITE)
    assert run_pipeline(state, ctx, {}, {"discover": lambda _ctx: StageResult("done")}).stages[
        "analyse"].state == "done"
    assert (run / "inventory.json").exists() and (run / "findings.json").exists()
    stats = read(run)
    assert isinstance(stats, dict), stats                   # not None, and not unreadable
    expect_both_rules(stats)


def test_a_rebuild_writes_the_file_into_a_run_that_ran_without_it(tmp_path, monkeypatch):
    """Review §2: `scan rebuild` adds an artefact to a folder that predates it, so an old run gets
    statistics counted from today's site file — and a rebuild of the same run twice writes the same
    numbers, because the file is derived (E9) and a rebuild that drifted would be a bug in the one
    place a site re-derives its own history."""
    plant_site(tmp_path, monkeypatch, exceptions=[site_item("192.0.2.50")])
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    run_dir = plant_run(tmp_path)
    assert read(run_dir) is None                            # as scanned, it carried no statistics

    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0
    first = read(run_dir)
    assert isinstance(first, dict), first
    expect_both_rules(first)

    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0
    again = read(run_dir)
    assert {k: v for k, v in again.items() if k != "generated"} == \
        {k: v for k, v in first.items() if k != "generated"}


def test_a_site_with_no_exceptions_file_still_gets_the_file_with_zeros(tmp_path, monkeypatch):
    """Every site starts without an exceptions file, so that is no gap and no missing artefact: the
    rows are written regardless, and they read as nothing accepted rather than as unknown."""
    plant_site(tmp_path, monkeypatch, exceptions=[])
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    run_dir = plant_run(tmp_path)
    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0
    stats = read(run_dir)
    assert isinstance(stats, dict), stats
    assert {r["accepted"] for r in stats["rules"]} == {0}
    assert {r["expired"] for r in stats["rules"]} == {0}


# --- summing a site's runs, and exporting them (Task 16) -------------------------------------------

def stats_row(rule, fired, *, severity="low", devices=1, accepted=0, false_positive=0,
              expired=0) -> dict:
    """One rule's row as it stands inside a written `rule-stats.json`: the keys `count` writes."""
    return {"rule": rule, "severity": severity, "fired": fired, "devices": devices,
            "accepted": accepted, "false_positive": false_positive, "expired": expired}


def stats_run(site_runs: Path, run_id: str, rules=None, *, unknown_roles=0, devices=4,
              raw=None) -> Path:
    """One run folder of one site, as a run that reached analyse left it: a `run.json`, and its
    `rule-stats.json` holding these rows — or `raw` as its unreadable body, or no file at all for a
    run scanned before this artefact existed. `run.json` carries an RFC 5737 range and scanner
    address, so an export that read more than the statistics would leak."""
    files = {}
    if raw is not None:
        files[STATS_FILE] = raw
    elif rules is not None:
        files[STATS_FILE] = json.dumps(
            {"version": VERSION, "site": site_runs.name, "run": run_id,
             "generated": "2026-11-13T09:00:00+05:30", "unknown_roles": unknown_roles,
             "devices": devices, "rules": rules})
    return plant_run_data(site_runs, run_id, files=files)


def test_aggregate_sums_a_site_s_runs_into_one_row_per_rule(tmp_path):
    """Two runs of one site, one row per rule across both: the columns add up, `runs` counts the
    runs that wrote a row for that rule, and the whole site answered — no silence to name."""
    runs = tmp_path / "runs" / SITE
    stats_run(runs, MID_RUN, [stats_row(PRINTER, 2, accepted=1, false_positive=1),
                              stats_row(DATABASE, 1, severity="info")], unknown_roles=6)
    stats_run(runs, RUN, [stats_row(PRINTER, 1, false_positive=1)], unknown_roles=4)
    rows, meta = aggregate(runs, TODAY)
    got = {r["rule"]: r for r in rows}
    assert set(got) == {PRINTER, DATABASE}
    assert got[PRINTER]["severity"] == "low"          # one rule is one severity, whatever its runs
    assert (got[PRINTER]["fired"], got[PRINTER]["accepted"], got[PRINTER]["false_positive"],
            got[PRINTER]["expired"], got[PRINTER]["runs"]) == (3, 1, 2, 0, 2)
    assert got[DATABASE]["runs"] == 1                  # a rule one run fired is one run's row
    assert fp_rate(got[PRINTER]) == pytest.approx(2 / 3)
    assert meta["runs"] == 2 and meta["no_stats"] == [] and meta["unreadable"] == []


def test_a_run_with_no_file_and_a_half_written_one_are_named_and_never_summed_as_zero(tmp_path):
    """The three answers again, one level up: the old run wrote no file and the run killed mid-write
    wrote one nobody can read, so neither is a run of zero statistics — the site's figures are the
    one run that answered, and the two silences are named by folder."""
    runs = tmp_path / "runs" / SITE
    stats_run(runs, OLD_RUN, [stats_row(PRINTER, 2)], unknown_roles=6)
    stats_run(runs, MID_RUN)                       # an old run: it wrote no statistics at all
    stats_run(runs, RUN, raw=TORN)                 # this one did, and nothing can read it
    rows, meta = aggregate(runs, TODAY)
    assert meta["no_stats"] == [MID_RUN]
    assert meta["unreadable"] == [RUN]
    assert meta["runs"] == 1                        # one run of statistics, not three of anything
    got = {r["rule"]: r for r in rows}
    assert got[PRINTER]["fired"] == 2 and got[PRINTER]["runs"] == 1


def test_export_rows_is_one_row_per_rule_per_site(tmp_path):
    """Two sites, summed apart and printed together: a row says which site it is, a rule that fired
    on both appears twice with each site's own counts, and the guard passes on the whole export."""
    a, b = tmp_path / "runs" / SITE, tmp_path / "runs" / OTHER
    stats_run(a, MID_RUN, [stats_row(PRINTER, 2), stats_row(DATABASE, 1, severity="info")])
    stats_run(a, RUN, [stats_row(PRINTER, 1, false_positive=1)])
    stats_run(b, RUN, [stats_row(DATABASE, 4, severity="info")])
    rows = export_rows([a, b], TODAY)
    by = {(r["site"], r["rule"]): r for r in rows}
    assert set(by) == {(SITE, PRINTER), (SITE, DATABASE), (OTHER, DATABASE)}
    assert by[(SITE, PRINTER)]["fired"] == 3 and by[(SITE, PRINTER)]["runs"] == 2
    assert by[(OTHER, DATABASE)]["fired"] == 4 and by[(OTHER, DATABASE)]["runs"] == 1
    assert by[(SITE, DATABASE)]["fired"] == 1        # the same rule, the other site's number
    assert_no_hostnames(rows)                        # the guard belongs to the export, not to a run


def test_export_rows_carries_each_site_s_silences_and_is_where_the_guard_lives(tmp_path):
    """`scan stats` prints from this one call, so the call owes the two answers a table printed site
    by site needs and a flat export has nowhere to put them: `per_site` holds each site's own silences
    and trend beside **untagged** rows, because a site's table has a `site` heading and no site column.
    The address guard is here too, and only here: it refuses the export, not a caller that might
    forget to call it (`scanengine/cli.py`: `cmd_stats` prints what this returns)."""
    runs = tmp_path / "runs"
    stats_run(runs / SITE, RUN, [stats_row(PRINTER, 1)])
    stats_run(runs / SITE, MID_RUN)                       # an old run: it wrote no statistics
    stats_run(runs / OTHER, RUN, [stats_row(DATABASE, 2, severity="info")])
    per_site: dict = {}
    rows = export_rows([runs / SITE, runs / OTHER], TODAY, per_site=per_site)
    assert per_site[SITE]["no_stats"] == [MID_RUN]        # named, not summed as a zero
    assert per_site[OTHER]["no_stats"] == [] and per_site[OTHER]["unreadable"] == []
    assert all("site" not in row for got in per_site.values() for row in got["rules"])
    assert all(row["site"] in (SITE, OTHER) for row in rows)          # the export does carry it
    bad = tmp_path / "bad-runs" / OTHER
    stats_run(bad, RUN, [stats_row("printer-on-192.0.2.9", 1)])       # an address in a rule id
    with pytest.raises(ValueError) as exc:
        export_rows([bad], TODAY)
    assert "a count-only export carries an address" in str(exc.value)


def test_fp_rate_is_false_positives_over_firings_and_none_where_nothing_fired():
    """The column a reader sorts by, and the one row it must not answer: a rule that never fired has
    no rate, which is not the same claim as a rule that fired and was never argued about."""
    assert fp_rate(stats_row(PRINTER, 3, false_positive=2)) == pytest.approx(2 / 3)
    assert f"{fp_rate(stats_row(PRINTER, 3, false_positive=2)):.2f}" == "0.67"   # the table's text
    assert fp_rate(stats_row(PRINTER, 4, false_positive=1)) == 0.25
    assert fp_rate(stats_row(PRINTER, 2)) == 0.0     # fired, never called wrong: a rate of none
    assert fp_rate({"rule": PRINTER, "severity": "low", "fired": 0, "false_positive": 0}) is None


def test_assert_no_hostnames_passes_on_the_corpus_and_refuses_a_row_carrying_an_address():
    """Spec §8d `:483-485`: exported as counts only, never hostnames. The corpus's every device,
    agent and TLS name carries an address and a name, and none of it reaches a row — while a row
    whose own rule id holds a dotted quad is refused, so the guard reads the rows and not the run."""
    stats = count(FINDINGS, DEVICES, [excepted("192.0.2.50")], TODAY, site=SITE, run_id=RUN)
    assert assert_no_hostnames(stats["rules"]) is None
    hyphenated = [dict(r, rule=f"{PRINTER}-on-192-0-2-50") for r in stats["rules"]]
    assert assert_no_hostnames(hyphenated) is None   # the same digits, no address: a rule id
    with pytest.raises(ValueError):
        assert_no_hostnames([dict(stats["rules"][0], rule="printer-on-192.0.2.50")])