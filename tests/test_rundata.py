"""The M3 run-file loader (Task 1): one read of a run folder, in one place.

Every M3 page shows a run that has already finished, so `app/rundata.py` is the only code that
opens a run's `inventory.json`, `findings.json`, `diff.json` and `wazuh.json`: pages get plain
dicts and lists, and the KPIs a page shows are the loader's, computed from those files at request
time rather than remembered from the last one.

The data is planted the way the engine writes it (scanengine.analyse): an inventory as a list of
device records, findings as `{"findings": [...], "rule_errors": [...]}`, `wazuh.json` as the
wazuh stage's summary, `diff.json` as the analyse stage's result — all inside a run folder under
tmp_path, on RFC 5737 addresses. Nothing here runs a scan or opens a socket.

What a run may be missing is the point of half of it: an old run has no `diff.json`, no
`wazuh.json` and no `wazuh_checked` on its devices, and a file we cannot parse is the same as a
file that is not there — the loader returns nothing for it, never an exception and never a guess.
"""
import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from app.rundata import comparable_runs, device_findings, kpis, load_run
from scanengine.run import RunState, StageState

SITE = "lab"
OTHER = "other"                             # a second site, for comparable_runs
RANGE = "192.0.2.0/29"
PROFILE = "standard"
RUN_ID = "20261112_140000"
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"

# Two devices, three addresses, one of them with an agent: the numbers kpis() must report.
DEVICE_1 = {"id": "192.0.2.5", "ips": ["192.0.2.5", "192.0.2.6"],
            "macs": ["aa:00:00:00:00:01"], "vendor": "Apple, Inc.", "role": "printer",
            "fragile": False, "wazuh": {"id": "3", "name": "PRINTER01", "os": "Linux"},
            "wazuh_checked": True,
            "ports": [{"port": 443, "proto": "tcp", "service": "https", "product": ""}]}
DEVICE_2 = {"id": "192.0.2.7", "ips": ["192.0.2.7"], "macs": [], "vendor": "", "role": "unknown",
            "fragile": False, "wazuh": None, "wazuh_checked": True,
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH 8.9"}]}
DEVICES = [DEVICE_1, DEVICE_2]

# The shape scanengine.rules.evaluate writes, sorted worst first; one finding names both devices.
FINDINGS = [
    {"rule": "smb-unsigned", "severity": "high", "title": "SMB signing not required",
     "action": "require signing", "devices": [{"id": "192.0.2.5", "name": "PRINTER01"}]},
    {"rule": "no-agent", "severity": "medium", "title": "No Wazuh agent",
     "action": "enrol the host", "devices": [{"id": "192.0.2.7", "name": ""}]},
    {"rule": "web-panel", "severity": "info", "title": "Web panel exposed",
     "action": "confirm it should be", "devices": [{"id": "192.0.2.5", "name": "PRINTER01"},
                                                  {"id": "192.0.2.7", "name": ""}]},
]
RULE_ERRORS = ["rules[3] (typo-rule): missing title"]
DIFF = {"previous": "20261110_100000", "new": ["192.0.2.7"], "gone": [],
        "changes": [{"device": "192.0.2.5", "opened": [443], "closed": [80], "versions": []}],
        "agents": {"before": 0, "after": 1}}
WAZUH = {"agents_total": 4, "agents_active": 2, "since_utc": "2026-11-12T08:28:00Z",
         "scanner_ip": "192.0.2.6", "alerts_from_scan": 7,
         "alerts": [{"rule": "suricata", "count": 7}]}
FULL = {"inventory.json": DEVICES,
        "findings.json": {"findings": FINDINGS, "rule_errors": RULE_ERRORS},
        "diff.json": DIFF, "wazuh.json": WAZUH}
INV = {"inventory.json": DEVICES}          # a run worth comparing against has been analysed


@pytest.fixture
def runs_root(tmp_path: Path) -> Path:
    """An empty runs tree with one site folder in it, as the engine would leave it."""
    root = tmp_path / "runs"
    (root / SITE).mkdir(parents=True)
    return root


def plant(runs_root: Path, run_id: str, *, site: str = SITE, rng: str = RANGE,
          profile: str = PROFILE, state: str = "done", artefacts: dict | None = None,
          run_json: str | None = None) -> Path:
    """One run folder as the engine leaves it: run.json, plus every artefact the test names.
    An artefact value is dumped to JSON unless it is already text, so a test can plant junk;
    leaving one out is an old run that never wrote it. `run_json` replaces run.json's body."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages={"analyse": StageState(state="done", counts={"devices": 2, "findings": 3,
                                                                  "rule_errors": 1})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    for name, value in (artefacts or {}).items():
        text = value if isinstance(value, str) else json.dumps(value)
        (run_dir / name).write_text(text, encoding="utf-8")
    return run_dir


def test_a_full_run_loads_as_plain_dicts(runs_root):
    run_dir = plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd is not None
    assert rd.site == SITE and rd.run_id == RUN_ID
    assert rd.dir == run_dir
    assert rd.state["id"] == RUN_ID                      # run.json as it stands, keys and all
    assert rd.state["range"] == RANGE and rd.state["profile"] == PROFILE
    assert rd.state["state"] == "done"
    assert rd.state["stages"]["analyse"]["counts"]["findings"] == 3
    assert rd.devices == DEVICES
    assert rd.findings == FINDINGS                       # the list inside findings.json
    assert rd.rule_errors == RULE_ERRORS
    assert rd.diff == DIFF and rd.wazuh == WAZUH


def test_a_run_data_is_frozen_so_a_page_cannot_edit_what_it_was_handed(runs_root):
    plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID)
    with pytest.raises(FrozenInstanceError):
        rd.devices = []


def test_a_run_with_no_diff_or_wazuh_loads_them_as_none(runs_root):
    """The M1 run: an inventory and findings, nothing else. The pages must still open it."""
    plant(runs_root, RUN_ID, artefacts={k: v for k, v in FULL.items()
                                        if k not in ("diff.json", "wazuh.json")})
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd is not None
    assert rd.diff is None and rd.wazuh is None
    assert rd.devices == DEVICES and len(rd.findings) == 3 and rd.rule_errors == RULE_ERRORS


def test_a_run_with_nothing_but_run_json_loads_as_empty(runs_root):
    """A run whose analyse stage never got a turn: everything optional reads as nothing."""
    plant(runs_root, RUN_ID)
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd is not None
    assert rd.devices == [] and rd.findings == [] and rd.rule_errors == []
    assert rd.diff is None and rd.wazuh is None


def test_an_artefact_we_cannot_parse_reads_as_a_file_that_is_not_there(runs_root):
    """A half-written file is a missing file: the page shows "not available", it does not 500."""
    plant(runs_root, RUN_ID, artefacts={**FULL, "findings.json": "{ not json",
                                        "inventory.json": "not json either",
                                        "diff.json": "{ nope", "wazuh.json": "{ nope"})
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd is not None
    assert rd.devices == [] and rd.findings == [] and rd.rule_errors == []
    assert rd.diff is None and rd.wazuh is None


def test_a_findings_file_that_holds_no_lists_is_empty_not_broken(runs_root):
    plant(runs_root, RUN_ID, artefacts={**FULL, "findings.json": {"something_else": 1}})
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd.findings == [] and rd.rule_errors == []


def test_no_run_json_means_no_run(runs_root):
    """run.json is the one file we cannot do without: a folder that is not a readable run is no
    run at all, exactly as `app.console.load_run` already reads a run folder, so a half-written
    folder never reaches a page as a run whose everything is empty."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    (runs_root / SITE / RUN_ID / "run.json").unlink()
    assert load_run(runs_root, SITE, RUN_ID) is None
    assert load_run(runs_root, SITE, "20261112_160000") is None      # no folder at all
    plant(runs_root, "20261112_150000", artefacts=FULL, run_json="{ truncated")
    assert load_run(runs_root, SITE, "20261112_150000") is None      # unreadable, not empty


@pytest.mark.parametrize("site, run_id", [
    ("..", RUN_ID), (".", RUN_ID), ("lab/sub", RUN_ID), ("Lab", RUN_ID), ("", RUN_ID),
    (SITE, ".."), (SITE, "2026-11-12_140000"), (SITE, "20261112"), (SITE, ""), (SITE, "run-1"),
])
def test_names_that_cannot_be_a_site_or_a_run_id_are_no_run(runs_root, site, run_id):
    """Validated before the disk is touched, so `../` can neither climb out of runs_root nor
    read a folder whose name could not have come from the engine."""
    plant(runs_root, RUN_ID, artefacts=FULL)               # there is a real run in the way
    assert load_run(runs_root, site, run_id) is None


def test_device_findings_returns_the_findings_that_name_the_device(runs_root):
    plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID)
    on_5 = device_findings(rd, "192.0.2.5")
    assert [f["rule"] for f in on_5] == ["smb-unsigned", "web-panel"]     # run order kept
    assert [f["rule"] for f in device_findings(rd, "192.0.2.7")] == ["no-agent", "web-panel"]
    assert device_findings(rd, "192.0.2.9") == []          # a device this run did not see


def test_kpis_are_the_run_files_counted(runs_root):
    plant(runs_root, RUN_ID, artefacts=FULL)
    got = kpis(load_run(runs_root, SITE, RUN_ID))
    assert got["devices"] == 2                             # records, after merging
    assert got["addresses"] == 3                           # addresses behind them
    assert got["agents_checked"] is True
    assert got["agented_devices"] == 1                     # the one device holding an agent
    assert got["findings_by_severity"] == {"critical": 0, "high": 1, "medium": 1,
                                          "low": 0, "info": 1}
    assert got["alerts_from_scan"] == 7                    # wazuh.json's own total


def test_kpis_zero_fill_every_severity_a_run_never_reported(runs_root):
    """All five keys always, so a page can loop over severities without asking first."""
    plant(runs_root, RUN_ID, artefacts={**FULL, "findings.json": {
        "findings": [dict(FINDINGS[2])], "rule_errors": []}})
    got = kpis(load_run(runs_root, SITE, RUN_ID))
    assert got["findings_by_severity"] == {"critical": 0, "high": 0, "medium": 0,
                                          "low": 0, "info": 1}


def test_kpis_of_a_run_that_found_nothing_are_all_zero(runs_root):
    plant(runs_root, RUN_ID)                               # run.json only
    got = kpis(load_run(runs_root, SITE, RUN_ID))
    assert got["devices"] == 0 and got["addresses"] == 0 and got["agented_devices"] == 0
    assert got["findings_by_severity"] == {"critical": 0, "high": 0, "medium": 0,
                                          "low": 0, "info": 0}
    assert got["alerts_from_scan"] is None                 # no wazuh.json: not zero, unknown
    assert got["agents_checked"] is False                  # no devices: coverage not checked


def test_kpis_report_agent_coverage_as_not_checked_when_a_device_says_so(runs_root):
    """A skipped or failed wazuh stage leaves every device saying it was not checked; the pages
    must then read "not checked", not "no agent" on every row."""
    unchecked = [dict(d, wazuh_checked=False) for d in DEVICES]
    plant(runs_root, RUN_ID, artefacts={**FULL, "inventory.json": unchecked})
    assert kpis(load_run(runs_root, SITE, RUN_ID))["agents_checked"] is False


def test_kpis_report_agent_coverage_as_not_checked_for_a_run_that_never_had_the_key(runs_root):
    """An inventory written before `wazuh_checked` existed proves nothing either: absence of the
    key is "not available", not "checked"."""
    legacy = [{k: v for k, v in d.items() if k != "wazuh_checked"} for d in DEVICES]
    plant(runs_root, RUN_ID, artefacts={**FULL, "inventory.json": legacy})
    assert kpis(load_run(runs_root, SITE, RUN_ID))["agents_checked"] is False


def test_comparable_runs_are_finished_runs_of_the_same_range_and_profile_newest_first(runs_root):
    """What the Compare page offers: runs of this site's own range and profile that finished, so
    a difference means something. Every candidate holds an inventory — a run worth comparing to
    has one — and only range, profile and state set the answer."""
    plant(runs_root, "20261109_100000", artefacts=INV)
    plant(runs_root, "20261110_100000", artefacts=INV)
    plant(runs_root, "20261111_100000", rng="198.51.100.0/29", artefacts=INV)  # another range
    plant(runs_root, "20261111_110000", profile="quick", artefacts=INV)        # another profile
    plant(runs_root, "20261111_120000", state="running", artefacts=INV)        # still going
    plant(runs_root, "20261111_130000", state="stopped", artefacts=INV)        # never analysed
    plant(runs_root, "20261111_140000", site=OTHER, artefacts=INV)             # another site
    plant(runs_root, RUN_ID, artefacts=INV)                                    # the run itself
    assert comparable_runs(runs_root, SITE, RUN_ID) == ["20261110_100000", "20261109_100000"]


def test_comparable_runs_ignore_junk_and_a_run_json_we_cannot_read(runs_root):
    good = plant(runs_root, "20261110_100000", artefacts=INV)
    (good.parent / "audit.jsonl").write_text("{}\n", encoding="utf-8")   # a file, not a run
    (good.parent / "notes").mkdir()                                # a folder that is not a run id
    corrupt = plant(runs_root, "20261109_100000", run_json="{ truncated")
    corrupt.joinpath("inventory.json").write_text("[]", encoding="utf-8")
    plant(runs_root, RUN_ID)
    assert comparable_runs(runs_root, SITE, RUN_ID) == ["20261110_100000"]


def test_comparable_runs_of_a_run_that_is_not_there_is_empty(runs_root):
    plant(runs_root, RUN_ID, artefacts=FULL)
    assert comparable_runs(runs_root, SITE, "20261112_160000") == []   # valid id, no folder
    assert comparable_runs(runs_root, "..", RUN_ID) == []              # not a site name
    assert comparable_runs(runs_root, SITE, "..") == []                # not a run id


def test_comparable_runs_include_an_imported_run_on_the_same_range(runs_root):
    """An imported harness run does not share the live profile name, but it is still a look
    at the same range: the compare page offers it and warns, rather than failing silently."""
    plant(runs_root, "20261110_100000", profile="imported", artefacts=INV)
    plant(runs_root, "20261111_110000", profile="quick", artefacts=INV)   # still not comparable
    plant(runs_root, "20261111_100000", rng="198.51.100.0/29", profile="imported", artefacts=INV)
    plant(runs_root, RUN_ID, artefacts=INV)                               # standard, same range
    assert comparable_runs(runs_root, SITE, RUN_ID) == ["20261110_100000"]
