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

M7 (Task 12) adds a thing a run can be beside: the SITE may have accepted some of what it found, in
`sites/NAME/exceptions.yml` (`scanengine/exceptions.py`). `load_run` learns where the sites tree is
through an optional fourth argument, so every pre-M7 caller still passes three arguments and simply
gets no exceptions. A site file's problem goes to `exception_problems`, never to `unreadable`, which
names the artefacts THIS run wrote, and an exception annotates: `findings.json` is never rewritten
and never re-sorted by any of this.

M7 (Task 17) adds one more count to the KPIs, `unknown_role`: how many devices this run gave no role
to, however the inventory words that. It is a KPI, so it is counted here and read by both pages that
show it — the report's devices tile and the dashboard's line under the coverage bar — out of one read
of these files.
A name run's `run.json` also carries `targets` and `targets_refused` (scanengine.resolve): the
loader hands both over as they stand, and reads them as `None` for every run that has no such key.
"""
import hashlib
import json
from dataclasses import FrozenInstanceError
from datetime import date
from pathlib import Path

import pytest
import yaml

from app.rundata import accepted, comparable_runs, device_findings, kpis, load_run
from scanengine.coverage import RULE_IN
from scanengine.exceptions import EXCEPTIONS_FILE, NOT_PARSEABLE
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

# The M7 exception fixtures. Two of the product's OWN rule ids, because the loader hands
# `exceptions.for_site` the ids this site can fire (`config/rules.yml`, the site's own `rules.yml`,
# `coverage.FLEET_RULES`) and any other id is a problem line of its own — the ids in FINDINGS above
# are the M3 section's made-up ones. The three findings are the three cases `accepted()` has to
# tell apart: one device, all of its devices excepted; two devices, one of them excepted; and the
# fleet finding, which names no device at all.
EX_RULE = "printer-on-lan"                # config/rules.yml:104
EX_PART = "ssh-weak-algorithms"           # config/rules.yml:99
TODAY = date(2026, 11, 15)                # the day accepted() is asked about
UNTIL = date(2099, 12, 31)                # an expiry no day this test can run on has reached
BEFORE = date(2000, 1, 1)                 # ... and one every day this test can run on is past
EX_ONE = {"rule": EX_RULE, "severity": "high", "title": "Printer reachable from the LAN",
          "action": "put it on its own VLAN",
          "devices": [{"id": "192.0.2.5", "name": "PRINTER01"}]}
EX_TWO = {"rule": EX_PART, "severity": "medium", "title": "SSH offers a weak algorithm",
          "action": "rewrite the algorithm list",
          "devices": [{"id": "192.0.2.5", "name": "PRINTER01"}, {"id": "192.0.2.7", "name": ""}]}
EX_FLEET = {"rule": RULE_IN, "severity": "medium", "title": "SIEM agents are not reporting",
            "action": "locate each agent", "devices": [],
            "agents": [{"id": "9", "name": "LAPTOP01", "ip": "192.0.2.9",
                        "status": "disconnected", "age_days": 12, "scope": "in"}]}
EX_FINDINGS = [EX_ONE, EX_TWO, EX_FLEET]
EX = {"inventory.json": DEVICES,
      "findings.json": {"findings": EX_FINDINGS, "rule_errors": RULE_ERRORS}}


@pytest.fixture
def runs_root(tmp_path: Path) -> Path:
    """An empty runs tree with one site folder in it, as the engine would leave it."""
    root = tmp_path / "runs"
    (root / SITE).mkdir(parents=True)
    return root


def plant(runs_root: Path, run_id: str, *, site: str = SITE, rng: str = RANGE,
          profile: str = PROFILE, state: str = "done", artefacts: dict | None = None,
          run_json: str | None = None, targets: list | None = None,
          targets_refused: list | None = None) -> Path:
    """One run folder as the engine leaves it: run.json, plus every artefact the test names.
    An artefact value is dumped to JSON unless it is already text, so a test can plant junk;
    leaving one out is an old run that never wrote it. `run_json` replaces run.json's body, and
    `targets`/`targets_refused` plant the two name-target keys a name run writes."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages={"analyse": StageState(state="done", counts={"devices": 2, "findings": 3,
                                                                  "rule_errors": 1})},
             state=state, finished=None if state == "running" else FINISHED,
             site=site, targets=targets, targets_refused=targets_refused).save(run_dir)
    if run_json is not None:
        (run_dir / "run.json").write_text(run_json, encoding="utf-8")
    for name, value in (artefacts or {}).items():
        text = value if isinstance(value, str) else json.dumps(value)
        (run_dir / name).write_text(text, encoding="utf-8")
    return run_dir


@pytest.fixture
def sites_root(tmp_path: Path) -> Path:
    """An empty sites tree beside that runs tree — the loader's `sites_root`, with no site in it
    yet, which is what a run of a site someone deleted looks like."""
    root = tmp_path / "sites"
    root.mkdir(parents=True, exist_ok=True)
    return root


def plant_site(sites_root: Path, *items, text: str | None = None,
               site: str = SITE) -> Path:
    """sites_root/<site>/exceptions.yml holding these items — or exactly this text, to plant junk;
    returns the site folder. Nothing else is written: a site folder with no `site.yml` and no
    `rules.yml` of its own is still where this site's exceptions live."""
    site_dir = sites_root / site
    site_dir.mkdir(parents=True, exist_ok=True)
    body = text if text is not None else yaml.safe_dump({"exceptions": list(items)})
    (site_dir / EXCEPTIONS_FILE).write_text(body, encoding="utf-8")
    return site_dir


def item(**over) -> dict:
    """One exception item with nothing wrong with it: signed, one of the two decisions, expiring in
    2099. `over` replaces a key, the way `tests/test_exceptions.py:36-42` does for this same file."""
    base = {"rule": EX_RULE, "device": "192.0.2.5", "decision": "accepted-risk",
            "reason": "Owner accepts it: an office printer with no data on it",
            "approver": "A. Reviewer", "expires": UNTIL}
    base.update(over)
    return base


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
    assert got["unknown_role"] == 1                        # DEVICE_2's own word for itself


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
    assert got["unknown_role"] == 0                        # nothing to have left unlabelled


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


def test_kpis_count_every_way_an_inventory_can_say_it_learnt_nothing(runs_root):
    """M7 Task 17: `unknown_role` is ONE number for every way a device can carry no role — the word
    `unknown`, a null, an empty string, no key at all — which is the same rule the hosts table
    filters on (`app/web_hosts.py:147-150`), so the KPI and that page's `role=unknown` filter can
    never be counting different devices. The one printer is not in it."""
    no_key = {k: v for k, v in DEVICE_2.items() if k != "role"}
    plant(runs_root, RUN_ID, artefacts={**FULL, "inventory.json": [
        DEVICE_1, DEVICE_2,
        {**DEVICE_2, "id": "192.0.2.9", "ips": ["192.0.2.9"], "role": None},
        {**DEVICE_2, "id": "192.0.2.10", "ips": ["192.0.2.10"], "role": ""},
        dict(no_key, id="192.0.2.11", ips=["192.0.2.11"])]})
    assert kpis(load_run(runs_root, SITE, RUN_ID))["unknown_role"] == 4


def test_kpis_count_no_unknown_roles_for_a_run_that_labelled_every_device(runs_root):
    """A run that gave every host a role prints nought, not a missing key: the count the report's
    caption and the dashboard's quiet line show is always there to fall."""
    plant(runs_root, RUN_ID, artefacts={**FULL, "inventory.json": [
        DEVICE_1, dict(DEVICE_2, role="linux")]})
    assert kpis(load_run(runs_root, SITE, RUN_ID))["unknown_role"] == 0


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


def with_schema(run_dir: Path, version) -> Path:
    """Rewrite a planted run.json with this schema_version, as another engine would have saved it."""
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    (run_dir / "run.json").write_text(json.dumps({**raw, "schema_version": version}),
                                      encoding="utf-8")
    return run_dir


@pytest.mark.parametrize("version", ["2.0", "1", 2, "x.y"])
def test_a_run_of_a_newer_major_or_a_malformed_schema_is_no_run(runs_root, version):
    """SCH1: the console reads run.json through the engine's schema check, so a run a newer major
    wrote (or one whose version is not MAJOR.MINOR) is not loaded as if its keys meant today's."""
    with_schema(plant(runs_root, RUN_ID, artefacts=FULL), version)
    assert load_run(runs_root, SITE, RUN_ID) is None
    assert comparable_runs(runs_root, SITE, RUN_ID) == []


@pytest.mark.parametrize("version", ["1.0", "1.8", "0.9"])
def test_a_run_of_this_major_or_an_older_one_still_loads(runs_root, version):
    """A newer minor adds keys this console ignores; an older or equal major reads as before."""
    with_schema(plant(runs_root, RUN_ID, artefacts=FULL), version)
    assert load_run(runs_root, SITE, RUN_ID) is not None


def test_comparable_runs_leave_out_a_run_of_a_newer_major(runs_root):
    plant(runs_root, "20261110_100000", artefacts=INV)
    with_schema(plant(runs_root, "20261109_100000", artefacts=INV), "2.0")
    plant(runs_root, RUN_ID, artefacts=INV)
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


# ------------------------------------------------------------------------------------------
# M7, Task 12: a site's `exceptions.yml`, read alongside the run and never written back into it.

def test_a_three_argument_call_still_loads_a_run_with_no_exceptions(runs_root):
    """The signature guard: `load_run(runs_root, site, run_id)` is every pre-M7 caller wrote and
    every caller that has no sites tree to name writes — the run loads, and holds no exceptions."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd is not None and rd.findings == FINDINGS and rd.unreadable == []
    assert rd.exceptions == [] and rd.exception_problems == []
    assert kpis(rd)["accepted"] == 0


def test_a_site_that_has_written_no_exceptions_yet_loads_as_no_exceptions(runs_root, sites_root):
    """Every site starts without an exceptions file, and that is an ordinary run: two empty lists
    (`scanengine/exceptions.py:117-121`), the run's own files as they were, and a KPI of nothing."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    (sites_root / SITE).mkdir()
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert rd.exceptions == [] and rd.exception_problems == []
    assert rd.findings == FINDINGS
    assert kpis(rd)["accepted"] == 0


def test_a_run_of_a_deleted_site_still_renders(runs_root, sites_root):
    """The site folder is gone and the run folder is not: no exceptions, no problem line, and every
    count exactly what it was. A site's own files are a different fact from this run's artefacts, so
    a missing site never lands in `unreadable`, which names files THIS run wrote."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)         # nothing inside it
    assert rd is not None
    assert rd.findings == FINDINGS and rd.devices == DEVICES and rd.unreadable == []
    assert rd.exceptions == [] and rd.exception_problems == []
    gone = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root / "no-such-root")
    assert gone is not None and gone.exceptions == [] and gone.exception_problems == []


def test_every_device_excepted_accepts_the_finding_and_the_kpi_says_so(runs_root, sites_root):
    """One rule, one device, signed off and in date: the finding keeps its row and the console says
    "accepted until DATE"; the count of accepted findings is one, and one finding only."""
    plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item())
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert [(i.rule, i.device) for i in rd.exceptions] == [(EX_RULE, "192.0.2.5")]
    assert rd.exception_problems == []              # both ids are ones this site can fire
    assert accepted(rd, rd.findings[0], TODAY) == {
        "decision": "accepted-risk", "until": UNTIL, "approver": "A. Reviewer", "partial": False}
    assert accepted(rd, rd.findings[1], TODAY) is None    # nothing excepted for that rule
    assert kpis(rd)["accepted"] == 1
    assert rd.findings == EX_FINDINGS               # annotated: never rewritten, never re-sorted


def test_a_two_device_finding_is_accepted_only_when_both_devices_are(runs_root, sites_root):
    """One item is one rule on one device (`scanengine/exceptions.py:1-7`), so a finding naming two
    hosts is accepted when every host it names is signed off for that rule — and not before."""
    plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item(rule=EX_PART, device="192.0.2.5"),
               item(rule=EX_PART, device="192.0.2.7"))
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    got = accepted(rd, rd.findings[1], TODAY)
    assert got is not None and got["partial"] is False
    assert kpis(rd)["accepted"] == 1                # the other two findings hold nothing accepted


def test_one_device_of_two_excepted_is_a_partial_acceptance(runs_root, sites_root):
    """Half a finding accepted is not accepted: the count leaves it out, and the page can still say
    which of its hosts is signed off. (`partial` is the only thing this answer has to carry.)"""
    plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item(rule=EX_PART, device="192.0.2.7"))
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    got = accepted(rd, rd.findings[1], TODAY)
    assert got is not None and got["partial"] is True
    assert accepted(rd, rd.findings[0], TODAY) is None      # that item speaks of another rule
    assert kpis(rd)["accepted"] == 0


def test_an_expired_exception_loads_but_accepts_nothing(runs_root, sites_root):
    """An exception covers the day the site wrote and lapses after it, so the finding reappears by
    itself: the item is there to be shown as lapsed, and it holds nothing down (`spec §8d :481`)."""
    plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item(expires=BEFORE))
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert len(rd.exceptions) == 1 and rd.exception_problems == []
    assert accepted(rd, rd.findings[0], TODAY) is None
    assert kpis(rd)["accepted"] == 0


def test_a_fleet_finding_with_no_devices_is_never_accepted(runs_root, sites_root):
    """E4: "every device this finding names is excepted" is vacuously true for a finding that names
    none, so the fleet finding — `devices: []` and an `agents` list (`scanengine/coverage.py:137-148`)
    — would accept itself out of the report. Its rule is refused by the loader anyway, with the
    reason said, and that reason is a site-file problem, never an unreadable artefact."""
    plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item(rule=RULE_IN, device="192.0.2.9"))
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert rd.exceptions == []
    assert len(rd.exception_problems) == 1 and "agents" in rd.exception_problems[0]
    assert rd.unreadable == []
    assert accepted(rd, rd.findings[2], TODAY) is None
    assert kpis(rd)["accepted"] == 0


def test_a_finding_that_names_no_devices_is_accepted_by_nothing_however_the_file_reads(
        runs_root, sites_root):
    """The `all([])` trap on its own, with no fleet id involved: the rule is a product id, the
    device is excepted for it, the item loads with no problem at all — and a device-less finding of
    that same rule is still not accepted, because there is no device to attach the exception to."""
    plant(runs_root, RUN_ID, artefacts={**EX, "findings.json": {
        "findings": [dict(EX_FLEET, rule=EX_RULE)], "rule_errors": []}})
    plant_site(sites_root, item())
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert [i.rule for i in rd.exceptions] == [EX_RULE] and rd.exception_problems == []
    assert accepted(rd, rd.findings[0], TODAY) is None
    assert kpis(rd)["accepted"] == 0


def test_a_file_that_is_not_YAML_is_a_site_problem_and_moves_no_count(runs_root, sites_root):
    """A site's half-written `exceptions.yml` is not this run's unreadable `findings.json`: it is one
    line of its own, in a list of its own (`app/rundata.py:88-102` keeps three states for a RUN
    file), and every count of the run is the count of the findings that are really there."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    plant_site(sites_root, text="exceptions: [oops\n")
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert rd.exceptions == []
    assert rd.exception_problems and rd.exception_problems[0].startswith(EXCEPTIONS_FILE)
    assert NOT_PARSEABLE in rd.exception_problems[0]
    assert rd.unreadable == []
    assert rd.findings == FINDINGS and rd.rule_errors == RULE_ERRORS
    assert kpis(rd)["accepted"] == 0
    assert kpis(rd)["findings_by_severity"] == {"critical": 0, "high": 1, "medium": 1,
                                               "low": 0, "info": 1}


def test_reading_the_site_s_exceptions_touches_no_file_of_the_run(runs_root, sites_root):
    """An exception annotates (constraint 5): nothing here rewrites or re-sorts `findings.json`, so
    every byte in the run folder — the findings, the inventory, run.json — is what the engine left,
    before the load and after it."""
    run_dir = plant(runs_root, RUN_ID, artefacts=EX)
    plant_site(sites_root, item(), item(rule=EX_PART, device="192.0.2.5"),
               item(rule=EX_PART, device="192.0.2.7"))

    def digest() -> dict:
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(run_dir.rglob("*")) if p.is_file()}

    before = digest()
    assert "findings.json" in before                # the file the point is about was really there
    rd = load_run(runs_root, SITE, RUN_ID, sites_root=sites_root)
    assert kpis(rd)["accepted"] == 2                # both device findings, the fleet one still in
    assert digest() == before
# --- the name targets a run records (Task 11) ----------------------------------------------------

# run.json:targets and :targets_refused exactly as scanengine.resolve writes them: two names with
# something to scan, one of them missing an address the site's scope.deny took, the other admitted
# by a wildcard, and one name that got nothing at all.
RESOLVED = "2026-11-16T09:00:00+05:30"          # the run's own resolution time, at run start
TARGET_APP = {"name": "app.example.com", "addresses": ["192.0.2.3"], "resolved_at": RESOLVED,
              "refused": [], "matched": "app.example.com"}
TARGET_SHOP = {"name": "shop.example.com", "addresses": ["198.51.100.77"],
               "resolved_at": RESOLVED,
               "refused": [{"address": "192.0.2.250", "reason": "scope.deny"},
                           {"address": "2001:db8::1", "reason": "IPv6 not scanned"}],
               "matched": "*.example.com"}
TARGETS = [TARGET_APP, TARGET_SHOP]
REFUSED_NAMES = [{"name": "gone.example.com", "reason": "no IPv4 A record"}]


def test_load_run_reads_the_targets_and_the_refusals(runs_root):
    """The pages get run.json's own words about the run's name targets — what each name resolved to,
    which addresses the run refused and why, the `scope.hosts` entry that admitted the name, and the
    names that got no scan — read straight out of run.json, the way every other run key is read."""
    plant(runs_root, RUN_ID, artefacts=FULL, targets=TARGETS, targets_refused=REFUSED_NAMES)
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd.targets == TARGETS                             # the list, in run.json's own order
    assert rd.targets_refused == REFUSED_NAMES
    assert rd.state["targets"] == TARGETS                    # run.json as it stands, keys and all
    assert rd.targets[0]["addresses"] == ["192.0.2.3"]       # what the name is worth to this run
    assert rd.targets[1]["refused"] == [
        {"address": "192.0.2.250", "reason": "scope.deny"},  # taken before the run started
        {"address": "2001:db8::1", "reason": "IPv6 not scanned"}]      # recorded, never probed
    assert rd.targets[1]["matched"] == "*.example.com"       # why an unseen subdomain was accepted


def test_a_run_file_without_targets_reads_as_none(runs_root):
    """A range-only run, and every run written before names existed, has no `targets` key: that is
    nothing to show, which is `None` and not an empty list of targets."""
    plant(runs_root, RUN_ID, artefacts=FULL)
    rd = load_run(runs_root, SITE, RUN_ID)
    assert rd.targets is None and rd.targets_refused is None
