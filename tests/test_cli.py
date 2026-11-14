"""The CLI: sites, the engagement gate, per-site run folders, the console run-id hooks and the
engagement commands.

Synthetic data only (documentation ranges); no real network, no real tools.
"""
import ipaddress
import json
import os
import shutil
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml

from helpers import nmap_xml, xhost, xport, xscript
from scanengine import cli, tools
from scanengine.engagement import new_engagement
from scanengine.run import RUN_ID_RE, RunState, StageState
from scanengine.site import load_site, scope_sha256
from scanengine.sitelock import LOCK_FILE

NOW = datetime.now().astimezone()
SITE = "lab"
EID = "2026-11-lab"
RANGE = "192.0.2.0/29"                # what a run scans
COVERS = "192.0.2.0/25"               # what an engagement approves
OUTSIDE = "192.0.2.128/29"            # inside scope.allow, outside the engagement
APPROVER = ("Ada Ray", "CISO", "ada@example.com")
FROM_ISO, TO_ISO = "2026-11-01T00:00:00+05:30", "2030-01-01T00:00:00+05:30"
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
INFOS = {name: tools.ToolInfo(name, "/usr/bin/nmap" if name == "nmap" else None,
                              name == "nmap") for name in tools.BINARIES}


def make_site(root: Path, name: str = SITE, scopes: dict | None = None,
              baseline_file: Path | None = None) -> Path:
    """Write a minimal site folder (spec §8b) under root and return it."""
    d = Path(root) / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if baseline_file is not None:
        cfg["baseline_file"] = str(baseline_file)
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in (SCOPE_FILES if scopes is None else scopes).items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def use_site(tmp_path, monkeypatch, load=True, **over):
    """Sites, runs, config, tools and local addresses all faked: only the gate is real.
    load=False keeps the site broken (a bad scope line) so the CLI is the first to read it."""
    make_site(tmp_path / "sites", **over)
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "sites"))
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(cli, "local_ips", lambda: set())        # this host excludes no address
    monkeypatch.setattr(cli.tools, "inventory", lambda search=None, probe=False: dict(INFOS))
    config = tmp_path / "config"                                # product rules.yml + profiles.yml
    shutil.copytree(cli.CONFIG, config)
    monkeypatch.setattr(cli, "CONFIG", config)
    return load_site(SITE, root=tmp_path / "sites") if load else None


@pytest.fixture
def site(tmp_path, monkeypatch):
    return use_site(tmp_path, monkeypatch)


def approve(site, ranges=(COVERS,), profiles=("quick",), start=None, end=None) -> Path:
    """Write an engagement whose window holds the real clock, as the gate reads it."""
    return new_engagement(site, EID, APPROVER[0], APPROVER[1], APPROVER[2], list(ranges),
                          list(profiles), start or NOW - timedelta(days=1),
                          end or NOW + timedelta(days=1), NOW.date())


def run_args(*more):
    return ["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
            "--profile", "quick", "--no-baseline", *more]


def stub_pipeline(monkeypatch, during=None) -> dict:
    """Replace the pipeline with a recorder: a test sees what got past the gate, no tool runs."""
    seen = {}

    def fake(state, ctx, oui_table, registry=None):
        seen["state"], seen["ctx"] = state, ctx
        if during:
            during(ctx)
        state.state, state.finished = "done", "2026-11-12T15:00:00+05:30"
        state.save(ctx.run_dir)
        return state

    monkeypatch.setattr(cli, "run_pipeline", fake)
    return seen


def audit_lines(tmp_path) -> list[dict]:
    f = tmp_path / "runs" / SITE / "audit.jsonl"
    return [json.loads(line) for line in f.read_text().splitlines()]


def make_harness(tmp_path) -> Path:
    harness = tmp_path / "harness"
    harness.mkdir()
    (harness / "hosts.json").write_text(json.dumps([
        {"ip": "192.0.2.10", "mac": "00:09:0f:00:00:01", "name": "", "seen_by": "tcp+arp"},
        {"ip": "192.0.2.11", "mac": "00:09:0f:00:00:01", "name": "", "seen_by": "arp"}]))
    (harness / "ports.xml").write_text(nmap_xml(xhost("192.0.2.10", ports=xport(22, "ssh"))))
    (harness / "versions.xml").write_text(nmap_xml(xhost("192.0.2.10", ports=xport(22, "ssh", "OpenSSH"),
                                                         hostscripts=xscript("nbstat", "NetBIOS name: FW1, x"))))
    (harness / "wazuh_agents.txt").write_text("")
    return harness


# --- the run gate --------------------------------------------------------------

def test_run_refuses_a_missing_engagement_before_creating_a_run(site, tmp_path, capsys):
    assert cli.main(run_args()) == 2
    err = capsys.readouterr().err
    assert EID in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_an_unknown_stage_before_the_engagement(site, tmp_path, capsys):
    assert cli.main(run_args("--stages", "discover,ghost")) == 2
    assert "unknown stage" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_range_outside_the_site_scope(site, tmp_path, capsys):
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "198.51.100.0/24",
                     "--profile", "quick", "--no-baseline"]) == 2
    assert "not inside scope.allow" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_profile_the_engagement_does_not_cover(site, tmp_path, capsys):
    approve(site)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 2
    assert "profile 'standard' is not in engagement" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_range_the_engagement_does_not_cover(site, tmp_path, capsys):
    approve(site)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", OUTSIDE,
                     "--profile", "quick", "--no-baseline"]) == 2
    assert f"range {OUTSIDE} is not covered by engagement {EID}" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_an_expired_engagement(site, tmp_path, capsys):
    approve(site, start=NOW - timedelta(days=10), end=NOW - timedelta(days=9))
    assert cli.main(run_args()) == 2
    assert "engagement window is" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_site_whose_scope_changed_since_approval(site, tmp_path, capsys):
    approve(site)
    (site.dir / "scope.allow").write_text("192.0.2.0/24\n198.51.100.0/24\n")
    assert cli.main(run_args()) == 2
    assert "scope files changed since engagement" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_an_unwritable_baseline_before_creating_a_run(tmp_path, monkeypatch, capsys):
    site = use_site(tmp_path, monkeypatch,
                    baseline_file=tmp_path / "no-such-dir" / "known-context.md")
    approve(site)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "quick"]) == 2
    err = capsys.readouterr().err
    assert "is not writable" in err and "--no-baseline" in err
    assert not (tmp_path / "runs").exists()


def test_run_reports_a_bad_scope_line_as_a_message(tmp_path, monkeypatch, capsys):
    use_site(tmp_path, monkeypatch, load=False,
             scopes=dict(SCOPE_FILES, **{"scope.allow": "not-an-ip\n"}))
    assert cli.main(run_args()) == 2
    err = capsys.readouterr().err
    assert err.startswith("scan:") and "scope.allow:1" in err and "Traceback" not in err


def test_a_valid_engagement_passes_the_gate_and_is_recorded(site, tmp_path, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    ctx = seen["ctx"]
    assert ctx.run_dir.parent == tmp_path / "runs" / SITE          # runs/<site>/<run id>
    assert ctx.scope.allows("192.0.2.9") and not ctx.scope.allows("192.0.2.250")
    assert ctx.siem is None                                        # this site has siem.type none
    assert ctx.guard.ctx.templates_dir == site.nuclei_templates    # the site's, not a product path
    saved = json.loads((ctx.run_dir / "run.json").read_text())
    assert saved["site"] == SITE and saved["engagement"] == EID
    assert saved["scope_sha256"] == scope_sha256(site.dir)


def test_every_audit_line_carries_the_site_and_the_engagement(site, tmp_path, monkeypatch):
    approve(site)

    def one_call(ctx):                        # one allowed nmap call writes one audit record
        ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.2"])

    seen = stub_pipeline(monkeypatch, one_call)
    assert cli.main(run_args()) == 0
    assert seen["ctx"].guard.audit_path == tmp_path / "runs" / SITE / "audit.jsonl"
    lines = audit_lines(tmp_path)
    assert lines and all(r["site"] == SITE and r["engagement"] == EID for r in lines)


def test_the_guard_holds_the_approved_window_end(site, monkeypatch):
    """The window cap is only alive if the run hands the guard the engagement's end: without it a
    standard run keeps sending packets long after the hour the client approved (audit 2)."""
    end = NOW + timedelta(days=1)
    approve(site, end=end)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert seen["ctx"].guard.not_after == end


def test_the_one_scope_hash_and_the_approval_checksum_are_recorded(site, tmp_path, monkeypatch):
    """Which approval, not just which id: run.json and every audit line carry the file's own
    `checksum:` and the one scope hash the gate compared (audits 2 and 3)."""
    approve(site)

    def one_call(ctx):                        # one allowed nmap call writes one audit record
        ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.2"])

    seen = stub_pipeline(monkeypatch, one_call)
    assert cli.main(run_args()) == 0
    approved = yaml.safe_load((site.dir / "engagements" / f"{EID}.yml").read_text())
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["engagement_checksum"] == approved["checksum"]
    assert saved["scope_sha256"] == scope_sha256(site.dir)
    line, = audit_lines(tmp_path)
    assert line["engagement_checksum"] == approved["checksum"]
    assert line["scope_sha256"] == saved["scope_sha256"]


def test_the_engagement_ranges_become_the_limit_the_guard_sees(site, monkeypatch):
    approve(site)                                    # the approval covers 192.0.2.0/25 only
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    ctx = seen["ctx"]
    assert ctx.scope.limit == (ipaddress.IPv4Network(COVERS),)
    assert ctx.guard.ctx.scope is ctx.scope          # the guard vets against the narrowed scope
    assert ctx.scope.allows("192.0.2.9")             # inside the site scope and the approval
    assert not ctx.scope.allows("192.0.2.200")       # inside scope.allow, outside the approval


def test_a_site_rules_file_reaches_the_analysis(site, monkeypatch):
    rules = site.dir / "rules.yml"                   # a site may add roles and rules (spec §8b)
    rules.write_text("roles: []\nrules: []\n", encoding="utf-8")
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert seen["ctx"].site_rules == site.rules_file() == rules


def test_run_records_the_tools_and_their_versions_in_run_json(site, tmp_path, monkeypatch):
    """The report (M4) has to say which tool built a run, so run.json carries path, version and
    privilege for every tool that was found — nothing for one that was not."""
    infos = dict(INFOS,
                 nmap=tools.ToolInfo("nmap", "/usr/bin/nmap", True, "7.95"),
                 nuclei=tools.ToolInfo("nuclei", "/usr/bin/nuclei", False, "3.4.10"))
    asked = []
    monkeypatch.setattr(cli.tools, "inventory",
                        lambda search=None, probe=False: asked.append(probe) or dict(infos))
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["tools"] == {
        "nmap": {"path": "/usr/bin/nmap", "version": "7.95", "privileged": True},
        "nuclei": {"path": "/usr/bin/nuclei", "version": "3.4.10", "privileged": False}}
    assert asked == [True]                       # only a run probes versions; the console never does


def test_run_full_web_sets_the_flag_and_run_json_records_it(site, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--full-web")) == 0
    assert seen["ctx"].full_web is True and seen["ctx"].profile_name == "quick"
    assert json.loads((seen["ctx"].run_dir / "run.json").read_text())["full_web"] is True


def test_run_without_full_web_defaults_off(site, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert seen["ctx"].full_web is False and seen["ctx"].profile_name == "quick"
    assert json.loads((seen["ctx"].run_dir / "run.json").read_text())["full_web"] is False


def test_run_records_a_rejected_tool_and_the_guard_never_gets_it(site, monkeypatch):
    """A binary that fails the identity check is named in run.json (so the report and run page
    can say why its stage skipped) and is absent from the paths the guard may start."""
    infos = dict(INFOS, httpx=tools.ToolInfo("httpx", "/usr/bin/httpx", False, None,
                                             "not httpx: identity check failed"))
    monkeypatch.setattr(cli.tools, "inventory", lambda search=None, probe=False: dict(infos))
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["tools"]["httpx"] == {"path": "/usr/bin/httpx", "version": None,
                                       "privileged": False,
                                       "rejected": "not httpx: identity check failed"}
    assert "rejected" not in saved["tools"]["nmap"]
    assert "httpx" not in seen["ctx"].guard.tool_paths


def test_scan_tools_probes_and_prints_versions_and_rejections(monkeypatch, capsys):
    asked = []
    infos = dict(INFOS, nmap=tools.ToolInfo("nmap", "/usr/bin/nmap", True, "7.92"),
                 httpx=tools.ToolInfo("httpx", "/usr/bin/httpx", False, None,
                                      "not httpx: identity check failed"))
    monkeypatch.setattr(cli.tools, "inventory",
                        lambda search=None, probe=False: asked.append(probe) or dict(infos))
    assert cli.main(["tools"]) == 0
    out = capsys.readouterr().out.splitlines()
    nmap = next(l for l in out if l.startswith("nmap "))
    httpx = next(l for l in out if l.startswith("httpx "))
    nuclei = next(l for l in out if l.startswith("nuclei "))
    assert "7.92" in nmap and "privileged" in nmap and "/usr/bin/nmap" in nmap
    assert "REJECTED" in httpx and "identity check failed" in httpx
    assert "MISSING" in nuclei
    assert asked == [True]                    # the command line probes; the console never does


def test_baseline_times_are_written_on_the_site_clock(tmp_path, monkeypatch):
    """The client reads its own timezone in the baseline, whatever clock the scanner carries."""
    baseline_file = tmp_path / "known-context.md"
    site = use_site(tmp_path, monkeypatch, baseline_file=baseline_file)   # site timezone IST
    approve(site)
    monkeypatch.setattr(cli, "now_iso", lambda: "2026-11-12T03:30:00+00:00")   # 09:00 IST
    seen = stub_pipeline(monkeypatch)                # the fake pipeline ends at 15:00 +05:30
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "quick"]) == 0
    line = next(l for l in baseline_file.read_text().splitlines()
                if f"run {seen['state'].id} " in l)
    assert line.startswith("- 2026-11-12 09:00 IST")
    assert "finished 15:00" in line                  # 15:00+05:30 is 15:00 on the IST clock


# --- the run id and engine pid the console uses (spec §7 "M2 decisions") --------
# The app picks the run id so it can watch the folder before the child has written run.json, and
# it kills a runaway engine through engine.pid. Both must be there whatever the caller asks for.

def test_run_refuses_a_run_id_that_is_not_a_run_id(site, tmp_path, capsys):
    approve(site)
    assert cli.main(run_args("--run-id", "run-1")) == 2
    err = capsys.readouterr().err
    assert "run-1" in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()          # refused before anything was created


def test_run_refuses_a_run_id_that_already_names_a_run(site, tmp_path, monkeypatch, capsys):
    approve(site)
    stub_pipeline(monkeypatch)
    taken = tmp_path / "runs" / SITE / "20261112_145000"   # a run folder the app already opened
    taken.mkdir(parents=True)
    capsys.readouterr()
    assert cli.main(run_args("--run-id", "20261112_145000")) == 2
    err = capsys.readouterr().err
    assert "20261112_145000" in err and "Traceback" not in err
    # the taken run folder, and the lock file the refused run itself opened: nothing else
    assert sorted(p.name for p in (tmp_path / "runs" / SITE).iterdir()) \
        == sorted([LOCK_FILE, taken.name])
    assert not (taken / "engine.pid").exists()       # the existing run was left alone


def test_a_given_run_id_names_the_run_folder_and_engine_pid_is_written(site, tmp_path, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--run-id", "20261112_145000")) == 0
    run_dir = tmp_path / "runs" / SITE / "20261112_145000"     # exactly the name the caller asked
    assert run_dir.is_dir()
    assert int((run_dir / "engine.pid").read_text()) == os.getpid()
    assert seen["state"].id == "20261112_145000" == seen["ctx"].run_dir.name
    assert json.loads((run_dir / "run.json").read_text())["id"] == "20261112_145000"


def test_a_suffixed_run_id_is_a_run_id(site, tmp_path, monkeypatch):
    approve(site)                                    # a second start in the same second: -2
    stub_pipeline(monkeypatch)
    assert cli.main(run_args("--run-id", "20261112_145000-2")) == 0
    assert (tmp_path / "runs" / SITE / "20261112_145000-2" / "engine.pid").is_file()


def test_engine_pid_is_written_for_a_run_id_the_cli_chose_too(site, tmp_path, monkeypatch):
    approve(site)
    stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0                 # no --run-id: naming is unchanged …
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    assert RUN_ID_RE.match(run_dir.name)
    assert int((run_dir / "engine.pid").read_text()) == os.getpid()   # … but the pid is written


# --- one runs root, agreed between the console and the engine ---------------------
# app/manager.py passes SCAN_RUNS_DIR to the child it launches, so the engine writes where the
# page looks; with the variable unset the runs stay under cli.RUNS, the repo's own runs/.

def test_scan_runs_dir_says_where_the_run_and_its_audit_log_go(site, tmp_path, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    elsewhere = tmp_path / "console-runs"            # the runs root the console was started with
    monkeypatch.setenv("SCAN_RUNS_DIR", str(elsewhere))
    assert cli.main(run_args("--run-id", "20261112_145000")) == 0
    assert (elsewhere / SITE / "20261112_145000" / "engine.pid").is_file()
    assert seen["ctx"].guard.audit_path == elsewhere / SITE / "audit.jsonl"
    assert not (tmp_path / "runs").exists()          # the default was not used at all


def test_import_harness_writes_under_scan_runs_dir_too(site, tmp_path, monkeypatch):
    elsewhere = tmp_path / "console-runs"
    monkeypatch.setenv("SCAN_RUNS_DIR", str(elsewhere))
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (elsewhere / SITE).iterdir() if p.is_dir()]
    assert (run_dir / "inventory.json").exists()
    assert not (tmp_path / "runs").exists()


def test_runs_dir_falls_back_to_the_repo_default(site, monkeypatch):
    monkeypatch.delenv("SCAN_RUNS_DIR", raising=False)
    assert cli.runs_dir() == cli.RUNS                # an unset variable changes nothing
    monkeypatch.setenv("SCAN_RUNS_DIR", "/tmp/elsewhere")
    assert cli.runs_dir() == Path("/tmp/elsewhere")  # read at call time, not at import


# --- engagement commands -------------------------------------------------------

def test_engagement_new_then_check_is_ok(site, capsys):
    assert cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                     "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                     "--approver-email", APPROVER[2], "--ranges", COVERS,
                     "--profiles", "quick,standard", "--from", FROM_ISO, "--to", TO_ISO]) == 0
    written = capsys.readouterr().out.strip()
    f = site.dir / "engagements" / f"{EID}.yml"
    assert written == str(f) and f.is_file()
    doc = yaml.safe_load(f.read_text())
    assert doc["scope_sha256"] == scope_sha256(site.dir)                # computed, not typed in
    assert doc["approved_on"] == datetime.now().astimezone().date()     # --approved-on defaults to today
    assert sorted(doc["profiles"]) == ["quick", "standard"]
    assert cli.main(["engagement", "check", "--site", SITE, "--id", EID,
                     "--range", RANGE, "--profile", "quick"]) == 0
    assert capsys.readouterr().out.strip() == "OK"


def test_engagement_check_reports_every_problem(site, capsys):
    approve(site)
    capsys.readouterr()
    assert cli.main(["engagement", "check", "--site", SITE, "--id", EID,
                     "--range", OUTSIDE, "--profile", "full"]) == 2
    got = capsys.readouterr()
    problems = got.out + got.err
    assert "OK" not in problems
    assert f"range {OUTSIDE} is not covered" in problems
    assert "profile 'full' is not in engagement" in problems


# --- import-harness and rebuild ------------------------------------------------

def test_import_harness_writes_under_the_site(site, tmp_path):
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    devices = json.loads((run_dir / "inventory.json").read_text())
    assert [d["ips"] for d in devices] == [["192.0.2.10", "192.0.2.11"]]
    assert devices[0]["role"] == "linux"
    assert json.loads((run_dir / "run.json").read_text())["site"] == SITE
    assert "devices 1" in cli.summary(run_dir)


def test_import_harness_records_state_imported(site, tmp_path):
    """Item 9: an import called no scanner of its own, so run.json says `imported` and not `done` —
    a reader that takes `done` as "this run scanned the network" would take an import for a scan.
    The one stage record it may carry is the vulns step it really did run."""
    run_dir = imported_run(tmp_path)
    state = json.loads((run_dir / "run.json").read_text())
    assert state["state"] == "imported"
    assert state["state"] != "done"
    assert state["profile"] == "imported"
    assert list(state["stages"]) == ["vulns"]            # no scanner of its own is claimed
    assert not any(s["state"] == "failed" for s in state["stages"].values())


def test_rebuild_uses_the_site_in_run_json(site, tmp_path, capsys):
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    (run_dir / "inventory.json").unlink()
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0                 # no --site: run.json carries it
    assert (run_dir / "inventory.json").exists()
    assert f"run {run_dir.name}" in capsys.readouterr().out


def imported_run(tmp_path) -> Path:
    """A run folder under its own site, built from harness files, for the rebuild checks."""
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    # the one run folder the import wrote; the site's `.purge.lock` is a file, not a run
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    return run_dir


def test_rebuild_refuses_a_site_other_than_the_one_the_run_records(site, tmp_path, capsys):
    make_site(tmp_path / "sites", name="other")      # a second client, same documentation ranges
    run_dir = imported_run(tmp_path)
    (run_dir / "inventory.json").unlink()            # a rebuild is what would rewrite this
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir), "--site", "other"]) == 2
    err = capsys.readouterr().err
    assert f"run {run_dir.name} belongs to site {SITE}; refusing --site other" in err
    assert "Traceback" not in err
    assert not (run_dir / "inventory.json").exists()     # the run's raw files were left alone


def test_rebuild_takes_a_site_that_matches_the_run(site, tmp_path, capsys):
    run_dir = imported_run(tmp_path)
    (run_dir / "inventory.json").unlink()
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir), "--site", SITE]) == 0    # the same value: no refusal
    assert (run_dir / "inventory.json").exists()


def plant_torn_previous(site_runs: Path, run_dir: Path) -> Path:
    """An earlier finished run of the same range and profile, its inventory.json unreadable: the
    last thing `analyse` does is diff against that record, so a rebuild of `run_dir` now fails part
    way through — after it has written the run's own inventory.json."""
    previous = site_runs / f"20261111_{run_dir.name.split('_')[1]}"
    shutil.copytree(run_dir, previous)
    (previous / "inventory.json").write_text("{ torn")
    return previous


def test_item20_a_rebuild_whose_analysis_failed_exits_1_older_inventory_or_not(site, tmp_path,
                                                                              capsys):
    """Item 20: the run folder predates the rebuild, so `inventory.json` being there says only that
    some analysis happened at some point — and a torn one in the run being diffed against is a
    failed analysis, which used to reach the caller as a generic `scan:` refusal (exit 2)."""
    run_dir = imported_run(tmp_path)
    plant_torn_previous(run_dir.parent, run_dir)
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 1
    err = capsys.readouterr().err
    assert "analysis failed" in err and "Traceback" not in err
    # the analysis got as far as rewriting this run's own record before the diff failed
    assert json.loads((run_dir / "inventory.json").read_text())


def test_item20_an_import_whose_analysis_failed_exits_1(site, tmp_path, capsys):
    newest = imported_run(tmp_path)                  # the newest earlier run is the diff's source
    (newest / "inventory.json").write_text("{ torn")
    capsys.readouterr()
    assert cli.main(["import-harness", str(tmp_path / "harness"), "--site", SITE,
                     "--range", "192.0.2.0/24", "--scanner-ip", "192.0.2.83",
                     "--started", "2026-11-12T14:50:00+05:30"]) == 1
    err = capsys.readouterr().err
    assert "analysis failed" in err and "Traceback" not in err
    assert newest.is_dir()                            # the run it diffed against is left alone


def test_item20_a_rebuild_that_finished_still_exits_0_and_prints_the_summary(site, tmp_path,
                                                                           capsys):
    run_dir = imported_run(tmp_path)
    (run_dir / "inventory.json").unlink()                     # a rebuild is what rewrites this
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert f"run {run_dir.name}" in capsys.readouterr().out


def test_rebuild_rederives_versions_json_from_versions_xml(site, tmp_path, capsys):
    """versions.json written before the cpes/version keys existed: a rebuild parses versions.xml
    again with the current parser, so the vulns step and the CVE section see the cpes."""
    run_dir = imported_run(tmp_path)
    (run_dir / "versions.xml").write_text(nmap_xml(xhost(
        "192.0.2.10", ports=xport(22, "http", "WidgetD", version="1.0",
                                  cpes=["cpe:/a:example:widgetd:1.0"]))))
    (run_dir / "versions.json").write_text(json.dumps({"192.0.2.10": {"ports": [
        {"port": 22, "proto": "tcp", "service": "http", "product": "WidgetD 1.0",
         "scripts": {}, "cert_sha1": None}], "hostscripts": {}}}))    # an old record: no cpes
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    ports = json.loads((run_dir / "versions.json").read_text())["192.0.2.10"]["ports"]
    assert [p["cpes"] for p in ports] == [["cpe:/a:example:widgetd:1.0"]]
    assert ports[0]["version"] == "1.0"

    (run_dir / "versions.xml").write_text("<nmaprun><host>")          # unreadable: derive raises
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert json.loads((run_dir / "versions.json").read_text())["192.0.2.10"]["ports"] == ports


def test_rebuild_of_an_m1_run_asks_for_the_site(tmp_path, capsys):
    run = tmp_path / "20261112_145000"                       # an M1 run.json: no site key at all
    run.mkdir()
    (run / "run.json").write_text(json.dumps({
        "id": run.name, "range": "192.0.2.0/24", "profile": "quick",
        "started": "2026-11-12T14:50:00+05:30", "scanner_ip": "192.0.2.83", "privileged": True,
        "stages": {}, "state": "done", "finished": "2026-11-12T15:00:00+05:30"}))
    assert cli.main(["rebuild", str(run)]) == 2
    err = capsys.readouterr().err
    assert "--site" in err and "Traceback" not in err


def test_rebuild_reports_a_missing_run_json_as_a_message(tmp_path, capsys):
    assert cli.main(["rebuild", str(tmp_path)]) == 2    # no run.json: FileNotFoundError, not a traceback
    err = capsys.readouterr().err
    assert err.startswith("scan:") and "Traceback" not in err


def test_summary_without_analysis_says_so(tmp_path):
    want = f"run {tmp_path.name}: analysis produced no inventory (see run.json)"
    assert cli.summary(tmp_path) == want
    (tmp_path / "inventory.json").write_text("[]")      # findings.json still missing
    assert cli.summary(tmp_path) == want


def write_analysis(run_dir, devices):
    (run_dir / "inventory.json").write_text(json.dumps(devices))
    (run_dir / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))


def test_summary_says_wazuh_was_not_checked(tmp_path):
    write_analysis(tmp_path, [{"id": "192.0.2.5", "ips": ["192.0.2.5", "192.0.2.6"],
                               "wazuh": None, "wazuh_checked": False}])
    line = cli.summary(tmp_path).splitlines()[0]
    assert line.endswith("· SIEM agents not checked")
    assert "with active SIEM agent" not in line


def test_summary_counts_agents_when_wazuh_was_checked(tmp_path):
    write_analysis(tmp_path, [{"id": "192.0.2.5", "ips": ["192.0.2.5", "192.0.2.6"],
                               "wazuh": {"id": "6"}, "wazuh_checked": True},
                              {"id": "192.0.2.7", "ips": ["192.0.2.7"], "wazuh": None}])
    line = cli.summary(tmp_path).splitlines()[0]        # the second device has no key: checked
    assert line.endswith("· with active SIEM agent 1 devices / 2 addresses")


def run_state(stages, state="done"):
    return RunState(id="20261112_145000", range="192.0.2.0/24", profile="quick",
                    started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.83",
                    privileged=True, stages=stages, state=state)


def test_exit_code_is_one_for_a_failed_stage_or_a_stop():
    assert cli.exit_code(run_state({"ports": StageState(state="failed"),
                                    "analyse": StageState(state="done")})) == 1
    assert cli.exit_code(run_state({"ports": StageState(state="stopped")},
                                   state="stopped")) == 1
    assert cli.exit_code(run_state({"discover": StageState(state="done"),
                                    "web": StageState(state="skipped"),
                                    "analyse": StageState(state="done")})) == 0


# --- scan report ---------------------------------------------------------------------------------

def _analysed_run(tmp_path, site_name=SITE) -> Path:
    run_dir = tmp_path / "runs" / site_name / "20261112_140000"
    run_dir.mkdir(parents=True)
    RunState(id="20261112_140000", range=RANGE, profile="quick", started="2026-11-12T14:00:00+05:30",
             scanner_ip="192.0.2.6", privileged=False, stages={}, state="done",
             finished="2026-11-12T14:05:00+05:30", site=site_name).save(run_dir)
    (run_dir / "inventory.json").write_text("[]", encoding="utf-8")
    (run_dir / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    return run_dir


def _fake_print(monkeypatch):
    def fake(html_path, pdf_path, chrome=None, **kw):
        pdf_path.write_bytes(b"%PDF-1.4 fake")
        return pdf_path
    monkeypatch.setattr(cli.report, "render_pdf", fake)


def test_report_writes_page_and_pdf_and_prints_both_paths(site, tmp_path, monkeypatch, capsys):
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir)]) == 0
    out = capsys.readouterr().out
    assert (run_dir / "report.html").is_file() and (run_dir / "report.pdf").is_file()
    assert str(run_dir / "report.html") in out and str(run_dir / "report.pdf") in out


def test_report_refuses_another_sites_name(site, tmp_path, monkeypatch, capsys):
    run_dir = _analysed_run(tmp_path)
    _fake_print(monkeypatch)
    assert cli.main(["report", str(run_dir), "--site", "other"]) == 2
    assert not (run_dir / "report.html").exists()


def test_report_of_a_run_never_analysed_is_exit_2_with_the_reason(site, tmp_path, monkeypatch, capsys):
    run_dir = _analysed_run(tmp_path)
    (run_dir / "inventory.json").unlink()
    assert cli.main(["report", str(run_dir)]) == 2
    assert "run analysis first" in capsys.readouterr().err


def test_the_stages_see_the_probed_inventory(site, monkeypatch):
    """A stage chooses naabu or nmap, httpx or not, from the same probed inventory the guard's
    paths came from, so a rejected binary is a fallback or a skip, never a guard refusal."""
    infos = dict(INFOS, naabu=tools.ToolInfo("naabu", "/opt/naabu", False, None,
                                             "not naabu: identity check failed"))
    monkeypatch.setattr(cli.tools, "inventory", lambda search=None, probe=False: dict(infos))
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert seen["ctx"].tools == infos


def test_baseline_notes_netexec_anonymous_login_when_smb_is_in_the_run(tmp_path, monkeypatch):
    """nxc tries one anonymous SMB login per host; the scan-window log has to say so, on its
    own, whenever the smb stage is part of the run (standard and full). A quick run does not
    run smb and must not claim it did."""
    baseline_file = tmp_path / "known-context.md"
    site = use_site(tmp_path, monkeypatch, baseline_file=baseline_file)
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard"]) == 0
    text = baseline_file.read_text()
    window = next(l for l in text.splitlines() if f"run {seen['state'].id} " in l)
    assert "profile standard" in window
    note = next(l for l in text.splitlines() if "anonymous" in l.lower())
    assert note.startswith("  ")
    assert "NetExec" in note and "SMB" in note
    # a quick run on the same site writes no such note
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "quick"]) == 0
    quick_lines = [l for l in baseline_file.read_text().splitlines()
                   if "profile quick" in l or (l.startswith("  ") and "anonymous" in l.lower())]
    # the standard note is still there, but no new note was added after the quick window
    windows = [i for i, l in enumerate(baseline_file.read_text().splitlines())
               if "profile quick" in l]
    assert windows
    after = baseline_file.read_text().splitlines()[windows[-1] + 1:] if windows else []
    # the next line after the quick window is not a NetExec note (it may be empty/end)
    assert not any("anonymous" in l.lower() and l.startswith("  ") for l in after[:1])


def test_a_run_plans_the_vulns_step_between_the_scan_stages_and_analyse(site, monkeypatch):
    """m5b integration: every run looks its services up in the local KB (siem: none included)."""
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    names = list(json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"])
    assert names[names.index("vulns") + 1] == "analyse" and seen["ctx"].siem is None


def test_run_json_records_the_engagement_ranges_the_scope_was_narrowed_to(site, monkeypatch):
    """Fleet coverage: a rebuild re-narrows by these, so it classifies agents as the run did."""
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["ranges"] == [COVERS]
    assert [str(n) for n in seen["ctx"].scope.limit] == saved["ranges"]


def test_item5_the_stage_context_carries_the_approved_scope_hash(site, monkeypatch):
    """Incremental web binds its baseline to the approval: the stages see run.json's scope_sha256."""
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["scope_sha256"] and seen["ctx"].scope_sha256 == saved["scope_sha256"]
