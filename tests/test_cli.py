"""The CLI: sites, the engagement gate, per-site run folders, the console run-id hooks, the
engagement commands, `scan doctor` and `scan stats`'s per-rule counts.

Synthetic data only (documentation ranges); no real network, no real tools.
"""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from helpers import nmap_xml, plant_run, tool_infos, xhost, xport, xscript
from scanengine import analyse, cli, doctor, engagement, environment, guard as guard_mod, oui, tools, webcarry
from scanengine.engagement import Credentialed, load_engagement, new_engagement
from scanengine.environment import ENV_FILE, Probes
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.nuclei_pass_b import PASS_B_AS_RULE
from scanengine.rulestats import STATS_FILE
from scanengine.run import RUN_ID_RE, RUN_SCHEMA, RunState, StageState
from scanengine.site import load_site, scope_sha256
from scanengine.sitelock import LOCK_FILE
from scanengine.vulnkb.update import ALL_FEEDS
from test_analyst_prompt import OFF_SITE, FakeTransport, _wire, no_socket  # noqa: F401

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
# The fake host every run test starts on: every tool a stage calls found, nmap with raw sockets.
# `scan run` now asks this host what its selected stages can run (`scanengine/doctor.py`: the gate,
# decision E1), and a tool no selected stage can do without is a refusal — so the host these tests
# share is one that can run a scan, and a test about a tool that is missing says so itself, with
# `infos=` or with `NO_TOOLS` beside it.
INFOS = {name: tools.ToolInfo(name, f"/usr/bin/{name}", name == "nmap") for name in tools.BINARIES}
# The same host with nothing installed, for the test that reads the two tools it does have.
NO_TOOLS = {name: tools.ToolInfo(name, None, False) for name in tools.BINARIES}


def plant_oui(path: Path) -> Path:
    """A vendor table at `path`, fetched now: `scan update-oui` writes the file and records nothing
    else (`scanengine/cli.py:507-517`), so the mtime is the only thing saying when it arrived, and
    the doctor ages it from exactly that (`scanengine/doctor.py`: `_oui_check`)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('RegId,Assigned,Name\n00-11-22,"MA-L",Lab Org\n', encoding="utf-8")
    return path


def plant_env(site_dir: Path, *, age_hours: int = 0, unconfirmed=()) -> environment.Descriptor:
    """This site's `env.json`, written through the module's own writer: one fact per kind
    (`scanengine/environment.py:41-42`), detected `age_hours` before the real clock — the instant
    `scan doctor` counts its ages from — every kind confirmed except the ones this test names, and an
    operator to have run the detection."""
    now = datetime.now().astimezone()
    facts = {kind: environment.Fact(kind=kind, value={"planted": kind}, source=f"planted:{kind}",
                                    confirmed=kind not in unconfirmed)
             for kind in environment.KINDS}
    d = environment.Descriptor(version=environment.DESCRIPTOR_VERSION, site=Path(site_dir).name,
                               detected_at=(now - timedelta(hours=age_hours)).isoformat(
                                   timespec="seconds"),
                               operator="ada", facts=facts)
    environment.write(Path(site_dir), d)
    return d


HOST_SCOPES = {**SCOPE_FILES, "scope.hosts": "*.example.com\n"}   # a site that also approves names
HOST = "a.example.com"                    # a name scope.hosts allows, and an approval can carry
NAME = "app.example.com"                  # a name target an approval covers
GONE = "gone.example.com"                 # ... and one no A record answers for
NAME_IP = "192.0.2.3"                     # the only answer the injected resolver ever gives


def make_site(root: Path, name: str = SITE, scopes: dict | None = None,
              baseline_file: Path | None = None, timezone: str = "Asia/Kolkata",
              siem: dict | None = None, with_env: bool = True, unconfirmed=(),
              ports: dict | None = None, no_deny_list: str | None = None,
              analyst: dict | None = None) -> Path:
    """Write a minimal site folder (spec §8b) under root and return it.

    `scan doctor` reads a whole site folder, so the folder is one a clean host has nothing to name:
    a templates tree of its own, planted inside it, and — unless `with_env=False` says otherwise, as
    a `--detect` test needs — an `env.json` detected now with every kind confirmed but the ones
    `unconfirmed` names. The approval is **not** planted, because half of this file is about a site
    with none, or with a broken one; those tests write it with `approve`. `timezone` and `siem` are
    for the tests reading a refusal or a probe. `ports` is the site's optional `ports:` block,
    `no_deny_list` its optional `no_deny_list:` (ONE-LIST #13: a site that excludes nothing)."""
    d = Path(root) / name
    d.mkdir(parents=True)
    tree = d / "templates"                       # the tree site.yml points nuclei at
    tree.mkdir()
    (tree / "tech-detect.yaml").write_text("id: tech-detect\nseverities:\n- info\n",
                                           encoding="utf-8")
    (tree / "templates-checksum.txt").write_text("tech-detect.yaml:0123abcd\n",   # NEXT 355: installed now
                                                 encoding="utf-8")
    cfg = {"name": name, "display_name": "Lab Org", "timezone": timezone,
           "siem": siem or {"type": "none"}, "nuclei_templates": str(tree),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if baseline_file is not None:
        cfg["baseline_file"] = str(baseline_file)
    if ports is not None:
        cfg["ports"] = ports
    if no_deny_list is not None:
        cfg["no_deny_list"] = no_deny_list
    if analyst is not None:
        cfg["analyst"] = analyst
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in (SCOPE_FILES if scopes is None else scopes).items():
        (d / fname).write_text(text, encoding="utf-8")
    if with_env:
        plant_env(d, unconfirmed=unconfirmed)
    return d


def use_site(tmp_path, monkeypatch, load=True, infos=None, **over):
    """Sites, runs, config, tools, the vendor table and local addresses all faked: only the gate is
    real. load=False keeps the site broken (a bad scope line, a bad timezone) so the CLI is the first
    to read it. `infos` is the tool inventory this host has, which is how a `doctor` test decides
    which stage can and cannot run; the rest of the file uses the module's `INFOS`. The vendor table
    moves to a file planted under tmp_path — `oui.DEFAULT_OUI` is the path `scan update-oui` writes
    and the one the doctor ages, so a check about it never reads this machine's."""
    d = make_site(tmp_path / "sites", **over)
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "sites"))
    monkeypatch.setattr(cli, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(cli, "local_ips", lambda: set())        # this host excludes no address
    monkeypatch.setattr(cli.tools, "inventory",
                        lambda search=None, probe=False: dict(INFOS if infos is None else infos))
    monkeypatch.setattr(oui, "DEFAULT_OUI", plant_oui(tmp_path / "oui.csv"))
    config = tmp_path / "config"                                # product rules.yml + profiles.yml
    shutil.copytree(cli.CONFIG, config)
    monkeypatch.setattr(cli, "CONFIG", config)
    return load_site(SITE, root=tmp_path / "sites") if load else None


@pytest.fixture
def site(tmp_path, monkeypatch):
    return use_site(tmp_path, monkeypatch)


def approve(site, ranges=(COVERS,), profiles=("quick",), start=None, end=None, hosts=()) -> Path:
    """Write an engagement whose window holds the real clock, as the gate reads it."""
    return new_engagement(site, EID, APPROVER[0], APPROVER[1], APPROVER[2], list(ranges),
                          list(profiles), start or NOW - timedelta(days=1),
                          end or NOW + timedelta(days=1), NOW.date(), hosts=list(hosts))


def run_args(*more):
    return ["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
            "--profile", "quick", "--no-baseline", *more]


def target_args(names, *more):
    """`scan run` at name targets rather than a range: one --target each, the order they were said."""
    args = ["run", "--site", SITE, "--engagement", EID, "--profile", "quick", "--no-baseline"]
    for name in names:
        args += ["--target", name]
    return [*args, *more]


@pytest.fixture
def app(tmp_path, monkeypatch):
    """A site whose scope.hosts approves names, a hosts-only approval covering NAME and GONE, and
    a resolver that answers for NAME alone: nothing in a name run asks DNS anything."""
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    approve(site, ranges=[], hosts=(NAME, GONE))
    monkeypatch.setattr(cli, "resolver", lambda name: [NAME_IP] if name == NAME else [])
    return site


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


def test_the_unknown_stage_line_offers_only_the_stages_shown_while_tiers_are_off(site, tmp_path, monkeypatch, capsys):
    """NEXT 343 T8 review r1 n2: the `choose from` list is the stages a run may choose now, so it does not name
    `fragile` while the tiers are off (choosing it would be refused a few lines below). T11: patched off."""
    from scanengine import tiers
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    assert cli.main(run_args("--stages", "discover,ghost")) == 2
    err = capsys.readouterr().err
    shown_now = ", ".join(s for s in cli.STAGE_ORDER if s != "fragile")
    assert f"unknown stage 'ghost'; choose from {shown_now}" in err
    assert ", fragile" not in err


def test_run_refuses_a_stage_its_profile_does_not_run(site, tmp_path, monkeypatch, capsys):
    """SAFE1: a `quick` approval is an approval for quick's stages. `--stages versions` under
    `--profile quick` is a stage nobody approved, refused before the gate, the run folder and the
    first packet, in a line that names the stage, the profile and the profiles.yml field."""
    approve(site)                                          # quick is approved: only the stage is wrong
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--stages", "discover,versions")) == 2
    err = capsys.readouterr().err
    assert "'versions'" in err and "'quick'" in err and "profiles.yml: quick: stages" in err
    refusals = [line for line in err.splitlines() if line.startswith("stage '")]
    assert len(refusals) == 1 and refusals[0].startswith("stage 'versions'")   # discover is quick's own
    assert seen == {} and not (tmp_path / "runs").exists()


def test_run_help_says_stages_must_be_a_subset_of_the_profiles(capsys):
    """SAFE1 follow-up: `scan run --help` and the module docstring say what the gate enforces, so an
    operator reads the rule before the refusal teaches it."""
    with pytest.raises(SystemExit):
        cli.main(["run", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "subset of --profile's stages" in out
    assert "subset of --profile's stages" in " ".join(cli.__doc__.split())


def test_run_allows_a_subset_of_its_profiles_stages(site, monkeypatch):
    """SAFE1: narrowing is allowed — `standard` with `--stages ports,web` runs exactly those."""
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--stages", "ports,web", "--no-baseline"]) == 0
    names = list(json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"])
    assert "ports" in names and "web" in names
    assert not {"versions", "smb", "tls", "ssh"} & set(names)


def test_run_records_the_fragile_settings_this_run_resolved(site, monkeypatch):
    """NEXT 343 T8 review r0 nit 4 (the T9 seam): run.json `fragile_settings` is T9's own record() of the settings the CLI
    resolved for this run (site, engagement cap and --fragile), written before the guard is built."""
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["fragile_settings"] == {
        "mode": "leave-alone", "said": {"site": "leave-alone", "engagement": None, "cli": None},
        "fragile_deep": [], "fragile_ot_light": False, "fragile_budget_minutes": 5, "error": None}


def test_the_standard_run_plans_no_fragile_row_while_the_tiers_are_off(site, monkeypatch):
    """m1(a): MF-2's CLI half (review r1 Minor m1). With the tiers off, a standard-profile run's first run.json save holds
    the profile's stages minus `fragile`, plus the post stages. Mutant A2 (the CLI filter removed) keeps the `fragile`
    row here, which the console's live page can show until the pipeline pops it. T11: the tiers are on, so the flag is
    monkeypatched off to keep testing shadow mode."""
    from scanengine import tiers
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 0
    profile = engagement.load_profiles(cli.CONFIG / "profiles.yml")["standard"]["stages"]
    expected = [s for s in profile if s != "fragile"] + ["vulns", "analyse", *cli.POST_STAGES]
    stages = list(json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"])
    assert stages == expected and "fragile" not in stages


def test_a_hand_typed_fragile_stage_is_refused_while_the_tiers_are_off(site, monkeypatch, capsys):
    """m1(b): a hand-written `--stages ...,fragile` is refused, never silently narrowed. Mutant A3 (the refusal removed)
    keeps the stage and the run goes on, so this fails. T11: the flag is monkeypatched off (shadow mode)."""
    from scanengine import tiers
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    approve(site, profiles=("quick", "standard"))
    stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--stages", "ports,fragile", "--no-baseline"]) == 2
    assert "fragile tiers are off (shadow mode): no fragile stage" in capsys.readouterr().err


def test_with_the_tiers_on_the_form_offers_fragile_and_the_cli_keeps_it(site, monkeypatch):
    """m1(c), the "row comes back with T11" claim: with FRAGILE_TIERS_ON on, the form offers the `fragile` box again and
    the CLI keeps a profile's `fragile` stage, so run.json plans it once more."""
    from app import web_scans
    from scanengine import tiers
    approve(site, profiles=("quick", "standard"))
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    assert "fragile" in web_scans._shown_stages()
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 0
    assert "fragile" in json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"]


def test_run_refuses_winreg_typed_into_stages_without_a_credentialed_clause(
        site, tmp_path, monkeypatch, capsys):
    """M6b-win Task 8: the winreg stage is never an accident. Typed into --stages on an engagement
    with no credentialed clause, the run is refused before its folder with the gate's sentence."""
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--stages", "discover,ports,smb,winreg",
                     "--no-baseline"]) == 2
    err = capsys.readouterr().err
    assert f"engagement {EID} has no credentialed clause with smb-registry" in err
    assert "the winreg stage cannot run" in err
    assert seen == {} and not (tmp_path / "runs").exists()


def test_the_standard_profile_is_not_a_credentialed_ask(site, monkeypatch):
    """M6b-win Task 8 / review F1: winreg sits in standard's own list, so coming from the profile it
    never asks for a credentialed clause — an engagement written before the clause existed runs
    unchanged, and the stage skips itself when the run reaches it."""
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 0
    assert "winreg" in json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"]


def test_the_console_standard_default_starts_a_clauseless_engagement(site, monkeypatch):
    """must-fix 1 (P7): the console always hands the form's checked stages to the engine as
    `--stages` (app/manager.py), and that is how the engine hears a credentialed ask. The form's
    default for standard therefore leaves winreg out on an engagement without the clause, so the
    console's own default run starts (exit 0) instead of dying in its engine log with the gate's
    sentence — the same engagement a typed `--stages …,winreg` is refused on (the test above)."""
    from app import web_scans
    approve(site, profiles=("quick", "standard"))
    seen = stub_pipeline(monkeypatch)
    form = web_scans._default_stages("standard")              # the stages the form checks by default
    assert "winreg" not in form
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--stages", ",".join(form),
                     "--no-baseline"]) == 0
    assert "winreg" not in json.loads((seen["ctx"].run_dir / "run.json").read_text())["stages"]


def test_a_site_cred_block_and_its_approved_hosts_reach_the_run(tmp_path, monkeypatch):
    """M6b-win Task 8: the loaded site credential, this run's approval and the hosts that clause
    approves at run time are all in the context before a stage runs — the stage reads the first two
    and the guard refuses a credentialed call to any host the third does not hold."""
    use_site(tmp_path, monkeypatch, load=False)
    site_yml = tmp_path / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(site_yml.read_text())
    secret = tmp_path / "secrets" / "win-cred"
    secret.parent.mkdir()
    secret.write_text("S3cret-planted-pw\n")              # pragma: allowlist secret
    secret.chmod(0o600)
    cfg["cred"] = {"user": "scan-svc", "domain": "LAB", "secret_file": str(secret)}
    site_yml.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    site = load_site(SITE, root=tmp_path / "sites")
    new_engagement(site, EID, APPROVER[0], APPROVER[1], APPROVER[2], [COVERS], ["standard"],
                   NOW - timedelta(days=1), NOW + timedelta(days=1), NOW.date(),
                   credentialed=Credentialed(hosts=("192.0.2.20/32",),
                                             methods=("smb-registry",)))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", RANGE,
                     "--profile", "standard", "--no-baseline"]) == 0
    ctx = seen["ctx"]
    assert ctx.creds.user == "scan-svc"
    assert ctx.engagement.id == EID
    assert ctx.guard.ctx.cred_hosts == frozenset({"192.0.2.20"})


def test_run_refuses_a_range_outside_the_site_scope(site, tmp_path, capsys):
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "198.51.100.0/24",
                     "--profile", "quick", "--no-baseline"]) == 2
    assert "not inside scope.allow" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_range_with_host_bits_before_any_stage_runs(site, tmp_path, capsys):
    """ONE-LIST #12: a range is a network, and a run reads it strictly before a run folder, a stage
    or a packet. 192.0.2.5/28 widens to 192.0.2.0/28, which the approval does cover, so the only
    thing this run can be refused for is the widening — said with both spellings, the same sentence
    a scope file's line gets (`scanengine/scope.py:host_bits_refusal`)."""
    approve(site)
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--range", "192.0.2.5/28",
                     "--profile", "quick", "--no-baseline"]) == 2
    err = capsys.readouterr().err
    assert "--range: 192.0.2.5/28 has host bits set" in err
    assert "write 192.0.2.0/28 (the network) or 192.0.2.5/32 (one host)" in err
    assert "Traceback" not in err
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


def test_a_wazuh_site_run_vets_its_ssh_call_through_the_run_guard(tmp_path, monkeypatch):
    """GUARD-W: the run's guard knows the site's siem.host, and the run's SIEM connector vets and
    audits its ssh call through that guard, not around it. Nothing is asked of a manager here."""
    site = use_site(tmp_path, monkeypatch,
                    siem={"type": "wazuh", "host": SIEM_HOST,
                          "credential_file": str(tmp_path / "ssh-pass")})
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    ctx = seen["ctx"]
    assert ctx.guard.siem_host == SIEM_HOST
    assert ctx.siem.runner.vet == ctx.guard.vet_siem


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
    privilege for every tool that was found — nothing for one that was not. A two-tool host, so the
    gate lets the run start on nmap and the nuclei the web stage can test with."""
    infos = dict(NO_TOOLS,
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
    infos = dict(NO_TOOLS, nmap=tools.ToolInfo("nmap", "/usr/bin/nmap", True, "7.92"),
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


def test_scan_tools_says_busy_for_a_tool_it_could_not_confirm_in_time(monkeypatch, capsys):
    """NEXT 393: `scan tools` marks a timed-out probe BUSY, not REJECTED, with the plain reason."""
    infos = dict(NO_TOOLS, nxc=tools.ToolInfo("nxc", "/usr/bin/nxc", False, None,
                                              tools.TIMED_OUT.format(name="nxc"), timed_out=True),
                 httpx=tools.ToolInfo("httpx", "/usr/bin/httpx", False, None,
                                      "not httpx: identity check failed"))
    monkeypatch.setattr(cli.tools, "inventory", lambda search=None, probe=False: dict(infos))
    assert cli.main(["tools"]) == 0
    out = capsys.readouterr().out.splitlines()
    nxc = next(l for l in out if l.startswith("nxc "))
    httpx = next(l for l in out if l.startswith("httpx "))
    assert "BUSY" in nxc and "REJECTED" not in nxc
    assert "could not confirm nxc in time: the machine is busy; try again" in nxc
    assert nxc.count("if a quiet machine still says this, run /usr/bin/nxc --help by hand") == 1
    assert "by hand" not in httpx                    # a wrong binary is replaced, not checked by hand
    assert "REJECTED" in httpx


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


@pytest.mark.parametrize("run_id", ["20261124_120000-" + "1" * 130,          # NEXT 73: over 128
                                    "\uff12\uff10\uff12\uff16\uff11\uff11\uff12\uff14_120000"])  # fullwidth digits
def test_run_refuses_a_run_id_the_console_could_not_open(site, tmp_path, capsys, run_id):
    approve(site)
    assert cli.main(run_args("--run-id", run_id)) == 2
    assert "is not a run id" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_run_refuses_a_run_id_with_a_trailing_newline(site, tmp_path, capsys):
    # the console's manager calls `scan run --run-id` directly: a full match, never `^...$` + "\n"
    approve(site)
    assert cli.main(run_args("--run-id", "20261112_145000\n")) == 2
    assert "is not a run id" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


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
    # SAFE3: a run folder the console named is still the client's data, owner-only like one
    # new_run_dir named (umask 022 alone would leave it 0755, readable by every local account)
    assert stat.S_IMODE(run_dir.stat().st_mode) == 0o700


@pytest.mark.skipif(not Path("/proc/sys/kernel/random/boot_id").is_file(), reason="no procfs: no start record")
def test_the_engine_writes_its_start_record_beside_engine_pid(site, tmp_path, monkeypatch):
    """csec F8: beside engine.pid (never inside it) the engine writes engine.start, `<pid> <start ticks> <boot id>`,
    owner-only, from its own /proc/self/stat field 22 (read here on its own, after the last ')')."""
    approve(site)
    stub_pipeline(monkeypatch)
    assert cli.main(run_args("--run-id", "20261112_145000")) == 0
    run_dir = tmp_path / "runs" / SITE / "20261112_145000"
    ticks = int(Path(f"/proc/{os.getpid()}/stat").read_bytes().rsplit(b")", 1)[1].split()[19])
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    record = run_dir / "engine.start"
    assert record.read_text() == f"{os.getpid()} {ticks} {boot}\n"
    assert stat.S_IMODE(record.lstat().st_mode) == 0o600
    assert (run_dir / "engine.pid").read_text() == f"{os.getpid()}\n"     # its format is unchanged


def test_a_start_record_the_engine_cannot_write_never_stops_the_run(site, tmp_path, monkeypatch, capsys):
    """csec F8 nit 5: a failed engine.start write (OSError, ValueError) is a stderr line; the run goes on."""
    approve(site)
    stub_pipeline(monkeypatch)

    def fails(path, pid):
        raise OSError(28, "No space left on device (test)")

    monkeypatch.setattr(cli.startrecord, "write_record", fails)
    assert cli.main(run_args("--run-id", "20261112_145000")) == 0
    run_dir = tmp_path / "runs" / SITE / "20261112_145000"
    assert (run_dir / "engine.pid").is_file() and not os.path.lexists(run_dir / "engine.start")
    assert "no engine.start written" in capsys.readouterr().err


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


def test_engagement_new_writes_hosts_from_the_cli(tmp_path, monkeypatch, capsys):
    """--hosts, and no --ranges at all: a name is approved from the command line the way a range
    is, and the file the tool writes reads back through the engine's own loader."""
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    assert cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                     "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                     "--approver-email", APPROVER[2], "--hosts", "a.example.com,b.example.com",
                     "--profiles", "quick,standard", "--from", FROM_ISO, "--to", TO_ISO]) == 0
    written = capsys.readouterr().out.strip()
    f = site.dir / "engagements" / f"{EID}.yml"
    assert written == str(f) and f.is_file()
    assert load_engagement(site, EID).hosts == (HOST, "b.example.com")     # sorted, normalised


def test_engagement_new_writes_sector_and_frameworks_from_the_cli(site, capsys):
    """D-12: the compliance fields reach the approval from the command line the operator uses."""
    assert cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                     "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                     "--approver-email", APPROVER[2], "--ranges", COVERS, "--profiles", "quick",
                     "--from", FROM_ISO, "--to", TO_ISO, "--sector", "Banking",
                     "--frameworks", "SEBI CSCRF,CERT-In"]) == 0
    eng = load_engagement(site, EID)
    assert eng.sector == "Banking" and eng.frameworks == ("CERT-In", "SEBI CSCRF")


def test_engagement_new_with_neither_ranges_nor_hosts_is_refused(tmp_path, monkeypatch, capsys):
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    assert cli.main(["engagement", "new", "--site", SITE, "--id", EID,
                     "--approver-name", APPROVER[0], "--approver-role", APPROVER[1],
                     "--approver-email", APPROVER[2], "--profiles", "quick",
                     "--from", FROM_ISO, "--to", TO_ISO]) == 2
    err = capsys.readouterr().err
    assert "at least one of" in err and "Traceback" not in err
    assert len(err.strip().splitlines()) == 1                # one line, like every other refusal
    assert not (site.engagements_dir() / f"{EID}.yml").exists()


def test_engagement_check_accepts_a_host(tmp_path, monkeypatch, capsys):
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    approve(site, ranges=[], hosts=(HOST,))
    capsys.readouterr()
    assert cli.main(["engagement", "check", "--site", SITE, "--id", EID,
                     "--host", HOST, "--profile", "quick"]) == 0
    assert capsys.readouterr().out.strip() == "OK"
    # nope.example.com is a name scope.hosts allows; this approval is what does not cover it
    assert cli.main(["engagement", "check", "--site", SITE, "--id", EID,
                     "--host", "nope.example.com", "--profile", "quick"]) == 2
    got = capsys.readouterr()
    assert f"host nope.example.com is not covered by engagement {EID}" in got.err
    assert "OK" not in got.out


# --- import-harness and rebuild ------------------------------------------------

def test_import_harness_writes_under_the_site(site, tmp_path):
    harness = make_harness(tmp_path)
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    devices = json.loads((run_dir / "inventory.json").read_text())
    assert [d["ips"] for d in devices] == [["192.0.2.10", "192.0.2.11"]]
    assert devices[0]["role"] == "network-device"     # NEXT 308: 00:09:0f is Fortinet's OUI, and the host has SSH (22)
    assert json.loads((run_dir / "run.json").read_text())["site"] == SITE
    assert "devices 1" in cli.summary(run_dir)


def test_next361_an_imported_nuclei_jsonl_loses_the_raw_exchange(site, tmp_path):
    """NEXT 361 r1 (critical r0 SHOULD-1): a harness run from before -omit-raw holds each hit's raw request, response
    and curl command; the import copies its nuclei.jsonl into a run that can become a carry baseline, so it is scrubbed."""
    harness = make_harness(tmp_path)
    raw = {"template-id": "t", "info": {"name": "n", "severity": "info"}, "ip": "192.0.2.10",
           "matched-at": "http://192.0.2.10:80/", "request": "GET / HTTP/1.1\r\nCookie: SECRET\r\n\r\n",
           "response": "HTTP/1.1 200 OK\r\n\r\nSECRET", "curl-command": "curl -H 'X-Auth: SECRET' http://192.0.2.10:80/"}
    (harness / "nuclei.jsonl").write_text(json.dumps(raw) + "\n")
    assert cli.main(["import-harness", str(harness), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    got = json.loads((run_dir / "nuclei.jsonl").read_text())
    assert "SECRET" not in json.dumps(got) and got["template-id"] == "t" and got["matched-at"] == "http://192.0.2.10:80/"
    assert json.loads((harness / "nuclei.jsonl").read_text()) == raw       # RUNS-KEEP-1N: the source is never scrubbed


@pytest.mark.parametrize("ends", ["done", "raises"])
def test_next361_the_run_end_sweeps_the_runs_own_nuclei_files(site, monkeypatch, ends):
    """NEXT 361 r1 (pen SHOULD-2): a call whose own scrub never ran left its listed file raw; `scan run` sweeps the run's
    list when the pipeline returns or raises."""
    approve(site)
    raw = {"template-id": "t", "info": {"name": "n"}, "matched-at": "http://192.0.2.10:80/",
           "curl-command": "curl -H 'X-Auth: SECRET' http://192.0.2.10:80/"}

    def during(ctx):
        (ctx.run_dir / "nuclei-pass-a.jsonl").write_text(json.dumps(raw) + "\n")
        (ctx.run_dir / "nuclei-outputs").write_text("nuclei-pass-a.jsonl\n")
        if ends == "raises":
            raise RuntimeError("stage crashed")
    seen = stub_pipeline(monkeypatch, during=during)
    if ends == "raises":
        with pytest.raises(RuntimeError):
            cli.main(run_args())
    else:
        assert cli.main(run_args()) == 0
    assert "SECRET" not in (seen["ctx"].run_dir / "nuclei-pass-a.jsonl").read_text()


def test_next495_the_run_end_kills_a_live_capture_even_when_the_pipeline_raises(site, monkeypatch):
    """C1: cli's finally calls kill_listen_left on the exception path too; the method's own test alone cannot see the
    call being dropped."""
    approve(site)
    calls = []
    monkeypatch.setattr(cli.Guard, "kill_listen_left", lambda self: calls.append(1))
    monkeypatch.setattr(cli.Guard, "sweep_nuclei_raw", lambda self, **kw: None)

    def boom(*_a, **_k):
        raise RuntimeError("pipeline crashed")

    monkeypatch.setattr(cli, "run_pipeline", boom)
    with pytest.raises(RuntimeError):
        cli.main(run_args())
    assert calls == [1]


def test_next495_a_kill_listen_left_error_never_skips_the_raw_sweep(site, monkeypatch):
    """NIT 8: its LISTEN-LEFT audit append can raise; the NEXT 361 raw sweep still runs."""
    approve(site)

    def kill(_self):
        raise OSError("audit append")

    monkeypatch.setattr(cli.Guard, "kill_listen_left", kill)
    swept = []
    monkeypatch.setattr(cli.Guard, "sweep_nuclei_raw", lambda self, **kw: swept.append(kw))
    stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 2                   # the CLI's own (ValueError, OSError) refusal line
    assert swept == [{"running_too": True}]


def test_next495_the_listener_tool_rows_reach_run_json(site, monkeypatch):
    """C2: the console's MF1 proof kills the capture's group only through the run.json `tools` rows, so cli adds the
    two the guard reports."""
    approve(site)
    rows = {guard_mod.LISTEN_TOOL: {"path": "/usr/sbin/tcpdump", "version": "v", "privileged": True},
            guard_mod.LISTEN_TIMER_TOOL: {"path": "/usr/bin/timeout", "version": "t", "privileged": True}}
    monkeypatch.setattr(cli.Guard, "listen_tool_rows", lambda self: dict(rows))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert rows.items() <= saved["tools"].items()


def test_run_records_the_engine_commit_in_run_json(site, monkeypatch):
    """ACC1's index compares runs across engine versions, so run.json says which commit built the run."""
    monkeypatch.setattr(cli.engineversion, "engine_commit", lambda root=None: "c" * 40)
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert json.loads((seen["ctx"].run_dir / "run.json").read_text())["engine_commit"] == "c" * 40


def test_an_import_records_the_engine_commit_too(site, tmp_path, monkeypatch):
    monkeypatch.setattr(cli.engineversion, "engine_commit", lambda root=None: "d" * 40)
    state = json.loads((imported_run(tmp_path) / "run.json").read_text())
    assert state["engine_commit"] == "d" * 40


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


@pytest.mark.parametrize("command", ["rebuild", "report", "analyst"])
def test_a_run_from_a_newer_major_engine_is_refused_in_one_line(tmp_path, capsys, command):
    """SCH1-min: a run.json whose schema_version this engine cannot read (a newer major) stops the
    command with one line naming the file, its version and the one supported; nothing is misread."""
    run = plant_run(tmp_path / "runs" / SITE, "20261112_145000", extra={"schema_version": "2.0"})
    assert cli.main([command, str(run)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("scan:") and "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert str(run / "run.json") in err and "2.0" in err and RUN_SCHEMA in err, err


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


# --- scan doctor ---------------------------------------------------------------------------------
#
# `scan doctor` reads this host and this site's folder, so every test here injects both the way the
# modules already take them: the tool inventory through the same `tools.inventory` seam the rest of
# this file patches, the vendor table through `oui.DEFAULT_OUI` (`scanengine/oui.py:5`, the path
# `scan update-oui` writes), the templates tree through the site's own `nuclei_templates`, the
# descriptor through `environment.write` and the approval through `new_engagement`. What `--detect`
# asks of the host goes through `environment.Probes`, the module's only I/O
# (`scanengine/environment.py:78-84`) and replaced by `host` below, so no test here reads a real
# `/etc` or runs a real `ip`; the SIEM connector, the one thing that would leave this machine, goes
# through `siem.for_site` (`scanengine/siem.py:42-45`). This checkout has no vulnerability KB
# (`tests/conftest.py:10-12`), which is one warning line and no exit code (`scanengine/doctor.py`:
# `_kb_check`), so these tests read the lines they planted and never a gap count.

DOCTOR_INFOS = tool_infos(*tools.STAGE_TOOLS, privileged=tools.RAW_TOOLS)
SIEM_HOST = "siem-reader@198.51.100.9"                 # TEST-NET-2: no real manager is named
BLOCKED = ("1 blocking gap(s): scan run refuses until they are fixed; "
           "scan run --allow-gaps starts it anyway")
# One plantable answer per host file and argv a detection reads, keyed by the module's own constants
# (`scanengine/environment.py:44-61`): a path the module renames breaks these tests, not the host.
HOST_FILES = {environment.OS_RELEASE: 'ID=labos\nVERSION_ID="12.3"\nPRETTY_NAME="Lab OS 12.3"\n',
              environment.RESOLV_CONF: "nameserver 192.0.2.53\nsearch lab.example\n",
              environment.MEMINFO: "MemTotal:       16384000 kB\nMemFree:         819200 kB\n"}
HOST_ARGV = {" ".join(environment.VIRT_ARGV): "kvm\n",
             " ".join(environment.INIT_ARGV): "systemd\n",
             " ".join(environment.IP_ARGV):
                 "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n",
             " ".join(environment.TIMEDATECTL_ARGV): "NTPSynchronized=yes\n"}


def host(monkeypatch, files=None, argv=None, environ=None) -> None:
    """The host `--detect` reads: these files, these command answers, this environment, all through
    `Probes`. An unplanted file or argv raises, which is how the module says one kind said nothing.
    `getcap`, which the privilege probe asks outside the seam, answers "not capped": no test of the
    CLI may start a binary."""
    planted = HOST_FILES if files is None else files
    answers = HOST_ARGV if argv is None else argv
    monkeypatch.setattr(environment.tools, "has_raw_caps", lambda path, run=None: False)

    def read_file(path):
        if path not in planted:
            raise OSError(2, f"no such file or directory: {path}")
        return planted[path]

    def run_argv(asked):
        key = " ".join(asked)
        if key not in answers:
            raise FileNotFoundError(2, f"no such file or directory: {key}")
        return answers[key]

    probes = Probes(read_file, run_argv, {} if environ is None else environ)
    monkeypatch.setattr(environment, "Probes", lambda *_a, **_k: probes)


def fake_siem(monkeypatch) -> list:
    """Patch the one call that opens a SIEM session: the connector answers with its rows, and the
    list records every site one was built for. Building it is the network's cost, so `--probe` is
    what may pay it."""
    built: list[str] = []

    class Connector:
        def agents(self):
            return [{"id": "01", "name": "lab-host", "ip": "192.0.2.10", "status": "active",
                     "os": "Linux"}]

    def for_site(site):
        built.append(site.name)
        return Connector()

    monkeypatch.setattr(cli.siem, "for_site", for_site)
    return built


def doctor_args(*more) -> list[str]:
    return ["doctor", "--site", SITE, *more]


def said(out: str, cid: str) -> list[str]:
    """The doctor's lines about one check, whatever its verdict — `[ok ] siem …`, `[WARN] oui …`.
    Matched after the mark, because a tmp path carries this test's own name and so may carry a
    check's word; a fix line, a descriptor path and the verdict sentence all start elsewhere and
    never match. Cut at the **mark's own end**, not at a column: the three marks are not one width
    (`scanengine/doctor.py`: `MARKS` — `[ok ]` is five, `[WARN]` and `[MISS]` six, and `FIX_INDENT`
    lines a fix up under the id of the six), so the column the id starts in depends on the verdict,
    and any one column here would read only some of the three. The end of a mark is its own `]`,
    which is not the first space of the line: `[ok ]` carries a space inside itself."""
    lines = []
    for line in out.splitlines():
        head, sep, rest = line.partition("]")       # a fix line's first token is `fix:`, not a mark
        body = rest.removeprefix(" ")
        if sep and head.startswith("[") and (body == cid or body.startswith(cid + " ")):
            lines.append(line)
    return lines


def test_doctor_of_a_complete_site_exits_0_and_names_the_descriptor(tmp_path, monkeypatch, capsys):
    """Nothing to fix, on a host with every stage tool found and capped, a vendor table fetched now,
    this site's own template in its tree, a descriptor detected now with every kind confirmed and
    one approval in its window: the checks print, the descriptor this site has is named, and the run
    is allowed."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    capsys.readouterr()
    assert cli.main(doctor_args()) == 0
    out = capsys.readouterr().out
    assert f"descriptor: {site.dir / ENV_FILE}" in out
    assert "scan run is allowed for this site" in out
    assert "[ok ] tool:nmap" in out              # `doctor.render` ran, this host's tools read ok


def test_doctor_reports_a_missing_vendor_table_and_blocks_the_run(tmp_path, monkeypatch, capsys):
    """Since Z0 a table that is not there costs the whole run its deep probes once any host is
    on-link (the fragile check fails closed), so the doctor blocks (Swayam 24 Nov, PEN-RECS-24N-2,
    DQ3): rc 1, the [MISS] line with the one command that fixes it, and the count saying a run is
    refused until it is fixed; `scan run --allow-gaps` still starts it and records the gap."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    monkeypatch.setattr(oui, "DEFAULT_OUI", tmp_path / "no-oui" / "oui.csv")
    assert not (tmp_path / "no-oui" / "oui.csv").exists()
    capsys.readouterr()
    assert cli.main(doctor_args()) == 1
    out = capsys.readouterr().out
    assert said(out, "oui") and said(out, "oui")[0].startswith("[MISS]")
    assert "fix: scan update-oui" in out
    assert BLOCKED in out
    assert "scan run is allowed for this site" not in out


def test_doctor_prints_a_site_exception_problem_and_still_allows_the_run(tmp_path, monkeypatch,
                                                                        capsys):
    """The site's own `exceptions.yml` is written against this command — the committed template says
    `scan doctor` prints one line per unreadable item — so a broken item is the loader's line, verbatim
    (`missing reason`, `scanengine/exceptions.py`: `_problem`, not a paraphrase of it), as a check of
    its own. It
    annotates, so a site that is otherwise clean still exits 0 and still says a run is allowed; the CLI
    is exercised rather than `check_site`, because an unpassed parameter is a check that never happens."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    (site.dir / "exceptions.yml").write_text(
        "exceptions:\n"
        "  - rule: smbv1-enabled\n"
        "    device: 192.0.2.10\n"
        "    decision: accepted-risk\n"
        "    approver: Ada Ray\n"
        "    expires: 2026-12-31\n", encoding="utf-8")
    capsys.readouterr()
    assert cli.main(doctor_args()) == 0
    out = capsys.readouterr().out
    got = said(out, "exceptions:0")
    assert len(got) == 1 and got[0].startswith("[WARN]")
    assert "exceptions.yml: exceptions[0] (smbv1-enabled): missing reason" in got[0]
    assert "scan run is allowed for this site" in out


def test_doctor_warns_about_a_deny_list_of_no_entries_and_still_allows_the_run(tmp_path, monkeypatch,
                                                                              capsys):
    """ONE-LIST #13 as the operator sees it: a `scope.deny` with nothing in it is one `[WARN]` and a
    fix naming both ways out of it — write an address, or declare the site has no deny list. rc 0 and
    a run still allowed, because a site that excludes nothing still has a scope to scan."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    scopes=dict(SCOPE_FILES, **{"scope.deny": "# nothing is excluded\n"}))
    approve(site)
    capsys.readouterr()
    assert cli.main(doctor_args()) == 0
    out = capsys.readouterr().out
    got = said(out, "scope")
    assert len(got) == 1 and got[0].startswith("[WARN]")
    assert doctor.NO_DENY in got[0]
    assert "fix: write the addresses never scanned into" in out and "no_deny_list" in out
    assert "scan run is allowed for this site" in out


def test_doctor_is_ok_about_a_site_that_declares_it_has_no_deny_list(tmp_path, monkeypatch,
                                                                     capsys):
    """The same site with `no_deny_list: "<reason>"` written down: the check is an ok, the reason is
    the sentence, and the warning is gone rather than reworded — a declaration answers it."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    scopes=dict(SCOPE_FILES, **{"scope.deny": ""}),
                    no_deny_list="a flat lab network, nothing to exclude")
    approve(site)
    capsys.readouterr()
    assert cli.main(doctor_args()) == 0
    out = capsys.readouterr().out
    got = said(out, "scope")
    assert len(got) == 1 and got[0].startswith("[ok ]")
    assert "no deny list (declared: a flat lab network, nothing to exclude)" in got[0]
    assert doctor.NO_DENY not in out


def test_doctor_exits_1_when_a_stage_the_profile_selects_has_no_tool(tmp_path, monkeypatch,
                                                                    capsys):
    """`quick` runs the discover stage, whose only route is nmap, so this host cannot run it: exit 1,
    the fix naming the README section rather than a package, and the count saying a run is refused
    until it is fixed — `scan run --allow-gaps` being how an operator starts it anyway."""
    site = use_site(tmp_path, monkeypatch,
                    infos=dict(DOCTOR_INFOS, nmap=tools.ToolInfo("nmap", None, False)))
    approve(site)
    capsys.readouterr()
    assert cli.main(doctor_args("--profile", "quick")) == 1
    out = capsys.readouterr().out
    assert said(out, "tool:nmap")[0].startswith("[MISS]")
    assert "README: Tool installation" in out
    assert BLOCKED in out
    assert "scan run is allowed for this site" not in out


def test_doctor_detect_writes_a_descriptor_with_a_source_behind_every_fact(tmp_path, monkeypatch,
                                                                          capsys):
    """A new site's folder has no `env.json` until something reads the host: `--detect` writes one
    through `environment.write`, and every fact in it names the file or the command it came out of,
    which is the whole reason a fact is a record and not a bare value."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, with_env=False)
    approve(site)
    host(monkeypatch)                                            # a whole host, every probe answering
    assert environment.load(site.dir) is None                    # nothing to read yet
    assert cli.main(doctor_args("--detect")) == 0
    d = environment.load(site.dir)
    assert d is not None and d.site == SITE and d.missing() == []
    assert all(fact.source for fact in d.facts.values())          # nothing stated without a source
    assert d.facts["os"].source == f"file:{environment.OS_RELEASE}"
    assert f"descriptor: {site.dir / ENV_FILE}" in capsys.readouterr().out


def test_doctor_detect_with_every_probe_raising_writes_lists_the_kinds_and_exits_0(tmp_path,
                                                                                   monkeypatch,
                                                                                   capsys):
    """A host that answers nothing is a detection of gaps and not a detection that failed: the file
    is still written, the kinds nobody confirmed are listed for the operator to put a word on, and a
    gap stops nothing. The kinds that always answer — the privilege route, the directory hint, the
    outbound route v0 never probes, the tools and the KB — carry the basis for what they do not know."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, with_env=False)
    approve(site)
    host(monkeypatch, files={}, argv={})                          # every file and argv raises
    assert cli.main(doctor_args("--detect")) == 0
    d = environment.load(site.dir)
    assert {"privilege", "directory", "outbound", "tools", "kb"} == set(d.facts)
    assert {"virtualisation", "os", "init", "interfaces", "dns", "timesync",
            "capacity"} == set(d.missing())
    out = capsys.readouterr().out
    assert f"descriptor: {site.dir / ENV_FILE}" in out            # written, and said so
    line = next(l for l in out.splitlines() if "unconfirmed" in l)
    assert all(kind in line for kind in d.facts)                  # every kind the file holds is named
    assert "scan run is allowed for this site" in out             # and none of it stops a run


def test_doctor_confirm_records_the_name_the_environment_gives(tmp_path, monkeypatch):
    """E8: a confirmation nobody can be traced to is no audit trail, so `--confirm` takes the name
    from `$USER` when `--operator` is absent, and the fact carries that name beside the instant —
    which is what takes the kind out of `unconfirmed()` for the next call."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, unconfirmed=("os",))
    approve(site)
    assert environment.load(site.dir).unconfirmed() == ["os"]
    monkeypatch.setenv("USER", "ada")
    assert cli.main(doctor_args("--confirm", "os")) == 0
    fact = environment.load(site.dir).facts["os"]
    assert fact.confirmed is True and fact.confirmed_by == "ada"
    assert fact.confirmed_at                                      # the instant, beside the name
    assert environment.load(site.dir).unconfirmed() == []


def test_doctor_confirm_takes_an_explicit_operator_over_the_environment(tmp_path, monkeypatch):
    """One name per confirmation, and the named one wins: a person confirming a kind for a colleague
    signs it with the colleague's name, not with their own `$USER`."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, unconfirmed=("os",))
    approve(site)
    monkeypatch.setenv("USER", "ada")
    assert cli.main(doctor_args("--confirm", "os", "--operator", "bob")) == 0
    fact = environment.load(site.dir).facts["os"]
    assert fact.confirmed_by == "bob" and fact.confirmed_by != "ada"


def test_doctor_confirm_without_a_name_to_record_refuses_and_writes_nothing(tmp_path, monkeypatch,
                                                                            capsys):
    """No `--operator` and no `$USER`: one stderr line naming the flag that would have answered it,
    exit 2, and the descriptor on disk byte for byte what it was — a refusal that had rewritten the
    file would have confirmed the kind after all."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, unconfirmed=("os",))
    approve(site)
    monkeypatch.delenv("USER", raising=False)
    written = (site.dir / ENV_FILE).read_bytes()
    capsys.readouterr()
    assert cli.main(doctor_args("--confirm", "os")) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    lines = [l for l in err.splitlines() if not l.startswith("scan: warning:")]
    assert len(lines) == 1 and "--operator" in lines[0]
    assert (site.dir / ENV_FILE).read_bytes() == written
    assert environment.load(site.dir).unconfirmed() == ["os"]


def test_doctor_json_prints_one_object_with_the_six_keys_and_no_human_line(tmp_path, monkeypatch,
                                                                            capsys):
    """For a script or a future console reader (the console runs the doctor in-process): one
    object on stdout and nothing beside it, so it parses whole, and the gaps a run would carry under
    `pre_run_gaps` — never a bare `gaps`, which is the analyst's word."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    planted = environment.load(site.dir)
    capsys.readouterr()
    assert cli.main(doctor_args("--json")) == 0
    raw = capsys.readouterr().out
    got = json.loads(raw)                                         # one object, or this line fails
    assert set(got) == {"site", "detected_at", "descriptor", "checks", "pre_run_gaps", "notices"}
    assert got["site"] == SITE and got["checks"] and "gaps" not in got
    assert got["notices"] == []                                   # NEXT 70 (b): a current site has none
    assert datetime.fromisoformat(got["detected_at"]).tzinfo is not None
    assert got["detected_at"][:10] == planted.detected_at[:10]     # this descriptor's own moment
    assert "virtualisation" in json.dumps(got["descriptor"])       # the facts, each with its source
    assert all(isinstance(line, str) for line in got["pre_run_gaps"])
    assert "[ok ]" not in raw and "fix:" not in raw                # no human line in the json mode


def test_doctor_refuses_a_site_that_will_not_load_in_one_line(tmp_path, monkeypatch, capsys):
    """The site itself is the problem, so it is the one refusal every other command gives:
    `load_site`'s own sentence (`scanengine/site.py:277-281`), one stderr line, exit 2 and no
    traceback (`scanengine/cli.py:763-767`)."""
    use_site(tmp_path, monkeypatch, load=False, timezone="Not/AZone")
    capsys.readouterr()
    assert cli.main(doctor_args()) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    lines = [l for l in err.splitlines() if not l.startswith("scan: warning:")]
    assert len(lines) == 1 and "invalid timezone" in lines[0]


def test_doctor_asks_the_siem_only_when_probe_allows_it(tmp_path, monkeypatch, capsys):
    """Constraint 1: the doctor asks nothing outside this host unless `--probe` says so. A site
    declaring a wazuh manager has a connector to build, and building it is the network's cost, so the
    default run neither builds it nor says a word about it; the run that pays gets the answer as an
    ok, with the agent rows counted."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    siem={"type": "wazuh", "host": SIEM_HOST,
                          "credential_file": str(tmp_path / "ssh-pass")})
    approve(site)
    built = fake_siem(monkeypatch)
    assert cli.main(doctor_args()) == 0
    assert built == []                                            # nothing built, nothing asked
    assert said(capsys.readouterr().out, "siem") == []
    assert cli.main(doctor_args("--probe")) == 0
    assert built == [SITE]                                        # once, for this site, and once only
    assert said(capsys.readouterr().out, "siem")                  # and its answer is on stdout


ANALYST_URL = "http://198.51.100.20:8888/v1"
ANALYST_KEY = "s3cret-analyst-key"


def analyst_site(tmp_path, monkeypatch, key_text=ANALYST_KEY + "\n"):
    """A site whose analyst endpoint has a key file, loaded through the real site reader."""
    key = tmp_path / "analyst-key"
    key.write_text(key_text, encoding="utf-8")
    return use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    analyst={"url": ANALYST_URL, "model": "lab/model", "api_key_file": str(key)})


def stock_wire(monkeypatch) -> FakeTransport:
    """`urllib.request.urlopen`'s own opener over a fake wire that records: a probe that used it,
    rather than the analyst client's opener, shows up here."""
    wire = FakeTransport()
    monkeypatch.setattr(urllib.request, "_opener", urllib.request.build_opener(wire))
    return wire


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_the_models_probe_never_follows_a_redirect_with_the_key(tmp_path, monkeypatch, no_socket,
                                                                 code):
    """r1 MF3: `GET <url>/models` goes out through the analyst client's no-redirect opener, so a
    redirect to another host is refused in that client's words and no second request carries the
    key anywhere."""
    site = analyst_site(tmp_path, monkeypatch)
    stock = stock_wire(monkeypatch)
    wire = _wire(monkeypatch, (code, OFF_SITE))
    with pytest.raises(Exception, match="the model endpoint redirected; refused"):
        cli._analyst_models(site)
    assert wire.seen == [("GET", f"{ANALYST_URL}/models", f"Bearer {ANALYST_KEY}")]
    assert stock.seen == []


def test_the_models_probe_answers_through_the_analyst_opener(tmp_path, monkeypatch, no_socket):
    site = analyst_site(tmp_path, monkeypatch)
    stock = stock_wire(monkeypatch)
    wire = _wire(monkeypatch, (200, None, b'{"data": [{"id": "lab/model"}]}'))
    assert cli._analyst_models(site) == [{"id": "lab/model"}]
    assert len(wire.seen) == 1 and stock.seen == []


def test_the_models_probe_words_an_http_answer_by_its_code(tmp_path, monkeypatch, no_socket):
    site = analyst_site(tmp_path, monkeypatch)
    _wire(monkeypatch, (404, None))
    with pytest.raises(ValueError, match="^the model endpoint answered HTTP 404$"):
        cli._analyst_models(site)


def test_doctor_probe_behind_an_http_to_https_redirect_is_an_advisory_gap(tmp_path, monkeypatch,
                                                                          no_socket, capsys):
    """p1 S8: an http:// URL behind an http->https redirect. Neither the `/models` GET nor the POST
    follows it, so the doctor's analyst row is a gap, not an ok, and it never blocks."""
    site = analyst_site(tmp_path, monkeypatch)
    approve(site)
    stock = stock_wire(monkeypatch)
    wire = _wire(monkeypatch, (301, ANALYST_URL.replace("http:", "https:") + "/models"))
    assert cli.main(doctor_args("--probe")) == 0
    [row] = said(capsys.readouterr().out, "analyst")
    assert not row.startswith("[ok ]") and "the model endpoint redirected; refused" in row
    assert len(wire.seen) == 1 and stock.seen == []


def test_doctor_asks_the_analyst_only_when_probe_allows_it(tmp_path, monkeypatch, no_socket,
                                                          capsys):
    """Constraint 1 for the analyst endpoint (r1 m3): without `--probe` neither the `/models` GET
    nor the response_format POST is asked and no analyst row is said; with it, both are, in that
    order, once each."""
    approve(analyst_site(tmp_path, monkeypatch))
    asked = []
    monkeypatch.setattr(cli, "_analyst_models", lambda site: asked.append("models") or [{"id": "m"}])
    monkeypatch.setattr(cli, "_analyst_response_format", lambda site: asked.append("format") or True)
    wire = _wire(monkeypatch)                          # and nothing reaches the client's opener
    assert cli.main(doctor_args()) == 0
    assert asked == [] and said(capsys.readouterr().out, "analyst") == []
    assert cli.main(doctor_args("--probe")) == 0
    assert asked == ["models", "format"]
    assert said(capsys.readouterr().out, "analyst")
    assert wire.seen == []


def test_the_models_probe_refuses_a_key_with_a_line_break_without_saying_it(tmp_path, monkeypatch,
                                                                             no_socket):
    """r1 MF4: the `/models` probe builds its header with the analyst client's helper, so a key file
    with a line break inside is refused before any request, and the refusal carries no key."""
    site = analyst_site(tmp_path, monkeypatch, key_text=f"{ANALYST_KEY}\r\n# a comment\n")
    stock = stock_wire(monkeypatch)
    wire = _wire(monkeypatch)
    with pytest.raises(Exception, match="key file") as caught:
        cli._analyst_models(site)
    assert ANALYST_KEY not in str(caught.value) and "s3cret" not in repr(caught.value)
    assert wire.seen == [] and stock.seen == []


def test_doctor_probe_never_prints_a_key_with_a_line_break(tmp_path, monkeypatch, no_socket,
                                                           capsys):
    """The same key file under `scan doctor --probe`: an advisory analyst row, no request made, and
    the key nowhere in what the doctor printed, on either stream or in `--json`."""
    site = analyst_site(tmp_path, monkeypatch, key_text=f"{ANALYST_KEY}\n# a comment\n")
    approve(site)
    stock = stock_wire(monkeypatch)
    wire = _wire(monkeypatch)
    assert cli.main(doctor_args("--probe")) == 0
    out, err = capsys.readouterr()
    [row] = said(out, "analyst")
    assert not row.startswith("[ok ]") and "key file" in row
    assert cli.main(doctor_args("--probe", "--json")) == 0
    out_json, err_json = capsys.readouterr()
    for text in (out, err, out_json, err_json):
        assert ANALYST_KEY not in text and "s3cret" not in text
    assert wire.seen == [] and stock.seen == []


# --- the doctor's gate on `scan run`: what stops it, and what it records ---------------------------
#
# `scan run` asks this host and this site's folder the same questions `scan doctor` answers (Task 9,
# decision E1): a tool a selected stage has no way around is a refusal **before** the run folder, the
# pid file and the audit log exist, and everything the host cannot do that stops nothing is recorded in
# run.json's `pre_run_gaps`, which the run page and the report's method section carry (Task 10). The
# gate's inputs are the ones this file already injects — the inventory through `use_site`, the vendor
# table through `oui.DEFAULT_OUI`, the descriptor through `plant_env`, the approval through `approve` —
# plus the KB's meta rows, which the CLI reads through its own `_kb_rows`, the one seam `cmd_doctor`
# hands the doctor beside them. These tests read the gap they planted and never a gap count, and this
# checkout has no KB (`tests/conftest.py:10-12`), which is one annotation and no exit code.

NO_NMAP = dict(DOCTOR_INFOS, nmap=tools.ToolInfo("nmap", None, False))    # no route to a scan


def fresh_kb(monkeypatch) -> None:
    """The KB the gate dates: one row per feed the updater knows, fetched now, handed over the CLI's own
    `_kb_rows`. Nothing is pinned on it here, so a test that reads `pre_run_gaps` says so and is not
    pinned against this checkout's own missing store as well."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    monkeypatch.setattr(cli, "_kb_rows", lambda: [(feed, now) for feed in ALL_FEEDS])


def planted_runs(tmp_path) -> list[str]:
    """The run folders this test's site has: the gate sits before the folder and before the pid file, so
    a refusal leaves none — at most the site lock's own file, which is a file and not a run, the same
    listing `test_run_refuses_a_run_id_that_already_names_a_run` makes for a taken id."""
    site_runs = tmp_path / "runs" / SITE
    if not site_runs.is_dir():
        return []
    return sorted(p.name for p in site_runs.iterdir() if p.is_dir())


def recorded_gaps(seen) -> list[str]:
    """run.json's `pre_run_gaps`, read off the folder the fake pipeline stopped in: the run saves its
    state once before the first stage starts, so even a run that never reached a stage records them."""
    return json.loads((seen["ctx"].run_dir / "run.json").read_text())["pre_run_gaps"]


def test_run_refuses_a_host_that_cannot_run_a_selected_stage_before_any_run_folder(tmp_path, monkeypatch,
                                                                                  capsys):
    """`quick` runs the discover stage, whose only route is nmap, so this host cannot run it: exit 2,
    one line per blocking check with the fix that changes it, and no run folder, no `engine.pid` and no
    audit line — the refusal happens before the site's runs folder does (decision E1), so the console is
    never left holding a half-run of a host that could not have scanned anything."""
    site = use_site(tmp_path, monkeypatch, infos=NO_NMAP)
    approve(site)
    fresh_kb(monkeypatch)
    capsys.readouterr()
    assert cli.main(run_args()) == 2
    err = capsys.readouterr().err
    assert "README: Tool installation" in err and "Traceback" not in err
    # the gate's whole output, two lines and no third (the assertion `doctor.run_gate` used to carry
    # about the lines a run refuses on, now read off the command a reader can actually run): the
    # check's own reason, then the one fix that changes it, both `scan: ` prefixed like every other
    # refusal. A second nmap-shaped line would mean two functions gating one run.
    lines = [ln for ln in err.splitlines() if ln]
    assert lines == [f"scan: {doctor.NOT_FOUND}", f"scan: fix: {doctor.INSTALL}"]
    assert planted_runs(tmp_path) == []                             # no run folder at all
    assert not (tmp_path / "runs" / SITE / "audit.jsonl").exists()  # only Guard._audit writes that


def busy_nmap(name: str = "nmap", path: str = "/opt/nmap") -> dict:
    """NEXT 393: a tool found, but its identity probe ran out of time (twice)."""
    return dict(DOCTOR_INFOS, **{name: tools.ToolInfo(name, path, name in tools.RAW_TOOLS, None,
                                                      tools.TIMED_OUT.format(name=name), timed_out=True)})


# r2 MINOR-2 + NIT-3: the refusal's detail is the path-free rejection, and the hand check (each tool's own
# identity argv, spelled out, shell-quoted) is said once, on the fix line
REFUSALS = [("nmap", "/opt/nmap", "quick", "/opt/nmap --version"),
            ("nmap", "/opt/my tools/nmap", "quick", "'/opt/my tools/nmap' --version"),
            ("nxc", "/opt/nxc", "standard", "/opt/nxc --help")]


@pytest.mark.parametrize("name, path, profile, check", REFUSALS)
def test_run_refuses_a_host_too_busy_to_confirm_a_tool_and_says_so_without_replace(tmp_path, monkeypatch,
                                                                                 capsys, name, path,
                                                                                 profile, check):
    """NEXT 393 (1 Dec): a probe that ran out of time is not a wrong binary. The run still refuses (an
    unconfirmed tool is never a confirmed one), before any run folder, with the busy words and their
    fix, and never "replace it"."""
    site = use_site(tmp_path, monkeypatch, infos=busy_nmap(name, path))
    approve(site, profiles=(profile,))
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    capsys.readouterr()
    args = run_args()
    args[args.index("--profile") + 1] = profile
    assert cli.main(args) == 2
    err = capsys.readouterr().err
    lines = [ln for ln in err.splitlines() if ln]
    assert lines == [f"scan: could not confirm {name} in time: the machine is busy; try again",
                     f"scan: fix: try again in a few minutes: the machine was too busy to confirm {name}; "
                     f"if a quiet machine still says this, run {check} by hand"]
    assert "replac" not in err.lower()
    assert seen == {} and planted_runs(tmp_path) == []


def test_run_allow_gaps_on_a_busy_host_starts_without_the_unconfirmed_tool(tmp_path, monkeypatch):
    """--allow-gaps starts the run, but the tool that could not be confirmed is still not one the guard
    may start: "unconfirmed" is never "confirmed"."""
    site = use_site(tmp_path, monkeypatch, infos=busy_nmap())
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--allow-gaps")) == 0
    assert "nmap" not in seen["ctx"].guard.tool_paths
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["tools"]["nmap"]["rejected"] == "could not confirm nmap in time: the machine is busy; try again"
    assert saved["pre_run_gaps"][0] == "started despite: could not confirm nmap in time: the machine is busy; try again"
    assert "by hand" not in json.dumps(saved)          # run.json feeds the client's report: no hand check, no path


def test_run_allow_gaps_starts_on_the_same_host_and_records_the_gap_it_started_despite(tmp_path,
                                                                                      monkeypatch):
    """The box on the run page and the flag on the command line, one behaviour: a blocking gap stops
    nothing when a person says so, and the run that started anyway is not allowed to look clean — the
    gap is recorded, marked as one the operator overrode, beside whatever only annotated.

    Recorded **once**: a run page that printed the same host twice would read as two things wrong with
    it, and the unmarked twin would read as a gap nobody overrode."""
    site = use_site(tmp_path, monkeypatch, infos=NO_NMAP)
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args("--allow-gaps")) == 0
    gaps = recorded_gaps(seen)
    assert [g for g in gaps if doctor.NOT_FOUND in g] == [f"started despite: {doctor.NOT_FOUND}"]
    assert doctor.NOT_FOUND not in gaps          # not also stored plain, beside its own twin


def test_run_starts_on_a_host_missing_a_tool_the_profile_does_not_select(tmp_path, monkeypatch):
    """`quick` selects no tls stage, so a host without testssl loses no run (decision E1: a tool only an
    unselected stage needs can never stop it). The most the missing tool may cost the run is the
    annotation the doctor already makes for a tool no selected stage calls, and nothing is marked as
    started despite, because nothing blocked."""
    infos = {k: v for k, v in DOCTOR_INFOS.items() if k != "testssl"}
    site = use_site(tmp_path, monkeypatch, infos=infos)
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    gaps = recorded_gaps(seen)
    assert set(gaps) <= {doctor.NOT_FOUND}                    # nothing about this host else, or empty
    assert all("started despite" not in g for g in gaps)      # nothing blocked, so nothing overridden


def test_a_run_records_a_site_exception_problem_as_an_annotation(tmp_path, monkeypatch):
    """The gate a run records its gaps from is the gate `scan doctor` prints, so the site's broken
    exception item reaches `run.json.pre_run_gaps` as the loader's own line and costs the run nothing:
    no refusal, no "started despite", because an unreadable exception annotates (`scanengine/doctor.py`:
    `_exception_checks`, blocking False)."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    (site.dir / "exceptions.yml").write_text(
        "exceptions:\n  - rule: smbv1-enabled\n    device: 192.0.2.10\n    decision: accepted-risk\n",
        encoding="utf-8")
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    gaps = recorded_gaps(seen)
    assert "exceptions.yml: exceptions[0] (smbv1-enabled): missing reason" in gaps
    assert all("started despite" not in g for g in gaps)


def test_a_run_says_once_at_its_start_when_the_site_denies_nothing(tmp_path, monkeypatch, capsys):
    """ONE-LIST #13: a site whose `scope.deny` holds no entry excludes nothing, and the operator
    should hear that before the run costs it twenty minutes, not read it out of the report afterwards.
    One line, `scan: warning: ` like the intensity note beside it, carrying the doctor's own sentence
    — one fact, the doctor's list, the run's start line and run.json's `pre_run_gaps` all reading the
    same words, never a second version of them."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    scopes=dict(SCOPE_FILES, **{"scope.deny": "# nothing is excluded\n"}))
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    err = capsys.readouterr().err
    assert [ln for ln in err.splitlines() if doctor.NO_DENY in ln] == [f"scan: warning: "
                                                                       f"{doctor.NO_DENY}"]
    assert recorded_gaps(seen) == [doctor.NO_DENY]          # the run's own record says the same


def test_a_run_whose_site_sets_no_tls_parallel_prints_no_note_about_it(tmp_path, monkeypatch, capsys):
    """NEXT 55 d: the preset's tls_parallel is the normal case, not a warning on every run;
    run.json's tls counts record where it came from (parallel_source)."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    fresh_kb(monkeypatch)
    stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert "tls_parallel" not in capsys.readouterr().err


def test_a_run_that_declared_it_has_no_deny_list_starts_silent_and_records_nothing(tmp_path,
                                                                                 monkeypatch,
                                                                                 capsys):
    """`no_deny_list: "<reason>"` answers the warning, so a run over that site says nothing about it
    and records nothing: the declaration is the site's answer, given before the run started."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS,
                    scopes=dict(SCOPE_FILES, **{"scope.deny": ""}),
                    no_deny_list="a flat lab network, nothing to exclude")
    approve(site)
    fresh_kb(monkeypatch)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert doctor.NO_DENY not in capsys.readouterr().err
    assert recorded_gaps(seen) == []


def test_a_run_records_a_descriptor_too_old_to_trust_and_starts_anyway(tmp_path, monkeypatch):
    """A descriptor past `ENV_MAX_AGE_HOURS` describes a host that may no longer be there, which is a gap
    a run carries and not a gap it refuses on (`scanengine/doctor.py`: `_env_check`). The run would
    normally re-detect one before the gate (E2); here the host will not be read at all, and a detection
    that fails is swallowed — an annotation, never a refusal, so the run reaches its own exit path."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    plant_env(site.dir, age_hours=40)                         # written now, detected 40 h ago
    approve(site)
    fresh_kb(monkeypatch)

    def no_host(*_a, **_k):
        raise OSError("this host will not say what it is")

    # the two calls a run's own re-detection is made of, both failing: the CLI's seam for the host and
    # the module that reads it (`_host_probes`, `environment.detect`)
    monkeypatch.setattr(cli, "_host_probes", no_host)
    monkeypatch.setattr(environment, "detect", no_host)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    old = [g for g in recorded_gaps(seen) if "environment descriptor is" in g]
    assert len(old) == 1 and "40 h old" in old[0]


def test_a_run_detects_a_site_that_has_no_descriptor_and_records_no_gap_for_it(tmp_path, monkeypatch):
    """E2: a console-started run is not doomed to carry "no environment descriptor" forever, because the
    console has no doctor step to press — the run reads this host into the site's own `env.json` first,
    so the folder is complete by the time the doctor counts the gaps it will record."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, with_env=False)
    approve(site)
    fresh_kb(monkeypatch)
    host(monkeypatch)                                         # a whole host, every probe answering
    assert environment.load(site.dir) is None                 # nothing to read yet
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    assert environment.load(site.dir) is not None             # the run wrote it, like `--detect` does
    # neither "no environment descriptor" nor an age: a detection of a host that answered everything
    # leaves the facts no probe can decide (`directory`, `outbound`) for `--confirm` to vouch for, and
    # those are the doctor's own other line, not a descriptor the run forgot to write.
    assert all("environment descriptor" not in g for g in recorded_gaps(seen))


# A truncated write and an editor's stub: the two shapes a half-written `env.json` takes. Neither may
# be a refusal or a traceback, because reading this file is a step a run takes on the operator's
# behalf (`_redetect_env`) and what `scan doctor` prints about it is one line (`doctor.NO_ENV`).
CORRUPT_ENV = ("{", '{"facts": {}}')


@pytest.mark.parametrize("corrupt", CORRUPT_ENV)
def test_a_run_replaces_a_corrupt_env_json_with_a_fresh_detection(tmp_path, monkeypatch, corrupt,
                                                                  capsys):
    """The descriptor two lines before the gate is corrupt, the host will answer, so the run detects
    this host again: exit 0, a descriptor on disk, no environment line among the gaps, and no
    traceback anywhere on either stream."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    (site.dir / ENV_FILE).write_text(corrupt, encoding="utf-8")
    approve(site)
    fresh_kb(monkeypatch)
    host(monkeypatch)                                         # a whole host, every probe answering
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err
    assert environment.load(site.dir) is not None             # the corrupt file was replaced
    assert all("environment descriptor" not in g for g in recorded_gaps(seen))


@pytest.mark.parametrize("corrupt", CORRUPT_ENV)
def test_a_run_starts_on_a_corrupt_env_json_a_host_cannot_be_read_to_replace(tmp_path, monkeypatch,
                                                                            corrupt, capsys):
    """The same corrupt file on a host that will not say what it is: the re-detection fails, and the
    most that costs the run is the doctor's own annotation about a descriptor that is not there —
    never exit 2, never a traceback (`scanengine/cli.py`: every failure of `_redetect_env` swallowed).
    """
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    (site.dir / ENV_FILE).write_text(corrupt, encoding="utf-8")
    approve(site)
    fresh_kb(monkeypatch)
    def no_host(*_a, **_k):
        raise OSError("this host will not say what it is")

    monkeypatch.setattr(environment, "detect", no_host)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err
    missing = [g for g in recorded_gaps(seen) if "environment descriptor" in g]
    assert missing == [doctor.NO_ENV]


@pytest.mark.parametrize("corrupt", CORRUPT_ENV)
def test_doctor_of_a_site_whose_env_json_will_not_read_prints_the_missing_descriptor_line(
        tmp_path, monkeypatch, corrupt, capsys):
    """`scan doctor` over a corrupt `env.json` is the same site as one with no descriptor at all: the
    check's own line and its own fix, still not a blocking gap, still exit 0, and no traceback —
    `environment.load` answers a file it cannot read with None (`scanengine/environment.py`)."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    (site.dir / ENV_FILE).write_text(corrupt, encoding="utf-8")
    approve(site)
    capsys.readouterr()
    assert cli.main(doctor_args()) == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err
    got = said(captured.out, "env")
    assert len(got) == 1 and got[0].startswith("[WARN]")
    assert doctor.NO_ENV in got[0]
    assert "scan doctor --site lab --detect" in captured.out   # the fix, as for a site with none


# --- `scan stats`: a site's runs as per-rule counts (M7 Task 16) -----------------------------------

OTHER = "other-site"                      # a second site's run folder, for the same table
QUIET = "quiet-site"                      # a site whose every run predates the artefact
RULE = "printer-on-lan"                   # stats reads the file, never the rule set
RULE2 = "database-on-lan"
SINCE = "2026-01-01"                      # the date this corpus is cut by
NEW, MID, OLD = "20261113_100000", "20261112_100000", "20251101_101010"   # OLD is before SINCE
OTHER_RUN, OTHER_TORN = "20261112_120000", "20261113_120000"
TREND = "unknown-role devices, oldest→newest: "   # the line a site's runs leave behind
# The table's own columns, in the order its header prints them; only the widths are the command's.
COLUMNS = ("rule", "severity", "fired", "accepted", "false_positive", "expired", "fp_rate", "runs")


def stats_row(rule, fired, *, severity="low", accepted=0, false_positive=0, expired=0) -> dict:
    """One rule's row as a run wrote it (`rulestats.count`'s own keys)."""
    return {"rule": rule, "severity": severity, "fired": fired, "devices": 1, "accepted": accepted,
            "false_positive": false_positive, "expired": expired}


def stats_run(tmp_path, site, run_id, rules=None, *, unknown=0, raw=None) -> Path:
    """`runs/<site>/<run id>/` as an analysed run left it: a `run.json` (whose range and scanner
    address are RFC 5737), and its `rule-stats.json` — `rules` for the rows, `raw` for a body that
    will not parse, neither for a run that never wrote one."""
    files = {}
    if raw is not None:
        files[STATS_FILE] = raw
    elif rules is not None:
        files[STATS_FILE] = json.dumps({"version": 1, "site": site, "run": run_id,
                                       "generated": "2026-11-13T10:00:00+05:30",
                                       "unknown_roles": unknown, "devices": 4, "rules": rules})
    return plant_run(tmp_path / "runs" / site, run_id, files=files)


def plant_stats(tmp_path) -> None:
    """Two sites and their runs, every folder's mtime set to now: `lab` ran twice since SINCE and
    once before it, `other-site` once and — newer still — a folder whose statistics were cut off
    mid-write. The mtime stamp is the point of the corpus: a `--since` that read it would keep the
    2025 folder, so no `--since` test here can pass by accident."""
    stats_run(tmp_path, SITE, MID, [stats_row(RULE, 2, accepted=1, false_positive=1),
                                    stats_row(RULE2, 1, severity="info")], unknown=6)
    stats_run(tmp_path, SITE, NEW, [stats_row(RULE, 1, false_positive=1)], unknown=4)
    stats_run(tmp_path, SITE, OLD, [stats_row(RULE, 9, false_positive=9),
                                    stats_row(RULE2, 3, severity="info")], unknown=8)
    stats_run(tmp_path, OTHER, OTHER_RUN,
              [stats_row(RULE2, 4, severity="info", accepted=1)], unknown=1)
    stats_run(tmp_path, OTHER, OTHER_TORN, raw="{")
    stamp = time.time()
    for folder in (tmp_path / "runs").rglob("*"):
        os.utime(folder, (stamp, stamp))


def use_runs(tmp_path, monkeypatch):
    """Point the CLI at a runs tree of the test's own, and at no sites at all: `scan stats` reads run
    folders, so a site whose folder is gone still gets its counts printed."""
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "no-sites"))


def table_rows(out: str, rule: str) -> list[list[str]]:
    """The printed table's rows for one rule, split into their columns — one row per site that ran
    that rule, wherever the command chose to put it."""
    return [line.split() for line in out.splitlines() if line.split()[:1] == [rule]]


def test_scan_stats_prints_per_rule_counts_and_the_false_positive_rate_and_no_address(
        tmp_path, monkeypatch, capsys):
    """Two sites, three runs of counts: a rule that fired three times and was called wrong twice
    reads `0.67`, each site keeps its own row for a rule they both ran, and nothing but counts comes
    out — a run folder holds its range and its scanner address, and this table has no business
    printing them (spec §8d `:483-485`: exported as counts only, never hostnames)."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--since", SINCE]) == 0
    out = capsys.readouterr().out
    header = next((line for line in out.splitlines() if "fp_rate" in line), "")
    assert re.search(".*".join(rf"\b{c}\b" for c in COLUMNS), header), header
    assert table_rows(out, RULE) == [[RULE, "low", "3", "1", "2", "0", "0.67", "2"]]
    assert sorted(r[2] for r in table_rows(out, RULE2)) == ["1", "4"]   # one row per site
    assert SITE in out and OTHER in out
    for leak in ("192.0.2.", "198.51.100."):
        assert leak not in out, leak


def test_scan_stats_prints_the_unknown_role_trend_and_the_worst_rate_first(
        tmp_path, monkeypatch, capsys):
    """One line per site for the trend that tells a thin run from a quiet network, oldest run first,
    and a table ordered by what a reader acts on: the rule the site argued with most comes before
    the rule it never questioned."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--site", SITE, "--since", SINCE]) == 0
    out = capsys.readouterr().out
    assert TREND + "6 4" in out, out                     # the two runs since --since, oldest first
    assert out.index(RULE) < out.index(RULE2)            # 0.67 before a rule that was never wrong


def test_scan_stats_of_two_named_sites_aggregates_both(tmp_path, monkeypatch, capsys):
    """`--site` twice is two sites in one call, each summed on its own: a rule both sites ran
    appears with each site's firings, and neither site borrows the other's numbers."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--site", SITE, "--site", OTHER, "--since", SINCE]) == 0
    out = capsys.readouterr().out
    assert table_rows(out, RULE) == [[RULE, "low", "3", "1", "2", "0", "0.67", "2"]]
    assert sorted(r[2] for r in table_rows(out, RULE2)) == ["1", "4"]
    assert TREND + "6 4" in out and TREND + "1" in out


def test_scan_stats_json_is_one_object_with_one_entry_per_site_and_no_address(
        tmp_path, monkeypatch, capsys):
    """The machine's answer: one entry per site, the rows the table shows, the trend, and the two
    silences as lists of run ids — and the serialised text holds no address, because this is the
    export that leaves the building."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--json", "--since", SINCE]) == 0
    text = capsys.readouterr().out
    sites = json.loads(text)["sites"]
    assert sorted(s["site"] for s in sites) == [SITE, OTHER]        # both sites, and no third
    for s in sites:
        assert {"site", "rules", "unknown_trend", "no_stats", "unreadable"} <= set(s)
    by_name = {s["site"]: s for s in sites}
    assert by_name[OTHER]["unreadable"] == [OTHER_TORN]   # named, and not summed as a zero
    assert by_name[OTHER]["no_stats"] == []
    assert {r["rule"]: r["fired"] for r in by_name[OTHER]["rules"]} == {RULE2: 4}
    assert by_name[OTHER]["unknown_trend"] == [1]
    assert by_name[SITE]["no_stats"] == [] and by_name[SITE]["unreadable"] == []
    assert by_name[SITE]["unknown_trend"] == [6, 4]
    for leak in ("192.0.2.", "198.51.100."):
        assert leak not in text, leak


def test_since_cuts_on_the_run_id_and_not_on_the_folder_mtime(tmp_path, monkeypatch, capsys):
    """The folder named `20251101_101010` is older than `--since` and was made this morning: a run's
    date is the one in its id — the order `app/console.py`'s listing already uses — and never the
    date a filesystem happens to remember, which a restore or a copy resets."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    old = tmp_path / "runs" / SITE / OLD
    assert date(int(OLD[:4]), int(OLD[4:6]), int(OLD[6:8])) < date.fromisoformat(SINCE)
    assert datetime.now().timestamp() - old.stat().st_mtime < 3600      # today, by the clock
    assert cli.main(["stats", "--site", SITE, "--json"]) == 0
    lab = json.loads(capsys.readouterr().out)["sites"][0]
    assert {r["rule"]: (r["fired"], r["runs"]) for r in lab["rules"]} \
        == {RULE: (12, 3), RULE2: (4, 2)}                               # every run: all three in
    assert lab["unknown_trend"] == [8, 6, 4]
    assert cli.main(["stats", "--site", SITE, "--json", "--since", SINCE]) == 0
    lab = json.loads(capsys.readouterr().out)["sites"][0]
    assert {r["rule"]: (r["fired"], r["runs"]) for r in lab["rules"]} \
        == {RULE: (3, 2), RULE2: (1, 1)}                                # the 2025 folder is gone
    assert lab["unknown_trend"] == [6, 4]


def test_a_site_with_no_statistics_says_so_and_still_exits_0(tmp_path, monkeypatch, capsys):
    """A site whose every run predates the artefact has an absence, not a failure: it is named, the
    command exits 0, and the sites that do have statistics are still printed beside it."""
    use_runs(tmp_path, monkeypatch)
    stats_run(tmp_path, QUIET, MID)                     # a run folder, and no rule-stats.json
    plant_stats(tmp_path)
    assert cli.main(["stats", "--since", SINCE]) == 0
    out = capsys.readouterr().out
    assert f"no rule statistics yet for {QUIET}; run scan rebuild on its runs" in out
    assert table_rows(out, RULE) == [[RULE, "low", "3", "1", "2", "0", "0.67", "2"]]


def test_scan_stats_refuses_an_unknown_site_in_one_line(tmp_path, monkeypatch, capsys):
    """A site name is `NAME_RE` (`scanengine/site.py:23`) and a site is a folder under the runs
    root; neither is a table of zeroes, so it is refused — one line, on stderr, nothing on stdout."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--site", "No Such"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert len(captured.err.strip().splitlines()) == 1
    assert "No Such" in captured.err


def test_scan_stats_refuses_a_since_that_is_not_a_date(tmp_path, monkeypatch, capsys):
    """`--since` is a date or the cut cannot be made: one line and exit 2, the same answer a bad site
    gets, and no table of what a half-read filter would have kept."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--since", "last-tuesday"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert len(captured.err.strip().splitlines()) == 1


def test_scan_stats_refuses_a_site_name_with_a_folder_nowhere(tmp_path, monkeypatch, capsys):
    """`--site labb` where `labb` is a well-formed name and neither of the two folders it could mean
    exists: the sites root (`scanengine/site.py`: `sites_dir`) has no site, the runs root
    (`scanengine/cli.py`: `runs_dir`) has no run of it, so there is nothing to sum and an empty table
    would read as a clean network rather than as a name the operator typed wrong. One line naming both
    places it looked, exit 2, nothing on stdout — the same answer a malformed name gets.
    (`scan stats` reads run artefacts, so a site whose folder is gone but whose runs remain is *not*
    refused: this is the name that matches nothing at all.)"""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    assert cli.main(["stats", "--site", "labb"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == (f"unknown site 'labb': no folder under "
                                    f"{tmp_path / 'no-sites'} or {tmp_path / 'runs'}")


def test_scan_stats_of_a_site_folder_that_has_never_run_says_so_and_exits_0(tmp_path, monkeypatch,
                                                                           capsys):
    """The other half of the rule: a site that exists and has never run is an absence, not a bad name.
    `labb` has a site folder and no runs folder at all, so the command prints the absence in the words
    it already uses for a run predating the artefact and exits 0 — one `scan rebuild`-less site, not a
    refusal, and the operator who meant `lab` still sees the site named."""
    use_runs(tmp_path, monkeypatch)
    plant_stats(tmp_path)
    (tmp_path / "no-sites" / "labb").mkdir(parents=True)
    assert cli.main(["stats", "--site", "labb"]) == 0
    out = capsys.readouterr().out
    assert f"no rule statistics yet for labb; run scan rebuild on its runs" in out
    assert table_rows(out, RULE) == []            # the other site's runs are not this site's


def test_one_run_probes_this_host_once_for_the_gate_and_the_descriptor(tmp_path, monkeypatch,
                                                                      capsys):
    """The gate and the descriptor are two readers of one host, and a probing inventory is every found
    tool's version argv, each capped at ten seconds (`scanengine/tools.py:144-159`): a run that asked
    twice would spend a minute on a box with six tools before it wrote a run folder. `cmd_run` probes
    once and hands the answer to both readers — the doctor's `tools_infos`, and now
    `environment.detect`'s (`scanengine/environment.py`), which probes for itself only when given
    nothing (`scan doctor --detect` still asks its own)."""
    # with_env=False: the re-detection only happens when the folder has nothing to read, and the
    # descriptor the run writes is the second half of what this test reads back
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS, with_env=False)
    approve(site)
    fresh_kb(monkeypatch)
    host(monkeypatch)                                 # the descriptor reads a planted host
    stub_pipeline(monkeypatch)
    asked: list = []

    def inventory(search=None, probe=False):          # the seam `use_site` planted, with a counter
        asked.append(probe)
        return dict(DOCTOR_INFOS)

    monkeypatch.setattr(tools, "inventory", inventory)     # cli.tools IS environment.tools IS tools
    capsys.readouterr()
    assert cli.main(run_args()) == 0
    assert asked == [True]                              # probed once, for the gate, and reused
    assert environment.load(site.dir).facts["tools"].value == {
        name: info.version for name, info in DOCTOR_INFOS.items()}   # the same answers, recorded
# --- a site's extra ports, recorded at run start ------------------------------------------------

def test_run_records_the_final_extra_ports(tmp_path, monkeypatch):
    """run.json carries the site's extra ports from run start, so the run page can show the final
    list even when the ports stage did not run — and a site with no `ports:` block records none."""
    site = use_site(tmp_path, monkeypatch, ports={"extra": "cdn"})
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["ports_extra"] == [2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880]
    assert seen["ctx"].ports_extra == tuple(saved["ports_extra"])    # the stages see the same list
    assert RunState.load(seen["ctx"].run_dir).ports_extra == saved["ports_extra"]

    make_site(tmp_path / "sites", name="plain")        # a site as every site written today
    approve(load_site("plain", root=tmp_path / "sites"))
    other = stub_pipeline(monkeypatch)
    assert cli.main(["run", "--site", "plain", "--engagement", EID, "--range", RANGE,
                     "--profile", "quick", "--no-baseline"]) == 0
    assert json.loads((other["ctx"].run_dir / "run.json").read_text())["ports_extra"] is None


# --- name targets: `scan run --target NAME` ---------------------------------------------------
# A name is resolved once, in cmd_run, before the run folder exists; what it resolves to is in
# scope for that run, for that name, and run.json records the answer. `cli.resolver` is the seam
# the `app` fixture replaces, so none of these tests ask DNS anything.

NUCLEI = "3.11.1"                     # the nuclei version the carry baseline compares
TPL = {"pass_a_templates_selected": 0,
       "templates_sha256": hashlib.sha256(b"a template set\n").hexdigest(),
       "template_filter": __import__("scanengine.outside_fetch", fromlist=["filter_id"]).filter_id()}   # NEXT 352


def plant_finished_web(ctx, state) -> None:
    """The fake pipeline's run, as a finished nuclei run: the run.json web counts and the files a
    later run reads its web carry baseline out of."""
    state.stages["web"] = StageState(state="done",
                                     counts={"findings": 0, "pass_a_rule": PASS_A_RULE,
                                             "pass_b_rule": PASS_B_AS_RULE} | TPL)
    state.state, state.finished = "done", "2026-11-12T15:00:00+05:30"
    state.save(ctx.run_dir)
    (ctx.run_dir / "inventory.json").write_text("[]", encoding="utf-8")
    (ctx.run_dir / "nuclei.jsonl").write_text("", encoding="utf-8")
    (ctx.run_dir / webcarry.SERVICES_JSON).write_text("{}", encoding="utf-8")


def rebuild_scopes(monkeypatch) -> list:
    """The scopes `scan rebuild` judges by, captured where the two analysis steps get them: this
    run folder holds no raw tool output to re-derive an inventory from."""
    seen = []
    monkeypatch.setattr(cli, "_vulns_step", lambda run_dir, scope, table: seen.append(scope))
    monkeypatch.setattr(cli, "_analyse", lambda run_dir, site, scope, table, target_range,
                        profile: seen.append(scope) or True)
    return seen


def test_run_resolves_each_name_and_records_its_targets(app, monkeypatch):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME])) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    [target] = saved["targets"]
    assert target["name"] == NAME and target["addresses"] == [NAME_IP]
    assert target["refused"] == []
    assert datetime.fromisoformat(target["resolved_at"])         # one ISO time, at run start
    assert seen["ctx"].scope.via_name_only(NAME_IP)              # in scope only because it was named


def test_the_audit_line_carries_the_target_map(app, tmp_path, monkeypatch):
    """Every audit record says which name resolved to which address — under `name_targets`, because
    the guard's own ALLOWED record already has a `targets` list of the call's."""
    def one_call(ctx):                        # one allowed nmap call writes one audit record
        ctx.guard.vet("nmap", ["-Pn", "-p", "22", NAME_IP])

    stub_pipeline(monkeypatch, one_call)
    assert cli.main(target_args([NAME])) == 0
    lines = audit_lines(tmp_path)
    assert lines
    for line in lines:
        assert line["name_targets"] == {NAME: [NAME_IP]}
    assert [l["targets"] for l in lines if l["result"] == "ALLOWED"] == [[NAME_IP]]


def test_a_range_only_run_audits_no_name_targets(site, tmp_path, monkeypatch):
    """A run that named no name keeps exactly today's audit keys."""
    approve(site)

    def one_call(ctx):
        ctx.guard.vet("nmap", ["-Pn", "-p", "22", "192.0.2.2"])

    stub_pipeline(monkeypatch, one_call)
    assert cli.main(run_args()) == 0
    lines = audit_lines(tmp_path)
    assert lines and all("name_targets" not in line for line in lines)


def test_a_name_run_finds_its_web_carry_baseline(tmp_path, monkeypatch, capsys):
    """run.json:range is the run's target LABEL, so the carry lookup has to use that same label
    (ctx.label): by ctx.target_range a name run never finds a run to carry from."""
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)
    approve(site, ranges=[], hosts=(NAME,))
    monkeypatch.setattr(cli, "resolver", lambda name: [NAME_IP])
    monkeypatch.setattr(cli.tools, "inventory", lambda search=None, probe=False: dict(
        INFOS, nuclei=tools.ToolInfo("nuclei", "/usr/bin/nuclei", False, NUCLEI)))
    seen = []

    def fake(state, ctx, oui_table, registry=None):
        seen.append(ctx)
        plant_finished_web(ctx, state)
        return state

    monkeypatch.setattr(cli, "run_pipeline", fake)
    assert cli.main(target_args([NAME], "--run-id", "20261112_145000")) == 0
    assert cli.main(target_args([NAME], "--run-id", "20261112_145001")) == 0
    first, second = seen
    assert second.label == f"hosts:{NAME}"
    base, why = webcarry.load_baseline(second.run_dir, second.label, "quick", NUCLEI, TPL,
                                       scope_sha256=second.scope_sha256)
    assert why is None, why
    assert base.run_dir == first.run_dir


def test_a_name_with_no_a_record_is_refused_before_any_run_folder(app, tmp_path, capsys):
    assert cli.main(target_args([GONE])) == 2
    err = capsys.readouterr().err
    assert GONE in err and "no IPv4 A record" in err and "Traceback" not in err
    assert len(err.strip().splitlines()) == 1               # one line, like every other refusal
    assert not (tmp_path / "runs").exists()


def test_a_name_that_only_resolves_to_denied_addresses_is_refused_with_exit_2(app, tmp_path,
                                                                             monkeypatch, capsys):
    monkeypatch.setattr(cli, "resolver", lambda name: ["192.0.2.250"])
    assert cli.main(target_args([NAME])) == 2
    err = capsys.readouterr().err
    assert "192.0.2.250" in err and "scope.deny" in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()


def test_a_name_that_resolves_to_this_scanner_or_a_metadata_address_is_refused(app, tmp_path,
                                                                              monkeypatch, capsys):
    monkeypatch.setattr(cli, "local_ips", lambda: {NAME_IP})
    monkeypatch.setattr(cli, "resolver", lambda name: [NAME_IP, "169.254.169.254"])
    assert cli.main(target_args([NAME])) == 2
    err = capsys.readouterr().err
    assert NAME in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()


def test_a_name_the_engagement_does_not_cover_is_refused_before_any_run_folder(app, tmp_path,
                                                                              capsys):
    """scope.hosts allows this name; this approval does not carry it, so it is no target."""
    assert cli.main(target_args(["nope.example.com"])) == 2
    err = capsys.readouterr().err
    assert "nope.example.com" in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()


def test_a_target_that_is_not_a_name_is_refused_before_any_run_folder(app, tmp_path, capsys):
    """--target goes through hostscope.split_hosts, so an address among the names is refused as
    that entry's problem, in the one line the other refusals get."""
    assert cli.main(target_args(["192.0.2.5"])) == 2
    err = capsys.readouterr().err
    assert "192.0.2.5" in err and "Traceback" not in err
    assert len(err.strip().splitlines()) == 1
    assert not (tmp_path / "runs").exists()


def test_a_wildcard_in_the_target_field_is_refused_before_any_run_folder(app, tmp_path, capsys):
    """F7: `*.example.com` approves subdomains in scope.hosts but as a --target it names no host
    to resolve, so the sentence reaches the user as that entry's problem, in the one line the
    other refusals get, and no run starts."""
    assert cli.main(target_args(["*.example.com"])) == 2
    err = capsys.readouterr().err
    assert "a *. entry approves subdomains in scope.hosts; name the host itself to scan it" in err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert not (tmp_path / "runs").exists()


def test_a_run_with_neither_range_nor_target_is_refused(app, tmp_path, capsys):
    """--range is no longer required, so a run saying nothing at all has to be refused as clearly."""
    assert cli.main(["run", "--site", SITE, "--engagement", EID, "--profile", "quick",
                     "--no-baseline"]) == 2
    err = capsys.readouterr().err
    assert "--range" in err and "--target" in err and "Traceback" not in err
    assert not (tmp_path / "runs").exists()


def test_a_name_only_run_labels_its_range_as_hosts(app, monkeypatch):
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME])) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["range"] == f"hosts:{NAME}"
    assert RunState.load(seen["ctx"].run_dir).range == f"hosts:{NAME}"      # the label round-trips


def test_a_range_and_a_name_run_labels_both_and_keeps_the_stage_context_range(tmp_path, monkeypatch):
    site = use_site(tmp_path, monkeypatch, scopes=HOST_SCOPES)   # an approval covering both kinds
    approve(site, ranges=(COVERS,), hosts=(NAME,))
    monkeypatch.setattr(cli, "resolver", lambda name: [NAME_IP])
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME], "--range", RANGE)) == 0
    ctx = seen["ctx"]
    label = f"{RANGE} + hosts:{NAME}"
    assert json.loads((ctx.run_dir / "run.json").read_text())["range"] == label
    assert ctx.label == label                     # what a later run's web carry baseline is matched
    assert ctx.target_range == RANGE              # and the range a stage scans, unchanged


def test_a_range_only_run_records_no_targets(site, monkeypatch):
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert saved["range"] == RANGE                                   # exactly the CIDR, as today
    assert saved["targets"] is None and saved["targets_refused"] is None
    assert RunState.load(seen["ctx"].run_dir).targets is None


def test_a_run_that_kept_one_name_still_records_the_other_as_refused(app, monkeypatch):
    """One good name is enough to run, but the run says out loud that the other got nothing."""
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME, GONE])) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert [t["name"] for t in saved["targets"]] == [NAME]
    assert saved["targets_refused"] == [{"name": GONE, "reason": "no IPv4 A record"}]


def test_a_comma_separated_target_list_runs_both_names(app, monkeypatch):
    """`--target a,b` is the two names two --target flags are, in the order they were said."""
    monkeypatch.setattr(cli, "resolver",
                        lambda name: [NAME_IP] if name == NAME else ["192.0.2.20"])
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([f"{NAME},{GONE}"])) == 0
    saved = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    assert [t["name"] for t in saved["targets"]] == [NAME, GONE]


def test_a_rebuild_of_a_name_run_keeps_its_address_in_scope(app, monkeypatch, capsys):
    """A rebuild judges what the run judged: the map comes from run.json:targets, so those
    addresses are still in scope — and a rebuild resolves nothing a second time."""
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME])) == 0
    run_dir = seen["ctx"].run_dir

    def no_dns(name):
        raise AssertionError("a rebuild reads run.json:targets; it does not resolve")

    monkeypatch.setattr(cli, "resolver", no_dns)
    scopes = rebuild_scopes(monkeypatch)
    capsys.readouterr()
    assert cli.main(["rebuild", str(run_dir), "--site", SITE]) == 0
    assert scopes and all(scope.allows(NAME_IP) for scope in scopes)
    assert scopes[0].via_name_only(NAME_IP)


def test_a_rebuild_after_the_address_was_denied_does_not_allow_it(app, monkeypatch, capsys):
    """scope.deny is the CURRENT site's: an address denied since the run is not in scope on rebuild."""
    seen = stub_pipeline(monkeypatch)
    assert cli.main(target_args([NAME])) == 0
    (app.dir / "scope.deny").write_text("192.0.2.250/32\n192.0.2.3/32\n", encoding="utf-8")
    scopes = rebuild_scopes(monkeypatch)
    capsys.readouterr()
    assert cli.main(["rebuild", str(seen["ctx"].run_dir), "--site", SITE]) == 0
    assert scopes and all(not scope.allows(NAME_IP) for scope in scopes)


def test_run_records_the_profile_definition_it_ran_under(site, monkeypatch):
    """D-23 (Swayam 20 Nov: "record the stages now, hash it later"): profiles.yml is not part of the
    approval, so each run records the profile entry exactly as it was loaded, and its digest goes on
    every audit line; a profile widened after the approval then shows up in the run's own records."""
    approve(site)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 0
    state = json.loads((seen["ctx"].run_dir / "run.json").read_text())
    entry = engagement.load_profiles(cli.CONFIG / "profiles.yml")[state["profile"]]
    assert state["profile_definition"] == json.loads(json.dumps(entry))
    assert state["profile_definition"]["stages"] == entry["stages"]
    assert state["profile_sha256"] == engagement.profile_digest(entry)
    assert seen["ctx"].guard.audit_extra["profile_sha256"] == state["profile_sha256"]


# --- final review M3 + NETLIMIT-1: the approval always names its speed; clients get one question ---
from scanengine.intensity import SCALE, TODAY, resolve_intensity      # noqa: E402

ENG_NEW = ["engagement", "new", "--site", SITE, "--id", EID, "--approver-name", APPROVER[0],
       "--approver-role", APPROVER[1], "--approver-email", APPROVER[2], "--ranges", COVERS,
       "--profiles", "quick", "--from", FROM_ISO, "--to", TO_ISO]


def _resolved(site):
    return resolve_intensity(site.intensity, load_engagement(site, EID).intensity)[0]


def test_engagement_new_writes_the_scale_preset_by_default(site, capsys):
    """SPEED-2: the checksummed text names the speed. No flag = standard speed = scale."""
    assert cli.main(ENG_NEW) == 0
    got = capsys.readouterr()
    assert got.out.strip() == str(site.dir / "engagements" / f"{EID}.yml")   # stdout: the path only
    assert "standard speed" in got.err
    doc = yaml.safe_load((site.dir / "engagements" / f"{EID}.yml").read_text())
    assert doc["intensity"] == {"preset": "scale"}
    assert load_engagement(site, EID).intensity.preset == "scale"           # checksum round-trips
    assert _resolved(site) == SCALE


def test_engagement_new_network_limit_writes_today(site, capsys):
    assert cli.main([*ENG_NEW, "--network-limit"]) == 0
    assert "limited: network limit (web scanners at most 50 req/s; port scanners at most 300 pps)" in capsys.readouterr().err
    doc = yaml.safe_load((site.dir / "engagements" / f"{EID}.yml").read_text())
    assert doc["intensity"] == {"preset": "today"}
    assert _resolved(site) == TODAY                    # a scale site is slowed by the approval


def test_engagement_new_network_limit_with_the_client_s_numbers(site, capsys):
    assert cli.main([*ENG_NEW, "--network-limit", "--limit-rps", "20", "--limit-pps", "100"]) == 0
    assert "limited: network limit (web scanners at most 20 req/s; port scanners at most 100 pps)" in capsys.readouterr().err
    got = _resolved(site)
    assert (got.preset, got.web_rps, got.port_rate) == ("today", 20, 100)


@pytest.mark.parametrize("extra", [["--limit-rps", "20"], ["--limit-pps", "100"],
                                   ["--network-limit", "--limit-rps", "0"]])
def test_engagement_new_limit_numbers_need_the_flag_and_are_positive(site, capsys, extra):
    assert cli.main([*ENG_NEW, *extra]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert not (site.dir / "engagements" / f"{EID}.yml").exists()


def test_an_old_approval_with_no_intensity_still_runs_scale(site):
    """NETLIMIT-1 (supersedes OLDAPPR-1): an approval written before the presets loads unchanged
    and runs the scale default; nothing asks the client to re-sign."""
    approve(site)                                       # new_engagement with no intensity at all
    doc = yaml.safe_load((site.dir / "engagements" / f"{EID}.yml").read_text())
    assert "intensity" not in doc
    assert load_engagement(site, EID).intensity is None and _resolved(site) == SCALE


def test_the_speed_line_never_says_more_than_the_scan_runs(site, capsys):
    """N-1: a client number above today's value is shown as today's (the lower value wins)."""
    assert cli.main([*ENG_NEW, "--network-limit", "--limit-rps", "500", "--limit-pps", "500"]) == 0
    assert "limited: network limit (web scanners at most 50 req/s; port scanners at most 300 pps)" in capsys.readouterr().err
    got = _resolved(site)
    assert (got.web_rps, got.port_rate) == (50, 300)


def test_a_non_ascii_digit_limit_is_refused_in_one_line(site, capsys):
    assert cli.main([*ENG_NEW, "--network-limit", "--limit-rps", "\u00b2"]) == 2
    err = capsys.readouterr().err
    assert "positive whole number" in err and len(err.strip().splitlines()) == 1


def test_run_without_a_vendor_table_is_refused_and_allow_gaps_records_it(tmp_path, monkeypatch,
                                                                         capsys):
    """DQ3 (PEN-RECS-24N-2): a run that lists `ports` and has no vendor table would lose every deep
    probe once any host is on-link, so `scan run` refuses (exit 2) before any run folder; with
    --allow-gaps it starts and the gap is recorded as one the operator overrode."""
    site = use_site(tmp_path, monkeypatch, infos=DOCTOR_INFOS)
    approve(site)
    fresh_kb(monkeypatch)
    monkeypatch.setattr(oui, "DEFAULT_OUI", tmp_path / "no-oui" / "oui.csv")
    seen = stub_pipeline(monkeypatch)
    assert cli.main(run_args()) == 2
    assert "scan update-oui" in capsys.readouterr().err
    assert not seen
    assert cli.main(run_args("--allow-gaps")) == 0
    gaps = recorded_gaps(seen)
    assert f"started despite: {analyse.NO_VENDOR_TABLE_RUN}" in gaps
