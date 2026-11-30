"""Fleet-level SIEM coverage: registered agents that are dark and that this scan could not locate.

The engine ties an agent to a scanned host by its registered address only, so a dark agent whose
address did not answer reaches no device and, before this feature, no finding (only the fleet
appendix). Spec: docs/superpowers/plans/2026-11-13-fleet-coverage-finding.md. Synthetic register,
documentation ranges and fake names only; no scan, no network.
"""
import json

import pytest
from datetime import datetime
from pathlib import Path

from helpers import make_scope
from scanengine.analyse import analyse

CONFIG = Path(__file__).resolve().parents[1] / "config"
STARTED = "2026-11-13T10:00:00+05:30"
REF = int(datetime.fromisoformat(STARTED).timestamp())
DAY = 86400
SITE_SCOPE = make_scope(["192.0.2.0/24"], deny=["192.0.2.250/32"])
RANGES = ["192.0.2.0/25"]                     # the engagement approved half the site scope
SHA = "ab" * 32
LIVE = ["192.0.2.10", "192.0.2.11"]           # the addresses that answered this scan


def agent(id, name, ip, status="disconnected", days=None):
    return {"id": id, "name": name, "ip": ip, "status": status, "os": "Linux",
            "last_keepalive": None if days is None else REF - days * DAY}


REGISTER = [
    agent("0", "mgr-lab", "192.0.2.11", "active", 0),
    agent("1", "pc-inside", "192.0.2.20", days=3),            # in scope, dark, not located
    agent("2", "pc-roaming", "198.51.100.7", days=40),        # outside the site scope
    agent("3", "pc-denied", "192.0.2.250", days=5),           # in allow but denied
    agent("4", "pc-unapproved", "192.0.2.200", days=2),       # in allow, outside the engagement
    agent("5", "pc-seen", "192.0.2.10", days=1),              # dark but its address answered
    agent("6", "pc-never", "any", "never_connected"),         # no usable address
]


def plant(tmp_path: Path, register=REGISTER, *, ranges=RANGES, site="lab", sha=SHA) -> Path:
    run_dir = tmp_path / "runs" / site / "20261113_100000"
    run_dir.mkdir(parents=True)
    (run_dir / "hosts.json").write_text(json.dumps(
        [{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in LIVE]))
    if register is not None:
        (run_dir / "wazuh_agents.json").write_text(json.dumps(register))
    # written raw so the same fixture loads on code that predates the `ranges` field
    (run_dir / "run.json").write_text(json.dumps({
        "id": run_dir.name, "range": "192.0.2.0/25", "profile": "standard", "started": STARTED,
        "scanner_ip": "192.0.2.2", "privileged": False, "stages": {}, "state": "done",
        "finished": STARTED, "site": site, "engagement": "e-lab", "scope_sha256": sha,
        "ranges": ranges}))
    return run_dir


def live_analyse(run_dir: Path, **kw) -> dict:
    """analyse() as the pipeline calls it: with the engagement-narrowed scope."""
    analyse(run_dir, CONFIG, SITE_SCOPE.narrowed(RANGES), {}, "192.0.2.0/25", "standard", **kw)
    return json.loads((run_dir / "findings.json").read_text())


def fleet_rules(findings: dict) -> list[str]:
    return [f["rule"] for f in findings["findings"] if f["rule"].startswith("fleet-")]


def by_rule(findings: dict) -> dict:
    return {f["rule"]: f for f in findings["findings"] if f["rule"].startswith("fleet-")}


# --- Task 0 -> Task 1: the gap is closed ----------------------------------------------------------

def test_task0_dark_unlocated_agents_now_produce_the_fleet_findings(tmp_path):
    """Was the Task 0 absence test (it passed at a4b12cf, on main's code): the same run now carries them."""
    assert fleet_rules(live_analyse(plant(tmp_path))) == [
        "fleet-agent-dark-inscope", "fleet-agent-dark-offscope", "fleet-agent-dark-address-unknown"]


# --- Task 1 [SECURITY REVIEW]: who is in, out, or unknown ------------------------------------------

def test_each_dark_unlocated_agent_lands_in_exactly_one_group(tmp_path):
    got = by_rule(live_analyse(plant(tmp_path)))
    names = {rule: [a["name"] for a in f["agents"]] for rule, f in got.items()}
    assert names == {"fleet-agent-dark-inscope": ["pc-inside"],
                     # deny beats allow; outside the engagement's ranges is outside the assessment
                     "fleet-agent-dark-offscope": ["pc-denied", "pc-roaming", "pc-unapproved"],
                     "fleet-agent-dark-address-unknown": ["pc-never"]}
    assert {rule: f["count"] for rule, f in got.items()} == {
        "fleet-agent-dark-inscope": 1, "fleet-agent-dark-offscope": 3,
        "fleet-agent-dark-address-unknown": 1}
    assert {rule: f["severity"] for rule, f in got.items()} == {
        "fleet-agent-dark-inscope": "medium", "fleet-agent-dark-offscope": "info",
        "fleet-agent-dark-address-unknown": "info"}
    assert all(f["devices"] == [] for f in got.values())


def test_a_dark_agent_whose_address_answered_is_left_to_the_per_host_rule(tmp_path):
    got = by_rule(live_analyse(plant(tmp_path)))
    every = [a["name"] for f in got.values() for a in f["agents"]]
    assert "pc-seen" not in every and "mgr-lab" not in every


def test_an_all_active_register_and_an_absent_register_give_no_fleet_finding(tmp_path):
    active = [agent("1", "pc-a", "192.0.2.20", "active", 0),
              agent("2", "pc-b", "198.51.100.7", "active", 0)]
    assert fleet_rules(live_analyse(plant(tmp_path / "a", active))) == []
    # no register at all (wazuh_checked false on every device): nothing can be claimed
    assert fleet_rules(live_analyse(plant(tmp_path / "b", None))) == []


def test_the_evidence_carries_each_agent_with_its_age_and_the_scope_it_was_judged_by(tmp_path):
    got = by_rule(live_analyse(plant(tmp_path)))
    inside = got["fleet-agent-dark-inscope"]
    assert inside["agents"] == [{"id": "1", "name": "pc-inside", "ip": "192.0.2.20",
                                 "status": "disconnected", "last_keepalive": REF - 3 * DAY,
                                 "age_days": 3, "scope": "in"}]
    never = got["fleet-agent-dark-address-unknown"]["agents"][0]
    assert never["age_days"] is None and never["scope"] == "unknown"   # no keepalive: no age
    roaming = next(a for a in got["fleet-agent-dark-offscope"]["agents"] if a["name"] == "pc-roaming")
    assert roaming["age_days"] == 40 and roaming["scope"] == "out"
    for f in got.values():
        assert f["classified_with"] == {"scope_sha256": SHA, "ranges": RANGES}


def test_the_findings_stay_worst_first_with_the_per_host_ones(tmp_path):
    from scanengine.rules import SEVERITIES
    findings = live_analyse(plant(tmp_path))["findings"]
    ranks = [SEVERITIES.index(f["severity"]) for f in findings]
    assert ranks == sorted(ranks) and len(fleet_rules({"findings": findings})) == 3


def test_classify_uses_the_whole_scope_and_parse_ipv4():
    from scanengine.coverage import classify
    narrowed = SITE_SCOPE.narrowed(RANGES)
    assert classify(narrowed, "192.0.2.20") == "in"
    assert classify(narrowed, "192.0.2.250") == "out"           # denied
    assert classify(narrowed, "192.0.2.200") == "out"           # in allow, outside the limit
    assert classify(SITE_SCOPE, "192.0.2.200") == "in"          # no limit: the site scope
    assert classify(narrowed, "198.51.100.7") == "out"
    for bad in ("any", "", None, 3232235777, "192.0.2.020", "192.0.2.0/24", "host.example",
                " 192.0.2.20"):
        assert classify(narrowed, bad) == "unknown", bad


def test_the_age_counts_whole_days_before_the_run_started_and_never_goes_negative():
    from scanengine.coverage import age_days
    assert age_days(REF - 3 * DAY - 5, REF) == 3
    assert age_days(REF - DAY + 1, REF) == 0
    assert age_days(REF + 600, REF) == 0               # a keepalive after the run's start
    assert age_days(None, REF) is None and age_days(REF, None) is None
    assert age_days(True, REF) is None and age_days("1794400000", REF) is None


def test_severities_and_the_age_cutoff_come_from_the_site_coverage_config(tmp_path):
    from scanengine.coverage import CoverageConfig
    cfg = CoverageConfig(severity_inscope="high", severity_offscope="low",
                         ignore_dark_older_than_days=30)
    got = by_rule(live_analyse(plant(tmp_path), coverage=cfg))
    assert got["fleet-agent-dark-inscope"]["severity"] == "high"
    off = got["fleet-agent-dark-offscope"]
    assert off["severity"] == "low"
    # pc-roaming (40 days) is left out of the finding; an agent with no keepalive has no age to cut
    assert [a["name"] for a in off["agents"]] == ["pc-denied", "pc-unapproved"]
    assert off["count"] == 2 and off["ignored_older_than_days"] == {"days": 30, "agents": 1}
    assert got["fleet-agent-dark-address-unknown"]["severity"] == "info"
    assert [a["name"] for a in got["fleet-agent-dark-address-unknown"]["agents"]] == ["pc-never"]


def test_a_group_cut_to_nothing_by_the_age_cutoff_is_no_finding(tmp_path):
    from scanengine.coverage import CoverageConfig
    got = by_rule(live_analyse(plant(tmp_path), coverage=CoverageConfig(ignore_dark_older_than_days=0)))
    assert "fleet-agent-dark-offscope" not in got and "fleet-agent-dark-inscope" not in got
    assert "fleet-agent-dark-address-unknown" in got


def test_a_rebuild_classifies_exactly_as_the_live_run_did(tmp_path, monkeypatch):
    """the reviewer's 21:48 ruling: rebuild narrows the site scope by run.json's ranges, as cli.py did."""
    import argparse
    from scanengine import cli
    from test_report_context import make_site
    sites = tmp_path / "sites"
    d = make_site(sites, name="lab")
    (d / "scope.allow").write_text("192.0.2.0/24\n")
    (d / "scope.deny").write_text("192.0.2.250/32\n")
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    from scanengine.site import scope_sha256
    approved = scope_sha256(d)                # the live run's files are the ones on disk now
    run_dir = plant(tmp_path, sha=approved)
    live = (live_analyse(run_dir, scope_sha256=approved),
            (run_dir / "findings.json").read_bytes())
    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0
    assert (run_dir / "findings.json").read_bytes() == live[1]
    off = by_rule(json.loads(live[1]))["fleet-agent-dark-offscope"]
    assert "pc-unapproved" in [a["name"] for a in off["agents"]]   # the limit held on rebuild


def test_a_run_without_recorded_ranges_is_judged_by_the_site_scope_and_says_so(tmp_path):
    run_dir = plant(tmp_path, ranges=None)
    analyse(run_dir, CONFIG, SITE_SCOPE, {}, "192.0.2.0/25", "standard")
    got = by_rule(json.loads((run_dir / "findings.json").read_text()))
    assert [a["name"] for a in got["fleet-agent-dark-inscope"]["agents"]] == ["pc-inside",
                                                                              "pc-unapproved"]
    assert got["fleet-agent-dark-inscope"]["classified_with"] == {"scope_sha256": SHA,
                                                                  "ranges": None}


def test_run_json_round_trips_the_engagement_ranges(tmp_path):
    from scanengine.run import RunState
    run_dir = plant(tmp_path)
    assert RunState.load(run_dir).ranges == RANGES


def test_the_pipeline_hands_analyse_the_site_coverage_config(tmp_path, monkeypatch):
    from dataclasses import replace
    from helpers import make_ctx
    from scanengine import pipeline
    from scanengine.coverage import CoverageConfig
    from scanengine.site import load_site
    from test_full_report import new_state, ok, setup
    from test_report_context import make_site
    make_site(tmp_path / "sites", name="lab")
    cfg = CoverageConfig(severity_inscope="high")
    seen = {}
    monkeypatch.setattr(pipeline, "analyse", lambda *a, **k: seen.update(k) or {})
    ctx = make_ctx(setup(tmp_path))
    ctx.site = replace(load_site("lab", root=tmp_path / "sites"), coverage=cfg)
    ctx.analyst = False
    pipeline.run_pipeline(new_state(post=("analyse",)), ctx, {}, {"discover": ok})
    assert seen["coverage"] == cfg
    from scanengine.site import scope_sha256           # review 1: the hash at classification
    assert seen["scope_sha256"] == scope_sha256(ctx.site.dir)


# --- the site's coverage: block --------------------------------------------------------------------

def _site_with(tmp_path, block):
    import yaml
    from scanengine.site import load_site
    from test_report_context import make_site
    d = make_site(tmp_path, name="lab")
    cfg = yaml.safe_load((d / "site.yml").read_text())
    cfg["coverage"] = block
    (d / "site.yml").write_text(yaml.safe_dump(cfg))
    return load_site("lab", root=tmp_path)


def test_a_site_without_a_coverage_block_gets_the_defaults(tmp_path):
    from scanengine.coverage import CoverageConfig
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path, name="lab")
    assert load_site("lab", root=tmp_path).coverage == CoverageConfig(
        severity_inscope="medium", severity_offscope="info", ignore_dark_older_than_days=None)
    assert _site_with(tmp_path / "null", None).coverage == CoverageConfig()


def test_a_site_coverage_block_overrides_each_knob(tmp_path):
    from scanengine.coverage import CoverageConfig
    got = _site_with(tmp_path, {"dark_agent_severity_inscope": "high",
                                "dark_agent_severity_offscope": "low",
                                "ignore_dark_older_than_days": 90}).coverage
    assert got == CoverageConfig("high", "low", 90)


def test_a_bad_coverage_block_is_refused_naming_the_file_and_key(tmp_path):
    import pytest
    from scanengine.site import SiteError
    bad = [({"dark_agent_severity_inscop": "high"}, "unknown key(s) dark_agent_severity_inscop"),
           ({"dark_agent_severity_inscope": "urgent"}, "coverage.dark_agent_severity_inscope"),
           ({"dark_agent_severity_offscope": 3}, "coverage.dark_agent_severity_offscope"),
           ({"ignore_dark_older_than_days": -1}, "ignore_dark_older_than_days"),
           ({"ignore_dark_older_than_days": True}, "ignore_dark_older_than_days"),
           ({"ignore_dark_older_than_days": "30"}, "ignore_dark_older_than_days"),
           (["medium"], "coverage must be a mapping")]
    for i, (block, says) in enumerate(bad):
        with pytest.raises(SiteError) as exc:
            _site_with(tmp_path / str(i), block)
        assert says in str(exc.value) and "site.yml" in str(exc.value), block


# --- Task 2: the report, the summary, the cli line and the analyst facts ---------------------------

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")


def _lab(tmp_path):
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path / "sites", name="lab")
    return load_site("lab", root=tmp_path / "sites")


def _analysed(tmp_path, **kw) -> Path:
    run_dir = plant(tmp_path)
    live_analyse(run_dir, **kw)
    return run_dir


def test_the_report_counts_and_expands_a_device_less_fleet_finding(tmp_path):
    from collections import Counter
    from scanengine import report
    ctx = report.build_context(_analysed(tmp_path), _lab(tmp_path), NOW)
    fleet = [f for f in ctx["findings"] if f["rule"].startswith("fleet-")]
    assert [f["devices"] for f in fleet] == [[], [], []]
    per_host = Counter(f["severity"] for f in ctx["findings"] if not f["rule"].startswith("fleet-"))
    sev = ctx["kpis"]["findings_by_severity"]
    assert sev["medium"] - per_host["medium"] == 1 and sev["info"] - per_host["info"] == 2
    inside = next(f for f in fleet if f["rule"] == "fleet-agent-dark-inscope")
    assert inside["agents"][0]["name"] == "pc-inside" and inside["agents"][0]["last_seen"] != "never"
    never = next(f for f in fleet if f["rule"] == "fleet-agent-dark-address-unknown")
    assert never["agents"][0]["last_seen"] == "never"
    acts = {a["title"]: a for a in ctx["actions"]}
    assert acts[inside["title"]]["devices"] == 0 and acts[inside["title"]]["agents"] == 1
    assert all("agents" not in a for a in ctx["actions"] if a["title"] != inside["title"]
               and not a["title"].startswith("SIEM agents"))


def test_a_device_less_finding_raised_to_high_reads_as_agents_in_the_summary(tmp_path):
    from scanengine import report
    from scanengine.coverage import CoverageConfig
    run_dir = _analysed(tmp_path, coverage=CoverageConfig(severity_inscope="high"))
    points = report.build_context(run_dir, _lab(tmp_path), NOW)["summary_points"]
    assert ("SIEM agents last seen on the assessed network are not reporting: "
            "1 agent(s) (pc-inside)") in points
    assert not any("0 device(s)" in p for p in points)


def _findings_page(html):
    """Page 3 of the v2 main report: its own <section>, opening tag to close."""
    start = html.index('id="findings">')
    return html[start:html.index("</section>", start)]


def _rule_row(findings, rule):
    """The finding's own row of the findings table (rule id to the row's close)."""
    start = findings.index(f'<span class="mono mut rule">{rule}</span>')
    return findings[start:findings.index("</tr>", start)]


def _agent_table(findings, heading):
    """The agent table printed under the findings table, from its heading to the table's close."""
    start = findings.index(f"<h3>{heading}</h3>")
    return findings[start:findings.index("</table>", start)]


def test_the_report_page_shows_the_agent_evidence_not_an_empty_affects_line(tmp_path):
    from scanengine import report
    html = report.render_main(report.build_context(_analysed(tmp_path), _lab(tmp_path), NOW))
    findings = _findings_page(html)
    row = _rule_row(findings, "fleet-agent-dark-inscope")
    assert "Affects" not in row                           # the evidence is the agent table under the findings table
    card = _agent_table(findings, "SIEM agents last seen on the assessed network are not reporting")
    assert "pc-inside" in card and "192.0.2.20" in card and "3 days" in card and "in scope" in card
    unknown = _agent_table(findings, "SIEM agents with no usable registered address are not reporting")
    assert "pc-never" in unknown and "address unknown" in unknown and "never" in unknown


def test_the_action_list_counts_a_fleet_finding_in_agents(tmp_path):
    from scanengine import report
    html = report.render_main(report.build_context(_analysed(tmp_path), _lab(tmp_path), NOW))
    fix = html[html.index('id="fix-first">'):html.index('id="findings">')]
    row = fix[fix.index('data-key="f:fleet-agent-dark-inscope"'):]
    row = row[:row.index("</div></div></div>")]
    assert "1 agent (listed on the Findings page)" in row and "0 devices" not in row      # NEXT 168 R1 A1 restored


def test_the_cli_summary_names_the_agent_count_for_a_fleet_finding(tmp_path):
    from scanengine import cli
    text = cli.summary(_analysed(tmp_path))
    assert ("[medium] SIEM agents last seen on the assessed network are not reporting: "
            "1 agent(s)") in text
    assert not any(line.rstrip().endswith(":") for line in text.splitlines())


def test_the_analyst_fact_counts_the_agents_and_carries_no_agent_address(tmp_path):
    from scanengine import analyst
    index = analyst.build_facts(_analysed(tmp_path), _lab(tmp_path), NOW)["index"]
    fact = index["F:fleet-agent-dark-inscope"]["data"]
    assert fact["count"] == 0 and fact["agents"] == 1 and fact["devices"] == []
    assert "192.0.2.20" not in json.dumps(fact) and "pc-inside" not in json.dumps(fact)


# --- review wave (the reviewer 23:01 IST + the Spark review) -------------------------------------------

OTHER_SHA = "cd" * 32
CHANGED_LINE = ("Scope files changed since this run was approved; classification uses the current "
                "files.")


def test_r1_classified_with_names_the_scope_used_and_flags_a_change_since_approval(tmp_path):
    same = by_rule(live_analyse(plant(tmp_path / "a"), scope_sha256=SHA))
    for f in same.values():
        assert f["classified_with"] == {"scope_sha256": SHA, "ranges": RANGES}
    changed = by_rule(live_analyse(plant(tmp_path / "b"), scope_sha256=OTHER_SHA))
    for f in changed.values():
        assert f["classified_with"] == {"scope_sha256": OTHER_SHA, "ranges": RANGES,
                                        "approved_scope_sha256": SHA,
                                        "scope_changed_since_approval": True}


def test_r1_a_rebuild_after_a_scope_edit_says_so_under_each_fleet_finding(tmp_path, monkeypatch):
    import argparse
    from scanengine import cli, report
    from scanengine.site import load_site, scope_sha256
    from test_report_context import make_site
    sites = tmp_path / "sites"
    d = make_site(sites, name="lab")
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites))
    monkeypatch.setattr(cli, "_oui_table", lambda path=None: {})
    run_dir = plant(tmp_path, sha=scope_sha256(d))
    (d / "scope.deny").write_text("192.0.2.250/32\n192.0.2.20/32\n")      # edited after approval
    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0
    got = by_rule(json.loads((run_dir / "findings.json").read_text()))
    assert all(f["classified_with"]["scope_changed_since_approval"] is True for f in got.values())
    assert got["fleet-agent-dark-offscope"]["classified_with"]["scope_sha256"] == scope_sha256(d)
    html = report.render_main(report.build_context(run_dir, load_site("lab", root=sites), NOW))
    for rule in got:
        assert CHANGED_LINE in _rule_row(_findings_page(html), rule), rule
    # an unchanged rebuild prints no such line
    assert cli.cmd_rebuild(argparse.Namespace(run_dir=str(run_dir), site=None)) == 0


def _fleet_finding(**over):
    return dict({"rule": "fleet-agent-dark-inscope", "severity": "medium",
                 "title": "SIEM agents last seen on the assessed network are not reporting",
                 "action": "Locate each agent.", "devices": [], "count": 2,
                 "agents": [{"id": "1", "name": "pc-inside", "ip": "192.0.2.20",
                             "status": "disconnected", "last_keepalive": REF - 3 * DAY,
                             "age_days": 3, "scope": "in"},
                            {"id": None, "name": None, "ip": None, "status": None,
                             "last_keepalive": None, "age_days": None, "scope": "unknown"}],
                 "classified_with": {"scope_sha256": SHA, "ranges": RANGES}}, **over)


def _console(tmp_path):
    from test_web_findings import build
    from test_web_findings import plant as web_plant
    from test_report_context import make_site
    runs_root, client = build(tmp_path)
    make_site(tmp_path / "sites", name="lab")
    web_plant(runs_root, "20261112_140000", devices=[], findings=[_fleet_finding()])
    return client


def test_r2_the_console_findings_page_shows_the_agents_evidence(tmp_path):
    from test_web_findings import card_html, visible
    body = _console(tmp_path).get("/runs/lab/20261112_140000/findings").text
    card = visible(card_html(body, "fleet-agent-dark-inscope"))
    for text in ("pc-inside", "192.0.2.20", "disconnected", "3 days", "in scope",
                 "address unknown"):
        assert text in card, text
    assert "None" not in card and "unknown" in card


def test_r2_fix_next_on_the_dashboard_shows_the_agents_too(tmp_path):
    body = _console(tmp_path).get("/classic").text
    panel = body[body.index("Fix next"):]
    panel = panel[:panel.index("</section>")]
    assert "pc-inside" in panel and "192.0.2.20" in panel and "2 agents" in panel
    assert "None" not in panel


def test_r3_the_analyst_is_told_about_device_less_findings_and_sees_the_fleet_ids(tmp_path):
    from scanengine import analyst
    prompt = (Path(analyst.__file__).parent / "templates" / "analyst-system.txt").read_text()
    assert "no devices" in prompt and "rank it by its agents" in prompt
    index = analyst.build_facts(_analysed(tmp_path), _lab(tmp_path), NOW)["index"]
    listed = {r["id"]: r for r in index["R:rules"]["data"]["rules"]}
    for rid in ("fleet-agent-dark-inscope", "fleet-agent-dark-offscope",
                "fleet-agent-dark-address-unknown"):
        assert rid in listed and listed[rid]["when"] == {} and listed[rid]["built_in"], rid
    assert listed["fleet-agent-dark-inscope"]["severity"] == "medium"


def test_r3_a_proposal_reusing_a_fleet_id_is_dropped(tmp_path):
    from scanengine import analyst_validate
    item = {"rule": {"id": "fleet-agent-dark-inscope", "severity": "low", "title": "dup",
                     "when": {"ports_any": [22]}, "action": "a"}}
    kept = {}
    reason = analyst_validate._proposal(item, kept, [], [{"id": "192.0.2.10", "ports": [
        {"port": 22, "proto": "tcp"}], "role": "linux"}])
    assert reason == "already exists (id fleet-agent-dark-inscope)"


def test_r4_the_off_scope_wording_does_not_assert_remoteness():
    from scanengine.coverage import RULE_OUT, TEXT
    _title, action = TEXT[RULE_OUT]
    assert action.startswith("Outside this engagement's approved scope (remote, roaming, denied "
                             "or not approved addresses). Locate each with its owner")
    assert "Check each remote" not in action and "VPN" not in action


def test_r5_import_harness_end_to_end_judges_by_the_site_scope_with_ranges_null(tmp_path,
                                                                               monkeypatch):
    from scanengine import cli
    from test_cli import make_harness, use_site
    use_site(tmp_path, monkeypatch)
    harness = make_harness(tmp_path)
    (harness / "wazuh_agents.txt").write_text(
        f"001|pc-inside|192.0.2.20|x|disconnected|{REF - 3 * DAY}|Linux\n"
        f"002|pc-roaming|198.51.100.7|x|disconnected|{REF - 40 * DAY}|Linux\n")
    assert cli.main(["import-harness", str(harness), "--site", "lab", "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", STARTED]) == 0
    # the one run folder the import wrote (a site's `.purge.lock` is a file, not a run)
    run_dir, = [p for p in (tmp_path / "runs" / "lab").iterdir() if p.is_dir()]
    got = by_rule(json.loads((run_dir / "findings.json").read_text()))
    assert [a["name"] for a in got["fleet-agent-dark-inscope"]["agents"]] == ["pc-inside"]
    assert [a["name"] for a in got["fleet-agent-dark-offscope"]["agents"]] == ["pc-roaming"]
    assert got["fleet-agent-dark-inscope"]["agents"][0]["age_days"] == 3
    cw = got["fleet-agent-dark-inscope"]["classified_with"]
    assert cw["ranges"] is None and cw["scope_sha256"] is not None
    assert "scope_changed_since_approval" not in cw          # an import has no approval to differ


def test_r5_the_report_says_how_many_old_agents_were_left_out(tmp_path):
    from scanengine import report
    from scanengine.coverage import CoverageConfig
    run_dir = _analysed(tmp_path, coverage=CoverageConfig(ignore_dark_older_than_days=30))
    html = report.render_main(report.build_context(run_dir, _lab(tmp_path), NOW))
    card = _rule_row(_findings_page(html), "fleet-agent-dark-offscope")
    assert "(1 more silent for over 30 days left out, see Appendix F)" in card


def test_r6_a_missing_name_id_or_address_reads_unknown_in_the_report_and_summary(tmp_path):
    from scanengine import report
    nameless = [agent("0", "mgr-lab", "192.0.2.11", "active", 0),
                {"id": None, "name": None, "ip": None, "status": "disconnected", "os": "",
                 "last_keepalive": None}]
    run_dir = plant(tmp_path, register=nameless)
    from scanengine.coverage import CoverageConfig
    live_analyse(run_dir, coverage=CoverageConfig(severity_offscope="high"))
    ctx = report.build_context(run_dir, _lab(tmp_path), NOW)
    html = report.render_main(ctx)
    findings = _findings_page(html)
    card = _rule_row(findings, "fleet-agent-dark-address-unknown") + _agent_table(
        findings, "SIEM agents with no usable registered address are not reporting")
    assert "None" not in card and "<td>unknown</td>" in card
    from scanengine.coverage import RULE_UNKNOWN
    f = next(f for f in ctx["findings"] if f["rule"] == RULE_UNKNOWN)
    assert report._summary_points([dict(f, severity="high")], ctx["kpis"])[0].endswith(
        "1 agent(s) (unknown)")
