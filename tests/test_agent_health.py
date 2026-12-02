"""SIEM agent health (Feature B): "installed but not reporting" is its own state.

Until now the inventory mapped active agents only, so a host whose agent was installed but
disconnected read as "no agent", and disconnected agents never reached the report. Now every
registered agent is matched by address whatever its status; "monitored" still means an active
agent (rule condition `wazuh: present|absent` keeps that meaning), a new condition `wazuh_status`
says which state, and the product rule `agent-not-reporting` fires for a server or workstation
whose agent is silent — never for a camera or a printer, whose address may have drifted onto a
stale registration. Synthetic RFC 5737 data only; the register is planted.
"""
import json
from datetime import datetime
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import analyst, inventory, report
from scanengine.inventory import agent_status, build, fleet
from scanengine.rules import _check_when, assign_roles, evaluate, load, matches
from scanengine.wazuh import parse_agents

CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
SCOPE = make_scope(["192.0.2.0/24"])
KEEP_OLD, KEEP_NEW = 1794400000, 1794475000            # two epochs, Wazuh's last_keepalive format


def agent(id, name, ip, status="active", keepalive=KEEP_NEW, os="Microsoft Windows 11 Pro"):
    return {"id": id, "name": name, "ip": ip, "status": status, "os": os,
            "last_keepalive": keepalive}


def plant(run_dir, ips, agents):
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                                    for ip in ips]))
    (run_dir / "wazuh_agents.json").write_text(json.dumps(agents))


def by_id(devices):
    return {d["id"]: d for d in devices}


# --- the register carries the keepalive ------------------------------------------------------------

def test_parse_agents_keeps_the_keepalive_as_wazuh_stores_it():
    rows = parse_agents("".join(json.dumps(r) + "\n" for r in (
        [0, "mgr", "127.0.0.1", "127.0.0.1", "active", 253402300799, "Linux"],
        [7, "pc-b", "192.0.2.9", "any", "disconnected", 1794400000, "Windows"],
        [8, "pc-c", "any", "any", "never_connected", None, "Windows"],
        [9, "pc-d", "192.0.2.12", "any", "pending", 0, "Windows"])))
    assert [r["last_keepalive"] for r in rows] == [253402300799, KEEP_OLD, None, None]
    assert rows[1]["status"] == "disconnected"


# --- inventory: every registered agent, whatever its status -----------------------------------------

def test_a_disconnected_agent_is_mapped_with_its_status_and_keepalive(tmp_path):
    plant(tmp_path, ["192.0.2.9"], [agent("7", "pc-b", "192.0.2.9", "disconnected", KEEP_OLD)])
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["wazuh"] == {"id": "7", "name": "pc-b", "os": "Microsoft Windows 11 Pro",
                            "status": "disconnected", "last_keepalive": KEEP_OLD,
                            "other_agents": []}
    assert dev["wazuh_checked"] is True and agent_status(dev) == "disconnected"


def test_several_agents_on_one_address_prefer_active_then_the_freshest(tmp_path):
    plant(tmp_path, ["192.0.2.9", "192.0.2.10"], [
        agent("7", "old-pc", "192.0.2.9", "disconnected", KEEP_OLD),
        agent("8", "new-pc", "192.0.2.9", "active", KEEP_OLD),
        agent("9", "pc-x", "192.0.2.10", "never_connected", None),
        agent("10", "pc-y", "192.0.2.10", "disconnected", KEEP_NEW),
        agent("11", "pc-z", "192.0.2.10", "disconnected", KEEP_OLD)])
    devs = by_id(build(tmp_path, {}, SCOPE))
    first, second = devs["192.0.2.9"]["wazuh"], devs["192.0.2.10"]["wazuh"]
    assert first["name"] == "new-pc" and first["status"] == "active"
    assert [a["name"] for a in first["other_agents"]] == ["old-pc"]
    assert first["other_agents"][0] == {"id": "7", "name": "old-pc", "status": "disconnected",
                                        "last_keepalive": KEEP_OLD}
    assert second["name"] == "pc-y"                     # no active one: the freshest keepalive
    assert [a["name"] for a in second["other_agents"]] == ["pc-z", "pc-x"]


def test_a_register_from_before_keepalives_still_reads(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.5", "mac": "", "seen_by": ""}]))
    (tmp_path / "wazuh_agents.json").write_text(json.dumps(
        [{"id": "6", "name": "pc-a", "ip": "192.0.2.5", "status": "active", "os": "Linux"}]))
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["wazuh"]["last_keepalive"] is None and agent_status(dev) == "active"


def test_agent_status_of_old_inventories_and_absent_agents():
    assert agent_status({"wazuh": {"id": "6"}}) == "active"     # before statuses: active only
    assert agent_status({"wazuh": None}) == "absent"
    assert inventory.agent_active({"wazuh": {"id": "6", "status": "pending"}}) is False


def test_fleet_counts_the_silent_agents_and_which_were_seen_online(tmp_path):
    plant(tmp_path, ["192.0.2.9", "192.0.2.20"], [
        agent("0", "mgr", "127.0.0.1"),
        agent("6", "pc-a", "192.0.2.20"),
        agent("7", "pc-b", "192.0.2.9", "disconnected", KEEP_OLD),
        agent("8", "pc-c", "192.0.2.77", "disconnected", KEEP_NEW),
        agent("9", "pc-d", "any", "never_connected", None)])
    devices = build(tmp_path, {}, SCOPE)
    f = fleet(tmp_path, devices)
    assert (f["registered"], f["active"], f["not_reporting"], f["seen_online"]) == (5, 2, 3, 1)
    assert [(a["name"], a["status"], a["seen_online"], a["device"]) for a in f["agents"]] == [
        ("pc-b", "disconnected", True, "192.0.2.9"),
        ("pc-c", "disconnected", False, None),
        ("pc-d", "never_connected", False, None)]
    assert fleet(tmp_path / "nothing-here", devices) is None    # no register: no fleet claim


# --- rules ----------------------------------------------------------------------------------------

def dev(role, wazuh=None, checked=True, ports=(445,)):
    return {"id": "192.0.2.9", "ips": ["192.0.2.9"], "vendor": "", "role": role,
            "names": {"netbios": "PC-B", "rdp": None, "tls": []},
            "ports": [{"port": p, "proto": "tcp", "service": "", "product": ""} for p in ports],
            "smb_signing": None, "wazuh": wazuh, "wazuh_checked": checked}


SILENT = {"id": "7", "name": "pc-b", "status": "disconnected", "last_keepalive": KEEP_OLD}


def test_wazuh_absent_still_means_no_active_agent():
    assert matches(dev("windows", SILENT), {"wazuh": "absent"})
    assert not matches(dev("windows", SILENT), {"wazuh": "present"})
    assert matches(dev("windows", dict(SILENT, status="active")), {"wazuh": "present"})


@pytest.mark.parametrize("wazuh,want", [(None, "absent"), (SILENT, "disconnected"),
                                        (dict(SILENT, status="active"), "active"),
                                        (dict(SILENT, status="pending"), "pending"),
                                        (dict(SILENT, status="never_connected"), "never_connected")])
def test_wazuh_status_names_each_state(wazuh, want):
    assert matches(dev("windows", wazuh), {"wazuh_status": want})
    assert matches(dev("windows", wazuh), {"wazuh_status": [want, "pending"]})
    others = {"absent", "active", "disconnected", "never_connected", "pending"} - {want}
    assert not any(matches(dev("windows", wazuh), {"wazuh_status": o}) for o in others)
    assert not matches(dev("windows", wazuh, checked=False), {"wazuh_status": want})


def test_wazuh_status_values_are_checked():
    assert _check_when({"wazuh_status": "sleeping"})
    assert _check_when({"wazuh_status": []})
    assert _check_when({"wazuh_status": ["active", 3]})
    assert _check_when({"wazuh_status": ["disconnected", "pending"]}) is None


def fired(device) -> set[str]:
    rs = load(CONFIG_RULES)
    assert rs.errors == []
    d = dict(device, role=None)
    assign_roles([d], rs.roles)
    return {f["rule"] for f in evaluate([d], rs.rules)}


def test_a_silent_agent_on_a_windows_host_is_one_finding_not_two():
    hits = fired(dev(None, SILENT))
    assert "agent-not-reporting" in hits and "windows-no-agent" not in hits


def test_a_windows_host_with_no_agent_registered_is_still_windows_no_agent():
    hits = fired(dev(None, None))
    assert "windows-no-agent" in hits and "agent-not-reporting" not in hits


def test_a_tier0_server_with_a_silent_agent_is_not_also_tier0_no_agent():
    dc = dev(None, SILENT, ports=(53, 88, 389, 445))
    hits = fired(dc)
    assert "agent-not-reporting" in hits and "tier0-no-agent" not in hits
    assert "tier0-no-agent" in fired(dev(None, None, ports=(53, 88, 389, 445)))


@pytest.mark.parametrize("ports", [(554,), (9100,), (8080,)])     # camera, printer, unknown
def test_a_stale_registration_on_a_camera_printer_or_unknown_never_fires(ports):
    hits = fired(dev(None, SILENT, ports=ports))
    assert "agent-not-reporting" not in hits


def test_an_active_agent_or_unchecked_coverage_fires_neither():
    assert not {"agent-not-reporting", "windows-no-agent"} & fired(dev(None, dict(SILENT, status="active")))
    assert not {"agent-not-reporting", "windows-no-agent"} & fired(dev(None, None, checked=False))


def test_the_new_rule_reads_as_the_brief_says():
    rule = next(r for r in load(CONFIG_RULES).rules if r.id == "agent-not-reporting")
    assert rule.severity == "high" and rule.title == "SIEM agent installed but not reporting"
    assert set(rule.when["role_in"]) == {"windows", "linux", "domain-controller", "pam-vault",
                                         "jump-server"}
    assert "1514/1515" in rule.action and "re-enrol" in rule.action


# --- report -----------------------------------------------------------------------------------------

@pytest.fixture
def lab_site(tmp_path):
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path)
    return load_site("lab", root=tmp_path)


def health_run(tmp_path):
    """The standard report run with one workstation's agent silent and a register beside it."""
    from test_report_context import AGENTED, CAMERA, WORKSTATION, plant as plant_run, run_files
    silent = dict(WORKSTATION, wazuh=dict(SILENT, name="admin.lab", os="Windows", other_agents=[]))
    run_dir = plant_run(tmp_path, artefacts=run_files({"inventory.json": [AGENTED, CAMERA, silent]}))
    (run_dir / "wazuh_agents.json").write_text(json.dumps([
        agent("3", "file01.lab", "192.0.2.5"),
        agent("7", "admin.lab", "192.0.2.9", "disconnected", KEEP_OLD),
        agent("8", "gone-pc", "192.0.2.200", "never_connected", None)]))
    return run_dir


def test_report_coverage_tells_active_silent_and_absent_apart(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(health_run(tmp_path), lab_site, NOW)
    assert ctx["kpis"]["agents"] == {"checked": True, "devices": 1, "addresses": 2,
                                     "not_reporting": 1, "status_unknown": 0}
    cov = ctx["coverage"]
    assert [a["id"] for a in cov["with_agent"]] == ["192.0.2.5"]
    assert [(a["id"], a["agent_name"], a["status"]) for a in cov["not_reporting"]] == [
        ("192.0.2.9", "admin.lab", "disconnected")]
    assert cov["without_agent_other"] == ["192.0.2.7"] and cov["without_agent_by_role"] == {}
    assert ctx["fleet"]["line"] == ("2 of 3 registered SIEM agents are not reporting; "
                                    "1 of them was seen online in this scan")
    row = next(r for r in ctx["appendix_inventory"] if r["id"] == "192.0.2.9")
    assert row["agent"] == "admin.lab (disconnected)" and row["agent_status"] == "disconnected"
    assert "1 of 3 devices run an active SIEM agent; 1 more has one installed but not reporting" \
        in ctx["summary_points"]


def test_report_page_shows_the_fleet_line_and_the_silent_agents_table(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(health_run(tmp_path), lab_site, NOW)
    html, annex = report.render_main(ctx), report.render_annex(ctx)
    assert "2 of 3 registered SIEM agents are not reporting" in html and "2 of 3 registered SIEM agents are not reporting" in annex
    appendix = annex[annex.index('<section id="annex-f"'):]
    assert "admin.lab" in appendix and "gone-pc" in appendix and "never" in appendix
    assert "2026-11-11" in appendix                     # KEEP_OLD, on the site clock
    assert "have an agent installed but not reporting" in html.lower()
    assert "Seen by your monitoring" in html


def test_a_run_without_a_register_has_no_fleet(tmp_path, lab_site):
    from test_report_context import NOW, plant as plant_run
    ctx = report.build_context(plant_run(tmp_path), lab_site, NOW)
    assert ctx["fleet"] is None
    assert "Not checked: this run did not read the SIEM's agent list" in report.render_annex(ctx)    # annex F has no table
    assert 'id="fleet-line"' not in report.render_main(ctx)


def test_the_analyst_sees_each_device_s_agent_status_and_the_fleet(tmp_path, lab_site):
    from test_report_context import NOW
    index = analyst.build_facts(health_run(tmp_path), lab_site, NOW)["index"]
    assert index["D:192.0.2.9"]["data"]["agent_status"] == "disconnected"
    assert index["D:192.0.2.5"]["data"]["agent_status"] == "active"
    assert index["D:192.0.2.7"]["data"]["agent_status"] == "absent"
    assert index["K:siem_fleet"]["data"]["value"] == {"registered": 3, "active": 1,
                                                       "not_reporting": 2, "seen_online": 1}


# --- console --------------------------------------------------------------------------------------

def test_console_kpis_count_active_agents_and_the_silent_ones_apart():
    from app.rundata import RunData, kpis
    devices = [dev("windows", SILENT), dev("windows", dict(SILENT, status="active")),
               dev("windows", None)]
    rd = RunData(site="lab", run_id="20261112_140000", dir=Path("."), state={}, devices=devices)
    k = kpis(rd)
    assert k["agented_devices"] == 1 and k["agent_not_reporting"] == 1


def test_device_page_shows_the_agent_status_and_last_keepalive(tmp_path):
    from test_web_hosts import DEVICE_B, RUN_ID, SITE, build as build_hosts, plant as plant_hosts
    runs_root, client = build_hosts(tmp_path)
    silent = dict(DEVICE_B, wazuh=dict(SILENT, os="Linux", other_agents=[]))
    plant_hosts(runs_root, RUN_ID, devices=[silent])
    body = client.get(f"/runs/{SITE}/{RUN_ID}/hosts/192.0.2.20").text
    assert "installed, not reporting" in body and "disconnected" in body
    assert "2026-11-1" in body                           # the keepalive as a date, not an epoch
    assert "SIEM agent" in body
    table = client.get(f"/runs/{SITE}/{RUN_ID}/hosts", params={"agent": "not-reporting"}).text
    assert "192.0.2.20" in table


def test_diff_and_cli_summary_count_active_agents_only():
    from scanengine.diff import diff
    before = [dict(dev("windows", SILENT), id="192.0.2.9", ports=[], macs=[])]
    after = [dict(dev("windows", dict(SILENT, status="active")), id="192.0.2.9", ports=[], macs=[])]
    assert diff(before, after)["agents"] == {"before": 0, "after": 1}


# --- FM1: a stale agent is not given to the device that answers on its old address now -------------
# An agent last seen months ago whose address answers today belongs to whatever took that lease,
# so the device is not "installed but not reporting" — it has no agent, and the address was last
# used by that agent. The run's own start (run.json) is the clock, never the wall clock.

RUN_START = "2026-11-16T09:00:00+05:30"
START_EPOCH = int(datetime.fromisoformat(RUN_START).timestamp())
DAY = 86400
ANCIENT = START_EPOCH - 90 * DAY            # three months dark, the 16 Nov camera case


def plant_run(tmp_path, ips, agents, started=RUN_START):
    """A run folder with a register AND a run.json: staleness is measured to the run's own start."""
    plant(tmp_path, ips, agents)
    (run := tmp_path / "run.json").write_text(json.dumps({"id": "20261116_090000",
                                                          "started": started}))
    return run


def test_a_stale_agent_is_seven_days_of_nothing_and_a_missing_keepalive():
    from scanengine.inventory import STALE_AGENT_DAYS, is_stale

    assert STALE_AGENT_DAYS == 7
    assert is_stale({"status": "disconnected", "last_keepalive": ANCIENT}, START_EPOCH)
    assert not is_stale({"status": "disconnected",
                         "last_keepalive": START_EPOCH - 2 * DAY}, START_EPOCH)
    assert not is_stale({"status": "disconnected", "last_keepalive": ANCIENT}, None)
    assert is_stale({"status": "never_connected", "last_keepalive": None}, START_EPOCH)
    assert not is_stale({"status": "active", "last_keepalive": ANCIENT}, START_EPOCH)


def test_an_active_agent_is_assigned_whatever_its_keepalive(tmp_path):
    plant_run(tmp_path, ["192.0.2.9"],
              [agent("8", "pc-now", "192.0.2.9", "active", ANCIENT)])
    device, = build(tmp_path, {}, SCOPE)
    assert device["wazuh"]["name"] == "pc-now" and agent_status(device) == "active"
    assert device["previous_agents"] == []


def test_an_agent_seen_two_days_ago_is_still_installed_not_reporting(tmp_path):
    """The unchanged case (Feature B): a week is nothing, so the device keeps its silent agent."""
    plant_run(tmp_path, ["192.0.2.9"],
              [agent("7", "pc-b", "192.0.2.9", "disconnected", START_EPOCH - 2 * DAY)])
    device, = build(tmp_path, {}, SCOPE)
    assert device["wazuh"]["status"] == "disconnected" and agent_status(device) == "disconnected"
    assert device["previous_agents"] == []


def test_an_agent_last_seen_three_months_ago_is_not_given_to_the_camera(tmp_path):
    plant_run(tmp_path, ["192.0.2.9"],
              [agent("7", "old-cam", "192.0.2.9", "disconnected", ANCIENT)])
    device, = build(tmp_path, {}, SCOPE)
    assert device["wazuh"] is None and agent_status(device) == "absent"
    assert device["wazuh_checked"] is True                  # the register was read; it is not ours
    assert device["previous_agents"] == [{"id": "7", "name": "old-cam", "status": "disconnected",
                                         "last_keepalive": ANCIENT}]


def test_a_stale_agent_beside_an_active_one_is_previous_not_other(tmp_path):
    plant_run(tmp_path, ["192.0.2.9"], [
        agent("8", "pc-now", "192.0.2.9", "active", START_EPOCH - DAY),
        agent("7", "old-pc", "192.0.2.9", "disconnected", ANCIENT),
        agent("9", "recent-pc", "192.0.2.9", "disconnected", START_EPOCH - 3 * DAY)])
    device, = build(tmp_path, {}, SCOPE)
    assert device["wazuh"]["name"] == "pc-now"
    assert [a["name"] for a in device["wazuh"]["other_agents"]] == ["recent-pc"]
    assert [a["name"] for a in device["previous_agents"]] == ["old-pc"]


def test_each_device_keeps_the_stale_agent_of_its_own_address(tmp_path):
    plant_run(tmp_path, ["192.0.2.9", "192.0.2.10"], [
        agent("7", "old-a", "192.0.2.9", "disconnected", ANCIENT),
        agent("8", "old-b", "192.0.2.10", "never_connected", None)])
    devices = by_id(build(tmp_path, {}, SCOPE))
    for ip in ("192.0.2.9", "192.0.2.10"):
        assert devices[ip]["wazuh"] is None
        assert len(devices[ip]["previous_agents"]) == 1


def test_fleet_a_stale_agent_on_an_answered_address_is_address_reused(tmp_path):
    plant_run(tmp_path, ["192.0.2.9"], [
        agent("7", "old-cam", "192.0.2.9", "disconnected", ANCIENT),
        agent("8", "dark-pc", "192.0.2.30", "disconnected", START_EPOCH - DAY)])
    f = fleet(tmp_path, build(tmp_path, {}, SCOPE))
    assert {a["name"]: (a["seen_online"], a["address_reused"]) for a in f["agents"]} == {
        "old-cam": (False, True), "dark-pc": (False, False)}
    assert (f["registered"], f["active"], f["not_reporting"], f["seen_online"]) == (2, 0, 2, 0)


def test_fleet_an_agent_that_answered_recently_is_still_seen_online(tmp_path):
    plant_run(tmp_path, ["192.0.2.9"],
              [agent("7", "pc-b", "192.0.2.9", "disconnected", START_EPOCH - 2 * DAY)])
    f = fleet(tmp_path, build(tmp_path, {}, SCOPE))
    assert [(a["seen_online"], a["address_reused"]) for a in f["agents"]] == [(True, False)]
    assert f["seen_online"] == 1


# --- FM1 in the report and on the device page -------------------------------------------------------

def stale_run(tmp_path):
    """The standard report run, but the camera's address holds a three-months-dark registration."""
    from test_report_context import AGENTED, CAMERA, WORKSTATION, plant as plant_report, run_files
    OLD = KEEP_OLD - 30 * DAY                # run.json starts 2026-11-12: 30 days dark
    camera = dict(CAMERA, wazuh=None, previous_agents=[
        {"id": "7", "name": "old-cam", "status": "disconnected", "last_keepalive": OLD}])
    run_dir = plant_report(tmp_path, artefacts=run_files(
        {"inventory.json": [AGENTED, camera, WORKSTATION]}))
    (run_dir / "wazuh_agents.json").write_text(json.dumps([
        agent("3", "file01.lab", "192.0.2.5"),
        agent("7", "old-cam", "192.0.2.7", "disconnected", OLD)]))
    return run_dir


def test_the_report_context_lists_the_address_each_stale_agent_last_used(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(stale_run(tmp_path), lab_site, NOW)
    assert [(a["id"], a["agent_name"], a["status"]) for a in ctx["coverage"]["previous_agents"]] \
        == [("192.0.2.7", "old-cam", "disconnected")]
    row = next(a for a in ctx["fleet"]["agents"] if a["name"] == "old-cam")
    assert row["address_reused"] is True and row["seen_online"] is False
    assert row["reused"] == f"address last used by agent old-cam (last seen {row['last_keepalive']})"


def test_the_report_page_says_the_address_was_last_used_by_that_agent(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(stale_run(tmp_path), lab_site, NOW)
    html, annex = report.render_main(ctx), report.render_annex(ctx)
    stamp = next(a["last_keepalive"] for a in ctx["fleet"]["agents"] if a["name"] == "old-cam")
    assert f"address last used by agent old-cam (last seen {stamp})" in html
    # the camera is no longer a device with an agent installed: the register's one dark agent was
    # seen long before this run started, so the fleet line cannot claim anyone was seen online
    assert "1 of 2 registered SIEM agents are not reporting; 0 of them were seen online" in html
    appendix = annex[annex.index('<section id="annex-f"'):]
    assert "address last used by agent old-cam" in appendix
    # section 6 says it too, right after the three states, and it is not the annex's copy
    section6 = html[html.index('id="changes"'):html.index('id="method"')]
    assert "address last used by agent old-cam" in section6
    assert 'id="previous-agents"' in section6


def test_the_device_page_shows_the_agent_that_last_used_the_address(tmp_path):
    from test_web_hosts import DEVICE_B, RUN_ID, SITE, build as build_hosts, plant as plant_hosts
    runs_root, client = build_hosts(tmp_path)
    camera = dict(DEVICE_B, wazuh=None, previous_agents=[
        {"id": "7", "name": "old-cam", "status": "disconnected", "last_keepalive": KEEP_OLD}])
    plant_hosts(runs_root, RUN_ID, devices=[camera])
    body = client.get(f"/runs/{SITE}/{RUN_ID}/hosts/192.0.2.20").text
    assert "address last used by agent old-cam (last seen 2026-11-1" in body
    table = client.get(f"/runs/{SITE}/{RUN_ID}/hosts", params={"agent": "no"}).text
    assert "192.0.2.20" in table                     # the device reads as having no agent
