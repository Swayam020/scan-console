"""The SIEM connector: the interface, its Wazuh implementation, the stage and the inventory read.

Every SIEM here is a fake: the tests never open a socket, so the only real ssh code exercised is
the credential-file check inside SshRunner.
"""
import json
from pathlib import Path

import pytest

from helpers import make_ctx, make_scope
from scanengine.inventory import build
from scanengine.siem import WazuhSiem, for_site
from scanengine.site import Site
from scanengine.stages import wazuh as wazuh_stage
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, Register, WazuhError

AGENTS_TEXT = "".join(json.dumps(r) + "\n" for r in (   # AGENTS_PY's wire format: one JSON array per row (NEXT 429)
    [0, "wazuh-server", "127.0.0.1", "127.0.0.1", "active", 253402300799, "Amazon Linux"],
    [6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "Microsoft Windows 11 Pro"]))
AGENTS = [{"id": "0", "name": "wazuh-server", "ip": "127.0.0.1", "status": "active",
           "os": "Amazon Linux", "last_keepalive": 253402300799},
          {"id": "6", "name": "pc-a", "ip": "192.0.2.5", "status": "active",
           "os": "Microsoft Windows 11 Pro", "last_keepalive": 1794475000}]
ALERTS = [{"rule": "5710", "level": 5, "description": "sshd", "agent": "pc-a", "count": 2}]
HOST = "siem-reader@198.51.100.9"


class FakeRunner:
    """Stands in for SshRunner: returns one canned stdout per script and records the calls."""

    def __init__(self, alerts=()):
        self.alerts, self.calls = list(alerts), []

    def __call__(self, script, args):
        self.calls.append((script, args))
        return AGENTS_TEXT if script == AGENTS_PY else json.dumps(self.alerts)


class FakeSiem:
    """A Siem: agents() and alerts_since(), optionally raising, recording the calls."""

    def __init__(self, agents=None, alerts=(), raises=None):
        self.agent_list = agents if agents is not None else AGENTS
        self.alerts, self.raises = list(alerts), raises
        self.calls = []

    def agents(self):
        self.calls.append(("agents",))
        if self.raises:
            raise self.raises
        return self.agent_list

    def alerts_since(self, since_utc, scanner_ip):
        self.calls.append(("alerts_since", since_utc, scanner_ip))
        return self.alerts


class NoAlertSiem(FakeSiem):
    """A SIEM that must not be asked about alerts at all: with no scanner address to search for
    there is nothing to look up, and it says so by refusing the question."""

    def alerts_since(self, since_utc, scanner_ip):
        raise AssertionError("asked about alerts with no scanner address to search for")


def make_site(root: Path, siem_type: str, host=None, cred=None) -> Site:
    return Site(name="lab", display_name="Lab", timezone="Asia/Kolkata", siem_type=siem_type,
                siem_host=host, credential_file=cred, baseline_file=None,
                nuclei_templates=root / "templates", report_org="Lab", report_footer="Lab SOC",
                dir=root)


# --- WazuhSiem ---------------------------------------------------------------

def test_wazuh_siem_agents_parses_the_register(tmp_path):
    runner = FakeRunner()
    siem = WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner)
    assert siem.agents() == AGENTS
    assert runner.calls == [(AGENTS_PY, [])]


def test_wazuh_siem_alerts_since_passes_script_and_args(tmp_path):
    runner = FakeRunner(ALERTS)
    siem = WazuhSiem(HOST, tmp_path / "ssh-pass", runner=runner)
    assert siem.alerts_since("2026-11-12T09:20:00", "192.0.2.6") == ALERTS
    assert runner.calls == [(ALERTS_PY, ["2026-11-12T09:20:00", "192.0.2.6"])]


def test_wazuh_siem_without_a_runner_builds_an_ssh_runner(tmp_path):
    # no fake runner: the real SshRunner is used and refuses on the missing credential file,
    # which also proves the site's credential path reached it
    siem = WazuhSiem(HOST, tmp_path / "ssh-pass")
    with pytest.raises(WazuhError) as exc:
        siem.agents()
    assert "ssh-pass" in str(exc.value)


# --- for_site ----------------------------------------------------------------

def test_for_site_none_type_has_no_connection(tmp_path):
    assert for_site(make_site(tmp_path, "none")) is None


def test_for_site_wazuh_type_builds_a_wazuh_siem(tmp_path):
    site = make_site(tmp_path, "wazuh", host=HOST, cred=tmp_path / "ssh-pass")
    siem = for_site(site)
    assert isinstance(siem, WazuhSiem)
    with pytest.raises(WazuhError) as exc:
        siem.agents()
    assert "ssh-pass" in str(exc.value)


def test_for_site_hands_the_run_guard_to_the_ssh_runner(tmp_path):
    """A scan run's connector vets and audits through the run's own guard (GUARD-W)."""
    from scanengine.grammar import Ctx
    from scanengine.guard import Guard
    site = make_site(tmp_path, "wazuh", host=HOST, cred=tmp_path / "ssh-pass")
    guard = Guard(Ctx(make_scope(["192.0.2.0/24"]), tmp_path, tmp_path / "tpl"),
                  tmp_path / "audit.jsonl", {}, siem_host=HOST)
    assert for_site(site, guard=guard).runner.vet == guard.vet_siem


def test_for_site_without_a_guard_still_vets_with_the_grammar(tmp_path):
    """The doctor's `--probe` has no run and so no guard: its call is still the grammar's argv."""
    site = make_site(tmp_path, "wazuh", host=HOST, cred=tmp_path / "ssh-pass")
    vet = for_site(site).runner.vet
    assert vet([HOST])[-2:] == [HOST, "sudo python3 -I - "]
    with pytest.raises(Exception, match="siem.host"):
        vet(["siem-reader@198.51.100.10"])


# --- the stage ---------------------------------------------------------------

def test_stage_writes_agents_json_and_summary(tmp_path):
    fake = FakeSiem(alerts=ALERTS)
    result = wazuh_stage.run(make_ctx(tmp_path, siem=fake))
    assert (tmp_path / "wazuh_agents.json").read_text() == json.dumps(AGENTS, indent=1)
    summary = json.loads((tmp_path / "wazuh.json").read_text())
    assert summary["agents_total"] == 2 and summary["agents_active"] == 2
    assert summary["alerts_from_scan"] == 2 and summary["alerts"] == ALERTS
    assert summary["since_utc"] == "2026-11-12T09:20:00"
    assert summary["scanner_ip"] == "192.0.2.6"
    assert fake.calls == [("agents",), ("alerts_since", "2026-11-12T09:20:00", "192.0.2.6")]
    assert result.state == "done"
    assert result.counts == {"agents_active": 2, "alerts_from_scan": 2}


def test_no_scanner_address_means_alerts_not_checked(tmp_path):
    """Item 2: with no scanner address there is no address to search the alert log for, so the
    count is `not checked` and the summary holds None — a 0 there would read as a SIEM that saw the
    scan and did not mind. The register is still the run's own and is still written."""
    fake = NoAlertSiem()
    ctx = make_ctx(tmp_path, siem=fake)
    ctx.scanner_ip = None
    result = wazuh_stage.run(ctx)
    assert result.state == "done" and result.reason == "scanner address unknown"
    assert result.counts["alerts_from_scan"] == "not checked"
    summary = json.loads((tmp_path / "wazuh.json").read_text())
    assert summary["alerts_from_scan"] is None and summary["alerts"] == []
    assert summary["scanner_ip"] is None and summary["agents_active"] == 2
    assert json.loads((tmp_path / "wazuh_agents.json").read_text()) == AGENTS
    assert fake.calls == [("agents",)]                    # the alert log was never asked


def test_a_few_unreadable_register_lines_are_counted_not_fatal(tmp_path):
    """Item 3: a register the reader could mostly read is still a register, but the lines it lost
    are a number of the stage's own, so the run page can say the fleet KPI is short by those."""
    fake = FakeSiem(agents=Register(AGENTS, dropped=1), alerts=ALERTS)
    result = wazuh_stage.run(make_ctx(tmp_path, siem=fake))
    assert result.state == "done"
    assert result.counts == {"agents_lines_dropped": 1, "agents_active": 2, "alerts_from_scan": 2}
    summary = json.loads((tmp_path / "wazuh.json").read_text())
    assert summary["agents_lines_dropped"] == 1 and summary["agents_total"] == 2
    assert json.loads((tmp_path / "wazuh_agents.json").read_text()) == AGENTS


def test_a_register_that_is_mostly_unreadable_fails_the_stage(tmp_path):
    """Half of it unreadable is not "nobody is registered": the stage fails, writes no register,
    and every device keeps its agent state unclaimed rather than reading as agent: no (item 3)."""
    fake = FakeSiem(agents=Register(AGENTS[:1], dropped=3), alerts=ALERTS)
    result = wazuh_stage.run(make_ctx(tmp_path, siem=fake))
    assert result.state == "failed"
    assert "3 of 4" in result.reason
    assert result.counts == {"agents_lines_dropped": 3}
    assert not (tmp_path / "wazuh_agents.json").exists()    # nothing to build a fleet from
    assert fake.calls == [("agents",)]                      # the alert log is not asked either


def test_stage_without_a_siem_is_skipped(tmp_path):
    result = wazuh_stage.run(make_ctx(tmp_path))
    assert result.state == "skipped" and result.reason == "site has no SIEM configured"


def test_stage_agent_failure_writes_no_agents_file(tmp_path):
    fake = FakeSiem(raises=WazuhError("credential file missing"))
    result = wazuh_stage.run(make_ctx(tmp_path, siem=fake))
    assert result.state == "failed" and "credential" in result.reason
    assert not (tmp_path / "wazuh_agents.json").exists()


# --- inventory reads both agent file formats ---------------------------------

def write_hosts(run_dir, ip):
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}]))


def test_inventory_reads_the_agents_json_file(tmp_path):
    write_hosts(tmp_path, "192.0.2.5")
    (tmp_path / "wazuh_agents.json").write_text(json.dumps(AGENTS, indent=1))
    dev, = build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert dev["wazuh"] == {"id": "6", "name": "pc-a", "os": "Microsoft Windows 11 Pro",
                            "status": "active", "last_keepalive": 1794475000, "other_agents": []}
    assert dev["wazuh_checked"] is True


def test_inventory_still_reads_the_agents_txt_file(tmp_path):
    write_hosts(tmp_path, "192.0.2.5")
    # an old run folder's raw register: the pipe wire format AGENTS_PY printed before NEXT 429
    (tmp_path / "wazuh_agents.txt").write_text("0|wazuh-server|127.0.0.1|127.0.0.1|active|253402300799|Amazon Linux\n"
                                               "6|pc-a|192.0.2.5|any|active|1794475000|Microsoft Windows 11 Pro\n")
    dev, = build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert dev["wazuh"]["name"] == "pc-a" and dev["wazuh_checked"] is True
