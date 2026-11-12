import json

from helpers import make_ctx
from scanengine.stages import wazuh as wazuh_stage
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, WazuhError, parse_agents, utc_since

AGENTS = ("0|wazuh-server|127.0.0.1|127.0.0.1|active|253402300799|Amazon Linux\n"
          "6|pc-a|192.0.2.5|any|active|1794475000|Microsoft Windows 11 Pro\n"
          "7|pc-b|192.0.2.9|any|disconnected|1794400000|Microsoft Windows 11 Pro\n")


def test_parse_agents():
    agents = parse_agents(AGENTS + "garbage line\n")
    assert [a["name"] for a in agents] == ["wazuh-server", "pc-a", "pc-b"]
    assert agents[1] == {"id": "6", "name": "pc-a", "ip": "192.0.2.5", "status": "active",
                         "os": "Microsoft Windows 11 Pro"}


def test_utc_since_converts_offset():
    assert utc_since("2026-11-12T14:50:00+05:30") == "2026-11-12T09:20:00"


class FakeWazuh:
    def __init__(self, alerts):
        self.alerts, self.calls = alerts, []

    def __call__(self, script, args):
        self.calls.append((script, args))
        return AGENTS if script == AGENTS_PY else json.dumps(self.alerts)


def test_stage_writes_agents_and_alerts(tmp_path):
    fake = FakeWazuh([{"rule": "5710", "level": 5, "description": "sshd", "agent": "pc-a", "count": 2}])
    result = wazuh_stage.run(make_ctx(tmp_path, wazuh=fake))
    assert (tmp_path / "wazuh_agents.txt").read_text() == AGENTS
    summary = json.loads((tmp_path / "wazuh.json").read_text())
    assert summary["agents_active"] == 2 and summary["alerts_from_scan"] == 2
    assert fake.calls[1] == (ALERTS_PY, ["2026-11-12T09:20:00", "192.0.2.6"])
    assert result.counts == {"agents_active": 2, "alerts_from_scan": 2}


def test_stage_failure_is_reported_not_raised(tmp_path):
    def broken(script, args):
        raise WazuhError("credential file missing")
    result = wazuh_stage.run(make_ctx(tmp_path, wazuh=broken))
    assert result.state == "failed" and "credential" in result.reason


def test_stage_skipped_without_connection(tmp_path):
    assert wazuh_stage.run(make_ctx(tmp_path)).state == "skipped"
