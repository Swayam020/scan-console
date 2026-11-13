"""Fleet-level SIEM coverage: registered agents that are dark and that this scan could not locate.

The engine ties an agent to a scanned host by its registered address only, so a dark agent whose
address did not answer reaches no device and, before this feature, no finding (only the fleet
appendix). Spec: docs/superpowers/plans/2026-11-13-fleet-coverage-finding.md. Synthetic register,
documentation ranges and fake names only; no scan, no network.
"""
import json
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


def plant(tmp_path: Path, register=REGISTER, *, ranges=RANGES, site="lab") -> Path:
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
        "finished": STARTED, "site": site, "engagement": "e-lab", "scope_sha256": SHA,
        "ranges": ranges}))
    return run_dir


def live_analyse(run_dir: Path, **kw) -> dict:
    """analyse() as the pipeline calls it: with the engagement-narrowed scope."""
    analyse(run_dir, CONFIG, SITE_SCOPE.narrowed(RANGES), {}, "192.0.2.0/25", "standard", **kw)
    return json.loads((run_dir / "findings.json").read_text())


def fleet_rules(findings: dict) -> list[str]:
    return [f["rule"] for f in findings["findings"] if f["rule"].startswith("fleet-")]


# --- Task 0: the gap, as it stands on main ---------------------------------------------------------

def test_task0_dark_unlocated_agents_produce_no_finding_today(tmp_path):
    """Documents the gap: five dark agents nowhere near a live host, and findings.json says nothing."""
    assert fleet_rules(live_analyse(plant(tmp_path))) == []
