"""wazuh: which hosts have an active agent, and did Wazuh alert on this scan. Read-only."""
import json

from scanengine.stages import StageContext, StageResult
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, WazuhError, parse_agents, utc_since


def run(ctx: StageContext) -> StageResult:
    if ctx.wazuh is None:
        return StageResult("skipped", reason="no Wazuh connection configured")
    since = utc_since(ctx.started)
    try:
        agents_text = ctx.wazuh(AGENTS_PY, [])
        (ctx.run_dir / "wazuh_agents.txt").write_text(agents_text)
        alerts = json.loads(ctx.wazuh(ALERTS_PY, [since, ctx.scanner_ip])) if ctx.scanner_ip else []
    except (WazuhError, ValueError) as exc:
        return StageResult("failed", reason=str(exc))
    agents = parse_agents(agents_text)
    summary = {"agents_total": len(agents),
               "agents_active": sum(1 for a in agents if a["status"] == "active"),
               "since_utc": since, "scanner_ip": ctx.scanner_ip,
               "alerts_from_scan": sum(a["count"] for a in alerts), "alerts": alerts}
    (ctx.run_dir / "wazuh.json").write_text(json.dumps(summary, indent=1))
    return StageResult("done", counts={"agents_active": summary["agents_active"],
                                       "alerts_from_scan": summary["alerts_from_scan"]})
