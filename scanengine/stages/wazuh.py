"""wazuh: which hosts have an active agent, and did Wazuh alert on this scan. Read-only."""
import json

from scanengine.stages import StageContext, StageResult
from scanengine.wazuh import WazuhError, utc_since


def run(ctx: StageContext) -> StageResult:
    if ctx.siem is None:
        return StageResult("skipped", reason="site has no SIEM configured")
    since = utc_since(ctx.started)
    try:
        agents = ctx.siem.agents()
        (ctx.run_dir / "wazuh_agents.json").write_text(json.dumps(agents, indent=1))
        alerts = ctx.siem.alerts_since(since, ctx.scanner_ip) if ctx.scanner_ip else []
    except (WazuhError, ValueError) as exc:
        return StageResult("failed", reason=str(exc))
    summary = {"agents_total": len(agents),
               "agents_active": sum(1 for a in agents if a["status"] == "active"),
               "since_utc": since, "scanner_ip": ctx.scanner_ip,
               "alerts_from_scan": sum(a["count"] for a in alerts), "alerts": alerts}
    (ctx.run_dir / "wazuh.json").write_text(json.dumps(summary, indent=1))
    return StageResult("done", counts={"agents_active": summary["agents_active"],
                                       "alerts_from_scan": summary["alerts_from_scan"]})
