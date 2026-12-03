"""wazuh: which hosts have an active agent, and did Wazuh alert on this scan. Read-only.

Two answers here are kept apart from zero, because a reader cannot tell them apart afterwards:
alerts with no scanner address to search for are `not checked`, not `0` (audit item 2), and a
register this reader could not parse most of is a failed stage that leaves every device's agent
state unclaimed, not an empty register and not "no agent" on every host (audit item 3)."""
import json

from scanengine.stages import StageContext, StageResult
from scanengine.wazuh import WazuhError, register_dropped, register_unreadable, utc_since

NOT_CHECKED = "not checked"        # the alert count, with no scanner address to look for


def run(ctx: StageContext) -> StageResult:
    if ctx.siem is None:
        return StageResult("skipped", reason="site has no SIEM configured")
    since = utc_since(ctx.started)
    counts: dict = {}
    try:
        agents = ctx.siem.agents()
    except (WazuhError, ValueError) as exc:
        return StageResult("failed", reason=str(exc))
    dropped = register_dropped(agents)     # a SIEM that hands back plain rows dropped none
    if dropped:                            # 0 dropped lines is not a fact worth the stage's counts
        counts["agents_lines_dropped"] = dropped
    lines = len(agents) + dropped
    if register_unreadable(agents):             # more than half the register is not a register
        # and no wazuh_agents.json: the inventory then leaves wazuh_checked false on every device,
        # so the run says "agent coverage not checked" instead of "no agent" on every host
        return StageResult("failed", counts=counts,
                           reason=f"agent register unreadable: {dropped} of {lines} lines")
    try:
        (ctx.run_dir / "wazuh_agents.json").write_text(json.dumps(agents, indent=1))
        # no scanner address means nothing to search the alert log for: asking it anyway, and
        # counting the empty answer up as 0, would read as "the SIEM saw the scan and did not mind"
        alerts = ctx.siem.alerts_since(since, ctx.scanner_ip) if ctx.scanner_ip else None
    except (WazuhError, ValueError) as exc:
        return StageResult("failed", counts=counts, reason=str(exc))
    summary = {"agents_total": len(agents),
               "agents_active": sum(1 for a in agents if a["status"] == "active"),
               "agents_lines_dropped": dropped,
               "since_utc": since, "scanner_ip": ctx.scanner_ip,
               "alerts_from_scan": None if alerts is None
                                   else sum(a["count"] for a in alerts),
               "alerts": alerts or []}
    (ctx.run_dir / "wazuh.json").write_text(json.dumps(summary, indent=1))
    counts["agents_active"] = summary["agents_active"]
    counts["alerts_from_scan"] = NOT_CHECKED if alerts is None else summary["alerts_from_scan"]
    return StageResult("done", counts=counts,
                       reason=None if ctx.scanner_ip else "scanner address unknown")
