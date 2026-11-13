"""Fleet coverage: registered SIEM agents that are dark and that this scan could not locate.

The engine ties an agent to a scanned host by its registered address only (inventory.build), so a
dark agent whose address did not answer reaches no device and no per-host rule. `fleet_findings`
turns those agents (inventory.fleet's silent list with seen_online false) into device-less,
run-level findings; a dark agent whose address answered is left to the per-host rule
`agent-not-reporting`, so nothing is counted twice. SIEM-agnostic: the finding is about the
SIEM connector's register, whatever the SIEM.

Each agent is put in one of three groups by its registered address [SECURITY REVIEW]:
  in       Scope.allows(): inside allow, outside deny and, for an engagement run, inside the
           approved ranges (the limit). The network under assessment: medium by default.
  out      a dotted quad Scope.allows() refuses: remote/roaming, denied or not approved. info.
  unknown  parse_ipv4 rejects it ("any", empty, a hostname): no claim about where it is. info.
No CIDR test is written here: membership is the guard's own Scope.allows, given the whole Scope.

The age is whole days from the agent's last keepalive to the run's start (run.json), never the
wall clock, so a rebuild of the same run writes the same findings.
"""
from dataclasses import dataclass
from datetime import datetime

from scanengine.rules import SEVERITIES
from scanengine.scope import Scope, parse_ipv4

DAY = 86400
RULE_IN = "fleet-agent-dark-inscope"
RULE_OUT = "fleet-agent-dark-offscope"
RULE_UNKNOWN = "fleet-agent-dark-address-unknown"
FLEET_RULES = (RULE_IN, RULE_OUT, RULE_UNKNOWN)   # built in, not in rules.yml
UNKNOWN_SEVERITY = "info"           # not a site knob (yet): an address we cannot place is no gap claim
COVERAGE_KEYS = ("dark_agent_severity_inscope", "dark_agent_severity_offscope",
                 "ignore_dark_older_than_days")

TEXT = {
    RULE_IN: ("SIEM agents last seen on the assessed network are not reporting",
              "Locate each agent (it may be powered off or on a new DHCP address) and restart or "
              "re-enrol it, or retire the registration if the host is decommissioned. A live host "
              "with a dark agent is unmonitored."),
    RULE_OUT: ("SIEM agents registered outside the assessed scope are not reporting",
               "Outside this engagement's approved scope (remote, roaming, denied or not approved "
               "addresses). Locate each with its owner: restart or re-enrol the agent, or retire "
               "the registration if the endpoint is gone."),
    RULE_UNKNOWN: ("SIEM agents with no usable registered address are not reporting",
                   "Find each endpoint by its agent name (it may never have connected) and enrol "
                   "it properly, or retire the registration. Its address cannot be placed in or "
                   "out of scope."),
}


@dataclass(frozen=True)
class CoverageConfig:
    """site.yml `coverage:`; the defaults are Swayam's 13 Nov decisions."""
    severity_inscope: str = "medium"
    severity_offscope: str = "info"
    ignore_dark_older_than_days: int | None = None     # None: flag every dark agent, show its age


def parse_coverage(block, where: str) -> CoverageConfig:
    """The `coverage:` mapping, checked; ValueError naming the file and key. null = defaults."""
    if block is None:
        return CoverageConfig()
    if not isinstance(block, dict):
        raise ValueError(f"{where}: coverage must be a mapping")
    unknown = sorted(str(k) for k in block if k not in COVERAGE_KEYS)
    if unknown:
        raise ValueError(f"{where}: coverage: unknown key(s) {', '.join(unknown)} "
                         f"(known: {', '.join(COVERAGE_KEYS)})")
    out = {}
    for key, field in (("dark_agent_severity_inscope", "severity_inscope"),
                       ("dark_agent_severity_offscope", "severity_offscope")):
        if block.get(key) is not None:
            if block[key] not in SEVERITIES:
                raise ValueError(f"{where}: coverage.{key} must be one of "
                                 f"{', '.join(SEVERITIES)}, got {block[key]!r}")
            out[field] = block[key]
    days = block.get("ignore_dark_older_than_days")
    if days is not None:
        if isinstance(days, bool) or not isinstance(days, int) or days < 0:
            raise ValueError(f"{where}: coverage.ignore_dark_older_than_days must be null or a "
                             f"whole number of days >= 0, got {days!r}")
        out["ignore_dark_older_than_days"] = days
    return CoverageConfig(**out)


def classify(scope: Scope, ip) -> str:
    """[SECURITY REVIEW] "in" | "out" | "unknown" for an agent's registered address."""
    if not isinstance(ip, str) or parse_ipv4(ip) is None:
        return "unknown"
    return "in" if scope.allows(ip) else "out"


def age_days(keepalive, reference: int | None) -> int | None:
    """Whole days from the last keepalive (epoch seconds) to the reference; None when either is
    missing. A keepalive after the reference (clock skew) is age 0, never negative."""
    if reference is None or isinstance(keepalive, bool) or not isinstance(keepalive, int):
        return None
    return max(0, (reference - keepalive) // DAY)


def run_epoch(started) -> int | None:
    """run.json's `started` as epoch seconds; None when it is missing or unreadable."""
    try:
        return int(datetime.fromisoformat(started).timestamp())
    except (TypeError, ValueError):
        return None


def fleet_findings(fleet_data: dict | None, scope: Scope, cfg: CoverageConfig, *,
                   reference: int | None, scope_sha256: str | None,
                   approved_sha256: str | None = None) -> list[dict]:
    """One finding per non-empty group, in the order in, out, unknown. fleet_data None (the run
    read no register) is no claim at all: []. The evidence names the scope it was judged by: the
    hash of the scope files it was classified with and the ranges the scope was narrowed to (None:
    the whole site scope). When that hash differs from the run's approval hash, it says so:
    approved_scope_sha256 + scope_changed_since_approval (an import has no approval: no flag)."""
    changed = (isinstance(scope_sha256, str) and isinstance(approved_sha256, str)
               and scope_sha256 != approved_sha256)
    ranges = [str(n) for n in scope.limit] if scope.limit else None
    if not fleet_data:
        return []
    groups: dict[str, list[dict]] = {"in": [], "out": [], "unknown": []}
    ignored = {"in": 0, "out": 0, "unknown": 0}
    cutoff = cfg.ignore_dark_older_than_days
    for a in fleet_data.get("agents") or []:
        if not isinstance(a, dict) or a.get("seen_online") is not False:
            continue                       # its address answered: the per-host rule's domain
        where = classify(scope, a.get("ip"))
        age = age_days(a.get("last_keepalive"), reference)
        if cutoff is not None and age is not None and age > cutoff:
            ignored[where] += 1            # still listed in the fleet appendix
            continue
        groups[where].append({"id": a.get("id"), "name": a.get("name"), "ip": a.get("ip"),
                              "status": a.get("status"), "last_keepalive": a.get("last_keepalive"),
                              "age_days": age, "scope": where})
    severity = {"in": cfg.severity_inscope, "out": cfg.severity_offscope,
                "unknown": UNKNOWN_SEVERITY}
    rule = {"in": RULE_IN, "out": RULE_OUT, "unknown": RULE_UNKNOWN}
    out = []
    for where, agents in groups.items():
        if not agents:
            continue
        title, action = TEXT[rule[where]]
        f = {"rule": rule[where], "severity": severity[where], "title": title, "action": action,
             "devices": [], "count": len(agents), "agents": agents,
             "classified_with": {"scope_sha256": scope_sha256, "ranges": ranges}
             | ({"approved_scope_sha256": approved_sha256, "scope_changed_since_approval": True}
                if changed else {})}
        if cutoff is not None:
            f["ignored_older_than_days"] = {"days": cutoff, "agents": ignored[where]}
        out.append(f)
    return out
