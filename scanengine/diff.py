"""Compare two inventories. Devices are matched by MAC when known (DHCP moves IPs), else id."""
import re
from pathlib import Path

from scanengine.inventory import agent_active
from scanengine.run import PROBLEM_STATES, RUN_ID_RE, RunState

IMPORTED = "imported"

# nmap folds the KDC clock ("server time: YYYY-MM-DD HH:MM:SSZ", sometimes in parentheses)
# into the product string (product + version + extrainfo). That clock changes every scan
# and is not a software change, so it is stripped before two banners are compared.
_SERVER_TIME_RE = re.compile(
    r"\s*\(?server time:\s*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}Z?\)?",
    re.IGNORECASE,
)


def _product_key(product: str) -> str:
    return _SERVER_TIME_RE.sub("", product or "").strip()


def profiles_comparable(a: str, b: str) -> bool:
    """For the compare page only (comparable_runs and the pair check): same profile, or either
    run was imported from a harness, which the page then flags with a warning. previous_run does
    not use this: the automatic baseline stays same-profile."""
    return a == b or a == IMPORTED or b == IMPORTED


def _key(device: dict) -> str:
    return device["macs"][0] if device.get("macs") else device["id"]


def _agents(prev: list[dict], cur: list[dict]) -> dict | None:
    """None when either side did not look for agents (no wazuh_agents.txt, so every device says
    wazuh_checked False); counting them anyway would read as every agent dropping to zero."""
    if any(not d.get("wazuh_checked", True) for d in (*prev, *cur)):
        return None
    # active agents only: an installed agent that stopped reporting is a host the SIEM lost
    return {"before": sum(1 for d in prev if agent_active(d)),
            "after": sum(1 for d in cur if agent_active(d))}


def diff(prev: list[dict], cur: list[dict]) -> dict:
    p = {_key(d): d for d in prev}
    c = {_key(d): d for d in cur}
    changes = []
    for k in sorted(set(p) & set(c)):
        before = {(x["port"], x["proto"]): x for x in p[k]["ports"]}
        after = {(x["port"], x["proto"]): x for x in c[k]["ports"]}
        versions = [{"port": port, "before": before[(port, proto)]["product"],
                     "after": after[(port, proto)]["product"]}
                    for port, proto in sorted(set(before) & set(after))
                    if _product_key(before[(port, proto)]["product"])
                    and _product_key(after[(port, proto)]["product"])
                    and _product_key(before[(port, proto)]["product"])
                    != _product_key(after[(port, proto)]["product"])]
        opened = [port for port, _ in sorted(set(after) - set(before))]
        closed = [port for port, _ in sorted(set(before) - set(after))]
        if opened or closed or versions:
            changes.append({"device": c[k]["id"], "opened": opened, "closed": closed, "versions": versions})
    return {"new": sorted(c[k]["id"] for k in set(c) - set(p)),
            "gone": sorted(p[k]["id"] for k in set(p) - set(c)),
            "changes": changes,
            "agents": _agents(prev, cur)}


def _comparable(state: RunState) -> bool:
    """Only a finished run with no failed stage is worth taking as a baseline automatically, with no
    warning line to go with it. `done` counts, and so does a harness import — audit item 9 gave it
    the state word `imported` (the same string as its profile word), and it has no failed stage
    because it ran no stage of its own. A `partial` run does not: the compare page can name the
    stages that did not run, an automatic baseline gets no such line."""
    return (state.state in ("done", IMPORTED)
            and not any(s.state in PROBLEM_STATES for s in state.stages.values()))


def previous_run(run_dir: Path, target_range: str, profile: str) -> Path | None:
    if not run_dir.parent.is_dir():
        return None
    # a symlinked run folder is never a baseline (it would supply incremental web's carried
    # findings): a real directory, resolving inside this site's runs folder
    root = run_dir.parent.resolve()
    candidates = sorted(d for d in run_dir.parent.iterdir()
                        if not d.is_symlink() and d.is_dir() and d.resolve().parent == root
                        and RUN_ID_RE.match(d.name) and d.name < run_dir.name
                        and (d / "inventory.json").exists() and (d / "run.json").exists())
    for d in reversed(candidates):
        try:
            state = RunState.load(d)
        except (ValueError, TypeError, KeyError, OSError):
            continue                      # a half-written or corrupt run.json is not a baseline
        # Same profile only, and only a run `_comparable` accepts as finished: an import counts
        # (it has no stage of its own to have failed), a `partial` run does not — this baseline
        # feeds the report's "changes since last run" with no warning line to go with it.
        if state.range == target_range and state.profile == profile and _comparable(state):
            return d
    return None
