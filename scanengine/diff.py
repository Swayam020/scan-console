"""Compare two inventories. Devices are matched by MAC when known (DHCP moves IPs), else id."""
import re
from pathlib import Path

from scanengine.inventory import agent_active
from scanengine.run import BLOCKED_MARK, PROBLEM_STATES, RUN_ID_RE, RunState, budget_skipped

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


def _filtered_keys(device: dict) -> set:
    """NEXT 512: (port, proto) the run saw filtered (no reply through a filter), from the device's
    filtered_ports (inventory, from filtered.json). A malformed value gives none."""
    return {(p.get("port"), p.get("proto", "tcp")) for p in device.get("filtered_ports") or []
            if isinstance(p, dict) and type(p.get("port")) is int}


def _agents(prev: list[dict], cur: list[dict]) -> dict | None:
    """None when either side did not look for agents (no wazuh_agents.txt, so every device says
    wazuh_checked False); counting them anyway would read as every agent dropping to zero."""
    if any(not d.get("wazuh_checked", True) for d in (*prev, *cur)):
        return None
    # active agents only: an installed agent that stopped reporting is a host the SIEM lost
    return {"before": sum(1 for d in prev if agent_active(d)),
            "after": sum(1 for d in cur if agent_active(d))}


def diff(prev: list[dict], cur: list[dict], unchecked: frozenset | set = frozenset(),
         baseline_left_out: bool = False) -> dict:
    """What changed from `prev` to `cur`. `unchecked`: addresses whose versions the baseline never
    got (its versions stage `failed` list, `failed_version_hosts`): a device with one of them shows
    no version change, and its id is named under `versions_unchecked` so the report can say so
    (PARTIAL-1). Its opened and closed ports still count: the ports stage did look.
    `baseline_left_out` (NEXT 277 review 30efa997 SHOULD-3, pen option a): the baseline's versions stage did not run
    (`versions_left_out`: a time-budget or window skip, a stop), so it has no products to compare: every device in both runs
    is unchecked, and `versions_baseline_left_out` says why, so the report does not blame failed version calls."""
    p = {_key(d): d for d in prev}
    c = {_key(d): d for d in cur}
    changes, skipped = [], []
    for k in sorted(set(p) & set(c)):
        blind = baseline_left_out or bool(unchecked.intersection(p[k].get("ips") or [p[k]["id"]]))
        if blind:
            skipped.append(c[k]["id"])
        before = {(x["port"], x["proto"]): x for x in p[k]["ports"]}
        after = {(x["port"], x["proto"]): x for x in c[k]["ports"]}
        versions = [{"port": port, "before": before[(port, proto)]["product"],
                     "after": after[(port, proto)]["product"]}
                    for port, proto in sorted(set(before) & set(after))
                    if not blind
                    and _product_key(before[(port, proto)]["product"])
                    and _product_key(after[(port, proto)]["product"])
                    and _product_key(before[(port, proto)]["product"])
                    != _product_key(after[(port, proto)]["product"])]
        opened = [port for port, _ in sorted(set(after) - set(before))]
        lost = set(before) - set(after)
        # NEXT 512: a port the later scan saw FILTERED is not closed: the host answered, a filter
        # gave no reply on that port. Say "no longer answers (filtered)" instead. Any other lost
        # port stays in closed (open before, not seen open now).
        # review 487653db minor: compare (port, proto), not the port number, so a tcp port that
        # became filtered does not hide a udp port on the same number that really closed; the
        # filtered key set is built once.
        filtered_keys = _filtered_keys(c[k])
        filtered = sorted(port for port, proto in lost if (port, proto) in filtered_keys)
        closed = [port for port, proto in sorted(lost) if (port, proto) not in filtered_keys]
        if opened or closed or filtered or versions:
            changes.append({"device": c[k]["id"], "opened": opened, "closed": closed,
                            **({"filtered": filtered} if filtered else {}), "versions": versions})
    return {"new": sorted(c[k]["id"] for k in set(c) - set(p)),
            "gone": sorted(p[k]["id"] for k in set(p) - set(c)),
            "changes": changes,
            "versions_unchecked": sorted(skipped),
            "versions_baseline_left_out": bool(baseline_left_out),
            "agents": _agents(prev, cur)}


# pipeline.POST_STAGES (diff cannot import pipeline: pipeline -> analyse -> diff; a test keeps the copies equal): advisory stages
# that run after analyse has written inventory.json and the web stage its findings, so a failure there is a failed stage, never a
# failed scan, and what a baseline gives (the diff's inventory, the web carry's findings) is whole (item 4 #4)
POST_STAGES = ("analyst", "report")


def _comparable(state: RunState) -> bool:
    """A finished run worth taking as a baseline automatically, with no warning line to go with it:
    `done`, or a harness import (audit item 9 gave it the state word `imported`; it has no failed
    stage because it ran no stage of its own), with no problem stage other than the versions
    exception. That exception (PARTIAL-1): a run whose only problem stage is `versions` in
    `partial` (some hosts' -sV calls failed) stays comparable, and the run itself is then saved as
    `partial`; the diff skips those hosts (`failed_version_hosts`). A ports `partial` run (failed
    confirmation groups) is not comparable, and neither is any other problem SCAN stage. A failed post-scan stage
    (POST_STAGES: analyst, report) is not a problem here (item 4 #4): the scan itself looked at the whole network."""
    problems = {name: s for name, s in state.stages.items() if s.state in PROBLEM_STATES and name not in POST_STAGES}
    only_versions_partial = all(name == "versions" and s.state == "partial"
                                for name, s in problems.items())
    if state.state == "partial":
        # the pipeline marks any run with a partial scan stage `partial` (pipeline.failed_scan_stages),
        # so this is the shape a real versions-partial run is saved in
        if bool(problems) and only_versions_partial:
            return True
        # NEXT 277 ruling (c): a run partial only because the site's time budget left stages out is a baseline for the ports
        # diff (ports is never left out, so its ports data is whole). Its other skips are judged as the done path judges them:
        # a skip is no problem stage (siem none, no analyst, a tool not usable, "needs <a left-out stage>"; review 2cd2bf2c
        # MUST 1). Only the hand-off block (BLOCKED_MARK), which makes a run partial on its own, still refuses.
        if not budget_skipped(state):
            return False
        blocked = any(s.state == "skipped" and isinstance(s.reason, str) and BLOCKED_MARK in s.reason
                      for s in state.stages.values())
        return only_versions_partial and not blocked
    return state.state in ("done", IMPORTED) and only_versions_partial


def failed_version_hosts(run_dir: Path) -> frozenset:
    """The addresses a run's versions stage recorded as failed (counts `failed`: ip + reason);
    empty for a run with no such record or an unreadable one."""
    try:
        counts = RunState.load(run_dir).stages["versions"].counts
        return frozenset(f["ip"] for f in counts["failed"])
    except (ValueError, TypeError, KeyError, OSError):
        return frozenset()


def versions_left_out(run_dir: Path) -> bool:
    """Whether a baseline run's versions stage did not run (NEXT 277 SHOULD-3): recorded, and neither done nor partial (a
    time-budget or authorised-time skip, a stop). A profile with no versions stage (quick) records none: False, both runs have
    no products anyway. A record that cannot be read: True (say unchecked rather than read empty products as unchanged)."""
    try:
        stages = RunState.load(run_dir).stages
    except (ValueError, TypeError, KeyError, OSError):
        return True
    v = stages.get("versions")
    return v is not None and v.state not in ("done", "partial")


def _earlier_runs(run_dir: Path) -> list[Path]:
    """This site's earlier run folders, oldest first: real directories inside its runs folder, named like a run, with an
    inventory and a run.json (a symlinked folder is never a baseline: it would supply incremental web's carried findings)."""
    if not run_dir.parent.is_dir():
        return []
    root = run_dir.parent.resolve()
    return sorted(d for d in run_dir.parent.iterdir()
                  if not d.is_symlink() and d.is_dir() and d.resolve().parent == root
                  and RUN_ID_RE.match(d.name) and d.name < run_dir.name
                  and (d / "inventory.json").exists() and (d / "run.json").exists())


def previous_run(run_dir: Path, target_range: str, profile: str) -> Path | None:
    candidates = _earlier_runs(run_dir)
    for d in reversed(candidates):
        try:
            state = RunState.load(d)
        except (AttributeError, ValueError, TypeError, KeyError, OSError):
            # a half-written or corrupt run.json is not a baseline (NEXT 457 N4: a `stages` that
            # is not a mapping raises AttributeError in RunState.load)
            continue
        # Same profile only, and only a run `_comparable` accepts as finished: an import counts
        # (it has no stage of its own to have failed), and so does a run whose only problem is
        # failed version calls (PARTIAL-1); any other `partial` run does not.
        if state.range == target_range and state.profile == profile and _comparable(state):
            return d
    return None


# the words of a "previous run exists but is no baseline" note (baseline_gap); report.py reads them back whole
GAP_HEAD = "previous run not comparable: "
GAP_RUN_WORDS = {"stopped": "the run stopped", "interrupted": "the run was interrupted",
                 "running": "the run is still running", "queued": "the run was queued"}
# the engine's stage names (pipeline.STAGE_ORDER + "vulns", "analyse", POST_STAGES; a test keeps this in step: pipeline imports this module)
GAP_STAGES = ("discover", "ports", "versions", "smb", "web", "login", "tls", "ssh", "fragile", "wazuh", "vulns", "analyse", "analyst", "report")
GAP_FIXED = ("it covered another range", "it used another profile", "its run.json is unreadable",
             "the run ended partial", "the run did not finish")
GAP_STAGE_RE = re.compile("its (?:" + "|".join(GAP_STAGES) + ") stage (?:failed|was partial)")


def gap_text_ok(text: object) -> bool:
    """Whether `text` is one baseline_gap writes (whole): what the report and the analyst may show."""
    if not isinstance(text, str) or not text.startswith(GAP_HEAD):
        return False
    why = text[len(GAP_HEAD):]
    return why in GAP_FIXED or bool(GAP_STAGE_RE.fullmatch(why) or why in GAP_RUN_WORDS.values())


def _why_not_baseline(state: RunState, target_range: str, profile: str) -> str:
    """Why `_comparable` (or the range/profile match) refused one earlier run; judges nothing itself."""
    if state.range != target_range:
        return "it covered another range"
    if state.profile != profile:
        return "it used another profile"
    if state.state in GAP_RUN_WORDS:
        return GAP_RUN_WORDS[state.state]
    for name, s in state.stages.items():
        if s.state in PROBLEM_STATES and not (name == "versions" and s.state == "partial"):
            return f"its {name} stage {'failed' if s.state == 'failed' else 'was partial'}"
    return "the run ended partial" if state.state == "partial" else "the run did not finish"


def baseline_gap(run_dir: Path, target_range: str, profile: str) -> str | None:
    """None when there is a baseline (previous_run) or no earlier run at all; else the note saying an earlier run exists and
    why it is no baseline. Blames the newest earlier run of this range and profile, else the newest one of all."""
    if previous_run(run_dir, target_range, profile) is not None:
        return None
    states = []
    for d in reversed(_earlier_runs(run_dir)):
        try:
            states.append(RunState.load(d))
        except (AttributeError, ValueError, TypeError, KeyError, OSError):
            states.append(None)
    if not states:
        return None
    same = next((s for s in states if s is not None and s.range == target_range and s.profile == profile), None)
    pick = same or states[0]
    return GAP_HEAD + ("its run.json is unreadable" if pick is None else _why_not_baseline(pick, target_range, profile))
