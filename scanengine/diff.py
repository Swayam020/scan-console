"""Compare two inventories. Devices are matched by MAC when known (DHCP moves IPs), else id."""
from pathlib import Path

from scanengine.run import RUN_ID_RE, RunState


def _key(device: dict) -> str:
    return device["macs"][0] if device.get("macs") else device["id"]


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
                    if before[(port, proto)]["product"] and after[(port, proto)]["product"]
                    and before[(port, proto)]["product"] != after[(port, proto)]["product"]]
        opened = [port for port, _ in sorted(set(after) - set(before))]
        closed = [port for port, _ in sorted(set(before) - set(after))]
        if opened or closed or versions:
            changes.append({"device": c[k]["id"], "opened": opened, "closed": closed, "versions": versions})
    return {"new": sorted(c[k]["id"] for k in set(c) - set(p)),
            "gone": sorted(p[k]["id"] for k in set(p) - set(c)),
            "changes": changes,
            "agents": {"before": sum(1 for d in prev if d["wazuh"]),
                       "after": sum(1 for d in cur if d["wazuh"])}}


def previous_run(run_dir: Path, target_range: str, profile: str) -> Path | None:
    candidates = sorted(d for d in run_dir.parent.iterdir()
                        if d.is_dir() and RUN_ID_RE.match(d.name) and d.name < run_dir.name
                        and (d / "inventory.json").exists() and (d / "run.json").exists())
    for d in reversed(candidates):
        state = RunState.load(d)
        if state.range == target_range and state.profile == profile:
            return d
    return None
