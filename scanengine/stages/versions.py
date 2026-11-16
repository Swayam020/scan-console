"""versions: service versions and nmap's default scripts on known-open ports.
Fragile hosts (scope.fragile) are never probed."""
import json
import subprocess
from pathlib import Path

from scanengine.parsers import parse_nmap
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, timeout_reason

# -sV with the default scripts over every known-open port is the slowest call in a run (audit 8);
# 90 min is generous next to the plan's own numbers, and past it the run says so instead of sitting
# `running` over a hung nmap
VERSIONS_TIMEOUT = 90 * 60


def run(ctx: StageContext) -> StageResult:
    ports = json.loads((ctx.run_dir / "ports.json").read_text())
    targets = {ip: [p["port"] for p in ps] for ip, ps in ports.items()
               if ps and not ctx.scope.is_fragile(ip)}
    skipped = sum(1 for ip, ps in ports.items() if ps and ctx.scope.is_fragile(ip))
    if not targets:
        (ctx.run_dir / "versions.json").write_text("{}")
        return StageResult("done", counts={"probed": 0, "fragile_skipped": skipped})
    union = sorted({p for ps in targets.values() for p in ps})
    try:
        rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-sV", "--script", "default",
                                     "--stats-every", "30s", "-p", ",".join(map(str, union)),
                                     *sorted(targets, key=ip_key), "-oX", "versions.xml"],
                            "versions.log", timeout=VERSIONS_TIMEOUT)
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(VERSIONS_TIMEOUT))
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    result = derive(ctx.run_dir)
    result.counts["fragile_skipped"] = skipped
    return result


def derive(run_dir: Path) -> StageResult:
    parsed = parse_nmap(run_dir / "versions.xml")
    versions = {ip: {"ports": h["ports"], "hostscripts": h["hostscripts"]} for ip, h in parsed.items()}
    (run_dir / "versions.json").write_text(json.dumps(versions, indent=1))
    return StageResult("done", counts={"probed": len(versions)})
