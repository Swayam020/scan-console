"""ports: open TCP ports on live hosts. Unprivileged connect scan, one retry; naabu replaces
the discovery half in M5 (the 12 Nov top-1000 stall)."""
import json
from pathlib import Path

from scanengine.parsers import parse_nmap
from scanengine.stages import StageContext, StageResult


def run(ctx: StageContext) -> StageResult:
    hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    ips = [h["ip"] for h in hosts]
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        return StageResult("done", counts={"hosts": 0, "with_open": 0, "open_ports": 0})
    top = str(ctx.profile.get("top_ports", 100))
    rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "--top-ports", top, "--max-retries", "1",
                                 "--stats-every", "30s", *ips, "-oX", "ports.xml"], "ports.log")
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    return derive(ctx.run_dir)


def derive(run_dir: Path) -> StageResult:
    parsed = parse_nmap(run_dir / "ports.xml")
    ports = {ip: h["ports"] for ip, h in parsed.items()}
    (run_dir / "ports.json").write_text(json.dumps(ports, indent=1))
    return StageResult("done", counts={"hosts": len(ports),
                                       "with_open": sum(1 for p in ports.values() if p),
                                       "open_ports": sum(len(p) for p in ports.values())})
