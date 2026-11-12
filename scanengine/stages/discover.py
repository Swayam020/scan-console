"""discover: who is alive. Unprivileged nmap ping sweep (TCP 80/443) plus the kernel ARP table,
which catches hosts that drop TCP (15 of 67 on 12 Nov). arp-scan is added in M5."""
import json
import subprocess
from pathlib import Path

from scanengine.parsers import parse_ip_neigh, parse_nmap
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult


def read_neigh() -> str:
    return subprocess.run(["ip", "-4", "neigh"], capture_output=True, text=True).stdout


def run(ctx: StageContext) -> StageResult:
    targets = ctx.scope.hosts(ctx.target_range, exclude=ctx.local_ips)
    if not targets:
        return StageResult("failed", reason="no in-scope addresses in the range")
    rc = ctx.guard.call("nmap", ["-sn", "-n", *targets, "-oX", "discover.xml"], "discover.log")
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    return derive(ctx.run_dir, targets, ctx.read_neigh())


def derive(run_dir: Path, targets: list[str], neigh_text: str) -> StageResult:
    up = {ip for ip, h in parse_nmap(run_dir / "discover.xml").items() if h["state"] == "up"}
    arp = parse_ip_neigh(neigh_text, set(targets))
    hosts = []
    for ip in sorted(up | set(arp), key=ip_key):
        seen = "+".join(name for name, ok in (("tcp", ip in up), ("arp", ip in arp)) if ok)
        hosts.append({"ip": ip, "mac": arp.get(ip, ""), "seen_by": seen})
    (run_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))
    return StageResult("done", counts={"targets": len(targets), "live": len(hosts),
                                       "tcp": len(up), "arp_only": len(set(arp) - up)})
