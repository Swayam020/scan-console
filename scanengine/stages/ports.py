"""ports: open TCP ports on live hosts.

With naabu (M5): naabu finds the open ports (SYN when it has raw-socket caps, else connect), then
one nmap connect scan confirms only those ports on only those hosts, so ports.xml/ports.json and
everything downstream keep their M1 shape. nmap alone walked 1000 ports x every host with one
retry each and stalled over Wi-Fi on 12 Nov; naabu's forced rate keeps that bounded.
Without naabu (missing, or rejected by the identity check): the M1 nmap scan, unchanged.
"""
import json
from pathlib import Path

from scanengine.parsers import jsonl, parse_naabu, parse_nmap
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, usable

NMAP_TOP_MAX = 1000          # the nmap grammar's --top-ports ceiling
CAPPED = f"full range needs naabu; nmap scanned the top {NMAP_TOP_MAX}"


def run(ctx: StageContext) -> StageResult:
    hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    ips = [h["ip"] for h in hosts]
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        return StageResult("done", counts={"hosts": 0, "with_open": 0, "open_ports": 0})
    top = str(ctx.profile.get("top_ports", 100))
    naabu = usable(ctx, "naabu")
    if naabu is not None:
        return _naabu_then_nmap(ctx, ips, top, naabu.privileged)
    # "full" is naabu's word; the grammar's -p would take 1-65535, but an unprivileged nmap
    # connect scan of every port on a /24 is the 12 Nov stall many times over, so it is capped
    capped = top == "full"
    rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "--top-ports",
                                 str(NMAP_TOP_MAX) if capped else top, "--max-retries", "1",
                                 "--stats-every", "30s", *ips, "-oX", "ports.xml"], "ports.log")
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    result = derive(ctx.run_dir)
    result.counts["scanner"] = "nmap"
    if capped:
        result.counts["capped"] = CAPPED
    return result


def _naabu_then_nmap(ctx: StageContext, ips: list[str], top: str, privileged: bool) -> StageResult:
    rc = ctx.guard.call("naabu", ["-host", ",".join(ips), "-top-ports", top,
                                  "-s", "s" if privileged else "c",
                                  "-json", "-silent", "-nc", "-o", "naabu.json"], "naabu.log")
    if rc != 0:
        return StageResult("failed", reason=f"naabu exited {rc}")
    wanted = set(ips)
    # only the addresses naabu was given: anything else in its file is not ours to hand on
    found = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / "naabu.json").items() if ip in wanted}
    unparsed = jsonl(ctx.run_dir / "naabu.json")[1]
    if found:
        union = sorted({p for ps in found.values() for p in ps})
        # -sT even with caps: nmap needs --privileged on top of file caps for -sS, which the
        # grammar never allows, and a connect scan of known-open ports costs nothing extra
        rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, union)),
                                     "--max-retries", "1", "--stats-every", "30s",
                                     *sorted(found, key=ip_key), "-oX", "ports.xml"], "ports.log")
        if rc != 0:
            return StageResult("failed", reason=f"nmap exited {rc}")
        confirmed = {ip: h["ports"] for ip, h in parse_nmap(ctx.run_dir / "ports.xml").items()}
    else:
        confirmed = {}
    # every live host stays listed, an empty list when nothing is open, as M1's -Pn scan did
    result = _write({ip: confirmed.get(ip, []) for ip in ips}, ctx.run_dir)
    result.counts |= {"scanner": "naabu+nmap", "unparsed": unparsed}
    return result


def derive(run_dir: Path) -> StageResult:
    parsed = parse_nmap(run_dir / "ports.xml")
    return _write({ip: h["ports"] for ip, h in parsed.items()}, run_dir)


def _write(ports: dict[str, list[dict]], run_dir: Path) -> StageResult:
    (run_dir / "ports.json").write_text(json.dumps(ports, indent=1))
    return StageResult("done", counts={"hosts": len(ports),
                                       "with_open": sum(1 for p in ports.values() if p),
                                       "open_ports": sum(len(p) for p in ports.values())})
