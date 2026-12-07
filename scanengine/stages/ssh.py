"""ssh: key-exchange, host-key, cipher and MAC audit with ssh-audit, one ip:port at a time.

Targets: non-fragile hosts with an ssh service (versions) or 22/tcp open (ports). ssh-audit exits
non-zero whenever it finds a failing algorithm, so the exit code says nothing about whether the
audit completed: a parsable report is success, no report is a failed target. CVEs are recorded
but raise no finding: they come from the banner's version string only (spec §8a confidence).
"""
import json
import subprocess

from scanengine.parsers import parse_ssh_audit
from scanengine.scope import ip_key
from scanengine.stages import (QUIET, StageContext, StageResult, confirmed_only, note_not_checked,
                              quiet_snapshot, unusable_reason, usable, without_quiet)

TARGET_TIMEOUT = 120        # seconds per target; ssh-audit's own connect timeout is far shorter


def targets(ctx: StageContext) -> list[tuple[str, int]]:
    found = set()
    ports = confirmed_only(json.loads((ctx.run_dir / "ports.json").read_text()))   # R29
    for ip, ps in ports.items():
        found |= {(ip, 22) for p in ps if p.get("port") == 22 and p.get("proto", "tcp") == "tcp"}
    vpath = ctx.run_dir / "versions.json"
    if vpath.exists():
        for ip, v in json.loads(vpath.read_text()).items():
            found |= {(ip, p["port"]) for p in v.get("ports", []) if p.get("service") == "ssh"}
    return sorted(((ip, port) for ip, port in found if not ctx.scope.is_fragile(ip)),
                  key=lambda t: (ip_key(t[0]), t[1]))


def _quiet_now(ctx: StageContext, ip: str) -> bool:
    """§4.5, read again before each call: an unreadable set counts as quiet (fail closed, never probe)."""
    quiet = quiet_snapshot(ctx.guard)
    return quiet is None or ip in quiet


def run(ctx: StageContext) -> StageResult:
    if usable(ctx, "ssh-audit") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "ssh-audit"))
    todo = targets(ctx)
    # NEXT 624b (§4.5): the stage-level filter (ssh.py:27's targets), and again before each call below: a mark that
    # lands between two targets of one address is filtered in the loop, never left to the (624c1) gate.
    todo, quiet_rows = without_quiet(ctx.guard, todo, ip_of=lambda t: t[0])
    (ctx.run_dir / "ssh").mkdir(exist_ok=True)
    audits: dict[str, list[dict]] = {}
    failed = quiet_skipped = 0
    for ip, port in todo:
        if _quiet_now(ctx, ip):
            quiet_rows.append({"item": ip, "why": QUIET})
            quiet_skipped += 1
            continue
        log = ctx.run_dir / "ssh" / f"{ip}_{port}.log"
        try:
            ctx.guard.call("ssh-audit", ["-j", "-p", str(port), ip], f"ssh/{ip}_{port}.log",
                           timeout=TARGET_TIMEOUT)
        except subprocess.TimeoutExpired:
            pass                                    # judged by whether a report was written
        report = parse_ssh_audit(log.read_text(errors="replace")) if log.exists() else None
        if report is None:
            failed += 1
            continue
        audits.setdefault(ip, []).append({"port": port, **report})
    if todo and failed == len(todo):
        return StageResult("failed", reason=f"all {len(todo)} SSH targets failed")
    (ctx.run_dir / "ssh.json").write_text(json.dumps(audits, indent=1))
    counts = {"targets": len(todo), "checked": len(todo) - failed - quiet_skipped,
              "failed": failed,
              "with_failures": sum(1 for v in audits.values() for a in v if a["fail"])}
    note_not_checked(counts, quiet_rows)
    return StageResult("done", counts=counts)
