"""smb: an unauthenticated SMB fingerprint with NetExec (name, domain, OS, signing, SMBv1, DC).

No credentials, modules or actions: the grammar allows `nxc smb <ips> [-t N]` and nothing else.
nxc still tries one anonymous (null-session) login per host, as nmap's default SMB scripts did
on 12 Nov; the scan-window log says so. Fragile hosts are never touched. nxc's host database
goes into the run folder (the guard sets NXC_PATH), never ~/.nxc.
"""
import json
import subprocess

from scanengine.parsers import parse_nxc_smb
from scanengine.scope import ip_key
from scanengine.stages import (StageContext, StageResult, confirmed_only, note_not_checked,
                              timeout_reason, unusable_reason, usable, without_quiet)

THREADS = "16"
# audit 8's list of unbounded calls missed this one, but a hung nxc holds the run just the same:
# 20 min for one null-session sweep of the hosts with 445 open, past that the stage says so
NXC_TIMEOUT = 20 * 60


def _has_445(ports: list[dict]) -> bool:
    return any(p.get("port") == 445 and p.get("proto", "tcp") == "tcp" for p in ports)


def run(ctx: StageContext) -> StageResult:
    if usable(ctx, "nxc") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "nxc"))
    ports = confirmed_only(json.loads((ctx.run_dir / "ports.json").read_text()))   # R29
    with_445 = [ip for ip, ps in ports.items() if _has_445(ps)]
    targets = sorted((ip for ip in with_445 if not ctx.scope.is_fragile(ip)), key=ip_key)
    skipped = len(with_445) - len(targets)
    # NEXT 624b (§4.5): one nxc call over these targets, so a quiet address is left out here (it cannot change
    # during smb in v1: only web/TLS mark).
    targets, quiet_rows = without_quiet(ctx.guard, targets)
    if not targets:
        (ctx.run_dir / "smb.json").write_text("{}")
        counts = {"hosts": 0, "fingerprinted": 0, "fragile_skipped": skipped}
        note_not_checked(counts, quiet_rows)
        return StageResult("done", counts=counts)
    try:
        rc = ctx.guard.call("nxc", ["smb", *targets, "-t", THREADS], "smb.log",
                            timeout=NXC_TIMEOUT)
    except subprocess.TimeoutExpired:
        counts: dict = {}
        note_not_checked(counts, quiet_rows)
        return StageResult("failed", counts=counts, reason=timeout_reason(NXC_TIMEOUT))
    log = ctx.run_dir / "smb.log"
    wanted = set(targets)
    found = {ip: h for ip, h in parse_nxc_smb(log.read_text(errors="replace") if log.exists() else "").items()
             if ip in wanted}
    # nxc exits non-zero for reasons that still leave good host lines (one host timing out);
    # only an exit code with nothing read is a failed stage
    if rc != 0 and not found:
        counts = {}
        note_not_checked(counts, quiet_rows)
        return StageResult("failed", counts=counts, reason=f"nxc exited {rc}")
    (ctx.run_dir / "smb.json").write_text(json.dumps(
        {ip: found[ip] for ip in sorted(found, key=ip_key)}, indent=1))
    # a target with no host line is not a target without SMB: the smbv1/signing/DC rules match
    # nothing on it, so the stage says which part of its own target list it has no answer for
    # (audit item 15)
    unanswer = len(targets) - len(found)
    counts = {"hosts": len(targets), "fingerprinted": len(found), "fragile_skipped": skipped}
    note_not_checked(counts, quiet_rows)
    return StageResult(
        "done", counts=counts,
        reason=None if not unanswer else f"{unanswer} of {len(targets)} targets returned nothing")
