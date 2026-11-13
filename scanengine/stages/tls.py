"""tls: protocol and vulnerability checks with testssl.sh, one ip:port at a time (spec §5).

Targets: non-fragile ports versions marked as TLS (ssl-cert script, https/ssl* service) or httpx
reached over https. `--protocols --vulnerable` only: the default check set took ~4x as long
(160 s vs 42 s per target, 13 Nov) for certificate and header rows the parser discards anyway.
testssl refuses to overwrite its --jsonfile (exit 253), so a target whose file already exists is
not started. One failed target is counted; the stage fails only when every target failed.
"""
import json
import subprocess

from scanengine.parsers import parse_httpx, parse_testssl
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, unusable_reason, usable

CHECKS = ("--protocols", "--vulnerable")
TARGET_TIMEOUT = 300        # seconds per target; the guard kills the group past it


def _is_tls(p: dict) -> bool:
    svc = p.get("service", "")
    return "ssl-cert" in p.get("scripts", {}) or "https" in svc or svc.startswith("ssl")


def targets(ctx: StageContext) -> list[tuple[str, int]] | None:
    """Sorted (ip, port) pairs; None when neither versions.json nor httpx.json exists, which
    means TLS ports are unknown (not that there are none)."""
    vpath, hpath = ctx.run_dir / "versions.json", ctx.run_dir / "httpx.json"
    if not vpath.exists() and not hpath.exists():
        return None
    found = set()
    if vpath.exists():
        for ip, v in json.loads(vpath.read_text()).items():
            found |= {(ip, p["port"]) for p in v.get("ports", []) if _is_tls(p)}
    found |= {(r["ip"], r["port"]) for r in parse_httpx(hpath) if r["scheme"] == "https"}
    return sorted(((ip, port) for ip, port in found if not ctx.scope.is_fragile(ip)),
                  key=lambda t: (ip_key(t[0]), t[1]))


def run(ctx: StageContext) -> StageResult:
    if usable(ctx, "testssl") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "testssl"))
    todo = targets(ctx)
    if todo is None:
        return StageResult("skipped", reason="no versions or httpx output to find TLS ports in")
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    issues: dict[str, list[dict]] = {}
    checked = failed = 0
    for ip, port in todo:
        name = f"tls/{ip}_{port}"
        if (ctx.run_dir / f"{name}.json").exists():
            failed += 1                             # testssl would exit 253; never overwrite
            continue
        try:
            rc = ctx.guard.call("testssl", ["--quiet", "--jsonfile", f"{name}.json", *CHECKS,
                                            f"{ip}:{port}"], f"{name}.log", timeout=TARGET_TIMEOUT)
        except subprocess.TimeoutExpired:
            rc = None
        if rc != 0:     # testssl exits 0 when it completed, findings or not
            failed += 1
            continue
        checked += 1
        rows = [r | {"port": port} for r in parse_testssl(ctx.run_dir / f"{name}.json")]
        if rows:
            issues.setdefault(ip, []).extend(rows)
    if todo and not checked:
        return StageResult("failed", reason=f"all {len(todo)} TLS targets failed")
    (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
    return StageResult("done", counts={"targets": len(todo), "checked": checked, "failed": failed,
                                       "issues": sum(len(v) for v in issues.values())})
