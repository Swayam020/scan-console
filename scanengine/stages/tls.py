"""tls: protocol and vulnerability checks with testssl.sh, one ip:port at a time (spec §5).

Targets: non-fragile ports versions marked as TLS (ssl-cert script, https/ssl* service), STARTTLS
services, or httpx reached over https. `--protocols --vulnerable` only: the default check set
took ~4x as long (160 s vs 42 s per target, 13 Nov) for certificate and header rows the parser
discards anyway.

testssl exits non-zero for findings too; its real errors are the ERR_* codes 244–255 (and
ERR_CHILD 242). A target is checked when rc < 240 and the JSON parses with at least one
non-scanProblem row. rc >= 240 is failed, with the ERR_* name in counts.

STARTTLS ports (e.g. LDAP 389/3268) are called with `--starttls` and a documented protocol;
implicit TLS counterparts (ldaps 636/3269, smtps, imaps, pop3s, ftps) are not. An unknown
STARTTLS service is skipped with a reason, not counted as failed.

testssl refuses to overwrite its --jsonfile (exit 253), so a target whose file already exists is
not started. One failed target is counted; the stage fails only when every started target failed.

Parallel (plan E): with two or more targets to start and tls_parallel > 1 (default 4, ceiling 8),
the stage writes tls/targets.txt itself (O_EXCL, O_NOFOLLOW, 0600), one canonical line per target
(`--jsonfile tls/<ip>_<port>.json --logfile tls/<ip>_<port>.log [--starttls p] --protocols
--vulnerable <ip>:<port>`), and makes ONE guarded call, `testssl-mass --quiet --file <that path>
--mode parallel`. The guard sets MAX_PARALLEL / MAX_WAIT_TEST; its grammar re-validates every
line. Mass mode returns no per-target exit code, so each target is judged from its own JSON:
checked when usable, else failed with a `mass-mode: ...` error name. A child testssl killed at
MAX_WAIT_TEST still writes a closing `scanTime: Scan interrupted` row (its TERM trap runs the JSON
footer), so such a JSON is failed (`mass-mode: timeout`), never silently checked. A non-empty
existing per-target log would make the child exit ERR_FCREATE, so it is pre-checked like the JSON.
tls.json and the counts keep their keys; counts gain mode, parallel and targets_file_sha256.
Lines are written round robin by host (each host's 1st port, then each host's 2nd, ...), counts
record max_tls_ports_per_host, and a host with more TLS ports than there are hosts is named in
the reason (accepted residual risk; lower tls_parallel for the site).
One target, or tls_parallel 1, uses the sequential path above unchanged.
"""
import hashlib
import json
import math
import os
import subprocess
from pathlib import Path

from scanengine.grammar import (TESTSSL_LINE_TOKEN, TESTSSL_MASS_MAX_WAIT, TESTSSL_STARTTLS, Ctx,
                                mass_line, mass_targets_path)
from scanengine.parsers import parse_httpx, parse_testssl
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, unusable_reason, usable

CHECKS = ("--protocols", "--vulnerable")
TARGET_TIMEOUT = 300        # seconds per target; the guard kills the group past it

# testssl.sh:75-86 plus ERR_CHILD (242). Cutoff is 240: rc >= 240 is a real error.
TESTSSL_ERR = {
    255: "ERR_BASH",
    254: "ERR_CMDLINE",
    253: "ERR_FCREATE",
    252: "ERR_FNAMEPARSE",
    251: "ERR_NOSUPPORT",
    250: "ERR_OSSLBIN",
    249: "ERR_DNSBIN",
    248: "ERR_OTHERCLIENT",
    247: "ERR_DNSLOOKUP",
    246: "ERR_CONNECT",
    245: "ERR_CLUELESS",
    244: "ERR_RESOURCE",
    242: "ERR_CHILD",
}

# nmap service name -> a documented --starttls protocol (only values the grammar allows)
STARTTLS_BY_SERVICE = {
    "ldap": "ldap",
    "smtp": "smtp",
    "submission": "smtp",
    "imap": "imap",
    "imap2": "imap",
    "pop3": "pop3",
    "ftp": "ftp",
    "xmpp": "xmpp",
    "jabber": "xmpp",
    "xmpp-client": "xmpp",
    "postgresql": "postgres",
    "postgres": "postgres",
    "mysql": "mysql",
}

# STARTTLS-style services testssl documents but that are not in the allowed grammar list
UNSUPPORTED_STARTTLS = frozenset({
    "lmtp", "nntp", "sieve", "telnet", "irc", "xmpp-server",
})

# Implicit-TLS counterparts of the STARTTLS services: never pass --starttls
IMPLICIT_TLS_PORTS = frozenset({636, 3269, 465, 993, 995, 990})
IMPLICIT_TLS_SERVICES = frozenset({"ldaps", "smtps", "imaps", "pop3s", "ftps", "https"})


def testssl_err_name(rc: int) -> str:
    return TESTSSL_ERR.get(rc, f"ERR_{rc}")


def _service_name(service: str) -> str:
    return (service or "").split("/")[-1].lower()


def _is_tunneled(service: str) -> bool:
    s = (service or "").lower()
    return s.startswith("ssl/") or s.startswith("tls/")


def classify_tls(service: str, port: int) -> str:
    """'starttls', 'skip' (unknown STARTTLS service), or 'implicit'."""
    if port in IMPLICIT_TLS_PORTS or _is_tunneled(service):
        return "implicit"
    name = _service_name(service)
    if name in IMPLICIT_TLS_SERVICES:
        return "implicit"
    if name in STARTTLS_BY_SERVICE:
        return "starttls"
    if name in UNSUPPORTED_STARTTLS:
        return "skip"
    return "implicit"


def starttls_protocol(service: str, port: int) -> str | None:
    """The --starttls value to pass, or None when the port is implicit TLS or must be skipped."""
    if classify_tls(service, port) != "starttls":
        return None
    proto = STARTTLS_BY_SERVICE[_service_name(service)]
    if proto not in TESTSSL_STARTTLS:
        return None
    return proto


def _is_tls(p: dict) -> bool:
    svc = p.get("service", "")
    kind = classify_tls(svc, p.get("port") or 0)
    if kind in ("starttls", "skip"):
        return True
    return "ssl-cert" in p.get("scripts", {}) or "https" in svc or svc.startswith("ssl")


def usable_testssl_json(path: Path) -> bool:
    """True when the JSON parses as a list with at least one non-scanProblem row."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, list):
        return False
    return any(isinstance(row, dict) and row.get("id") not in (None, "scanProblem")
               for row in data)


def targets(ctx: StageContext) -> list[tuple[str, int, str]] | None:
    """Sorted (ip, port, service) triples; None when neither versions.json nor httpx.json
    exists, which means TLS ports are unknown (not that there are none)."""
    vpath, hpath = ctx.run_dir / "versions.json", ctx.run_dir / "httpx.json"
    if not vpath.exists() and not hpath.exists():
        return None
    found: dict[tuple[str, int], str] = {}
    if vpath.exists():
        for ip, v in json.loads(vpath.read_text()).items():
            for p in v.get("ports", []):
                if _is_tls(p):
                    found[(ip, p["port"])] = p.get("service") or ""
    for r in parse_httpx(hpath):
        if r["scheme"] == "https":
            found.setdefault((r["ip"], r["port"]), "https")
    return sorted(((ip, port, svc) for (ip, port), svc in found.items()
                   if not ctx.scope.is_fragile(ip)),
                  key=lambda t: (ip_key(t[0]), t[1]))


def _bump(errors: dict[str, int], name: str) -> None:
    errors[name] = errors.get(name, 0) + 1


MASS_UNKNOWN = "mass-mode: unknown"
MASS_TIMEOUT = "mass-mode: timeout"
MASS_SCANPROBLEM = "mass-mode: scanProblem"
# the guard's timeout on the one call (mass_timeout) fired and killed the whole group: not the same
# thing as testssl killing one child at MAX_WAIT_TEST (MASS_TIMEOUT)
MASS_BUDGET = "mass-mode: batch budget exhausted"
MASS_LOG = "tls/testssl-mass.log"


def interrupted_testssl_json(path: Path) -> bool:
    """True when testssl's JSON footer says the scan was interrupted (killed child)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False
    return isinstance(data, list) and any(
        isinstance(row, dict) and row.get("id") == "scanTime"
        and "interrupted" in str(row.get("finding", "")).lower() for row in data)


def _has_scanproblem(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False
    return isinstance(data, list) and any(
        isinstance(row, dict) and row.get("id") == "scanProblem" for row in data)


def mass_timeout(n: int, parallel: int) -> int:
    """The one call's budget: rounds of MAX_WAIT_TEST plus a minute (parallel 1 = sequential)."""
    return math.ceil(n / parallel) * TESTSSL_MASS_MAX_WAIT + 60


def _plan(ctx: StageContext, todo, mass: bool):
    """(to_start, failed, skipped, errors, skip_reasons): skip unknown STARTTLS, never overwrite."""
    start: list[tuple[str, int, str | None]] = []
    failed = skipped = 0
    errors: dict[str, int] = {}
    skip_reasons: list[str] = []
    for ip, port, service in todo:
        if classify_tls(service, port) == "skip":
            skipped += 1
            skip_reasons.append(f"{ip}:{port} unknown STARTTLS service {service}")
            continue
        name = f"tls/{ip}_{port}"
        log = ctx.run_dir / f"{name}.log"
        if (ctx.run_dir / f"{name}.json").exists() or (
                mass and log.exists() and log.stat().st_size > 0):
            failed += 1                             # testssl would exit 253; never overwrite
            _bump(errors, "ERR_FCREATE")
            continue
        start.append((ip, port, starttls_protocol(service, port)))
    return start, failed, skipped, errors, skip_reasons


def round_robin_by_host(start: list[tuple[str, int, str | None]]) -> list[tuple[str, int, str | None]]:
    """Each host's 1st port, then each host's 2nd port, ... (host order kept): testssl starts
    children in file order, so the first MAX_PARALLEL of them spread over devices."""
    by_host: dict[str, list] = {}
    for t in start:
        by_host.setdefault(t[0], []).append(t)
    rounds = max((len(v) for v in by_host.values()), default=0)
    return [v[i] for i in range(rounds) for v in by_host.values() if i < len(v)]


def _with_note(result: StageResult, note: str | None) -> StageResult:
    if note:
        result.reason = f"{result.reason}; {note}" if result.reason else note
    return result


def _finish(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra=None,
            note=None):
    return _with_note(_finish_counts(ctx, todo, issues, checked, failed, skipped, errors,
                                     skip_reasons, extra), note)


def _finish_counts(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra=None):
    counts: dict = {"targets": len(todo), "checked": checked, "failed": failed,
                    "skipped": skipped, "issues": sum(len(v) for v in issues.values())}
    if errors:
        counts["errors"] = errors
    if skip_reasons:
        counts["skip_reasons"] = skip_reasons
    counts |= extra or {}
    if todo and not checked:
        if failed:
            return StageResult("failed", reason=f"all {failed} TLS targets failed", counts=counts)
        (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
        return StageResult("done", counts=counts,
                           reason="; ".join(skip_reasons) if skip_reasons else None)
    (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
    return StageResult("done", counts=counts)


def run(ctx: StageContext) -> StageResult:
    result = _run(ctx)
    if result.state != "skipped":
        # run.json records where the parallelism came from (the warning only reaches a log)
        result.counts["parallel_source"] = ctx.tls_parallel_source
    return result


def _run(ctx: StageContext) -> StageResult:
    if usable(ctx, "testssl") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "testssl"))
    todo = targets(ctx)
    if todo is None:
        return StageResult("skipped", reason="no versions or httpx output to find TLS ports in")
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    parallel = ctx.guard.mass_parallel()    # what the guard injects as MAX_PARALLEL (one value)
    start, *_ = _plan(ctx, todo, mass=True)
    if parallel > 1 and len(start) >= 2:
        why = _mass_unwritable(ctx, start)
        if why is None:
            return _run_mass(ctx, todo, parallel)
        result = _run_sequential(ctx, todo)       # slower, but the TLS stage still runs
        result.counts["parallel_fallback"] = why
        return _with_note(result, why)
    return _run_sequential(ctx, todo)


MASS_UNWRITABLE = ("run path cannot be written as a testssl targets line (a space, '+', non-ASCII "
                   "or another character outside [A-Za-z0-9._:/-]); ran one testssl per target")


def _mass_unwritable(ctx: StageContext, start) -> str | None:
    """Why the mass file cannot be written here, or None. Its lines carry the absolute run path,
    which the testssl-mass grammar only accepts in [A-Za-z0-9._:/-]; the sequential path passes
    relative paths, so it still works under such a folder."""
    gctx = Ctx(ctx.scope, ctx.run_dir, ctx.templates_dir or ctx.run_dir)
    tls_dir = str(mass_targets_path(gctx).parent)
    if not tls_dir.isascii() or not TESTSSL_LINE_TOKEN.fullmatch(tls_dir):
        return MASS_UNWRITABLE               # a space would also split the path into two tokens
    for ip, port, proto in start:
        line = mass_line(f"{ip}:{port}", proto, gctx)
        if not line.isascii() or any(not TESTSSL_LINE_TOKEN.fullmatch(t) for t in line.split(" ")):
            return MASS_UNWRITABLE
    return None


def _run_sequential(ctx: StageContext, todo) -> StageResult:
    issues: dict[str, list[dict]] = {}
    checked = 0
    start, failed, skipped, errors, skip_reasons = _plan(ctx, todo, mass=False)
    for ip, port, proto in start:
        name = f"tls/{ip}_{port}"
        args = ["--quiet", "--jsonfile", f"{name}.json", *CHECKS]
        if proto:
            args = ["--quiet", "--jsonfile", f"{name}.json", "--starttls", proto, *CHECKS]
        args.append(f"{ip}:{port}")
        try:
            rc = ctx.guard.call("testssl", args, f"{name}.log", timeout=TARGET_TIMEOUT)
        except subprocess.TimeoutExpired:
            failed += 1
            continue
        if not isinstance(rc, int) or rc >= 240:
            failed += 1
            if isinstance(rc, int):
                _bump(errors, testssl_err_name(rc))
            continue
        json_path = ctx.run_dir / f"{name}.json"
        if not usable_testssl_json(json_path):
            failed += 1
            continue
        checked += 1
        rows = [r | {"port": port} for r in parse_testssl(json_path)]
        if rows:
            issues.setdefault(ip, []).extend(rows)
    return _finish(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons)


def _write_targets_file(path: Path, text: str) -> None:
    """Create the targets file exclusively, owner-only, never through a symlink."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _run_mass(ctx: StageContext, todo, parallel: int) -> StageResult:
    issues: dict[str, list[dict]] = {}
    checked = 0
    start, failed, skipped, errors, skip_reasons = _plan(ctx, todo, mass=True)
    gctx = Ctx(ctx.scope, ctx.run_dir, ctx.templates_dir or ctx.run_dir)
    path = mass_targets_path(gctx)
    tls_dir = path.parent
    extra = {"mode": "parallel", "parallel": parallel}
    if tls_dir.is_symlink() or not tls_dir.is_dir():
        return StageResult("failed", reason="tls/ is not a real directory in the run folder",
                           counts=extra)
    start = round_robin_by_host(start)
    per_host: dict[str, int] = {}
    for ip, _, _ in start:
        per_host[ip] = per_host.get(ip, 0) + 1
    most = max(per_host.values())
    extra["max_tls_ports_per_host"] = most
    crowded = [ip for ip in per_host if per_host[ip] > len(per_host)]
    note = (f"{', '.join(f'{ip} has {per_host[ip]} TLS ports' for ip in crowded)}, more than the "
            f"{len(per_host)} hosts in the batch: several of its testssl checks can run at once; "
            "lower intensity.tls_parallel for this site to limit that") if crowded else None
    text = "".join(mass_line(f"{ip}:{port}", proto, gctx) + "\n" for ip, port, proto in start)
    try:
        _write_targets_file(path, text)
    except FileExistsError:
        return StageResult("failed", reason="tls/targets.txt already exists; not overwritten",
                           counts=extra)
    written = hashlib.sha256(text.encode("ascii")).hexdigest()
    extra["targets_file_sha256"] = written
    rc, budget_out = None, False
    try:
        rc = ctx.guard.call("testssl-mass", ["--quiet", "--file", str(path), "--mode", "parallel"],
                            MASS_LOG, timeout=mass_timeout(len(start), parallel))
    except subprocess.TimeoutExpired:
        budget_out = True        # the guard killed the group; each target is judged below
        extra["batch_budget_exhausted"] = True
        spent = f"batch budget of {mass_timeout(len(start), parallel)} s exhausted"
        note = f"{note}; {spent}" if note else spent
    if isinstance(rc, int):      # the parent's own exit code, named as the sequential path does
        extra["mass_exit"] = rc
        if rc >= 240:
            _bump(errors, f"mass parent: {testssl_err_name(rc)}")
            parent = f"testssl-mass exited {rc} ({testssl_err_name(rc)})"
            note = f"{note}; {parent}" if note else parent
    observed = _sha256(path)
    if observed != written:      # nothing from this call is trusted: every started target failed
        counts = {"targets": len(todo), "checked": 0, "failed": failed + len(start),
                  "skipped": skipped, "targets_file_sha256_observed": observed} | extra
        return StageResult("failed", reason="tls/targets.txt changed during the testssl call "
                           "(sha256 tripwire); results not trusted", counts=counts)
    for ip, port, _ in start:
        json_path = ctx.run_dir / f"tls/{ip}_{port}.json"
        if budget_out and (interrupted_testssl_json(json_path)
                           or not usable_testssl_json(json_path)):
            failed += 1             # the group TERM also runs a child's trap: can't tell apart
            _bump(errors, MASS_BUDGET)
            continue
        if interrupted_testssl_json(json_path):
            failed += 1                             # testssl killed it at MAX_WAIT_TEST
            _bump(errors, MASS_TIMEOUT)
            continue
        if not usable_testssl_json(json_path):
            failed += 1
            _bump(errors, MASS_SCANPROBLEM if _has_scanproblem(json_path) else MASS_UNKNOWN)
            continue
        checked += 1
        rows = [r | {"port": port} for r in parse_testssl(json_path)]
        if rows:
            issues.setdefault(ip, []).extend(rows)
    return _finish(ctx, todo, issues, checked, failed, skipped, errors, skip_reasons, extra,
                   note=note)
