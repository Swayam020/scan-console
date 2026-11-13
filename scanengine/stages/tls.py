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
"""
import json
import subprocess
from pathlib import Path

from scanengine.grammar import TESTSSL_STARTTLS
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


def run(ctx: StageContext) -> StageResult:
    if usable(ctx, "testssl") is None:
        return StageResult("skipped", reason=unusable_reason(ctx, "testssl"))
    todo = targets(ctx)
    if todo is None:
        return StageResult("skipped", reason="no versions or httpx output to find TLS ports in")
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    issues: dict[str, list[dict]] = {}
    checked = failed = skipped = 0
    errors: dict[str, int] = {}
    skip_reasons: list[str] = []
    for ip, port, service in todo:
        if classify_tls(service, port) == "skip":
            skipped += 1
            skip_reasons.append(f"{ip}:{port} unknown STARTTLS service {service}")
            continue
        name = f"tls/{ip}_{port}"
        if (ctx.run_dir / f"{name}.json").exists():
            failed += 1                             # testssl would exit 253; never overwrite
            _bump(errors, "ERR_FCREATE")
            continue
        args = ["--quiet", "--jsonfile", f"{name}.json", *CHECKS]
        proto = starttls_protocol(service, port)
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
    counts: dict = {"targets": len(todo), "checked": checked, "failed": failed,
                    "skipped": skipped, "issues": sum(len(v) for v in issues.values())}
    if errors:
        counts["errors"] = errors
    if skip_reasons:
        counts["skip_reasons"] = skip_reasons
    if todo and not checked:
        if failed:
            return StageResult("failed", reason=f"all {failed} TLS targets failed", counts=counts)
        (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
        return StageResult("done", counts=counts,
                           reason="; ".join(skip_reasons) if skip_reasons else None)
    (ctx.run_dir / "tls.json").write_text(json.dumps(issues, indent=1))
    return StageResult("done", counts=counts)
