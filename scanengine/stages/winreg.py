"""winreg: Windows OS build and installed programs read over SMB remote registry, one host at a
time (M6b-win Task 7).

The stage logs in only to hosts the engagement's `credentialed:` clause approves with
`smb-registry`, already narrowed by `engagement.cred_hosts` to the engagement's ranges, the run's
scope (deny wins) and away from fragile hosts. A site without a `cred:` block, an approval without
the clause, or a reader this machine cannot start is a skip with one line in run.json; a secret file
that will not open or does not hold exactly one line is a skip too, and its fuller reason — which
names the path — stays in winreg.json, never in run.json, the report's method table or the analyst's
gaps (review F4). The password itself only ever travels as `env_extra` on the one call; the reader
gets the variable's NAME on argv.

One host at a time, one login attempt each, never retried. A host that fails is data (the reader
writes its own object, or this stage writes a failure object), so the stage is `done` even when
hosts failed; `Stopped` and `WindowEnded` are the run's, and propagate.
"""
import ipaddress
import json
import os
import subprocess

from scanengine.creds import CredError, read_one_line
from scanengine.engagement import cred_hosts
from scanengine.stages import (StageContext, StageResult, confirmed_only, unusable_reason,
                              usable)

STAGE = "winreg"
TOOL = "winreg-inv"
METHOD = "smb-registry"
PASSWORD_ENV = "SCAN_WINREG_PASSWORD"
OUT_DIR = "winreg"

NO_CRED = "site has no cred: block"
NO_CLAUSE = "engagement has no credentialed clause with smb-registry"
SECRET_UNUSABLE = ("secret file unusable (needs exactly one line, mode 0600; "
                   "see the site's cred: block)")
OVER_MAX = "over the engagement's max_hosts"
# the reader's fixed error set, in the order the reason line lists them
ERROR_KINDS = ("auth-failed", "access-denied", "no-remote-registry", "smb-unreachable",
               "timeout", "other")


def _fragile_in_clause(clause, scope) -> int:
    """Clause addresses that are fragile now: `cred_hosts` already dropped them from the targets,
    and this is the count the run reports (a clause can name a host the scope marks fragile after
    the approval was written)."""
    total = 0
    for text in clause.hosts:
        total += sum(1 for addr in ipaddress.ip_network(text, strict=True).hosts()
                     if scope.is_fragile(str(addr)))
    return total


def _with_445(ctx: StageContext) -> set[str]:
    """Hosts with 445/tcp open, through `confirmed_only`: a port the ports stage could not confirm
    gets no deeper probe (R29), and a login is the deepest this run makes."""
    ports = confirmed_only(json.loads((ctx.run_dir / "ports.json").read_text()))
    return {ip for ip, ps in ports.items()
            if any(p.get("port") == 445 and p.get("proto", "tcp") == "tcp" for p in ps)}


def _smb_rows(ctx: StageContext) -> dict:
    """smb.json as a mapping, or {} when the stage before this one could not write it: an absent
    hint is not a verdict, so every host is still tried."""
    try:
        rows = json.loads((ctx.run_dir / "smb.json").read_text())
    except (OSError, ValueError):
        return {}
    return rows if isinstance(rows, dict) else {}


def _not_windows(row) -> bool:
    """True only when SMB positively named a non-Windows OS: an `os` value present and not starting
    with "Windows" (an absent or empty hint leaves the host to be tried)."""
    os_name = row.get("os") if isinstance(row, dict) else None
    return isinstance(os_name, str) and bool(os_name) and not os_name.startswith("Windows")


def _reader_record(path, ip: str) -> dict | None:
    """The reader's object for this host, or None when it is missing, unparseable or about another
    host: the stage then writes its own failure object rather than trust somebody else's."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) and record.get("ip") == ip else None


def _failed(ip: str, error: str) -> dict:
    """The object for a host the reader never answered for: no read, and a remote registry whose
    state this run cannot claim (`restored: null`, the reader's own unknown)."""
    return {"ip": ip, "ok": False, "error": error, "remote_registry": {"restored": None}}


def _read_one(ctx: StageContext, ip: str, clause, password: str) -> dict:
    """One host's call, and the object to keep for it. The guard raises a plain timeout past
    `timeout + 15 s`; the reader writes its own object before its restore, so a file that is there
    says what the reader saw, and otherwise the timeout is this stage's to record."""
    out = ctx.run_dir / OUT_DIR / f"{ip}.json"
    args = ["--target", ip, "--user", ctx.creds.user]
    if ctx.creds.domain:
        args += ["--domain", ctx.creds.domain]
    args += ["--password-env", PASSWORD_ENV, "--timeout", str(clause.timeout_s),
             "--out", f"{OUT_DIR}/{ip}.json"]
    try:
        ctx.guard.call("winreg-inv", args, f"{OUT_DIR}/{ip}.log",
                       timeout=clause.timeout_s + 15, env_extra={PASSWORD_ENV: password})
    except subprocess.TimeoutExpired:
        return _reader_record(out, ip) or _failed(ip, "timeout")
    return _reader_record(out, ip) or _failed(ip, "other")


def _write(path, obj) -> None:
    """winreg.json the way every other artefact here is written: the bytes to a `.tmp` beside the
    target and one `os.replace`, so a stage killed mid-write leaves no half file."""
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(json.dumps(obj, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run(ctx: StageContext) -> StageResult:
    if ctx.creds is None:
        return StageResult("skipped", reason=NO_CRED)
    if ctx.engagement is None:
        return StageResult("skipped", reason=NO_CLAUSE)
    approved = cred_hosts(ctx.engagement, ctx.scope, METHOD)
    if approved is None:
        return StageResult("skipped", reason=NO_CLAUSE)
    if usable(ctx, TOOL) is None:
        return StageResult("skipped", reason=f"{TOOL} is not usable: {unusable_reason(ctx, TOOL)}")
    try:
        password = read_one_line(ctx.creds.secret_file)
    except CredError as exc:
        _write(ctx.run_dir / "winreg.json",
               {"hosts": [], "skipped": [{"ip": None, "reason": str(exc)}]})
        return StageResult("skipped", reason=SECRET_UNUSABLE)
    clause = ctx.engagement.credentialed
    fragile = _fragile_in_clause(clause, ctx.scope)
    with_445 = _with_445(ctx)
    smb = _smb_rows(ctx)
    candidates, not_windows = [], 0
    for ip in approved:
        if ip not in with_445:
            continue
        if _not_windows(smb.get(ip)):
            not_windows += 1
            continue
        candidates.append(ip)
    todo, not_tried = candidates[:clause.max_hosts], candidates[clause.max_hosts:]
    (ctx.run_dir / OUT_DIR).mkdir(exist_ok=True)      # the guard opens the log, it makes no folder
    hosts: list[dict] = []
    failed: dict[str, int] = {}
    try:
        for ip in todo:
            record = _read_one(ctx, ip, clause, password)
            hosts.append(record)
            if record.get("ok") is not True:
                kind = record.get("error")
                kind = kind if kind in ERROR_KINDS else "other"
                failed[kind] = failed.get(kind, 0) + 1
    finally:
        del password
    _write(ctx.run_dir / "winreg.json",
           {"hosts": hosts,
            "skipped": [{"ip": ip, "reason": OVER_MAX} for ip in not_tried]})
    counts: dict[str, int] = {
        "approved": len(approved),
        "attempted": len(todo),
        "ok": sum(1 for r in hosts if r.get("ok") is True),
        "fragile_skipped": fragile,
        "not_windows": not_windows,
        "not_tried": len(not_tried),
        "remote_registry_started": sum(
            1 for r in hosts if (r.get("remote_registry") or {}).get("started") is True),
        "remote_registry_not_restored": sum(
            1 for r in hosts if (r.get("remote_registry") or {}).get("restored") is False),
        "remote_registry_unknown": sum(
            1 for r in hosts if (r.get("remote_registry") or {}).get("restored") is None),
    }
    for kind in ERROR_KINDS:
        if failed.get(kind):
            counts[f"failed_{kind.replace('-', '_')}"] = failed[kind]
    reason = None
    if failed:
        parts = ", ".join(f"{kind}: {failed[kind]}" for kind in ERROR_KINDS if kind in failed)
        reason = f"{sum(failed.values())} of {len(todo)} hosts not read ({parts})"
    return StageResult("done", counts=counts, reason=reason)
