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
from scanengine.grammar import WINREG_INV_SCRIPT
from scanengine.guard import (AUDIT_SECRET_MIN, ENV_EXTRA_MATCHES_FIXED_RESULT, ENV_EXTRA_TOO_SHORT,
                              QuietRefused, env_extra_matches_fixed, secret_leaks)
from scanengine.stages import (QUIET, StageContext, StageResult, confirmed_only, note_not_checked,
                              quiet_snapshot, unusable_reason, usable, without_quiet)

STAGE = "winreg"
TOOL = "winreg-inv"
METHOD = "smb-registry"
PASSWORD_ENV = "SCAN_WINREG_PASSWORD"
OUT_DIR = "winreg"

NO_CRED = "site has no cred: block"
NO_CLAUSE = "engagement has no credentialed clause with smb-registry"
SECRET_UNUSABLE = ("secret file unusable (needs exactly one line, mode 0600; "
                   "see the site's cred: block)")
# minor 4: a fixed reason that never names which argument held the password (the guard's own
# REFUSED line would have hinted at it with <redacted>)
SECRET_IN_ARGS = "secret file unusable: the password appears in the reader's own arguments"
OVER_MAX = "over the engagement's max_hosts"
NOT_TRIED = "not tried: the run stopped"
# the reader's fixed error set, in the order the reason line lists them
ERROR_KINDS = ("auth-failed", "access-denied", "no-remote-registry", "smb-unreachable",
               "timeout", "other")


def _quiet_now(ctx: StageContext, ip: str) -> bool:
    """§4.5, read again before each call: an unreadable set counts as quiet (fail closed, never probe)."""
    quiet = quiet_snapshot(ctx.guard)
    return quiet is None or ip in quiet


def _try_one(ctx: StageContext, ip: str, clause, password: str, quiet_rows: list[dict]) -> dict | None:
    """The host's object, or None when it is quiet now. A mark that landed after the stage's read, or
    a gate QuietRefused between the re-read and the call, is recorded quiet and makes no call: never a
    failure and never the stage's timeout."""
    if _quiet_now(ctx, ip):
        quiet_rows.append({"item": ip, "why": QUIET})
        return None
    try:
        return _read_one(ctx, ip, clause, password)
    except QuietRefused:
        quiet_rows.append({"item": ip, "why": QUIET})
        return None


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
    """The reader's object for this host, or None when it is missing, unparseable, about another
    host or holds no `remote_registry` object (nit 4: `_counts` reads its keys, and a malformed
    record must leave the stage its counts rather than raise out of the finally): the stage then
    writes its own failure object rather than trust somebody else's."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("ip") != ip:
        return None
    return record if isinstance(record.get("remote_registry"), dict) else None


def _failed(ip: str, error: str) -> dict:
    """The object for a host the reader never answered for: no read, and a remote registry whose
    state this run cannot claim (`restored: null`, the reader's own unknown)."""
    return {"ip": ip, "ok": False, "error": error, "remote_registry": {"restored": None}}


def _argv(ctx: StageContext, ip: str, clause) -> list[str]:
    """The one reader call's arguments for `ip`: built here, once, so the leak pre-check and the
    call vet the same list (minor 4)."""
    args = ["--target", ip, "--user", ctx.creds.user]
    if ctx.creds.domain:
        args += ["--domain", ctx.creds.domain]
    args += ["--password-env", PASSWORD_ENV, "--timeout", str(clause.timeout_s),
             "--out", f"{OUT_DIR}/{ip}.json"]
    return args


def _read_one(ctx: StageContext, ip: str, clause, password: str) -> dict:
    """One host's call, and the object to keep for it. The guard raises a plain timeout past
    `timeout + 15 s`; the reader writes its own object before its restore, so a file that is there
    says what the reader saw, and otherwise the timeout is this stage's to record."""
    out = ctx.run_dir / OUT_DIR / f"{ip}.json"
    args = _argv(ctx, ip, clause)
    try:
        ctx.guard.call("winreg-inv", args, f"{OUT_DIR}/{ip}.log",
                       timeout=clause.timeout_s + 15, env_extra={PASSWORD_ENV: password})
    except subprocess.TimeoutExpired:
        return _reader_record(out, ip) or _failed(ip, "timeout")
    return _reader_record(out, ip) or _failed(ip, "other")


def _candidates(approved, with_445, smb, clause) -> tuple[list[str], list[str], int]:
    """`approved` narrowed to hosts worth a login: 445/tcp confirmed and SMB not saying
    non-Windows. The engagement's max_hosts splits tried from over-max; `not_windows` is counted."""
    candidates, not_windows = [], 0
    for ip in approved:
        if ip not in with_445:
            continue
        if _not_windows(smb.get(ip)):
            not_windows += 1
            continue
        candidates.append(ip)
    return candidates[:clause.max_hosts], candidates[clause.max_hosts:], not_windows


def _launched(ctx: StageContext, ip: str, clause) -> list[str]:
    """Every element of the argv the guard actually runs for `ip` (minor 1): the interpreter from
    the tool inventory, the reader's script the grammar puts first, and the caller's args with
    --out at the resolved path the guard logs and execs."""
    info = usable(ctx, TOOL)
    argv = _argv(ctx, ip, clause)
    argv[argv.index("--out") + 1] = str((ctx.run_dir / OUT_DIR / f"{ip}.json").resolve())
    return [info.path if info is not None else "", str(WINREG_INV_SCRIPT), *argv]


def _password_in_args(ctx: StageContext, todo, clause, password: str) -> bool:
    """True when any planned call would carry the password (minor 4): the leak check the stage
    makes itself, before the guard sees a call and paints the argument. It checks the strings the
    guard launches and logs, not only the relative args (minor 1): a password inside the
    interpreter path, the reader's script or the resolved --out would reach argv and the audit's
    ALLOWED line otherwise."""
    return any(any(secret_leaks(_launched(ctx, ip, clause), {PASSWORD_ENV: password},
                                f"{OUT_DIR}/{ip}.log")) for ip in todo)


def _password_skip_reason(ctx: StageContext, todo, clause, password: str) -> str | None:
    """Return the reason to skip if password fails pre-checks, else None (password is usable).

    The order: names, argv, cred-only, length, fixed-result (review I3). A password too short to
    redact, one that matches a fixed audit result, or one that would appear in command arguments
    must skip before any call is made.
    """
    # minor 4: a password that sits inside an argument would make the guard refuse every host
    if _password_in_args(ctx, todo, clause, password):
        return SECRET_IN_ARGS
    # C1 (MASK-MIN-6-11D): a password shorter than the redaction threshold cannot be redacted
    # without mangling every line, so skip before any call, with one fixed reason.
    if len(password) < AUDIT_SECRET_MIN:
        return ENV_EXTRA_TOO_SHORT
    # R2: a password that matches part of a fixed result (ALLOWED, REFUSED, etc) would leave a
    # line without a verdict, so skip with one fixed reason.
    if env_extra_matches_fixed({PASSWORD_ENV: password}):
        return ENV_EXTRA_MATCHES_FIXED_RESULT
    return None


def _failure_kind(record) -> str | None:
    """The error kind to count for a host whose reader object says it was not read, or None: the
    one place an unknown kind is narrowed to "other"."""
    if record.get("ok") is True:
        return None
    kind = record.get("error")
    return kind if kind in ERROR_KINDS else "other"


def _in_flight(ctx: StageContext, ip: str) -> dict:
    """The in-flight host's object: the reader's own when it already wrote one (nit 3: the reader
    writes it before its restore and close, so a cut in the close can find a complete record),
    else the timeout this stage can claim."""
    return _reader_record(ctx.run_dir / OUT_DIR / f"{ip}.json", ip) or _failed(ip, "timeout")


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
    todo, not_tried, not_windows = _candidates(approved, with_445, smb, clause)
    # NEXT 624b (§4.5): the stage-level filter, and again before each host's call below: a mark that
    # lands between two hosts is filtered in the loop, never left to the (624c1) gate.
    todo, quiet_rows = without_quiet(ctx.guard, todo)
    (ctx.run_dir / OUT_DIR).mkdir(exist_ok=True)      # the guard opens the log, it makes no folder
    skip_reason = _password_skip_reason(ctx, todo, clause, password)
    if skip_reason is not None:
        del password
        _write(ctx.run_dir / "winreg.json",
               {"hosts": [], "skipped": [{"ip": None, "reason": skip_reason}]})
        return StageResult("skipped", reason=skip_reason)
    hosts: list[dict] = []
    failed: dict[str, int] = {}
    quiet_dropped = 0                     # hosts the per-host re-read found quiet: never called
    left = list(todo)                                 # the host at [0] is the one in flight
    err: BaseException | None = None
    try:
        while left:
            ip = left[0]
            record = _try_one(ctx, ip, clause, password, quiet_rows)   # NEXT 624b (§4.5)
            left = left[1:]
            if record is None:               # a mark that landed after the stage's read: not checked
                quiet_dropped += 1           # not attempted, not "not read": a not_checked row
                continue
            hosts.append(record)
            kind = _failure_kind(record)
            if kind is not None:
                failed[kind] = failed.get(kind, 0) + 1
    except BaseException as exc:      # broad: a Stop, a closed window, a refusal or a file error
        err = exc
        if left:                      # the in-flight host's reader may have been mid-restore
            record = _in_flight(ctx, left[0])
            hosts.append(record)
            kind = _failure_kind(record)
            if kind is not None:
                failed[kind] = failed.get(kind, 0) + 1
            left = left[1:]
    finally:
        del password
        # must-fix 2: the record and the counts are owed even when the loop is cut short, so a
        # host whose RemoteRegistry may have been left changed is always reported (spec §3.1)
        _write(ctx.run_dir / "winreg.json",
               {"hosts": hosts,
                "skipped": ([{"ip": ip, "reason": NOT_TRIED} for ip in left]
                            + [{"ip": ip, "reason": OVER_MAX} for ip in not_tried])})
        counts = _counts(approved, todo, hosts, failed, fragile, not_windows,
                         len(left) + len(not_tried),     # cut short and over max are both "not tried"
                         quiet_dropped)
        note_not_checked(counts, quiet_rows)             # §4.5: left out, never failed, never a timeout
    if err is not None:
        err.counts = counts           # pipeline._attempt keeps a Stopped's counts (NEXT 255)
        raise err
    reason = None
    if failed:
        parts = ", ".join(f"{kind}: {failed[kind]}" for kind in ERROR_KINDS if kind in failed)
        reason = f"{sum(failed.values())} of {len(todo) - quiet_dropped} hosts not read ({parts})"
    return StageResult("done", counts=counts, reason=reason)


def _counts(approved, todo, hosts, failed, fragile, not_windows,
            not_tried: int, quiet_dropped: int) -> dict[str, int | list]:
    """The stage's counts, one shape whether the loop finished or was cut (must-fix 2): an int for
    every scalar, and "not_checked" (a list of rows, added by note_not_checked) when a host was left
    out quiet. `attempted` is the hosts the stage set out to read, minus any the per-host re-read or
    gate found quiet (a not_checked row). On a cut the untried rest stays in attempted and is also
    counted in not_tried; not_tried also holds the over-max hosts (:161, :276), which attempted never
    counts."""
    counts: dict[str, int | list] = {
        "approved": len(approved),
        "attempted": len(todo) - quiet_dropped,
        "ok": sum(1 for r in hosts if r.get("ok") is True),
        "fragile_skipped": fragile,
        "not_windows": not_windows,
        "not_tried": not_tried,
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
    return counts
