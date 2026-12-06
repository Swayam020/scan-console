"""versions: service versions and nmap's default scripts (minus external and ftp-bounce) on known-open ports.
Fragile hosts (scope.fragile) are never probed."""
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scanengine.grammar import NMAP_SCRIPTS
from scanengine.guard import Stopped
from scanengine.intensity import slots_of
from scanengine.parsers import nmap_check, nmap_problem, parse_nmap
from scanengine.run import private_mkdir
from scanengine.scope import ip_key
from scanengine.stages import (QUIET, StageContext, StageResult, confirmed_only, note_not_checked,
                              quiet_snapshot, timeout_reason, unconfirmed_hosts, without_quiet)

# -sV with the default scripts (minus `external` and ftp-bounce, NMAP-NOEXT-25N/-2) over every known-open port is the slowest call in a run (audit 8);
# 90 min is generous next to the plan's own numbers, and past it the run says so instead of sitting
# `running` over a hung nmap
VERSIONS_TIMEOUT = 90 * 60
# one host's own call carries only that host's ports, so it gets far less than the old all-hosts call
PER_HOST_TIMEOUT = 15 * 60


class _QuietSkip:
    """`one`'s return for a per-host job a quiet mark landed on after the table's read: never probed, never a
    failure (it is recorded "not checked", why quiet)."""

    def __repr__(self) -> str:
        return "quiet"


QUIET_SKIP = _QuietSkip()


def _quiet_now(ctx: StageContext, ip: str) -> bool:
    """§4.5, read again before each per-host job: an unreadable set counts as quiet (fail closed, never probe)."""
    quiet = quiet_snapshot(ctx.guard)
    return quiet is None or ip in quiet


def sv_argv(hosts: list[str], ports: list[int], out: str) -> list[str]:
    """The one place the nmap -sV command line is built (ruling R14: an nmap-free version backend
    replaces this function and `derive`'s reader, nothing else)."""
    return ["-sT", "-Pn", "-n", "-sV", "--script", NMAP_SCRIPTS, "--stats-every", "30s",
            "-p", ",".join(map(str, ports)), *hosts, "-oX", out]


def run(ctx: StageContext) -> StageResult:
    raw = json.loads((ctx.run_dir / "ports.json").read_text())
    ports = confirmed_only(raw)          # R29: no -sV on a port whose confirmation failed
    # a fragile host counts as fragile_skipped whatever its ports; unconfirmed_skipped counts the
    # other hosts that LOST a port to R29: such a host may still be probed on its confirmed ports
    unconfirmed = unconfirmed_hosts({ip: ps for ip, ps in raw.items()
                                     if not ctx.scope.is_fragile(ip)})
    targets = {ip: [p["port"] for p in ps] for ip, ps in ports.items()
               if ps and not ctx.scope.is_fragile(ip)}
    # NEXT 624b (§4.5): a quiet address is left out of the target table before either path builds a call.
    # `_run_one_call`'s single call reads it here; each `_run_per_host` job reads the set again before its own call.
    kept, quiet_rows = without_quiet(ctx.guard, list(targets.items()), ip_of=lambda kv: kv[0])
    targets = dict(kept)
    skipped = sum(1 for ip, ps in raw.items() if ps and ctx.scope.is_fragile(ip))
    if not targets:
        (ctx.run_dir / "versions.json").write_text("{}")
        counts = {"probed": 0, "fragile_skipped": skipped}
        if unconfirmed:
            counts["unconfirmed_skipped"] = unconfirmed
        note_not_checked(counts, quiet_rows)
        return StageResult("done", counts=counts)
    slots = slots_of(ctx.intensity, "nmap")
    if slots <= 1:
        result = _run_one_call(ctx, targets)
    else:
        try:
            result = _run_per_host(ctx, targets, slots, quiet_rows)
        except Stopped as exc:                   # NEXT 255: the Stop still goes up, with this stage's own counts on it
            if isinstance(getattr(exc, "counts", None), dict):
                exc.counts["fragile_skipped"] = skipped
                if unconfirmed:
                    exc.counts["unconfirmed_skipped"] = unconfirmed
                note_not_checked(exc.counts, quiet_rows)
            raise
    result.counts["fragile_skipped"] = skipped
    if unconfirmed:
        result.counts["unconfirmed_skipped"] = unconfirmed
    note_not_checked(result.counts, quiet_rows)
    return result


def _run_one_call(ctx: StageContext, targets: dict[str, list[int]]) -> StageResult:
    """One slot: exactly the single call every run made before the per-host split."""
    union = sorted({p for ps in targets.values() for p in ps})
    try:
        rc = ctx.guard.call("nmap", sv_argv(sorted(targets, key=ip_key), union, "versions.xml"),
                            "versions.log", timeout=VERSIONS_TIMEOUT)
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(VERSIONS_TIMEOUT))
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    # NEXT 231: a 0 exit is not a result by itself: a file that cannot be read, or that has no entry for an asked host
    # (-Pn lists every one), is a collect problem, said so, never "no host to check"
    asked = sorted(targets, key=ip_key)
    kind, why = nmap_check(ctx.run_dir / "versions.xml")
    if kind in ("unreadable", "error"):           # no part of the file can be trusted (review 94d5bc96 SHOULD-4)
        (ctx.run_dir / "versions.xml").unlink(missing_ok=True)        # not a result: never merged
        (ctx.run_dir / "versions.json").write_text("{}")
        return StageResult("failed", counts={"probed": 0}, reason=f"nmap -sV gave no result: {why}")
    result = derive(ctx.run_dir)
    got = json.loads((ctx.run_dir / "versions.json").read_text())
    missing = [ip for ip in asked if ip not in got]
    if not missing and kind is None:
        return result
    # PARTIAL-1 (review 94d5bc96 MUST-2): the per-host path's failed-host shape, so the diff skips these hosts
    result.counts.update(failed_hosts=len(missing),
                         failed=[{"ip": ip, "reason": "no entry in nmap's output"} for ip in missing])
    if not result.counts["probed"]:
        return StageResult("failed", result.counts,
                           f"nmap -sV gave no result: nmap exited 0 but its output has no entry for any of the {len(asked)} hosts asked")
    parts = ([f"nmap -sV gave no result for {len(missing)} of {len(asked)} hosts: "
              f"{', '.join(missing)} (no entry in nmap's output)"] if missing else []) + ([why] if why else [])
    return StageResult("partial", result.counts, "; ".join(parts))


def _run_per_host(ctx: StageContext, targets: dict[str, list[int]], slots: int,
                  quiet_rows: list[dict]) -> StageResult:
    """One -sV call per host, with that host's own ports. The guard holds the family's slots and
    splits the rate; the pool only submits. A host that fails or times out is that host's failure:
    the others' results stand and the stage names the failed ones."""
    out = ctx.run_dir / "versions"
    private_mkdir(out, exist_ok=True)
    for stale in out.glob("*.xml"):          # a re-run over an old folder must not merge old hosts
        stale.unlink()

    def one(ip: str) -> str | _QuietSkip | None:
        # NEXT 624b (§4.5, each per-host job): a mark that landed after the table's read is filtered here, never
        # left to the guard (which has no gate yet) and never counted as a failure.
        if _quiet_now(ctx, ip):
            return QUIET_SKIP
        try:
            rc = ctx.guard.call("nmap", sv_argv([ip], sorted(targets[ip]), f"versions/{ip}.xml"),
                                f"versions/{ip}.log", timeout=PER_HOST_TIMEOUT)
        except subprocess.TimeoutExpired:
            return timeout_reason(PER_HOST_TIMEOUT)
        except Stopped:
            raise
        except Exception as exc:             # noqa: BLE001 - a refusal on one host is that host's failure; broad: a refusal on one host is that host's failure
            return f"{type(exc).__name__}: {exc}"
        if rc != 0:
            return f"nmap exited {rc}"
        return nmap_problem(out / f"{ip}.xml", expected=[ip])    # NEXT 231: a 0 exit over no result is a failure

    order = sorted(targets, key=ip_key)
    stop = None
    with ThreadPoolExecutor(max_workers=slots) as pool:
        futures = [pool.submit(one, ip) for ip in order]
        try:
            reasons = [f.result() for f in futures]
        except Stopped as exc:
            stop = exc
            for f in futures:
                f.cancel()
    if stop is not None:                     # the pool has shut down: every call returned, raised or never started
        raise _stopped_with_finished(ctx, out, order, futures, stop, quiet_rows)
    quiet_rows += [{"item": ip, "why": QUIET} for ip, r in zip(order, reasons, strict=True)
                   if r is QUIET_SKIP]
    failed = [{"ip": ip, "reason": r} for ip, r in zip(order, reasons, strict=True)
              if r is not None and not isinstance(r, _QuietSkip)]
    for f in failed:                         # half-written XML of a failed host is not a result
        (out / f"{f['ip']}.xml").unlink(missing_ok=True)
    result = derive(ctx.run_dir)
    result.counts.update(failed_hosts=len(failed), failed=failed)
    if not failed:
        return result
    names = ", ".join(f"{f['ip']} ({f['reason']})" for f in failed)
    if len(failed) == len(order):
        return StageResult("failed", result.counts, f"nmap -sV failed on every host: {names}")
    return StageResult("partial", result.counts,
                       f"nmap -sV failed on {len(failed)} of {len(order)} hosts: {names}")


def _quiet_skips(order: list[str], futures) -> list[str]:
    """The hosts whose per-host job was filtered after the table's read (done, not cancelled, no exception)."""
    return [ip for ip, f in zip(order, futures, strict=True)
            if f.done() and not f.cancelled() and f.exception() is None and f.result() is QUIET_SKIP]


NOT_FINISHED = "stopped before this host's read finished"
NOT_RECORDED = "its read finished, but the results could not be recorded after the Stop"
# review cc5b300f (c): when the Stop's results could not be sorted at all, whether a host's read finished (or ever started)
# is not known, so one label true of every host
NOT_SORTED = "stopped; whether its read finished could not be told"


def _stopped_with_finished(ctx: StageContext, out: Path, order: list[str], futures, stop: Stopped,
                           quiet_rows: list[dict] | None = None) -> Stopped:
    """NEXT 255 [SAFETY: the Stop path]: what a Stop during the per-host calls leaves, judged once the pool is shut down.
    A host is finished only when its future is done, not cancelled, raised nothing and returned None (`one`'s success: rc 0
    and its XML clean). Every other host's XML is deleted first: a call the Stop killed may have left half a file, or a whole
    one from a call that never returned, and `derive` reads every file in the folder. versions.json is then derived from the
    finished hosts only, or not written when none finished (as before). The Stop is returned to be raised, never swallowed,
    with the stage's counts on it; the stage stays "stopped" (pipeline._attempt) and the run is stopped by the guard's flag.
    Review ac9e0d6a S5: nothing in here may replace the Stop. Any failure at all (a file that will not delete, a derive or its
    clean-up that raises) leaves every host not finished, with the reason in the counts, and the same Stop goes up.
    Review 9132548d r1 nit 9: the quiet rows and their `not_checked` merge are written inside this same try, so a failure
    in either can never replace the Stop."""
    try:
        stop.counts = _keep_finished(ctx, out, order, futures)
        if quiet_rows is not None:
            quiet_rows += [{"item": ip, "why": QUIET} for ip in _quiet_skips(order, futures)]
            note_not_checked(stop.counts, quiet_rows)
    except Exception as exc:                          # noqa: BLE001  (any failure: the Stop must go up); broad: any failure: the Stop must go up
        stop.counts = {"probed": 0, "finished": [], "failed_hosts": 0, "failed": [],
                       "not_finished": [{"ip": ip, "reason": NOT_SORTED} for ip in order],
                       "cleanup_failed": f"the Stop's results could not be sorted: {type(exc).__name__}"}
    return stop


def _keep_finished(ctx: StageContext, out: Path, order: list[str], futures) -> dict:
    """The Stop's counts, after deleting every unfinished host's XML and deriving versions.json from the finished ones."""
    finished, failed, not_finished, quiet_skipped = [], [], [], []
    for ip, f in zip(order, futures):
        result = None if f.cancelled() or not f.done() or f.exception() is not None else (f.result(),)
        if result == (None,):
            finished.append(ip)
        elif result is not None and result[0] is QUIET_SKIP:   # filtered before its call: not a failure, no file
            quiet_skipped.append(ip)
        elif result is not None:             # it returned a failure before the Stop: that host's own failure, as ever
            failed.append({"ip": ip, "reason": result[0]})
        else:
            not_finished.append({"ip": ip, "reason": NOT_FINISHED})
    keep = {f"{ip}.xml" for ip in finished}
    counts, undeleted = {}, False
    for path in out.glob("*.xml"):
        if path.name not in keep:
            try:
                path.unlink(missing_ok=True)
            except OSError:                  # S5 (P3a): the others are still deleted; nothing is derived over it
                undeleted = True
    if finished and undeleted:
        # a file that is not a finished host's could not be removed: derive reads every file, so none is derived
        not_finished += [{"ip": ip, "reason": NOT_RECORDED} for ip in finished]
        finished = []
        counts["cleanup_failed"] = "not every unfinished host's file could be deleted: versions.json not written"
    elif undeleted:
        counts["cleanup_failed"] = "not every unfinished host's file could be deleted"
    if finished:
        # pen line-read eb2f2ec7: a derive that raises (a file that will not parse, a disk that will not write) must never
        # replace the Stop, or the stage would read "failed". No versions.json is left (a half-written one removed), every
        # finished host reads not finished, and the counts say why; the same Stop is still returned to be raised.
        try:
            derive(ctx.run_dir)
        except Exception as exc:                      # noqa: BLE001  (any failure: the Stop must go up); broad: any failure: the Stop must go up
            try:
                (ctx.run_dir / "versions.json").unlink(missing_ok=True)
            except OSError:                           # S5 (P3b): versions.json is not a file; nothing was written to it
                pass
            not_finished += [{"ip": ip, "reason": NOT_RECORDED} for ip in finished]
            finished = []
            counts["derive_failed"] = f"versions.json not written: {type(exc).__name__}"
    not_finished.sort(key=lambda h: ip_key(h["ip"]))
    counts_out = {"probed": len(finished), "finished": finished, "not_finished": not_finished,
                  "failed_hosts": len(failed), "failed": failed, **counts}
    if quiet_skipped:        # review r1 nit 8: no key under `off`, so main's Stop counts stay byte-equal
        counts_out["quiet_skipped"] = len(quiet_skipped)
    return counts_out


def derive(run_dir: Path) -> StageResult:
    """versions.json from the per-host `versions/*.xml`, or, when that folder is absent, from the
    single `versions.xml` older runs (and one-slot runs) wrote."""
    folder = run_dir / "versions"
    files = sorted(folder.glob("*.xml")) if folder.is_dir() else [run_dir / "versions.xml"]
    parsed = {}
    for path in files:
        parsed.update(parse_nmap(path))
    versions = {ip: {"ports": h["ports"], "hostscripts": h["hostscripts"]}
                for ip, h in sorted(parsed.items(), key=lambda kv: ip_key(kv[0]))}
    (run_dir / "versions.json").write_text(json.dumps(versions, indent=1))
    return StageResult("done", counts={"probed": len(versions)})
