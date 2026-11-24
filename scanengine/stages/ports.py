"""ports: open TCP ports on live hosts.

With naabu (M5): naabu finds the open ports (SYN when it has raw-socket caps, else connect), then
one nmap connect scan confirms only those ports on only those hosts, so ports.xml/ports.json and
everything downstream keep their M1 shape. nmap alone walked 1000 ports x every host with one
retry each and stalled over Wi-Fi on 12 Nov; naabu's forced rate keeps that bounded.
Without naabu (missing, or rejected by the identity check): the M1 nmap scan, unchanged.

extra_ports (AI1): an AI tool's default port is nowhere near nmap's top 1000 (Ollama 11434,
Gradio/Langflow 7860, ComfyUI 8188, MCP Inspector 6274, Qdrant 6333), so a profile can name ports
to look for on top of the top-N list: ONE more guarded call for exactly those ports, into the same
two files (naabu-extra.json / ports-extra.xml) and the same merge. A site's `ports: extra:`
(run.json `ports_extra`) joins that same call: the one extra call scans the union of the two lists,
so a site and a profile can never write the same files twice. A second call that fails keeps
everything the first call found — the counts say `extra_ports: failed: <tool> exited N` — but since
Z3 it is no longer harmless (below).

Signature ports (Z0 Z3, RZ-4): the auto-fragile signatures' TCP ports (autofragile.extra_ports, 27
today) join that one extra call for every profile, `full` without naabu included (nmap caps it at
the top 1000); `full` with naabu lists 1-65535 and makes no extra call. So the extra call is no
longer optional, and its failure fails closed: a non-zero exit is retried once (same argv, same
log, appended), with only what is left of the tool's ceiling, and not at all when under
RETRY_FLOOR is left; a timeout is never retried. So the extra call never takes more than one
ceiling, retry included. A 0 exit whose output cannot be read (a torn naabu line, an nmap XML that
does not parse) is a failure too, not retried. If it still fails, or the ruleset cannot give the
list (rules.yml unreadable, a broken built-in or site signature: autofragile raises), every live
host with none of 22, 445 or 3389 confirmed is recorded in the counts as
`auto_fragile_fallback: [{ip, reason: "signature ports not listed"}]` (address order; the console
prints `auto_fragile_fallback_count`) and the stage is partial. This stage cannot widen the scope:
the hand-off after `ports` reads that field. A guard refusal or a tool that cannot start (Refused,
OSError) still fails the stage, unretried (RZ-12): no deep stage runs after a failed `ports`.
"""
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.etree.ElementTree import ParseError

from scanengine import autofragile
from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.intensity import slots_of
from scanengine.parsers import jsonl, parse_naabu, parse_nmap
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, confirmed_only, timeout_reason, usable

NMAP_TOP_MAX = 1000          # the nmap grammar's --top-ports ceiling
CAPPED = f"full range needs naabu; nmap scanned the top {NMAP_TOP_MAX}"
EXTRA_JSON, EXTRA_XML = "naabu-extra.json", "ports-extra.xml"    # the extra_ports call's own files
EXTRA_LOG, EXTRA_XML_LOG = "naabu-extra.log", "ports-extra.log"
EXTRA_XML_FAILED = "ports-extra.failed.xml"     # a failed extra call's output, kept as raw, never merged
# how long each tool may take before the stage gives up on it (audit 8): naabu lists ports fast,
# nmap's connect scan of the found ones is the slower half, and neither may hang the run
NAABU_TIMEOUT = 30 * 60
NMAP_TIMEOUT = 45 * 60
# Z3: a host with one of these confirmed is a computer the deep stages may probe; any other live host
# becomes auto-fragile when the signature ports could not be listed
SPARING_PORTS = (22, 445, 3389)
FALLBACK_REASON = "signature ports not listed"
# a retry gets what is left of the ceiling the first try was given; under this, none at all
RETRY_FLOOR = 60
_clock = time.monotonic          # a test swaps in a fake clock


def run(ctx: StageContext) -> StageResult:
    hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    ips = [h["ip"] for h in hosts]
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        return StageResult("done", counts={"hosts": 0, "with_open": 0, "open_ports": 0})
    top = str(ctx.profile.get("top_ports", 100))
    naabu = usable(ctx, "naabu")
    # the one extra call's list (AI1, the site's, the signature ports), or why the signatures
    # could not be read: the same helper the estimate bills from (Z4)
    extra, broken = autofragile.extra_ports_or_why(ctx.profile, ctx.ports_extra, ctx.config_dir,
                                                   ctx.site_rules, naabu is not None)
    if naabu is not None:
        result, extra_failed = _naabu_then_nmap(ctx, ips, top, naabu.privileged, extra)
    else:
        result, extra_failed = _nmap_only(ctx, ips, top, extra)
    if result.state == "failed":
        return result
    if broken is not None:
        result.counts["signature_ports"] = f"failed: {broken}"
    why = broken if broken is not None else extra_failed
    return result if why is None else _fail_closed(ctx.run_dir, ips, result, why)


def _fail_closed(run_dir: Path, ips: list[str], result: StageResult, why: str) -> StageResult:
    """The signature ports were not listed (Z3): every live host with none of SPARING_PORTS
    confirmed (an unconfirmed port does not count; a host ports.json leaves out has none) is recorded
    for the hand-off as auto-fragile, and the stage is partial."""
    table = confirmed_only(json.loads((run_dir / "ports.json").read_text()))
    hosts = [ip for ip in sorted(set(ips), key=ip_key)
             if not any(p["port"] in SPARING_PORTS for p in table.get(ip) or [])]
    counts = result.counts | {"auto_fragile_fallback": [{"ip": ip, "reason": FALLBACK_REASON}
                                                        for ip in hosts],
                              "auto_fragile_fallback_count": len(hosts)}
    reason = (f"{FALLBACK_REASON} ({why}): {len(hosts)} live host(s) with none of "
              f"{', '.join(map(str, SPARING_PORTS))} confirmed are treated as fragile")
    if result.state == "partial" and result.reason:
        reason = f"{result.reason}; {reason}"
    return StageResult("partial", counts, reason)


def _nmap_only(ctx: StageContext, ips: list[str], top: str,
               extra: list[int]) -> tuple[StageResult, str | None]:
    # "full" is naabu's word; the grammar's -p would take 1-65535, but an unprivileged nmap
    # connect scan of every port on a /24 is the 12 Nov stall many times over, so it is capped
    capped = top == "full"
    try:
        rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "--top-ports",
                                     str(NMAP_TOP_MAX) if capped else top, "--max-retries", "1",
                                     "--stats-every", "30s", *ips, "-oX", "ports.xml"],
                            "ports.log", timeout=NMAP_TIMEOUT, exclusive=True)   # runs alone
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NMAP_TIMEOUT)), None
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}"), None
    # the extra list (AI1 + the signature ports, Z3): a second call for those ports alone, its own
    # XML merged in by derive. `full` here is capped at the top 1000, so it gets the call too.
    outcome = _nmap_extra(ctx, ips, extra) if extra else None
    result = derive(ctx.run_dir)
    result.counts["scanner"] = "nmap"
    if capped:
        result.counts["capped"] = CAPPED
    return result, _note_extra(result, outcome)


def _note_extra(result: StageResult, outcome) -> str | None:
    """Put the extra call's outcome (count or "failed: ...", plus its own counts: extra_retry,
    extra_unparsed) into the counts; the failure, or None."""
    if outcome is None:
        return None
    said, more = outcome
    result.counts["extra_ports"] = said
    result.counts |= more
    return said if isinstance(said, str) else None


def _one_retry(tool: str, attempt, timeout: float) -> tuple[str | None, dict]:
    """Run `attempt(n, timeout)` (one guarded call, its exit code), once more if it exits non-zero
    (Z3), given only what the first try left of `timeout`; with under RETRY_FLOOR left, no retry. A
    timeout is final, never retried. So the two tries together never run past one `timeout`.
    (None on success or "failed: <why>", counts: extra_retry = the first try's failure)."""
    started = _clock()
    try:
        rc = attempt(0, timeout)
    except subprocess.TimeoutExpired:
        return f"failed: {timeout_reason(timeout)}", {}
    if rc == 0:
        return None, {}
    first = f"{tool} exited {rc}"
    left = timeout - (_clock() - started)
    if left < RETRY_FLOOR:
        return f"failed: {first}; no retry, {max(0, int(left))} s of the ceiling left", {}
    try:
        rc = attempt(1, left)
    except subprocess.TimeoutExpired:
        return f"failed: {timeout_reason(timeout)} (first try and retry)", {"extra_retry": first}
    if rc == 0:
        return None, {"extra_retry": first}
    return f"failed: {tool} exited {rc}", {"extra_retry": first}


def _naabu_then_nmap(ctx: StageContext, ips: list[str], top: str, privileged: bool,
                     extra: list[int]) -> tuple[StageResult, str | None]:
    try:
        rc = ctx.guard.call("naabu", ["-host", ",".join(ips), "-top-ports", top,
                                      "-s", "s" if privileged else "c",
                                      "-json", "-silent", "-nc", "-o", "naabu.json"],
                            "naabu.log", timeout=NAABU_TIMEOUT)
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NAABU_TIMEOUT)), None
    if rc != 0:
        return StageResult("failed", reason=f"naabu exited {rc}"), None
    wanted = set(ips)
    # only the addresses naabu was given: anything else in its file is not ours to hand on
    found = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / "naabu.json").items() if ip in wanted}
    unparsed = jsonl(ctx.run_dir / "naabu.json")[1]
    # merged before the confirmation, so nmap confirms an AI or signature port naabu found no other
    # way (AI1, Z3); `full` lists every port already and extra_ports gives it none
    outcome = _naabu_extra(ctx, ips, extra, privileged, found, wanted) if extra else None
    failed_groups: list[dict] = []
    if found:
        failed, confirmed, failed_groups = _confirm(ctx, found)
        if failed is not None:
            return failed, None
    else:
        confirmed = {}
    # a failed group's hosts keep naabu's open ports, marked unconfirmed (PORTS-FAIL-1)
    for g in failed_groups:
        for ip in g["hosts"]:
            confirmed[ip] = [_unconfirmed(p) for p in found[ip]]
    # every live host stays listed, an empty list when nothing is open, as M1's -Pn scan did
    result = _write({ip: confirmed.get(ip, []) for ip in ips}, ctx.run_dir)
    result.counts |= {"scanner": "naabu+nmap", "unparsed": unparsed}
    if failed_groups:
        names = "; ".join(f"group {g['group']} ({len(g['hosts'])} hosts: {g['reason']})"
                          for g in failed_groups)
        result = StageResult("partial", result.counts,
                             f"nmap confirmation failed for {len(failed_groups)} port group(s): "
                             f"{names}; naabu's open ports kept, unconfirmed, and given no version, web, "
                             "TLS, SMB or SSH check")
        result.counts["failed_groups"] = failed_groups
    return result, _note_extra(result, outcome)


def _unconfirmed(port: int) -> dict:
    """A port naabu found and no nmap call confirmed, in the shape a confirmed one has (every
    reader of ports.json takes the optional keys with .get) plus the mark `unconfirmed`."""
    return {"port": port, "proto": "tcp", "service": "", "product": "", "version": "",
            "cpes": [], "scripts": {}, "cert_sha1": None, "unconfirmed": True}


def _confirm_argv(ports: list[int], hosts: list[str], out: str) -> list[str]:
    """The nmap call that confirms known-open `ports` on `hosts` (the one place the confirmation's
    nmap flags are spelled, so a backend without nmap replaces this and _confirm_calls only).
    -sT whatever the caps allow: the grammar has no -sS at all (dropped 14 Nov as unused), and a
    connect scan of known-open ports costs nothing extra."""
    return ["-sT", "-Pn", "-n", "-p", ",".join(map(str, ports)), "--max-retries", "1",
            "--stats-every", "30s", *sorted(hosts, key=ip_key), "-oX", out]


def _confirm_calls(ctx: StageContext, found: dict[str, list[int]]) -> list[tuple[list[str], str, str, list[str]]]:
    """(argv, log name, xml name, hosts) per confirmation call. With one nmap slot (`today`) it is main's
    single call over the union of the open ports and every host that has one; with more, one call
    per group of hosts sharing the same port list, so no host is probed on a port naabu did not
    find open on it (ports/<n>.xml, groups in port-list order)."""
    if slots_of(ctx.intensity, "nmap") <= 1:
        union = sorted({p for ps in found.values() for p in ps})
        return [(_confirm_argv(union, list(found), "ports.xml"), "ports.log", "ports.xml", list(found))]
    (ctx.run_dir / "ports").mkdir(exist_ok=True)
    groups: dict[tuple[int, ...], list[str]] = {}
    for ip, ps in found.items():
        groups.setdefault(tuple(sorted(ps)), []).append(ip)
    return [(_confirm_argv(list(key), groups[key], f"ports/{n}.xml"), f"ports/{n}.log",
             f"ports/{n}.xml", sorted(groups[key], key=ip_key)) for n, key in enumerate(sorted(groups))]


def _confirm(ctx: StageContext, found: dict[str, list[int]]):
    """Run the confirmation calls (concurrently, as many as the nmap slots; the guard's budget
    keeps one call per address at a time); (a failed StageResult or None, ip -> confirmed ports,
    the failed groups). One call (`today`): its failure fails the stage, as on main. Grouped
    (scale): a group that times out, exits non-zero, is refused or cannot start (OSError) is
    recorded and the others' results stand (PORTS-FAIL-1); a stop still propagates."""
    calls = _confirm_calls(ctx, found)
    grouped = slots_of(ctx.intensity, "nmap") > 1
    failed_groups: list[dict] = []
    pool = ThreadPoolExecutor(max_workers=max(1, min(slots_of(ctx.intensity, "nmap"), len(calls))))
    try:
        futures = [pool.submit(ctx.guard.call, "nmap", argv, log, timeout=NMAP_TIMEOUT)
                   for argv, log, _, _ in calls]
        for n, future in enumerate(futures):
            try:
                rc = future.result()
                reason = None if rc == 0 else f"nmap exited {rc}"
            except subprocess.TimeoutExpired:
                reason = timeout_reason(NMAP_TIMEOUT)
            except Stopped:
                raise
            except (Refused, OSError) as exc:     # a refusal or a tool that cannot start is that
                if not grouped:                   # group's failure; a bug still surfaces (F-b)
                    raise
                reason = f"{type(exc).__name__}: {exc}"
            if reason is None:
                continue
            if not grouped:
                return StageResult("failed", reason=reason), {}, []
            failed_groups.append({"group": n, "hosts": calls[n][3], "reason": reason})
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    confirmed: dict[str, list[dict]] = {}
    failed = {g["group"] for g in failed_groups}
    for n, (_, _, xml, _) in enumerate(calls):
        if n in failed:                      # half-written XML of a failed group is not a result
            (ctx.run_dir / xml).unlink(missing_ok=True)
            continue
        confirmed |= {ip: h["ports"] for ip, h in parse_nmap(ctx.run_dir / xml).items()}
    return None, confirmed, failed_groups


def _naabu_extra(ctx: StageContext, ips: list[str], extra: list[int], privileged: bool,
                 found: dict[str, list[int]], wanted: set[str]):
    """The extra_ports call (retried once on a non-zero exit), merged into `found` in place; (what
    run.counts should say about it, the first try's failure when it was retried)."""
    def attempt(n: int, timeout: float) -> int:
        if n:                                        # a retry starts from no file, not the failed one's
            (ctx.run_dir / EXTRA_JSON).unlink(missing_ok=True)
        return ctx.guard.call("naabu", ["-host", ",".join(ips), "-p", ",".join(map(str, extra)),
                                        "-s", "s" if privileged else "c",
                                        "-json", "-silent", "-nc", "-o", EXTRA_JSON], EXTRA_LOG,
                              timeout=timeout)
    failed, counts = _one_retry("naabu", attempt, NAABU_TIMEOUT)
    if failed is not None:                           # the top-N result stands; the caller fails closed
        return failed, counts
    unparsed = jsonl(ctx.run_dir / EXTRA_JSON)[1]
    if unparsed:                    # a torn line may have held a signature port: not listed, then
        return f"failed: {unparsed} unparsed line(s)", counts | {"extra_unparsed": unparsed}
    more = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / EXTRA_JSON).items() if ip in wanted}
    for ip, ps in more.items():
        found[ip] = sorted(set(found.get(ip, ())) | set(ps))
    return sum(len(ps) for ps in more.values()), counts    # open ports, on this run's addresses only


def _nmap_extra(ctx: StageContext, ips: list[str], extra: list[int]):
    """The same call for the no-naabu path (retried once on a non-zero exit), into ports-extra.xml;
    derive merges the two XMLs. (count or "failed: ...", the first try's failure when retried)."""
    def set_aside() -> None:
        # whatever a failed call wrote is set aside, never merged by derive
        if (ctx.run_dir / EXTRA_XML).exists():
            (ctx.run_dir / EXTRA_XML).replace(ctx.run_dir / EXTRA_XML_FAILED)

    def attempt(_n: int, timeout: float) -> int:
        try:
            rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, extra)),
                                         "--max-retries", "1", "--stats-every", "30s",
                                         *ips, "-oX", EXTRA_XML], EXTRA_XML_LOG,
                                timeout=timeout, exclusive=True)  # alone, after the top-ports call
        except subprocess.TimeoutExpired:
            set_aside()
            raise
        if rc != 0:
            set_aside()
        return rc
    failed, counts = _one_retry("nmap", attempt, NMAP_TIMEOUT)
    if failed is not None:                            # the top-1000 result stands; the caller fails closed
        return failed, counts
    if not (ctx.run_dir / EXTRA_XML).exists():        # nmap wrote nothing: it found nothing
        return 0, counts
    try:
        parsed = parse_nmap(ctx.run_dir / EXTRA_XML)
    except ParseError:              # a 0 exit and no readable XML: never merged, the call failed
        set_aside()
        return "failed: unreadable XML", counts
    return sum(len(h["ports"]) for h in parsed.values()), counts


def derive(run_dir: Path) -> StageResult:
    """ports.json from ports.xml (and the per-group ports/<n>.xml), and from ports-extra.xml too when the profile named extra ports
    (AI1): per address the two listings are merged, de-duplicated by port number, lowest first.

    Reads XML only. ports.json now also holds unconfirmed ports that no XML has (PORTS-FAIL-1: a failed
    confirmation group keeps naabu's ports, marked unconfirmed), so a future re-derive (for example in
    scan rebuild) must also read naabu.json and the counts' failed_groups, or those ports are lost."""
    parsed = parse_nmap(run_dir / "ports.xml") if (run_dir / "ports.xml").exists() else {}
    for part in sorted((run_dir / "ports").glob("*.xml"), key=lambda f: int(f.stem)):
        parsed |= parse_nmap(part)             # one call per port-list group: disjoint addresses
    extra = parse_nmap(run_dir / EXTRA_XML) if (run_dir / EXTRA_XML).exists() else {}
    for ip, host in extra.items():
        first = parsed.get(ip)
        if first is None:                       # only the extra call answered for this address
            parsed[ip] = host
            continue
        known = {p["port"] for p in first["ports"]}    # the first call's entry for that port wins
        first["ports"] = sorted([*first["ports"],
                                 *(p for p in host["ports"] if p["port"] not in known)],
                                key=lambda p: p["port"])
    return _write({ip: h["ports"] for ip, h in parsed.items()}, run_dir)


def _write(ports: dict[str, list[dict]], run_dir: Path) -> StageResult:
    (run_dir / "ports.json").write_text(json.dumps(ports, indent=1))
    return StageResult("done", counts={"hosts": len(ports),
                                       "with_open": sum(1 for p in ports.values() if p),
                                       "open_ports": sum(len(p) for p in ports.values())})
