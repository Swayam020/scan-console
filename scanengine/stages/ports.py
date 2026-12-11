"""ports: open TCP ports on live hosts.

With naabu (M5): naabu finds the open ports (SYN when it has raw-socket caps, else connect), then
one nmap connect scan confirms only those ports on only those hosts, so ports.xml/ports.json and
everything downstream keep their M1 shape. nmap alone walked 1000 ports x every host with one
retry each and stalled over Wi-Fi on 12 Nov; naabu's forced rate keeps that bounded.
Without naabu (missing, or rejected by the identity check): the M1 nmap scan, unchanged.

extra_ports (AI1): an AI tool's default port is nowhere near nmap's top 1000 (Ollama 11434,
Gradio/Langflow 7860, ComfyUI 8188, MCP Inspector 6274, Qdrant 6333), so a profile can name ports
to look for on top of the top-N list: one more guarded call for exactly those ports, into its own
files (naabu-extra.json / ports-extra.xml) and the same merge. A site's `ports: extra:`
(run.json `ports_extra`) joins that same call: it scans the union of the two lists, so a site and a
profile can never write the same files twice. A profile with `common_ports: true` (FIX 1, `standard`)
adds scanengine.common_ports' 42 documented service defaults that the top 1000 misses (SIEM agents,
data clusters, containers, consoles and remote-access/sync services, AI servers) to that same call, after its own and the site's
ports; they never join the site-fragile call below. Under `today` the one-call confirmation (below) sends each
non-site-fragile host the union of every such host's open ports, common ones included: port listing
only, at most the list's ports more (FIX 1 review MINOR-3, accepted). A port only the extra call lists
never takes an auto-fragile mark away, except a port network-bgp's ports_none names (NEXT 339, decisions-log): classify judges each device without them too (MUST-1). Since DQ1 (below) it covers the live addresses the
site does not list fragile, and the site-fragile ones get a call of their own with the same two
lists and no signature-only port. An extra call that fails keeps everything the top-N call found
— the counts say `extra_ports: failed: <tool> exited N` — but since Z3 it is no longer harmless
(below).

Signature ports (Z0 Z3, RZ-4): the auto-fragile signatures' TCP ports (autofragile.extra_ports, 35
today) join that one extra call for every profile, `full` without naabu included (nmap caps it at
the top 1000); `full` with naabu lists 1-65535 and makes no extra call. So the extra call is no
longer optional, and its failure fails closed: a non-zero exit is retried once (same argv, same
log, appended), with only what is left of the tool's ceiling, and not at all when under
RETRY_FLOOR is left; a timeout is never retried. So the extra call never takes more than one
ceiling, retry included. A 0 exit whose output cannot be read (a torn naabu line, an nmap XML that
does not parse) is a failure too, not retried. If it still fails, or the ruleset cannot give the
list (rules.yml unreadable, a broken built-in or site signature: autofragile raises), every
address with none of 22, 445 or 3389 confirmed is recorded in the counts as
`auto_fragile_fallback: [{ip, reason: "signature ports not listed"}]` (address order; the console
prints `auto_fragile_fallback_count`) and the stage is partial. This stage cannot widen the scope:
the hand-off after `ports` reads that field. A guard refusal or a tool that cannot start (Refused,
OSError) still fails the stage, unretried (RZ-12): no deep stage runs after a failed `ports`.

Site-fragile hosts (DQ1, PEN-RECS-24N-2): a live address inside any network of the site's own
`scope.fragile` (ctx.scope.fragile, read directly: never is_fragile, whose auto-fragile set the Z5
hand-off fills only after this stage, so a change to when it fills cannot widen this) gets no
signature-only port. The signature ports are there so classification can spot UNKNOWN fragile
devices; a host the site already lists needs none, so poking its OT ports (502, 102, 44818, ...) is
exposure with no use. So the extra call above runs on the other live addresses only (none left: no
call), and a second guarded extra call runs on the site-fragile ones with only the profile's and
the site's extra ports, in that order (autofragile.own_extra_ports; a signature port one of those
two lists names stays in). It runs only when both its hosts and that list are non-empty (`quick`
names no port, so with no site extras the site-fragile hosts get no extra call at all), has its own
files (naabu-extra-fragile.json / .log, ports-extra-fragile.xml / .log / .failed.xml) and merges
the same way (into naabu's open ports before the confirmation; through derive without naabu). It
is retried like the first (_one_retry), but its failure is NOT the fallback: those hosts are
fragile already, so all that is lost is the AI/site port listing on them. The counts say
`extra_ports_fragile: failed: ...` and the stage is partial. Under one nmap slot (`today`) the
site-fragile hosts are confirmed in their own call (ports-fragile.xml), so the one-call union of
the others' open ports never reaches them. With no site-fragile live host every argv, file and
count is the same as before. `full` with naabu is unchanged: no extra call at all (naabu lists
1-65535 on every host by design) and main's one confirmation, since every port was listed on
every host already and the split would buy nothing. A broken ruleset leaves only the profile's and the site's ports,
the list a site-fragile host may get anyway: one call over every live address, as before. Time:
the estimate keeps its upper bound (every live host times the whole extra list); the split only
removes probes (site-fragile hosts x the signature-only ports), and the second call, when it runs,
adds one tool start (plus, under `today`, one more nmap start for the confirmation). Its own
ceiling (NAABU_TIMEOUT / NMAP_TIMEOUT, retry included) bounds it, like the first call's.

Kubernetes NodePorts (NEXT 347): a Service exposed as NodePort answers on every node in 30000-32767
(autofragile.NODEPORT_RANGE), far outside any top-N list. So, on the naabu path only, after the first
and the site-fragile extra calls are merged into naabu's open ports and before the confirmation, one
more guarded naabu call lists that range ("-p 30000-32767", one token) on the live addresses whose
listing so far shows 6443 (API server) or 10250 (kubelet) (autofragile.K8S_TRIGGER), the fragile
ones never (the site's list tested directly, never through the other lists, and scope.is_fragile).
No call at all with a broken ruleset (a k8s host seen: `nodeport_ports: not checked: rules
unreadable`), for `full` with naabu (no extra list: naabu listed 1-65535 already), or with no such host. The quiet
set is read again right before it, into its own `unreadable` list (an unreadable set: no call, and
`nodeport_ports: not checked: quiet set unreadable`, never the signature fallback). Before the call
the stage revises its estimate to the stage-start one plus hosts x 2,768 / naabu_rate (the guard's
live values), at most NAABU_TIMEOUT. Its files are naabu-extra-nodeports.json / .log; it is retried
like the others (_one_retry), only ports inside the range and only the hosts it was given are merged
(the rest dropped, counted `nodeport_stray`), and its failure is counted (`nodeport_ports: failed:
...`, a race "NodePorts not listed", or `not checked: every host went quiet`) and nothing more: it
lists no signature port, so no fallback, and the stage stays done. `nodeport_hosts` is the hosts the
call really covered. A guard refusal other than the quiet race (Refused, OSError) propagates and
fails the stage, as on the other extra calls.
Under one nmap slot (`today`) the hosts it covered are confirmed in their own call (ports-k8s.xml /
.log), so a NodePort never reaches another host through the one-call union; a failing call of a split
confirmation names its log in the stage reason. The nmap-only path makes
no NodePort call (derive's merge of a third extra XML would not be host-disjoint); a k8s host seen
there is counted `nodeport_ports: not checked: needs naabu`. Classification strips the whole range
wherever the call can run (autofragile.classify_strip_ports). With no host showing 6443 or 10250
every argv, file and count is as before.
"""
import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import NamedTuple
from math import ceil
from xml.etree.ElementTree import ParseError

from scanengine import autofragile
from scanengine.grammar import Refused
from scanengine.guard import QuietRefused, Stopped
from scanengine.intensity import Intensity, naabu_rate, slots_of
from scanengine.parsers import jsonl, nmap_problem, parse_naabu, parse_nmap
from scanengine.scope import Scope, ip_key, parse_ipv4
from scanengine.stages import (NO_TIME, QUIET_REFUSED, RECALL_FLOOR, StageContext, StageResult,
                               confirmed_only, no_time_rows, note_not_checked, recall_items,
                               recall_left, recall_timeout, second_refusal_rows, timeout_reason,
                               usable, without_quiet, without_quiet_read)

NMAP_TOP_MAX = 1000          # the nmap grammar's --top-ports ceiling
CAPPED = f"full range needs naabu; nmap scanned the top {NMAP_TOP_MAX}"
EXTRA_JSON, EXTRA_XML = "naabu-extra.json", "ports-extra.xml"    # the extra_ports call's own files
FILTERED_JSON = "filtered.json"          # NEXT 512: ports nmap saw filtered, never probed; the diff reads it
EXTRA_LOG, EXTRA_XML_LOG = "naabu-extra.log", "ports-extra.log"
EXTRA_XML_FAILED = "ports-extra.failed.xml"     # a failed extra call's output, kept as raw, never merged
FALLBACK_REASON = "signature ports not listed"


class _Extra(NamedTuple):
    """One extra call's files (naabu path: json, log; nmap path: xml, xml_log, xml_failed) and the
    count keys it reports under (its outcome, the first try's failure, naabu's torn lines)."""
    json: str
    log: str
    xml: str
    xml_log: str
    xml_failed: str
    count: str
    retry: str
    unparsed: str
    lost: str = FALLBACK_REASON      # what a quiet race's no-call failure says was not listed (_race_failure)
    stray: str = ""                  # 347 r1 F2: the key counting the rows the call did not ask for ("": not counted)


# the extra call on every live address the site does not list fragile (AI1 + site + signatures)
FIRST = _Extra(EXTRA_JSON, EXTRA_LOG, EXTRA_XML, EXTRA_XML_LOG, EXTRA_XML_FAILED,
               "extra_ports", "extra_retry", "extra_unparsed")
# DQ1: the call on the site-fragile ones, the profile's and the site's ports alone
FRAG = _Extra("naabu-extra-fragile.json", "naabu-extra-fragile.log", "ports-extra-fragile.xml",
              "ports-extra-fragile.log", "ports-extra-fragile.failed.xml",
              "extra_ports_fragile", "extra_fragile_retry", "extra_fragile_unparsed")
# DQ1, one nmap slot (`today`): the site-fragile hosts' own confirmation call
CONFIRM_FRAG_XML, CONFIRM_FRAG_LOG = "ports-fragile.xml", "ports-fragile.log"
# NEXT 347: the NodePort call (naabu path only, so no xml files) and, one nmap slot, its hosts' own confirmation
K8S = _Extra("naabu-extra-nodeports.json", "naabu-extra-nodeports.log", "", "", "",
             "nodeport_ports", "nodeport_retry", "nodeport_unparsed", "NodePorts not listed", "nodeport_stray")
CONFIRM_K8S_XML, CONFIRM_K8S_LOG = "ports-k8s.xml", "ports-k8s.log"
NODEPORT_NEEDS_NAABU = "not checked: needs naabu"
NODEPORT_UNREADABLE = "not checked: quiet set unreadable"
NODEPORT_RULES = "not checked: rules unreadable"            # r1 F5: a broken ruleset makes no call
NODEPORT_ALL_QUIET = "not checked: every host went quiet"   # r1 F1: the quiet race left no host to call
# how long each tool may take before the stage gives up on it (audit 8): naabu lists ports fast,
# nmap's connect scan of the found ones is the slower half, and neither may hang the run
NAABU_TIMEOUT = 30 * 60
NMAP_TIMEOUT = 45 * 60
# Z3: a host with one of these confirmed is a computer the deep stages may probe; any other live host
# becomes auto-fragile when the signature ports could not be listed
SPARING_PORTS = (22, 445, 3389)
# a retry gets what is left of the ceiling the first try was given; under this, none at all
RETRY_FLOOR = 60
# review r2 R2-b: the extra call's re-read could not read the set, so the signature ports were not listed
QUIET_UNREADABLE = "quiet set unreadable"
_clock = time.monotonic          # a test swaps in a fake clock


def run(ctx: StageContext) -> StageResult:
    hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    ips = [h["ip"] for h in hosts]
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        return StageResult("done", counts={"hosts": 0, "with_open": 0, "open_ports": 0})
    # NEXT 624b (§4.5): a quiet address is left out of the naabu `-host` list or the nmap-only top-ports call here.
    # Review r1 must-fix 4: this is not the only read — a mark that lands while naabu runs must not reach a later
    # call, so every extra call (`rest` / `frag`) and every confirm group re-reads the set before it is built.
    ips, quiet_rows = without_quiet(ctx.guard, ips)
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        counts = {"hosts": 0, "with_open": 0, "open_ports": 0}
        note_not_checked(counts, quiet_rows)
        return StageResult("done", counts=counts)
    top = str(ctx.profile.get("top_ports", 100))
    naabu = usable(ctx, "naabu")
    # the one extra call's list (AI1, the site's, the signature ports), or why the signatures
    # could not be read: the same helper the estimate bills from (Z4)
    extra, broken = autofragile.extra_ports_or_why(ctx.profile, ctx.ports_extra, ctx.config_dir,
                                                   ctx.site_rules, naabu is not None)
    # DQ1: the site-fragile live addresses get the profile's and the site's ports alone. With a
    # broken ruleset `extra` already is exactly that list (extra_ports_or_why), so splitting would
    # only add a tool start for the same ports: one call over every address stays, as before [J].
    own = autofragile.own_extra_ports(ctx.profile, ctx.ports_extra, naabu is not None)
    frag = [] if broken is not None else [ip for ip in ips if _site_fragile(ctx.scope, ip)]
    # NEXT 347: the NodePort call never runs on a broken ruleset (frag is empty then, so the site-fragile hosts sit
    # in the other lists; classification fails closed anyway) nor without naabu; a k8s host seen then is counted
    # with that reason (the broken ruleset first)
    no_nodeports = NODEPORT_RULES if broken is not None else None
    if naabu is not None:
        result, extra_failed = _naabu_then_nmap(ctx, ips, top, naabu.privileged, extra, frag, own,
                                                quiet_rows, no_nodeports=no_nodeports)
    else:
        result, extra_failed = _nmap_only(ctx, ips, top, extra, frag, own, quiet_rows,
                                          no_nodeports=no_nodeports or NODEPORT_NEEDS_NAABU)
    if result.state == "failed":
        note_not_checked(result.counts, quiet_rows)
        return result
    if broken is not None:
        result.counts["signature_ports"] = f"failed: {broken}"
    note_not_checked(result.counts, quiet_rows)
    why = broken if broken is not None else extra_failed
    return result if why is None else _fail_closed(ctx.run_dir, ips, result, why)


def _site_fragile(scope: Scope, ip: str) -> bool:
    """Whether `ip` is inside a network of the SITE's fragile list (scope.fragile), never the
    auto-fragile set (DQ1). An address that is not a dotted quad counts as fragile; that branch is
    unreachable, since the grammar (target_ip / target_ip_list, Scope.allows) refuses such a host
    in the top-N call, which runs first and fails the stage."""
    addr = parse_ipv4(ip)
    return addr is None or any(addr in net for net in scope.fragile)


def _split(ips: list[str], frag: list[str]) -> list[str]:
    """The live addresses that are not site-fragile, in their order."""
    fragile = set(frag)
    return [ip for ip in ips if ip not in fragile]


def _note_fragile(result: StageResult, outcome, hosts: int) -> StageResult:
    """The site-fragile call's outcome into the counts (extra_ports_fragile, ...). A failure makes
    the stage partial with a reason, never the fallback: those hosts are fragile already (DQ1)."""
    failed = _note_extra(result, outcome, FRAG)
    if failed is None:
        return result
    reason = (f"the profile's and the site's extra ports were not listed on {hosts} site-fragile "
              f"host(s) ({failed}); they stay fragile, so no fallback")
    if result.state == "partial" and result.reason:
        reason = f"{result.reason}; {reason}"
    return StageResult("partial", result.counts, reason)


def _fail_closed(run_dir: Path, ips: list[str], result: StageResult, why: str) -> StageResult:
    """The signature ports were not listed (Z3): every address with none of SPARING_PORTS
    confirmed (an unconfirmed port does not count; a host ports.json leaves out has none) is recorded
    for the hand-off as auto-fragile, and the stage is partial."""
    table = confirmed_only(json.loads((run_dir / "ports.json").read_text()))
    hosts = [ip for ip in sorted(set(ips), key=ip_key)
             if not any(p["port"] in SPARING_PORTS for p in table.get(ip) or [])]
    counts = result.counts | {"auto_fragile_fallback": [{"ip": ip, "reason": FALLBACK_REASON}
                                                        for ip in hosts],
                              "auto_fragile_fallback_count": len(hosts)}
    reason = (f"{FALLBACK_REASON} ({why}): {len(hosts)} address(es) with none of "
              f"{', '.join(map(str, SPARING_PORTS))} confirmed are treated as fragile")
    if result.state == "partial" and result.reason:
        reason = f"{result.reason}; {reason}"
    return StageResult("partial", counts, reason)


def _drop_quiet(ctx: StageContext, ips: list[str], quiet_rows: list | None,
                unreadable: list | None = None) -> list[str]:
    """Review r1 must-fix 4: re-read the quiet set for one call's list; the left-out rows go to the stage.
    An unreadable set leaves the list empty, so the caller makes no call (fail closed). Review r2 R2-b: when
    `unreadable` is given, a set that cannot be read marks it, so the caller falls back as a failed signature
    call would (the call that would have listed the signature ports was not made)."""
    kept, rows, readable = without_quiet_read(ctx.guard, ips)
    if not readable and unreadable is not None:
        unreadable.append(True)
    if quiet_rows is not None:
        quiet_rows += rows
    return kept


def _recall_after(ctx: StageContext, tool: str, items: list[str], args_of, log: str, started: float,
                  timeout: float, rows_sink, **call_kw):
    """624d1's QuietRefused race (§4.3), after a list call's FIRST refusal: re-read the quiet set, drop
    those items (rows to `rows_sink`) and call ONCE more; a second QuietRefused sends its items (quiet /
    quiet_refused) and makes no third call. Under RECALL_FLOOR seconds left of the original's deadline the
    re-call is not started (items why no_time). Returns (rc, items, made): `made` False means no call was
    made at all. A TimeoutExpired propagates to the caller, as `guard.call` raises it."""
    kept, rows = recall_items(ctx.guard, items)
    rows_sink(rows)
    if not kept:                              # the race left nothing to call (n4)
        return None, [], False
    left = recall_left(started, timeout)
    if left < RECALL_FLOOR:
        rows_sink(no_time_rows(kept))
        return None, [], False
    try:
        rc = ctx.guard.call(tool, args_of(kept), log, timeout=recall_timeout(timeout, left),
                            **call_kw)
        return rc, kept, True
    except QuietRefused:
        rows_sink(second_refusal_rows(ctx.guard, kept))
        return None, [], False


def _race_failure(why: str, lost: str = FALLBACK_REASON) -> str:
    """Review MUST-1 (624d1): the signature ports were not listed because the race left no re-call to
    make (why no_time or quiet_refused). The caller's `_fail_closed` / `_note_fragile` runs on this
    string exactly as it would on main's failed call: a no-call that is not "every item went quiet"
    must never read as a clean pass. NEXT 347: the NodePort call names what IT did not list (`lost`), never the
    signature ports, and its caller only counts it."""
    return f"failed: {lost} (quiet race: {why})"


def _extra_after(ctx: StageContext, tool: str, ips: list[str], make_attempt, started: float,
                 timeout: float, retry_key: str, rows_sink, refused_try: int = 0,
                 first_failure: str | None = None, lost: str = FALLBACK_REASON):
    """624d1's QuietRefused race, after an extra call's FIRST refusal: drop the quiet items and call
    ONCE more through the extra call's own retry (`_one_retry`), never a third. Returns (failed,
    counts, ips_used): `failed` as `_one_retry` says; `ips_used` is what the returned call covered.

    Review MUST-1: ONLY an empty `kept` (every item went quiet, each with its row) returns None, so the
    stage goes on. Under RECALL_FLOOR left or a second QuietRefused return a failure naming the
    signature ports (`_race_failure`), so the caller falls back exactly as on main.
    Review MUST-2: a refusal on the retry (`refused_try` 1) gets its one call and NO further retry
    (main's two tries), and `first_failure` keeps the first try's failure in the counts; a refusal on
    the first try (`refused_try` 0) may keep the Z3 retry."""
    kept, rows = recall_items(ctx.guard, ips)
    rows_sink(rows)
    if not kept:                              # every item quiet, with its row: the only None
        return None, {}, []
    left = recall_left(started, timeout)
    if left < RECALL_FLOOR:
        rows_sink(no_time_rows(kept))
        return _race_failure(NO_TIME, lost), {}, []
    try:
        failed, counts = _one_retry(tool, make_attempt(kept), recall_timeout(timeout, left),
                                    retry_key, retries=0 if refused_try else 1,
                                    seed=first_failure if refused_try else None)
        return failed, counts, kept
    except QuietRefused:
        rows_sink(second_refusal_rows(ctx.guard, kept))
        return _race_failure(QUIET_REFUSED, lost), {}, []


def _rows_sink(quiet_rows: list | None):
    """The stage's not-checked list when it gave one; rows drop when it did not."""
    return (lambda rows: None) if quiet_rows is None else quiet_rows.extend


def _nmap_top_args(capped: bool, top: str, hosts: list[str]) -> list[str]:
    return ["-sT", "-Pn", "-n", "--top-ports",
            str(NMAP_TOP_MAX) if capped else top, "--max-retries", "1",
            "--stats-every", "30s", *hosts, "-oX", "ports.xml"]


def _naabu_args(top: str, privileged: bool, hosts: list[str]) -> list[str]:
    return ["-host", ",".join(hosts), "-top-ports", top,
            "-s", "s" if privileged else "c",
            "-json", "-silent", "-nc", "-o", "naabu.json"]


def _nmap_only(ctx: StageContext, ips: list[str], top: str, extra: list[int], frag: list[str],
               own: list[int], quiet_rows: list | None = None,
               no_nodeports: str | None = None) -> tuple[StageResult, str | None]:
    # "full" is naabu's word; the grammar's -p would take 1-65535, but an unprivileged nmap
    # connect scan of every port on a /24 is the 12 Nov stall many times over, so it is capped
    capped = top == "full"

    sink = _rows_sink(quiet_rows)
    args_of = partial(_nmap_top_args, capped, top)

    started = time.monotonic()
    try:
        rc = ctx.guard.call("nmap", args_of(ips), "ports.log", timeout=NMAP_TIMEOUT,
                            exclusive=True)                            # runs alone
        scanned, made = ips, True
    except QuietRefused:                        # the race: drop the quiet hosts, ONE re-call
        try:
            rc, scanned, made = _recall_after(ctx, "nmap", ips, args_of, "ports.log", started,
                                              NMAP_TIMEOUT, sink, exclusive=True)
        except subprocess.TimeoutExpired:      # the re-call's own share of the budget ran out
            return StageResult("failed", reason=timeout_reason(NMAP_TIMEOUT)), None
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NMAP_TIMEOUT)), None
    if not made:                     # 624d1: the race left no host to list; the stage goes on
        # Review NIT-9: write no address at all, as main's quiet filter does (:137-144), never one as
        # an empty list ("listed, nothing open"): nothing was listed for them.
        result = _write({}, ctx.run_dir)
        result.counts["scanner"] = "nmap"
        if capped:
            result.counts["capped"] = CAPPED
        return result, None
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}"), None
    # the extra list (AI1 + the signature ports, Z3): a second call for those ports alone, its own
    # XML merged in by derive. `full` here is capped at the top 1000, so it gets the call too.
    # DQ1: on the addresses the site does not list fragile; the site-fragile ones get their own
    # call with the profile's and the site's ports alone (none: no call)
    rest_ips = _split(scanned, frag)
    unreadable: list = []
    rest = _drop_quiet(ctx, rest_ips, quiet_rows, unreadable)
    outcome = _nmap_extra(ctx, rest, extra, FIRST, quiet_rows) if extra and rest else None
    frag = _drop_quiet(ctx, frag, quiet_rows)          # must-fix 4: each extra call re-reads
    frag_outcome = _nmap_extra(ctx, frag, own, FRAG, quiet_rows) if own and frag else None
    result = derive(ctx.run_dir)
    result.counts["scanner"] = "nmap"
    if capped:
        result.counts["capped"] = CAPPED
    failed = _note_extra(result, outcome)
    # R2-b: the call that would have listed the signature ports was not made: fall back as its failure would
    why = failed or (QUIET_UNREADABLE if extra and rest_ips and unreadable else None)
    if no_nodeports is not None:
        _note_no_nodeports(ctx, result, scanned, no_nodeports)
    return _note_fragile(result, frag_outcome, len(frag)), why


def _k8s_trigger(ctx: StageContext, ip: str, ports) -> bool:
    """NEXT 347: whether `ip` is a NodePort candidate: not fragile (the site's list tested directly, never through the
    other lists, review MF-1; and scope.is_fragile, so an auto-fragile mark a resumed stage holds counts too, r1 nit 5)
    and listed with 6443 or 10250 (autofragile.K8S_TRIGGER)."""
    if _site_fragile(ctx.scope, ip) or ctx.scope.is_fragile(ip):
        return False
    return bool(set(autofragile.K8S_TRIGGER) & set(ports))


def _note_no_nodeports(ctx: StageContext, result: StageResult, ips: list[str], why: str) -> None:
    """NEXT 347 (MF-2, r1 F5): no NodePort call can run (the nmap-only path, a broken ruleset); a candidate host in
    ports.json is a coverage gap the counts name (`nodeport_ports: not checked: ...`)."""
    table = json.loads((ctx.run_dir / "ports.json").read_text())
    if any(_k8s_trigger(ctx, ip, [p.get("port") for p in table.get(ip) or []]) for ip in ips):
        result.counts[K8S.count] = why


def _nodeport_call(ctx: StageContext, listed: list[str], found: dict[str, list[int]], privileged: bool,
                   extra: bool, no_nodeports: str | None, quiet_rows: list | None):
    """NEXT 347: the NodePort call on the hosts `found` shows a k8s port on (after the first and the site-fragile extra
    calls merged), or none: no extra list (`full` with naabu: every port listed already, nothing to say), a reason no
    call can run (`no_nodeports`: a broken ruleset, counted when a candidate exists), no candidate, or the quiet re-read
    (its own `unreadable` list, never the first call's) left none. (the candidates, for the confirmation split; the
    hosts the call really covered (r1 F1); its outcome for _note_nodeports, or None when there is nothing to say)."""
    if not extra:
        return [], [], None
    k8s = [ip for ip in listed if _k8s_trigger(ctx, ip, found.get(ip, ()))]
    if not k8s:
        return [], [], None
    if no_nodeports is not None:                    # r1 F5: seen, not checked, and why
        return [], [], (no_nodeports, {})
    unreadable: list = []
    k8s = _drop_quiet(ctx, k8s, quiet_rows, unreadable)
    if unreadable:                                  # fail closed: no call, and the counts say why
        return [], [], (NODEPORT_UNREADABLE, {})
    if not k8s:                                     # every candidate went quiet, each with its row
        return [], [], None
    _nodeport_estimate(ctx, len(k8s))
    called: list[str] = []
    outcome = _naabu_extra(ctx, k8s, autofragile.nodeport_ports(), privileged, found, K8S, quiet_rows, called)
    if outcome is None:                             # r1 F1: the race left no host; never claim a check
        outcome = (NODEPORT_ALL_QUIET, {})
    return k8s, called, outcome


def _nodeport_estimate(ctx: StageContext, hosts: int) -> None:
    """NEXT 347 item 8: before the call, the estimate becomes the stage-start one plus the call's bound at plan time,
    hosts x 2,768 ports / naabu_rate (as web.py revises at plan time), so an overrun still shows as over twice.
    r1: the rate is the guard's live one (the -rate it injects; a self-fix may have cut it), as the stage-start
    estimate reads it (pipeline.py); the bound never passes NAABU_TIMEOUT, the call's own ceiling. Live values that
    cannot be read: no revision, so the start estimate stands and an overrun shows (best effort, never a raise)."""
    try:
        live = (ctx.guard.current_intensity()
                if callable(getattr(ctx.guard, "current_intensity", None)) else ctx.intensity)
    except Exception:  # broad: an estimate never stops a scan stage; no revision is the loud side
        return
    if not isinstance(live, Intensity):
        return
    ports = len(autofragile.nodeport_ports())
    bound = min(ceil(hosts * ports / naabu_rate(live, hosts)), NAABU_TIMEOUT)
    ctx.revise_estimate(bound, add_to_start=True, label="nodeports")


def _note_nodeports(result: StageResult, outcome, hosts: list[str]) -> None:
    """NEXT 347: the NodePort call's outcome into the counts (nodeport_ports, its retry / unparsed / stray keys,
    nodeport_hosts: the hosts the call really covered, r1 F1). A failure is counted only: it lists no signature port,
    so it never feeds the fallback (review MF-10, counts only)."""
    _note_extra(result, outcome, K8S)
    if hosts:
        result.counts["nodeport_hosts"] = len(hosts)


def _note_extra(result: StageResult, outcome, spec: _Extra = FIRST) -> str | None:
    """Put an extra call's outcome (count or "failed: ...", plus its own counts: the retry and
    unparsed keys of `spec`) into the counts under spec.count; the failure, or None."""
    if outcome is None:
        return None
    said, more = outcome
    result.counts[spec.count] = said
    result.counts |= more
    return said if isinstance(said, str) else None


def _one_retry(tool: str, attempt, timeout: float, retry_key: str = FIRST.retry,
               retries: int = 1, seed: str | None = None) -> tuple[str | None, dict]:
    """Run `attempt(n, timeout)` (one guarded call, its exit code), once more if it exits non-zero
    (Z3), given only what the first try left of `timeout`; with under RETRY_FLOOR left, no retry. A
    timeout is final, never retried. So the two tries together never run past one `timeout`.
    (None on success or "failed: <why>", counts: retry_key = the first try's failure).

    624d1 MUST-2: a QuietRefused on a try is not caught here: it reaches the caller's own race clause,
    which reads `tried` (the `(n, rc)` each returned try appended) to know which try was refused and
    so keep the earlier failure. `retries` 0 makes a single call (the re-call after a refused retry);
    `seed` carries the first try's failure from before the race, so it stays in the counts and a
    successful re-call still names the retry."""
    started = _clock()
    try:
        rc = attempt(0, timeout)
    except subprocess.TimeoutExpired:
        return f"failed: {timeout_reason(timeout)}", ({retry_key: seed} if seed is not None else {})
    if rc == 0:
        return None, ({retry_key: seed} if seed is not None else {})
    first = f"{tool} exited {rc}" if seed is None else seed
    if retries < 1:                           # MUST-2: a refused retry gets one call, no retry
        return f"failed: {tool} exited {rc}", {retry_key: first}
    left = timeout - (_clock() - started)
    if left < RETRY_FLOOR:
        return f"failed: {first}; no retry, {max(0, int(left))} s of the ceiling left", {}
    try:
        rc = attempt(1, left)
    except subprocess.TimeoutExpired:
        return f"failed: {timeout_reason(timeout)} (first try and retry)", {retry_key: first}
    if rc == 0:
        return None, {retry_key: first}
    return f"failed: {tool} exited {rc}", {retry_key: first}


def _naabu_then_nmap(ctx: StageContext, ips: list[str], top: str, privileged: bool,
                     extra: list[int], frag: list[str], own: list[int],
                     quiet_rows: list | None = None,
                     no_nodeports: str | None = None) -> tuple[StageResult, str | None]:
    sink = _rows_sink(quiet_rows)
    args_of = partial(_naabu_args, top, privileged)

    started = time.monotonic()
    try:
        rc = ctx.guard.call("naabu", args_of(ips), "naabu.log", timeout=NAABU_TIMEOUT)
        listed, made = ips, True
    except QuietRefused:                        # the race: drop the quiet hosts, ONE re-call
        try:
            rc, listed, made = _recall_after(ctx, "naabu", ips, args_of, "naabu.log", started,
                                             NAABU_TIMEOUT, sink)
        except subprocess.TimeoutExpired:      # the re-call's own share of the budget ran out
            return StageResult("failed", reason=timeout_reason(NAABU_TIMEOUT)), None
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NAABU_TIMEOUT)), None
    if not made:                     # 624d1: the race left no host to list; the stage goes on
        # Review NIT-9: write no address at all, as main's quiet filter does (:137-144), never one as
        # an empty list ("listed, nothing open"): nothing was listed for them.
        result = _write({}, ctx.run_dir)
        result.counts["scanner"] = "naabu+nmap"
        return result, None
    if rc != 0:
        return StageResult("failed", reason=f"naabu exited {rc}"), None
    wanted = set(listed)
    # only the addresses naabu was given: anything else in its file is not ours to hand on
    found = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / "naabu.json").items() if ip in wanted}
    unparsed = jsonl(ctx.run_dir / "naabu.json")[1]
    # merged before the confirmation, so nmap confirms an AI or signature port naabu found no other
    # way (AI1, Z3); `full` lists every port already and extra_ports gives it none. DQ1: on the
    # addresses the site does not list fragile; the site-fragile ones get their own call with the
    # profile's and the site's ports alone (none: no call), merged the same way
    rest_ips = _split(listed, frag)
    unreadable: list = []
    rest = _drop_quiet(ctx, rest_ips, quiet_rows, unreadable)
    outcome = (_naabu_extra(ctx, rest, extra, privileged, found, FIRST, quiet_rows)
               if extra and rest else None)
    # no extra list (`full` with naabu): every port was listed on every host, so the today split
    # of the confirmation buys nothing and main's one call stays (review m2)
    split = frag if extra else []
    frag = _drop_quiet(ctx, frag, quiet_rows)          # must-fix 4: each extra call re-reads
    frag_outcome = (_naabu_extra(ctx, frag, own, privileged, found, FRAG, quiet_rows)
                    if own and frag else None)
    # NEXT 347: never with a broken ruleset (`no_nodeports`) or without an extra list (`full` with naabu)
    k8s, k8s_called, k8s_outcome = _nodeport_call(ctx, listed, found, privileged, bool(extra), no_nodeports,
                                                  quiet_rows)
    failed_groups: list[dict] = []
    quiet_hosts: list[str] = []
    if found:
        failed, confirmed, seen_filtered, failed_groups, quiet_hosts = _confirm(
            ctx, found, split, quiet_rows, k8s)
        if failed is not None:
            return failed, None
    else:
        confirmed, seen_filtered = {}, {}
    # a failed group's hosts keep naabu's open ports, marked unconfirmed (PORTS-FAIL-1); so does a host a
    # mark dropped from a confirmation group (review r1 must-fix 4: R29 then bars every deep probe, and
    # the hand-off still classifies on those ports)
    for g in failed_groups:
        for ip in g["hosts"]:
            confirmed[ip] = [_unconfirmed(p) for p in found[ip]]
    for ip in quiet_hosts:
        if found.get(ip):
            confirmed[ip] = [_unconfirmed(p) for p in found[ip]]
    # every live host stays listed, an empty list when nothing is open, as M1's -Pn scan did
    result = _write({ip: confirmed.get(ip, []) for ip in ips}, ctx.run_dir, seen_filtered)
    result.counts |= {"scanner": "naabu+nmap", "unparsed": unparsed}
    if failed_groups:
        names = "; ".join(f"group {g['group']} ({len(g['hosts'])} hosts: {g['reason']})"
                          for g in failed_groups)
        result = StageResult("partial", result.counts,
                             f"nmap confirmation failed for {len(failed_groups)} port group(s): "
                             f"{names}; naabu's open ports kept, unconfirmed, and given no version, web, "
                             "TLS, SMB or SSH check")
        result.counts["failed_groups"] = failed_groups
    failed = _note_extra(result, outcome)
    _note_nodeports(result, k8s_outcome, k8s_called)   # counted only, never `why` (347)
    # R2-b: the call that would have listed the signature ports was not made: fall back as its failure would
    why = failed or (QUIET_UNREADABLE if extra and rest_ips and unreadable else None)
    return _note_fragile(result, frag_outcome, len(frag)), why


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


def _confirm_port_list(ask: list[str], ports: list[int], found: dict[str, list[int]],
                       grouped: bool) -> list[int]:
    """One confirmation call's port list: the group's shared list, or (one slot, re-built for the hosts
    the quiet filter kept) the union of the kept hosts' open ports."""
    return ports if grouped else sorted({p for ip in ask for p in found[ip]})


def _confirm_calls(ctx: StageContext, found: dict[str, list[int]], frag: list[str] = (),
                   k8s: list[str] = ()) -> list[tuple[list[int], str, str, list[str]]]:
    """(ports, log name, xml name, hosts) per confirmation call. With one nmap slot (`today`) it is main's
    single call over the union of the open ports and every host that has one; with more, one call
    per group of hosts sharing the same port list, so no host is probed on a port naabu did not
    find open on it (ports/<n>.xml, groups in port-list order).
    DQ1, one slot: when both site-fragile (`frag`) and other hosts have an open port, two calls, so
    the union of the others' ports (signature ports included) never reaches a site-fragile host:
    the others into ports.xml, the site-fragile ones on their own union into ports-fragile.xml.
    The caller passes no `frag` for `full` with naabu (every port listed on every host already).
    NEXT 347, one slot: the hosts the NodePort call covered (`k8s`) are a third part (_one_slot_calls).
    Review r1 must-fix 4: the caller re-reads the quiet set and rebuilds the argv for each call, so this
    returns the ports, not a frozen argv."""
    if slots_of(ctx.intensity, "nmap") <= 1:
        return _one_slot_calls(found, frag, k8s)
    (ctx.run_dir / "ports").mkdir(exist_ok=True)
    groups: dict[tuple[int, ...], list[str]] = {}
    for ip, ps in found.items():
        groups.setdefault(tuple(sorted(ps)), []).append(ip)
    return [(list(key), f"ports/{n}.log", f"ports/{n}.xml",
             sorted(groups[key], key=ip_key)) for n, key in enumerate(sorted(groups))]


def _one_slot_calls(found: dict[str, list[int]], frag, k8s) -> list[tuple[list[int], str, str, list[str]]]:
    """One nmap slot (`today`): up to three calls, each on the union of ITS OWN hosts' open ports only: the others
    (ports.xml), the site-fragile ones (DQ1, ports-fragile.xml) and the hosts the NodePort call covered (NEXT 347,
    ports-k8s.xml), so neither the others' signature ports reach a site-fragile host nor a NodePort a host the
    NodePort call did not cover. Empty parts are dropped; only when a single part is left is it main's one call
    (ports.xml over every host with an open port), never a collapse of a mixed set (review r2 MF-1)."""
    fragile = set(frag)
    nodes = set(k8s) - fragile                # never the case (the NodePort call skips them); a site-fragile host stays DQ1's
    parts = [([ip for ip in found if ip not in fragile and ip not in nodes], ("ports.log", "ports.xml")),
             ([ip for ip in found if ip in fragile], (CONFIRM_FRAG_LOG, CONFIRM_FRAG_XML)),
             ([ip for ip in found if ip in nodes], (CONFIRM_K8S_LOG, CONFIRM_K8S_XML))]
    kept = [(hosts, names) for hosts, names in parts if hosts]
    if len(kept) < 2:                         # main's one call over every host with an open port
        kept = [(list(found), parts[0][1])]
    return [(sorted({p for ip in hosts for p in found[ip]}), log, xml, hosts) for hosts, (log, xml) in kept]


def _confirm_one(ctx: StageContext, n: int, raw, found: dict[str, list[int]], grouped: bool,
                 quiet_rows: list, lock, quiet_hosts: list) -> int | None:
    """One confirmation group's job: re-read the quiet set, leave quiet hosts out, rebuild the argv (one
    slot: the union of the kept hosts' ports), make no call when none is left. 624d1: its own
    `except QuietRefused` drops the hosts the race marked and calls once more. Rows and the left-out
    hosts are recorded under the lock; None is the no-call marker."""
    ports, log, xml, hosts = raw[n]
    kept, rows = without_quiet(ctx.guard, sorted(hosts, key=ip_key))
    dropped = sorted(set(hosts) - set(kept), key=ip_key)
    with lock:
        quiet_rows.extend(rows)
        quiet_hosts.extend(dropped)
    if not kept:                          # every host of this group is quiet: no call (n4)
        return None

    def args_of(ask):
        return _confirm_argv(_confirm_port_list(ask, ports, found, grouped), ask, xml)

    def add_rows(rows) -> None:
        with lock:
            quiet_rows.extend(rows)

    started = time.monotonic()
    try:
        rc = ctx.guard.call("nmap", args_of(kept), log, timeout=NMAP_TIMEOUT)
        asked, made = kept, True
    except QuietRefused:                  # the race: drop the quiet hosts, ONE re-call
        rc, asked, made = _recall_after(ctx, "nmap", kept, args_of, log, started, NMAP_TIMEOUT,
                                        add_rows)
    with lock:                            # a host the race dropped is not confirmed: keep naabu's ports
        quiet_hosts.extend(sorted(set(kept) - set(asked), key=ip_key))
    return rc if made else None


def _confirm(ctx: StageContext, found: dict[str, list[int]], frag: list[str] = (),
             quiet_rows: list | None = None, k8s: list[str] = ()):
    """Run the confirmation calls (concurrently, as many as the nmap slots; the guard's budget
    keeps one call per address at a time); (a failed StageResult or None, ip -> confirmed ports,
    ip -> filtered ports seen in the same XML, the failed groups, the hosts a mark dropped here). One slot
    (`today`: one call, or two with site-fragile hosts, DQ1, or three with the NodePort call's hosts, 347): a
    call's failure fails the stage, as on main. Grouped
    (scale): a group that times out, exits non-zero, is refused or cannot start (OSError) is
    recorded and the others' results stand (PORTS-FAIL-1); a stop still propagates.
    Review r1 must-fix 4: the quiet set is read again before each group's call; a host that went quiet
    after naabu is left out (and returned so its naabu ports stay, unconfirmed), and a group with no
    host left makes no call. Review r2 R2-a: the read happens INSIDE each submitted job, right before
    that job builds its call (as versions' one() does), so a mark that lands while an earlier group's
    call runs is seen by every group that starts later, not only by groups built before any call ran."""
    raw = _confirm_calls(ctx, found, frag, k8s)
    grouped = slots_of(ctx.intensity, "nmap") > 1
    lock = threading.Lock()
    quiet_rows = quiet_rows if quiet_rows is not None else []   # the stage always passes its list
    quiet_hosts: list[str] = []
    failed_groups: list[dict] = []
    failed: set[int] = set()
    results: dict[int, int | None] = {}

    pool = ThreadPoolExecutor(max_workers=max(1, min(slots_of(ctx.intensity, "nmap"), len(raw))))
    try:
        futures = {n: pool.submit(_confirm_one, ctx, n, raw, found, grouped, quiet_rows, lock,
                                  quiet_hosts) for n in range(len(raw))}
        for n, future in futures.items():
            try:
                results[n] = future.result()
                reason = None if results[n] in (None, 0) else f"nmap exited {results[n]}"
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
            if not grouped:                       # r1 F3: a split one-slot confirmation names the failing call
                named = f"{reason} ({raw[n][1]})" if len(raw) > 1 else reason
                return StageResult("failed", reason=named), {}, {}, [], quiet_hosts
            failed.add(n)
            failed_groups.append({"group": n, "hosts": raw[n][3], "reason": reason})
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    confirmed: dict[str, list[dict]] = {}
    filtered: dict[str, list[dict]] = {}
    for n, (_ports, _log, xml, _hosts) in enumerate(raw):
        if n in failed:                      # half-written XML of a failed group is not a result
            (ctx.run_dir / xml).unlink(missing_ok=True)
            continue
        if results.get(n) is None:           # no host left to call for: nothing was asked, no file
            continue
        parsed = parse_nmap(ctx.run_dir / xml)   # one parse: open and filtered rows together
        confirmed |= {ip: h["ports"] for ip, h in parsed.items()}
        filtered |= {ip: h["filtered"] for ip, h in parsed.items() if h["filtered"]}
    return None, confirmed, filtered, failed_groups, quiet_hosts


def _port_arg(ports: list[int] | range) -> str:
    """naabu's -p value: a range (347's NodePorts) as its one "low-high" token, a list comma-joined."""
    if isinstance(ports, range):
        return f"{ports.start}-{ports.stop - 1}"
    return ",".join(map(str, ports))


def _naabu_extra(ctx: StageContext, ips: list[str], extra: list[int] | range, privileged: bool,
                 found: dict[str, list[int]], spec: _Extra = FIRST,
                 quiet_rows: list | None = None, called: list | None = None):
    """An extra call (FIRST, DQ1's FRAG on the site-fragile hosts, or 347's K8S over a `range`) over
    `ips`, retried once on a non-zero exit, merged into `found` in place (only the addresses this call
    was given; for a range, only ports inside it); (what run.counts should say about it, the first
    try's failure when it was retried). A QuietRefused drops the quiet hosts and calls once more
    (624d1), recording them "not checked". `called`, when given, receives the hosts of the call whose outcome this is
    (none when the race left no call). A spec with a `stray` key counts the rows dropped as not asked for."""
    def attempt_for(hosts):
        def attempt(n: int, timeout: float) -> int:
            if n:                                    # a retry starts from no file, not the failed one's
                (ctx.run_dir / spec.json).unlink(missing_ok=True)
            rc = ctx.guard.call("naabu", ["-host", ",".join(hosts), "-p", _port_arg(extra),
                                          "-s", "s" if privileged else "c",
                                          "-json", "-silent", "-nc", "-o", spec.json], spec.log,
                                timeout=timeout)
            tried.append((n, rc))         # returned: a later refusal reads which try it was
            return rc
        return attempt

    def sink(rows):
        if quiet_rows is not None:
            quiet_rows.extend(rows)

    started = time.monotonic()
    tried: list = []
    try:
        failed, counts = _one_retry("naabu", attempt_for(ips), NAABU_TIMEOUT, spec.retry)
        used = ips
    except QuietRefused:                     # the race: drop the quiet hosts, ONE re-call
        refused_try = len(tried)             # the try the race refused (0 or 1)
        first_failure = f"naabu exited {tried[0][1]}" if refused_try else None
        failed, counts, used = _extra_after(ctx, "naabu", ips, attempt_for, started, NAABU_TIMEOUT,
                                            spec.retry, sink, refused_try, first_failure, spec.lost)
    if called is not None:
        called.extend(used)
    if failed is not None:                           # the top-N result stands; the caller decides
        return failed, counts
    if not used:                                     # no call: never claim it found nothing
        return None
    wanted = set(used)
    unparsed = jsonl(ctx.run_dir / spec.json)[1]
    if unparsed:                    # a torn line may have held a signature port: not listed, then
        return f"failed: {unparsed} unparsed line(s)", counts | {spec.unparsed: unparsed}
    rows = parse_naabu(ctx.run_dir / spec.json)
    more = {ip: ps for ip, ps in rows.items() if ip in wanted}
    if isinstance(extra, range):    # 347: a port outside the range this call was given is not its answer
        more = {ip: [p for p in ps if p in extra] for ip, ps in more.items()}
    stray = sum(len(ps) for ps in rows.values()) - sum(len(ps) for ps in more.values())
    if spec.stray and stray:        # r1 F2: answers the call did not ask for, dropped, and counted
        counts = counts | {spec.stray: stray}
    for ip, ps in more.items():
        found[ip] = sorted(set(found.get(ip, ())) | set(ps))
    return sum(len(ps) for ps in more.values()), counts    # open ports, on this run's addresses only


def _nmap_extra(ctx: StageContext, ips: list[str], extra: list[int], spec: _Extra = FIRST,
                quiet_rows: list | None = None):
    """The same call for the no-naabu path (retried once on a non-zero exit), into spec.xml
    (ports-extra.xml, or DQ1's ports-extra-fragile.xml); derive merges the XMLs. (count or
    "failed: ...", the first try's failure when retried). A QuietRefused drops the quiet hosts and
    calls once more (624d1), recording them "not checked"."""
    def set_aside() -> None:
        # whatever a failed call wrote is set aside, never merged by derive
        if (ctx.run_dir / spec.xml).exists():
            (ctx.run_dir / spec.xml).replace(ctx.run_dir / spec.xml_failed)

    def attempt_for(hosts):
        def attempt(_n: int, timeout: float) -> int:
            try:
                rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, extra)),
                                             "--max-retries", "1", "--stats-every", "30s",
                                             *hosts, "-oX", spec.xml], spec.xml_log,
                                    timeout=timeout, exclusive=True)  # alone, after the top-ports call
            except subprocess.TimeoutExpired:
                set_aside()
                raise
            if rc != 0:
                set_aside()
            tried.append((_n, rc))        # returned: a later refusal reads which try it was
            return rc
        return attempt

    def sink(rows):
        if quiet_rows is not None:
            quiet_rows.extend(rows)

    started = time.monotonic()
    tried: list = []
    try:
        failed, counts = _one_retry("nmap", attempt_for(ips), NMAP_TIMEOUT, spec.retry)
        used = ips
    except QuietRefused:                     # the race: drop the quiet hosts, ONE re-call
        refused_try = len(tried)             # the try the race refused (0 or 1)
        first_failure = f"nmap exited {tried[0][1]}" if refused_try else None
        failed, counts, used = _extra_after(ctx, "nmap", ips, attempt_for, started, NMAP_TIMEOUT,
                                            spec.retry, sink, refused_try, first_failure, spec.lost)
    if failed is not None:                            # the top-1000 result stands; the caller decides
        return failed, counts
    if not used:                                      # no call: never claim it found nothing
        return None
    if not (ctx.run_dir / spec.xml).exists():
        # SFH-9D ST7 (NEXT 231, as discover reads it): nmap writes -oX even when it finds nothing, so a 0 exit with no
        # file is a failed call, never "found 0"; the caller falls back (no retry is added)
        return f"failed: {nmap_problem(ctx.run_dir / spec.xml)}", counts
    try:
        parsed = parse_nmap(ctx.run_dir / spec.xml)
    except ParseError:              # a 0 exit and no readable XML: never merged, the call failed
        set_aside()
        return "failed: unreadable XML", counts
    return sum(len(h["ports"]) for h in parsed.values()), counts


def derive(run_dir: Path) -> StageResult:
    """ports.json from ports.xml (and the per-group ports/<n>.xml, DQ1's ports-fragile.xml and 347's ports-k8s.xml),
    and from ports-extra.xml (and DQ1's ports-extra-fragile.xml, on disjoint addresses) too when
    the profile named extra ports (AI1): per address the listings are merged, de-duplicated by port
    number, lowest first.

    Reads XML only. ports.json now also holds unconfirmed ports that no XML has (PORTS-FAIL-1: a failed
    confirmation group keeps naabu's ports, marked unconfirmed), so a future re-derive (for example in
    scan rebuild) must also read naabu.json and the counts' failed_groups, or those ports are lost.
    NEXT 512: the same XMLs' filtered ports go to filtered.json; each XML is parsed once and its
    filtered rows go to _write alongside the open ones (safety MINOR 4: no second parse)."""
    parsed = parse_nmap(run_dir / "ports.xml") if (run_dir / "ports.xml").exists() else {}
    for part in sorted((run_dir / "ports").glob("*.xml"), key=lambda f: int(f.stem)):
        parsed |= parse_nmap(part)             # one call per port-list group: disjoint addresses
    for name in (CONFIRM_FRAG_XML, CONFIRM_K8S_XML):  # one slot: DQ1's site-fragile and 347's k8s hosts' own calls
        if (run_dir / name).exists():
            parsed |= parse_nmap(run_dir / name)
    extra = {}
    for name in (EXTRA_XML, FRAG.xml):         # the two extra calls' addresses are disjoint (DQ1)
        if (run_dir / name).exists():
            extra |= parse_nmap(run_dir / name)
    for ip, host in extra.items():
        first = parsed.get(ip)
        if first is None:                       # only the extra call answered for this address
            parsed[ip] = host
            continue
        known = {p["port"] for p in first["ports"]}    # the first call's entry for that port wins
        first["ports"] = sorted([*first["ports"],
                                 *(p for p in host["ports"] if p["port"] not in known)],
                                key=lambda p: p["port"])
        first["filtered"] = [*first["filtered"],
                             *(p for p in host["filtered"] if p["port"] not in known)]
    filtered = {ip: h["filtered"] for ip, h in parsed.items() if h["filtered"]}
    return _write({ip: h["ports"] for ip, h in parsed.items()}, run_dir, filtered)


def _filtered_rows(ports: dict[str, list[dict]], filtered: dict[str, list[dict]]
                   ) -> dict[str, list[dict]]:
    """NEXT 512: the filtered rows worth keeping for each live address, per (port, proto), minus
    anything the same scan holds open/unconfirmed (that is the known state, not a filtered one).
    Only a non-empty result is written, and a stale one is removed.

    NIT 2: only the fields the readers use reach filtered.json. inventory._filtered_ports reads
    port, proto, service, product, version and cpes; the same-host merge reads port/proto,
    diff._filtered_keys port/proto and web_compare._for_diff port/proto/product. The rows come
    from parsers._filtered_port, which already holds exactly those six (no scripts/cert/tunnel:
    measured +0.23 ms/host for full rows), so they are written as parsed (NEXT 552: no second
    trim)."""
    out = {}
    for ip, rows in filtered.items():
        by_key = {(p["port"], p.get("proto", "tcp")): p for p in rows}
        known = {(p["port"], p.get("proto", "tcp")) for p in ports.get(ip) or []}
        kept = [p for key, p in sorted(by_key.items()) if key not in known]
        if kept:
            out[ip] = kept
    return out


def _write(ports: dict[str, list[dict]], run_dir: Path,
           filtered: dict[str, list[dict]] | None = None) -> StageResult:
    (run_dir / "ports.json").write_text(json.dumps(ports, indent=1))
    out = _filtered_rows(ports, filtered or {})
    path = run_dir / FILTERED_JSON
    if out:
        path.write_text(json.dumps(out, indent=1))
    else:
        path.unlink(missing_ok=True)
    return StageResult("done", counts={"hosts": len(ports),
                                       "with_open": sum(1 for p in ports.values() if p),
                                       "open_ports": sum(len(p) for p in ports.values())})
