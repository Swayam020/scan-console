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
so a site and a profile can never write the same files twice. A second call that fails costs
those ports and nothing else — the counts say `extra_ports: failed: <tool> exited N` and the stage
is still done with everything the first call found. `full` asks for none: it already covers them.
"""
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scanengine.grammar import Refused
from scanengine.guard import Stopped
from scanengine.intensity import slots_of
from scanengine.parsers import jsonl, parse_naabu, parse_nmap
from scanengine.scope import ip_key
from scanengine.stages import StageContext, StageResult, timeout_reason, usable

NMAP_TOP_MAX = 1000          # the nmap grammar's --top-ports ceiling
CAPPED = f"full range needs naabu; nmap scanned the top {NMAP_TOP_MAX}"
EXTRA_JSON, EXTRA_XML = "naabu-extra.json", "ports-extra.xml"    # the extra_ports call's own files
EXTRA_LOG, EXTRA_XML_LOG = "naabu-extra.log", "ports-extra.log"
EXTRA_XML_FAILED = "ports-extra.failed.xml"     # a failed extra call's output, kept as raw, never merged
# how long each tool may take before the stage gives up on it (audit 8): naabu lists ports fast,
# nmap's connect scan of the found ones is the slower half, and neither may hang the run
NAABU_TIMEOUT = 30 * 60
NMAP_TIMEOUT = 45 * 60


def run(ctx: StageContext) -> StageResult:
    hosts = json.loads((ctx.run_dir / "hosts.json").read_text())
    ips = [h["ip"] for h in hosts]
    if not ips:
        (ctx.run_dir / "ports.json").write_text("{}")
        return StageResult("done", counts={"hosts": 0, "with_open": 0, "open_ports": 0})
    top = str(ctx.profile.get("top_ports", 100))
    # the profile's extra ports (AI1), then the site's `ports: extra:` it does not already name: one
    # list, in that order, for the one extra call
    extra = list(dict.fromkeys([*(int(p) for p in (ctx.profile.get("extra_ports") or [])),
                                *(int(p) for p in (ctx.ports_extra or ()))]))
    naabu = usable(ctx, "naabu")
    if naabu is not None:
        return _naabu_then_nmap(ctx, ips, top, naabu.privileged, extra)
    # "full" is naabu's word; the grammar's -p would take 1-65535, but an unprivileged nmap
    # connect scan of every port on a /24 is the 12 Nov stall many times over, so it is capped
    capped = top == "full"
    try:
        rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "--top-ports",
                                     str(NMAP_TOP_MAX) if capped else top, "--max-retries", "1",
                                     "--stats-every", "30s", *ips, "-oX", "ports.xml"],
                            "ports.log", timeout=NMAP_TIMEOUT, exclusive=True)   # runs alone
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NMAP_TIMEOUT))
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    # a profile that names extra ports and is not already asking for the whole range (AI1): a
    # second call for those ports alone, its own XML merged in by derive. A `full` profile says
    # "every port" to the ports stage, whatever this path ends up scanning, so it names none.
    extra_count = None if capped or not extra else _nmap_extra(ctx, ips, extra)
    result = derive(ctx.run_dir)
    result.counts["scanner"] = "nmap"
    if capped:
        result.counts["capped"] = CAPPED
    if extra_count is not None:
        result.counts["extra_ports"] = extra_count
    return result


def _naabu_then_nmap(ctx: StageContext, ips: list[str], top: str, privileged: bool,
                     extra: list[int]) -> StageResult:
    try:
        rc = ctx.guard.call("naabu", ["-host", ",".join(ips), "-top-ports", top,
                                      "-s", "s" if privileged else "c",
                                      "-json", "-silent", "-nc", "-o", "naabu.json"],
                            "naabu.log", timeout=NAABU_TIMEOUT)
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(NAABU_TIMEOUT))
    if rc != 0:
        return StageResult("failed", reason=f"naabu exited {rc}")
    wanted = set(ips)
    # only the addresses naabu was given: anything else in its file is not ours to hand on
    found = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / "naabu.json").items() if ip in wanted}
    unparsed = jsonl(ctx.run_dir / "naabu.json")[1]
    # merged before the confirmation, so nmap confirms an AI port naabu found no other way (AI1)
    extra_count = None if top == "full" or not extra \
        else _naabu_extra(ctx, ips, extra, privileged, found, wanted)
    failed_groups: list[dict] = []
    if found:
        failed, confirmed, failed_groups = _confirm(ctx, found)
        if failed is not None:
            return failed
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
    if extra_count is not None:
        result.counts["extra_ports"] = extra_count
    return result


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
    """The extra_ports call, merged into `found` in place; what run.counts should say about it."""
    try:
        rc = ctx.guard.call("naabu", ["-host", ",".join(ips), "-p", ",".join(map(str, extra)),
                                      "-s", "s" if privileged else "c",
                                      "-json", "-silent", "-nc", "-o", EXTRA_JSON], EXTRA_LOG,
                            timeout=NAABU_TIMEOUT)
    except subprocess.TimeoutExpired:                # the extra call may not hang the run either
        return f"failed: {timeout_reason(NAABU_TIMEOUT)}"
    if rc != 0:
        return f"failed: naabu exited {rc}"          # the top-N result stands: not a stage failure
    more = {ip: ps for ip, ps in parse_naabu(ctx.run_dir / EXTRA_JSON).items() if ip in wanted}
    for ip, ps in more.items():
        found[ip] = sorted(set(found.get(ip, ())) | set(ps))
    return sum(len(ps) for ps in more.values())      # open ports, on this run's addresses only


def _nmap_extra(ctx: StageContext, ips: list[str], extra: list[int]):
    """The same call for the no-naabu path, into ports-extra.xml; derive merges the two XMLs."""
    try:
        rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, extra)),
                                     "--max-retries", "1", "--stats-every", "30s",
                                     *ips, "-oX", EXTRA_XML], EXTRA_XML_LOG, timeout=NMAP_TIMEOUT,
                            exclusive=True)                  # runs alone, after the top-ports call
    except subprocess.TimeoutExpired:
        rc, why = None, timeout_reason(NMAP_TIMEOUT)
    else:
        why = f"nmap exited {rc}"
    if rc != 0:
        # the top-1000 result stands; whatever a failed call wrote is set aside, never merged by derive
        if (ctx.run_dir / EXTRA_XML).exists():
            (ctx.run_dir / EXTRA_XML).replace(ctx.run_dir / EXTRA_XML_FAILED)
        return f"failed: {why}"
    if not (ctx.run_dir / EXTRA_XML).exists():        # nmap wrote nothing: it found nothing
        return 0
    return sum(len(h["ports"]) for h in parse_nmap(ctx.run_dir / EXTRA_XML).values())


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
