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
from pathlib import Path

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
                            "ports.log", timeout=NMAP_TIMEOUT)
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
    if found:
        # nmap confirms the union of the two files, so a port only the extra pass found is confirmed
        # on the host that has it like any other
        union = sorted({p for ps in found.values() for p in ps})
        # -sT whatever the caps allow: the grammar has no -sS at all (dropped 14 Nov as unused),
        # and a connect scan of known-open ports costs nothing extra
        try:
            rc = ctx.guard.call("nmap", ["-sT", "-Pn", "-n", "-p", ",".join(map(str, union)),
                                         "--max-retries", "1", "--stats-every", "30s",
                                         *sorted(found, key=ip_key), "-oX", "ports.xml"],
                                "ports.log", timeout=NMAP_TIMEOUT)
        except subprocess.TimeoutExpired:
            return StageResult("failed", reason=timeout_reason(NMAP_TIMEOUT))
        if rc != 0:
            return StageResult("failed", reason=f"nmap exited {rc}")
        confirmed = {ip: h["ports"] for ip, h in parse_nmap(ctx.run_dir / "ports.xml").items()}
    else:
        confirmed = {}
    # every live host stays listed, an empty list when nothing is open, as M1's -Pn scan did
    result = _write({ip: confirmed.get(ip, []) for ip in ips}, ctx.run_dir)
    result.counts |= {"scanner": "naabu+nmap", "unparsed": unparsed}
    if extra_count is not None:
        result.counts["extra_ports"] = extra_count
    return result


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
                                     *ips, "-oX", EXTRA_XML], EXTRA_XML_LOG, timeout=NMAP_TIMEOUT)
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
    """ports.json from ports.xml, and from ports-extra.xml too when the profile named extra ports
    (AI1): per address the two listings are merged, de-duplicated by port number, lowest first."""
    parsed = parse_nmap(run_dir / "ports.xml")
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
