"""discover: who is alive. Unprivileged nmap ping sweep (TCP 80/443) plus the kernel ARP table,
which catches hosts that drop TCP (15 of 67 on 12 Nov). arp-scan (M5) adds an active ARP sweep
when it can run: raw-socket caps, and a range on the scanner's own subnet (ARP stops at a router).
Its replies count as ARP sightings exactly as the kernel table's do. Each live host then gets one
ping whose reply's TTL is kept as an OS-family guess — a hint, never a sighting. How that probe went
is recorded beside the ARP one as `counts["ping"]` (no binary, a rejected binary, nothing to ask,
nothing answered, or used), so a report reader can tell the four reasons a run has no family hints
from one another."""
import ipaddress
import json
import re
import subprocess
from pathlib import Path
from xml.etree.ElementTree import ParseError

from scanengine import hostnet
from scanengine.grammar import Refused
from scanengine.parsers import nmap_problem, parse_arp_scan, parse_ip_addr, parse_ip_neigh_states, parse_nmap
from scanengine.scope import ip_key, link_edges
from scanengine.stages import StageContext, StageResult, timeout_reason

# a ping sweep of the whole range gets 20 min (audit 8): past that the run says so and stops,
# instead of sitting `running` over a hung nmap until somebody presses Stop
SWEEP_TIMEOUT = 20 * 60
# one echo request per live host, its own small ceiling: the reply costs at most the -W wait,
# so 10 s covers start-up, ARP retries and a slow answer without a dead host holding the stage
PING_TIMEOUT = 10


def read_neigh() -> str:
    return hostnet.host_text(hostnet.run(["ip", "-4", "neigh"], capture_output=True).stdout)


def read_addrs() -> str:
    return hostnet.host_text(hostnet.run(["ip", "-4", "-o", "addr", "show"], capture_output=True).stdout)


def run(ctx: StageContext) -> StageResult:
    targets = _sweep_list(ctx)
    if not targets:
        return StageResult("failed", reason="no in-scope addresses in the range")
    try:
        rc = ctx.guard.call("nmap", ["-sn", "-n", *targets, "-oX", "discover.xml"],
                            "discover.log", timeout=SWEEP_TIMEOUT, exclusive=True)   # runs alone
    except subprocess.TimeoutExpired:
        return StageResult("failed", reason=timeout_reason(SWEEP_TIMEOUT))
    if rc != 0:
        return StageResult("failed", reason=f"nmap exited {rc}")
    # NEXT 231: a 0 exit over a sweep file that cannot be read is not "0 hosts found": the sweep's own answer is lost
    problem = nmap_problem(ctx.run_dir / "discover.xml")
    status, arp_scan = _arp_scan(ctx, targets)
    # NEXT 301: the cache is read only now, after the sweep and arp-scan, so a REACHABLE entry is an answer from this run
    result = derive(ctx.run_dir, targets, ctx.read_neigh(), arp_scan,
                    always_live=_name_addresses(ctx), arp_status=status)
    ping = _ping_families(ctx)
    result.counts["arp_scan"] = status
    result.counts["ping"] = ping
    c = result.counts
    if problem is not None and not c.get("live"):
        # review 94d5bc96 MUST-1: nothing listed at all is a failed sweep; a partial would let ports and versions run
        # on no host and read as "no host to check"
        return StageResult("failed", c, f"the sweep's result could not be read: {problem}; no host was listed "
                                        f"from ARP or names ({status})")
    if problem is not None:
        result.state = "partial"           # review 94d5bc96 MUST-3: worded from the counts, never "ARP only"
        result.reason = (f"the sweep's result could not be read in full ({problem}); {c['live']} host(s) listed: "
                         f"{c['tcp']} from the sweep's readable part, {c['arp_only']} from ARP only, "
                         f"{c.get('via_names', 0)} from names ({status})")
    elif not result.counts.get("live"):
        # a sweep that found nobody is a fact worth the run page, not a quiet `done` with a zero in
        # a count: say how many hosts, and how the ARP part of the sweep went, in the reason line
        result.reason = f"0 hosts found ({status})"
    return result


def sweep_addresses(scope, target_range: str, local_ips, links, targets) -> list[str]:
    """The addresses to sweep: the range's in-scope hosts, plus every address a name resolved to, each once and
    address-sorted — an edge inside the range too is swept once, not twice. No range (a name-only run) is nothing
    to expand, not an empty range: scope.hosts("") raises. NEXT 495a moved this body out of `_sweep_list`/
    `_name_addresses` so the listener's T is this same list, and the two cannot drift (§5.1, R3-n2); fragile
    hosts are kept, since the listener sends nothing."""
    named = _name_addresses_in(scope, links, targets)
    hosts = (set(scope.hosts(target_range, exclude=local_ips, links=links))
             if target_range else set())
    # NEXT 434: a name that resolves to a link's broadcast or network address is no host either
    return sorted((hosts | set(named)) - link_edges(links), key=ip_key)


def _name_addresses_in(scope, links, targets) -> tuple[str, ...]:
    """What this run's name targets resolved to and its scope still allows, address-sorted: a name
    that resolved to a denied address was dropped at run start (scanengine.resolve) and scope.allows
    is the same test again here, so a denied address is never swept."""
    edges = link_edges(links)       # NEXT 434: never a link's broadcast or network address, swept or always_live
    return tuple(sorted({a for t in targets for a in t.addresses if scope.allows(a) and a not in edges},
                        key=ip_key))


def _name_addresses(ctx: StageContext) -> tuple[str, ...]:
    """`_name_addresses_in` for this stage's own context (derive's always_live addresses)."""
    return _name_addresses_in(ctx.scope, ctx.links, ctx.targets)


def _sweep_list(ctx: StageContext) -> list[str]:
    """The stage's sweep list: `sweep_addresses` with this run's own values."""
    return sweep_addresses(ctx.scope, ctx.target_range, ctx.local_ips, ctx.links, ctx.targets)


def link_of(addrs_text: str, scanner_ip: str | None, target_range: str
            ) -> tuple[str, ipaddress.IPv4Network] | None:
    """The scanner's interface and subnet when the whole range sits on that interface's subnet, else None
    (including when the scanner address is on no listed interface: never guess one).

    Read strictly, like every other range (ONE-LIST #12): a run refuses a `--range` with host bits
    before a stage starts (`scanengine/cli.py:cmd_run`), so a range arriving here that is not a
    network address is no range to sit on rather than a block to widen into. Shared by `_on_link_iface`
    and cli (NEXT 495 §5.1): the listener's `link_net` is this entry's subnet."""
    try:
        target = ipaddress.IPv4Network(target_range)
    except ValueError:
        return None        # a name run has no range to sit on: ARP is off-link, so no arp-scan call
    entry = parse_ip_addr(addrs_text).get(scanner_ip or "")
    if entry is None:
        return None
    iface, net = entry
    return (iface, net) if target.subnet_of(net) else None


def _on_link_iface(ctx: StageContext) -> str | None:
    """The scanner's interface when the whole range sits on that interface's subnet (link_of's rule).
    A range that does not parse returns None before the host addresses are read (r2 F12: a name-only
    run never ran `ip -4 -o addr show`, and a raising read must not escape the stage)."""
    try:
        ipaddress.IPv4Network(ctx.target_range)
    except ValueError:
        return None        # a name run has no range to sit on: no arp-scan call, nothing to read
    found = link_of(ctx.read_addrs(), ctx.scanner_ip, ctx.target_range)
    return found[0] if found is not None else None


def _arp_scan(ctx: StageContext, targets: list[str]) -> tuple[str, dict[str, str]]:
    """(why / whether arp-scan ran, its replies). Every target is named on the command line:
    --localnet would also ARP the denied hosts. A failure leaves the sweep and the kernel table
    standing, so it is noted, not a failed stage."""
    info = ctx.tools.get("arp-scan")
    if info is None or not info.path:
        return "missing", {}
    if info.rejected:
        return "rejected", {}
    if not info.privileged:
        return "not privileged", {}
    iface = _on_link_iface(ctx)
    if iface is None:
        return "off-link", {}
    try:
        rc = ctx.guard.call("arp-scan", ["--plain", "--quiet", "-I", iface, *targets], "arp.txt",
                            timeout=SWEEP_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"failed: arp-scan {timeout_reason(SWEEP_TIMEOUT)}", {}
    if rc != 0:
        return f"failed: arp-scan exited {rc}", {}
    return "used", parse_arp_scan((ctx.run_dir / "arp.txt").read_text(errors="replace"))


CACHE_LISTED = 20      # NEXT 301: addresses named in the discover.log line, then "… and N more"


def _cache_filter(cache: dict[str, tuple[str, str]], up: set[str], replies: dict[str, str],
                  arp_status: str) -> tuple[dict[str, str], list[str] | None, str]:
    """NEXT 301 (pen 30 Nov): which kernel cache entries count as seen this run, the ones dropped (None = not checked), and the
    discover.log line. The cache is checked only when arp-scan ran on-link and answered a target: then an entry counts if this
    run's arp-scan replied for it, the sweep found it up, or the kernel holds it REACHABLE (an ARP answer of the last 15-45 s,
    read right after the sweep). A STALE / DELAY / PROBE entry nobody confirmed is the kernel's memory of an earlier scan, not a
    device. With no usable arp-scan answer the table is the only ARP evidence for hosts that drop TCP: kept as before."""
    if arp_status != "used" or not replies:
        line = ("discover: arp-scan answered no target: cache not checked, entries kept" if arp_status == "used"
                else f"discover: cache not checked ({arp_status}): entries kept")    # fails open: never fewer hosts than before
        return {ip: mac for ip, (mac, _st) in cache.items()}, None, line
    kept = {ip: mac for ip, (mac, st) in cache.items() if ip in replies or ip in up or st == "REACHABLE"}
    dropped = sorted(set(cache) - set(kept), key=ip_key)
    named = ", ".join(dropped[:CACHE_LISTED]) + (f" … and {len(dropped) - CACHE_LISTED} more" if len(dropped) > CACHE_LISTED else "")
    line = (f"discover: {len(dropped)} address(es) in the scanner's cache, not answering this run's ARP sweep: not listed"
            + (f": {named}" if dropped else ""))
    return kept, dropped, line


def derive(run_dir: Path, targets: list[str], neigh_text: str,
           arp_scan: dict[str, str] | None = None,
           always_live: tuple[str, ...] = (), arp_status: str = "") -> StageResult:
    try:                                      # NEXT 231: a missing or unreadable sweep file lists no host (run says why)
        up = {ip for ip, h in parse_nmap(run_dir / "discover.xml").items() if h["state"] == "up"}
    except (OSError, ParseError):
        up = set()
    wanted = set(targets)
    replies = {ip: mac for ip, mac in (arp_scan or {}).items() if ip in wanted}
    cached, dropped, cache_line = _cache_filter(parse_ip_neigh_states(neigh_text, wanted), up, replies, arp_status)
    with (run_dir / "discover.log").open("a", encoding="utf-8") as log:   # r2 NIT 2: the line can hold "…"
        log.write(cache_line + "\n")
    # a fresh arp-scan reply beats the kernel's cached entry for the same address
    arp = cached | replies
    hosts = []
    # an address this run resolved a name to is a target it vetted even when it answers no probe: a
    # CDN edge that drops ICMP and TCP joins the list as seen_by "name" instead of vanishing from it
    for ip in sorted(up | set(arp) | set(always_live), key=ip_key):
        seen = "+".join(name for name, ok in (("tcp", ip in up), ("arp", ip in arp)) if ok)
        hosts.append({"ip": ip, "mac": arp.get(ip, ""), "seen_by": seen or "name"})
    (run_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))
    counts = {"targets": len(targets), "live": len(hosts),
              "tcp": len(up), "arp_only": len(set(arp) - up),
              "cache_checked": dropped is not None, "cache_not_answering": len(dropped or ())}
    if always_live:
        # how many of this run's name addresses are on the list because we said so, not because a
        # probe answered: the one number that tells a reader part of it is the resolver's word
        counts["via_names"] = sum(1 for h in hosts if h["seen_by"] == "name")
    return StageResult("done", counts=counts)


# --- the reply's TTL, kept as the family guess it is --------------------------------------------

TTL_RE = re.compile(r"ttl=(\d+)")


def ttl_family(ttl: int | None) -> str | None:
    """One reply's TTL as a family: 64 left is the usual unix default, 128 the usual Windows one,
    anything above the two a router or a device. Hops crossed are unknown, so this is a family and
    not an OS, and a reply that never came says nothing."""
    if ttl is None:
        return None
    if ttl <= 64:
        return "unix-like"
    if ttl <= 128:
        return "windows"
    if ttl <= 255:
        return "network-device"
    return None


def _reply_ttl(ctx: StageContext, ip: str) -> int | None:
    """One echo request through the guard, and the ttl= its reply printed. Anything that is not a
    reply with a number in it — no answer, a kill, a log that holds an error line — is a null."""
    log = f"ping/{ip}.log"
    try:
        rc = ctx.guard.call("ping", ["-c", "1", "-W", "2", "-n", ip], log, timeout=PING_TIMEOUT)
    except (subprocess.TimeoutExpired, Refused, OSError):
        return None                                 # a hint nobody answered fails no stage
    if rc != 0:
        return None                                 # iputils exits 1 on no reply
    try:
        text = (ctx.run_dir / log).read_text(errors="replace")
    except OSError:
        return None
    match = TTL_RE.search(text)
    return int(match.group(1)) if match else None


def _ping_families(ctx: StageContext) -> str:
    """One ping per live host, sequentially, and the two extra keys on each hosts.json row. The
    guess replaces no sighting: a host answers tcp, arp, or both, whatever its TTL says. An older run
    folder re-reads without the keys and no page notices.

    The return value is the probe's own outcome, recorded beside `arp_scan` as `counts["ping"]`:
    `missing` (no binary at all), `rejected` (a binary the identity check turned down, a BusyBox
    banner for one), `no live hosts` (nothing was asked), `names only` (every live address is in
    scope only through a name, and those are never asked), `no reply` (every host was silent, or
    every ping was refused: the subnet did not answer), `used`. Which of these it was is the
    difference between "this box has no ping", "this ping is not ping" and "this range drops ICMP",
    and a run page that recorded nothing cannot tell a reader any of them."""
    info = ctx.tools.get("ping")
    if info is None or not info.path:
        return "missing"
    if info.rejected:
        return "rejected"
    path = ctx.run_dir / "hosts.json"
    rows = json.loads(path.read_text())
    if not rows:
        return "no live hosts"
    (ctx.run_dir / "ping").mkdir(exist_ok=True)
    answered = asked = 0
    for row in rows:
        if ctx.scope.via_name_only(row["ip"]):
            # in scope only because a name resolved to it (a CDN's edge, most often): a third
            # party's TTL says nothing about this network, so it is not asked
            row["ttl"], row["os_family_guess"] = None, None
            continue
        asked += 1
        ttl = _reply_ttl(ctx, row["ip"])
        row["ttl"] = ttl
        row["os_family_guess"] = ttl_family(ttl)
        answered += ttl is not None
    path.write_text(json.dumps(rows, indent=1))
    if not asked:
        return "names only"                         # every live address was a name's, none asked
    return "used" if answered else "no reply"
