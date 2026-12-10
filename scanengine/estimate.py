"""Per-stage time estimates (scan-speed Task 13, the Z0 budget of spec 6.7).

`estimate(stage, counts_in, intensity)` returns whole seconds from the counts a stage starts with, or
None for a stage with no model (smb, ssh, wazuh) or a missing count: a stage with no estimate is
never flagged. The pipeline records it as `estimate_s` beside the stage's `actual_s`; the report
appendix flags a stage whose actual is over twice its estimate (`over_twice`).

Every rate is read from the functions the guard injects its flags from (scanengine.intensity:
naabu_rate, nmap_lone_rate, nuclei_rl, slots_of, tls_parallel_of), never a re-typed number, so a
change to a preset, a site cap or a ceiling moves the estimate with it; the one exception is the
quick profile's httpx-only web time, a constant measured on the office run (HTTPX_S_PER_URL [J]). The per-unit costs below are
measured or tabled in docs/superpowers/specs/2026-11-20-scan-speed-design.md ("spec") and are
counted only where the product wires them today (ledger: Task 13 counts only what is wired).

versions: both dispatch paths are floored at one slowest nmap -sV call (VERSIONS_SLOWEST_CALL_S): the per-host path
(slots > 1, NEXT 328) and the one-call path (slots <= 1: `today`, opt-in, NEXT 342). Only a stage with a target is
floored; hosts == 0 stays 0.

counts_in keys (the pipeline builds them from the upstream stages' recorded counts):
  discover: targets            ports: hosts, ports ("full" or a number), naabu (bool), extra (count of
                               the extra call's ports, autofragile.extra_ports; absent = 0)
  versions / tls / vulns: with_open    web: with_open, web_split (bool)
  web (exact, optional): device_urls, the URLs each device's unit probes (bare + one per name),
                         in address order (ints only)
  report: devices (analyse's recorded device count; pipeline._report_estimate, NEXT 168 R7)
  tls (exact, optional): round_sizes, the plain targets of each testssl-mass call; named, the
                         count of name targets (each its own testssl, one after another)
Where a stage's own input count is not recorded before it runs (version targets, web services, TLS
targets), it is `with_open` (ports' recorded count of hosts with an open port) times the share spec 4
gives; a caller that knows the exact number passes `hosts` / `services` / `targets` and it wins.
"""
from __future__ import annotations

import heapq
import math

from scanengine import guard
from scanengine.intensity import (Intensity, NMAP_HOSTGROUP_MAX, naabu_rate, nmap_lone_rate,
                                  nuclei_rl, slots_of, tls_parallel_of)

# discover: spec 3 "discover (nmap -sn + ping) 39 s" for a /24 (254 targets). 39 s x 300 pps
# (today's rate) / 254 targets = about 46 probes per target when the sweep is rate-bound.
DISCOVER_PROBES_PER_TARGET = 46
# ... but spec 6.7 keeps the office sweep at "40 s" after the speed-up: it is nmap's own host timeouts,
# not the rate, that bound it. 39 s / 254 targets (spec 3) is the floor per target.
DISCOVER_FLOOR_S_PER_TARGET = 39 / 254
# ports, confirm step: spec 6.7 "confirm: about 20 s (office, 75 live) / about 3 min (1,000)":
# 0.25 s per live host sits between the two (0.27 and 0.18).
CONFIRM_S_PER_LIVE_HOST = 0.25
FULL_PORTS = 65535                      # naabu's "full"
NMAP_TOP_MAX = 1000                     # ports.NMAP_TOP_MAX: without naabu nmap scans the top 1,000 only
# versions: spec 6.7 "ceil(hosts/slots) x 60": one nmap -sV call per device takes about a minute (spec
# 6.7, 27 min at 16 slots for 430 targets).
VERSIONS_S_PER_CALL = 60
# ... but the stage ends when its slowest call ends (NEXT 328, laptop QA 1 Dec): one call over a service that answers no
# probe walks every -sV probe, about 2.5 to 3 minutes for that host whatever the host count (nmap's own probe waits, so on
# any network with such a service). 17 recorded `scale` runs, 24 Nov to 1 Dec: 4 to 30 hosts took 173 to 196 s while the
# per-wave minute said 60 or 120 s (one 2-host run with no such service: 26 s) [J]. So both paths cost at least this: the
# per-host path from ceil(hosts / slots) = 4 waves up keeps the larger per-wave figure; the one-call path (NEXT 342, 328
# review F4: `today`, opt-in) from 18 hosts up keeps the larger linear figure. No target: 0 s (the stage ends at once, and a
# floor there would make the time budget skip it for nothing). 200 is a typical slowest call, not a bound: one call may run
# to versions.PER_HOST_TIMEOUT. Effect: real scan time is unchanged; under a time budget or a window end
# (pipeline._over_budget) versions is now skipped when less than about 200 s is left, where before it started with 60 or
# 120 s left under `scale`, or with as little as 12 s on a tiny one-call network, and overran by about 2 min (with a
# hypervisor seen, that skip runs the backstop, pipeline.py).
VERSIONS_SLOWEST_CALL_S = 200
# today's one call (spec 3: "versions 6 min 2 s", 32 hosts, one call over the union of ports).
VERSIONS_ONE_CALL_S_PER_HOST = (6 * 60 + 2) / 32
# shares of the hosts-with-open-ports count (spec 4: 700 hosts with open ports -> about 430 version
# targets, 250 web services, 290 TLS targets; the office: 32 / 19 / about 22 of 54).
VERSION_TARGETS_PER_OPEN_HOST = 430 / 700
WEB_SERVICES_PER_OPEN_HOST = 250 / 700
TLS_TARGETS_PER_OPEN_HOST = 290 / 700
# web: requests per service. The selection is not known at stage start, so a per-preset constant.
# The B2 split under scale (spec 6.7: "250 x about 3,700 requests at 800 req/s") ...
WEB_REQUESTS_PER_SERVICE_SPLIT = 3700
# ... and today / the R18 fallback (nuclei -as for pass B), spec 3: pass A about 2,726 requests per
# service, pass B 24 min 26 s at 50 req/s = 73,300 requests over 19 services = about 3,858.
WEB_REQUESTS_PER_SERVICE_AS = 2726 + round((24 * 60 + 26) * 50 / 19)
# web with `nuclei: false` (the quick profile): httpx only. Measured on the office quick run
# 20261120_150000: 91 candidate URLs, web stage 28 s = about 0.31 s per URL (pen R26).
HTTPX_S_PER_URL = 28 / 91
# NEXT 345 r2: the web stage's probe-only httpx calls end at this one deadline (web.PROBE_TIMEOUT reads it from here:
# web imports this module, never the other way), so their bill stops there too
PROBE_BILL_MAX_S = 20 * 60
# tls: spec 4 "about 1 min each"; spec 6.7 "36 min at 8" for 290 targets = one round of
# `tls_parallel` targets per minute. A round is that many targets at once.
TLS_S_PER_ROUND = 60                    # the spec's planning figure: the share path only, reached when
                                        # no TLS input is known (tls.targets None, so the stage skips)
# ... the exact path (pipeline._exact_inputs gives the calls tls.run makes) uses what the office run
# 20261124_103821 measured instead (NEXT 72 b) [J]: its two mass calls under `scale` (8 and 4
# targets, parallel 8) took about 77 s and 70 s, one wave each; its four lone testssl calls took
# 23, 22, 26 and 67 s (35 s on average). A name target and the sequential path are lone calls.
# In-sample and one wave each: a call over more targets than tls_parallel refills its slots as
# children finish, so ceil(n / parallel) x 75 s is likely high there. Re-measure on a multi-wave run.
TLS_S_PER_MASS_WAVE = 75
TLS_S_PER_LONE = 35
# NEXT 341 (1 Dec, laptop scan QA; pen ruling): testssl over RDP's TLS (ms-wbt-server, 3389) cannot tell the service, so
# it runs every protocol and cipher check: scanTime 82-115 s per RDP target, and every recorded round under `scale` that
# held one from 26 Nov on lasted 91-128 s (16 rounds, median about 105; rounds without one 61-77 s), as a round ends when
# its slowest target does (on 24 Nov, when every target ran faster, two such rounds took 71 and 77 s). Measured on the
# office network only: re-measure on another network (UNKNOWN-ENV-30N). A lone call holding an RDP target is billed this
# instead of 35 s. A mass call holding one costs at least this, as it ends when its slowest target does: max(its waves x
# 75 s, this) (NEXT 341b, pen ruling on review 46260687 N1: a call refills its slots as children end, so its RDP target
# need not add a wave; the min(waves, RDP targets) worst case billed two recorded 9-target calls 79-98 s over). Effect:
# the estimate only (an office run with two RDP rounds 150 -> 230 s, actual 207-263 s); the scan itself runs as before,
# and the time budget (pipeline._over_budget) may now skip the stage a little sooner.
TLS_S_PER_RDP_WAVE = 115


def _int(counts: dict, key: str) -> int | None:
    value = counts.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _share(counts: dict, exact: str, share: float) -> int | None:
    """The exact count when given, else with_open times the spec 4 share (at least 1 when any host
    has an open port)."""
    if (n := _int(counts, exact)) is not None:
        return n
    if (open_hosts := _int(counts, "with_open")) is None:
        return None
    return max(1, math.ceil(open_hosts * share)) if open_hosts else 0


def _discover(c: dict, i: Intensity) -> int | None:
    if (targets := _int(c, "targets")) is None:
        return None
    # the sweep is one exclusive nmap call (NMAP-1): the lone rate of its hostgroup (R19)
    rate = nmap_lone_rate(i, min(targets, NMAP_HOSTGROUP_MAX))
    by_rate = targets * DISCOVER_PROBES_PER_TARGET / rate
    return math.ceil(max(by_rate, targets * DISCOVER_FLOOR_S_PER_TARGET))


HV_READ_WALL_S = 10.0       # one hypervisor read's wall clock (scanengine.hvwire.WALL_S; a test keeps them equal)


def hv_reads(devices: int, most_reads: int, slots: int, cap_s: float) -> int:
    """HYPERVISOR-CHECK-30N T3: the read phase's upper bound in seconds: `devices` read `slots` at once, each device's
    reads (at most `most_reads`) one after another at a full wall each, never past `cap_s` (the budget plus the grace)."""
    if devices <= 0 or most_reads <= 0:
        return 0
    waves = math.ceil(devices / max(1, slots))
    return math.ceil(min(waves * most_reads * HV_READ_WALL_S, cap_s))


def _ports(c: dict, i: Intensity) -> int | None:
    hosts = _int(c, "hosts")
    if hosts is None:
        return None
    top = c.get("ports")
    ports = FULL_PORTS if top == "full" else top if isinstance(top, int) else None
    if ports is None:
        return None
    confirm = hosts * CONFIRM_S_PER_LIVE_HOST
    # the extra call: its ports on every live host, same rate. Since DQ1 an upper bound on the
    # probe count, not strictly on time: the site-fragile hosts' own call (the profile's and the
    # site's ports only) runs after the first one at its per-device rate (naabu_rate of its few
    # hosts), plus one tool start (and under `today` one more nmap confirmation start). Small and
    # not billed.
    extra = _int(c, "extra") or 0
    if c.get("naabu", True):
        rate = naabu_rate(i, hosts)
        return math.ceil(hosts * (ports + extra) / rate + confirm)
    # no naabu: one lone nmap connect scan of the top ports (capped at 1,000), the slow case (R13)
    rate = nmap_lone_rate(i, hosts)
    return math.ceil(hosts * (min(ports, NMAP_TOP_MAX) + extra) / rate + confirm)


def _versions(c: dict, i: Intensity) -> int | None:
    if (hosts := _share(c, "hosts", VERSION_TARGETS_PER_OPEN_HOST)) is None:
        return None
    slots = slots_of(i, "nmap")
    if not hosts:                             # nothing to probe: no slow call (review 1d5d5621 F1)
        return 0
    if slots <= 1:                            # today: one call over every host (NEXT 342: floored like the per-host path)
        return max(VERSIONS_SLOWEST_CALL_S, math.ceil(hosts * VERSIONS_ONE_CALL_S_PER_HOST))
    return max(VERSIONS_SLOWEST_CALL_S, math.ceil(hosts / slots) * VERSIONS_S_PER_CALL)


def _web(c: dict, i: Intensity) -> int | None:
    if (services := _share(c, "services", WEB_SERVICES_PER_OPEN_HOST)) is None:
        return None
    # NEXT 345: web.run's own httpx call over the probe-only URLs, at the measured httpx rate, on every path; a count
    # that is not a whole number (no exact inputs: the share path) is billed 0. The services it turns up are not billed
    # (unknown before the call), nor their TLS targets. The rate is measured on ports that answer: a silent probe-only
    # port costs ~2 s of wall time (https then http, 10 s each, 10 threads), so under the cap this can bill ~6x short
    # (spec MF-4 chose the measured rate). The bill itself is capped at PROBE_BILL_MAX_S, the probe calls' one deadline
    # (web.PROBE_TIMEOUT is this number), so a long list is never billed past what the calls can take (345 r2).
    probe = math.ceil((_int(c, "probe_only") or 0) * HTTPX_S_PER_URL)
    return _web_nuclei(c, i, services) + min(probe, PROBE_BILL_MAX_S)


def _web_nuclei(c: dict, i: Intensity, services: int) -> int:
    if not c.get("nuclei", True):                 # quick: httpx only, no nuclei calls
        # httpx probes the name URLs too (web.run calls it once per name): bill them when known
        devices = _device_urls(c)
        return math.ceil((services if devices is None else sum(devices)) * HTTPX_S_PER_URL)
    slots = slots_of(i, "nuclei")
    split = bool(c.get("web_split", slots > 1)) and slots > 1
    requests = WEB_REQUESTS_PER_SERVICE_SPLIT if split else WEB_REQUESTS_PER_SERVICE_AS
    if (devices := _device_urls(c)) is not None:
        # NEXT 58 b (Task 16: 74 s estimated, 254 s taken): with more than one slot web.py runs one
        # unit per device, one nuclei call over its URLs at nuclei_rl (rate-bound: its URLs cost in
        # sum), the units in address order on a pool of `slots` threads; one slot is one call over
        # every URL. So the stage lasts as long as its busiest lane: each device goes to the lane
        # that frees first, as the pool hands them out (not largest first). A device's count holds its
        # name URLs too (pipeline._exact_inputs).
        if slots <= 1:
            return math.ceil(sum(devices) * requests / nuclei_rl(i))
        lanes = [0] * slots
        for urls in devices:
            heapq.heapreplace(lanes, lanes[0] + urls * requests)
        return math.ceil(max(lanes) / nuclei_rl(i))
    # `slots` nuclei calls at once (web.py runs the R18 fallback that way too; today has one slot),
    # each at nuclei_rl req/s
    return math.ceil(math.ceil(services / slots) * requests / nuclei_rl(i))


def _device_urls(c: dict) -> list[int] | None:
    """device_urls when it is a list of non-negative ints, else None (the services formula)."""
    value = c.get("device_urls")
    if not isinstance(value, list) or not all(
            isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in value):
        return None
    return value


def _rdp_counts(c: dict, rounds: list, named: int) -> tuple[list, int]:
    """NEXT 341: the RDP targets of each round and of the name targets (pipeline._exact_inputs, ints only). Counts that do
    not fit the rounds (wrong length, more than the round holds, not whole numbers) are not used: billed as before."""
    rdp, rdp_named = c.get("rdp_rounds"), _int(c, "rdp_named")
    if (isinstance(rdp, list) and len(rdp) == len(rounds) and rdp_named is not None and rdp_named <= named
            and all(isinstance(r, int) and not isinstance(r, bool) and 0 <= r <= n for r, n in zip(rdp, rounds))):
        return rdp, rdp_named
    return [0] * len(rounds), 0


def _tls(c: dict, i: Intensity) -> int | None:
    if (targets := _share(c, "targets", TLS_TARGETS_PER_OPEN_HOST)) is None:
        return None
    parallel = tls_parallel_of(i)
    rounds, named = c.get("round_sizes"), _int(c, "named")
    if named is not None and isinstance(rounds, list) and all(
            isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in rounds):
        rdp, rdp_named = _rdp_counts(c, rounds, named)
        # NEXT 58 b (Task 16: 120 s estimated, 303 s taken): tls.run never puts a host twice in one
        # mass call, so under `scale` a host with 6 TLS ports is 6 calls, one after another; a call
        # of one target is a lone testssl, and each name target is its own testssl after them.
        # A mass call is ceil(its targets / tls_parallel) waves. tls.run takes the sequential path
        # (every target a lone call) with parallel 1 or fewer than 2 plain targets. The sequential
        # retry of a target the batch timed out on is not modelled: a timeout is not known ahead.
        if parallel <= 1 or sum(rounds) < 2:
            lone_rdp = sum(rdp) + rdp_named
            return (sum(rounds) + named - lone_rdp) * TLS_S_PER_LONE + lone_rdp * TLS_S_PER_RDP_WAVE
        # NEXT 341b: a mass call holding an RDP target lasts at least that target's run
        mass = sum(max(math.ceil(n / parallel) * TLS_S_PER_MASS_WAVE, TLS_S_PER_RDP_WAVE if r else 0)
                   for n, r in zip(rounds, rdp) if n >= 2)
        lone = sum(n for n in rounds if n < 2) + named
        lone_rdp = sum(r for n, r in zip(rounds, rdp) if n < 2) + rdp_named
        return mass + (lone - lone_rdp) * TLS_S_PER_LONE + lone_rdp * TLS_S_PER_RDP_WAVE
    return math.ceil(targets / parallel) * TLS_S_PER_ROUND


# report (NEXT 168 R7): report.generate() with both PDFs, a Chrome start each, measured on the VM with the v2 main report and
# annex (briefs/next168/r7, 30 Nov-1 Dec, under an office scan's and other suites' load): 3 devices 3.4-9.5 s (median 3.6),
# 256: 5.9-11.0 s (median 7.8), 1000: 13.3-19.7 s. A base for the two Chrome starts and the small pages, plus a share per
# device for the device-long pages. Its reader is the console's step_over (it says "taking longer" once the elapsed time
# reaches the estimate; the stage records its actual_s after the print, NEXT 310): at or above every median, at
# most a quarter of the measured prints reach it, never above twice the median (tests/test_next168_r7_print.py MEASURED).
REPORT_S_BASE = 6
REPORT_S_PER_DEVICE = 0.015


def _report(c: dict, i: Intensity) -> int | None:
    devices = _int(c, "devices")
    return None if devices is None else round(REPORT_S_BASE + devices * REPORT_S_PER_DEVICE)


# NEXT 343 T10 (spec v6 section 6, FRAGILE-TIERS-1N): the `fragile` stage. Rates are the spec's planning figures [J], none measured
# on a live run yet (the stage is not switched on): light reads ~6 per device plus 2 per probed port (the baseline samples, spec
# section 3) at 2 requests a second per device, devices read in parallel; a template batch = nuclei start-up (~3 s [J],
# measured in T7) + t/2 s (the guard's -rl 2) + one health check; a TLS sweep ~2 s per TLS port. ssh-audit is not billed: the
# infrastructure tier has no ssh-audit step (spec v6.1 section C). The model also omits the 10 s pause and the final check (up to
# 30 s) that follow each deep device: they are only in fragile_bound_s (a worst case), so the estimate runs low on a network with
# many infrastructure devices (about 10 s x deep devices / workers) until T8 measures them. Pings only at baseline and final are inside the health figure.
FRAGILE_READS_BASE = 6
FRAGILE_READS_PER_PORT = 2
FRAGILE_READS_PER_S = 2
FRAGILE_BATCH_START_S = 3
FRAGILE_BATCH_TEMPLATES = 3             # a batch's templates when the caller does not know it: spec "1-6 KEV per vendor", the middle
FRAGILE_HEALTH_S = 2                    # one health check: its wall is 30 s at worst, a normal answer is a second or two [J]
FRAGILE_SWEEP_S_PER_PORT = 2
FRAGILE_WORKERS = 8                     # spec 6: "over 8 workers"; the spec's ceiling is 16
FRAGILE_WORKERS_CEILING = 16
FRAGILE_BUDGET_MINUTES = 5              # site.yml fragile_budget_minutes default (spec 5.3)
# The guard's derived overhead (NEXT 343 T8 r2): its own work can add LIGHT_GAP_S + lightwire.WALL_S + TIER_CALL_S
# + healthjudge.FINAL_DELAY_S + healthjudge.FINAL_WALL_S + KILL_GRACE_S = 0.5 + 10 + 60 + 10 + 30 + 5 = 115.5 seconds
# past the budget (the SIGTERM grace is included: the bound is the worst case, even a graceful shutdown).
FRAGILE_BOUND_EXTRA_S = guard.TIER_PHASE_OVERHEAD_S


def fragile_bound_s(budget_minutes=FRAGILE_BUDGET_MINUTES) -> int:
    """The phase's worst case in seconds on any network size: `fragile_budget_minutes` x 60 + 115.5 s, rounded up
    (spec 6; 416 s = 6 min 56 s at the default). A budget that is not a whole number of minutes from 1 to 60 reads
    as the default."""
    ok = isinstance(budget_minutes, int) and not isinstance(budget_minutes, bool) and 1 <= budget_minutes <= 60
    return math.ceil((budget_minutes if ok else FRAGILE_BUDGET_MINUTES) * 60 + FRAGILE_BOUND_EXTRA_S)


def _fragile(c: dict, i: Intensity) -> int | None:
    """counts_in: infrastructure, embedded, truly_fragile (devices per tier, ints); probed_ports (ports the light reads cover,
    all tiered devices); tls_ports (infrastructure TLS ports, for the sweep); batch_templates (templates per batch, 1-6);
    parallel (devices at once, 1-16); budget_minutes. None when a tier count is missing; 0 with no tiered device."""
    counts = [_int(c, k) for k in ("infrastructure", "embedded", "truly_fragile")]
    if any(n is None for n in counts):
        return None
    infra, embedded, light = counts
    devices = infra + embedded + light
    if not devices:
        return 0
    ports = _int(c, "probed_ports") or 0
    workers = _int(c, "parallel") or FRAGILE_WORKERS
    workers = max(1, min(workers, FRAGILE_WORKERS_CEILING))
    templates = _int(c, "batch_templates") or FRAGILE_BATCH_TEMPLATES
    templates = max(1, min(templates, 6))
    reads_s = (FRAGILE_READS_BASE * devices + FRAGILE_READS_PER_PORT * ports) / FRAGILE_READS_PER_S
    batch_s = FRAGILE_BATCH_START_S + templates / 2 + FRAGILE_HEALTH_S
    sweep_s = FRAGILE_SWEEP_S_PER_PORT * (_int(c, "tls_ports") or 0)
    total = reads_s + batch_s * (infra + embedded) + sweep_s
    # the busiest worker: devices share the workers, and one infrastructure device alone does its reads, batch and sweep in turn
    longest = (FRAGILE_READS_BASE + FRAGILE_READS_PER_PORT * math.ceil(ports / devices)) / FRAGILE_READS_PER_S \
        + (batch_s if infra + embedded else 0) + (sweep_s if infra else 0)
    return math.ceil(min(max(total / workers, longest), fragile_bound_s(c.get("budget_minutes"))))


_MODELS = {"discover": _discover, "ports": _ports, "versions": _versions, "web": _web, "tls": _tls, "fragile": _fragile, "report": _report}


# vulns (NEXT 513): the local KB lookup. The one calibration point is measured on one real run:
# 380 s for 62 hosts with open ports (one network, one KB size: UNKNOWN-ENV-30N). The lookup's
# per-service SQLite work dominates, and a service only exists on a host with an open port, so
# `with_open` is the count this model follows (a share of the open hosts, as versions/web/tls do).
# The stage records its own split (inventory_build_s / lookup_s) so this can be re-measured.
# Old point (30 Nov): 380 s for 62 open hosts (older KB). NEXT 641b: the lookup is a near-fixed cost.
# Run A (7 Dec): 10 s actual for 56 services (unknown host count), lookup_s 10.20, inventory_build_s 0.057.
# Run B (7 Dec): 11 s actual for 70 services (unknown host count), lookup_s 10.30.
# Model: VULNS_S_BASE (10 s) + 0.2 s per open host (both office runs within 2x).
VULNS_S_BASE = 10
VULNS_S_PER_OPEN_HOST = 0.2


def _vulns(c: dict, i: Intensity) -> int | None:
    hosts = _int(c, "with_open")
    if hosts is None:
        return None
    # even an empty lookup opens the KB and builds the inventory: never a 0 s estimate
    return max(1, math.ceil(VULNS_S_BASE + hosts * VULNS_S_PER_OPEN_HOST))


# winreg (minor 5): one host may hold the reader for its clause timeout, and a cut or a failed
# restore adds the guard's 15 s SIGTERM grace and the reader's 5 s restore grace before the process
# is gone. The host count is already capped at the clause's max_hosts.
WINREG_GUARD_GRACE_S = 20


def _winreg(c: dict, i: Intensity) -> int | None:
    hosts = _int(c, "hosts")
    timeout = _int(c, "timeout_s")
    if hosts is None or timeout is None:
        return None
    return hosts * (timeout + WINREG_GUARD_GRACE_S)


_MODELS = {"discover": _discover, "ports": _ports, "versions": _versions, "web": _web, "tls": _tls, "fragile": _fragile,
           "report": _report, "vulns": _vulns, "winreg": _winreg}


def estimate(stage: str, counts_in: dict, i: Intensity) -> int | None:
    """Seconds this stage should take from `counts_in` under `i`; None when it has no model or a
    count it needs is missing."""
    model = _MODELS.get(stage)
    return None if model is None else model(counts_in or {}, i)


def over_twice(estimate_s, actual_s) -> bool:
    """The report's flag: the stage took more than twice its estimate. No estimate, no flag."""
    return (isinstance(estimate_s, (int, float)) and isinstance(actual_s, (int, float))
            and estimate_s > 0 and actual_s > 2 * estimate_s)


def duration_text(seconds) -> str:
    """Whole seconds in words, as the CLI and the engine print them: "40 s", "2 min", "1 h 5 min" (rounded to the minute
    from a minute up)."""
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    minutes = (seconds + 30) // 60          # half up, not banker's rounding: 150 s is 3 min
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if minutes else f"{hours} h"
