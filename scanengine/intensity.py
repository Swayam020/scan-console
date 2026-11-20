"""Per-run intensity: site default, optional engagement cap, product ceiling.

web_rps / web_concurrency: nuclei's -rl/-c, and httpx's -rl/-t (never above httpx's own caps of
HTTPX_RPS_MAX / HTTPX_THREADS_MAX). tls_parallel: how many testssl.sh children the tls stage's one
mass-mode call may run at once (testssl's MAX_PARALLEL). port_rate: naabu's -rate, packets per
second, and nmap's --max-rate too (SAFE2): one rate source for both port scanners, so a fragile
network quiets nmap's ping sweep and connect scan the way it quiets naabu (-sV and NSE keep
nmap's own timing). nmap also gets a
--max-hostgroup of NMAP_HOSTGROUP_MAX, a product bound no site or approval moves. The guard is the
last word: callers can never pass -rl/-c/-t/-rate, --max-rate/--max-hostgroup or MAX_PARALLEL, and
values above a product or a tool ceiling are clamped here and in the guard, never forwarded as-is.

tls_parallel and port_rate are optional everywhere: None on a site means the product default (4
and 300), None on an engagement means no cap. Both stay None through resolve_intensity when neither
sets it, so an engagement written before they existed keeps its checksum.
"""
from __future__ import annotations

from dataclasses import dataclass

WEB_RPS_DEFAULT = 50
WEB_CONCURRENCY_DEFAULT = 10
WEB_RPS_CEILING = 150
WEB_CONCURRENCY_CEILING = 25
TLS_PARALLEL_DEFAULT = 4
TLS_PARALLEL_CEILING = 8
PORT_RATE_DEFAULT = 300        # what naabu has always been forced with, now a cap that can lower
PORT_RATE_CEILING = 300        # a site or an engagement can only slow naabu down, never speed it up
# httpx's own two rate flags, the values the grammar used to force before the run's caps existed:
# a louder site does not make httpx louder, but a fragile network does make it quieter.
HTTPX_RPS_MAX = 50
HTTPX_THREADS_MAX = 10
# nmap's --max-hostgroup (SAFE2): how many hosts one nmap call scans in parallel. 64 is the group
# nmap itself picks for a connect scan of 16 ports or more (nmap.cc determineScanGroupSize:
# max(1024 / tcp ports, 64)), so the bound changes nothing for a --top-ports scan or a -sV of many
# ports; it bites on a call with few ports (the naabu-then-nmap confirmation of a handful), where
# nmap would otherwise grow the group towards 1024 hosts at once. A fixed product bound, not a
# run setting: --max-rate is what a site or an approval turns down.
NMAP_HOSTGROUP_MAX = 64


@dataclass(frozen=True)
class Intensity:
    web_rps: int
    web_concurrency: int
    tls_parallel: int | None = None    # None: product default on a site, no cap on an engagement
    port_rate: int | None = None       # naabu -rate: ditto (product default 300, ceiling 300)


DEFAULT_INTENSITY = Intensity(WEB_RPS_DEFAULT, WEB_CONCURRENCY_DEFAULT)


def _positive_int(value, field: str, where: str) -> int:
    # bool is a subclass of int; True must not become web_rps 1
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{where}: {field}: must be a positive integer, got {value!r}")
    return value


def parse_intensity(block, where: str, *, required: bool) -> Intensity | None:
    """Read an intensity mapping. required=False and block is None → no value (engagement).

    When required is True (site.yml), a missing block yields the product defaults.
    A present mapping may omit a key (site defaults apply). On an engagement both
    keys are required if the block is present. tls_parallel and port_rate are
    optional on either: absent means the product default (site) or no cap (engagement).
    """
    if block is None:
        return DEFAULT_INTENSITY if required else None
    if not isinstance(block, dict):
        raise ValueError(f"{where}: intensity must be a mapping of web_rps and web_concurrency")
    unknown = set(block) - {"web_rps", "web_concurrency", "tls_parallel", "port_rate"}
    if unknown:
        key = sorted(unknown)[0]
        raise ValueError(f"{where}: intensity.{key}: unknown key")
    tls = (None if "tls_parallel" not in block
           else _positive_int(block["tls_parallel"], "intensity.tls_parallel", where))
    rate = (None if "port_rate" not in block
            else _positive_int(block["port_rate"], "intensity.port_rate", where))
    if required:
        rps = (WEB_RPS_DEFAULT if "web_rps" not in block
               else _positive_int(block["web_rps"], "intensity.web_rps", where))
        conc = (WEB_CONCURRENCY_DEFAULT if "web_concurrency" not in block
                else _positive_int(block["web_concurrency"], "intensity.web_concurrency", where))
        return Intensity(rps, conc, tls, rate)
    if "web_rps" not in block or "web_concurrency" not in block:
        missing = "web_rps" if "web_rps" not in block else "web_concurrency"
        raise ValueError(f"{where}: intensity.{missing}: missing required key")
    return Intensity(_positive_int(block["web_rps"], "intensity.web_rps", where),
                     _positive_int(block["web_concurrency"], "intensity.web_concurrency", where),
                     tls, rate)


def resolve_intensity(site: Intensity, engagement: Intensity | None = None,
                      note_default: bool = True) -> tuple[Intensity, list[str]]:
    """min(site, engagement if present, product ceiling). Notes describe every clamp, and (with
    note_default) a tls_parallel that comes from the product default, so a run under an approval
    written before tls_parallel existed says where its parallelism came from."""
    rps, conc = site.web_rps, site.web_concurrency
    notes: list[str] = []
    if engagement is not None:
        if engagement.web_rps < rps or engagement.web_concurrency < conc:
            notes.append(
                f"engagement intensity web_rps {engagement.web_rps}, "
                f"web_concurrency {engagement.web_concurrency} caps the site "
                f"web_rps {rps}, web_concurrency {conc}")
        rps, conc = min(rps, engagement.web_rps), min(conc, engagement.web_concurrency)
    if rps > WEB_RPS_CEILING:
        notes.append(f"web_rps {rps} exceeds product ceiling {WEB_RPS_CEILING}; "
                     f"clamped to {WEB_RPS_CEILING}")
        rps = WEB_RPS_CEILING
    if conc > WEB_CONCURRENCY_CEILING:
        notes.append(f"web_concurrency {conc} exceeds product ceiling {WEB_CONCURRENCY_CEILING}; "
                     f"clamped to {WEB_CONCURRENCY_CEILING}")
        conc = WEB_CONCURRENCY_CEILING
    tls = site.tls_parallel
    if engagement is not None and engagement.tls_parallel is not None:
        current = TLS_PARALLEL_DEFAULT if tls is None else tls
        if engagement.tls_parallel < current:
            notes.append(f"engagement intensity tls_parallel {engagement.tls_parallel} caps the "
                         f"site tls_parallel {current}")
        tls = min(current, engagement.tls_parallel)
    if tls is not None and tls > TLS_PARALLEL_CEILING:
        notes.append(f"tls_parallel {tls} exceeds product ceiling {TLS_PARALLEL_CEILING}; "
                     f"clamped to {TLS_PARALLEL_CEILING}")
        tls = TLS_PARALLEL_CEILING
    if tls is None and note_default:
        notes.append(f"tls_parallel {TLS_PARALLEL_DEFAULT} = product default, not set in site or "
                     "engagement")
    rate = site.port_rate
    if engagement is not None and engagement.port_rate is not None:
        current = PORT_RATE_DEFAULT if rate is None else rate
        if engagement.port_rate < current:
            notes.append(f"engagement intensity port_rate {engagement.port_rate} caps the "
                         f"site port_rate {current}")
        rate = min(current, engagement.port_rate)
    if rate is not None and rate > PORT_RATE_CEILING:
        notes.append(f"port_rate {rate} exceeds product ceiling {PORT_RATE_CEILING}; "
                     f"clamped to {PORT_RATE_CEILING}")
        rate = PORT_RATE_CEILING
    return Intensity(rps, conc, tls, rate), notes


def tls_parallel_source(site: Intensity, engagement: Intensity | None = None) -> str:
    """Where the run's tls_parallel came from, for the tls counts in run.json: "engagement cap"
    when the engagement's value is below what the site (or the product default) would use,
    else "site" when the site sets it, else "default". The ceiling clamp does not change it."""
    current = TLS_PARALLEL_DEFAULT if site.tls_parallel is None else site.tls_parallel
    if engagement is not None and engagement.tls_parallel is not None \
            and engagement.tls_parallel < current:
        return "engagement cap"
    return "default" if site.tls_parallel is None else "site"


def clamp_to_ceiling(intensity: Intensity) -> tuple[Intensity, list[str]]:
    """The guard's last cap: never inject above the product ceiling."""
    return resolve_intensity(intensity, None, note_default=False)   # the run already noted it


def tls_parallel_of(intensity: Intensity) -> int:
    """The testssl MAX_PARALLEL to use: the set value (default 4), never above the ceiling."""
    n = TLS_PARALLEL_DEFAULT if intensity.tls_parallel is None else intensity.tls_parallel
    return max(1, min(n, TLS_PARALLEL_CEILING))


def port_rate_of(intensity: Intensity) -> int:
    """The naabu -rate to inject: the set value (default 300 pps), never above the ceiling."""
    n = PORT_RATE_DEFAULT if intensity.port_rate is None else intensity.port_rate
    return max(1, min(n, PORT_RATE_CEILING))


def httpx_limits(intensity: Intensity) -> tuple[int, int]:
    """The (-rl, -t) to inject for httpx: the run's web caps, capped by the product ceiling and
    then by httpx's own two maxima — a loud site never makes httpx louder than the 50/10 it had
    before the caps existed, and a quiet one makes it quieter."""
    capped, _ = clamp_to_ceiling(intensity)                 # the run was already told about these
    return min(capped.web_rps, HTTPX_RPS_MAX), min(capped.web_concurrency, HTTPX_THREADS_MAX)


def nmap_limits(intensity: Intensity) -> tuple[int, int]:
    """The (--max-rate, --max-hostgroup) to inject for nmap (SAFE2): the rate is naabu's own
    port_rate_of — the same set value (default 300 pps) under the same ceiling, so the two port
    scanners can never disagree about how loud the run may be — and the host group is the fixed
    NMAP_HOSTGROUP_MAX. Before this nmap ran at whatever -T3 adapted to, with no cap at all."""
    return port_rate_of(intensity), NMAP_HOSTGROUP_MAX
