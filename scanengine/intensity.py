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

Presets (scan-speed design 6.2): `scale` is the default for every site and engagement, `today` is the
opt-down (`intensity: {preset: today}`, site or engagement; the lower preset wins). Every key is optional
on a parsed block: None means "the preset's value". An explicit value can only lower the preset's value
(min), and the product CEILINGS cap everything. resolve_intensity returns every field filled; a parsed
engagement keeps its checksum because the hashed block only names what the file named.
"""
from __future__ import annotations

from dataclasses import dataclass

WEB_RPS_DEFAULT = 50           # the `today` preset's values; the names predate the presets
WEB_CONCURRENCY_DEFAULT = 10
TLS_PARALLEL_DEFAULT = 4
PORT_RATE_DEFAULT = 300
WEB_RPS_CEILING = 1600
WEB_CONCURRENCY_CEILING = 25
TLS_PARALLEL_CEILING = 16
PORT_RATE_CEILING = 2000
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

KEYS = ("web_rps", "web_device_rps", "web_concurrency", "web_devices_parallel",
        "port_rate", "port_device_rate", "versions_parallel", "tls_parallel")
PRESETS = ("today", "scale")


@dataclass(frozen=True)
class Intensity:
    web_rps: int | None = None             # every key: None = the preset's value (site) / no cap (engagement)
    web_concurrency: int | None = None
    tls_parallel: int | None = None
    port_rate: int | None = None           # naabu -rate and nmap --max-rate, scan-wide
    web_device_rps: int | None = None      # one nuclei call = one device
    web_devices_parallel: int | None = None
    port_device_rate: int | None = None    # naabu pps per device
    versions_parallel: int | None = None   # nmap -sV calls at once
    # NEXT 343 T8 r1 MF-B (option 2), kept by the T11 lane decision (spec review SHOULD-6): devices the fragile stage
    # works on at once (spec v6 §2.5). The field stays OUT of KEYS (no preset value, no ceiling here): adding the key makes
    # every acknowledged site acknowledge again, while it bounds nothing on a leave-alone site. `fragile._parallel` reads it
    # with PARALLEL_DEFAULT (8) and PARALLEL_CEILING (16); a site cannot name it. A later item may add the key together
    # with the slow-deep default or the console mode field (the T11 acceptance test A5 pins the decision).
    fragile_devices_parallel: int | None = None
    preset: str = "today"                  # a hand-built Intensity keeps today's behaviour
    preset_explicit: bool = False          # the block named a preset (so the hashed doc names it)


# NEXT 343 T8 r1 MF-B (option 2), kept by the T11 lane decision: `fragile_devices_parallel` is not a key, a preset value
# or a ceiling; the stage's own PARALLEL_DEFAULT / PARALLEL_CEILING bound it (see the field's comment above).
TODAY = Intensity(50, 10, 4, 300, 50, 1, 300, 1, preset="today")
SCALE = Intensity(800, 10, 8, 1000, 50, 16, 20, 16, preset="scale")
CEILINGS: dict[str, int] = {
    "web_rps": WEB_RPS_CEILING, "web_device_rps": 150, "web_concurrency": WEB_CONCURRENCY_CEILING,
    "web_devices_parallel": 32, "port_rate": PORT_RATE_CEILING, "port_device_rate": 300,
    "versions_parallel": 32, "tls_parallel": TLS_PARALLEL_CEILING,
}
_PRESET = {"today": TODAY, "scale": SCALE}

DEFAULT_INTENSITY = Intensity(preset="scale")      # scale is the default: every value from the preset


def _positive_int(value, field: str, where: str) -> int:
    # bool is a subclass of int; True must not become web_rps 1
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{where}: {field}: must be a positive integer, got {value!r}")
    return value


def parse_intensity(block, where: str, *, required: bool) -> Intensity | None:
    """Read an intensity mapping. required=False and block is None → no value (engagement).

    When required is True (site.yml), a missing block yields the default (the scale preset).
    A present site mapping may omit any key (the preset's value applies). On an engagement
    web_rps and web_concurrency are both required if the block is present, unless it names a
    `preset` (which may then stand alone). Every other key is optional on either.
    """
    if block is None:
        return DEFAULT_INTENSITY if required else None
    if not isinstance(block, dict):
        raise ValueError(f"{where}: intensity must be a mapping of web_rps and web_concurrency")
    unknown = set(block) - set(KEYS) - {"preset"}
    if unknown:
        key = sorted(unknown)[0]
        raise ValueError(f"{where}: intensity.{key}: unknown key")
    preset = block.get("preset", "scale")
    if preset not in PRESETS:
        raise ValueError(f"{where}: intensity.preset: unknown preset {preset!r} "
                         f"(one of {', '.join(PRESETS)})")
    if not required and "preset" not in block:
        for key in ("web_rps", "web_concurrency"):
            if key not in block:
                raise ValueError(f"{where}: intensity.{key}: missing required key")
    vals = {k: _positive_int(block[k], f"intensity.{k}", where) for k in KEYS if k in block}
    return Intensity(preset=preset, preset_explicit="preset" in block, **vals)


def _effective_preset(site: Intensity, engagement: Intensity | None) -> str:
    """The lower preset wins: today anywhere is today."""
    if site.preset == "today" or (engagement is not None and engagement.preset == "today"):
        return "today"
    return "scale"


def resolve_intensity(site: Intensity,
                      engagement: Intensity | None = None) -> tuple[Intensity, list[str]]:
    """Every key: the effective preset's value, min with the site's explicit value, min with the
    engagement's explicit value, then the product ceiling. Notes describe every cap and clamp;
    where tls_parallel came from is `tls_parallel_source`'s job (run.json's tls parallel_source)."""
    preset = _effective_preset(site, engagement)
    notes: list[str] = []
    if engagement is not None and engagement.preset == "today" and site.preset == "scale":
        notes.append("engagement preset today caps the site preset scale")
    out: dict[str, int] = {}
    for key in KEYS:
        value = getattr(_PRESET[preset], key)
        if getattr(site, key) is not None:
            value = min(value, getattr(site, key))
        eng = None if engagement is None else getattr(engagement, key)
        if eng is not None:
            if eng < value:
                notes.append(f"engagement intensity {key} {eng} caps the site {key} {value}")
            value = min(value, eng)
        if value > CEILINGS[key]:
            notes.append(f"{key} {value} exceeds product ceiling {CEILINGS[key]}; "
                         f"clamped to {CEILINGS[key]}")
            value = CEILINGS[key]
        out[key] = value
    return Intensity(preset=preset, **out), notes


def tls_parallel_source(site: Intensity, engagement: Intensity | None = None) -> str:
    """Where the run's tls_parallel came from, for the tls counts in run.json: "engagement cap"
    when the engagement's value is below what the site (or the preset) would use, else "site"
    when the site sets it, else "scale preset" / "default" (the today preset). The ceiling clamp
    does not change it."""
    preset = _effective_preset(site, engagement)
    current = _PRESET[preset].tls_parallel if site.tls_parallel is None \
        else min(site.tls_parallel, _PRESET[preset].tls_parallel)
    if engagement is not None and engagement.tls_parallel is not None \
            and engagement.tls_parallel < current:
        return "engagement cap"
    if site.tls_parallel is not None:
        return "site"
    return "default" if preset == "today" else "scale preset"


def approval_intensity(network_limit: bool, rps: int | None = None,
                       pps: int | None = None) -> Intensity:
    """The intensity block `scan engagement new` writes (SPEED-2, NETLIMIT-1): clients are never
    asked for speeds. Standard speed names the scale preset explicitly, so the checksummed text
    states it; "the network has a traffic limit or sensitive equipment" names `today`, capped by the
    client's own numbers when its IT team gave any (web_rps req/s, port_rate pps). Numbers without
    the limit are refused: an approval that says standard speed carries no caps."""
    if not network_limit:
        if rps is not None or pps is not None:
            raise ValueError("--limit-rps and --limit-pps need --network-limit")
        return Intensity(preset="scale", preset_explicit=True)
    for name, value in (("--limit-rps", rps), ("--limit-pps", pps)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
            raise ValueError(f"{name} must be a positive whole number")
    return Intensity(preset="today", preset_explicit=True, web_rps=rps, port_rate=pps)


def speed_summary(intensity: Intensity | None) -> str:
    """One line for the approval: "standard speed", or "limited: ..." naming the rates the scan will
    run at, never more than it will (a client number above the preset's value shows the preset's:
    the lower value wins, so "--limit-pps 500" under `today` runs, and says, 300 pps)."""
    if intensity is None or (intensity.preset == "scale"
                             and all(getattr(intensity, k) is None for k in KEYS)):
        return "standard speed"
    preset = _PRESET[intensity.preset]
    at_most = {k: min(v, getattr(preset, k)) for k in KEYS
               if (v := getattr(intensity, k)) is not None}
    if intensity.preset == "today":
        rps, pps = at_most.get("web_rps", TODAY.web_rps), at_most.get("port_rate", TODAY.port_rate)
        rest = [f"{k} {v}" for k, v in at_most.items() if k not in ("web_rps", "port_rate")]
        return "limited: " + ", ".join([f"network limit ({_rates(rps, pps)})", *rest])
    # scale with client numbers: the two rates in the tool-kind words of R30, other keys by name
    kinds = {"web_rps": _WEB_WORDS, "port_rate": _PORT_WORDS}
    named = [kinds[k].format(at_most[k]) for k in kinds if k in at_most]
    return "limited: " + "; ".join([*named, *(f"{k} {v}" for k, v in at_most.items() if k not in kinds)])


def _rates(rps: int, pps: int) -> str:
    """The two rates the approval and the report state, per tool kind (R30): -sV/NSE, testssl, nxc
    and ssh-audit are not claimed, because no rate here bounds them."""
    return f"{_WEB_WORDS.format(rps)}; {_PORT_WORDS.format(pps)}"


_WEB_WORDS = "web scanners at most {} req/s"     # R30: one place for the tool-kind words
_PORT_WORDS = "port scanners at most {} pps"


def run_speed_line(resolved: Intensity) -> str:
    """The speed a finished run records (run.json `intensity`, every value filled), for the report's
    method section (NETLIMIT-2, R30): "standard speed" when the scale preset ran as it is,
    "standard speed, lowered: <key value, ...>" naming each key below it, and for `today`
    "limited (web scanners at most N req/s; port scanners at most N pps)". Not for an approval's
    block, whose keys may be open: that is `speed_summary`."""
    if resolved.preset == "today":
        return f"limited ({_rates(resolved.web_rps or TODAY.web_rps, resolved.port_rate or TODAY.port_rate)})"
    lowered = [f"{k} {v}" for k in KEYS
               if (v := getattr(resolved, k)) is not None and v < getattr(SCALE, k)]
    return "standard speed, lowered: " + ", ".join(lowered) if lowered else "standard speed"


def clamp_to_ceiling(intensity: Intensity) -> tuple[Intensity, list[str]]:
    """The guard's last cap: fill any key the intensity leaves open from its preset, then never
    go above the product ceiling. Explicit values are taken as given (resolve_intensity already
    applied the min with the preset); notes only for clamps, the run already noted the rest."""
    notes: list[str] = []
    out: dict[str, int] = {}
    for key in KEYS:
        value = getattr(intensity, key)
        if value is None:
            value = getattr(_PRESET[intensity.preset], key)
        if value > CEILINGS[key]:
            notes.append(f"{key} {value} exceeds product ceiling {CEILINGS[key]}; "
                         f"clamped to {CEILINGS[key]}")
            value = CEILINGS[key]
        out[key] = value
    return Intensity(preset=intensity.preset, **out), notes


def slots_of(intensity: Intensity, family: str) -> int:
    """How many calls of one tool family may run at once under this intensity (the guard counts
    them): nuclei by web_devices_parallel and nmap by versions_parallel, each never more than its
    scan-wide rate (web_rps, port_rate) so every call gets at least 1 of it and slots x per-call
    rate stays within the approved rate (final review M1); testssl and naabu always 1 (S1: the
    testssl-mass call is parallel inside, MAX_PARALLEL = tls_parallel_of, so one call at a time is
    what keeps testssl at tls_parallel; the guard enforces it rather than trusting the stage)."""
    capped, _ = clamp_to_ceiling(intensity)
    try:
        return {"nuclei": min(capped.web_devices_parallel, capped.web_rps),
                "nmap": min(capped.versions_parallel, capped.port_rate),
                "testssl": 1, "naabu": 1}[family]
    except KeyError:
        raise ValueError(f"unknown tool family {family!r}") from None


def tls_parallel_of(intensity: Intensity) -> int:
    """The testssl MAX_PARALLEL to use: the set value (default: the preset's), never above the
    ceiling."""
    return max(1, clamp_to_ceiling(intensity)[0].tls_parallel)


def port_rate_of(intensity: Intensity) -> int:
    """The naabu -rate to inject: the set value (default: the preset's), never above the ceiling."""
    return max(1, clamp_to_ceiling(intensity)[0].port_rate)


def httpx_limits(intensity: Intensity) -> tuple[int, int]:
    """The (-rl, -t) to inject for httpx: the run's web caps, capped by the product ceiling and
    then by httpx's own two maxima — a loud site never makes httpx louder than the 50/10 it had
    before the caps existed, and a quiet one makes it quieter."""
    capped, _ = clamp_to_ceiling(intensity)                 # the run was already told about these
    return min(capped.web_rps, HTTPX_RPS_MAX), min(capped.web_concurrency, HTTPX_THREADS_MAX)


def nmap_limits(intensity: Intensity) -> tuple[int, int]:
    """The (--max-rate, --max-hostgroup) to inject for nmap (SAFE2): the rate is naabu's own
    port_rate_of — the same set value under the same ceiling, so the two port scanners can never
    disagree about how loud the run may be — and the host group is the fixed NMAP_HOSTGROUP_MAX."""
    return port_rate_of(intensity), NMAP_HOSTGROUP_MAX


def nuclei_rl(intensity: Intensity) -> int:
    """The -rl of one nuclei call: min(the per-device cap, the scan-wide web_rps split over the
    slots). Same formula under every preset: a lower per-device cap set under `today` still wins."""
    capped, _ = clamp_to_ceiling(intensity)
    return max(1, min(capped.web_device_rps, capped.web_rps // slots_of(capped, "nuclei")))


def naabu_rate(intensity: Intensity, hosts: int) -> int:
    """The -rate of one naabu call over `hosts` hosts: min(the scan-wide port_rate, the per-device
    rate times the hosts)."""
    capped, _ = clamp_to_ceiling(intensity)
    return max(1, min(capped.port_rate, capped.port_device_rate * max(1, hosts)))


def _nmap_device_cap(capped: Intensity, hosts: int) -> int:
    """The per-device cap of one nmap call over `hosts` hosts (ruling R19): nmap's --max-rate is
    shared by one hostgroup (--max-hostgroup NMAP_HOSTGROUP_MAX hosts at a time), so it counts the
    group, not the call: port_device_rate times min(hosts, NMAP_HOSTGROUP_MAX), no host as one.
    Never above the port_device_rate ceiling (final review M2, settles R23): nmap applies the rate
    to the whole call, so the last host still scanning (a fragile one included) can take all of it;
    300 is main's per-call peak."""
    return min(capped.port_device_rate * min(max(1, hosts), NMAP_HOSTGROUP_MAX),
               CEILINGS["port_device_rate"])


def nmap_max_rate(intensity: Intensity, hosts: int) -> int:
    """The --max-rate of one nmap call over `hosts` hosts: min(the scan-wide port_rate split over
    the nmap slots, the per-device cap of its hostgroup)."""
    capped, _ = clamp_to_ceiling(intensity)
    return max(1, min(capped.port_rate // slots_of(capped, "nmap"), _nmap_device_cap(capped, hosts)))


def nmap_lone_rate(intensity: Intensity, hosts: int) -> int:
    """The --max-rate of one nmap call that runs alone (NMAP-1): it holds every nmap slot, so it
    may take the whole scan-wide port_rate, still no more than the per-device cap of its
    hostgroup. Under `today` (one nmap slot) it equals nmap_max_rate."""
    capped, _ = clamp_to_ceiling(intensity)
    return max(1, min(capped.port_rate, _nmap_device_cap(capped, hosts)))
