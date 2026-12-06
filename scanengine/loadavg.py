"""The scanning computer's own load when a stage starts (NEXT 514, scan check S2).

Linux/macOS `os.getloadavg()` gives the 1, 5 and 15 minute averages, and `os.cpu_count()` the
cores they are read against. A scan can be slow because the scanner itself is busy (a model,
another console, a suite) rather than because the network is slow; recording this beside each
stage lets the report tell the two apart. This is a reading of this machine only: no network,
no subprocess, no packet.

The raw values are written into each stage's free-form `counts` in run.json. Readers that print
counts hide the keys (`run.COUNTS_NOT_SHOWN`); the report's section 7 reads them back through
`recorded()`/`above_cores()`, which accept only the shapes this module writes and never raise.
"""
import math

LOAD_KEYS = ("load_1m", "load_5m", "load_15m")
LABELS = (("1 min", "load_1m"), ("5 min", "load_5m"), ("15 min", "load_15m"))
CORES_KEY = "load_cores"


def _number(value):
    """A finite, non-negative int/float (never a bool), or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) and value >= 0 else None


def snapshot(loadavg=None, cpus=None) -> dict:
    """The 1/5/15-minute load averages and the core count, or {} when the load cannot be read.

    Every value is one this module can read back: averages are rounded to two decimals, and cores
    is a positive int. Load without a usable core count is still recorded (a later reader cannot
    judge "above cores", and says nothing); a missing or odd load average records nothing. The
    readers are injectable so a test never needs a loaded machine."""
    import os
    read_load = os.getloadavg if loadavg is None else loadavg
    read_cpus = os.cpu_count if cpus is None else cpus
    try:
        raw = read_load()
    except Exception:                   # no getloadavg, a platform error: no record, never a stop; broad: no getloadavg or a platform error: no record, never a stop
        return {}
    if not isinstance(raw, (tuple, list)) or len(raw) != 3:
        return {}
    values = [_number(v) for v in raw]
    if any(v is None for v in values):
        return {}
    out = {key: round(v, 2) for key, v in zip(LOAD_KEYS, values, strict=True)}
    try:
        cores = read_cpus()
    except Exception:  # broad: a missing cpu count gives no cores entry, never a stop
        cores = None
    if type(cores) is int and cores > 0:
        out[CORES_KEY] = cores
    return out


def recorded(counts) -> tuple[dict, int | None]:
    """The load averages and core count a run.json counts mapping holds, fail-closed: all three
    averages or none, and cores only as a positive int. One malformed value — an absent key, a
    string, a bool, a negative or a non-finite number — reads as no record, never a partial one;
    a whole value of another shape reads as no record; nothing raises."""
    if not isinstance(counts, dict):
        return {}, None
    loads = {}
    for key in LOAD_KEYS:
        value = _number(counts.get(key))
        if value is None:
            return {}, None            # one unreadable value: no record at all, never a partial one
        loads[key] = value
    cores = counts.get(CORES_KEY)
    return loads, cores if type(cores) is int and cores > 0 else None


def above_cores(counts) -> list[tuple[str, float]]:
    """The (label, value) of each average above the recorded cores, 1/5/15 order; [] without
    cores or without a value above them."""
    loads, cores = recorded(counts)
    if cores is None:
        return []
    return [(label, loads[key]) for label, key in LABELS if key in loads and loads[key] > cores]
