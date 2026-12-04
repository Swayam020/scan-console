"""NEXT 500: run one synthetic NVD stream import in a fresh process and print its stats as JSON.

The peak-RSS bound belongs to the import, not to the xdist worker that happens to run the test.
A suite-warmed worker already holds hundreds of MiB of unrelated heap, and the old in-process
assertion counted all of it. A fresh child measures the import alone.

Round 2 (5 Dec): the bound reads the kernel high-water mark (VmHWM on Linux), not the importer's
own sampled RSS. `stats.peak_rss_bytes` is sampled at the start, every 1000 CVEs and the end
(scanengine/vulnkb/memory.py:36-37), so an importer that reads the whole feed and frees it between
samples passes with a 28 MiB "peak" even though the kernel saw 108 MiB. VmHWM is the true peak, and
it resets at exec: a child of a suite-warmed worker starts at ~12 MiB, while ru_maxrss is inherited
across fork+exec and starts at the parent's ~450 MiB. So VmHWM is the only load-independent measure.

Usage: python tests/nvd_import_child.py FEED STORE
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# A script's sys.path[0] is tests/, not the repo root; the suite may run from any cwd.
REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scanengine.vulnkb.memory import maxrss_bytes
from scanengine.vulnkb.nvd import stream_import_nvd_json
from scanengine.vulnkb.store import VulnStore


def peak_rss_hwm_bytes() -> int:
    """This process's kernel RSS high-water mark (Linux /proc/self/status VmHWM).

    Unlike memory.maxrss_bytes(), VmHWM is reset by exec, so a fresh child starts at its own
    baseline instead of inheriting the suite worker's peak. Unlike the importer's sampled
    peak_rss_bytes, it sees memory that is allocated and freed between samples. On a host with
    no /proc (macOS), fall back to maxrss_bytes(), the same platform caveat as memory.rss_bytes.
    """
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) * 1024
    except (OSError, IndexError, ValueError):
        pass
    return maxrss_bytes()


def main() -> int:
    feed, store_path = sys.argv[1], Path(sys.argv[2])
    store = VulnStore(store_path)
    store.initialize()
    try:
        with open(feed, "rb") as fp:
            stats = stream_import_nvd_json(fp, store, feed="large")
        peak = peak_rss_hwm_bytes()
    finally:
        store.close()
    print(json.dumps({
        "cves_upserted": stats.cves_upserted,
        "peak_rss_bytes": peak,
        "sampled_peak_rss_bytes": stats.peak_rss_bytes,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())