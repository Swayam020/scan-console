"""NEXT 500: run one synthetic NVD stream import in a fresh process and print its stats as JSON.

The peak-RSS bound belongs to the import, not to the xdist worker that happens to run the test.
A suite-warmed worker already holds hundreds of MiB of unrelated heap, and the old in-process
assertion counted all of it. A fresh child measures the import alone.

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

from scanengine.vulnkb.nvd import stream_import_nvd_json
from scanengine.vulnkb.store import VulnStore


def main() -> int:
    feed, store_path = sys.argv[1], Path(sys.argv[2])
    store = VulnStore(store_path)
    store.initialize()
    try:
        with open(feed, "rb") as fp:
            stats = stream_import_nvd_json(fp, store, feed="large")
    finally:
        store.close()
    print(json.dumps({
        "cves_upserted": stats.cves_upserted,
        "peak_rss_bytes": stats.peak_rss_bytes,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())