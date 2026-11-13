"""Process RSS measurement used by the NVD importer and by Task 6."""
from __future__ import annotations

import os
import resource


def rss_bytes() -> int:
    """Current process RSS in bytes (Linux: /proc/self/statm or resource)."""
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        with open("/proc/self/statm", encoding="ascii") as fh:
            fields = fh.read().split()
        return int(fields[1]) * page
    except (FileNotFoundError, OSError, IndexError, ValueError, TypeError):
        # ru_maxrss is in kilobytes on Linux
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


class MemoryTracker:
    def __init__(self) -> None:
        self._peak = 0
        self.snapshot()

    def snapshot(self) -> None:
        self._peak = max(self._peak, rss_bytes())

    def peak_rss_bytes(self) -> int:
        return self._peak
