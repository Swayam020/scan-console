"""Process RSS measurement used by the NVD importer and by Task 6."""
from __future__ import annotations

import os
import resource
import sys

# ru_maxrss is kilobytes on Linux and already bytes on macOS (getrusage(2) on each): scaling the
# macOS figure by 1024 read a 100 MiB process as 100 GiB, and every import aborted on the RSS limit.
MAXRSS_UNIT = 1 if sys.platform == "darwin" else 1024


def maxrss_bytes() -> int:
    """This process's RSS high-water mark, in bytes on either host."""
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * MAXRSS_UNIT


def rss_bytes() -> int:
    """Current process RSS in bytes (Linux: /proc/self/statm). A host with no /proc — macOS —
    answers with the high-water mark instead: never under the current figure, so a limit check
    there can only abort early, not late."""
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        with open("/proc/self/statm", encoding="ascii") as fh:
            fields = fh.read().split()
        return int(fields[1]) * page
    except (FileNotFoundError, OSError, IndexError, ValueError, TypeError):
        return maxrss_bytes()


class MemoryTracker:
    def __init__(self) -> None:
        self._peak = 0
        self.snapshot()

    def snapshot(self) -> None:
        self._peak = max(self._peak, rss_bytes())

    def peak_rss_bytes(self) -> int:
        return self._peak
