"""Priority layer: join a CVE id with the local KEV and EPSS copies.

Pure local lookup. No thresholds and no labels such as "critical": FIRST
defines no EPSS severity bands, so none are invented here.
"""
from __future__ import annotations

from dataclasses import dataclass

from scanengine.vulnkb.store import VulnStore


@dataclass(frozen=True)
class Priority:
    kev: bool
    epss: float | None
    epss_percentile: float | None


def join_priority(cve_id: str, store: VulnStore) -> Priority:
    """Join on CVE id only. kev is True iff the id is in the local KEV table;
    epss is the local score or None if unscored. The CVE need not be in NVD."""
    rec = store.get_epss(cve_id)
    return Priority(kev=store.is_kev(cve_id), epss=rec.score if rec else None,
                    epss_percentile=rec.percentile if rec else None)
