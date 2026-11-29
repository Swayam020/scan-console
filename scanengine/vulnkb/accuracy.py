"""Three data reasons a matched CVE does not count against a service (VULN-ACCURACY-29N).

- `not_server`: the CVE is in a client-side OpenSSH program (the reviewed list
  `not_server.yml` beside this file) and the service is an SSH server.
- `disputed`: NVD's own description says the CVE is disputed, read by strict markers only
  (`DISPUTED_MARKERS`, each pinned by a test). The KB has no cveTags yet.
- banner only: the match rests on the version a service announces, with no distro build
  string, no package data and no authenticated source (model.py decides this one).

Nothing here deletes a row: model.py gives such a row its own status, which reads as tier
"possible" everywhere, listed apart with its reason. Local and deterministic: no network.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from scanengine.vulnkb.observe import ObservedService

NOT_SERVER_FILE = Path(__file__).resolve().parent / "not_server.yml"

# Strict description markers (pen 29 Nov): the leading NVD tag, and the three vendor phrases.
DISPUTED_MARKERS = (
    re.compile(r"\A\s*\*\*\s*DISPUTED\s*\*\*"),
    re.compile(r"\bdisputed by the (?:supplier|vendor)\b", re.IGNORECASE),
    re.compile(r"\bthe vendor does not recognize\b", re.IGNORECASE),
    re.compile(r"\bvendor disputes\b", re.IGNORECASE),
)
_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z")


@lru_cache(maxsize=None)
def not_server_ids(path: Path = NOT_SERVER_FILE) -> frozenset[str]:
    """The reviewed list's CVE ids. An entry without a component, a source or a done review (a
    review that still reads "pending" is none) is a load error: the file's own rule."""
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    ids = []
    for i, e in enumerate(doc.get("entries") or []):
        if not isinstance(e, dict) or not _CVE_RE.match(str(e.get("cve") or "")):
            raise ValueError(f"{path}: entry {i}: no CVE id")
        if (not e.get("source") or not e.get("component")
                or str(e.get("review") or "").strip().lower() in ("", "pending")):
            raise ValueError(f"{path}: {e['cve']}: every entry needs a component, a source "
                             f"and a review")
        ids.append(e["cve"])
    return frozenset(ids)


def is_disputed(description: str | None) -> bool:
    """True when NVD's description carries one of the strict markers."""
    text = description or ""
    return any(m.search(text) for m in DISPUTED_MARKERS)


def ssh_server(svc: ObservedService) -> bool:
    """A port that answered as an SSH server: nmap named the service ssh, or the banner is an
    OpenSSH one. An open port that speaks SSH is the server end by definition."""
    return (svc.service or "").lower() == "ssh" or "openssh" in (svc.banner or "").lower()
