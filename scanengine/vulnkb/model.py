"""Confidence model and vulns.json writer.

Local and deterministic: no network, no SIEM required, never calls the
Wazuh connector. Emission rules (plan Task 11; VULN-ACCURACY-29N for 1, 9 and 10):
1. Unsuppressed NVD banner match -> source 'nvd', confidence 'banner', status
   'possible, version banner only' (BANNER_ONLY): the version a service announces,
   with no distro build string, no package data and no authenticated source, never
   reads critical or high (Swayam 29 Nov, any product). Tier "possible"; a KEV row
   keeps its KEV flag and is listed first in that group. Shown, never
   auto-escalated, never confirmed (there is no confirmed field).
2. Distro decision 'vulnerable' -> source 'oval', confidence 'distro'; the NVD
   finding for the same (device, port, cve) is not also emitted. Decision
   'vulnerable-nofix' (affected, no fix released) is the same with status
   'vulnerable, no fix released'.
3. Distro decision 'fixed' (the backport case) -> no finding: a RuledOut row
   with the release and the fixed version the OVAL row named, under vulns.json's
   own 'ruled_out' key. Never a vulns row, never a rule input, never a risk.
4. Distro-named banner the distro layer cannot verify -> at most one object,
   status 'distro-patched, unverified', source 'oval', confidence 'banner'
   (the lowest tier, so nothing can escalate it; cvss is context only); rule 9 may set it
   NOT_SERVER instead.
5. 'authenticated' is never assigned in M5b.
6. Every finding is joined with KEV and EPSS.
7. nuclei_hint comes from the local index and never changes confidence.
8. cvss / cvss_version are the store's v4.0 > v3.1 > v3.0 > v2.0 choice.
9. A CVE on the reviewed client-side list (accuracy.not_server_ids) matched against an
   SSH server -> status NOT_SERVER, tier "possible", an unverified row too (NEXT 223). A KEV
   one keeps its status and carries `warning` instead: a known-exploited row is never set apart by a list.
10. A CVE whose NVD description is marked disputed (accuracy.is_disputed) -> status
   DISPUTED, tier "possible"; a KEV one keeps its status with a `warning`.
   9 comes before 10, and both before 1; 9 also comes before 4, and 10 does not (the more
   specific reason is the one shown).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from scanengine.vulnkb.accuracy import is_disputed, not_server_ids, ssh_server
from scanengine.vulnkb.hints import hint_for
from scanengine.vulnkb.match_banner import match_banner_layer
from scanengine.vulnkb.match_distro import match_distro_layer
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.priority import join_priority
from scanengine.vulnkb.store import Confidence, VulnStore

UNVERIFIED = "distro-patched, unverified"
NOFIX = "vulnerable, no fix released"
RULED_OUT = "fixed by distro backport"
BANNER_ONLY = "possible, version banner only"
NOT_SERVER = "client-side flaw, not on this server"
DISPUTED = "disputed in NVD"
# every status that reads as tier "possible": listed apart, never counted, no rule input
POSSIBLE_STATUSES = (UNVERIFIED, BANNER_ONLY, NOT_SERVER, DISPUTED)
WARN_NOT_SERVER = ("on the client-side list (not on an SSH server), kept because CISA lists it "
                   "as exploited")
WARN_DISPUTED = "disputed in NVD, kept because CISA lists it as exploited"


@dataclass(frozen=True)
class VulnFinding:
    device: str
    port: int | None
    cve: str
    source: str                  # 'nvd' | 'oval' | 'vmsa'
    confidence: Confidence       # 'banner' | 'distro' | 'authenticated' | 'product-build' (vmsa)
    cvss: float | None
    kev: bool
    epss: float | None
    status: Literal["vulnerable", "vulnerable, no fix released",
                    "distro-patched, unverified", "possible, version banner only",
                    "client-side flaw, not on this server", "disputed in NVD"] = "vulnerable"
    nuclei_hint: bool = False
    cvss_version: str | None = None   # '4.0' | '3.1' | '3.0' | '2.0'
    warning: str | None = None        # rules 9/10 on a KEV row: why it stays counted
    note: str | None = None           # source 'vmsa' (vmsa.py): the advisory and the build it was matched on
    # NEXT 461: "http-header" when the row's version came from the web server's response (a Server
    # header or a tech entry), None when an nmap version probe named it; the report and the console
    # say the first with their own words ("version seen in the web server's response, exploitability
    # not proven"). disclosed_as is the product text that response named ("PHP 8.4.26").
    disclosed_in: str | None = None
    disclosed_as: str | None = None

    def to_json(self) -> dict:
        out = {"device": self.device, "port": self.port, "cve": self.cve,
               "source": self.source, "confidence": self.confidence, "cvss": self.cvss,
               "kev": self.kev, "epss": self.epss, "status": self.status,
               "nuclei_hint": self.nuclei_hint, "cvss_version": self.cvss_version}
        if self.warning:
            out["warning"] = self.warning
        if self.note:
            out["note"] = self.note
        if self.disclosed_in:
            out["disclosed_in"] = self.disclosed_in
        if self.disclosed_as:
            out["disclosed_as"] = self.disclosed_as
        return out


@dataclass(frozen=True)
class RuledOut:
    """One distro 'fixed' decision: the upstream version is affected, the distro's own
    OVAL row says this build carries the fix in a backport. Other tools still report it,
    so it is kept as the negative that was looked up and decided — never a finding, a
    rule input or a risk."""
    device: str
    port: int | None
    cve: str
    release: str | None            # the release the OVAL row decided it against
    fixed_version: str | None      # the package version that carries the fix
    cvss: float | None
    kev: bool
    epss: float | None
    cvss_version: str | None       # '4.0' | '3.1' | '3.0' | '2.0'

    def to_json(self) -> dict:
        return {"device": self.device, "port": self.port, "cve": self.cve,
                "release": self.release, "fixed_version": self.fixed_version,
                "cvss": self.cvss, "kev": self.kev, "epss": self.epss,
                "cvss_version": self.cvss_version, "status": RULED_OUT, "source": "oval"}


def _sort_key(row: VulnFinding | RuledOut) -> tuple:
    return (row.device, row.port is None, row.port or 0, row.cve)


def analyse_vulns(services: list[ObservedService], store: VulnStore) -> list[VulnFinding]:
    """Banner match, distro match, priority join and hint lookup, with the
    rules in this module's docstring. Sorted by (device, port, cve)."""
    return analyse_vulns_all(services, store)[0]


def analyse_vulns_all(
    services: list[ObservedService], store: VulnStore
) -> tuple[list[VulnFinding], list[RuledOut]]:
    """The same lookup, the 'fixed' decisions kept beside the findings: (findings,
    ruled out), each sorted by (device, port, cve)."""
    banner = match_banner_layer(services, store)
    decisions = {(d.service.device, d.service.port, d.cve_id): d
                 for d in match_distro_layer(services, store, banner)}
    out: dict[tuple, VulnFinding] = {}
    ruled: dict[tuple, RuledOut] = {}
    for b in banner:
        key = (b.service.device, b.service.port, b.cve_id)
        # one key, one decision: only a tcp/udp pair repeats a (device, port, cve), and the tcp row
        # is always first here (`inventory.build` sorts ports by (proto, port), tcp first, and
        # `match_banner` sorts stably), so a repeat is the same CVE heard over the other protocol
        if key in out or key in ruled:
            continue
        if not b.suppressed:
            source, confidence, status = "nvd", "banner", BANNER_ONLY
        else:
            d = decisions.get(key)
            if d is not None and d.decision == "fixed":
                backport = store.get_cve(b.cve_id)
                prio = join_priority(b.cve_id, store)
                ruled[key] = RuledOut(
                    device=b.service.device, port=b.service.port, cve=b.cve_id,
                    release=d.release, fixed_version=d.fixed_version,
                    cvss=backport.cvss_score if backport else None, kev=prio.kev,
                    epss=prio.epss, cvss_version=backport.cvss_version if backport else None)
                continue
            if d is not None and d.decision == "vulnerable":
                source, confidence, status = "oval", "distro", "vulnerable"
            elif d is not None and d.decision == "vulnerable-nofix":
                source, confidence, status = "oval", "distro", NOFIX
            else:
                source, confidence, status = "oval", "banner", UNVERIFIED
        record = store.get_cve(b.cve_id)
        prio = join_priority(b.cve_id, store)
        status, warning = _accuracy(b.service, b.cve_id, record, prio.kev, status)
        out[key] = VulnFinding(
            device=b.service.device, port=b.service.port, cve=b.cve_id, source=source,
            confidence=confidence, cvss=record.cvss_score if record else None,
            kev=prio.kev, epss=prio.epss, status=status,
            nuclei_hint=hint_for(b.cve_id, store) is not None,
            cvss_version=record.cvss_version if record else None, warning=warning,
            disclosed_in=b.service.disclosed_in, disclosed_as=b.service.disclosed_as)
    return sorted(out.values(), key=_sort_key), sorted(ruled.values(), key=_sort_key)


def _accuracy(svc: ObservedService, cve_id: str, record, kev: bool,
              status: str) -> tuple[str, str | None]:
    """Rules 9 and 10 on top of the status rules 1-4 gave: (status, warning). The client-side list
    (rule 9) applies first, an unverified row included: on an SSH server a client-only flaw is apart
    for that reason, not as a distro build nobody decided (NEXT 223). Any other unverified row is
    already apart with its own reason and keeps it. A KEV row is never set apart by these two rules:
    it keeps its status (a banner-only KEV row stays BANNER_ONLY, rule 1; an unverified one stays
    UNVERIFIED) with a warning."""
    if ssh_server(svc) and cve_id in not_server_ids():
        return (status, WARN_NOT_SERVER) if kev else (NOT_SERVER, None)
    if status == UNVERIFIED:
        return status, None
    if is_disputed(record.description if record else None):
        return (status, WARN_DISPUTED) if kev else (DISPUTED, None)
    return status, None


def write_vulns_json(findings: list[VulnFinding], path: Path) -> None:
    """Write a JSON array of to_json() objects, stable-sorted by (device, port, cve)."""
    path = Path(path)
    data = [f.to_json() for f in sorted(findings, key=_sort_key)]
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)
