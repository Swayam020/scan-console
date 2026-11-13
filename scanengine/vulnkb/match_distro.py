"""Distro layer: exact Ubuntu package version from the banner -> OVAL.

An unauthenticated scan has no OS inventory, so the Ubuntu release is taken
from svc.distro_release when it is a loaded release, else inferred from the
exact package version across the loaded releases' OVAL rows, falling back to
the upstream version alone when no release lists that exact build. Anything this
layer cannot decide safely is 'unverified' (never an NVD finding). No network.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from scanengine.vulnkb.match_banner import BannerMatch, application_cpe, parse_cpe
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import VulnStore
from scanengine.vulnkb.versions import debian_version_compare  # re-exported (plan Task 8)

_BANNER = re.compile(
    r"(?:^|[\s_/])(?P<up>\d[0-9A-Za-z.+~]*)\s+Ubuntu[-\s]+(?P<rev>\d[0-9A-Za-z.+~]*)",
    re.IGNORECASE,
)
_EPOCH = re.compile(r"^(\d+):")


@dataclass(frozen=True)
class UbuntuBannerVersion:
    upstream: str            # e.g. '9.9p9'
    debian_revision: str     # e.g. '1ubuntu0.5'
    full: str                # '9.9p9-1ubuntu0.5' (no epoch unless present)
    epoch: str | None


def parse_ubuntu_banner(banner: str) -> UbuntuBannerVersion | None:
    """Parse '<product> <upstream> Ubuntu-<revision>' (the SSH form, also with
    '_' as in 'OpenSSH_9.9p9 Ubuntu-1ubuntu0.5') and nmap's '<upstream> Ubuntu
    <revision>'. None if the Ubuntu revision is absent (e.g. '(Ubuntu)')."""
    m = _BANNER.search(banner or "")
    if not m:
        return None
    up, rev = m.group("up"), m.group("rev")
    return UbuntuBannerVersion(upstream=up, debian_revision=rev, full=f"{up}-{rev}", epoch=None)


# Conservative service / product / CPE-product -> Ubuntu binary package.
# Unknown -> unverified (do not guess). Keys are compared case-insensitively.
# A generic 'http' is deliberately absent (apache2 or nginx?).
UBUNTU_PACKAGE_BY_SERVICE: dict[str, str] = {
    "ssh": "openssh-server",
    "sshd": "openssh-server",
    "openssh": "openssh-server",
    "apache": "apache2",
    "apache2": "apache2",
    "httpd": "apache2",
    "apache httpd": "apache2",
    "http_server": "apache2",   # NVD/nmap CPE product for Apache httpd
    "nginx": "nginx",
}


def resolve_ubuntu_package(svc: ObservedService) -> str | None:
    """svc.package if set. Else the CPE product and the banner's leading
    product words: if they map to exactly one package, that one; if they are
    present but unmapped or disagree, None. The nmap service name is used
    only when neither a CPE nor a banner product word is available."""
    if svc.package:
        return svc.package
    keys: list[str] = []
    cpe = application_cpe(svc)
    parsed = parse_cpe(cpe) if cpe else None
    if parsed is not None:
        keys.append(parsed.product)
    words = re.findall(r"[a-z][a-z0-9]*", (svc.banner or "").lower().replace("_", " "))[:2]
    if words:
        keys += [" ".join(words), words[0]] if len(words) == 2 else [words[0]]
    mapped = {UBUNTU_PACKAGE_BY_SERVICE[k] for k in keys if k in UBUNTU_PACKAGE_BY_SERVICE}
    if len(mapped) == 1:
        return mapped.pop()
    if mapped or keys:
        return None
    return UBUNTU_PACKAGE_BY_SERVICE.get((svc.service or "").lower())


def infer_ubuntu_release(store: VulnStore, package: str, parsed: UbuntuBannerVersion) -> str | None:
    """The exact package version (full, epoch-prefixed, or the bare Ubuntu
    revision) looked up across the loaded releases' OVAL rows: exactly one
    release -> its codename, none or several -> None.

    Only when NO release records that exact version (an empty list) does the
    upstream version alone get a look (releases_with_package_upstream), the
    Ubuntu revision ignored: a banner revision no release lists (a -security
    or proposed build) can still place the host when exactly one loaded release
    carries that upstream version. Anything else — no release, or several — is
    None, which the caller turns into 'unverified'."""
    releases = store.releases_with_package_version(package, parsed.full)
    if not releases:
        releases = store.releases_with_package_upstream(package, parsed.upstream)
    return releases[0] if len(releases) == 1 else None


def _with_epoch(observed: str, fixed: str) -> str:
    # A banner never shows the epoch; assume the package's own (from the fix).
    m = _EPOCH.match(fixed)
    return f"{m.group(1)}:{observed}" if m and not _EPOCH.match(observed) else observed


@dataclass(frozen=True)
class DistroDecision:
    service: ObservedService
    cve_id: str
    decision: Literal["vulnerable", "vulnerable-nofix", "fixed", "unverified"]
    fixed_version: str | None
    release: str | None = None   # the release used, or None if unverified


def _loaded_releases(store: VulnStore, package: str) -> set[str]:
    return {r.release for r in store.iter_oval_for_package_all_releases(package)}


def decide_ubuntu(svc: ObservedService, cve_id: str, store: VulnStore) -> DistroDecision:
    """Steps 1-4 of match_distro_layer for one (Ubuntu service, CVE)."""
    def unverified() -> DistroDecision:
        return DistroDecision(service=svc, cve_id=cve_id, decision="unverified",
                              fixed_version=None, release=None)

    package = resolve_ubuntu_package(svc)
    if package is None:
        return unverified()
    parsed = parse_ubuntu_banner(svc.banner)
    if parsed is None:
        return unverified()
    if svc.distro_release and svc.distro_release in _loaded_releases(store, package):
        release = svc.distro_release
    else:
        release = infer_ubuntu_release(store, package, parsed)
    if release is None:
        return unverified()
    row = store.get_oval(release, package, cve_id)
    if row is not None and row.status == "vulnerable-nofix":
        # an existence-only test in a vulnerability definition: affected, no fix released
        # (the reviewer Q2, 22:10 IST): a positive, at distro confidence, with no fixed version
        return DistroDecision(svc, cve_id, "vulnerable-nofix", None, release)
    if row is None or row.status != "vulnerable":
        # an 'unverified' row has no version evidence (no <evr> / no state): never a
        # distro-confidence positive (fix wave 3 item 4)
        return unverified()
    if row.fixed_version is None:
        return DistroDecision(svc, cve_id, "vulnerable", None, release)
    observed = _with_epoch(parsed.full, row.fixed_version)
    if debian_version_compare(observed, row.fixed_version) < 0:
        return DistroDecision(svc, cve_id, "vulnerable", row.fixed_version, release)
    return DistroDecision(svc, cve_id, "fixed", row.fixed_version, release)


def match_distro_layer(
    services: list[ObservedService],
    store: VulnStore,
    banner_matches: list[BannerMatch],
    sources: list | None = None,
) -> list[DistroDecision]:
    """Dispatch to sources (default: [UbuntuOvalSource()]). Each source decides
    the services whose banner names its distro, for every CVE the NVD layer
    associated with the upstream CPE/version (suppressed matches included).
    Any suppressed match no source decided (Debian, el7, ... in M5b: no
    Debian/RHEL OVAL yet) is 'unverified'. Sorted by (device, port, cve)."""
    from scanengine.vulnkb.distro_sources import UbuntuOvalSource

    sources = sources if sources is not None else [UbuntuOvalSource()]
    decided: dict[tuple, DistroDecision] = {}
    for source in sources:
        for d in source.match(services, store, banner_matches):
            decided.setdefault((d.service.device, d.service.port, d.cve_id), d)
    for b in banner_matches:
        key = (b.service.device, b.service.port, b.cve_id)
        if b.suppressed and key not in decided:
            decided[key] = DistroDecision(b.service, b.cve_id, "unverified", None, None)
    return sorted(decided.values(),
                  key=lambda d: (d.service.device, d.service.port or 0, d.cve_id))
