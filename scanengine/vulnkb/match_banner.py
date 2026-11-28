"""Banner layer: nmap CPE + version -> NVD CPE configurations.

Confidence is not assigned here (Task 11 assigns 'banner' to unsuppressed
matches only, never 'confirmed'). A banner that names a distro is never
reported from NVD: its matches come back suppressed for the distro layer.
No network.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import groupby

from scanengine.vulnkb.observe import ObservedService, banner_names_distro
from scanengine.vulnkb.store import CpeMatch, VulnStore
from scanengine.vulnkb.versions import upstream_compare, version_in_range

_SPLIT = re.compile(r"(?<!\\):")
_UNESCAPE = re.compile(r"\\(.)")
_ANY = {"*", ""}
_NA = "-"


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str     # '' when absent / ANY
    update: str      # '' when absent / ANY


def parse_cpe(text: str) -> Cpe | None:
    """CPE 2.3 formatted string or CPE 2.2 URI (as nmap emits) -> fields,
    lower-cased and unescaped. None if it is not a CPE."""
    if text.startswith("cpe:2.3:"):
        fields = _SPLIT.split(text)[2:]
    elif text.startswith("cpe:/"):
        fields = _SPLIT.split(text[5:])
    else:
        return None
    fields = [_UNESCAPE.sub(r"\1", f).lower() for f in fields] + [""] * 5
    part, vendor, product, version, update = fields[:5]
    if part not in ("a", "o", "h") or not vendor or not product:
        return None
    return Cpe(part, vendor, product, "" if version in _ANY else version,
               "" if update in _ANY else update)


def _criteria_version(c: Cpe) -> str:
    # NVD sometimes splits "8.9p1" into version "8.9" + update "p1".
    if c.version and c.update and c.update != _NA and re.fullmatch(r"[a-z]+\d*", c.update):
        return c.version + c.update
    return c.version


def cpe_match_hits(match: CpeMatch, cpe: Cpe, version: str | None) -> bool:
    """Does an observed CPE (+ version) satisfy one NVD cpeMatch entry?
    With version None the entry's version is not checked (platform context)."""
    crit = parse_cpe(match.criteria)
    if crit is None or (crit.part, crit.vendor, crit.product) != (cpe.part, cpe.vendor, cpe.product):
        return False
    if version is None:
        return True
    if crit.version == _NA:
        return False
    bounded = any((match.version_start_including, match.version_start_excluding,
                   match.version_end_including, match.version_end_excluding))
    if crit.version:
        if upstream_compare(version, _criteria_version(crit)) != 0:
            return False
    return not bounded or version_in_range(
        version,
        start_including=match.version_start_including,
        start_excluding=match.version_start_excluding,
        end_including=match.version_end_including,
        end_excluding=match.version_end_excluding,
    )


def evaluate_nvd_configuration(
    matches: list[CpeMatch],
    cpe: str,
    version: str,
    *,
    context_cpes: tuple[str, ...] = (),
) -> bool:
    """True if this CPE+version satisfies one CVE's NVD configuration tree.

    - Node: OR = any child entry hits, AND = every child hits; negate inverts.
    - Configuration: operator AND = every node true, else any node true.
    - Entries with vulnerable=True must be hit by the observed CPE+version.
      Entries with vulnerable=False are platform context ("runs on X"): they
      are hit only by another CPE observed on the same service
      (context_cpes, version not checked). With no such evidence an AND
      configuration that needs a platform does not match (conservative).
    - The result is True only if some configuration is true AND at least one
      vulnerable=True entry in it was hit by the observed CPE."""
    primary = parse_cpe(cpe)
    if primary is None or not version:
        return False
    context = [c for c in (parse_cpe(t) for t in context_cpes) if c is not None]
    ordered = sorted(matches, key=lambda m: (m.config_index, m.node_index))
    for _config, config_rows in groupby(ordered, key=lambda m: m.config_index):
        config_rows = list(config_rows)
        node_results: list[bool] = []
        vulnerable_hit = False
        for _node, node_rows in groupby(config_rows, key=lambda m: m.node_index):
            node_rows = list(node_rows)
            hits = []
            node_vulnerable_hit = False
            for m in node_rows:
                if m.vulnerable:
                    hit = cpe_match_hits(m, primary, version)
                    node_vulnerable_hit = node_vulnerable_hit or (hit and not m.negate)
                else:
                    hit = any(cpe_match_hits(m, c, None) for c in context)
                hits.append(hit)
            operator = (node_rows[0].operator or "OR").upper()
            result = all(hits) if operator == "AND" else any(hits)
            negate = node_rows[0].negate
            node_true = not result if negate else result
            node_results.append(node_true)
            # only a node that evaluated true, and is not negated, can carry the vulnerable hit
            # (fix wave 3 item 6): a hit inside a false node is not evidence
            if node_true and not negate and node_vulnerable_hit:
                vulnerable_hit = True
        parent = (config_rows[0].parent_operator or "OR").upper()
        ok = all(node_results) if parent == "AND" else any(node_results)
        if ok and vulnerable_hit:
            return True
    return False


@dataclass(frozen=True)
class BannerMatch:
    service: ObservedService
    cve_id: str
    suppressed: bool
    suppression_reason: str | None  # 'distro-named-banner' or None


def application_cpe(svc: ObservedService) -> str | None:
    """Prefer svc.cpe; else the first cpes entry with an application prefix
    (cpe:/a: or cpe:2.3:a:); else None. OS-only CPEs are not a banner-layer
    product match."""
    if svc.cpe:
        return svc.cpe
    for text in svc.cpes:
        if text.startswith("cpe:/a:") or text.startswith("cpe:2.3:a:"):
            return text
    return None


def _comparable(version: str | None) -> str | None:
    # A version must start with a number (finding #2, 28 Nov): upstream_compare sorts a word
    # before any number, so "for_Windows_9.5" (nmap's Win32-OpenSSH) read as older than every
    # bound and matched every "OpenSSH before X" CVE back to 2003. A word-led version is no
    # version here: no banner match (fail closed, as for a service with no version at all).
    return version if version and version[0].isdigit() else None


def service_version(svc: ObservedService, cpe: str) -> str | None:
    """svc.version if set, else the CPE's own version field (nmap puts the
    version in the CPE, e.g. cpe:/a:acme:widget:1.2.3). None unless it starts
    with a number (a word-led version cannot be compared to NVD bounds)."""
    if svc.version:
        return _comparable(svc.version.split()[0])
    parsed = parse_cpe(cpe)
    if parsed is None or not parsed.version or parsed.version == _NA:
        return None
    return _comparable(parsed.version + (parsed.update if parsed.update and parsed.update != _NA else ""))


def match_banner_layer(services: list[ObservedService], store: VulnStore) -> list[BannerMatch]:
    """For each service with an application CPE and a version, look up NVD
    configurations naming that vendor:product and evaluate each CVE's whole
    tree. A distro-named banner gives suppressed=True ('distro-named-banner')
    for the distro layer. No version -> nothing (never from a product name
    alone; an unauthenticated Windows host exposing no patch level gets no
    finding here, that is the M6 credentialed question). Sorted by
    (device, port, cve)."""
    out: list[BannerMatch] = []
    for svc in services:
        cpe = application_cpe(svc)
        if cpe is None:
            continue
        parsed = parse_cpe(cpe)
        version = service_version(svc, cpe)
        if parsed is None or not version:
            continue
        context = tuple(c for c in svc.cpes if c != cpe)
        suppressed = banner_names_distro(svc)
        cve_ids = sorted({m.cve_id for m in store.iter_cpe_matches_for_product(parsed.vendor,
                                                                              parsed.product)})
        for cve_id in cve_ids:
            record = store.get_cve(cve_id)
            if record is None or record.rejected:
                continue
            tree = list(store.iter_cpe_matches_for_cve(cve_id))
            if not evaluate_nvd_configuration(tree, cpe, version, context_cpes=context):
                continue
            out.append(BannerMatch(service=svc, cve_id=cve_id, suppressed=suppressed,
                                   suppression_reason="distro-named-banner" if suppressed else None))
    out.sort(key=lambda b: (b.service.device, b.service.port or 0, b.cve_id))
    return out
