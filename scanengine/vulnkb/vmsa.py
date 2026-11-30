"""HYPERVISOR-CHECK-30N step 5c (plan v4 §7, §10 §7): VMware security advisories (VMSA) by fixed build, matched against
the build a confirmed ESXi host gave in its own answer to the one hypervisor read.

`vmsa_builds.yml` beside this file is a local reviewed table, in the style of not_server.yml: every entry needs a
source and a done review ("pending" is refused), and an entry that is not well formed is refused by number with the
reason, never guessed. Local and deterministic: no network fetch for advisory data.

Two tiers (step 5e, HV-BUILD-LIKELY-30N, plan v4.1/v4.2). LIKELY (confidence 'product-build', status 'vulnerable') only
when the host's build is in the KB 316595 build list (`builds:`) on the host's own branch, which gives its update line,
and is below the fixed build of an entry for that same line; the engine's existing likely-tier rules apply, with no cap
and no lift. Anything short of that stays BANNER level as step 5c built it (source 'vmsa', confidence 'banner', status
BANNER_ONLY, "possible", VULN-ACCURACY-29N): an entry with no line (below its fixed build), or a build missing from the
list (or listed on another branch: fail closed), flagged only when below the advisory's LOWEST fixed build on the branch. KEV, EPSS and CVSS come from
the local KB by CVE id, never from this table. Only ESXi is matched: vCenter waits on its build KB (§10 §7 SHOULD) and
Proxmox on version data; a device with no clean numeric build, another branch, or any read but a confirmed ESXi one
gives no row. A vmsa row skips model.py's NVD-text rules (not_server, disputed): a CVE the vendor's own advisory names
is not a disputed NVD match. The `note` is data only until step 5d's words render it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.vulnkb.model import BANNER_ONLY, VulnFinding

PRODUCT_BUILD = "product-build"          # step 5e: the exact build from the product's own answer (pen 30 Nov)
LIKELY_STATUS = "vulnerable"
VMSA_FILE = Path(__file__).resolve().parent / "vmsa_builds.yml"
PRODUCTS = ("esxi", "vcenter")
WORKAROUNDS = ("none", "disable SLP")
KEYS = {"vmsa", "cve", "product", "branch", "fixed_build", "workaround", "source", "review", "line"}
BUILD_KEYS = {"build", "branch", "line", "source", "review"}
# an update line as KB 316595 names it, on its branch: "8.0 GA", "8.0 U2", "8.0 U1d"; group 1 is the branch
_LINE = re.compile(r"\A(\d+\.\d+) (?:GA|U\d+)\Z")   # the update stream; never a patch letter (review 7d987276 S1)
ESXI_PORT = 443
SLP_PORT = 427
_CVE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z")
_VMSA = re.compile(r"\AVMSA-\d{4}-\d{4}(?:\.\d+)?\Z")
# a review that is not done: refused at load (review f86352c6 SHOULD-4)
NOT_REVIEWED = ("pending", "todo", "unreviewed", "tbd")
_BRANCH = re.compile(r"\A\d+\.\d+\Z")
_BUILD = re.compile(r"\A\d{1,12}\Z")
_VERSION = re.compile(r"\A(\d+)\.(\d+)(?:\.\d+)*\Z")


@dataclass(frozen=True)
class Entry:
    vmsa: str
    cves: tuple[str, ...]
    product: str
    branch: str
    fixed_build: int
    workaround: str
    source: str
    review: str
    line: str | None = None              # step 5e: the update line this fixed_build is for; None = 5c's whole branch


@dataclass(frozen=True)
class Table:
    entries: tuple[Entry, ...]
    errors: list[str]
    builds: dict = field(default_factory=dict)     # step 5e: KB 316595, build -> (branch, line)


def _done(raw: dict) -> None:
    for key in ("source", "review"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ValueError(f"{key} must be a non-blank string")
    if raw["review"].strip().lower().startswith(NOT_REVIEWED):
        raise ValueError("review is not done")


def _line(raw: dict) -> str:
    line = raw.get("line")
    m = _LINE.match(line) if isinstance(line, str) else None
    if m is None or m.group(1) != raw.get("branch"):
        raise ValueError("line must be an update line on the branch, like \"8.0 U2\"")
    return line


def _entry(raw) -> Entry:
    """One entry, or ValueError with the reason."""
    if not isinstance(raw, dict):
        raise ValueError("not a mapping")
    extra = sorted(set(raw) - KEYS, key=str)
    if extra:
        raise ValueError(f"unknown key {extra[0]!r}")
    if not isinstance(raw.get("vmsa"), str) or not raw["vmsa"].strip():
        raise ValueError("vmsa must be a non-blank string")
    _done(raw)
    if not _VMSA.match(raw["vmsa"].strip()):
        raise ValueError("vmsa must be an advisory id like VMSA-2024-0006")
    cves = raw.get("cve")
    if not isinstance(cves, list) or not cves or not all(isinstance(c, str) and _CVE.match(c) for c in cves):
        raise ValueError("cve must be a non-empty list of CVE ids")
    if raw.get("product") not in PRODUCTS:
        raise ValueError(f"product must be one of {', '.join(PRODUCTS)}")
    if not isinstance(raw.get("branch"), str) or not _BRANCH.match(raw["branch"]):
        raise ValueError("branch must be a string like \"8.0\"")
    build = raw.get("fixed_build")
    if type(build) is not int or build <= 0:
        raise ValueError("fixed_build must be a positive whole number")
    if raw.get("workaround") not in WORKAROUNDS:
        raise ValueError(f"workaround must be one of {', '.join(WORKAROUNDS)}")
    line = _line(raw) if "line" in raw else None
    return Entry(raw["vmsa"].strip(), tuple(cves), raw["product"], raw["branch"], build, raw["workaround"],
                 raw["source"].strip(), raw["review"].strip(), line)


def _build_row(raw) -> tuple[int, str, str]:
    """One KB 316595 row (build, branch, line), or ValueError with the reason."""
    if not isinstance(raw, dict):
        raise ValueError("not a mapping")
    extra = sorted(set(raw) - BUILD_KEYS, key=str)
    if extra:
        raise ValueError(f"unknown key {extra[0]!r}")
    _done(raw)
    build = raw.get("build")
    if type(build) is not int or build <= 0:
        raise ValueError("build must be a positive whole number")
    if not isinstance(raw.get("branch"), str) or not _BRANCH.match(raw["branch"]):
        raise ValueError("branch must be a string like \"8.0\"")
    return build, raw["branch"], _line(raw)


def _builds(path, rows, errors: list) -> dict:
    """The build list; a row not well formed is refused by number, a build listed twice is refused both times."""
    if not isinstance(rows, list):
        errors.append(f"{path}: builds must be a list")
        return {}
    loaded = []
    for i, raw in enumerate(rows, start=1):
        try:
            loaded.append(_build_row(raw))
        except ValueError as exc:
            errors.append(f"{path}: build row {i}: {exc}")
    seen = [b for b, _, _ in loaded]
    for b in sorted({b for b in seen if seen.count(b) > 1}):
        errors.append(f"{path}: build {b} is listed more than once")
    return {b: (branch, line) for b, branch, line in loaded if seen.count(b) == 1}


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a repeated key in one mapping (PyYAML lets the last one win silently)."""


def _no_repeats(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=deep) for k, _ in node.value]
    repeated = sorted({str(k) for k in keys if keys.count(k) > 1})
    if repeated:
        raise yaml.constructor.ConstructorError(None, None, f"repeated key {repeated[0]!r}", node.start_mark)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_repeats)


def load(path: Path = VMSA_FILE) -> Table:
    """The table, every refused entry named by its number (1-based) with the reason; a file that cannot be read or is
    not a table loads nothing, with the reason. A repeated key anywhere refuses the whole file; two entries for one
    (vmsa, product, branch, line) are all refused, and so are all entries of an advisory and branch when one of them
    has no line beside another. Never raises."""
    try:
        doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_StrictLoader)   # noqa: S506 - SafeLoader
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        why = getattr(exc, "problem", None) or type(exc).__name__
        return Table((), [f"{path}: cannot be read ({why})"])
    if not isinstance(doc, dict) or not isinstance(doc.get("entries", []), list) or "entries" not in doc:
        return Table((), [f"{path}: not a table (a mapping with an entries list)"])
    loaded, errors = [], []
    for i, raw in enumerate(doc["entries"] or [], start=1):
        try:
            loaded.append((i, _entry(raw)))
        except ValueError as exc:
            errors.append(f"{path}: entry {i}: {exc}")
    keys = [(e.vmsa, e.product, e.branch, e.line) for _, e in loaded]
    groups = [k[:3] for k in keys]
    entries = []
    for i, e in loaded:
        key = (e.vmsa, e.product, e.branch, e.line)
        if keys.count(key) > 1 or (groups.count(key[:3]) > 1 and any(k[:3] == key[:3] and k[3] is None for k in keys)):
            errors.append(f"{path}: entry {i}: {e.vmsa} {e.product} {e.branch}"
                          f"{' ' + e.line if e.line else ''} is listed more than once")
        else:
            entries.append(e)
    return Table(tuple(entries), errors, _builds(path, doc.get("builds") or [], errors))


def _esxi_build(device: dict) -> tuple[str, int] | None:
    """(branch, build) of a device whose hypervisor read confirmed ESXi with a clean version and numeric build."""
    from scanengine.rules import is_esxi              # noqa: PLC0415 - rules imports the vulnkb model
    if not is_esxi(device):
        return None
    product = device["hypervisor"]["product"]
    version, build = product.get("version"), product.get("build")
    if not isinstance(version, str) or not isinstance(build, str):
        return None
    m = _VERSION.match(version.strip())
    if m is None or not _BUILD.match(build.strip()):
        return None
    return f"{m.group(1)}.{m.group(2)}", int(build.strip())


def match(devices: list[dict], table: Table, store) -> list[VulnFinding]:
    """One row per (device, CVE): likely when the build is listed on the host's branch and below its own line's fixed
    build; otherwise banner level (an entry with no line, or a build not in the list, or listed on a line the advisory
    has no entry for (review 7d987276 S1), below the advisory's lowest fixed build on the branch). A likely row wins over a banner one for the same CVE."""
    out: dict[tuple, VulnFinding] = {}
    for device in devices:
        got = _esxi_build(device)
        if got is None:
            continue
        branch, build = got
        listed = table.builds.get(build)
        line = listed[1] if listed is not None and listed[0] == branch else None   # another branch: fail closed
        slp_seen = any(p.get("port") == SLP_PORT and p.get("proto", "tcp") == "tcp" and not p.get("unconfirmed")
                       for p in device.get("ports") or [])     # review f86352c6 SHOULD-3: confirmed TCP only
        on_branch = [e for e in table.entries if e.product == "esxi" and e.branch == branch]
        for e in on_branch:
            if e.line is None:
                if build >= e.fixed_build:
                    continue
                likely, note = False, f"{e.vmsa}: build {build} is below the fixed build {e.fixed_build} (ESXi {e.branch})"
            elif line is not None and any(x.vmsa == e.vmsa and x.line == line for x in on_branch):
                if e.line != line or build >= e.fixed_build:
                    continue
                likely, note = True, f"{e.vmsa}: build {build} (ESXi {line}) is below the fixed build {e.fixed_build}"
            else:
                # not in the build list, or listed on a line this advisory has no entry for (review 7d987276 S1): the
                # 5c floor rule, possible only
                floor = min(x.fixed_build for x in on_branch if x.vmsa == e.vmsa)
                if build >= floor:
                    continue
                why = ("is not in the build list" if line is None else
                       f"(ESXi {line}) has no fixed build listed for its line")
                likely, note = False, (f"{e.vmsa}: build {build} {why}; it is below the lowest fixed build {floor} "
                                       f"for ESXi {e.branch}")
            if e.workaround == "disable SLP" and not slp_seen:
                note += "; workaround may be in place: 427 not seen open"
            for cve in e.cves:
                key = (device["id"], cve)
                if key in out and (out[key].confidence == PRODUCT_BUILD or not likely):
                    continue
                rec = store.get_cve(cve)
                epss = store.get_epss(cve)
                out[key] = VulnFinding(device=device["id"], port=ESXI_PORT, cve=cve, source="vmsa",
                                       confidence=PRODUCT_BUILD if likely else "banner",
                                       cvss=getattr(rec, "cvss_score", None),
                                       kev=bool(store.is_kev(cve)), epss=epss.score if epss else None,
                                       status=LIKELY_STATUS if likely else BANNER_ONLY,
                                       cvss_version=getattr(rec, "cvss_version", None), note=note)
    return [out[k] for k in sorted(out)]
