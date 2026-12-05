"""Ubuntu OVAL/USN fetcher: stream-parse into the local store.

OVAL version mapping (documented for Task 8):
- A vulnerability/patch definition is used only when every referenced
  criterion can be resolved to a linux dpkginfo_test / object / state.
- Package names come from the dpkginfo_object <name>: either literal text,
  or (as Canonical's real feeds do) a var_ref to a <constant_variable>
  whose <value> children list the source package's binary packages. One
  row is stored per binary package.
- When the matching dpkginfo_state has an <evr operation="less than">,
  that evr is the fixed_version (a Debian/Ubuntu version). A leading
  epoch of ``0:`` is stripped; a non-zero epoch is kept. This is a
  "still vulnerable below this version" test; status is ``vulnerable``.
  Several <evr> in a state, several criteria for one package, or several
  definitions for one (package, CVE): the HIGHEST fix (dpkg order) wins.
- A test with an object and no state_ref (an existence check) in a
  class="vulnerability" definition means "affected, no fix released": status
  ``vulnerable-nofix``, fixed_version None (counted as nofix_rows); the distro
  layer reports it as "vulnerable, no fix released" at distro confidence.
- A state with no <evr> (or a no-state test in a patch definition) has no
  version evidence: status ``unverified`` (counted), never a positive.
- Only class vulnerability/patch is used; a definition marked deprecated
  (attribute or metadata status) or rejected is skipped (counted). An
  extend_definition is not evaluated, so the definition is dropped as
  uninterpretable, except the release applicability check (applicability_
  check="true" to an inventory definition in the same feed).
- Any other evr operation, unresolved test, or missing package name drops
  the definition (counted) — we do not guess a fixed_version.
- Each import replaces what that (release, kind) held before, in one
  transaction, so a withdrawn definition disappears. A feed that yields no
  interpretable row at all is refused: the old rows and meta stay, and the
  feed counts as failed for that release (NEXT 452).
- USN ids are taken from metadata references with source="USN" (and are
  expected when kind=="usn"). CVE ids come from source="CVE" references.

No shell, no bunzip2 subprocess. The stream must already be decompressed
(or wrapped with open_bzip2_stream / capping_reader).
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from scanengine.vulnkb.extract import (
    OVAL_MAX_UNCOMPRESSED_BYTES,
    open_bzip2_stream,
)
from scanengine.vulnkb.http import (
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
    HttpGetResult,
    NetworkDisabledError,
    clean_etag,
    clean_http_date,
    condition_kwargs,
    unchanged_meta,
    validator_url,
)
from scanengine.vulnkb.memory import rss_bytes
from scanengine.vulnkb.store import FeedMeta, OvalPackageState, VulnStore, highest_fix

DEFAULT_UBUNTU_RELEASES: tuple[str, ...] = (
    "focal",   # 20.04 LTS
    "jammy",   # 22.04 LTS
    "noble",   # 24.04 LTS
)

OVAL_MAX_BZ2_BYTES = 20 * 1024 * 1024
# Re-exported: 512 MiB hard cap (no META size on these feeds). Raised from 256 MiB with Swayam's
# OK (coord 21:17 IST) only together with the RSS abort below: jammy/noble cve feeds exceed 256.
OVAL_MAX_UNCOMPRESSED_BYTES = OVAL_MAX_UNCOMPRESSED_BYTES
RSS_LIMIT_BYTES = 1536 * 1024 * 1024    # 1.5 GiB hard abort, the same limit as nvd.py
# NEXT 518: a definition counts only with a canonical CVE id (sequence at most 8 digits, the
# upper bound NEXT 537 chose; 7-digit sequences are assigned, 8 are kept); a feed keeps its rows
# only when it carries at least half the (release, kind) rows the store already held for it.
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,8}")

OVAL_LICENSE_NAME = "Attribution-ShareAlike 4.0 International"
OVAL_ATTRIBUTION = (
    "Licence: Attribution-ShareAlike 4.0 International (Creative Commons). "
    "Licence URI: https://security-metadata.canonical.com/oval/LICENSE. "
    "Copyright: Canonical Ltd. "
    "Licensed material: https://security-metadata.canonical.com/oval/"
)
LICENSE_MAX_BYTES = 1024 * 1024


class OvalFormatError(ValueError):
    """A downloaded OVAL feed yielded no interpretable definitions. The import is refused: the
    feed's previous rows and its meta row are left as they were (NEXT 452).
    empty_feed: the file carried no definition at all (a brand-new release's feed may be
    legitimately empty). A malformed, uninterpretable or floor-refused file is not that case."""

    def __init__(self, message: str, *, empty_feed: bool = False) -> None:
        super().__init__(message)
        self.empty_feed = empty_feed


def _local(tag: str) -> str:
    if tag.startswith("{"):
        return tag.rsplit("}", 1)[-1]
    return tag


def _attr(elem: ET.Element, name: str) -> str | None:
    if name in elem.attrib:
        return elem.attrib[name]
    for key, value in elem.attrib.items():
        if _local(key) == name:
            return value
    return None


def _text(elem: ET.Element | None) -> str | None:
    if elem is None or elem.text is None:
        return None
    text = elem.text.strip()
    return text or None


def _normalize_evr(evr: str) -> str:
    if evr.startswith("0:"):
        return evr[2:]
    return evr


def _children(elem: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in elem.iter() if _local(child.tag) == name]


def _first(elem: ET.Element, name: str) -> ET.Element | None:
    for child in elem.iter():
        if _local(child.tag) == name:
            return child
    return None


_EVALUABLE_CLASSES = frozenset({"vulnerability", "patch"})
_DEAD_STATUSES = frozenset({"deprecated", "rejected"})
_SECTIONS = frozenset({"definitions", "tests", "objects", "states", "variables"})
RSS_CHECK_EVERY = 1000      # elements between rss_bytes() checks


@dataclass
class OvalImportStats:
    """What one (release, kind) import did (fix wave 3 items 4 and 9)."""
    release: str | None = None
    kind: str | None = None
    rows: int = 0                     # (package, cve) rows the file produced; on a refusal the
                                      # refused file's count (the store keeps the old rows)
    nofix_rows: int = 0               # existence-only test in a vulnerability definition:
                                      # 'vulnerable-nofix' (affected, no fix released)
    unverified_rows: int = 0          # a state with no <evr> or another shape we cannot
                                      # evaluate: 'unverified', never a positive
    dropped_uninterpretable: int = 0  # unresolvable test/object/state/variable, other evr op,
                                      # no criterion, or a non-applicability extend_definition
    skipped_definitions: int = 0      # class not vulnerability/patch, or deprecated/rejected
    peak_rss_bytes: int = 0
    refused: str | None = None        # set when the import was refused (NEXT 452): the reason.
                                      # The old rows and meta stay; update.py prints it in the note.


# (cve_ids, usn_id, test_refs, extends) where extends = ((definition_ref, applicability), ...)
_Definition = tuple[tuple[str, ...], str | None, tuple[str, ...], tuple[tuple[str, bool], ...],
                    str]          # ... , class ('vulnerability' | 'patch')


def _is_dead(elem: ET.Element, metadata: ET.Element | None) -> bool:
    if (_attr(elem, "deprecated") or "").lower() == "true":
        return True
    if metadata is None:
        return False
    return any((_text(s) or "").lower() in _DEAD_STATUSES for s in _children(metadata, "status"))


def _collect_definition(elem: ET.Element) -> _Definition | str | None:
    """A compact tuple, "skip" (class or status says do not use it), "drop" (it names CVEs but
    has no criterion), "bad-cve" (it names CVE references but none canonical), or None (no CVE
    reference: nothing to store)."""
    metadata = _first(elem, "metadata")
    if (_attr(elem, "class") or "").lower() not in _EVALUABLE_CLASSES or _is_dead(elem, metadata):
        return "skip"
    cve_ids: list[str] = []
    usn_ids: list[str] = []
    had_cve_ref = False
    if metadata is not None:
        for ref in _children(metadata, "reference"):
            source = (_attr(ref, "source") or "").upper()
            ref_id = _attr(ref, "ref_id")
            if not ref_id:
                continue
            # NEXT 518: only a canonical CVE id can key a row; a malformed reference id is
            # not a row at all (a definition left with none is dropped below).
            if source == "CVE":
                had_cve_ref = True
                if _CVE_ID.fullmatch(ref_id):
                    cve_ids.append(ref_id)
            elif source == "USN":
                usn_ids.append(ref_id)
    if not cve_ids:
        # NEXT 518 (F8): tell a file of malformed CVE ids from one with no CVE reference at all.
        return "bad-cve" if had_cve_ref else None
    test_refs = tuple(ref for criterion in _children(elem, "criterion")
                      if (ref := _attr(criterion, "test_ref")))
    extends = tuple((_attr(e, "definition_ref") or "",
                     (_attr(e, "applicability_check") or "").lower() == "true")
                    for e in _children(elem, "extend_definition"))
    if not test_refs:
        return "drop"
    return (tuple(cve_ids), usn_ids[0] if usn_ids else None, test_refs, extends,
            (_attr(elem, "class") or "").lower())


def _package_and_fix(
    test_id: str,
    *,
    tests: dict[str, tuple[str | None, str | None]],
    objects: dict[str, tuple[str, str]],
    states: dict[str, list[tuple[str | None, str | None]]],
    variables: dict[str, list[str]],
) -> tuple[list[str], str | None, bool] | None:
    """(binary packages, fixed_version, existence_only) or None if the test is not
    interpretable (unknown test/object/state/variable, or an evr operation other than "less
    than"). existence_only: the test has no state_ref, i.e. "the package is installed"; in a
    class="vulnerability" definition that is "affected, no fix released" (the reviewer Q2, 22:10 IST).
    fixed_version None with existence_only False is a state with no <evr>: no version
    evidence, stored 'unverified'. A state with several <evr> keeps the highest (dpkg order)."""
    if test_id not in tests:
        return None
    object_ref, state_ref = tests[test_id]
    if not object_ref or object_ref not in objects:
        return None
    kind, value = objects[object_ref]
    names = [value] if kind == "name" else variables.get(value, [])
    if not names:
        return None
    if not state_ref:
        return names, None, True
    if state_ref not in states:
        return None
    fixed: str | None = None
    for operation, evr in states[state_ref]:
        if evr is None:
            continue
        if (operation or "").replace("_", " ").lower() != "less than":
            return None
        fixed = highest_fix(fixed, _normalize_evr(evr))
    return names, fixed, False


def _check_rss(limit: int, stats: OvalImportStats) -> None:
    now = rss_bytes()
    stats.peak_rss_bytes = max(stats.peak_rss_bytes, now)
    if now > limit:
        raise MemoryError(f"process RSS {now} exceeds {limit} during the OVAL import")


def _collect_section_element(
    elem: ET.Element,
    *,
    objects: dict[str, tuple[str, str]],
    variables: dict[str, list[str]],
    states: dict[str, list[tuple[str | None, str | None]]],
    tests: dict[str, tuple[str | None, str | None]],
    definitions: list[_Definition],
    inventory: set[str],
    stats: OvalImportStats,
) -> bool:
    """Reduce one element directly under a section into the lookup tables: a dpkginfo object
    (package name or variable ref), a constant_variable's values, a dpkginfo state's evr
    operations, a dpkginfo test's object/state refs, or a definition (its id into `inventory`
    when it is an inventory definition; its compact tuple into `definitions`, or a count in
    `stats` when it is skipped or uninterpretable). Returns True when a definition named CVE
    references but none canonical (the caller's bad_cve flag), False otherwise."""
    tag = _local(elem.tag)
    ident = _attr(elem, "id")
    if tag == "dpkginfo_object" and ident:
        name_elem = _first(elem, "name")
        name = _text(name_elem)
        var_ref = _attr(name_elem, "var_ref") if name_elem is not None else None
        if name:
            objects[ident] = ("name", name)
        elif var_ref:
            objects[ident] = ("var", var_ref)
    elif tag == "constant_variable" and ident:
        values = [v for child in elem if _local(child.tag) == "value"
                  if (v := _text(child))]
        if values:
            variables[ident] = values
    elif tag == "dpkginfo_state" and ident:
        states[ident] = [(_attr(e, "operation"), _text(e)) for e in _children(elem, "evr")]
    elif tag == "dpkginfo_test" and ident:
        object_ref = None
        state_ref = None
        for child in list(elem):
            child_tag = _local(child.tag)
            if child_tag == "object":
                object_ref = _attr(child, "object_ref")
            elif child_tag == "state":
                state_ref = _attr(child, "state_ref")
        tests[ident] = (object_ref, state_ref)
    elif tag == "definition":
        if (_attr(elem, "class") or "").lower() == "inventory" and ident:
            inventory.add(ident)
        collected = _collect_definition(elem)
        if collected == "skip":
            stats.skipped_definitions += 1
        elif collected == "drop":
            stats.dropped_uninterpretable += 1
        elif collected == "bad-cve":
            return True
        elif collected is not None:
            definitions.append(collected)
    return False


def _write_definition_rows(
    store: VulnStore,
    definitions: list[_Definition],
    *,
    tests: dict[str, tuple[str | None, str | None]],
    objects: dict[str, tuple[str, str]],
    states: dict[str, list[tuple[str | None, str | None]]],
    variables: dict[str, list[str]],
    inventory: set[str],
    release: str,
    kind: Literal["cve", "usn"],
    stats: OvalImportStats,
    rss_limit_bytes: int,
) -> None:
    """Resolve each collected definition to (package, cve) rows straight into SQLite (the store
    merges repeats). A definition is dropped as uninterpretable when an extend_definition is not
    the release's inventory check, a test cannot be resolved, or no package is left; otherwise each
    package gets its highest fixed version, and its status is "vulnerable" (a fix),
    "vulnerable-nofix" (an existence-only test in a vulnerability definition) or "unverified"."""
    for n, (cve_ids, usn_id, test_refs, extends, cls) in enumerate(definitions, 1):
        if n % RSS_CHECK_EVERY == 0:
            _check_rss(rss_limit_bytes, stats)
        # only the release applicability check (an inventory definition) can be evaluated:
        # this feed is already the release's; any other extend_definition is not modelled
        if any(not (applies and ref in inventory) for ref, applies in extends):
            stats.dropped_uninterpretable += 1
            continue
        packages: dict[str, str | None] = {}
        nofix: set[str] = set()          # packages with an existence-only test
        interpretable = True
        for test_ref in test_refs:
            resolved = _package_and_fix(test_ref, tests=tests, objects=objects, states=states,
                                        variables=variables)
            if resolved is None:
                interpretable = False
                break
            names, fixed, existence_only = resolved
            for package in names:
                packages[package] = highest_fix(packages.get(package), fixed)
                if existence_only and cls == "vulnerability":
                    nofix.add(package)
        if not interpretable or not packages:
            stats.dropped_uninterpretable += 1
            continue
        for package, fixed in packages.items():
            # a known fix beats "no fix released", which beats "unverified"
            status = ("vulnerable" if fixed is not None
                      else "vulnerable-nofix" if package in nofix else "unverified")
            for cve_id in cve_ids:
                store.add_oval_feed_row(kind, OvalPackageState(
                    release=release, package=package, cve_id=cve_id, fixed_version=fixed,
                    usn_id=usn_id, status=status))


def _finish_oval_feed(
    store: VulnStore,
    stats: OvalImportStats,
    *,
    release: str,
    kind: Literal["cve", "usn"],
    held: int,
    rss_limit_bytes: int,
) -> None:
    """The post-parse checks and the swap: an RSS check, finish_oval_feed's row counts into
    `stats`, the zero-rows refusal (NEXT 452), the NEXT 518 half-rows floor refusal (fewer than
    half the `held` rows), and a last RSS check. A refusal raises OvalFormatError; the caller's
    rollback keeps the old rows."""
    _check_rss(rss_limit_bytes, stats)
    stats.rows, stats.nofix_rows, stats.unverified_rows = store.finish_oval_feed(release,
                                                                                kind)
    if stats.rows == 0:
        # Every definition was dropped as uninterpretable: refuse the same way. The rollback
        # below restores the rows begin_oval_feed deleted and the oval_package_states rebuild.
        stats.refused = "every definition was uninterpretable"
        raise OvalFormatError(
            f"no interpretable definitions in the {kind} OVAL feed for {release}")
    if stats.rows * 2 < held:
        # NEXT 518: a truncated-but-valid file must not replace the feed's rows and make the
        # definitions it did not carry look freshly checked. The rollback below restores the
        # rows begin_oval_feed deleted and the oval_package_states rebuild.
        # F5: stats.rows is the refused file's count, not the feed's; say both counts and
        # that the held rows are kept.
        stats.refused = (f"file: {stats.rows} usable rows; store holds {held}; "
                         "fewer than half, the old rows are kept")
        raise OvalFormatError(
            f"the {kind} OVAL feed for {release} has {stats.rows} usable rows, fewer than "
            f"half the {held} rows the store holds; refusing it, the old rows are kept")
    _check_rss(rss_limit_bytes, stats)


def stream_import_oval_xml(
    fp,
    store: VulnStore,
    *,
    release: str,
    kind: Literal["cve", "usn"],
    stats: OvalImportStats | None = None,
    rss_limit_bytes: int = RSS_LIMIT_BYTES,
) -> int:
    """Incremental XML parse (ElementTree.iterparse), never parse(). Every element directly
    under a section (definitions/tests/objects/states/variables) is reduced to a small tuple
    and then removed from its parent, so the tree never grows with the document (clear()
    alone leaves the emptied element attached). Definitions precede tests/objects/states in
    the document, so they are resolved after the parse, from compact tuples. rss_bytes() is
    checked every RSS_CHECK_EVERY elements and before the swap: over rss_limit_bytes raises
    MemoryError. The feed's rows replace what (release, kind) held before, in one transaction
    (store.begin_oval_feed / add_oval_feed_row / finish_oval_feed); any failure rolls back
    and leaves the previous rows. A feed that yields zero rows (no definition at all, or every
    one uninterpretable) raises OvalFormatError with the previous rows kept (NEXT 452); once
    the store holds rows for that (release, kind), a file with fewer usable rows than half of
    them is refused the same way (NEXT 518: a truncated-but-valid file must not make the
    missing rows look fresh). Only canonical CVE ids (CVE-[0-9]{4}-[0-9]{4,8}) count as rows.
    On a refusal stats.rows is the refused file's count; the store keeps the old rows.
    Returns the number of (package, cve) rows the file produced."""
    stats = stats if stats is not None else OvalImportStats()
    stats.release, stats.kind = release, kind
    tests: dict[str, tuple[str | None, str | None]] = {}
    objects: dict[str, tuple[str, str]] = {}   # id -> ("name", text) | ("var", var_ref)
    states: dict[str, list[tuple[str | None, str | None]]] = {}
    variables: dict[str, list[str]] = {}       # constant_variable id -> values
    definitions: list[_Definition] = []
    inventory: set[str] = set()                # class="inventory" definition ids
    bad_cve = False                            # a definition named CVE refs but none canonical

    # NEXT 518: what this (release, kind) held before the swap; the floor applies only when > 0.
    # F7: a store written before oval_feed_rows existed falls back to the release's merged rows.
    held = store.feed_row_count("oval", release=release, kind=kind, oval_states_fallback=True)
    store.begin_batch()
    try:
        _check_rss(rss_limit_bytes, stats)
        stack: list[ET.Element] = []
        seen = 0
        for event, elem in ET.iterparse(fp, events=("start", "end")):
            if event == "start":
                stack.append(elem)
                continue
            stack.pop()
            seen += 1
            if seen % RSS_CHECK_EVERY == 0:
                _check_rss(rss_limit_bytes, stats)
            parent = stack[-1] if stack else None
            if parent is None or _local(parent.tag) not in _SECTIONS:
                continue
            if _collect_section_element(elem, objects=objects, variables=variables,
                                        states=states, tests=tests, definitions=definitions,
                                        inventory=inventory, stats=stats):
                bad_cve = True
            elem.clear()
            parent.remove(elem)

        # NEXT 452: a file with no definition at all must never replace what the feed held (a
        # real feed always has definitions). Refuse it before begin_oval_feed touches the rows;
        # the except below rolls back this parse-only batch.
        if not definitions:
            if bad_cve:
                # NEXT 518 (F8): the file had definitions, but every CVE reference id was
                # malformed; "no definitions" would be a lie about why it was refused.
                stats.refused = "the file has no usable CVE ids"
                raise OvalFormatError(
                    f"no usable CVE ids in the {kind} OVAL feed for {release}")
            stats.refused = "the file has no definitions"
            raise OvalFormatError(
                f"no interpretable definitions in the {kind} OVAL feed for {release}",
                empty_feed=True)

        # rows go straight to SQLite (store.add_oval_feed_row merges repeats there), so the
        # feed's (package, cve) rows are never held in Python
        store.begin_oval_feed(release, kind)
        _write_definition_rows(store, definitions, tests=tests, objects=objects, states=states,
                               variables=variables, inventory=inventory, release=release,
                               kind=kind, stats=stats, rss_limit_bytes=rss_limit_bytes)
        definitions.clear()
        _finish_oval_feed(store, stats, release=release, kind=kind, held=held,
                          rss_limit_bytes=rss_limit_bytes)
        store.commit_batch()
    except BaseException:  # broad: roll back the batch on any failure, then re-raise
        store.rollback_batch()
        raise
    return stats.rows


class _LicenceFailed(Exception):
    """The OVAL LICENSE fetch failed: no file can be imported without it, so the run stops (one try)."""


def fetch_ubuntu_oval(
    store: VulnStore,
    *,
    allow_network: bool,
    http_get: Callable[..., HttpGetResult],
    work_dir: Path,
    releases: tuple[str, ...] = DEFAULT_UBUNTU_RELEASES,
    import_stats: list[OvalImportStats] | None = None,
) -> list[FeedMeta]:
    """For each release, download CVE and USN .xml.bz2 from the fixed
    templates, size-capped on the bz2 AND on decompressed bytes.
    On a decompressed-size abort, delete the dest and do not mark the
    feed complete. Also download the directory LICENSE once.
    `releases` is passed in; this function does not hard-code the list.
    import_stats, if given, receives one OvalImportStats per (release, kind) imported, or
    refused (NEXT 479). A refused feed's stats carry `refused`; stats.rows is its produced
    count (0 for an empty/uninterpretable file, the refused file's own count for a floor
    refusal), while the feed keeps the rows it held (NEXT 518)."""
    if not allow_network:
        raise NetworkDisabledError("fetch_ubuntu_oval requires allow_network=True")
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    results: list[FeedMeta] = []

    license_path = work_dir / "LICENSE"
    # Keep the exact publisher file for Task 6; meta attribution stays the short recorded notice plus the licence URI
    # (not a paraphrase of the legal text that would drop CC BY-SA conditions). NEXT 446: fetched once, before the
    # first file that changed is imported; when every file is unchanged, not at all.
    licence = []
    attribution = OVAL_ATTRIBUTION
    now = datetime.now(timezone.utc)

    failures: list[tuple[str, Exception]] = []
    for release in releases:
        for kind, template in (("cve", OVAL_CVE_BZ2), ("usn", OVAL_USN_BZ2)):
            url = template.format(release=release)
            dest = work_dir / f"com.ubuntu.{release}.{kind}.oval.xml.bz2"
            feed = f"oval-{release}-{kind}"
            try:
                cond = store.condition(feed, url, now=now)
                result = http_get(url, dest=dest, max_bytes=OVAL_MAX_BZ2_BYTES, **condition_kwargs(cond))
                if result.unchanged:
                    results.append(unchanged_meta(store, feed, cond))
                    continue
                store.drop_validator(feed)       # r1: a changed file; a failed import is never "unchanged" later
                if not licence:
                    try:
                        http_get(OVAL_LICENSE, dest=license_path, max_bytes=LICENSE_MAX_BYTES)
                    except Exception as exc:     # r1 (safety r0 SHOULD-3): one licence try stops the run; broad: any licence fetch failure stops the run with one domain error
                        raise _LicenceFailed() from exc
                    licence.append(license_path)
                stats = OvalImportStats()
                try:
                    with open_bzip2_stream(dest, max_bytes=OVAL_MAX_UNCOMPRESSED_BYTES) as fp:
                        rows = stream_import_oval_xml(fp, store, release=release, kind=kind,  # type: ignore[arg-type]
                                                      stats=stats)
                except OvalFormatError:
                    # NEXT 479 (452 nit 1): a refused feed's import is still recorded, so
                    # update.py can print its "N rows (refused: ...)" note (N is the refused
                    # file's produced count; a floor refusal keeps the old rows).
                    if import_stats is not None:
                        import_stats.append(stats)
                    raise
                if import_stats is not None:
                    import_stats.append(stats)
                if rows == 0:
                    # A real feed always has definitions; zero rows means the format
                    # changed under the parser, so never mark it complete.
                    stats.refused = "no interpretable rows"
                    raise OvalFormatError(f"no interpretable definitions in {url}")
                meta = FeedMeta(
                    feed=feed,
                    source_url=url,
                    retrieved_at=datetime.now(timezone.utc).isoformat(),
                    last_modified=result.last_modified,
                    content_sha256=result.sha256,
                    byte_size=result.byte_size,
                    license_name=OVAL_LICENSE_NAME,
                    attribution=attribution,
                    etag=clean_etag(result.etag),
                    http_last_modified=clean_http_date(result.last_modified),
                    validator_url=validator_url(result, url),
                )
                store.set_meta(meta)
                results.append(meta)
            except _LicenceFailed as stop:
                store.rollback_batch()
                dest.unlink(missing_ok=True)
                failures.append(("LICENSE", stop.__cause__))
                break
            except Exception as exc:  # broad: one release failing must not stop the others; the first error is re-raised
                # One release failing (e.g. its decompressed cap) must not stop the
                # others; the first error is re-raised after the loop.
                store.rollback_batch()
                dest.unlink(missing_ok=True)
                failures.append((f"{release}-{kind}", exc))
        if failures and failures[-1][0] == "LICENSE":
            break
    if failures:
        first = failures[0][1]
        first.add_note("oval feeds failed: " + ", ".join(name for name, _ in failures))
        raise first
    # NEXT 470: the logical OVAL feed succeeded only once every selected release/kind did (a partial import
    # raises above, so it stamps nothing), and an empty selection checked nothing, so it stamps nothing either.
    # r1 (safety r0 MINOR-2, pen ruling 4): and only when the selection covered every release the KB holds; a
    # subset (--releases) leaves the OVAL stamp as it was, so the unchecked releases still age.
    # Each file's rows and meta are already committed per file; no rollback can follow this point, so the stamp
    # cannot outlive its data (pen ruling 1).
    if results and _covers_every_release(store, releases):
        store.set_feed_check("oval", datetime.now(timezone.utc).isoformat())
    return results


def _covers_every_release(store: VulnStore, releases: tuple[str, ...]) -> bool:
    """NEXT 470 r1: True only when every oval-<release>-<cve|usn> meta row in the store names a release in
    `releases`. A row this cannot read a release and kind from is never covered (fail closed: no stamp)."""
    selected = set(releases)
    for meta in store.iter_meta():
        if not meta.feed.startswith("oval-"):
            continue
        release, sep, kind = meta.feed[len("oval-"):].rpartition("-")
        if not sep or kind not in ("cve", "usn") or release not in selected:
            return False
    return True
