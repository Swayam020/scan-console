"""NVD JSON 2.0 feed fetch and stream-import into the local store.

Never json.loads a whole feed. Certificate-verified HTTPS only, through the
shared client. The first real download waits for an explicit operator OK.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import ijson

from scanengine.vulnkb.extract import (
    NVD_MAX_UNCOMPRESSED_BYTES,
    DecompressedSizeLimitError,
    capping_reader,
    open_gzip_stream,
)
from scanengine.vulnkb.http import (
    NVD_FEED_GZ,
    NVD_FEED_META,
    HttpError,
    HttpGetResult,
    NetworkDisabledError,
    NvdRateLimiter,
)
from scanengine.vulnkb.memory import MemoryTracker, rss_bytes
from scanengine.vulnkb.store import CpeMatch, CveRecord, FeedMeta, VulnStore

NVD_YEAR_FIRST = 2002
NVD_MAX_META_BYTES = 64 * 1024
NVD_MAX_GZ_BYTES = 150 * 1024 * 1024
# Re-exported: 1 GiB hard cap per year/modified/recent file (plus META size).
NVD_MAX_UNCOMPRESSED_BYTES = NVD_MAX_UNCOMPRESSED_BYTES
RSS_LIMIT_BYTES = 1536 * 1024 * 1024  # 1.5 GiB hard abort

# Both official notices, recorded verbatim from the plan's extract of the
# NVD Start Here and Terms of Use pages (live re-confirmation is gated on
# a permitted network fetch). Display the Terms-of-Use sentence.
NVD_NOTICE_START_HERE = (
    "This product uses data from the NVD API but is not endorsed or certified by the NVD."
)
NVD_NOTICE_TOU = (
    "This product uses the NVD API but is not endorsed or certified by the NVD."
)
NVD_ATTRIBUTION = NVD_NOTICE_START_HERE + "\n" + NVD_NOTICE_TOU
NVD_LICENSE_NAME = "public domain (Title 17 U.S.C.)"

_CVSS_BLOCKS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


def nvd_feed_names(now: datetime | None = None) -> list[str]:
    year = (now or datetime.now(timezone.utc)).year
    return ["modified", "recent", *[str(y) for y in range(NVD_YEAR_FIRST, year + 1)]]


NVD_FEED_NAMES = nvd_feed_names()


@dataclass(frozen=True)
class NvdImportStats:
    feed: str
    cves_upserted: int
    cves_rejected_skipped: int
    items_skipped_malformed: int     # items with no `id`: a format change, not a small feed
    cpe_matches_upserted: int
    peak_rss_bytes: int
    sha256_uncompressed: str | None


class _HashingReader:
    def __init__(self, fp) -> None:
        self._fp = fp
        self._hasher = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        data = self._fp.read(size)
        self._hasher.update(data)
        self.bytes_read += len(data)
        return data

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()

    def close(self) -> None:
        closer = getattr(self._fp, "close", None)
        if closer is not None:
            closer()

    def __enter__(self):
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def parse_nvd_meta(text: str) -> dict[str, str]:
    """Parse the official .meta format (key:value lines: lastModifiedDate,
    size, zipSize, gzSize, sha256)."""
    if text.startswith("\ufeff"):
        text = text[1:]
    result: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        result[key.strip()] = value.strip()
    return result


def _select_cvss(metrics: dict | None) -> tuple[float | None, str | None, str | None]:
    """Prefer CVSS v4.0 base, else v3.1, else v3.0, else v2.0."""
    if not metrics:
        return None, None, None
    for key, fallback_version in _CVSS_BLOCKS:
        blocks = metrics.get(key) or []
        if not blocks:
            continue
        chosen = None
        for block in blocks:
            if block.get("type") == "Primary":
                chosen = block
                break
        if chosen is None:
            chosen = blocks[0]
        data = chosen.get("cvssData") or {}
        score = data.get("baseScore")
        if score is None:
            continue
        version = str(data.get("version") or fallback_version)
        vector = data.get("vectorString")
        return float(score), version, vector
    return None, None, None


def _description(cve: dict) -> str | None:
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        lang = str(item.get("lang") or "").lower()
        if lang.startswith("en"):
            return item.get("value")
    if descriptions:
        return descriptions[0].get("value")
    return None


def _is_rejected(cve: dict) -> bool:
    return str(cve.get("vulnStatus") or "").casefold() == "rejected"


def _cpe_matches(cve_id: str, cve: dict) -> list[CpeMatch]:
    matches: list[CpeMatch] = []
    for config_index, config in enumerate(cve.get("configurations") or []):
        parent_operator = config.get("operator")
        for node_index, node in enumerate(config.get("nodes") or []):
            operator = node.get("operator") or "OR"
            negate = bool(node.get("negate"))
            for raw in node.get("cpeMatch") or []:
                criteria = raw.get("criteria")
                if not criteria:
                    continue
                matches.append(
                    CpeMatch(
                        cve_id=cve_id,
                        config_index=config_index,
                        node_index=node_index,
                        operator=operator,
                        negate=negate,
                        parent_operator=parent_operator,
                        criteria=criteria,
                        vulnerable=bool(raw.get("vulnerable")),
                        version_start_including=raw.get("versionStartIncluding"),
                        version_start_excluding=raw.get("versionStartExcluding"),
                        version_end_including=raw.get("versionEndIncluding"),
                        version_end_excluding=raw.get("versionEndExcluding"),
                    )
                )
    return matches


def stream_import_nvd_json(
    fp,
    store: VulnStore,
    *,
    tracker: MemoryTracker | None = None,
    rss_limit_bytes: int = RSS_LIMIT_BYTES,
    feed: str = "",
) -> NvdImportStats:
    """Stream-parse with ijson. Never json.loads the document.
    For each vulnerabilities[i].cve: map to CveRecord + CpeMatch rows;
    a rejected record is stored rejected=True with no CPE matches (so a later rejection
    replaces an earlier run's row). An item with no `id` is counted in `items_skipped_malformed`
    and passed over: it has no key to store under, and the count is what tells the operator that
    the feed changed shape. Commit at least every 1,000 CVEs.
    After each batch, if rss_bytes() > rss_limit_bytes, raise MemoryError.
    On abort, do not commit the current batch."""
    tracker = tracker or MemoryTracker()
    tracker.snapshot()
    reader = _HashingReader(fp)
    upserted = 0
    rejected = 0
    malformed = 0
    cpe_count = 0
    processed = 0
    store.begin_batch()
    try:
        for item in ijson.items(reader, "vulnerabilities.item"):
            cve = item.get("cve") or item
            cve_id = cve.get("id")
            if not cve_id:
                # nothing keys this record, so it cannot be stored: counted (audit item 19), or a
                # publisher that stops writing `id` looks like a feed that simply has less in it
                malformed += 1
                continue
            if _is_rejected(cve):
                # a CVE rejected in a later feed must not keep an earlier run's row and CPE
                # matches (fix wave 3 item 2): mark it rejected and drop its matches
                store.upsert_cve(
                    CveRecord(
                        cve_id=cve_id,
                        published=cve.get("published"),
                        last_modified=cve.get("lastModified"),
                        description=_description(cve),
                        cvss_score=None,
                        cvss_version=None,
                        cvss_vector=None,
                        rejected=True,
                    )
                )
                store.replace_cpe_matches(cve_id, [])
                rejected += 1
                processed += 1
            else:
                score, version, vector = _select_cvss(cve.get("metrics"))
                store.upsert_cve(
                    CveRecord(
                        cve_id=cve_id,
                        published=cve.get("published"),
                        last_modified=cve.get("lastModified"),
                        description=_description(cve),
                        cvss_score=score,
                        cvss_version=version,
                        cvss_vector=vector,
                        rejected=False,
                    )
                )
                matches = _cpe_matches(cve_id, cve)
                store.replace_cpe_matches(cve_id, matches)
                upserted += 1
                cpe_count += len(matches)
                processed += 1
            if processed and processed % 1000 == 0:
                store.commit_batch()
                store.begin_batch()
                tracker.snapshot()
                if rss_bytes() > rss_limit_bytes:
                    raise MemoryError(
                        f"process RSS {rss_bytes()} exceeds {rss_limit_bytes}"
                    )
        # Drain the remainder so the uncompressed sha256 covers the whole file.
        while reader.read(64 * 1024):
            pass
        store.commit_batch()
        tracker.snapshot()
        if rss_bytes() > rss_limit_bytes:
            raise MemoryError(f"process RSS {rss_bytes()} exceeds {rss_limit_bytes}")
    except Exception:  # broad: roll back the batch on any failure, then re-raise
        store.rollback_batch()
        raise
    return NvdImportStats(
        feed=feed,
        cves_upserted=upserted,
        cves_rejected_skipped=rejected,
        items_skipped_malformed=malformed,
        cpe_matches_upserted=cpe_count,
        peak_rss_bytes=tracker.peak_rss_bytes(),
        sha256_uncompressed=reader.hexdigest(),
    )


def _meta_matches_store(stored: FeedMeta | None, meta: dict[str, str]) -> bool:
    if stored is None:
        return False
    sha = (meta.get("sha256") or "").casefold()
    stored_sha = (stored.content_sha256 or "").casefold()
    if not sha or not stored_sha or sha != stored_sha:
        return False
    return stored.last_modified == meta.get("lastModifiedDate")


def fetch_nvd_feeds(
    store: VulnStore,
    *,
    allow_network: bool,
    http_get: Callable[..., HttpGetResult],
    api_key: str | None,
    work_dir: Path,
    names: list[str] | None = None,
) -> list[NvdImportStats]:
    """If allow_network is False, raise. Otherwise: for each feed name,
    GET the .meta first; skip the .gz if meta sha256/lastModified matches
    store meta. Then GET the .gz, stream-decompress with
    NVD_MAX_UNCOMPRESSED_BYTES, stream-import. Apply NvdRateLimiter to
    every NVD request. On a decompressed-size abort, delete the downloaded
    .gz and do not leave a half-imported feed marked complete."""
    if not allow_network:
        raise NetworkDisabledError("fetch_nvd_feeds requires allow_network=True")
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    limiter = NvdRateLimiter(has_api_key=bool(api_key))
    results: list[NvdImportStats] = []
    selected = list(names or nvd_feed_names())
    for name in selected:
        meta_url = NVD_FEED_META.format(name=name)
        gz_url = NVD_FEED_GZ.format(name=name)
        meta_path = work_dir / f"nvdcve-2.0-{name}.meta"
        gz_path = work_dir / f"nvdcve-2.0-{name}.json.gz"
        # NVD refreshes a feed now and then and the .meta and .gz are fetched apart, so one
        # sha256 mismatch gets one refetch of both; a second marks the feed incomplete (no
        # meta row: the next update re-imports it). Fix wave 3 item 8b.
        for attempt in (1, 2):
            limiter.wait()
            http_get(meta_url, dest=meta_path, max_bytes=NVD_MAX_META_BYTES, api_key=api_key)
            meta = parse_nvd_meta(meta_path.read_text(encoding="utf-8", errors="replace"))
            if _meta_matches_store(store.get_meta(f"nvd-{name}"), meta):
                break
            limiter.wait()
            try:
                result = http_get(gz_url, dest=gz_path, max_bytes=NVD_MAX_GZ_BYTES,
                                  api_key=api_key)
                cap = NVD_MAX_UNCOMPRESSED_BYTES
                meta_size = int(meta["size"]) if meta.get("size") else None
                stream = open_gzip_stream(gz_path, max_bytes=cap)
                if meta_size is not None:
                    stream = capping_reader(stream, max_bytes=meta_size)
                try:
                    stats = stream_import_nvd_json(stream, store, feed=name)
                finally:
                    stream.close()
                if meta.get("sha256") and stats.sha256_uncompressed and \
                        stats.sha256_uncompressed.casefold() != meta["sha256"].casefold():
                    store.delete_meta(f"nvd-{name}")
                    gz_path.unlink(missing_ok=True)
                    if attempt == 1:
                        continue
                    raise HttpError(f"uncompressed sha256 mismatch for nvd feed {name} "
                                    "after one refetch; feed left incomplete")
                store.set_meta(
                    FeedMeta(
                        feed=f"nvd-{name}",
                        source_url=gz_url,
                        retrieved_at=datetime.now(timezone.utc).isoformat(),
                        last_modified=meta.get("lastModifiedDate"),
                        # NVD's .meta sha256 is of the uncompressed JSON (kept: the skip check
                        # compares it); byte_size is the .gz as downloaded, as for every feed
                        content_sha256=meta.get("sha256") or stats.sha256_uncompressed,
                        byte_size=result.byte_size,
                        license_name=NVD_LICENSE_NAME,
                        attribution=NVD_ATTRIBUTION,
                    )
                )
                results.append(stats)
                break
            except Exception:  # broad: roll back the batch on any failure, then re-raise
                store.rollback_batch()
                gz_path.unlink(missing_ok=True)
                raise
    # NEXT 470: every selected NVD feed finished (a .meta match counts); a failing name raises above and stamps
    # nothing. Each name's data/meta committed already; no rollback can follow this point (pen ruling 1).
    # r1 (as OVAL's MINOR-2): only when the selection covered every nvd-* name the store holds.
    if _covers_every_name(store, selected):
        store.set_feed_check("nvd", datetime.now(timezone.utc).isoformat())
    return results


def _covers_every_name(store: VulnStore, names: list[str]) -> bool:
    """NEXT 470 r1: True only when every nvd-<name> meta row in the store names a feed in `names`. A bare 'nvd'
    row (no writer makes one) is never covered: fail closed, no stamp."""
    selected = set(names)
    for meta in store.iter_meta():
        if meta.feed == "nvd" or (meta.feed.startswith("nvd-") and meta.feed[len("nvd-"):] not in selected):
            return False
    return True
