"""FIRST EPSS daily CSV fetcher.

update-kb uses only the stable daily CSV; FIRST documents its API as lookup
only, not for keeping a local copy. The feed has no META size, so the
decompressed cap (EPSS_MAX_UNCOMPRESSED_BYTES) is the hard abort.
"""
from __future__ import annotations

import codecs
import csv
import math
import re
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from scanengine.vulnkb.extract import EPSS_MAX_UNCOMPRESSED_BYTES, open_gzip_stream
from scanengine.vulnkb.http import (EPSS_CURRENT, HttpGetResult, NetworkDisabledError, clean_etag,
                                     clean_http_date, condition_kwargs,
                                     unchanged_meta, validator_url)
from scanengine.vulnkb.store import EpssRecord, FeedMeta, VulnStore

EPSS_MAX_GZ_BYTES = 50 * 1024 * 1024
# Re-exported: 100 MiB hard cap on the decompressed CSV.
EPSS_MAX_UNCOMPRESSED_BYTES = EPSS_MAX_UNCOMPRESSED_BYTES
# NEXT 518: a complete line longer than this is skipped as unusable, and an unterminated tail
# longer than this raises; the 64 KiB read below and the 100 MiB decompressed cap
# (open_gzip_stream) bound what is buffered. Fields within a line are not length-checked.
EPSS_MAX_LINE_CHARS = 4096
# NEXT 518: a row counts only with a canonical CVE id, and the sequence is at most 8 digits (the
# upper bound NEXT 537 chose; 7-digit sequences are assigned, 8 are kept); a file keeps the feed
# only when it carries at least half the distinct rows the store already held for it (a truncated
# download used to look fresh).
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,8}")
_BATCH = 10_000

EPSS_HOME = "https://www.first.org/epss/"
EPSS_FAQ = "https://www.first.org/epss/faq"
EPSS_LICENSE_NAME = "FIRST EPSS (free to use; attribution requested)"
# From the FIRST EPSS FAQ, "Is EPSS free to use?", copied exactly (re-read 13 Nov 2026).
# The Get the Data page had no usage agreement or citation sentence on that date.
EPSS_FAQ_SENTENCE = (
    "EPSS scores are published freely via CSV download and API with no registration "
    "required. Attribution is requested when EPSS data is used in publications or products."
)
EPSS_FAQ_READ_ON = "2026-11-13"
EPSS_ATTRIBUTION = (
    f"{EPSS_FAQ_SENTENCE}\n"
    f"Source: FIRST.org, {EPSS_HOME} (FAQ {EPSS_FAQ}, read {EPSS_FAQ_READ_ON}).\n"
    "Report line: EPSS data: FIRST.org"
)


def _lines(fp) -> Iterator[str]:
    """Decode a capped binary stream as UTF-8 lines, reading in bounded chunks."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    pending = ""
    while True:
        chunk = fp.read(64 * 1024)
        text = decoder.decode(chunk, final=not chunk)
        pending += text
        *complete, pending = pending.split("\n")
        for line in complete:
            line = line.rstrip("\r")
            if len(line) > EPSS_MAX_LINE_CHARS:
                continue            # NEXT 518: an over-long complete line is unusable, not fatal
            yield line
        if len(pending) > EPSS_MAX_LINE_CHARS:
            raise ValueError("epss csv line too long")
        if not chunk:
            break
    if pending:
        yield pending.rstrip("\r")


def _header_fields(line: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for part in line.lstrip("#").split(","):
        key, sep, value = part.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def _probability(text: str | None) -> float | None:
    try:
        value = float(text) if text is not None else None
    except ValueError:
        return None
    if value is None or math.isnan(value) or not 0.0 <= value <= 1.0:
        return None
    return value


def stream_import_epss_csv(fp, store: VulnStore) -> tuple[int, str | None, str | None]:
    """fp is a binary stream of the decompressed CSV, already capped at
    EPSS_MAX_UNCOMPRESSED_BYTES (open_gzip_stream). Parse the leading '#...'
    comment for model_version and score_date, then the columns cve, epss,
    percentile, upserting as it streams. Scores outside [0, 1] are skipped; an
    out-of-range percentile is stored as None. A row counts only when its id is
    a canonical CVE id (CVE-[0-9]{4}-[0-9]{4,8}); a complete line longer than
    EPSS_MAX_LINE_CHARS is skipped. A file with a valid header but no usable row
    (header only, or every row skipped) is refused like an empty OVAL feed
    (NEXT 452/485), and once the store holds rows for the feed, a file with
    fewer distinct usable ids than half of them is refused the same way
    (NEXT 518: a truncated-but-valid file must not make the missing rows look
    fresh; repeats of one id do not pad the count). The open batch rolls back,
    the previous rows and meta stay, and the caller's old score date and check
    stamp are not refreshed. On any error the current batch is rolled back.
    Return (usable rows written, model_version, score_date)."""
    lines = _lines(fp)
    model_version: str | None = None
    score_date: str | None = None
    first = next(lines, None)
    if first is not None and first.startswith("#"):
        header = _header_fields(first)
        model_version = header.get("model_version") or None
        score_date = header.get("score_date") or None
        first = next(lines, None)
    if first is None or [c.strip() for c in first.split(",")][:3] != ["cve", "epss", "percentile"]:
        raise ValueError("epss csv header must be cve,epss,percentile")
    held = store.feed_row_count("epss")
    floor = -(-held // 2)                    # ceil(held/2): the acceptance floor (NEXT 518)
    seen: set[str] = set()                   # distinct ids, only until the floor is met (NEXT 537)
    rows_written = 0                         # every usable row written; the true count (NEXT 537)
    store.begin_batch()
    try:
        for record in csv.reader(lines):
            if len(record) < 2 or not _CVE_ID.fullmatch(record[0]):
                continue
            score = _probability(record[1])
            if score is None:
                continue
            percentile = _probability(record[2]) if len(record) > 2 else None
            store.upsert_epss(EpssRecord(cve_id=record[0], score=score, percentile=percentile,
                                         model_version=model_version, score_date=score_date))
            rows_written += 1
            if len(seen) < floor:
                seen.add(record[0])
            # NEXT 518: do not commit a chunk before the acceptance floor is known (it is only
            # knowable at EOF); otherwise a refused file would already have replaced committed
            # rows. Once the floor is met the file is kept, so chunking may resume. NEXT 537:
            # the set stops at the floor (bounded memory); the returned count stays exact.
            if rows_written % _BATCH == 0 and len(seen) * 2 >= held:
                store.commit_batch()
                store.begin_batch()
        if not rows_written:
            # NEXT 485: a header-only file (or one with no usable score row) must not replace
            # the feed's score date or count as a successful check. The rollback below leaves
            # the previous rows untouched; the caller keeps its meta and check stamp.
            raise ValueError("epss csv has no usable score rows")
        if len(seen) * 2 < held:
            # NEXT 518: a truncated-but-valid file (every row well formed) must not make the
            # rows it did not carry look freshly checked. The rollback leaves the previous
            # rows untouched; the caller keeps its meta and check stamp. The set is exact
            # below the floor, so its size is the distinct usable count.
            raise ValueError(
                f"epss csv has {len(seen)} distinct usable score rows, fewer than half the "
                f"{held} rows the store already holds; refusing it")
        store.commit_batch()
    except Exception:  # broad: roll back the batch on any failure, then re-raise
        store.rollback_batch()
        raise
    return rows_written, model_version, score_date


def fetch_epss(
    store: VulnStore,
    *,
    allow_network: bool,
    http_get: Callable[..., HttpGetResult],
    work_dir: Path,
) -> FeedMeta:
    """GET EPSS_CURRENT (the stable URL; https_get follows its same-host,
    allowlisted redirect to the dated file). Stream-gunzip with
    EPSS_MAX_UNCOMPRESSED_BYTES and stream-import. On a decompressed-size
    abort (or any other failure) delete the dest and do not mark the feed
    complete. Never calls the EPSS API."""
    if not allow_network:
        raise NetworkDisabledError("fetch_epss requires allow_network=True")
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    dest = work_dir / "epss_scores-current.csv.gz"
    try:
        # NEXT 446: conditional (the stable URL's validators; a redirect keeps them only on the same host)
        cond = store.condition("epss", EPSS_CURRENT, now=datetime.now(timezone.utc))
        result = http_get(EPSS_CURRENT, dest=dest, max_bytes=EPSS_MAX_GZ_BYTES, **condition_kwargs(cond))
        if result.unchanged:
            meta = unchanged_meta(store, "epss", cond)
            # NEXT 470: a 304 is a successful check; the feed's own data (and its meta date) stay as they were
            store.set_feed_check("epss", datetime.now(timezone.utc).isoformat())
            return meta
        store.drop_validator("epss")         # r1 (safety r0 nit 6): rows are replaced in committed chunks
        with open_gzip_stream(dest, max_bytes=EPSS_MAX_UNCOMPRESSED_BYTES) as fp:
            _rows, _model, score_date = stream_import_epss_csv(fp, store)
        meta = FeedMeta(
            feed="epss",
            source_url=EPSS_CURRENT,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            last_modified=score_date or result.last_modified,
            content_sha256=result.sha256,
            byte_size=result.byte_size,
            license_name=EPSS_LICENSE_NAME,
            attribution=EPSS_ATTRIBUTION,
            etag=clean_etag(result.etag),
            http_last_modified=clean_http_date(result.last_modified),     # the HTTP date, apart from the score date above
            validator_url=validator_url(result, EPSS_CURRENT),           # r1: the dated file the stable URL sent us to
        )
        # NEXT 470 (pen ruling 1): the completion meta row and the check stamp commit in one transaction
        store.begin_batch()
        store.set_meta(meta)
        store.set_feed_check("epss", datetime.now(timezone.utc).isoformat())
        store.commit_batch()
    except Exception:  # broad: roll back the batch, remove the feed, then re-raise
        store.rollback_batch()
        dest.unlink(missing_ok=True)
        raise
    return meta
