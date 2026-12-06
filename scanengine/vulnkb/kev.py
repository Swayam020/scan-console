"""CISA Known Exploited Vulnerabilities (KEV) catalogue fetcher.

The catalogue is one small uncompressed JSON document with no META size, so
the https_get byte cap (KEV_MAX_BYTES) is its hard limit, and a single
json.loads of the capped body is acceptable here (unlike NVD).
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from scanengine.vulnkb.extract import KEV_MAX_UNCOMPRESSED_BYTES
from scanengine.vulnkb.http import (
    KEV_JSON,
    KEV_LICENSE,
    HttpGetResult,
    NetworkDisabledError,
    SizeLimitError,
    clean_etag,
    clean_http_date,
    condition_kwargs,
    unchanged_meta,
    validator_url,
)
from scanengine.vulnkb.store import FeedMeta, KevRecord, VulnStore

KEV_MAX_BYTES = KEV_MAX_UNCOMPRESSED_BYTES   # 20 MiB; the catalogue was ~1.5 MB in Nov 2026
LICENSE_MAX_BYTES = 1024 * 1024

KEV_LICENSE_NAME = "Creative Commons 0 1.0 (CC0 1.0 Universal)"
# Opening paragraph of https://www.cisa.gov/sites/default/files/licenses/kev/license.txt,
# copied exactly (re-read on 13 Nov 2026). The rest of that file is the CC0 legal code.
KEV_LICENSE_PARAGRAPH = (
    "The KEV database is distributed under the Creative Commons 0 1.0 License. You may use "
    "this data in any legal manner but note that information provided at any 3rd party links "
    "included in the KEV database are bound by the policies and licenses of those 3rd party "
    "websites. Use of the information does not authorize you to use the CISA Logo or DHS Seal, "
    "nor should such use be interpreted as an endorsement by CISA or DHS."
)

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def _attribution(paragraph: str) -> str:
    return f"{paragraph}\nLicence file: {KEV_LICENSE}"


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def import_kev_json(data: bytes, store: VulnStore, *, commit: bool = True) -> int:
    """Parse the catalog (small; one json.loads is acceptable provided the body
    is under KEV_MAX_BYTES). Upsert a KevRecord per vulnerabilities[] entry.
    An entry without a well-formed cveID is skipped, never invented. Return
    the row count."""
    if len(data) > KEV_MAX_BYTES:
        raise SizeLimitError(f"kev catalogue exceeds {KEV_MAX_BYTES} bytes")
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("kev catalogue has no vulnerabilities list")
    count = 0
    store.begin_batch()
    try:
        for entry in doc["vulnerabilities"]:
            if not isinstance(entry, dict):
                continue
            cve_id = entry.get("cveID")
            if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
                continue
            store.upsert_kev(
                KevRecord(
                    cve_id=cve_id,
                    date_added=_opt_str(entry.get("dateAdded")),
                    vendor_project=_opt_str(entry.get("vendorProject")),
                    product=_opt_str(entry.get("product")),
                    known_ransomware=_opt_str(entry.get("knownRansomwareCampaignUse")),
                )
            )
            count += 1
        if commit:
            store.commit_batch()
    except Exception:  # broad: roll back the batch on any failure, then re-raise
        store.rollback_batch()
        raise
    return count


def _license_paragraph(path: Path) -> str | None:
    """First paragraph of the fetched licence file (whitespace-trimmed lines)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            if lines:
                break
            continue
        lines.append(line)
    return " ".join(lines) or None


def fetch_kev(
    store: VulnStore,
    *,
    allow_network: bool,
    http_get: Callable[..., HttpGetResult],
    work_dir: Path,
) -> FeedMeta:
    """GET the fixed KEV_JSON URL (capped at KEV_MAX_BYTES), import, set_meta.
    Also GET KEV_LICENSE: its opening paragraph, as published, is the recorded
    attribution (KEV_LICENSE_PARAGRAPH if the file has no text). On any
    failure the downloaded file is deleted and the feed is not marked
    complete."""
    if not allow_network:
        raise NetworkDisabledError("fetch_kev requires allow_network=True")
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    dest = work_dir / "known_exploited_vulnerabilities.json"
    license_dest = work_dir / "kev-license.txt"
    try:
        # NEXT 446: the stored validators go along; unchanged -> the stored meta, no licence, nothing written
        cond = store.condition("kev", KEV_JSON, now=datetime.now(timezone.utc))
        result = http_get(KEV_JSON, dest=dest, max_bytes=KEV_MAX_BYTES, **condition_kwargs(cond))
        if result.unchanged:
            meta = unchanged_meta(store, "kev", cond)
            # NEXT 470: a 304 is a successful check; the feed's own data (and its meta date) stay as they were
            store.set_feed_check("kev", datetime.now(timezone.utc).isoformat())
            return meta
        store.drop_validator("kev")          # r1: a changed file; a failed import is never "unchanged" later
        # the licence first, then the rows and the meta in one transaction, so a licence
        # failure leaves no KEV rows without a meta row (fix wave 3 item 14)
        http_get(KEV_LICENSE, dest=license_dest, max_bytes=LICENSE_MAX_BYTES)
        paragraph = _license_paragraph(license_dest) or KEV_LICENSE_PARAGRAPH
        store.begin_batch()
        import_kev_json(dest.read_bytes(), store, commit=False)
        meta = FeedMeta(
            feed="kev",
            source_url=KEV_JSON,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            last_modified=result.last_modified,
            content_sha256=result.sha256,
            byte_size=result.byte_size,
            license_name=KEV_LICENSE_NAME,
            attribution=_attribution(paragraph),
            etag=clean_etag(result.etag),
            http_last_modified=clean_http_date(result.last_modified),
            validator_url=validator_url(result, KEV_JSON),
        )
        store.set_meta(meta)
        # NEXT 470 (pen ruling 1): the check stamp joins the rows and the meta in this one transaction, so a
        # rollback leaves neither the feed's data nor its stamp
        store.set_feed_check("kev", datetime.now(timezone.utc).isoformat())
        store.commit_batch()
    except Exception:  # broad: roll back the batch, remove the feed, then re-raise
        store.rollback_batch()
        dest.unlink(missing_ok=True)
        raise
    return meta
