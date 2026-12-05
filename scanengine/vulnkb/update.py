"""update-kb orchestration: run the selected fetchers, record attribution,
and export/import an offline bundle.

Only update_kb(allow_network=True) touches the network, and only through the
fetchers. export_kb / import_kb never do.
"""
from __future__ import annotations

import hashlib
import os
import resource
import re
import shutil
import sqlite3
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scanengine.vulnkb.epss import fetch_epss
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    KEV_JSON,
    NVD_FEED_META,
    OVAL_CVE_BZ2,
    OVAL_USN_BZ2,
    DeadlineExceededError,
    HttpGetResult,
    NetworkDisabledError,
    NvdRateLimiter,
    https_check,
    https_get,
    https_get_bytes,
    load_nvd_api_key,
)
from scanengine.vulnkb.kev import fetch_kev
from scanengine.vulnkb.memory import MAXRSS_UNIT, MemoryTracker
from scanengine.vulnkb.nvd import (
    NVD_NOTICE_START_HERE,
    NVD_NOTICE_TOU,
    _meta_matches_store,
    fetch_nvd_feeds,
    nvd_feed_names,
    parse_nvd_meta,
)
from scanengine.vulnkb.oval import DEFAULT_UBUNTU_RELEASES, OvalFormatError, fetch_ubuntu_oval
from scanengine.vulnkb.store import VALIDATOR_MAX_AGE, FeedMeta, VulnStore

ALL_FEEDS: tuple[str, ...] = ("nvd", "oval", "kev", "epss")
# Run order: cheapest first, NVD last (largest; the one whose memory matters most).
RUN_ORDER: tuple[str, ...] = ("kev", "epss", "oval", "nvd")

STORE_NAME = "vulnkb.sqlite"
ATTRIBUTION_NAME = "ATTRIBUTION.txt"
MANIFEST_NAME = "MANIFEST.sha256"
BUNDLE_FILES: tuple[str, ...] = (STORE_NAME, ATTRIBUTION_NAME)
_MANIFEST_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)")
_RELEASE = re.compile(r"[a-z][a-z0-9]*")


@dataclass(frozen=True)
class DownloadRecord:
    url: str
    final_url: str
    byte_size: int
    sha256: str
    seconds: float
    unchanged: bool = False      # NEXT 446: the server said the file is unchanged; nothing was downloaded


@dataclass(frozen=True)
class UpdateKbResult:
    ok: bool
    feeds: list[FeedMeta]
    peak_rss_bytes: int
    attribution_path: Path
    store_path: Path
    notes: list[str]
    downloads: list[DownloadRecord] = field(default_factory=list)
    duration_s: float = 0.0
    failed: list[str] = field(default_factory=list)


def default_store_path() -> Path:
    return Path.home() / ".local" / "share" / "scan-console" / STORE_NAME


def default_attribution_path(store_path: Path | None = None) -> Path:
    return (store_path or default_store_path()).with_name(ATTRIBUTION_NAME)


def parse_feeds(text: str | None) -> list[str]:
    """'kev,epss' -> ['kev', 'epss']; None/'' -> all four. Unknown names raise."""
    if not text:
        return list(ALL_FEEDS)
    names = [part.strip() for part in text.split(",") if part.strip()]
    unknown = [n for n in names if n not in ALL_FEEDS]
    if unknown or not names:
        raise ValueError(f"unknown feed(s): {', '.join(unknown) or text!r}; "
                         f"choose from {', '.join(ALL_FEEDS)}")
    return list(dict.fromkeys(names))


def parse_releases(text: str | None) -> tuple[str, ...]:
    if not text:
        return DEFAULT_UBUNTU_RELEASES
    names = tuple(dict.fromkeys(p.strip() for p in text.split(",") if p.strip()))
    bad = [n for n in names if not _RELEASE.fullmatch(n)]
    if bad or not names:
        raise ValueError(f"bad ubuntu release name(s): {', '.join(bad) or text!r}")
    return names


def write_attribution(store: VulnStore, dest: Path, *, failed: list[str] | None = None) -> None:
    """Write ATTRIBUTION.txt: for each feed in store.iter_meta() its name,
    official source URL, licence name and retrieval date, then each distinct
    attribution text exactly as stored (publisher wording, not a paraphrase).
    The NVD Terms-of-Use sentence (the one to display) and the Start Here
    sentence are always included. `failed` feeds mark the file PARTIAL."""
    metas = list(store.iter_meta())
    out: list[str] = []
    if failed:
        out += [f"PARTIAL: these feeds failed in the last update and are missing or stale: "
                f"{', '.join(failed)}", ""]
    out += ["Vulnerability knowledge base: data sources and attribution",
            f"Written: {datetime.now(timezone.utc).isoformat()}", "",
            "NVD notice to display (Terms of Use):", NVD_NOTICE_TOU,
            "NVD notice (Start Here):", NVD_NOTICE_START_HERE, ""]
    groups: dict[tuple[str, str], list[FeedMeta]] = {}
    for meta in metas:
        groups.setdefault((meta.license_name, meta.attribution), []).append(meta)
    for (license_name, attribution), members in groups.items():
        out.append(f"== {license_name} ==")
        for meta in members:
            out.append(f"feed {meta.feed}: {meta.source_url} (retrieved {meta.retrieved_at})")
        out += ["Attribution as published:", attribution, ""]
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_text("\n".join(out), encoding="utf-8")
    os.replace(tmp, dest)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# the tables a vulnkb store must have (store._SCHEMA); oval_feed_rows is created on first open
VULNKB_TABLES = frozenset({"meta", "cves", "nvd_cpe_matches", "oval_package_states", "kev",
                           "epss", "nuclei_hints"})


def _ro_uri(path: Path) -> str:
    """A read-only SQLite URI. Path.as_uri() percent-encodes '#', '?' and '%', which an
    f-string 'file:' URI would let SQLite read as a fragment, a query or an escape."""
    return Path(path).resolve().as_uri() + "?mode=ro"


def export_kb(store_path: Path, dest_dir: Path) -> Path:
    """Copy vulnkb.sqlite (a consistent SQLite backup, WAL included) and
    ATTRIBUTION.txt into dest_dir and write MANIFEST.sha256 (one
    `sha256  filename` line per file, bare filenames only). dest_dir must
    not exist or be empty. Return dest_dir. No network."""
    store_path, dest_dir = Path(store_path), Path(dest_dir)
    if not store_path.is_file():
        raise FileNotFoundError(f"no store at {store_path}")
    if dest_dir.exists() and any(dest_dir.iterdir()):
        raise FileExistsError(f"{dest_dir} is not empty")
    dest_dir.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(_ro_uri(store_path), uri=True)
    dst = sqlite3.connect(dest_dir / STORE_NAME)
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
    finally:
        dst.close()
        src.close()
    names = [STORE_NAME]
    attribution = default_attribution_path(store_path)
    if attribution.is_file():
        shutil.copyfile(attribution, dest_dir / ATTRIBUTION_NAME)
        names.append(ATTRIBUTION_NAME)
    lines = [f"{_sha256(dest_dir / n)}  {n}" for n in names]
    (dest_dir / MANIFEST_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest_dir


def _read_manifest(bundle_dir: Path) -> dict[str, str]:
    manifest = bundle_dir / MANIFEST_NAME
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("bundle has no MANIFEST.sha256")
    entries: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        m = _MANIFEST_LINE.fullmatch(line)
        if not m or m.group(2) in (".", "..") or m.group(2) not in BUNDLE_FILES:
            raise ValueError(f"bad manifest line: {line!r}")
        if m.group(2) in entries:
            raise ValueError(f"duplicate manifest entry: {m.group(2)}")
        entries[m.group(2)] = m.group(1)
    if STORE_NAME not in entries:
        raise ValueError("manifest does not list vulnkb.sqlite")
    return entries


def import_kb(bundle_dir: Path, store_path: Path) -> None:
    """Verify every file in MANIFEST.sha256 (refuse a missing manifest, a hash
    mismatch, a path entry, a symlink, or an extra file not in the manifest),
    then install the store at store_path and ATTRIBUTION.txt beside it. An
    existing store (and its -wal/-shm) is moved aside to *.bak-<UTC time>,
    never deleted. No network."""
    bundle_dir, store_path = Path(bundle_dir), Path(store_path)
    entries = _read_manifest(bundle_dir)
    present = {p.name for p in bundle_dir.iterdir()} - {MANIFEST_NAME}
    extra = present - set(entries)
    if extra:
        raise ValueError(f"files not in the manifest: {', '.join(sorted(extra))}")
    for name, digest in entries.items():
        path = bundle_dir / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{name} is missing or not a regular file")
        if _sha256(path) != digest:
            raise ValueError(f"sha256 mismatch for {name}")
    store_path.parent.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    try:
        for name, digest in entries.items():
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=store_path.parent)
            os.close(fd)
            staged[name] = Path(tmp)
            shutil.copyfile(bundle_dir / name, staged[name])
            if _sha256(staged[name]) != digest:
                raise ValueError(f"sha256 changed while copying {name}")
        check = sqlite3.connect(_ro_uri(staged[STORE_NAME]), uri=True)
        try:
            if check.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("bundled store failed sqlite quick_check")
            tables = {r[0] for r in check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            missing = VULNKB_TABLES - tables
            if missing:
                raise ValueError("bundled store lacks the vulnkb tables: "
                                 + ", ".join(sorted(missing)))
        finally:
            check.close()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        targets = {STORE_NAME: store_path, ATTRIBUTION_NAME: default_attribution_path(store_path)}
        for suffix in ("", "-wal", "-shm"):
            old = Path(str(store_path) + suffix)
            if old.exists():
                os.replace(old, Path(f"{old}.bak-{stamp}"))
        old_attr = targets[ATTRIBUTION_NAME]
        if ATTRIBUTION_NAME in staged and old_attr.exists():
            os.replace(old_attr, Path(f"{old_attr}.bak-{stamp}"))
        for name, tmp in staged.items():
            os.replace(tmp, targets[name])
    finally:
        for tmp in staged.values():
            tmp.unlink(missing_ok=True)


def _recording(http_get: Callable[..., HttpGetResult], log: list[DownloadRecord]):
    def wrapped(url: str, **kwargs) -> HttpGetResult:
        start = time.monotonic()
        result = http_get(url, **kwargs)
        log.append(DownloadRecord(url=url, final_url=result.final_url,
                                  byte_size=result.byte_size, sha256=result.sha256,
                                  seconds=round(time.monotonic() - start, 3),
                                  unchanged=bool(getattr(result, "unchanged", False))))
        return result
    return wrapped


def update_kb(
    *,
    store_path: Path | None = None,
    allow_network: bool = False,
    feeds: list[str] | None = None,
    http_get: Callable[..., HttpGetResult] | None = None,
    nvd_key_path: Path | None = None,
    ubuntu_releases: tuple[str, ...] = DEFAULT_UBUNTU_RELEASES,
    work_dir: Path | None = None,
    nvd_names: list[str] | None = None,
) -> UpdateKbResult:
    """Run the selected fetchers (default all four) in RUN_ORDER: KEV, EPSS,
    OVAL, NVD. allow_network defaults to False and then raises before any
    fetcher is called. A failing feed is recorded and the others still run;
    ATTRIBUTION.txt is then written marked PARTIAL. Downloads go to work_dir
    (a temporary directory beside the store, removed afterwards, if None).
    The NVD API key, if any, is read from nvd_key_path and never stored."""
    if not allow_network:
        raise NetworkDisabledError("update_kb requires allow_network=True")
    selected = parse_feeds(",".join(feeds)) if feeds else list(ALL_FEEDS)
    store_path = Path(store_path) if store_path else default_store_path()
    attribution_path = default_attribution_path(store_path)
    getter = http_get or https_get
    downloads: list[DownloadRecord] = []
    recorded = _recording(getter, downloads)
    tracker = MemoryTracker()
    notes: list[str] = []
    failed: list[str] = []
    peaks: list[int] = []
    started = time.monotonic()
    store_path.parent.mkdir(parents=True, exist_ok=True)
    own_work = work_dir is None
    work = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="vulnkb-download-",
                                                                   dir=store_path.parent))
    store = VulnStore(store_path)
    try:
        store.initialize()
        for name in RUN_ORDER:
            if name not in selected:
                continue
            try:
                if name == "kev":
                    fetch_kev(store, allow_network=True, http_get=recorded, work_dir=work / "kev")
                elif name == "epss":
                    fetch_epss(store, allow_network=True, http_get=recorded,
                               work_dir=work / "epss")
                elif name == "oval":
                    oval_stats: list = []
                    try:
                        fetch_ubuntu_oval(store, allow_network=True, http_get=recorded,
                                          work_dir=work / "oval", releases=ubuntu_releases,
                                          import_stats=oval_stats)
                    finally:
                        for s in oval_stats:   # fix wave 3 item 9: counted per release
                            peaks.append(s.peak_rss_bytes)
                            if s.refused:      # NEXT 479 (452 nit 1): a refused feed still reports
                                notes.append(f"oval-{s.release}-{s.kind}: {s.rows} rows "
                                             f"(refused: {s.refused})")
                                continue
                            notes.append(f"oval-{s.release}-{s.kind}: {s.rows} rows, "
                                         f"{s.nofix_rows} no-fix rows, "
                                         f"{s.unverified_rows} unverified rows, "
                                         f"{s.dropped_uninterpretable} uninterpretable "
                                         f"definitions dropped, {s.skipped_definitions} "
                                         f"skipped (class/status), "
                                         f"peak RSS {s.peak_rss_bytes}")
                elif name == "nvd":
                    stats = fetch_nvd_feeds(store, allow_network=True, http_get=recorded,
                                            api_key=load_nvd_api_key(nvd_key_path),
                                            work_dir=work / "nvd", names=nvd_names)
                    for s in stats:
                        peaks.append(s.peak_rss_bytes)
                        notes.append(f"nvd-{s.feed}: {s.cves_upserted} CVEs, "
                                     f"{s.cpe_matches_upserted} CPE matches, "
                                     f"{s.cves_rejected_skipped} rejected skipped, "
                                     f"{s.items_skipped_malformed} items skipped (no id), "
                                     f"peak RSS {s.peak_rss_bytes}")
            except Exception as exc:  # one feed failing must not hide the others; broad: one feed failing must not hide the others
                failed.append(name)
                extra = "; ".join(getattr(exc, "__notes__", []))
                note = (f"{name} failed: {type(exc).__name__}: {exc}"
                        + (f" ({extra})" if extra else ""))
                if isinstance(exc, OvalFormatError) and exc.empty_feed:
                    # NEXT 479 (452 nit 4): a brand-new release's USN feed may not be populated
                    # yet; the refusal is then expected, not a broken download. NEXT 518 (F9):
                    # only when the file carried no definition at all; a floor refusal, a
                    # malformed-id file or an uninterpretable one is not an empty new feed.
                    note += " (a brand-new release's feed may be legitimately empty)"
                notes.append(note)
            tracker.snapshot()
        notes += [f"{_feed_of(d.url)}: unchanged" for d in downloads if d.unchanged]    # NEXT 446
        write_attribution(store, attribution_path, failed=failed)
        metas = list(store.iter_meta())
    finally:
        store.close()
        if own_work:
            shutil.rmtree(work, ignore_errors=True)
    tracker.snapshot()
    # ru_maxrss (KiB on Linux, bytes on macOS) is the process high-water mark, so a peak between
    # snapshots (e.g. inside the OVAL import) is not missed.
    hwm = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * MAXRSS_UNIT
    peak = max([tracker.peak_rss_bytes(), hwm, *peaks])
    return UpdateKbResult(
        ok=not failed,
        feeds=metas,
        peak_rss_bytes=peak,
        attribution_path=attribution_path,
        store_path=store_path,
        notes=notes,
        downloads=downloads,
        duration_s=round(time.monotonic() - started, 1),
        failed=failed,
    )


def _feed_of(url: str) -> str:
    """The feed name a KEV / EPSS / OVAL template URL fills (a note's label)."""
    if url == KEV_JSON:
        return "kev"
    if url == EPSS_CURRENT:
        return "epss"
    m = re.search(r"/com\.ubuntu\.([a-z0-9.-]+)\.(cve|usn)\.oval\.xml\.bz2$", url)
    return f"oval-{m.group(1)}-{m.group(2)}" if m else url


# --- NEXT 446: update-kb --check (read-only) ------------------------------------------------------------------------
CHECK_DEADLINE_S = 300.0          # pen 3 Dec: one total deadline (NVD: 27 .meta at >= 6 s apart is ~160 s alone)
CHECK_REQUEST_TIMEOUT_S = 30.0    # per request, never more than what is left
NVD_META_CHECK_MAX = 4096         # a .meta is ~300 bytes; read into memory only


@dataclass(frozen=True)
class CheckResult:
    lines: list[str]
    changed: list[str]            # feed names as --feeds takes them, in RUN_ORDER
    errors: list[str]
    exit_code: int                # 1 any error (error wins) / 0 something changed / 10 nothing changed


def _check_items(selected, releases, nvd_names):
    for name in RUN_ORDER:
        if name not in selected:
            continue
        if name == "kev":
            yield "kev", "kev", KEV_JSON
        elif name == "epss":
            yield "epss", "epss", EPSS_CURRENT
        elif name == "oval":
            for release in releases:
                for kind, template in (("cve", OVAL_CVE_BZ2), ("usn", OVAL_USN_BZ2)):
                    yield "oval", f"oval-{release}-{kind}", template.format(release=release)
        else:
            for n in nvd_names or nvd_feed_names():
                yield "nvd", f"nvd-{n}", NVD_FEED_META.format(name=n)


def _no_condition_why(meta: FeedMeta, url: str, now: datetime) -> str:
    if not (meta.etag or meta.http_last_modified) or meta.source_url != url:
        return "changed (no validator stored)"
    try:
        retrieved = datetime.fromisoformat(meta.retrieved_at)
        if retrieved.tzinfo is not None and now - retrieved > VALIDATOR_MAX_AGE:
            return "changed (validator older than 7 days)"
    except (TypeError, ValueError):
        pass
    return "changed (validator time unreadable)"


def check_kb(
    *,
    store_path: Path | None = None,
    allow_network: bool = False,
    feeds: list[str] | None = None,
    ubuntu_releases: tuple[str, ...] = DEFAULT_UBUNTU_RELEASES,
    nvd_names: list[str] | None = None,
    probe: Callable[..., HttpGetResult] | None = None,
    get_bytes: Callable[..., bytes] | None = None,
    now: datetime | None = None,
    deadline_s: float = CHECK_DEADLINE_S,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> CheckResult:
    """Which feeds changed since the store's copy, writing nothing: the store is opened read-only (mode=ro, no schema,
    no directory made), no work folder, no download. KEV / EPSS / OVAL: the conditional request of an update, closed
    before any body byte (https_check); the store is read immutable (VulnStore.open_unchanging); a feed not in the store, with no validator or an old one is "changed" with no
    request. NVD: each .meta into memory (https_get_bytes, capped), compared as fetch_nvd_feeds does, under its rate
    limit, no API key. One total deadline (each request gets at most CHECK_REQUEST_TIMEOUT_S of what is left); a feed
    not reached in time is an error. A line per feed shows the exception type only (no URL, no key, no header)."""
    if not allow_network:
        raise NetworkDisabledError("check_kb requires allow_network=True")
    selected = parse_feeds(",".join(feeds)) if feeds else list(ALL_FEEDS)
    store_path = Path(store_path) if store_path else default_store_path()
    probe = probe or https_check
    get_bytes = get_bytes or https_get_bytes
    now = now or datetime.now(timezone.utc)
    deadline_at = clock() + deadline_s

    def left() -> float:
        return deadline_at - clock()

    def timeout() -> float:
        if left() <= 0:
            raise DeadlineExceededError("no time left")
        return min(CHECK_REQUEST_TIMEOUT_S, left())

    def wait(delay: float) -> None:          # the NVD rate limit's wait counts against the deadline
        if delay >= left():
            raise DeadlineExceededError("no time left to wait for the NVD rate limit")
        sleeper(delay)

    if not store_path.is_file():
        return CheckResult(["store: error: not found"], [], ["store"], 1)
    try:
        store = VulnStore.open_unchanging(store_path)
    except sqlite3.Error as exc:
        return CheckResult([f"store: error: {type(exc).__name__}"], [], ["store"], 1)
    lines: list[str] = []
    changed: list[str] = []
    errors: list[str] = []
    limiter = NvdRateLimiter(has_api_key=False, clock=clock, sleeper=wait)
    try:
        for top, feed, url in _check_items(selected, ubuntu_releases, nvd_names):
            try:
                meta = store.get_meta(feed)
                if meta is None:
                    state = "changed (not in the store)"
                elif top == "nvd":
                    timeout()
                    limiter.wait()
                    body = get_bytes(url, max_bytes=NVD_META_CHECK_MAX, timeout=timeout(), deadline_at=deadline_at)
                    same = _meta_matches_store(meta, parse_nvd_meta(body.decode("utf-8", errors="replace")))
                    state = "unchanged (.meta matches)" if same else "changed (.meta differs)"
                else:
                    cond = store.condition(feed, url, now=now)
                    if cond is None:
                        state = _no_condition_why(meta, url, now)
                    else:
                        r = probe(url, condition=cond, timeout=timeout(), deadline_at=deadline_at)
                        state = ("changed (the server sent the file)" if not r.unchanged
                                 else "unchanged (304)" if r.status == 304 else "unchanged (same etag)")
            except DeadlineExceededError:
                state = "error: deadline"
            except Exception as exc:  # one feed failing must not hide the others; the type only; broad: one feed failing must not hide the others; the type only
                state = f"error: {type(exc).__name__}"
            lines.append(f"{feed}: {state}")
            bucket = errors if state.startswith("error") else changed if state.startswith("changed") else None
            if bucket is not None and top not in bucket:
                bucket.append(top)
    finally:
        store.close()
    lines.append("changed: " + (",".join(changed) or "none"))
    return CheckResult(lines, changed, errors, 1 if errors else 0 if changed else 10)
