"""Local SQLite vulnerability knowledge store.

The store takes an explicit path. The later orchestrator (Task 6) places the
file at ~/.local/share/scan-console/vulnkb.sqlite; that default is not
hard-coded here. No network imports in this module.
"""
from __future__ import annotations

import re
import sqlite3
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

Confidence = Literal["banner", "distro", "authenticated", "product-build"]   # product-build: vmsa.py, step 5e
FeedName = str  # 'nvd', 'nvd-2024', 'oval-jammy-cve', 'kev', 'epss', ...

_CPE23_SPLIT = re.compile(r"(?<!\\):")
_EPOCH_PREFIX = re.compile(r"^\d+:")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    feed TEXT PRIMARY KEY,
    source_url TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    last_modified TEXT,
    content_sha256 TEXT,
    byte_size INTEGER,
    license_name TEXT NOT NULL,
    attribution TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    published TEXT,
    last_modified TEXT,
    description TEXT,
    cvss_score REAL,
    cvss_version TEXT,
    cvss_vector TEXT,
    rejected INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS nvd_cpe_matches (
    id INTEGER PRIMARY KEY,
    cve_id TEXT NOT NULL,
    config_index INTEGER NOT NULL,
    node_index INTEGER NOT NULL,
    operator TEXT NOT NULL,
    negate INTEGER NOT NULL,
    parent_operator TEXT,
    criteria TEXT NOT NULL,
    vulnerable INTEGER NOT NULL,
    version_start_including TEXT,
    version_start_excluding TEXT,
    version_end_including TEXT,
    version_end_excluding TEXT,
    vendor TEXT,
    product TEXT
);
CREATE INDEX IF NOT EXISTS idx_nvd_cpe_cve ON nvd_cpe_matches (cve_id);
CREATE INDEX IF NOT EXISTS idx_nvd_cpe_vendor_product
    ON nvd_cpe_matches (vendor, product);

CREATE TABLE IF NOT EXISTS oval_package_states (
    release TEXT NOT NULL,
    package TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    fixed_version TEXT,
    usn_id TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY (release, package, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_oval_release_package
    ON oval_package_states (release, package);
CREATE INDEX IF NOT EXISTS idx_oval_cve ON oval_package_states (cve_id);

-- What each OVAL feed (release, kind) said at its last import. begin_oval_feed() ..
-- finish_oval_feed() swap one feed's rows in one transaction and rebuild
-- oval_package_states for that release from them,
-- so a withdrawn definition disappears (fix wave 3 item 5).
CREATE TABLE IF NOT EXISTS oval_feed_rows (
    release TEXT NOT NULL,
    kind TEXT NOT NULL,
    package TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    fixed_version TEXT,
    usn_id TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY (release, kind, package, cve_id)
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id TEXT PRIMARY KEY,
    date_added TEXT,
    vendor_project TEXT,
    product TEXT,
    known_ransomware TEXT
);

CREATE TABLE IF NOT EXISTS epss (
    cve_id TEXT PRIMARY KEY,
    score REAL NOT NULL,
    percentile REAL,
    model_version TEXT,
    score_date TEXT
);

CREATE TABLE IF NOT EXISTS nuclei_hints (
    cve_id TEXT PRIMARY KEY,
    template_id TEXT NOT NULL
);

-- NEXT 446: the server's validators of the file a complete meta row came from (written with that row, in one
-- transaction; a store without this table, older or from an old bundle, just sends no condition)
CREATE TABLE IF NOT EXISTS validators (
    feed TEXT PRIMARY KEY,
    url TEXT NOT NULL,            -- the template URL (meta.source_url)
    at_url TEXT NOT NULL,         -- the URL whose response carried them (EPSS: the dated file); same host as url
    etag TEXT,
    last_modified TEXT
);
"""

# NEXT 470 (G10-R1-3D): when each logical feed's refresh last SUCCEEDED — NVD, OVAL, KEV, EPSS, not the physical
# nvd-*/oval-* rows; a 304 counts, a failure never. Not in _SCHEMA: initialize() creates it together with its
# FEED_CHECKS_SINCE row, in one transaction (r1, safety r0 MINOR-1), so a feed with data but no stamp reads as
# checked at 'since' and goes stale on the same rule. A store written before 470 has no table: no stamps, and the
# report cover then says nothing stale (never "stale" because a feed's own data date is old).
_FEED_CHECKS_TABLE = """
CREATE TABLE feed_checks (
    feed TEXT PRIMARY KEY,
    checked_at TEXT NOT NULL      -- ISO-8601 UTC
)
"""
FEED_CHECK_NAMES: tuple[str, ...] = ("nvd", "oval", "kev", "epss")   # the only rows set_feed_check writes
FEED_CHECKS_SINCE = "since"     # the row initialize() writes once, when it creates the table
_FEED_ROWS = {"nvd": "cves", "oval": "oval_package_states", "kev": "kev", "epss": "epss"}   # feed_has_rows only


@dataclass(frozen=True)
class FeedMeta:
    feed: FeedName
    source_url: str
    retrieved_at: str            # ISO-8601
    last_modified: str | None
    content_sha256: str | None
    byte_size: int | None        # bytes of the file as downloaded (a .gz/.bz2 stays compressed),
                                 # the same for every feed (fix wave 3 item 14)
    license_name: str
    attribution: str             # exact publisher text, not paraphrased
    etag: str | None = None                  # NEXT 446: the server's ETag / Last-Modified for source_url (only clean
    http_last_modified: str | None = None    # values are stored; EPSS's last_modified is its score date, not this)
    validator_url: str | None = None         # NEXT 446 r1: the URL that sent them when not source_url (EPSS's dated file)


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    published: str | None
    last_modified: str | None
    description: str | None
    cvss_score: float | None
    cvss_version: str | None     # '4.0' | '3.1' | '3.0' | '2.0'
    cvss_vector: str | None
    rejected: bool = False


@dataclass(frozen=True)
class CpeMatch:
    cve_id: str
    config_index: int
    node_index: int
    operator: str                # 'AND' | 'OR'
    negate: bool
    parent_operator: str | None  # configuration-level operator, if present
    criteria: str                # CPE 2.3 URI or well-formed criteria string
    vulnerable: bool
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


@dataclass(frozen=True)
class OvalPackageState:
    release: str                 # Ubuntu codename, e.g. 'jammy'
    package: str
    cve_id: str
    fixed_version: str | None    # None if no fix in this release
    usn_id: str | None
    status: str                  # 'vulnerable' | 'vulnerable-nofix' (affected, no fix released)
                                 # | 'unverified' (no <evr>: no version evidence, never a
                                 # distro-confidence positive)


@dataclass(frozen=True)
class KevRecord:
    cve_id: str
    date_added: str | None
    vendor_project: str | None
    product: str | None
    known_ransomware: str | None


@dataclass(frozen=True)
class EpssRecord:
    cve_id: str
    score: float                 # [0, 1]
    percentile: float | None
    model_version: str | None
    score_date: str | None


def _vendor_product(criteria: str) -> tuple[str | None, str | None]:
    """Extract vendor and product from a CPE 2.3 (or CPE 2.2) criteria string."""
    if criteria.startswith("cpe:2.3:"):
        parts = _CPE23_SPLIT.split(criteria)
        # cpe, 2.3, part, vendor, product, ...
        if len(parts) >= 5:
            return parts[3].lower() or None, parts[4].lower() or None
        return None, None
    if criteria.startswith("cpe:/") and len(criteria) > 5:
        # cpe:/a:vendor:product:...
        body = criteria[5:]
        parts = _CPE23_SPLIT.split(body)
        if len(parts) >= 3:
            return parts[1].lower() or None, parts[2].lower() or None
    return None, None


def _version_forms(version: str) -> set[str]:
    """Exact version plus epoch-stripped and debian/ubuntu-revision forms."""
    forms = {version}
    unepoch = _EPOCH_PREFIX.sub("", version, count=1)
    forms.add(unepoch)
    if "-" in unepoch:
        forms.add(unepoch.rsplit("-", 1)[1])
    return {form for form in forms if form}


def _row_cve(row: sqlite3.Row) -> CveRecord:
    return CveRecord(
        cve_id=row["cve_id"],
        published=row["published"],
        last_modified=row["last_modified"],
        description=row["description"],
        cvss_score=row["cvss_score"],
        cvss_version=row["cvss_version"],
        cvss_vector=row["cvss_vector"],
        rejected=bool(row["rejected"]),
    )


def _row_cpe(row: sqlite3.Row) -> CpeMatch:
    return CpeMatch(
        cve_id=row["cve_id"],
        config_index=row["config_index"],
        node_index=row["node_index"],
        operator=row["operator"],
        negate=bool(row["negate"]),
        parent_operator=row["parent_operator"],
        criteria=row["criteria"],
        vulnerable=bool(row["vulnerable"]),
        version_start_including=row["version_start_including"],
        version_start_excluding=row["version_start_excluding"],
        version_end_including=row["version_end_including"],
        version_end_excluding=row["version_end_excluding"],
    )


def _row_meta(row: sqlite3.Row) -> FeedMeta:
    keys = row.keys()
    return FeedMeta(
        feed=row["feed"],
        source_url=row["source_url"],
        retrieved_at=row["retrieved_at"],
        last_modified=row["last_modified"],
        content_sha256=row["content_sha256"],
        byte_size=row["byte_size"],
        license_name=row["license_name"],
        attribution=row["attribution"],
        etag=row["v_etag"] if "v_etag" in keys else None,
        http_last_modified=row["v_last_modified"] if "v_last_modified" in keys else None,
        validator_url=(row["v_at_url"] if "v_at_url" in keys and row["v_at_url"] != row["source_url"] else None),
    )


VALIDATOR_MAX_AGE = timedelta(days=7)    # NEXT 446 (pen 3 Dec): older -> one plain GET, so a stuck 304 cannot freeze a feed
_META_SELECT = ("SELECT meta.*, v.etag AS v_etag, v.last_modified AS v_last_modified, v.at_url AS v_at_url FROM meta "
                "LEFT JOIN validators v ON v.feed = meta.feed")


def _row_oval(row: sqlite3.Row) -> OvalPackageState:
    return OvalPackageState(
        release=row["release"],
        package=row["package"],
        cve_id=row["cve_id"],
        fixed_version=row["fixed_version"],
        usn_id=row["usn_id"],
        status=row["status"],
    )


def highest_fix(a: str | None, b: str | None) -> str | None:
    """The higher of two fixed versions (dpkg order); None only when both are None."""
    from scanengine.vulnkb.versions import debian_version_compare
    if a is None or b is None:
        return a if b is None else b
    return a if debian_version_compare(a, b) >= 0 else b


class _DpkgMax:
    """SQLite aggregate: the highest non-NULL version in dpkg order (NULL if none)."""
    def __init__(self) -> None:
        self.best: str | None = None

    def step(self, value: str | None) -> None:
        self.best = highest_fix(self.best, value)

    def finalize(self) -> str | None:
        return self.best


def _row_epss(row: sqlite3.Row) -> EpssRecord:
    return EpssRecord(
        cve_id=row["cve_id"],
        score=row["score"],
        percentile=row["percentile"],
        model_version=row["model_version"],
        score_date=row["score_date"],
    )


class VulnStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._conn: sqlite3.Connection | None = None

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path)
            conn.row_factory = sqlite3.Row
            conn.isolation_level = None  # we issue BEGIN/COMMIT explicitly
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            # dpkg-order helpers for the OVAL merge (store.finish_oval_feed / add_oval_feed_row)
            conn.create_function("dpkg_higher", 2, highest_fix, deterministic=True)
            conn.create_aggregate("dpkg_max", 1, _DpkgMax)
            self._conn = conn
        return self._conn

    @classmethod
    def open_readonly(cls, path: Path) -> VulnStore:
        """The store for reading only (the scan's vulns step): SQLite mode=ro, no schema, no
        pragma, no directory made. sqlite3.Error if the file cannot be opened as a database."""
        store = cls(path)
        conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.isolation_level = None
        conn.create_function("dpkg_higher", 2, highest_fix, deterministic=True)
        conn.create_aggregate("dpkg_max", 1, _DpkgMax)
        store._conn = conn
        return store

    @classmethod
    def open_unchanging(cls, path: Path) -> VulnStore:
        """NEXT 446 `--check`: the store read with nothing written beside it. A plain mode=ro open of this WAL store
        leaves -shm and -wal files; immutable=1 takes no lock and writes none. A non-empty -wal (an update running or
        one that did not finish) is refused, since immutable would not read it: an error, never a stale answer."""
        real = Path(path).resolve()           # safety r0 SHOULD-2: SQLite keeps -wal / -journal beside the target
        for suffix in ("-wal", "-journal"):
            side = Path(str(real) + suffix)
            if side.exists() and side.stat().st_size > 0:
                raise sqlite3.OperationalError(f"the store has an unfinished {suffix[1:]} (an update running?)")
        store = cls(path)
        conn = sqlite3.connect(real.as_uri() + "?mode=ro&immutable=1", uri=True)
        conn.row_factory = sqlite3.Row
        conn.isolation_level = None
        store._conn = conn
        return store

    def table_names(self) -> set[str]:
        return {r[0] for r in self._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def has_cves(self) -> bool:
        return self._db.execute("SELECT 1 FROM cves LIMIT 1").fetchone() is not None

    @property
    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("store is closed; call initialize() first")
        return self._conn

    def initialize(self) -> None:
        conn = self._connect()
        conn.executescript(_SCHEMA)
        conn.commit()
        self._create_feed_checks()

    def _create_feed_checks(self) -> None:
        """NEXT 470 r1: the feed_checks table and its 'since' row, created together or not at all (a rollback undoes
        the CREATE too), and only once: a later initialize() never moves 'since'."""
        if self._has_feed_checks():
            return
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            if not self._has_feed_checks():      # another writer may have created it since the check above
                db.execute(_FEED_CHECKS_TABLE)
                db.execute("INSERT INTO feed_checks (feed, checked_at) VALUES (?, ?)",
                           (FEED_CHECKS_SINCE, datetime.now(timezone.utc).isoformat()))
            db.commit()
        except BaseException:  # broad: roll back the open transaction on any failure, then re-raise
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> VulnStore:
        self.initialize()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def set_meta(self, meta: FeedMeta) -> None:
        """The feed's meta row and its validators (clean ones only; none clears the old) in one transaction."""
        from urllib.parse import urlparse

        from scanengine.vulnkb.http import clean_etag, clean_http_date, url_is_allowed
        at = meta.validator_url or meta.source_url
        same_host = (url_is_allowed(at, redirect=True)
                     and urlparse(at).hostname == urlparse(meta.source_url).hostname)
        own = not self._in_batch()
        if own:
            self.begin_batch()
        try:
            self._set_meta_row(meta)
            etag, last_modified = clean_etag(meta.etag), clean_http_date(meta.http_last_modified)
            if (etag or last_modified) and same_host:
                self._db.execute(
                    "INSERT INTO validators (feed, url, at_url, etag, last_modified) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET url = excluded.url, at_url = excluded.at_url, "
                    "etag = excluded.etag, last_modified = excluded.last_modified",
                    (meta.feed, meta.source_url, at, etag, last_modified))
            else:
                self._db.execute("DELETE FROM validators WHERE feed = ?", (meta.feed,))
        except BaseException:  # broad: roll back our batch on any failure, then re-raise
            if own:
                self.rollback_batch()
            raise
        if own:
            self.commit_batch()

    def _set_meta_row(self, meta: FeedMeta) -> None:
        self._db.execute(
            """
            INSERT INTO meta (
                feed, source_url, retrieved_at, last_modified,
                content_sha256, byte_size, license_name, attribution
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed) DO UPDATE SET
                source_url = excluded.source_url,
                retrieved_at = excluded.retrieved_at,
                last_modified = excluded.last_modified,
                content_sha256 = excluded.content_sha256,
                byte_size = excluded.byte_size,
                license_name = excluded.license_name,
                attribution = excluded.attribution
            """,
            (
                meta.feed,
                meta.source_url,
                meta.retrieved_at,
                meta.last_modified,
                meta.content_sha256,
                meta.byte_size,
                meta.license_name,
                meta.attribution,
            ),
        )

    def delete_meta(self, feed: FeedName) -> None:
        """Mark a feed incomplete: without its meta row the next update re-imports it (and sends no condition)."""
        self._db.execute("DELETE FROM meta WHERE feed = ?", (feed,))
        if self._has_validators():
            self._db.execute("DELETE FROM validators WHERE feed = ?", (feed,))
        self._maybe_commit()

    def drop_validator(self, feed: FeedName) -> None:
        """NEXT 446 r1 (safety r0 nit 6): before a changed file is imported, so an import that fails part way (rows
        committed in chunks) is never answered "unchanged" next time: the next run is a plain GET."""
        if self._has_validators():
            self._db.execute("DELETE FROM validators WHERE feed = ?", (feed,))
            self._maybe_commit()

    def _has_validators(self) -> bool:
        return self._db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'validators'"
                                ).fetchone() is not None

    def get_meta(self, feed: FeedName) -> FeedMeta | None:
        if self._has_validators():
            row = self._db.execute(_META_SELECT + " WHERE meta.feed = ?", (feed,)).fetchone()
        else:
            row = self._db.execute("SELECT * FROM meta WHERE feed = ?", (feed,)).fetchone()
        return None if row is None else _row_meta(row)

    def iter_meta(self) -> Iterator[FeedMeta]:
        sql = _META_SELECT + " ORDER BY meta.feed" if self._has_validators() else "SELECT * FROM meta ORDER BY feed"
        for row in self._db.execute(sql):
            yield _row_meta(row)

    def set_feed_check(self, feed: FeedName, checked_at: str) -> None:
        """NEXT 470: record that this logical feed was successfully refreshed (a 304 included) at `checked_at`.
        The fetchers call it inside the feed's own transaction where the feed has one (KEV: the rows, the meta and
        this stamp in one batch), so a rollback never leaves a stamp without the data it came from. Only the four
        logical feeds (allow-only; r1): never 'since', a physical nvd-*/oval-* name or anything else."""
        if feed not in FEED_CHECK_NAMES:
            raise ValueError(f"not a logical feed name: {feed!r}")
        self._db.execute(
            "INSERT INTO feed_checks (feed, checked_at) VALUES (?, ?) "
            "ON CONFLICT(feed) DO UPDATE SET checked_at = excluded.checked_at",
            (feed, checked_at))
        self._maybe_commit()

    def feed_checks(self) -> dict[str, str] | None:
        """NEXT 470: {row: stamp} of the feed_checks table: the logical feeds whose refresh last succeeded, plus the
        FEED_CHECKS_SINCE row (when the table was made). None for a store written before the table existed (an old
        KB or bundle): nothing was recorded, which is not an error and is why the report cover says nothing stale
        for it. r1 (safety r0 nit 1, pen ruling 5): a table of another layout reads the same as no table, with one
        warning line on stderr, so the vulns step and its CVE section never fail on it."""
        if not self._has_feed_checks():
            return None
        columns = {row[1] for row in self._db.execute("PRAGMA table_info(feed_checks)")}
        if not {"feed", "checked_at"} <= columns:
            print("vulnkb: warning: the feed_checks table has an unexpected layout; read as no check stamps",
                  file=sys.stderr)
            return None
        return {row[0]: row[1] for row in self._db.execute("SELECT feed, checked_at FROM feed_checks")}

    def feed_has_rows(self, feed: str) -> bool:
        """NEXT 470 r1: does the store hold any data row of this logical feed (its own table, apart from its meta row:
        a failed first EPSS import can leave rows with no meta)? Allow-only: the four feeds; a missing table is no
        data."""
        table = _FEED_ROWS.get(feed)
        if table is None:
            raise ValueError(f"not a logical feed name: {feed!r}")
        if table not in self.table_names():
            return False
        return self._db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None   # noqa: S608 - fixed name

    def feed_row_count(self, feed: str, *, release: str | None = None,
                       kind: str | None = None,
                       oval_states_fallback: bool = False) -> int:
        """NEXT 518: how many data rows the store holds for one feed, for the acceptance floor.
        Read-only. EPSS/KEV/NVD count their own table; OVAL counts one (release, kind) in
        oval_feed_rows (oval_package_states merges kinds, so it cannot show a feed's own share).
        A missing table is 0 (first import). Allow-only names; anything else is a caller bug.
        oval_states_fallback (OVAL only): when oval_feed_rows has no row at all for the release
        (a store written before that table existed, wave 3), count the release's rows in
        oval_package_states instead of reading held=0; a release that already has any feed row
        keeps the per-kind count, so a new kind's first import still has no floor."""
        if feed == "oval":
            if not release or kind not in ("cve", "usn"):
                raise ValueError(f"oval row count needs release and kind, got {release!r}/{kind!r}")
            tables = self.table_names()
            release_rows = 0
            if "oval_feed_rows" in tables:
                release_rows = int(self._db.execute(
                    "SELECT COUNT(*) FROM oval_feed_rows WHERE release = ?",
                    (release,)).fetchone()[0])
            feed_rows = 0
            if release_rows:
                feed_rows = int(self._db.execute(
                    "SELECT COUNT(*) FROM oval_feed_rows WHERE release = ? AND kind = ?",
                    (release, kind)).fetchone()[0])
            if oval_states_fallback and not release_rows and "oval_package_states" in tables:
                return int(self._db.execute(
                    "SELECT COUNT(*) FROM oval_package_states WHERE release = ?",
                    (release,)).fetchone()[0])
            return feed_rows
        if oval_states_fallback:
            raise ValueError("oval_states_fallback applies to the oval feed only")
        if release is not None or kind is not None:
            raise ValueError(f"feed {feed!r} has no release/kind rows")
        table = _FEED_ROWS.get(feed)
        if table is None:
            raise ValueError(f"not a logical feed name: {feed!r}")
        if table not in self.table_names():
            return 0
        return int(self._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608 - fixed name

    def _has_feed_checks(self) -> bool:
        return self._db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feed_checks'"
                                ).fetchone() is not None

    def condition(self, feed: FeedName, url: str, *, now: datetime):
        """NEXT 446: the Validators to send for `url`, or None (a plain GET). Only when the feed has a complete meta
        row AND a validator stored for exactly this template URL, retrieved at most VALIDATOR_MAX_AGE ago (an
        unreadable, zone-less or future time: None)."""
        from scanengine.vulnkb.http import Validators, clean_etag, clean_http_date
        meta = self.get_meta(feed)
        if meta is None or not self._has_validators():
            return None
        row = self._db.execute("SELECT url, at_url, etag, last_modified FROM validators WHERE feed = ?",
                               (feed,)).fetchone()
        if row is None or row["url"] != url or meta.source_url != url:
            return None
        try:
            retrieved = datetime.fromisoformat(meta.retrieved_at)
        except (TypeError, ValueError):
            return None
        if retrieved.tzinfo is None or not timedelta(0) <= now - retrieved <= VALIDATOR_MAX_AGE:
            return None
        at = row["at_url"]
        cond = Validators(etag=clean_etag(row["etag"]), last_modified=clean_http_date(row["last_modified"]),
                          at_url=None if at == url else at)
        return cond if cond.headers() else None

    def upsert_cve(self, rec: CveRecord) -> None:
        self._db.execute(
            """
            INSERT INTO cves (
                cve_id, published, last_modified, description,
                cvss_score, cvss_version, cvss_vector, rejected
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                published = excluded.published,
                last_modified = excluded.last_modified,
                description = excluded.description,
                cvss_score = excluded.cvss_score,
                cvss_version = excluded.cvss_version,
                cvss_vector = excluded.cvss_vector,
                rejected = excluded.rejected
            """,
            (
                rec.cve_id,
                rec.published,
                rec.last_modified,
                rec.description,
                rec.cvss_score,
                rec.cvss_version,
                rec.cvss_vector,
                int(rec.rejected),
            ),
        )
        self._maybe_commit()

    def replace_cpe_matches(self, cve_id: str, matches: list[CpeMatch]) -> None:
        self._db.execute("DELETE FROM nvd_cpe_matches WHERE cve_id = ?", (cve_id,))
        for match in matches:
            vendor, product = _vendor_product(match.criteria)
            self._db.execute(
                """
                INSERT INTO nvd_cpe_matches (
                    cve_id, config_index, node_index, operator, negate,
                    parent_operator, criteria, vulnerable,
                    version_start_including, version_start_excluding,
                    version_end_including, version_end_excluding,
                    vendor, product
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    match.config_index,
                    match.node_index,
                    match.operator,
                    int(match.negate),
                    match.parent_operator,
                    match.criteria,
                    int(match.vulnerable),
                    match.version_start_including,
                    match.version_start_excluding,
                    match.version_end_including,
                    match.version_end_excluding,
                    vendor,
                    product,
                ),
            )
        self._maybe_commit()

    def upsert_oval(self, rec: OvalPackageState) -> None:
        self._db.execute(
            """
            INSERT INTO oval_package_states (
                release, package, cve_id, fixed_version, usn_id, status
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(release, package, cve_id) DO UPDATE SET
                fixed_version = excluded.fixed_version,
                usn_id = excluded.usn_id,
                status = excluded.status
            """,
            (rec.release, rec.package, rec.cve_id, rec.fixed_version, rec.usn_id, rec.status),
        )
        self._maybe_commit()

    def begin_oval_feed(self, release: str, kind: str) -> None:
        """Start replacing what feed (release, kind) said: its old rows go. Call inside a batch
        (begin_batch) so the delete, the new rows and finish_oval_feed() are one transaction;
        a failed import rolls back to the previous rows (fix wave 3 item 5)."""
        self._db.execute("DELETE FROM oval_feed_rows WHERE release = ? AND kind = ?",
                         (release, kind))

    def add_oval_feed_row(self, kind: str, rec: OvalPackageState) -> None:
        """One (package, cve) of the feed being imported. A repeat merges in SQLite (no Python
        dict of the whole feed): the highest fix (dpkg order), the first USN, and 'vulnerable'
        if either says so."""
        self._db.execute(
            """
            INSERT INTO oval_feed_rows (release, kind, package, cve_id, fixed_version, usn_id,
                                        status) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(release, kind, package, cve_id) DO UPDATE SET
                fixed_version = dpkg_higher(fixed_version, excluded.fixed_version),
                usn_id = COALESCE(usn_id, excluded.usn_id),
                status = CASE WHEN status = 'vulnerable' OR excluded.status = 'vulnerable'
                              THEN 'vulnerable'
                              WHEN status = 'vulnerable-nofix'
                                   OR excluded.status = 'vulnerable-nofix'
                              THEN 'vulnerable-nofix' ELSE 'unverified' END
            """,
            (rec.release, kind, rec.package, rec.cve_id, rec.fixed_version, rec.usn_id,
             rec.status),
        )

    def finish_oval_feed(self, release: str, kind: str) -> tuple[int, int, int]:
        """Rebuild oval_package_states for the release from every kind's rows, in SQL: the
        highest known fix of a 'vulnerable' row wins (a host below it is still vulnerable);
        with no fix, the best status any feed gives, in the order vulnerable,
        vulnerable-nofix (affected, no fix released), unverified (no version evidence).
        Returns (rows, nofix rows, unverified rows) of feed (release, kind)."""
        db = self._db
        db.execute("DELETE FROM oval_package_states WHERE release = ?", (release,))
        db.execute(
            """
            INSERT INTO oval_package_states (release, package, cve_id, fixed_version, usn_id,
                                             status)
            SELECT release, package, cve_id,
                   dpkg_max(CASE WHEN status = 'vulnerable' THEN fixed_version END),
                   MAX(usn_id),
                   CASE WHEN SUM(status = 'vulnerable') > 0 THEN 'vulnerable'
                        WHEN SUM(status = 'vulnerable-nofix') > 0 THEN 'vulnerable-nofix'
                        ELSE 'unverified' END
            FROM oval_feed_rows WHERE release = ?
            GROUP BY release, package, cve_id
            """,
            (release,),
        )
        row = db.execute(
            """
            SELECT COUNT(*) AS n,
                   COALESCE(SUM(status = 'vulnerable-nofix'), 0) AS nofix,
                   COALESCE(SUM(status = 'unverified'), 0) AS unverified
            FROM oval_feed_rows WHERE release = ? AND kind = ?
            """,
            (release, kind),
        ).fetchone()
        self._maybe_commit()
        return int(row["n"]), int(row["nofix"]), int(row["unverified"])

    def upsert_kev(self, rec: KevRecord) -> None:
        self._db.execute(
            """
            INSERT INTO kev (
                cve_id, date_added, vendor_project, product, known_ransomware
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                date_added = excluded.date_added,
                vendor_project = excluded.vendor_project,
                product = excluded.product,
                known_ransomware = excluded.known_ransomware
            """,
            (rec.cve_id, rec.date_added, rec.vendor_project, rec.product, rec.known_ransomware),
        )
        self._maybe_commit()

    def upsert_epss(self, rec: EpssRecord) -> None:
        self._db.execute(
            """
            INSERT INTO epss (
                cve_id, score, percentile, model_version, score_date
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                score = excluded.score,
                percentile = excluded.percentile,
                model_version = excluded.model_version,
                score_date = excluded.score_date
            """,
            (rec.cve_id, rec.score, rec.percentile, rec.model_version, rec.score_date),
        )
        self._maybe_commit()

    def replace_nuclei_hints(self, pairs: list[tuple[str, str]]) -> None:
        self._db.execute("DELETE FROM nuclei_hints")
        self._db.executemany(
            "INSERT INTO nuclei_hints (cve_id, template_id) VALUES (?, ?)",
            pairs,
        )
        self._maybe_commit()

    def get_cve(self, cve_id: str) -> CveRecord | None:
        row = self._db.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        return None if row is None else _row_cve(row)

    def iter_cpe_matches_for_product(self, vendor: str, product: str) -> Iterator[CpeMatch]:
        rows = self._db.execute(
            """
            SELECT * FROM nvd_cpe_matches
            WHERE vendor = ? AND product = ?
            ORDER BY cve_id, config_index, node_index, id
            """,
            (vendor.lower(), product.lower()),
        )
        for row in rows:
            yield _row_cpe(row)

    def iter_cpe_matches_for_cve(self, cve_id: str) -> Iterator[CpeMatch]:
        """Every stored cpeMatch row of one CVE (all configurations), so the
        banner matcher can evaluate the whole AND/OR tree."""
        rows = self._db.execute(
            """
            SELECT * FROM nvd_cpe_matches
            WHERE cve_id = ?
            ORDER BY config_index, node_index, id
            """,
            (cve_id,),
        )
        for row in rows:
            yield _row_cpe(row)

    def get_oval(self, release: str, package: str, cve_id: str) -> OvalPackageState | None:
        row = self._db.execute(
            """
            SELECT * FROM oval_package_states
            WHERE release = ? AND package = ? AND cve_id = ?
            """,
            (release, package, cve_id),
        ).fetchone()
        return None if row is None else _row_oval(row)

    def iter_oval_for_package(self, release: str, package: str) -> Iterator[OvalPackageState]:
        rows = self._db.execute(
            """
            SELECT * FROM oval_package_states
            WHERE release = ? AND package = ?
            ORDER BY cve_id
            """,
            (release, package),
        )
        for row in rows:
            yield _row_oval(row)

    def iter_oval_for_package_all_releases(self, package: str) -> Iterator[OvalPackageState]:
        rows = self._db.execute(
            """
            SELECT * FROM oval_package_states
            WHERE package = ?
            ORDER BY release, cve_id
            """,
            (package,),
        )
        for row in rows:
            yield _row_oval(row)

    def releases_with_package_version(self, package: str, version: str) -> list[str]:
        """Codename list (stable order) of loaded releases whose OVAL rows for
        this package record this exact version string (full version, optional
        epoch-prefixed form, or debian/ubuntu revision). Used by Task 8 to
        infer a release when OS inventory has none."""
        wanted = _version_forms(version)
        releases: list[str] = []
        rows = self._db.execute(
            """
            SELECT DISTINCT release, fixed_version
            FROM oval_package_states
            WHERE package = ?
            ORDER BY release
            """,
            (package,),
        )
        for row in rows:
            fixed = row["fixed_version"]
            if not fixed:
                continue
            if wanted & _version_forms(fixed):
                if row["release"] not in releases:
                    releases.append(row["release"])
        return releases

    def releases_with_package_upstream(self, package: str, epoch_upstream: str) -> list[str]:
        """Codename list (sorted, distinct) of loaded releases whose OVAL rows for this package
        record a fix with this UPSTREAM version, the Ubuntu revision ignored: '8.9p1' matches a
        stored '1:8.9p1-3ubuntu0.5' (any 'N:' epoch is ignored on both sides). The exact-version
        lookup (releases_with_package_version) is the precise test; this one only says which
        releases carry that upstream version at all, so more than one is the usual answer.
        Parameterised SQL; the prefix test is done in Python over the fetched rows, like
        releases_with_package_version."""
        wanted = {v for v in (epoch_upstream, _EPOCH_PREFIX.sub("", epoch_upstream, count=1)) if v}
        releases: set[str] = set()
        rows = self._db.execute(
            """
            SELECT DISTINCT release, fixed_version
            FROM oval_package_states
            WHERE package = ?
            ORDER BY release
            """,
            (package,),
        )
        for row in rows:
            fixed = row["fixed_version"]
            if not fixed:
                continue
            stored = {fixed, _EPOCH_PREFIX.sub("", fixed, count=1)}
            if any(s.startswith(f"{w}-") for s in stored for w in wanted):
                releases.add(row["release"])
        return sorted(releases)

    def is_kev(self, cve_id: str) -> bool:
        row = self._db.execute("SELECT 1 FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
        return row is not None

    def get_epss(self, cve_id: str) -> EpssRecord | None:
        row = self._db.execute("SELECT * FROM epss WHERE cve_id = ?", (cve_id,)).fetchone()
        return None if row is None else _row_epss(row)

    def nuclei_hint(self, cve_id: str) -> str | None:
        row = self._db.execute(
            "SELECT template_id FROM nuclei_hints WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return None if row is None else row["template_id"]

    def begin_batch(self) -> None:
        conn = self._db
        if not self._in_batch():
            conn.execute("BEGIN")

    def commit_batch(self) -> None:
        if self._in_batch():
            self._db.commit()

    def rollback_batch(self) -> None:
        if self._in_batch():
            self._db.execute("ROLLBACK")

    def _in_batch(self) -> bool:
        # sqlite3: in_transaction is True after an explicit BEGIN
        return bool(self._db.in_transaction)

    def _maybe_commit(self) -> None:
        if not self._in_batch():
            self._db.commit()
