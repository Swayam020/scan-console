"""NEXT 518 (C6): a feed file is accepted only with canonical CVE ids and, once the store
holds rows, at least half of them; a truncated-but-valid file is refused like an empty one.

Synthetic data only: 192.0.2.x-free, RFC-style CVE-0000-nnnn ids, no sockets."""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
from datetime import datetime, timezone
from pathlib import Path

import pytest

from scanengine.vulnkb import epss, oval
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
    HttpGetResult,
)
from scanengine.vulnkb.oval import OvalFormatError, stream_import_oval_xml
from scanengine.vulnkb.store import EpssRecord, VulnStore

NS = ('xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
      'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"')


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")
    monkeypatch.setattr("socket.socket", blocked)


def _store(tmp_path: Path) -> VulnStore:
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    return s


def _epss_csv(rows: list[str], *, model="v9", date="9999-01-01T00:00:00Z") -> bytes:
    head = f"#model_version:{model},score_date:{date}\ncve,epss,percentile\n"
    return (head + "".join(r + "\n" for r in rows)).encode()


def _epss_ids(n: int, start: int = 0) -> list[str]:
    return [f"CVE-0000-{i:04d},0.5,0.5" for i in range(start, start + n)]


def _serve(body: bytes, *, etag: str | None = None, last_modified: str | None = None):
    def http_get(url, *, dest, max_bytes, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url=url, status=200, last_modified=last_modified,
                             etag=etag, sha256=hashlib.sha256(body).hexdigest(),
                             byte_size=len(body))
    return http_get


def _count(store: VulnStore) -> int:
    return store._db.execute("SELECT COUNT(*) FROM epss").fetchone()[0]


# --- EPSS: id pattern ---------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "CVE-,0.5,0.5",             # no year/sequence
    "CVE-2026-123,0.5,0.5",     # 3-digit sequence
    "CVE-26-1234,0.5,0.5",      # 2-digit year
    "CVE-2026-12345x,0.5,0.5",  # trailing junk
    "cve-2026-1234,0.5,0.5",    # lower case
    " CVE-2026-1234,0.5,0.5",   # leading space
    "CVE-2026-1234,0.5,0.5,extra",  # extra field is fine, id still canonical
])
def test_epss_id_pattern_decides_a_row(tmp_path, bad):
    store = _store(tmp_path)
    try:
        data = _epss_csv([bad])
        if bad.endswith(",extra"):
            rows, _, _ = epss.stream_import_epss_csv(io.BytesIO(data), store)
            assert rows == 1
            return
        with pytest.raises(ValueError, match="usable score rows"):
            epss.stream_import_epss_csv(io.BytesIO(data), store)
        assert _count(store) == 0
    finally:
        store.close()


def test_epss_four_and_five_digit_sequences_are_usable(tmp_path):
    store = _store(tmp_path)
    try:
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(["CVE-2026-1234,0.5,0.5", "CVE-2026-12345,0.5,0.5"])), store)
        assert rows == 2
        assert store.get_epss("CVE-2026-1234") is not None
        assert store.get_epss("CVE-2026-12345") is not None
    finally:
        store.close()


# --- EPSS: half-of-held floor --------------------------------------------------

def _seed_epss(tmp_path, n: int):
    store = _store(tmp_path)
    rows, _, _ = epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_epss_ids(n))), store)
    assert rows == n
    return store


def test_epss_first_import_accepts_one_row(tmp_path):
    store = _store(tmp_path)
    try:
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(["CVE-0000-0001,0.5,0.5"])), store)
        assert rows == 1
    finally:
        store.close()


def test_epss_half_is_accepted_below_half_is_refused_and_old_rows_stay(tmp_path):
    store = _seed_epss(tmp_path, 500)
    old = store.get_epss("CVE-0000-0000")
    try:
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(_epss_ids(250))), store)
        assert rows == 250
        # exactly half is accepted; EPSS is upsert-only, so the rows it did not carry stay
        assert store.get_epss("CVE-0000-0250") is not None
        assert store.get_epss("CVE-0000-0499") is not None
        assert _count(store) == 500
        with pytest.raises(ValueError, match=r"249 usable.*half.*500"):
            epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_epss_ids(249))), store)
        # the refused file changed nothing at all: same rows, same scores
        assert _count(store) == 500
        assert store.get_epss("CVE-0000-0000") == old
        assert store.get_epss("CVE-0000-0499") is not None
        assert store.get_epss("CVE-0000-0250") is not None
        assert old is not None
    finally:
        store.close()


def test_epss_floor_sees_old_ids_replaced_in_place(tmp_path):
    """The floor counts the rows the store holds, not the rows this file would replace."""
    store = _seed_epss(tmp_path, 20)
    try:
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(_epss_ids(10))), store)
        assert rows == 10
        assert _count(store) == 20          # 10 replaced in place + 10 older rows
        assert store.get_epss("CVE-0000-0019") is not None
    finally:
        store.close()


def test_epss_refusal_is_atomic_even_past_a_batch_boundary(tmp_path, monkeypatch):
    """A refused file must leave no committed chunk, though _BATCH is only 3 here."""
    monkeypatch.setattr(epss, "_BATCH", 3)
    store = _seed_epss(tmp_path, 10)
    try:
        with pytest.raises(ValueError, match="half"):
            epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_epss_ids(4))), store)
        assert _count(store) == 10
        assert store.get_epss("CVE-0000-0009") is not None
    finally:
        store.close()


def test_fetch_epss_refused_floor_keeps_rows_meta_and_stamp(tmp_path):
    store = _store(tmp_path)
    work = tmp_path / "w"
    try:
        good = _serve(gzip.compress(_epss_csv(_epss_ids(60))),
                      etag='"v1"', last_modified="Tue, 02 Dec 2026 10:00:00 GMT")
        epss.fetch_epss(store, allow_network=True, http_get=good, work_dir=work)
        old_meta, old_stamp = store.get_meta("epss"), store.feed_checks()["epss"]
        assert old_meta is not None and old_stamp
        now = datetime.now(timezone.utc)
        assert store.condition("epss", EPSS_CURRENT, now=now) is not None

        truncated = _serve(gzip.compress(_epss_csv(_epss_ids(29))), etag='"v2"')
        with pytest.raises(ValueError, match=r"29 usable.*half.*60"):
            epss.fetch_epss(store, allow_network=True, http_get=truncated, work_dir=work)
        assert _count(store) == 60
        assert store.get_epss("CVE-0000-0059") is not None
        new_meta = store.get_meta("epss")
        for field in ("feed", "source_url", "retrieved_at", "last_modified",
                      "content_sha256", "byte_size", "license_name", "attribution"):
            assert getattr(new_meta, field) == getattr(old_meta, field), field
        assert new_meta.etag is None and new_meta.http_last_modified is None
        assert store.condition("epss", EPSS_CURRENT, now=now) is None
        assert store.feed_checks()["epss"] == old_stamp
        assert not (work / "epss_scores-current.csv.gz").exists()
    finally:
        store.close()


# --- OVAL helpers --------------------------------------------------------------

def _doc(definitions="", tests="", objects="", states=""):
    return (f'<?xml version="1.0"?><oval_definitions {NS}>'
            f"<definitions>{definitions}</definitions><tests>{tests}</tests>"
            f"<objects>{objects}</objects><states>{states}</states>"
            "</oval_definitions>").encode()


def _defn(n, cves, *, cls="vulnerability"):
    refs = "".join(f'<reference source="CVE" ref_id="{c}"/>' for c in cves)
    return (f'<definition id="oval:t:def:{n}" class="{cls}" version="1">'
            f"<metadata><title>t{n}</title>{refs}</metadata>"
            f'<criteria><criterion test_ref="oval:t:tst:{n}"/></criteria></definition>')


def _body(n, name):
    return (f'<linux:dpkginfo_test id="oval:t:tst:{n}" version="1" check="at least one">'
            f'<linux:object object_ref="oval:t:obj:{n}"/>'
            f'<linux:state state_ref="oval:t:ste:{n}"/></linux:dpkginfo_test>',
            f'<linux:dpkginfo_object id="oval:t:obj:{n}" version="1">'
            f"<linux:name>{name}</linux:name></linux:dpkginfo_object>",
            (f'<linux:dpkginfo_state id="oval:t:ste:{n}" version="1">'
             '<linux:evr datatype="debian_evr_string" operation="less than">'
             "1.0-1</linux:evr></linux:dpkginfo_state>"))


def _oval(n_defs: int, *, start: int = 0, kind="cve", cls="vulnerability", bad_ids=()):
    defs, tests, objects, states = [], [], [], []
    for i in range(start, start + n_defs):
        cve = f"CVE-0000-{i:04d}"
        if i in bad_ids:
            cve = "CVE-0000-"
        defs.append(_defn(i, [cve], cls=cls))
        t, o, s = _body(i, f"pkg{i}")
        tests.append(t)
        objects.append(o)
        states.append(s)
    return _doc("".join(defs), "".join(tests), "".join(objects), "".join(states))


def _load(store, xml, *, release="jammy", kind="cve", stats=None):
    kw = {} if stats is None else {"stats": stats}
    return stream_import_oval_xml(io.BytesIO(xml), store, release=release, kind=kind, **kw)


def _feed_rows(store, release="jammy", kind="cve") -> int:
    return store._db.execute(
        "SELECT COUNT(*) FROM oval_feed_rows WHERE release = ? AND kind = ?",
        (release, kind)).fetchone()[0]


def test_oval_id_pattern_skips_a_bad_cve_id(tmp_path):
    store = _store(tmp_path)
    try:
        stats = oval.OvalImportStats()
        assert _load(store, _oval(2, bad_ids={0}), stats=stats) == 1
        assert store.get_oval("jammy", "pkg0", "CVE-0000-") is None
        assert store.get_oval("jammy", "pkg1", "CVE-0000-0001") is not None
        assert stats.rows == 1
    finally:
        store.close()


def test_oval_first_import_accepts_one_row(tmp_path):
    store = _store(tmp_path)
    try:
        assert _load(store, _oval(1)) == 1
    finally:
        store.close()


def test_oval_half_is_accepted_below_half_refused_and_old_rows_stay(tmp_path):
    store = _store(tmp_path)
    try:
        assert _load(store, _oval(10)) == 10
        assert _load(store, _oval(5, start=10)) == 5       # exactly half: accepted
        assert _feed_rows(store) == 5
        assert store.get_oval("jammy", "pkg9", "CVE-0000-0009") is None
        with pytest.raises(OvalFormatError, match=r"2 usable rows, fewer than half the 5 rows"):
            _load(store, _oval(2, start=20))
        assert _feed_rows(store) == 5
        assert store.get_oval("jammy", "pkg10", "CVE-0000-0010") is not None
        assert store.get_oval("jammy", "pkg14", "CVE-0000-0014") is not None
        assert store.get_oval("jammy", "pkg20", "CVE-0000-0020") is None
    finally:
        store.close()


def test_oval_floor_is_per_release_and_kind(tmp_path):
    store = _store(tmp_path)
    try:
        _load(store, _oval(10), release="jammy", kind="cve")
        _load(store, _oval(10), release="jammy", kind="usn")
        _load(store, _oval(10), release="noble", kind="cve")
        # noble cve holds 10 of its own; a 2-row file is under half even though jammy is large
        with pytest.raises(OvalFormatError, match="half"):
            _load(store, _oval(2, start=30), release="noble", kind="cve")
        assert _feed_rows(store, "noble", "cve") == 10
        # a brand-new release's first file has no floor: 1 row imports
        assert _load(store, _oval(1, start=40), release="focal", kind="cve") == 1
        # the other kind of the same release is untouched by the cve floor
        assert _load(store, _oval(5, start=50), release="jammy", kind="usn") == 5
    finally:
        store.close()


def test_oval_refusal_records_stats_and_fetch_keeps_meta(tmp_path):
    store = _store(tmp_path)
    work = tmp_path / "w"
    cve_url = OVAL_CVE_BZ2.format(release="jammy")
    usn_url = OVAL_USN_BZ2.format(release="jammy")

    def server(cve_body, usn_body, *, etag=None):
        bodies = {cve_url: bz2.compress(cve_body), usn_url: bz2.compress(usn_body),
                  OVAL_LICENSE: b"licence\n"}

        def http_get(url, *, dest, max_bytes, **_k):
            body = bodies[url]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
            return HttpGetResult(final_url=url, status=200, last_modified=None,
                                 sha256=hashlib.sha256(body).hexdigest(),
                                 byte_size=len(body), etag=etag)
        return http_get

    try:
        oval.fetch_ubuntu_oval(store, allow_network=True,
                               http_get=server(_oval(12), _oval(3, cls="patch"), etag='"v1"'),
                               work_dir=work, releases=("jammy",))
        old_meta = store.get_meta("oval-jammy-cve")
        old_stamp = store.feed_checks()["oval"]
        assert old_meta is not None and old_stamp
        now = datetime.now(timezone.utc)
        assert store.condition("oval-jammy-cve", cve_url, now=now) is not None

        stats: list = []
        with pytest.raises(OvalFormatError, match="half"):
            oval.fetch_ubuntu_oval(
                store, allow_network=True,
                http_get=server(_oval(2, start=60), _oval(3, cls="patch"), etag='"v2"'),
                work_dir=work, releases=("jammy",), import_stats=stats)
        by_feed = {(s.release, s.kind): s for s in stats}
        assert by_feed[("jammy", "cve")].refused and "half" in by_feed[("jammy", "cve")].refused
        assert by_feed[("jammy", "cve")].rows == 2
        assert by_feed[("jammy", "usn")].refused is None
        assert _feed_rows(store, "jammy", "cve") == 12
        assert store.get_oval("jammy", "pkg0", "CVE-0000-0000") is not None
        assert store.get_oval("jammy", "pkg60", "CVE-0000-0060") is None
        new_meta = store.get_meta("oval-jammy-cve")
        for field in ("feed", "source_url", "retrieved_at", "last_modified",
                      "content_sha256", "byte_size", "license_name", "attribution"):
            assert getattr(new_meta, field) == getattr(old_meta, field), field
        assert new_meta.etag is None and new_meta.http_last_modified is None
        assert store.condition("oval-jammy-cve", cve_url, now=now) is None
        assert store.feed_checks()["oval"] == old_stamp
        assert not (work / "com.ubuntu.jammy.cve.oval.xml.bz2").exists()
    finally:
        store.close()


# --- store helper --------------------------------------------------------------

def test_feed_row_count_is_read_only_and_validates_names(tmp_path):
    store = _store(tmp_path)
    try:
        assert store.feed_row_count("epss") == 0
        store.upsert_epss(EpssRecord("CVE-0000-0001", 0.5, 0.5, "v0", None))
        assert store.feed_row_count("epss") == 1
        assert store.feed_row_count("oval", release="jammy", kind="cve") == 0
        with pytest.raises(ValueError):
            store.feed_row_count("oval")
        with pytest.raises(ValueError):
            store.feed_row_count("oval", release="jammy", kind="bogus")
        with pytest.raises(ValueError):
            store.feed_row_count("kev", release="jammy")
        with pytest.raises(ValueError):
            store.feed_row_count("not-a-feed")
    finally:
        store.close()