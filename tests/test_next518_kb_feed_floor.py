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

import scanengine.vulnkb.update as update
from scanengine.vulnkb import epss, oval
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
    HttpGetResult,
)
from scanengine.vulnkb.oval import OvalFormatError, stream_import_oval_xml
from scanengine.vulnkb.store import EpssRecord, OvalPackageState, VulnStore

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


def _epss_ids(n: int, start: int = 0, *, score: str = "0.5") -> list[str]:
    return [f"CVE-0000-{i:04d},{score},{score}" for i in range(start, start + n)]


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
        with pytest.raises(ValueError, match=r"249 distinct usable.*half.*500"):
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
        with pytest.raises(ValueError, match=r"29 distinct usable.*half.*60"):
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


def _oval(n_defs: int, *, start: int = 0, kind="cve", cls="vulnerability", bad_ids=(),
          bad_ref_ids=None):
    defs, tests, objects, states = [], [], [], []
    for i in range(start, start + n_defs):
        cve = f"CVE-0000-{i:04d}"
        if i in bad_ids:
            cve = "CVE-0000-"
        if bad_ref_ids and i in bad_ref_ids:
            cve = bad_ref_ids[i]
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

# --- r1: F1 distinct ids, F2 no-write-on-refusal, F3 fullmatch, F4 cap, F7-F9 ----

def test_epss_floor_counts_distinct_ids_not_padded_lines(tmp_path):
    """F1 (P1): one id repeated 50 times (or 25 ids twice) must not reach half of 100 held."""
    store = _seed_epss(tmp_path, 100)
    try:
        for padded in (["CVE-0000-0001,0.9,0.9"] * 50,
                       [f"CVE-0000-{i:04d},0.9,0.9" for i in range(25)] * 2):
            with pytest.raises(ValueError, match=r"distinct usable.*half.*100"):
                epss.stream_import_epss_csv(io.BytesIO(_epss_csv(padded)), store)
            assert store.get_epss("CVE-0000-0001").score == pytest.approx(0.5)
            assert store.get_epss("CVE-0000-0099") is not None
        # 50 distinct ids: exactly half, accepted
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(_epss_ids(50, score="0.9"))), store)
        assert rows == 50
    finally:
        store.close()


def test_epss_refused_file_changes_no_row_even_past_a_batch_boundary(tmp_path, monkeypatch):
    """F2 (M3, M16): a refused file carries different scores/date; no row may change."""
    monkeypatch.setattr(epss, "_BATCH", 3)
    store = _seed_epss(tmp_path, 10)
    try:
        with pytest.raises(ValueError, match="half"):
            epss.stream_import_epss_csv(
                io.BytesIO(_epss_csv(_epss_ids(4, score="0.9"), date="2026-12-04")), store)
        rows = store._db.execute("SELECT score, score_date FROM epss").fetchall()
        assert len(rows) == 10
        assert all(r["score"] == pytest.approx(0.5) and r["score_date"] == "9999-01-01T00:00:00Z"
                   for r in rows)
        assert store.feed_row_count("epss") == 10
    finally:
        store.close()


def test_update_kb_epss_floor_refusal_keeps_rows_meta_and_stamp(tmp_path):
    """F1/F2 through update_kb: duplicate-padded truncated file with a new score/date."""
    first = _run_epss(tmp_path, _epss_csv(_epss_ids(100), date="2026-01-01"))
    assert first.ok, first.notes
    store = VulnStore.open_readonly(tmp_path / "kb" / "vulnkb.sqlite")
    try:
        old_meta = store.get_meta("epss")
        old_stamp = store.feed_checks()["epss"]
        old_row = store.get_epss("CVE-0000-0001")
        assert old_row is not None and old_row.score_date == "2026-01-01"
        assert old_stamp
    finally:
        store.close()
    padded = ["CVE-0000-0001,0.9,0.9"] * 60
    result = _run_epss(tmp_path, _epss_csv(padded, date="2026-12-04"))
    assert result.failed == ["epss"] and not result.ok
    failure = [n for n in result.notes if n.startswith("epss failed:")]
    assert len(failure) == 1 and "distinct usable" in failure[0]
    assert "half" in failure[0]
    store = VulnStore.open_readonly(tmp_path / "kb" / "vulnkb.sqlite")
    try:
        assert store.get_epss("CVE-0000-0001") == old_row
        assert store.feed_checks()["epss"] == old_stamp
        new_meta = store.get_meta("epss")
        assert new_meta is not None
        for field in ("feed", "source_url", "retrieved_at", "last_modified",
                      "content_sha256", "byte_size"):
            assert getattr(new_meta, field) == getattr(old_meta, field), field
        assert store.feed_row_count("epss") == 100
        assert store._db.execute(
            "SELECT COUNT(*) FROM epss WHERE score_date = '2026-12-04'").fetchone()[0] == 0
    finally:
        store.close()


def _run_epss(tmp_path, body: bytes):
    import gzip as _gzip
    import hashlib as _hashlib
    calls: list = []

    def http_get(url, *, dest, max_bytes, **_k):
        calls.append(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = _gzip.compress(body)
        dest.write_bytes(data)
        return HttpGetResult(final_url=url, status=200, last_modified=None,
                             sha256=_hashlib.sha256(data).hexdigest(), byte_size=len(data))

    return update.update_kb(store_path=tmp_path / "kb" / "vulnkb.sqlite", allow_network=True,
                            feeds=["epss"], http_get=http_get)


@pytest.mark.parametrize("ref_id", [
    "CVE-0000-1234junk",      # trailing suffix: fullmatch, not match (M9)
    "CVE-0000-123",           # short sequence
    "xCVE-0000-1234",         # leading junk
    "CVE-００００-１２３４",  # non-ASCII digits: [0-9], not \d (M15)
])
def test_oval_id_pattern_rejects_non_canonical_ref_ids(tmp_path, ref_id):
    """F3: a trailing-suffix ref_id and a non-ASCII digit id must not make a row."""
    store = _store(tmp_path)
    try:
        stats = oval.OvalImportStats()
        assert _load(store, _oval(2, bad_ref_ids={0: ref_id}), stats=stats) == 1
        assert store.get_oval("jammy", "pkg0", ref_id) is None
        assert store.get_oval("jammy", "pkg1", "CVE-0000-0001") is not None
    finally:
        store.close()


def test_epss_id_pattern_rejects_long_and_non_ascii_ids(tmp_path):
    """F4, updated by NEXT 537 (pen ruling Q1): 8 digits are canonical now; a sequence past the
    new upper bound and Unicode digits stay refused.

    The bound moved from 7 to 8 because NEXT 537 goal 2 decided that 8-digit CVE sequences
    are kept (acceptance test_d_epss). A 20-digit sequence is still junk, and the fullwidth
    digit id is refused exactly as before."""
    store = _store(tmp_path)
    try:
        for bad in ("CVE-2026-" + "1" * 20 + ",0.5,0.5", "CVE-００００-１２３４,0.5,0.5"):
            with pytest.raises(ValueError, match="usable score rows"):
                epss.stream_import_epss_csv(io.BytesIO(_epss_csv([bad])), store)
        assert _count(store) == 0
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv(["CVE-2026-12345678,0.5,0.5"])), store)
        assert rows == 1
        assert store.get_epss("CVE-2026-12345678") is not None
    finally:
        store.close()


def test_epss_overlong_complete_line_is_skipped_and_tail_still_raises(tmp_path):
    """F4: the cap is true for a complete line; an oversized score field stays unusable.

    The 5009-char canonical id is skipped as an over-long line, and so is a 5003-char score
    field on an otherwise short row: a line longer than EPSS_MAX_LINE_CHARS never yields.
    """
    store = _store(tmp_path)
    try:
        long_id = "CVE-2026-" + "1" * 5000
        long_score = "0." + "0" * 5000 + "5"
        body = (f"{long_id},0.5,0.5\n".encode()
                + f"CVE-2026-1234,{long_score},0.5\n".encode()
                + b"CVE-2026-9999,0.5,0.5\n")
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv([r.decode() for r in body.splitlines()])), store)
        assert rows == 1
        assert store.get_epss("CVE-2026-9999") is not None
        assert store.get_epss(long_id) is None
        assert store.get_epss("CVE-2026-1234") is None
        # the unterminated tail over the cap still aborts (base behaviour, unchanged)
        with pytest.raises(ValueError, match="line too long"):
            epss.stream_import_epss_csv(
                io.BytesIO(b"cve,epss,percentile\n" + b"A" * (epss.EPSS_MAX_LINE_CHARS + 1)),
                store)
    finally:
        store.close()


def test_epss_overlong_line_does_not_pad_the_floor(tmp_path):
    """F4 + F1: skipped lines do not count as usable rows."""
    store = _seed_epss(tmp_path, 10)
    try:
        long_id = "CVE-0000-" + "1" * 5000
        with pytest.raises(ValueError, match="half"):
            epss.stream_import_epss_csv(
                io.BytesIO(_epss_csv([long_id] * 20 + _epss_ids(4, score="0.9"))), store)
        assert _count(store) == 10
        assert store.get_epss("CVE-0000-0000").score == pytest.approx(0.5)
    finally:
        store.close()


def test_oval_legacy_store_without_feed_rows_falls_back_to_states(tmp_path):
    """F7 (P5): a pre-wave-3 store with only oval_package_states must not read held=0."""
    store = _store(tmp_path)
    try:
        for i in range(50):
            store.upsert_oval(OvalPackageState(
                release="jammy", package=f"pkg{i}", cve_id=f"CVE-0000-{i:04d}",
                fixed_version="1.0-1", usn_id=None, status="vulnerable"))
        assert store.feed_row_count("oval", release="jammy", kind="cve") == 0
        with pytest.raises(OvalFormatError, match="half"):
            _load(store, _oval(1, start=99))
        assert store._db.execute(
            "SELECT COUNT(*) FROM oval_package_states WHERE release='jammy'").fetchone()[0] == 50
        # a release with no states at all still has no floor
        assert _load(store, _oval(1), release="focal") == 1
    finally:
        store.close()


def test_oval_fallback_is_per_release_and_needs_no_feed_rows(tmp_path):
    """F7: one release's feed rows do not hide another legacy release's merged states."""
    store = _store(tmp_path)
    try:
        for i in range(20):
            store.upsert_oval(OvalPackageState(
                release="jammy", package=f"pkg{i}", cve_id=f"CVE-0000-{i:04d}",
                fixed_version="1.0-1", usn_id=None, status="vulnerable"))
        assert _load(store, _oval(10), release="noble") == 10   # another release's first import
        with pytest.raises(OvalFormatError, match="half"):
            _load(store, _oval(2, start=30), release="jammy")
        assert store._db.execute(
            "SELECT COUNT(*) FROM oval_package_states WHERE release='jammy'").fetchone()[0] == 20
        # a store where jammy cve feed rows exist: the per-kind count is used, and usn may start
        assert _load(store, _oval(10), release="jammy", kind="cve") == 10
        assert _load(store, _oval(1, start=40), release="jammy", kind="usn") == 1
    finally:
        store.close()


def test_oval_all_malformed_cve_ids_say_no_usable_cve_ids(tmp_path):
    """F8 (P2d): every reference id malformed is not "the file has no definitions"."""
    store = _store(tmp_path)
    try:
        stats = oval.OvalImportStats()
        with pytest.raises(OvalFormatError, match="usable CVE ids"):
            _load(store, _oval(12, bad_ref_ids={i: "CVE-0000-" for i in range(12)}), stats=stats)
        assert stats.refused == "the file has no usable CVE ids"
        assert "no definitions" not in stats.refused
    finally:
        store.close()


def test_floor_refusal_note_is_not_the_brand_new_release_case(tmp_path):
    """F9: the update.py suffix belongs only to a genuinely empty feed."""
    store_path = tmp_path / "kb.sqlite"
    store = VulnStore(store_path)
    store.initialize()
    work = tmp_path / "w"
    cve_url = OVAL_CVE_BZ2.format(release="jammy")
    usn_url = OVAL_USN_BZ2.format(release="jammy")

    def server(cve_body, usn_body):
        bodies = {cve_url: bz2.compress(cve_body), usn_url: bz2.compress(usn_body),
                  OVAL_LICENSE: b"licence\n"}

        def http_get(url, *, dest, max_bytes, **_k):
            body = bodies[url]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
            return HttpGetResult(final_url=url, status=200, last_modified=None,
                                 sha256=hashlib.sha256(body).hexdigest(), byte_size=len(body))
        return http_get

    try:
        oval.fetch_ubuntu_oval(store, allow_network=True,
                               http_get=server(_oval(12), _oval(3, cls="patch")),
                               work_dir=work, releases=("jammy",))
        store.close()
        result = update.update_kb(
            store_path=store_path, allow_network=True, feeds=["oval"],
            http_get=server(_oval(2, start=60), _oval(3, cls="patch")),
            ubuntu_releases=("jammy",), work_dir=tmp_path / "w2")
        failure = [n for n in result.notes if n.startswith("oval failed:")]
        assert len(failure) == 1, result.notes
        assert "brand-new" not in failure[0]
        # the genuinely empty file still keeps the suffix
        empty = b'<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>'
        result = update.update_kb(
            store_path=store_path, allow_network=True, feeds=["oval"],
            http_get=server(empty, _oval(3, cls="patch")),
            ubuntu_releases=("jammy",), work_dir=tmp_path / "w3")
        failure = [n for n in result.notes if n.startswith("oval failed:")]
        assert len(failure) == 1, result.notes
        assert "a brand-new release's feed may be legitimately empty" in failure[0]
    finally:
        store.close()


def test_feed_row_count_oval_states_fallback_validation(tmp_path):
    store = _store(tmp_path)
    try:
        assert store.feed_row_count("oval", release="jammy", kind="cve",
                                    oval_states_fallback=True) == 0
        with pytest.raises(ValueError):
            store.feed_row_count("epss", oval_states_fallback=True)
    finally:
        store.close()
