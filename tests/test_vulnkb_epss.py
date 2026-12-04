"""FIRST EPSS fetcher tests. Synthetic fixture only; no network."""
from __future__ import annotations

import gzip
import hashlib
import io
from datetime import datetime, timezone
from pathlib import Path

import pytest

import scanengine.vulnkb.epss as epss
from scanengine.vulnkb.extract import DecompressedSizeLimitError, capping_reader
from scanengine.vulnkb.http import EPSS_CURRENT, HttpGetResult, NetworkDisabledError
from scanengine.vulnkb.store import VulnStore

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "m5b" / "epss" / "epss_scores-synthetic.csv"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    yield s
    s.close()


def _serve(body: bytes, calls: list, *, etag: str | None = None, last_modified: str | None = None):
    def http_get(url, *, dest, max_bytes, **_k):
        calls.append((url, max_bytes))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url="https://epss.empiricalsecurity.com/epss_scores-0000-01-01.csv.gz",
                             status=200, last_modified=last_modified, etag=etag,
                             sha256=hashlib.sha256(body).hexdigest(), byte_size=len(body))
    return http_get


def _capped(data: bytes):
    return capping_reader(io.BytesIO(data), max_bytes=len(data) + 1)


def test_stream_import_epss_parses_model_header_and_rows(store):
    rows, model, date = epss.stream_import_epss_csv(_capped(FIXTURE.read_bytes()), store)
    assert rows == 3
    assert model == "v0000.01.01"
    assert date == "0000-01-01T00:00:00Z"
    rec = store.get_epss("CVE-0000-3001")
    assert rec.score == pytest.approx(0.97)
    assert rec.percentile == pytest.approx(0.999)
    assert rec.model_version == "v0000.01.01"
    assert store.get_epss("CVE-0000-0404") is None


def test_stream_import_epss_skips_out_of_range_score(store):
    epss.stream_import_epss_csv(_capped(FIXTURE.read_bytes()), store)
    assert store.get_epss("CVE-0000-9998") is None
    assert store.get_epss("CVE-0000-9999") is None


def test_stream_import_epss_without_comment_and_crlf(store):
    data = b"cve,epss,percentile\r\nCVE-0000-3001,0.5,2.0\r\n"
    rows, model, date = epss.stream_import_epss_csv(_capped(data), store)
    assert (rows, model, date) == (1, None, None)
    assert store.get_epss("CVE-0000-3001").percentile is None


def test_stream_import_epss_rejects_wrong_header(store):
    with pytest.raises(ValueError):
        epss.stream_import_epss_csv(_capped(b"id,score\nCVE-0000-3001,0.5\n"), store)


def test_stream_import_epss_refuses_unbounded_line(store):
    data = b"cve,epss,percentile\n" + b"A" * (epss.EPSS_MAX_LINE_CHARS + 10)
    with pytest.raises(ValueError):
        epss.stream_import_epss_csv(_capped(data), store)


def test_fetch_epss_refuses_network_when_disallowed(store, tmp_path):
    calls: list = []
    with pytest.raises(NetworkDisabledError):
        epss.fetch_epss(store, allow_network=False, http_get=_serve(b"", calls),
                        work_dir=tmp_path / "w")
    assert calls == []


def test_fetch_epss_imports_and_records_meta(store, tmp_path):
    body = gzip.compress(FIXTURE.read_bytes())
    calls: list = []
    meta = epss.fetch_epss(store, allow_network=True, http_get=_serve(body, calls),
                           work_dir=tmp_path / "w")
    assert calls == [(EPSS_CURRENT, epss.EPSS_MAX_GZ_BYTES)]
    assert meta.feed == "epss"
    assert meta.content_sha256 == hashlib.sha256(body).hexdigest()
    assert meta.last_modified == "0000-01-01T00:00:00Z"
    assert epss.EPSS_FAQ_SENTENCE in meta.attribution
    assert "EPSS data: FIRST.org" in meta.attribution
    assert store.get_meta("epss") == meta


@pytest.mark.parametrize("body", [
    b"#model_version:v0000.01.01,score_date:0000-01-02T00:00:00Z\ncve,epss,percentile\n",
    b"cve,epss,percentile\r\n",                       # no comment line, CRLF
    b"cve,epss,percentile\n\n\n",                     # header then blank lines
    b"#model_version:v0000.01.01,score_date:0000-01-02T00:00:00Z\ncve,epss,percentile\n"
    b"not-a-cve,0.5,0.5\nCVE-0000-3001,1.5,0.5\n",   # rows present, none usable
])
def test_stream_import_epss_refuses_a_file_with_no_usable_row(store, body):
    """452's twin: a feed with no interpretable row raises, and the open batch rolls back."""
    with pytest.raises(ValueError, match="usable score rows"):
        epss.stream_import_epss_csv(_capped(body), store)


def test_fetch_epss_empty_file_on_a_new_store_marks_nothing_complete(store, tmp_path):
    """452's test_feed_with_zero_rows_is_not_marked_complete: with no previous feed, a refused
    empty file leaves no meta row, no rows and no success stamp."""
    empty = b"#model_version:v0000.01.01,score_date:0000-01-02T00:00:00Z\ncve,epss,percentile\n"
    with pytest.raises(ValueError, match="usable score rows"):
        epss.fetch_epss(store, allow_network=True, http_get=_serve(gzip.compress(empty), []),
                        work_dir=tmp_path / "w")
    assert store.get_meta("epss") is None
    assert store.get_epss("CVE-0000-3001") is None
    checks = store.feed_checks()
    assert checks is not None and "epss" not in checks


def test_fetch_epss_refuses_an_empty_file_and_keeps_old_rows_meta_and_score_date(store, tmp_path):
    """NEXT 485 (452 for EPSS): a header-only file used to get a new score date and be stamped.
    The old rows, meta and score date stay; the validator is dropped; nothing is stamped."""
    calls: list = []
    etag, last_modified = '"epss-v1"', "Tue, 02 Dec 2026 10:00:00 GMT"
    good = _serve(gzip.compress(FIXTURE.read_bytes()), calls,
                  etag=etag, last_modified=last_modified)
    epss.fetch_epss(store, allow_network=True, http_get=good, work_dir=tmp_path / "w")
    old_meta = store.get_meta("epss")
    old_row = store.get_epss("CVE-0000-3001")
    old_stamp = store.feed_checks()["epss"]
    assert old_meta is not None and old_meta.last_modified == "0000-01-01T00:00:00Z"
    assert old_stamp
    assert old_row is not None and old_row.score_date == "0000-01-01T00:00:00Z"
    now = datetime.now(timezone.utc)
    assert store.condition("epss", EPSS_CURRENT, now=now) is not None

    empty = b"#model_version:v9999.99.99,score_date:9999-01-01T00:00:00Z\ncve,epss,percentile\n"
    with pytest.raises(ValueError, match="usable score rows"):
        epss.fetch_epss(store, allow_network=True, http_get=_serve(gzip.compress(empty), calls),
                        work_dir=tmp_path / "w")

    assert store.get_epss("CVE-0000-3001") == old_row
    new_meta = store.get_meta("epss")
    assert new_meta is not None
    for field in ("feed", "source_url", "retrieved_at", "last_modified", "content_sha256",
                  "byte_size", "license_name", "attribution"):
        assert getattr(new_meta, field) == getattr(old_meta, field), field
    assert new_meta.last_modified == "0000-01-01T00:00:00Z"      # not the empty file's score date
    # the validator is dropped, so the next refresh is a plain GET, not a 304 on a refused file
    assert new_meta.etag is None and new_meta.http_last_modified is None
    assert store.condition("epss", EPSS_CURRENT, now=now) is None
    # the refused file did not refresh the success stamp
    assert store.feed_checks()["epss"] == old_stamp
    # the refused download is removed
    assert not (tmp_path / "w" / "epss_scores-current.csv.gz").exists()


def test_epss_decompressed_size_limit(store, tmp_path, monkeypatch):
    monkeypatch.setattr(epss, "EPSS_MAX_UNCOMPRESSED_BYTES", 64)
    body = gzip.compress(FIXTURE.read_bytes() * 4)
    with pytest.raises(DecompressedSizeLimitError):
        epss.fetch_epss(store, allow_network=True, http_get=_serve(body, []),
                        work_dir=tmp_path / "w")
    assert not (tmp_path / "w" / "epss_scores-current.csv.gz").exists()
    assert store.get_meta("epss") is None
    assert store.get_epss("CVE-0000-3001") is None


def test_https_get_allows_redirect_on_same_allowlisted_host(tmp_path, monkeypatch):
    # The stable EPSS URL 302s to a dated file on the same host; https_get follows it.
    from test_vulnkb_http import ScriptedHandler, _install_handler, _response

    from scanengine.vulnkb.http import https_get

    dated = "https://epss.empiricalsecurity.com/epss_scores-0000-01-01.csv.gz"

    def redirect(req):
        return _response(req, status=302, headers={"Location": dated}, body=b"")

    def ok(req):
        return _response(req, status=200, headers={}, body=b"gz", url=dated)

    handler = ScriptedHandler([redirect, ok])
    _install_handler(monkeypatch, handler)
    result = https_get(EPSS_CURRENT, dest=tmp_path / "e.gz", max_bytes=1024)
    assert result.final_url == dated
    assert (tmp_path / "e.gz").read_bytes() == b"gz"
