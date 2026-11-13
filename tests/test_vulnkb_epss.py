"""FIRST EPSS fetcher tests. Synthetic fixture only; no network."""
from __future__ import annotations

import gzip
import hashlib
import io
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


def _serve(body: bytes, calls: list):
    def http_get(url, *, dest, max_bytes, **_k):
        calls.append((url, max_bytes))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url="https://epss.empiricalsecurity.com/epss_scores-0000-01-01.csv.gz",
                             status=200, last_modified=None,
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
