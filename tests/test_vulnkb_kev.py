"""CISA KEV fetcher tests. Synthetic fixture only; no network."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scanengine.vulnkb.http import (
    KEV_JSON,
    KEV_LICENSE,
    HttpGetResult,
    NetworkDisabledError,
    SizeLimitError,
)
from scanengine.vulnkb.kev import (
    KEV_LICENSE_PARAGRAPH,
    KEV_MAX_BYTES,
    fetch_kev,
    import_kev_json,
)
from scanengine.vulnkb.store import VulnStore

FIXTURE = (Path(__file__).resolve().parent / "fixtures" / "m5b" / "kev"
           / "known_exploited_vulnerabilities.synthetic.json")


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


def _serve(files: dict[str, bytes], calls: list | None = None):
    def http_get(url, *, dest, max_bytes, **_k):
        if calls is not None:
            calls.append((url, max_bytes))
        body = files[url]
        if len(body) > max_bytes:
            raise SizeLimitError(f"body exceeded {max_bytes} bytes")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url=url, status=200, last_modified="Mon, 01 Jan 0000",
                             sha256=hashlib.sha256(body).hexdigest(), byte_size=len(body))
    return http_get


def test_import_kev_fixture_roundtrip(store):
    n = import_kev_json(FIXTURE.read_bytes(), store)
    assert n == 2
    assert store.is_kev("CVE-0000-3001")
    assert store.is_kev("CVE-0000-3002")
    assert not store.is_kev("CVE-0000-3003")


def test_import_kev_skips_entry_without_cve_id(store):
    doc = {"vulnerabilities": [{"product": "x"}, {"cveID": ""}, {"cveID": "not-a-cve"},
                               {"cveID": "CVE-0000-3001", "dateAdded": "0000-01-01"}]}
    assert import_kev_json(json.dumps(doc).encode(), store) == 1
    assert store.is_kev("CVE-0000-3001")


def test_import_kev_rejects_document_without_list(store):
    with pytest.raises(ValueError):
        import_kev_json(b'{"count": 0}', store)


def test_fetch_kev_refuses_network_when_disallowed(store, tmp_path):
    calls: list = []
    with pytest.raises(NetworkDisabledError):
        fetch_kev(store, allow_network=False, http_get=_serve({}, calls), work_dir=tmp_path / "w")
    assert calls == []


def test_fetch_kev_enforces_size_limit(store, tmp_path):
    calls: list = []
    big = b" " * (KEV_MAX_BYTES + 1)
    with pytest.raises(SizeLimitError):
        fetch_kev(store, allow_network=True, http_get=_serve({KEV_JSON: big}, calls),
                  work_dir=tmp_path / "w")
    assert calls == [(KEV_JSON, KEV_MAX_BYTES)]
    assert store.get_meta("kev") is None
    assert not (tmp_path / "w" / "known_exploited_vulnerabilities.json").exists()


def test_import_kev_refuses_oversized_body(store):
    with pytest.raises(SizeLimitError):
        import_kev_json(b" " * (KEV_MAX_BYTES + 1), store)


def test_fetch_kev_records_meta_and_publisher_paragraph(store, tmp_path):
    licence = (KEV_LICENSE_PARAGRAPH + " \n \n \nCreative Commons Legal Code\n").encode()
    files = {KEV_JSON: FIXTURE.read_bytes(), KEV_LICENSE: licence}
    meta = fetch_kev(store, allow_network=True, http_get=_serve(files), work_dir=tmp_path / "w")
    assert meta.feed == "kev"
    assert meta.source_url == KEV_JSON
    assert meta.content_sha256 == hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert KEV_LICENSE_PARAGRAPH in meta.attribution
    assert KEV_LICENSE in meta.attribution
    assert "Legal Code" not in meta.attribution
    assert store.get_meta("kev") == meta
    assert store.is_kev("CVE-0000-3002")


def test_fetch_kev_uses_the_live_paragraph_when_wording_changes(store, tmp_path):
    files = {KEV_JSON: FIXTURE.read_bytes(),
             KEV_LICENSE: b"New publisher wording,\nwrapped over two lines.\n\nLegal code\n"}
    meta = fetch_kev(store, allow_network=True, http_get=_serve(files), work_dir=tmp_path / "w")
    assert meta.attribution.startswith("New publisher wording, wrapped over two lines.\n")


# fix wave 3 item 14: the licence is fetched before the rows are committed, so a licence
# failure leaves neither KEV rows nor a meta row
def test_wave3_item14_a_licence_failure_leaves_no_kev_rows(store, tmp_path):
    files = {KEV_JSON: FIXTURE.read_bytes()}          # KEV_LICENSE missing: KeyError, like a 404
    with pytest.raises(KeyError):
        fetch_kev(store, allow_network=True, http_get=_serve(files), work_dir=tmp_path / "w")
    assert store.get_meta("kev") is None
    assert not store.is_kev("CVE-0000-3002")


def test_wave3_item14_kev_byte_size_is_the_download_size(store, tmp_path):
    files = {KEV_JSON: FIXTURE.read_bytes(), KEV_LICENSE: KEV_LICENSE_PARAGRAPH.encode()}
    meta = fetch_kev(store, allow_network=True, http_get=_serve(files), work_dir=tmp_path / "w")
    assert meta.byte_size == len(FIXTURE.read_bytes())
