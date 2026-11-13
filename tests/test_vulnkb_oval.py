"""Ubuntu OVAL/USN fetcher tests. Synthetic fixtures only — no network."""
from __future__ import annotations

import bz2
import io
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scanengine.vulnkb.extract import DecompressedSizeLimitError
from scanengine.vulnkb.http import (
    HttpGetResult,
    NetworkDisabledError,
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
)
from scanengine.vulnkb.oval import (
    DEFAULT_UBUNTU_RELEASES,
    OVAL_MAX_BZ2_BYTES,
    fetch_ubuntu_oval,
    stream_import_oval_xml,
)
from scanengine.vulnkb.store import VulnStore

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m5b" / "oval"
CVE_XML = FIXTURES / "com.ubuntu.jammy.cve.synthetic.xml"
USN_XML = FIXTURES / "com.ubuntu.jammy.usn.synthetic.xml"


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def _store(tmp_path: Path) -> VulnStore:
    store = VulnStore(tmp_path / "vulnkb.sqlite")
    store.initialize()
    return store


def test_stream_import_oval_cve_fixture(tmp_path):
    store = _store(tmp_path)
    with CVE_XML.open("rb") as fp:
        n = stream_import_oval_xml(fp, store, release="jammy", kind="cve")
    assert n >= 1
    rec = store.get_oval("jammy", "widgetd", "CVE-0000-2001")
    assert rec is not None
    assert rec.fixed_version is not None
    assert rec.fixed_version.endswith("1.2.3-4ubuntu0.1")
    assert rec.status == "vulnerable"
    assert store.get_oval("jammy", "widgetd", "CVE-0000-2999") is None
    store.close()


def test_stream_import_oval_usn_fixture(tmp_path):
    store = _store(tmp_path)
    with USN_XML.open("rb") as fp:
        n = stream_import_oval_xml(fp, store, release="jammy", kind="usn")
    assert n >= 1
    rec = store.get_oval("jammy", "widgetd", "CVE-0000-2001")
    assert rec is not None
    assert rec.usn_id == "USN-0001-1"
    assert rec.fixed_version is not None
    assert rec.fixed_version.endswith("1.2.3-4ubuntu0.1")
    store.close()


def test_iterparse_not_full_tree(tmp_path, monkeypatch):
    store = _store(tmp_path)

    def boom(*_a, **_k):
        raise AssertionError("must not parse the whole OVAL tree")

    import scanengine.vulnkb.oval as oval

    monkeypatch.setattr(ET, "parse", boom)
    monkeypatch.setattr(ET, "fromstring", boom)
    monkeypatch.setattr(oval.ET, "parse", boom)
    monkeypatch.setattr(oval.ET, "fromstring", boom)
    with CVE_XML.open("rb") as fp:
        stream_import_oval_xml(fp, store, release="jammy", kind="cve")
    assert store.get_oval("jammy", "widgetd", "CVE-0000-2001") is not None
    store.close()


def test_fetch_ubuntu_oval_refuses_network_when_disallowed(tmp_path):
    store = _store(tmp_path)
    called = []

    def http_get(url, *, dest, max_bytes, **_k):
        called.append(url)
        raise AssertionError("http_get must not be called when allow_network is False")

    with pytest.raises(NetworkDisabledError):
        fetch_ubuntu_oval(
            store,
            allow_network=False,
            http_get=http_get,
            work_dir=tmp_path / "work",
        )
    assert called == []
    store.close()


def test_unknown_release_not_fetched_by_default():
    assert "oracular" not in DEFAULT_UBUNTU_RELEASES
    assert "fips" not in DEFAULT_UBUNTU_RELEASES
    assert DEFAULT_UBUNTU_RELEASES == ("focal", "jammy", "noble")


def test_bzip2_size_limit(tmp_path):
    store = _store(tmp_path)
    caps: dict[str, int] = {}

    def http_get(url, *, dest, max_bytes, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        caps[url] = max_bytes
        if url == OVAL_LICENSE:
            dest.write_text("Attribution-ShareAlike 4.0 International\n", encoding="utf-8")
        else:
            dest.write_bytes(bz2.compress(CVE_XML.read_bytes()))
        data = dest.read_bytes()
        return HttpGetResult(
            final_url=url,
            status=200,
            last_modified=None,
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )

    fetch_ubuntu_oval(
        store,
        allow_network=True,
        http_get=http_get,
        work_dir=tmp_path / "work",
        releases=("jammy",),
    )
    cve_url = OVAL_CVE_BZ2.format(release="jammy")
    usn_url = OVAL_USN_BZ2.format(release="jammy")
    assert caps[cve_url] == OVAL_MAX_BZ2_BYTES
    assert caps[usn_url] == OVAL_MAX_BZ2_BYTES
    store.close()


def test_oval_decompressed_size_limit(tmp_path, monkeypatch):
    import scanengine.vulnkb.oval as oval

    store = _store(tmp_path)
    payload = CVE_XML.read_bytes() + (b"<!-- " + b"X" * 4000 + b" -->")
    gz = bz2.compress(payload)
    dest_holder: dict[str, Path] = {}

    def http_get(url, *, dest, max_bytes, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        if url == OVAL_LICENSE:
            dest.write_text("Attribution-ShareAlike 4.0 International\n", encoding="utf-8")
        else:
            dest.write_bytes(gz)
            dest_holder.setdefault("bz2", dest)
        data = dest.read_bytes()
        return HttpGetResult(
            final_url=url,
            status=200,
            last_modified=None,
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )

    monkeypatch.setattr(oval, "OVAL_MAX_UNCOMPRESSED_BYTES", 1024)
    with pytest.raises(DecompressedSizeLimitError):
        fetch_ubuntu_oval(
            store,
            allow_network=True,
            http_get=http_get,
            work_dir=tmp_path / "work",
            releases=("jammy",),
        )
    dest = dest_holder.get("bz2")
    assert dest is not None
    assert not dest.exists()
    assert store.get_meta("oval-jammy-cve") is None
    assert store.get_oval("jammy", "widgetd", "CVE-0000-2001") is None
    store.close()


VARREF_XML = FIXTURES / "com.ubuntu.jammy.usn.varref.synthetic.xml"


def test_var_ref_object_resolves_to_every_binary_package(tmp_path):
    store = _store(tmp_path)
    with VARREF_XML.open("rb") as fp:
        n = stream_import_oval_xml(fp, store, release="jammy", kind="usn")
    assert n == 4   # 2 binaries x 2 CVEs; the inventory definition adds nothing
    for package in ("widgetd", "widgetd-client"):
        for cve in ("CVE-0000-3101", "CVE-0000-3102"):
            rec = store.get_oval("jammy", package, cve)
            assert rec is not None and rec.fixed_version == "1:9.9p9-1ubuntu0.5"
            assert rec.usn_id == "USN-0003-1"
    store.close()


def test_unresolvable_var_ref_is_skipped_not_guessed(tmp_path):
    store = _store(tmp_path)
    text = VARREF_XML.read_text().replace('id="oval:com.ubuntu.jammy:var:3001"',
                                          'id="oval:com.ubuntu.jammy:var:other"')
    n = stream_import_oval_xml(io.BytesIO(text.encode()), store, release="jammy", kind="usn")
    assert n == 0
    store.close()


def _oval_server(bodies: dict[str, bytes]):
    def http_get(url, *, dest, max_bytes, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        body = b"licence\n" if url == OVAL_LICENSE else bodies[url]
        dest.write_bytes(body)
        return HttpGetResult(final_url=url, status=200, last_modified=None,
                             sha256=hashlib.sha256(body).hexdigest(), byte_size=len(body))
    return http_get


def test_feed_with_zero_rows_is_not_marked_complete(tmp_path):
    store = _store(tmp_path)
    empty = bz2.compress(b'<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>')
    bodies = {OVAL_CVE_BZ2.format(release="jammy"): empty,
              OVAL_USN_BZ2.format(release="jammy"): bz2.compress(VARREF_XML.read_bytes())}
    with pytest.raises(ValueError, match="no interpretable definitions"):
        fetch_ubuntu_oval(store, allow_network=True, http_get=_oval_server(bodies),
                          work_dir=tmp_path / "w", releases=("jammy",))
    assert store.get_meta("oval-jammy-cve") is None
    assert store.get_meta("oval-jammy-usn") is not None   # the good feed still lands
    store.close()


def test_one_release_failing_does_not_stop_the_others(tmp_path, monkeypatch):
    import scanengine.vulnkb.oval as oval

    store = _store(tmp_path)
    big = bz2.compress(VARREF_XML.read_bytes() + b"<!--" + b"x" * 4096 + b"-->")
    small = bz2.compress(VARREF_XML.read_bytes())
    monkeypatch.setattr(oval, "OVAL_MAX_UNCOMPRESSED_BYTES", len(VARREF_XML.read_bytes()) + 100)
    bodies = {OVAL_CVE_BZ2.format(release="focal"): big,
              OVAL_USN_BZ2.format(release="focal"): small,
              OVAL_CVE_BZ2.format(release="noble"): small,
              OVAL_USN_BZ2.format(release="noble"): small}
    with pytest.raises(DecompressedSizeLimitError) as info:
        fetch_ubuntu_oval(store, allow_network=True, http_get=_oval_server(bodies),
                          work_dir=tmp_path / "w", releases=("focal", "noble"))
    assert "focal-cve" in " ".join(info.value.__notes__)
    assert store.get_meta("oval-focal-cve") is None
    assert {m.feed for m in store.iter_meta()} == {"oval-focal-usn", "oval-noble-cve",
                                                   "oval-noble-usn"}
    assert not (tmp_path / "w" / "com.ubuntu.focal.cve.oval.xml.bz2").exists()
    store.close()
