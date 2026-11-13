"""Safe extraction tests. No network, no 12 Nov data."""
from __future__ import annotations

import bz2
import gzip
import stat
import zipfile
from pathlib import Path

import pytest

from scanengine.vulnkb.extract import (
    DecompressedSizeLimitError,
    extract_zip_single_file,
    open_bzip2_stream,
    open_gzip_stream,
)


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def test_gzip_stream_enforces_decompressed_max_bytes(tmp_path):
    path = tmp_path / "payload.json.gz"
    path.write_bytes(gzip.compress(b"A" * 10_000, mtime=0))
    with pytest.raises(DecompressedSizeLimitError):
        with open_gzip_stream(path, max_bytes=1_000) as fp:
            while fp.read(64):
                pass
    # a fresh open still refuses once the cap would be crossed; no further data
    with open_gzip_stream(path, max_bytes=1_000) as fp:
        with pytest.raises(DecompressedSizeLimitError):
            while True:
                if not fp.read(64):
                    break


def test_bzip2_stream_enforces_decompressed_max_bytes(tmp_path):
    path = tmp_path / "payload.xml.bz2"
    path.write_bytes(bz2.compress(b"B" * 10_000))
    with pytest.raises(DecompressedSizeLimitError):
        with open_bzip2_stream(path, max_bytes=1_000) as fp:
            while fp.read(64):
                pass


def test_extract_zip_rejects_path_traversal(tmp_path):
    dest = tmp_path / "out" / "extracted.json"
    outside = tmp_path / "evil-should-not-exist"
    zip_path = tmp_path / "slip.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        # relative traversal
        zf.writestr("../evil-should-not-exist", b"pwned")
    with pytest.raises(ValueError):
        extract_zip_single_file(zip_path, dest, max_bytes=1024)
    assert not dest.exists()
    assert not outside.exists()

    zip_path_abs = tmp_path / "abs.zip"
    with zipfile.ZipFile(zip_path_abs, "w") as zf:
        zf.writestr("/tmp/m5b-vulnkb-zip-slip-should-not-exist", b"pwned")
    sentinel = Path("/tmp/m5b-vulnkb-zip-slip-should-not-exist")
    existed = sentinel.exists()
    with pytest.raises(ValueError):
        extract_zip_single_file(zip_path_abs, dest, max_bytes=1024)
    assert not dest.exists()
    if not existed:
        assert not sentinel.exists()


def test_extract_zip_rejects_symlink(tmp_path):
    dest = tmp_path / "out" / "extracted.json"
    zip_path = tmp_path / "link.zip"
    info = zipfile.ZipInfo("looks-normal")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(info, b"/tmp/somewhere")
    with pytest.raises(ValueError):
        extract_zip_single_file(zip_path, dest, max_bytes=1024)
    assert not dest.exists()


def test_capping_reader_rejects_unbounded_read(tmp_path):
    path = tmp_path / "payload.json.gz"
    path.write_bytes(gzip.compress(b"A" * 100, mtime=0))
    with open_gzip_stream(path, max_bytes=1_000) as fp:
        with pytest.raises(ValueError, match="non-negative size"):
            fp.read()
        with pytest.raises(ValueError, match="non-negative size"):
            fp.read(-1)
        assert fp.read(0) == b""
        chunk = fp.read(16)
        assert chunk
