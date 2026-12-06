"""Safe incremental decompression with per-feed decompressed-byte caps.

Caps are on DECOMPRESSED bytes, not the compressed size. Callers must clean
up (delete dest, roll back the current store batch) when a cap fires.
"""
from __future__ import annotations

import bz2
import gzip
import stat
import zipfile
from pathlib import Path

# Per-feed hard caps on decompressed bytes (plan Task 2).
NVD_MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024    # 1 GiB
OVAL_MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024    # 512 MiB (Swayam OK 21:17 IST; only with oval.RSS_LIMIT_BYTES)
EPSS_MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024    # 100 MiB
KEV_MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024      # 20 MiB


class DecompressedSizeLimitError(Exception):
    """Raised when a decompressed stream exceeds its per-feed hard cap."""


class CappingReader:
    """Readable binary wrapper that counts produced bytes and aborts at max_bytes."""

    def __init__(self, fp, *, max_bytes: int) -> None:
        self._fp = fp
        self._max = max_bytes
        self._seen = 0
        self._closed = False

    def read(self, size: int = -1) -> bytes:
        # Reject unbounded reads so a caller cannot pull up to the full
        # cap (1 GiB for NVD) into RAM in one shot. Stream with size>=0.
        if size is None or size < 0:
            raise ValueError(
                "CappingReader.read requires a non-negative size; streaming only"
            )
        if self._seen > self._max:
            raise DecompressedSizeLimitError(
                f"decompressed size exceeded {self._max} bytes"
            )
        remaining = self._max - self._seen
        request = min(size, remaining + 1)
        data = self._fp.read(request)
        if self._seen + len(data) > self._max:
            self._seen += len(data)
            raise DecompressedSizeLimitError(
                f"decompressed size exceeded {self._max} bytes"
            )
        self._seen += len(data)
        return data

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            closer = getattr(self._fp, "close", None)
            if closer is not None:
                closer()

    def __enter__(self):
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def capping_reader(fp, *, max_bytes: int) -> CappingReader:
    """Wrap a readable binary stream. Count bytes actually produced; if
    more than max_bytes would be returned, raise DecompressedSizeLimitError
    and do not yield further data. Callers must clean up (delete dest,
    roll back the current store batch)."""
    return CappingReader(fp, max_bytes=max_bytes)


def open_gzip_stream(path: Path, *, max_bytes: int) -> CappingReader:
    """Return a binary file object decompressing path incrementally,
    wrapped in capping_reader(..., max_bytes=max_bytes)."""
    return capping_reader(gzip.open(path, "rb"), max_bytes=max_bytes)


def open_bzip2_stream(path: Path, *, max_bytes: int) -> CappingReader:
    """Same for bz2. The cap is on DECOMPRESSED bytes, not the bz2 size."""
    return capping_reader(bz2.open(path, "rb"), max_bytes=max_bytes)


def _unsafe_zip_name(name: str) -> bool:
    if "\\" in name or name.startswith("/") or name.startswith("\\"):
        return True
    path = Path(name)
    if path.is_absolute() or ".." in path.parts:
        return True
    return False


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode) if mode else False


def extract_zip_single_file(path: Path, dest: Path, *, max_bytes: int) -> None:
    """If a fetcher ever needs .zip: open the archive, require exactly one
    file entry, reject names with '..', absolute paths, backslashes, or
    symlink/directory entries, stream-copy to dest with a max_bytes cap
    on decompressed/extracted bytes. Never use extractall()."""
    dest = Path(dest)
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) != 1:
                raise ValueError("zip must contain exactly one file entry")
            info = infos[0]
            if info.is_dir():
                raise ValueError("zip entry is a directory")
            if _is_zip_symlink(info):
                raise ValueError("zip entry is a symlink")
            if _unsafe_zip_name(info.filename):
                raise ValueError(f"unsafe zip entry name: {info.filename!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info, "r") as src, dest.open("wb") as out:
                reader = capping_reader(src, max_bytes=max_bytes)
                while True:
                    chunk = reader.read(64 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
    except Exception:  # broad: cleanup of a partial download must run for any failure, then re-raise
        dest.unlink(missing_ok=True)
        raise
