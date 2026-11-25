"""NEXT 110: the nuclei templates of the installed tree that make a request outside the target, as one exclusion list.

nuclei's Pass A, Pass B, `-as` and its tag picks can reach any template of the tree, and about a tenth of them (1472 of
14225 in v10.5.2) send a request to a third party: a target's name or a secret found on its page, to a vendor's API, or an
out-of-band (interactsh) URL. The guard hands every nuclei call `-et <this file>` (one engine-owned file, never ~1500 argv
pairs; nuclei's `-et` takes a list file, checked with `nuclei -tl`, listing only). `outside_hosts` (nuclei_pass_a) is the
detector. The list is cached per tree version in the engine's own cache folder, so the 10-20 s walk happens once per template
update. It is a floor-plus: the 17 pinned paths (OUTSIDE_FETCH_TEMPLATES) are always in it. It fails closed: a tree that
cannot be read, holds no template, or a list that cannot be written is an OutsideFetchError, and the guard refuses the
nuclei call rather than run it unexcluded.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES, outside_hosts
from scanengine.run import private_mkdir

DETECTOR = "outside-hosts/1"          # bump when outside_hosts changes what it flags: the cache then rebuilds
HEADER = "# scan-console outside-fetch exclusions ({key}): one template path per line, relative to the templates dir\n"
SCAN_DIRS = None                      # every folder of the tree; templates are *.yaml/*.yml wherever they are


class OutsideFetchError(Exception):
    """The exclusion list cannot be made: the caller refuses the nuclei call."""


def default_cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "scan-console"


def tree_key(root: Path) -> str:
    """What identifies this tree's contents cheaply: its own `.checksum` (nuclei-templates writes one per release), the
    modification time of the root and of each top-level folder (a template added without a release moves one of them),
    the folders' names, and the detector's version."""
    h = hashlib.sha256(f"{DETECTOR}|{root}".encode())
    checksum = root / ".checksum"
    h.update(checksum.read_bytes() if checksum.is_file() else b"no-checksum")
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        h.update(f"|{entry.name}|{entry.stat().st_mtime_ns}".encode())
    return h.hexdigest()[:20]


def exclusion_file(templates_dir, cache_dir=None) -> Path:
    """The cached exclusion list for this tree, built when the tree has changed. Raises OutsideFetchError."""
    try:
        root = Path(templates_dir).resolve()
        if not root.is_dir():
            raise OutsideFetchError(f"the nuclei templates directory {root} is not a readable folder")
        key = tree_key(root)
        cache = Path(cache_dir) if cache_dir is not None else default_cache_dir()
        target = cache / f"outside-fetch-{key}.list"
        if target.is_file():
            return target
        files = [p for suffix in ("*.yaml", "*.yml") for p in root.rglob(suffix) if p.is_file()]
        if not files:
            raise OutsideFetchError(f"the nuclei templates directory {root} holds no template: nothing to build "
                                    "the outside-fetch exclusions from")
        found = {p.relative_to(root).as_posix() for p in files if outside_hosts(p)}
        entries = sorted(found | set(OUTSIDE_FETCH_TEMPLATES))
        private_mkdir(cache, exist_ok=True)
        os.chmod(cache, 0o700)
        tmp = cache / f".{target.name}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(HEADER.format(key=key) + "".join(f"{rel}\n" for rel in entries))
        os.replace(tmp, target)                       # atomic: a second run never reads half a list
        return target
    except OutsideFetchError:
        raise
    except (OSError, ValueError) as exc:
        raise OutsideFetchError(f"the outside-fetch exclusion list cannot be built ({type(exc).__name__}: {exc})") from exc


real_exclusion_file = exclusion_file    # the test suite replaces `exclusion_file` with a stub; its own tests use this
