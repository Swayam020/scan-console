"""Hint layer: a local nuclei-templates cves.json says a targeted check exists.

It only notes the template. It never runs nuclei, never downloads templates,
never adds a finding by itself and never raises confidence. Running a
template stays an explicit, already-gated operator action elsewhere.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from scanengine.vulnkb.store import VulnStore

HINT_INDEX_MAX_BYTES = 64 * 1024 * 1024
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _pair(obj: object) -> tuple[str, str] | None:
    if not isinstance(obj, dict):
        return None
    cve = obj.get("ID") or obj.get("id")
    if not isinstance(cve, str) or not _CVE_ID.fullmatch(cve):
        return None
    template = obj.get("file_path") or obj.get("template") or cve
    return cve.upper(), template if isinstance(template, str) else cve.upper()


def _is_one_object(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict)
    except ValueError:
        return False


def load_nuclei_cve_index(path: Path, store: VulnStore) -> int:
    """Read a local nuclei-templates cves.json (one JSON object per line, as
    nuclei-templates ships it, or one JSON array) and replace the store's hints
    with its (cve_id, template) pairs. Absent file -> 0, store untouched. A
    file over HINT_INDEX_MAX_BYTES is refused. Never downloads anything."""
    path = Path(path)
    if not path.is_file():
        return 0
    if path.stat().st_size > HINT_INDEX_MAX_BYTES:
        raise ValueError(f"{path} is larger than {HINT_INDEX_MAX_BYTES} bytes")
    text = path.read_text(encoding="utf-8", errors="replace")
    objects: list[object]
    stripped = text.strip()
    if stripped.startswith("["):
        objects = json.loads(text)
    elif stripped.startswith("{") and "\n" in stripped and _is_one_object(stripped):
        # a pretty-printed {...} is neither an array nor JSONL: refuse it rather than read
        # it as JSONL and wipe the hints (fix wave 3 item 13)
        raise ValueError(f"{path}: a top-level JSON object; expected a JSON array or JSONL")
    else:
        objects = []
        for line in text.splitlines():
            if line.strip():
                try:
                    objects.append(json.loads(line))
                except ValueError:
                    continue
    pairs: dict[str, str] = {}
    for obj in objects:
        pair = _pair(obj)
        if pair:
            pairs.setdefault(*pair)
    if stripped and not pairs:
        raise ValueError(f"{path}: no CVE entries found; the existing hints are kept")
    store.replace_nuclei_hints(sorted(pairs.items()))
    return len(pairs)


def hint_for(cve_id: str, store: VulnStore) -> str | None:
    """The template id if a local hint exists."""
    return store.nuclei_hint(cve_id)
