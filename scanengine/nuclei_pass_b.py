"""Pass B of the web stage (rule B-tech/v1): the templates for the technologies httpx saw.

Replaces nuclei's automatic scan (-as): httpx already fingerprints every service, so the stage
maps its tech names to nuclei tags (`config/pass-b-tags.yml`) and hands nuclei the template files
carrying those tags, as -t paths, all severities. A tag with more than `tag_max` templates is
dropped and reported, so a generic tag cannot pull in the whole tree. The forced -etags still
apply in the guard; templates with an excluded tag are left out here too, as in Pass A.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.nuclei_pass_a import _EXCLUDED_TAGS, _YAML_SUFFIXES, _tags

PASS_B_RULE = "B-tech/v1"
PASS_B_AS_RULE = "as/v1"      # today preset: nuclei's automatic scan, as main runs it
PASS_B_FALLBACK_RULE = "B-as/fallback"   # scale, selection impossible (R18): main's -as call
PASS_B_TAG_MAX = 300
PASS_B_TAGS_FILE = Path(__file__).resolve().parents[1] / "config" / "pass-b-tags.yml"


@dataclass
class PassB:
    paths: list[str] = field(default_factory=list)
    dropped_tags: dict[str, int] = field(default_factory=dict)
    rule: str = PASS_B_RULE


def load_tag_map(path: Path = PASS_B_TAGS_FILE) -> tuple[dict[str, list[str]], str | None]:
    """(map, error): tech name (lower case) -> nuclei tags (lower case), and why there is no map
    (unreadable file, bad YAML, no `tags` table, an empty one) or None. The caller reports the
    error; it is never turned into an empty map without saying so (R18)."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        return {}, f"cannot read {path.name}: {type(exc).__name__}"
    raw = data.get("tags") if isinstance(data, dict) else None
    if not isinstance(raw, dict) or not raw:
        return {}, "no tags"
    return ({str(name).strip().lower(): [str(t).strip().lower() for t in tags or ()
                                         if str(t).strip()] for name, tags in raw.items()}, None)


def tag_index(templates_dir: Path | None) -> dict[str, list[str]]:
    """Tag -> sorted relative paths of the usable templates carrying it, over the whole tree. Built
    once per stage: it reads every template."""
    if templates_dir is None or not Path(templates_dir).is_dir():
        return {}
    root = Path(templates_dir)
    index: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _YAML_SUFFIXES:
            continue
        tags = _tags(path)
        if tags & _EXCLUDED_TAGS:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        for tag in tags:
            index.setdefault(tag, []).append(rel)
    return index


def select_pass_b(tech: list[str], templates_dir: Path | None, tag_max: int = PASS_B_TAG_MAX,
                  *, tag_map: dict[str, list[str]] | None = None,
                  index: dict[str, list[str]] | None = None) -> PassB:
    """The -t paths for a device whose services showed `tech` (the union over its URLs).
    tag_map and index are for a caller that selects many times: load them once."""
    tag_map = load_tag_map()[0] if tag_map is None else tag_map
    index = tag_index(templates_dir) if index is None else index
    tags = sorted({tag for name in tech
                   for tag in tag_map.get(name.split(":", 1)[0].strip().lower(), ())})
    chosen: set[str] = set()
    dropped: dict[str, int] = {}
    for tag in tags:
        found = index.get(tag, [])
        if len(found) > tag_max:
            dropped[tag] = len(found)
        else:
            chosen.update(found)
    return PassB(sorted(chosen), dropped)


def tag_map_sha256(tag_map: dict[str, list[str]]) -> str:
    """A digest of the loaded map: an edit to config/pass-b-tags.yml changes what Pass B runs, so a
    baseline carried across it must not count as covered (webcarry compares this)."""
    return hashlib.sha256(json.dumps(tag_map, sort_keys=True).encode()).hexdigest()
