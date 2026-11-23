"""Pass B of the web stage (rule B-tech/v3): the templates for the technologies httpx saw.

Replaces nuclei's automatic scan (-as): httpx already fingerprints every service, so the stage
maps its tech names to nuclei tags (`config/pass-b-tags.yml`) and hands nuclei the template files
carrying those tags, as -t paths, all severities. A tag with more than `tag_max` templates is
dropped and reported, so a generic tag cannot pull in the whole tree. A tech name with no entry in
the map is tried as a tag under its normalised name (PASSB-2), under the same cap; such names and
their template counts are always reported. An unrecognised name whose own tag is over the cap
makes that device's Pass B call main's -as (PASSB-3); a mapped tag over the cap stays dropped.
The forced -etags still apply in the guard; templates with an excluded tag are left out here
too, as in Pass A.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.nuclei_pass_a import _EXCLUDED_TAGS, _YAML_SUFFIXES

PASS_B_RULE = "B-tech/v3"   # v3 (PASSB-3): a broad unrecognised tag runs -as; v2 baselines left such a device with no Pass B
PASS_B_AS_RULE = "as/v1"      # today preset: nuclei's automatic scan, as main runs it
PASS_B_FALLBACK_RULE = "B-as/fallback"   # scale, selection impossible (R18): main's -as call
PASS_B_TAG_MAX = 300
PASS_B_TAGS_FILE = Path(__file__).resolve().parents[1] / "config" / "pass-b-tags.yml"


@dataclass
class PassB:
    paths: list[str] = field(default_factory=list)
    dropped_tags: dict[str, int] = field(default_factory=dict)
    rule: str = PASS_B_RULE
    unmapped: dict[str, int] = field(default_factory=dict)   # unmapped name -> templates found (0, n, > max)


def normalise_tech(name: str) -> str:
    """A tech name as a tag: no `:version`, stripped, lower case, whitespace/underscore runs -> "-"."""
    return re.sub(r"[\s_]+", "-", name.split(":", 1)[0].strip().lower())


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


_FLAG_DIRS = {"code", "file", "headless"}
_FLAG_KEYS = {"code", "file", "headless"}


def _load(path: Path) -> dict | None:
    """The parsed template, or None (unreadable, bad YAML, not a mapping). One parse per file:
    tag_index takes both the tags and the protocol-flag check from it (~14k files per stage)."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return data if isinstance(data, dict) else None


def _needs_protocol_flag(data: dict) -> bool:
    """True for a template with a top-level code:, file: or headless: block: nuclei runs those only
    with -code / -file / -headless, which Pass B never passes, so they are dead -t paths."""
    return bool(_FLAG_KEYS & set(data))


def _template_tags(data: dict) -> set[str]:
    """info.tags, lower case, read the way nuclei_pass_a._tags reads it (comma string or list)."""
    info = data.get("info") or {}
    raw = info.get("tags") if isinstance(info, dict) else None
    if isinstance(raw, str):
        return {t.strip().lower() for t in raw.split(",") if t.strip()}
    if isinstance(raw, list):
        return {str(t).strip().lower() for t in raw if str(t).strip()}
    return set()


def tag_index(templates_dir: Path | None) -> dict[str, list[str]]:
    """Tag -> sorted relative paths of the usable templates carrying it, over the whole tree (templates
    that need a protocol flag, code/file/headless, are left out: nuclei would not run them). Built
    once per stage: it reads every template."""
    if templates_dir is None or not Path(templates_dir).is_dir():
        return {}
    root = Path(templates_dir)
    index: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _YAML_SUFFIXES:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        if rel.split("/", 1)[0] in _FLAG_DIRS:
            continue                       # never parsed
        data = _load(path)
        if data is None or _needs_protocol_flag(data):
            continue
        tags = _template_tags(data)
        if tags & _EXCLUDED_TAGS:
            continue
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
    mapped = {normalise_tech(k): v for k, v in tag_map.items()}
    names = {n for n in map(normalise_tech, tech) if n}
    unmapped = sorted(n for n in names if n not in mapped)
    tags = sorted({tag for n in names - set(unmapped) for tag in mapped[n]} | set(unmapped))
    chosen: set[str] = set()
    dropped: dict[str, int] = {}
    for tag in tags:
        found = index.get(tag, [])
        if len(found) > tag_max:
            dropped[tag] = len(found)
        else:
            chosen.update(found)
    return PassB(sorted(chosen), dropped, unmapped={n: len(index.get(n, [])) for n in unmapped})


def unmapped_names(tech, tag_map: dict[str, list[str]]) -> set[str]:
    """The normalised names in `tech` that the tag map has no entry for."""
    mapped = {normalise_tech(k) for k in tag_map}
    return {n for n in map(normalise_tech, tech) if n and n not in mapped}


def tag_map_sha256(tag_map: dict[str, list[str]]) -> str:
    """A digest of the loaded map: an edit to config/pass-b-tags.yml changes what Pass B runs, so a
    baseline carried across it must not count as covered (webcarry compares this)."""
    return hashlib.sha256(json.dumps(tag_map, sort_keys=True).encode()).hexdigest()
