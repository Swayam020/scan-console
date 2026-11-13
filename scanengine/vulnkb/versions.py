"""Version comparison helpers for the matchers.

Two different comparators, never mixed:
- upstream_compare / version_in_range: NVD/CPE upstream versions
  (1.2.3, 9.9p9, 2.0rc1). Not PEP 440.
- debian_version_compare: Debian/Ubuntu package versions
  ([epoch:]upstream[-revision]), the dpkg algorithm.
"""
from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[a-z]+")
# Alphabetic suffixes that sort BEFORE the plain release (2.0rc1 < 2.0).
_PRE_RELEASE = frozenset({"a", "alpha", "b", "beta", "c", "rc", "pre", "preview", "dev"})


def _tokens(version: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t for t in _TOKEN.findall(version.lower())]


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def upstream_compare(a: str, b: str) -> int:
    """-1 / 0 / 1 for upstream versions. Separators are ignored, numeric runs
    compare as integers, alphabetic runs as text; a number sorts after text
    in the same place (1.0.1 > 1.0a). Missing trailing parts count as 0
    (1.2 == 1.2.0); an extra suffix sorts after the plain version (9.9p1 >
    9.9) unless it is a pre-release word (2.0rc1 < 2.0)."""
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        if i >= len(ta) or i >= len(tb):
            rest, sign = (tb[i:], -1) if i >= len(ta) else (ta[i:], 1)
            if all(t == 0 for t in rest):
                return 0
            first = next(t for t in rest if t != 0)
            if isinstance(first, str) and first in _PRE_RELEASE and rest[0] == first:
                return -sign
            return sign
        x, y = ta[i], tb[i]
        if type(x) is type(y):
            if x != y:
                return _cmp(x, y)
            continue
        return 1 if isinstance(x, int) else -1
    return 0


def version_in_range(
    version: str,
    *,
    start_including: str | None,
    start_excluding: str | None,
    end_including: str | None,
    end_excluding: str | None,
) -> bool:
    """Compare dotted / 'p'-suffix upstream versions (e.g. 1.2.3, 9.9p9).
    This is the NVD/CPE comparator, not the Debian/Ubuntu comparator. A
    missing bound is open."""
    if start_including and upstream_compare(version, start_including) < 0:
        return False
    if start_excluding and upstream_compare(version, start_excluding) <= 0:
        return False
    if end_including and upstream_compare(version, end_including) > 0:
        return False
    if end_excluding and upstream_compare(version, end_excluding) >= 0:
        return False
    return True


# --- Debian / Ubuntu ------------------------------------------------------

def _split_debian(version: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in version:
        head, version = version.split(":", 1)
        epoch = int(head) if head.isdigit() else 0
    if "-" in version:
        upstream, revision = version.rsplit("-", 1)
    else:
        upstream, revision = version, "0"
    return epoch, upstream, revision


def _order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _debian_part(a: str, b: str) -> int:
    """dpkg's verrevcmp: alternate non-digit and digit runs."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = _cmp(ord(a[i]), ord(b[j]))
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def debian_version_compare(a: str, b: str) -> int:
    """Debian/Ubuntu version comparison (-1 / 0 / 1): epoch, then upstream,
    then revision, each with dpkg's rules ('~' sorts before everything,
    letters before other symbols, digit runs numerically). Never PEP 440."""
    ea, ua, ra = _split_debian(a)
    eb, ub, rb = _split_debian(b)
    if ea != eb:
        return _cmp(ea, eb)
    return _debian_part(ua, ub) or _debian_part(ra, rb)
