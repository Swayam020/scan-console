"""The CDN edge table (`config/cdn.yml`): which response evidence says a name's answer is a CDN's
edge and not the application behind it, so the run can say so instead of grading the edge as the
origin. Vendor names here are product knowledge, the same kind `config/rules.yml` carries for
device makers, and the file is small on purpose.

`load` reads that one file and never raises: a missing or unreadable file is an empty table (a site
without the file behaves exactly as it did before it existed) and a malformed entry is skipped and
counted, naming itself — the posture of every other run-folder reader. `label` matches one response
against the table: a `Server` substring, a response header name only that CDN sends, or a cookie
name it sets, all compared lower-cased; the first entry that matches wins, and nothing that matches
is None. The evidence is the response, never a port list: an edge's proxy ports are no label.

`edges` reads a whole run's `httpx.json` and answers `{url: label}` for the rows it can label, from
each row's RAW `header` object and never from `webcarry.header_map`: that one drops
VOLATILE_HEADERS, which holds `cf_ray` (webcarry.py:48-51), so the ray id — the clearest sign of the
one CDN this table names — could never be seen through it.
"""
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.parsers import httpx_pairs

EVIDENCE = ("server", "headers", "cookies")    # every one optional, but an entry needs one of them
NO_EVIDENCE = "needs at least one of server, headers, cookies"
NOT_A_MAPPING = "must be a mapping"            # a file whose whole document is a list or text


def _key(value) -> str:
    """One name as both the table and a response give it: lower-cased, and `_` for the `-` httpx
    writes (`cf-ray` in a table is `cf_ray` in a row's header object)."""
    return str(value).strip().lower().replace("-", "_")


def _values(value) -> list[str]:
    """One header's values as strings: httpx writes a list per name, and sometimes a bare string."""
    values = value if isinstance(value, list) else [value] if value is not None else []
    return [v for v in values if isinstance(v, str)]


@dataclass(frozen=True)
class Entry:
    """One CDN: its label and the response evidence for it; every list optional, one of them not."""
    name: str
    server: tuple[str, ...] = ()
    headers: tuple[str, ...] = ()
    cookies: tuple[str, ...] = ()

    def matches(self, server: str, headers: set[str], cookies: set[str]) -> bool:
        return (any(s in server for s in self.server) or bool(headers & set(self.headers))
                or bool(cookies & set(self.cookies)))


@dataclass
class Table:
    entries: list[Entry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _parse(raw: dict) -> Table:
    t = Table()
    for i, item in enumerate(raw.get("cdns") or []):
        if not isinstance(item, dict):
            t.errors.append(f"cdns[{i}]: must be a mapping")
            continue
        name = item.get("name")
        given = {k: item[k] for k in EVIDENCE if k in item}
        bad = next((k for k, v in given.items()
                    if not isinstance(v, list) or not v
                    or not all(isinstance(x, str) for x in v)), None)
        problem = ("name is required" if not isinstance(name, str) or not name.strip()
                   else f"{bad} must be a non-empty list of strings" if bad
                   else NO_EVIDENCE if not given else None)   # an entry that says nothing about
        if problem:                                           # anything, about nothing
            t.errors.append(f"cdns[{i}] ({name or '?'}): {problem}")
            continue
        t.entries.append(Entry(name.strip().lower(),
                               *[tuple(_key(x) for x in given.get(k) or []) for k in EVIDENCE]))
    return t


def load(path: Path) -> Table:
    """The table in one file; nothing here is fatal. No file, an unreadable file, a file that is not
    YAML and a document that is not a mapping are all a table with no entries, so such a site labels
    nothing and cannot tell that apart from a site with no table at all."""
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, ValueError, yaml.YAMLError):
        return Table()
    if not isinstance(raw, dict):
        return Table(errors=[f"{Path(path).name}: {NOT_A_MAPPING}"])
    return _parse(raw)


def label(server: str, headers: dict, cookies: Iterable[str], table: Table) -> str | None:
    """The first entry this response matches, or None: `server` is the `Server` header's own text,
    `headers` the response's header object (whose NAMES are what counts, never a value) and
    `cookies` the cookie names it was sent. Both sides are compared the same normalised way."""
    served, names = _key(server), {_key(k) for k in headers or {}}
    given = {_key(c) for c in cookies or ()}
    return next((e.name for e in table.entries if e.matches(served, names, given)), None)


def _cookie_names(header: dict) -> list[str]:
    """The cookie NAMES of a raw or reduced `set_cookie` value or values, read off `webcarry.cookie_list`, the incremental
    web check's own reader (NEXT 422, 383 r2 NIT-4: one rule, so a raw and a reduced row name the same cookies, and an item
    with no token name and "=" names none). Imported here because webcarry reaches inventory, which reads this table. Only
    a cookie's name is evidence; its value, expiry and flags are never looked at."""
    from scanengine.webcarry import cookie_list
    return [c.split("=", 1)[0] for c in cookie_list(_values(header.get("set_cookie")))]


def edges(run_dir: Path, table: Table) -> dict[str, str]:
    """`{url: label}` for every row of this run's `httpx.json` the table can label. The source is
    the raw `header` object httpx wrote, so a row that carried none has no response evidence and
    labels on nothing whatever else the row says; a torn line is the web stage's news (parsers
    counts it) and an unreadable file is no labels at all."""
    try:
        rows = httpx_pairs(Path(run_dir) / "httpx.json")[0]
    except OSError:
        return {}
    out = {}
    for row, raw in rows:
        header = raw.get("header")
        if not isinstance(header, dict):
            continue
        got = label(" ".join(_values(header.get("server"))), header, _cookie_names(header), table)
        if got:
            out[row["url"]] = got
    return out
