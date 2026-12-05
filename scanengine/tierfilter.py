"""NEXT 343 T12: which nuclei templates a tiered device may receive, and the guard's per-run allowlist of them (spec v6
§2.3 as changed by v6.1 §D.1, §D.4 and §G: /data/agentic/briefs/spec-343-v6.1-infra-ceiling.md, approved 8cdf67a7).

`passes(doc, raw)`: one filter for every tier. A template passes only if it sends exactly ONE request that reads:
  yaml       a mapping with an `id`
  keys       top-level keys only id, info, variables and one http block list (`http`, or the old name `requests`): no
             flow, code, javascript, headless, network/tcp, dns, ssl, file, workflows, self-contained or anything new
  oast       no `interactsh` anywhere: the target is never made to call out (D.4 class 5)
  blocks     exactly one request block, a mapping
  raw        a `raw:` block passes only as §G allows: its (id, sha256) on RAW_ALLOWED, its one raw string equal byte for
             byte to the pinned one, its keys only raw, matchers, matchers-condition, extractors, stop-at-first-match
  block-keys a path block holds only method, path, headers, matchers, matchers-condition, extractors, stop-at-first-match:
             so no unsafe, body, payloads, attack, fuzzing, race, threads, pipeline, redirects, host-redirects,
             max-redirects, max-size, cookie-reuse, req-condition, or anything new
  paths      exactly one path
  method     GET or HEAD (none given is nuclei's GET)
  path       `{{BaseURL}}` or `{{RootURL}}`, then nothing, `/...` or `?...`; no `//`, `@` or `\\` after it; any later
             `{{...}}` is a bare lowercase helper name (randstr): never a host, a call or a variable
  headers    a mapping of plain names to one-line values, no Host header, no `{{...}}` but bare helper names
  variables  `variables` may only feed the matchers: no path or header value uses one (a variable could hold `//host`)
  size       the request as nuclei renders it (method, path, headers) at most 4 KiB
  extractor  no `internal: true` extractor (it exists only to feed another request)
  safety     NEXT 352's template_safety flags nothing
D.4's cut (`cut_reason`) is separate: the 17 tags and the 26 reviewed ids, each dropped. The scope rule (`in_scope`): only
KEV or high/critical rows whose vendor is in tiers.py's maker or product tables can be listed. `build_allowlist` checks
all of it again per row, with the reviewed notes, all or nothing. The forced `-etags`/`-ept` of grammar.py apply on top.

Pure apart from reading the files it is given: imported by the guard (T7b) and by scanengine/tierselect.py (T6) only."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import yaml

from scanengine import template_safety

REQUEST_MAX = 4096
COPY_MAX = 64 * 1024                  # D.1 vet: a copy over 64 KiB is not a template the list could hold
NOTE_MAX = 400
TOP_KEYS = frozenset({"id", "info", "http", "requests", "variables"})
HTTP_KEYS = ("http", "requests")
BLOCK_KEYS = frozenset({"method", "path", "headers", "matchers", "matchers-condition", "extractors",
                        "stop-at-first-match"})
RAW_BLOCK_KEYS = frozenset({"raw", "matchers", "matchers-condition", "extractors", "stop-at-first-match"})   # §G 3
METHODS = frozenset({"GET", "HEAD"})
SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
DEEP = frozenset({"high", "critical"})
RULES = ("yaml", "keys", "oast", "blocks", "raw", "block-keys", "paths", "method", "path", "headers", "variables", "size",
         "extractor", "safety")

# §G: an id-bound raw GET. (id, sha256 of the file) -> the one raw string, exactly as the YAML loads it. A new row needs its
# own safety review; a sha change drops it until reviewed. CVE-2024-0012 (r0): reads one page past the auth check, the
# target issues one session serving it, changes no configuration, no secret in the proof [J].
RAW_ALLOWED = {
    ("CVE-2024-0012", "0c96f2ca2d0a003b2e9557530a67bbd115c96241e8ff83cec513a50cc0ecb3dd"):
        "GET /php/ztp_gate.php/.js.map HTTP/1.1\nHost: {{Hostname}}\nX-PAN-AUTHCHECK: off\n",
}

# D.4: the five dropped classes (secret/file/config-returning, state-changing, code execution, credential-sending, SSRF or
# outbound), by tag [J on the list] and by a reviewed id deny-list (v6, r0, r1, r2 seeds: 26 ids; T12's row read: 1).
CUT_TAGS = frozenset({"lfi", "lfr", "traversal", "ssti", "ssrf", "rce", "injection", "exposure", "default-login",
                      "backdoor", "disclosure", "information-disclosure", "leak", "debug", "config", "unauth",
                      "intrusive"})
CUT_IDS = frozenset({
    "CVE-2018-13379", "CVE-2019-11510",                                                             # v6
    "CVE-2017-5521", "CVE-2024-5910", "CVE-2020-25078",                                             # r0
    "CVE-2019-1653", "CVE-2001-0537", "CVE-2022-22954", "CVE-2021-22054", "CVE-2024-3273", "CVE-2021-21315",
    "CVE-2022-33891", "CVE-2022-24990", "CVE-2017-7921", "CVE-2017-12542", "CVE-2023-35078", "CVE-2023-35082",   # r1
    "CVE-2021-20021", "CVE-2019-12583", "CVE-2014-2321", "CVE-2024-7332", "CVE-2017-7925", "CVE-2018-0127",
    "CVE-2019-19822", "CVE-2020-3187", "CVE-2021-33221",                                            # r2
    "CVE-2022-0342",    # T12 row read [J]: export-cgi?category=config&arg0=startup-config.conf; the matcher proves the
                        # device handed over its startup configuration (class 1). Kept here so a bump never proposes it.
})
# D.4 row-by-row read: every note states all five, then what the reviewer saw in that template's request and matchers.
FIVE = ("GET/HEAD only; no command or code runs; no credential sent; no secret, file or config returned; "
        "the target contacts no other host")

_PATH = re.compile(r"\{\{(?:BaseURL|RootURL)\}\}(?:[/?][^\s]*)?")
_REL = re.compile(r"[A-Za-z0-9._/-]+")
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_TOKEN = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,63})\}\}")   # r1 MUST-1: only a plain {{name}}, read in one linear pass
_HELPERS = re.compile(r"randstr(?:_[0-9]{1,2})?")               # the only markers a path or header value may hold
HELPER_WIDTH = 64                     # a helper's value is at most this long in the rendered request (randstr: 27)
# r1 MUST-1: nuclei's own values for an http request; a variables key that names one (any case) could re-point the request
BUILTINS = frozenset(n.lower() for n in ("BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "File", "Scheme",
                                         "Input", "FQDN", "RDN", "DN", "SD", "TLD", "ip", "randstr", "interactsh-url"))
_SHA = re.compile(r"[0-9a-f]{64}")


class TierListError(Exception):
    """The tier list cannot be used as a whole: the guard then runs no tier nuclei, and the run records "tier templates:
    none (list error)" (v6.1 D.1). Never a partial list."""


@dataclass(frozen=True)
class TierTemplate:
    path: str                  # relative to the pinned tree, POSIX, matches ^[A-Za-z0-9._/-]+$, no "..", no leading "/"
    sha256: str                # 64 lowercase hex, of the file's bytes
    template_id: str           # the template's `id:`
    severity: str              # info.severity, lowercased: info|low|medium|high|critical|unknown
    tags: frozenset[str]       # info.tags, split on ",", stripped, lowercased
    vendor: str | None         # info.metadata.vendor, lowercased, else None
    product: str | None        # info.metadata.product, lowercased, else None
    kev: bool                  # "kev" in tags


# --- strict YAML (D.1: duplicate keys, non-plain tags, aliases, merge keys and multi-document files fail) -------------

NEST_MAX = 32                         # the pinned tree nests at most 6 deep (measured 3 Dec)
_OPEN = (yaml.FlowSequenceStartToken, yaml.FlowMappingStartToken, yaml.BlockSequenceStartToken,
         yaml.BlockMappingStartToken)
_CLOSE = (yaml.FlowSequenceEndToken, yaml.FlowMappingEndToken, yaml.BlockEndToken)


class _Strict(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _value in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(None, None, "a merge key", key_node.start_mark)
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def strict_load(raw: bytes):
    """The template parsed with no tag, anchor or alias token, one document, no duplicate or merge key; else ValueError."""
    try:
        text = raw.decode("utf-8")
        depth = 0
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, (yaml.TagToken, yaml.AnchorToken, yaml.AliasToken)):
                raise ValueError(f"a {type(token).__name__[:-5].lower()} in the YAML")
            depth += isinstance(token, _OPEN) - isinstance(token, _CLOSE)
            if not 0 <= depth <= NEST_MAX:   # r1 MUST-2: at once, not a RecursionError 30 s later; r2 NIT-A: a stray
                #                              closer first (depth < 0) is refused too, before PyYAML's slow scan of the rest
                raise ValueError(f"nested deeper than {NEST_MAX}")
        loader = _Strict(text)
        try:
            return loader.get_single_data()          # a second document raises ComposerError
        finally:
            loader.dispose()
    except ValueError:
        raise
    except Exception as exc:          # r1 MUST-2: YAMLError, a complex key's TypeError, a deep nest's RecursionError...; broad: every non-ValueError load failure is reported as one strict-YAML ValueError
        raise ValueError(f"not strict YAML ({type(exc).__name__})") from exc


# --- the filter ------------------------------------------------------------------------------------------------------

def _block(doc: dict):
    lists = [doc[k] for k in HTTP_KEYS if k in doc]
    if len(lists) != 1 or not isinstance(lists[0], list) or len(lists[0]) != 1 or not isinstance(lists[0][0], dict):
        return None
    return lists[0][0]


def _plain(text: str) -> str | None:
    """r1 MUST-1: `text` (the path after its {{BaseURL}} / {{RootURL}}, or a header value) as the request sends it, every
    helper marker counted at HELPER_WIDTH: None when it holds a marker that is not a helper, any `{`, `}` or `§` left once
    the helpers are taken out (a DSL call, a variable, nuclei's other marker), or a variable's name ("variables" is then
    the caller's answer: see _fed)."""
    out, at = [], 0
    for m in _TOKEN.finditer(text):
        if not _HELPERS.fullmatch(m.group(1)):
            return None
        out.append(text[at:m.start()])
        out.append("x" * HELPER_WIDTH)
        at = m.end()
    out.append(text[at:])
    plain = "".join(out)
    return None if any(c in plain for c in "{}\u00a7") else plain


def _fed(text: str, variables: dict) -> bool:
    """True when `text` names a template variable as a marker: variables may only feed the matchers."""
    return any(m.group(1) in variables for m in _TOKEN.finditer(text)) or "\u00a7" in text


def _extractors_ok(block: dict) -> bool:
    extractors = block.get("extractors") or []
    return isinstance(extractors, list) and all(isinstance(e, dict) and not e.get("internal") for e in extractors)


def _raw_ok(doc: dict, raw: bytes, block: dict) -> bool:
    """§G: the raw block is the pinned one of an allow-listed (id, sha256), and nothing else is in the block."""
    if any(k not in RAW_BLOCK_KEYS for k in block):
        return False
    raws = block.get("raw")
    want = RAW_ALLOWED.get((doc.get("id"), hashlib.sha256(raw).hexdigest()))
    return (want is not None and isinstance(raws, list) and len(raws) == 1 and type(raws[0]) is str
            and raws[0] == want and _extractors_ok(block))


def passes(doc: object, raw: bytes) -> str | None:
    """None when the parsed template `doc` (read from the file bytes `raw`) passes §2.3 (+ §G), else the first failing
    rule's name (RULES). D.4's cut and scope are `cut_reason` and `in_scope`."""
    if not isinstance(doc, dict) or not isinstance(doc.get("id"), str) or not doc["id"].strip():
        return "yaml"
    if any(k not in TOP_KEYS for k in doc):
        return "keys"
    if b"interactsh" in raw.lower():
        return "oast"
    block = _block(doc)
    if block is None:
        return "blocks"
    if "raw" in block:
        if not _raw_ok(doc, raw, block):
            return "raw"
    else:
        if any(k not in BLOCK_KEYS for k in block):
            return "block-keys"
        paths = block.get("path")
        if not isinstance(paths, list) or len(paths) != 1 or type(paths[0]) is not str:
            return "paths"
        method = block.get("method", "GET")
        if type(method) is not str or method.strip().upper() not in METHODS:
            return "method"
        path = paths[0]
        variables = doc.get("variables") or {}
        if not isinstance(variables, dict) or any(type(k) is not str or k.lower() in BUILTINS for k in variables):
            return "variables"        # r1 MUST-1: a key naming nuclei's own value (BaseURL...) could re-point the request
        if not _PATH.fullmatch(path):
            return "path"
        head = path[:path.index("}}") + 2]          # {{BaseURL}} or {{RootURL}}, by _PATH
        rest = path[len(head):]
        headers = block.get("headers")
        headers = {} if headers is None else headers
        if not isinstance(headers, dict):
            return "headers"
        if _fed(rest, variables) or any(_fed(str(v), variables) for v in headers.values()):
            return "variables"
        plain = _plain(rest)
        if plain is None or "//" in rest or "@" in rest or "\\" in rest:
            return "path"
        sent = {}
        for k, v in headers.items():
            value = _plain(str(v)) if type(v) in (str, int) else None
            if (type(k) is not str or not _HEADER_NAME.fullmatch(k) or k.lower() == "host" or value is None
                    or any(c in value for c in "\r\n\t")):
                return "headers"
            sent[k] = value
        rendered = (f"{method} {head}{plain} HTTP/1.1\r\n"     # r1 MUST-1: the request as sent, helpers at full width
                    + "".join(f"{k}: {v}\r\n" for k, v in sent.items()))
        if len(rendered.encode("utf-8")) > REQUEST_MAX:
            return "size"
        if not _extractors_ok(block):
            return "extractor"
    if template_safety.unsafe_reasons(doc):
        return "safety"
    return None


def _info(doc: dict) -> dict:
    info = doc.get("info")
    return info if isinstance(info, dict) else {}


def _tags(doc: dict) -> frozenset[str]:
    tags = _info(doc).get("tags")
    if isinstance(tags, list):
        tags = ",".join(str(t) for t in tags)
    return frozenset(t.strip().lower() for t in str(tags or "").split(",") if t.strip())


def _cve(value) -> str | None:
    return value.strip().upper() if isinstance(value, str) else None


def _cves(value) -> set[str | None]:
    """r2 NIT-D: every id a cve-id value names, a comma-separated string included."""
    items = value if isinstance(value, list) else [value]
    return {_cve(part) for item in items for part in (item.split(",") if isinstance(item, str) else [item])}


def cut_reason(doc: dict) -> str | None:
    """D.4: why the template is dropped (a reviewed id, or the first cut tag), else None."""
    ids = {_cve(doc.get("id"))}                     # r0 NIT-1: case and spaces do not hide an id; nor does another id
    cves = _info(doc).get("classification", {})
    cves = cves.get("cve-id") if isinstance(cves, dict) else None
    ids |= _cves(cves)
    hit_id = sorted(i for i in ids if i in CUT_IDS)
    if hit_id:
        return f"id {hit_id[0]}"
    hit = sorted(_tags(doc) & CUT_TAGS)
    return f"tag {hit[0]}" if hit else None


def _lower(value) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def entry(rel: str, raw: bytes, doc: dict) -> TierTemplate:
    """The contract's record of one template (the caller has checked it)."""
    info = _info(doc)
    meta = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
    severity = _lower(info.get("severity"))
    tags = _tags(doc)
    return TierTemplate(path=rel, sha256=hashlib.sha256(raw).hexdigest(), template_id=doc["id"],
                        severity=severity if severity in SEVERITIES else "unknown", tags=tags,
                        vendor=_lower(meta.get("vendor")), product=_lower(meta.get("product")), kev="kev" in tags)


def scope_vendors() -> frozenset[str]:
    """Every nuclei vendor tiers.py's maker and product tables name (D.4 scope). The tables move into tiers.py at T6 r1;
    until they are there, nothing is in scope and every list fails (fail closed). r1 MUST-2: tables of any other shape
    are a TierListError, whatever raised."""
    try:
        return _scope_vendors()
    except TierListError:
        raise
    except Exception as exc:  # broad: an unreadable table is one domain error
        raise TierListError(f"tiers.py's maker or product table cannot be read ({type(exc).__name__})") from exc


def _scope_vendors() -> frozenset[str]:
    from scanengine import tiers     # read-only: these two tables, nothing that decides a tier (tests pin it)
    makers, products = getattr(tiers, "MAKER_VENDORS", None), getattr(tiers, "PRODUCTS", None)
    if makers is None or products is None:
        raise TierListError("tiers.py holds no maker or product table yet: no tier list")
    out: set[str] = set()
    for row in makers.values():      # T6 r1: Maker(class, vendors, by_vendor), read by field, never iterated
        vendors = getattr(row, "vendors", None)
        if not isinstance(vendors, frozenset) or not all(isinstance(v, str) for v in vendors):
            raise TierListError("a maker table row has no frozenset of vendor names: no tier list")
        out |= vendors
    for row in products.values():    # Product(class, pairs): frozenset of (vendor, product)
        pairs = getattr(row, "pairs", None)
        if not isinstance(pairs, frozenset) or not all(
                isinstance(p, tuple) and len(p) == 2 and all(isinstance(x, str) for x in p) for p in pairs):
            raise TierListError("a product table row has no frozenset of (vendor, product) pairs: no tier list")
        out |= {vendor for vendor, _product in pairs}
    return frozenset(out)


def in_scope(item: TierTemplate, vendors: frozenset[str]) -> bool:
    """D.4 scope first: KEV or high/critical, and the vendor in the tables; nothing else can ever be selected."""
    return (item.kev or item.severity in DEEP) and item.vendor is not None and item.vendor in vendors


# --- files -----------------------------------------------------------------------------------------------------------

def _safe_rel(rel: str) -> bool:
    p = PurePosixPath(rel)
    return (bool(_REL.fullmatch(rel)) and not rel.startswith("/") and ".." not in p.parts and "." not in p.parts
            and rel == str(p) and rel.endswith((".yaml", ".yml")))


def read_plain(tree: Path, rel: str, limit: int | None = None) -> bytes:
    """The bytes of `tree/rel` when every component under `tree` is a real directory and the file a regular file (no
    symlink anywhere: lstat each step, then one O_NOFOLLOW descriptor), at most `limit` bytes; else TierListError."""
    if not _safe_rel(rel):
        raise TierListError(f"{rel!r}: not a plain relative template path")
    here = Path(tree)
    parts = PurePosixPath(rel).parts
    for i, part in enumerate(parts):
        here = here / part
        try:
            mode = os.lstat(here).st_mode
        except OSError as exc:
            raise TierListError(f"{rel}: {type(exc).__name__}") from exc
        last = i == len(parts) - 1
        if (last and not stat.S_ISREG(mode)) or (not last and not stat.S_ISDIR(mode)):
            raise TierListError(f"{rel}: not a regular file under the tree (a link, a folder or a special file)")
    try:
        fd = os.open(here, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise TierListError(f"{rel}: {type(exc).__name__}") from exc
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or (limit is not None and st.st_size > limit):
            raise TierListError(f"{rel}: not a regular file within its size")
        data = f.read() if limit is None else f.read(limit + 1)
    if limit is not None and len(data) > limit:
        raise TierListError(f"{rel}: over {limit} bytes")
    return data


def _lines(text: str, what: str) -> list[str]:
    if "\r" in text or (text and not text.endswith("\n")):
        raise TierListError(f"{what}: LF line ends only, the last line ended")
    return text.split("\n")[:-1] if text else []


def parse_list(text: str) -> list[tuple[str, str]]:
    """config/tier-templates.txt: `<sha256>  <path>` per line, LF only, no blank or comment line, rows sorted bytewise by
    path [J: the path order keeps a row in place when a weekly bump changes its sha], no path twice."""
    rows = []
    for n, line in enumerate(_lines(text, "tier list"), 1):
        sha, sep, rel = line.partition("  ")
        if not sep or not _SHA.fullmatch(sha) or not _safe_rel(rel):
            raise TierListError(f"tier list line {n}: not '<sha256>  <path>'")
        rows.append((sha, rel))
    paths = [rel.encode() for _sha, rel in rows]
    if paths != sorted(paths) or len(set(paths)) != len(paths):
        raise TierListError("tier list: rows must be sorted bytewise by path, each path once")
    return rows


def parse_notes(text: str) -> list[tuple[str, str, str]]:
    """config/tier-templates-notes.txt: `<sha256>  <path>  <note>` per line, LF only; the note printable ASCII
    (0x20-0x7E, no tab), at most NOTE_MAX characters, stating the five-part sentence and then what the reviewer saw."""
    rows = []
    for n, line in enumerate(_lines(text, "tier notes"), 1):
        sha, sep, rest = line.partition("  ")
        rel, sep2, note = rest.partition("  ")
        if not sep or not sep2 or not _SHA.fullmatch(sha) or not _safe_rel(rel):
            raise TierListError(f"tier notes line {n}: not '<sha256>  <path>  <note>'")
        if (not note or len(note) > NOTE_MAX or any(not 0x20 <= ord(c) <= 0x7E for c in note)
                or not note.startswith(FIVE + ". Seen: ") or len(note) - len(FIVE + ". Seen: ") < 20):   # r0 NIT-3
            raise TierListError(f"tier notes line {n}: the note breaks the note grammar or names nothing seen")
        rows.append((sha, rel, note))
    return rows


def _fresh_private(dest: Path) -> None:
    """D.1: dest is a fresh, empty, private (0700) folder the guard made, ours, never a link."""
    try:
        st = os.lstat(dest)
        empty = not os.listdir(dest)
    except OSError as exc:
        raise TierListError(f"tier allowlist folder cannot be used ({type(exc).__name__})") from exc
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.getuid() or not empty:
        raise TierListError("tier allowlist folder is not a fresh, empty, private folder of ours")


def build_allowlist(list_path: Path, notes_path: Path, tree: Path, dest: Path) -> tuple[TierTemplate, ...]:
    """D.1: see _build. r1 MUST-2: ANY failure is a TierListError (the run then records "tier templates: none (list
    error)"), whatever raised it."""
    try:
        return _build(list_path, notes_path, tree, dest)
    except TierListError:
        raise
    except Exception as exc:  # broad: any build failure is one domain error
        raise TierListError(f"tier list cannot be built ({type(exc).__name__})") from exc


def _build(list_path: Path, notes_path: Path, tree: Path, dest: Path) -> tuple[TierTemplate, ...]:
    """The run's tier allowlist, built once per run by the guard (v6.1 D.1), all or nothing: every row of the list is a
    regular file under `tree` with the listed sha256, strict YAML, passes(), not cut (D.4), in scope, with its reviewed
    note (same sha AND path, same order, no note without a row); the bytes that were checked are written into `dest`
    (D.1's fresh private folder) and hashed again there. Any failure raises TierListError and returns nothing."""
    try:
        # bytes, then decode: read_text's universal newlines would turn a CRLF file into LF unseen
        rows = parse_list(Path(list_path).read_bytes().decode("utf-8"))
        notes = parse_notes(Path(notes_path).read_bytes().decode("utf-8"))
        denylist = template_safety.denied()
    except (OSError, UnicodeDecodeError, template_safety.SafetyConfigError) as exc:
        raise TierListError(f"tier list or notes cannot be read ({type(exc).__name__})") from exc
    if not rows:
        raise TierListError("tier list: no rows (an empty list is a list error, never a quiet dark tier; r0 NIT-7)")
    if [(sha, rel) for sha, rel, _note in notes] != rows:
        raise TierListError("tier notes: one note per list row, the same sha256 and path, in the same order")
    vendors = scope_vendors()
    out, blobs = [], []
    for sha, rel in rows:
        raw = read_plain(tree, rel, COPY_MAX)
        if hashlib.sha256(raw).hexdigest() != sha:
            raise TierListError(f"{rel}: its sha256 is not the listed one (the tree changed since the list was reviewed)")
        try:
            doc = strict_load(raw)
        except ValueError as exc:
            raise TierListError(f"{rel}: {exc}") from exc
        why = passes(doc, raw) or cut_reason(doc) or ("on the pinned denylist" if rel in denylist else None)
        if why is not None:
            raise TierListError(f"{rel}: not a tier template ({why})")
        item = entry(rel, raw, doc)
        if not in_scope(item, vendors):
            raise TierListError(f"{rel}: outside the tier scope (KEV or high/critical, a vendor in the tables)")
        out.append(item)
        blobs.append(raw)
    dest = Path(dest)
    _fresh_private(dest)
    try:
        for item, raw in zip(out, blobs):
            target = dest / item.path
            for parent in reversed(target.relative_to(dest).parents[:-1]):
                (dest / parent).mkdir(mode=0o700, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
    except OSError as exc:
        raise TierListError(f"tier allowlist cannot be written ({type(exc).__name__})") from exc
    if not all(vet(item, dest) for item in out):
        raise TierListError("tier allowlist: a copy does not hash as the list says")
    return tuple(out)


def vet(entry: TierTemplate, dest: Path) -> bool:
    """D.1 at a tier call: dest/<entry.path>, the copy nuclei reads, is a regular file (O_NOFOLLOW, no link on the way),
    at most 64 KiB, with the entry's sha256."""
    try:
        return hashlib.sha256(read_plain(dest, entry.path, COPY_MAX)).hexdigest() == entry.sha256
    except Exception:                 # r1 MUST-2: any failure means the copy is not used; broad: any failure means the copy is not used
        return False


def scan_tree(tree: Path, vendors: frozenset[str]) -> list[tuple[str, str]]:
    """Every template under `tree/http` that the list may hold (passes, not cut, not denied, in scope): the rows the
    reviewed config/tier-templates.txt is made from, sorted by path. Used to make and re-check the list, never at run
    time."""
    denylist = template_safety.denied()
    rows = []
    root = Path(tree)
    for path in sorted((root / "http").rglob("*.yaml")):
        rel = path.relative_to(root).as_posix()
        try:                          # r1 MUST-2: a template that fails any way is not a row
            raw = read_plain(root, rel, COPY_MAX)
            doc = strict_load(raw)
            if passes(doc, raw) is None and cut_reason(doc) is None and rel not in denylist:
                item = entry(rel, raw, doc)
                if in_scope(item, vendors):
                    rows.append((item.sha256, rel))
        except Exception:  # broad: one unreadable template is skipped, never the whole list
            continue
    return sorted(rows, key=lambda r: r[1].encode())


__all__ = ["CUT_IDS", "CUT_TAGS", "FIVE", "NOTE_MAX", "RAW_ALLOWED", "REQUEST_MAX", "RULES", "TierListError",
           "TierTemplate", "build_allowlist", "cut_reason", "entry", "in_scope", "parse_list", "parse_notes", "passes",
           "read_plain", "scan_tree", "scope_vendors", "strict_load", "vet"]
