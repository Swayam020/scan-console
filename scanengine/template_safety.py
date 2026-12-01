"""NEXT 352: which nuclei templates send a request that can change or overload the target, read from the template's
structure (never its tags, which are the author's choice). Its flags join the outside-fetch exclusion list (outside_fetch.py),
the one `-et` file the guard puts on EVERY nuclei call, so Pass A, Pass B, a tag pick and `-as` all lose them.

The forced `-etags` (grammar.NUCLEI_EXCLUDED_TAGS) let through, among others: CVE-2020-6287 (SAP RECON, a raw POST that
creates an admin user), CVE-2023-6549 (Citrix, an `unsafe: true` raw GET with a 20 KB Host line) and CVE-2021-33044 (Dahua,
a raw POST to its login). Rules (pen rulings on the NEXT 352 plan, 1 Dec):
  unsafe    a request with `unsafe: true` (nuclei writes the raw bytes as they are, skipping its own request checks)
  method    a request whose method is not GET, HEAD or OPTIONS (`method:`, or a raw request's first line); a method nuclei
            fills from a variable cannot be read here and counts as not allowed
  size      a raw request over RAW_MAX bytes, any raw line, header value or path over LINE_MAX, or a body over RAW_MAX
  burst     `race`, `race_count`, `threads`, a pipeline setting: many requests at once (the DoS class); or a `flow:`
            that loops (for, while, iterate, an array callback such as forEach/map/some/filter/reduce/find): it repeats
            a request block with no cap (r0 review SHOULD-1, r1 NIT 1)
  payloads  payloads are allowed only when every request of the template is GET or HEAD and the requests they make
            (each block's requests x its payload combinations) are at most PAYLOAD_REQUESTS_MAX; above, or a payload
            file that cannot be counted, the template is flagged. Combinations: a pitchfork takes the longest list;
            every other attack (none given, batteringram, clusterbomb, an unknown one) multiplies the lists, the
            conservative count (r0 review NIT-2)
  fuzzing   a `fuzzing:` block (it rewrites the target's own requests)
  network   a tcp/network or websocket block: raw bytes to a port
  unknown   a top-level key this detector does not know (a protocol a newer nuclei adds): flagged until it is read here
The pinned denylist (config/nuclei-template-deny.yml) is always excluded; the allowlist (config/nuclei-template-allow.yml)
lifts these flags (never an outside-fetch one) from a file only while its sha256 is the reviewed one. Fail closed: a
template that cannot be read is excluded by the outside-fetch walk already (UNREADABLE)."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

DETECTOR = "safety/3"           # bump when the rules below change what they flag: the cached list then rebuilds
                                # (2: flow loops, the payload product, r0 review 978fd07e; 3: array callbacks, r1 NIT 1)
RAW_MAX = 8192
LINE_MAX = 4096
PAYLOAD_REQUESTS_MAX = 50
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PAYLOAD_METHODS = frozenset({"GET", "HEAD"})
REASONS = ("unsafe", "method", "size", "burst", "payloads", "fuzzing", "network", "unknown")
_CONFIG = Path(__file__).resolve().parents[1] / "config"
DENY_FILE = _CONFIG / "nuclei-template-deny.yml"
ALLOW_FILE = _CONFIG / "nuclei-template-allow.yml"

# Every top-level key of the installed tree (nuclei-templates, 14,484 templates, 1 Dec). The protocols the guard never runs
# (dns, whois, javascript: -ept; code, file, headless, workflows: flags the grammar does not allow) are known, not flagged.
KNOWN_KEYS = frozenset({"id", "info", "http", "requests", "flow", "self-contained", "variables", "constants", "code", "file",
                        "tcp", "network", "headless", "workflows", "javascript", "ssl", "dns", "websocket", "whois",
                        "stop-at-first-match", "signature"})
_HTTP_KEYS = ("http", "requests")
_NETWORK_KEYS = ("tcp", "network", "websocket")
_BURST_KEYS = ("race", "race_count", "threads", "pipeline", "pipeline-concurrent-connections",
               "pipeline-requests-per-connection")
# a loop statement, nuclei's iterate(), or an array callback (r1 review NIT 1): each repeats a request block per element
_FLOW_LOOP = re.compile(r"\b(?:for|while)\s*\(|\biterate\s*\("
                        r"|\.(?:forEach|flatMap|map|some|every|filter|reduce(?:Right)?|find(?:Last)?(?:Index)?)\s*\(")


class SafetyConfigError(Exception):
    """The deny or allow file cannot be read as the list it must be: no nuclei call runs."""


def _method_of_raw(raw: str) -> str:
    """The method of a raw request: the first word of its first line that is not a nuclei `@` annotation."""
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("@"):
            continue
        return s.split(None, 1)[0].upper()
    return ""


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, str):
                yield v


def _payload_count(value, root: Path | None, template: Path | None) -> int | None:
    """How many values one payload gives: a list's length, or a payload file's non-blank lines (nuclei reads a string as a
    file, from the templates dir or the template's own folder). None when it cannot be counted."""
    if isinstance(value, list):
        return len(value)
    if isinstance(value, str):
        for base in (root, template.parent if template else None):
            if base is None:
                continue
            p = (base / value).resolve()
            if root is not None and not p.is_relative_to(root.resolve()):
                continue
            try:
                if p.is_file():
                    return sum(1 for line in p.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
            except OSError:
                return None
    return None


def _combinations(block: dict, root: Path | None, template: Path | None) -> int | None:
    payloads = block.get("payloads")
    if not payloads:
        return 1
    if not isinstance(payloads, dict):
        return None
    counts = [_payload_count(v, root, template) for v in payloads.values()]
    if any(c is None for c in counts):
        return None
    if str(block.get("attack") or "").strip().lower() == "pitchfork":
        return max(counts, default=1)      # one request per position: the longest list bounds it
    total = 1                              # clusterbomb, and (conservative) none given, batteringram or unknown
    for c in counts:
        total *= c
    return total


def _block_requests(block: dict) -> int:
    return max(1, len(list(_strings(block.get("path")))) + len(list(_strings(block.get("raw")))))


def unsafe_reasons(data: dict, root: Path | None = None, template: Path | None = None) -> set[str]:
    """The rules (module docstring) this parsed template breaks; empty when none. `root`/`template` let a payload file
    be counted; without them a payload file cannot be counted and the template is flagged."""
    out: set[str] = set()
    if any(k not in KNOWN_KEYS for k in data):
        out.add("unknown")
    if any(data.get(k) for k in _NETWORK_KEYS):
        out.add("network")
    flow = data.get("flow")
    if flow is not None:
        if not isinstance(flow, str):
            out.add("unknown")
        elif _FLOW_LOOP.search(flow):
            out.add("burst")
    blocks = [b for k in _HTTP_KEYS for b in (data.get(k) if isinstance(data.get(k), list) else [])]
    if any(not isinstance(b, dict) for b in blocks):
        out.add("unknown")
    blocks = [b for b in blocks if isinstance(b, dict)]
    methods: list[str] = []
    for b in blocks:
        if b.get("unsafe"):
            out.add("unsafe")
        if any(b.get(k) for k in _BURST_KEYS):
            out.add("burst")
        if b.get("fuzzing"):
            out.add("fuzzing")
        raws = list(_strings(b.get("raw")))
        if b.get("raw") is not None and not raws:
            out.add("unknown")
        for raw in raws:
            methods.append(_method_of_raw(raw))
            if len(raw.encode("utf-8")) > RAW_MAX or any(len(line) > LINE_MAX for line in raw.splitlines()):
                out.add("size")
        if b.get("path") is not None or not raws:
            methods.append(str(b.get("method") or "GET").strip().upper())
        if any(len(p) > LINE_MAX for p in _strings(b.get("path"))):
            out.add("size")
        body = b.get("body")
        if isinstance(body, str) and len(body.encode("utf-8")) > RAW_MAX:
            out.add("size")
        headers = b.get("headers")
        if isinstance(headers, dict) and any(len(str(v)) > LINE_MAX for v in headers.values()):
            out.add("size")
    if any(m not in ALLOWED_METHODS for m in methods):
        out.add("method")
    if any(b.get("payloads") for b in blocks):
        combos = [_combinations(b, root, template) for b in blocks]
        if (any(c is None for c in combos) or any(m not in PAYLOAD_METHODS for m in methods)
                or sum(_block_requests(b) * c for b, c in zip(blocks, combos)) > PAYLOAD_REQUESTS_MAX):
            out.add("payloads")
    return out


def _load_yaml(path: Path):
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SafetyConfigError(f"{path.name} cannot be read ({type(exc).__name__})") from exc


def denied(path: Path | None = None) -> dict[str, str]:
    """The pinned denylist (DENY_FILE, read at call time): template path (relative to the templates dir) -> why. Always
    excluded, whatever the tree."""
    path = DENY_FILE if path is None else path
    data = _load_yaml(path)
    entries = data.get("templates") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise SafetyConfigError(f"{path.name} holds no `templates:` list")
    out = {}
    for e in entries:
        if not (isinstance(e, dict) and isinstance(e.get("path"), str) and e["path"].endswith((".yaml", ".yml"))
                and isinstance(e.get("reason"), str) and e["reason"].strip() and "\n" not in e["path"]):
            raise SafetyConfigError(f"{path.name} has an entry that is not a template path with a reason")
        out[e["path"]] = e["reason"]
    return out


def allowed(path: Path | None = None) -> dict[str, str]:
    """The reviewed allowlist (ALLOW_FILE, read at call time): template path -> the sha256 its reviewed bytes had. Empty
    at first (pen ruling Q1)."""
    path = ALLOW_FILE if path is None else path
    data = _load_yaml(path)
    entries = data.get("templates") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise SafetyConfigError(f"{path.name} holds no `templates:` list")
    out = {}
    for e in entries:
        if not (isinstance(e, dict) and isinstance(e.get("path"), str) and isinstance(e.get("sha256"), str)
                and len(e["sha256"]) == 64 and all(c in "0123456789abcdef" for c in e["sha256"])
                and isinstance(e.get("reason"), str) and e["reason"].strip()):
            raise SafetyConfigError(f"{path.name} has an entry that is not a path, a sha256 and a reason")
        out[e["path"]] = e["sha256"]
    return out


def config_key(deny: Path | None = None, allow: Path | None = None) -> str:
    """What the cached list depends on besides the tree: this detector's version and both files' bytes."""
    h = hashlib.sha256(DETECTOR.encode())
    for p in (DENY_FILE if deny is None else deny, ALLOW_FILE if allow is None else allow):
        try:
            h.update(p.read_bytes())
        except OSError as exc:
            raise SafetyConfigError(f"{p.name} cannot be read ({type(exc).__name__})") from exc
    return h.hexdigest()[:12]


def lifted(rel: str, path: Path, allow: dict[str, str]) -> bool:
    """Whether the allowlist lifts this template's flags: listed, and its bytes are still the reviewed ones."""
    want = allow.get(rel)
    if want is None:
        return False
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest() == want
    except OSError:
        return False


__all__ = ["DETECTOR", "REASONS", "SafetyConfigError", "unsafe_reasons", "denied", "allowed", "config_key", "lifted"]
