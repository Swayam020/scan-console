"""NEXT 110: the nuclei templates of the installed tree that make a request outside the target, as one exclusion list.

nuclei's Pass A, Pass B, `-as` and its tag picks can reach any template of the tree, and about a seventh of them (2103
of the 14247 template files of v10.5.2, measured 25 Nov) send a request to a third party: a target's name or a secret
found on its page, to a vendor's API, or an out-of-band (interactsh) URL. The guard hands every nuclei call `-et <this
file>` (one engine-owned file, never ~2100 argv pairs; nuclei's `-et` takes a list file, checked with `nuclei -tl`,
listing only). `outside_hosts` (nuclei_pass_a) is the detector. The list is cached per tree version in the engine's own
cache folder, so the walk (18 s cold on the scanner VM; the warm check 1.5 s, once per run: Guard memo + the web stage's
pre-warm) happens once per template update. It is a floor-plus: the 17 pinned paths (OUTSIDE_FETCH_TEMPLATES) are always
in it. It fails closed: a tree that cannot be read, holds no template, or a list that cannot be written is an
OutsideFetchError, and the guard refuses the nuclei call rather than run it unexcluded.

NEXT 352: the same walk also flags the templates whose requests can change or overload the target (template_safety.py:
unsafe raw, a method other than GET/HEAD/OPTIONS, oversized, bursts, payload floods, fuzzing, raw sockets, an unknown
protocol key), each template parsed once for both detectors. The list is the union, plus the pinned denylist; its
`# safety` line counts each rule. The ceiling holds for the union: over it, or a deny/allow file that cannot be read, is an
OutsideFetchError like any other (pen ruling (a): no nuclei call runs, never on a smaller list).
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from scanengine import template_safety
from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES, UNREADABLE, hosts_of_template, read_template
from scanengine.run import private_mkdir

DETECTOR = "outside-hosts/12"          # bump when outside_hosts changes what it flags: the cache then rebuilds
                                       # (12: the walk reads .json templates too, NEXT 352 safety final MIN-1)
TEMPLATE_SUFFIXES = (".yaml", ".yml", ".json")     # compared lower-cased
HEADER = "# scan-console outside-fetch exclusions ({key}): one template path per line, relative to the templates dir\n"


class OutsideFetchError(Exception):
    """The exclusion list cannot be made: the caller refuses the nuclei call."""


# NEXT 130 (1): a detector that fails on EVERYTHING (a bug, a new template format) would exclude every template and
# leave nuclei running nothing while the stage reports done. A tree of at least MIN_TREE_FOR_CEILING templates whose list
# would exclude more than MAX_EXCLUDED_SHARE of it, or hold more than MAX_UNREADABLE_SHARE unreadable ones, is refused
# loudly instead (coverage, not safety). Real tree, 26 Nov (after NEXT 118): about 23 % excluded, 0 unreadable.
MIN_TREE_FOR_CEILING = 500
MAX_EXCLUDED_SHARE = 0.5
MAX_UNREADABLE_SHARE = 0.02
_STATS_RE = re.compile(r"^# walked (\d+) unreadable (\d+)$")
_SAFETY_RE = re.compile(r"^# safety (\S+) ([0-9a-f]{12})((?: [a-z]+ \d+)+)$")
_HEADER_RE = re.compile(r"^# scan-console outside-fetch exclusions \(([0-9a-f]+)\): ")
# the `# safety` line's counts, in this order: each rule, the denylist's size, the templates the allowlist lifted, and
# `flagged` = the distinct templates the safety part puts on the list (flagged by any rule, or denied)
SAFETY_KEYS = (*template_safety.REASONS, "denied", "lifted", "flagged")


@dataclass(frozen=True)
class ListStats:
    entries: int
    walked: int
    unreadable: int
    safety: dict | None = None          # NEXT 352: SAFETY_KEYS -> templates
    filter: str | None = None           # which detectors and deny/allow files made the list (filter_id)
    paths: frozenset = frozenset()      # the excluded paths themselves (the guard's -t belt)


def filter_id() -> str:
    """Which filter makes this engine's list: both detectors' versions and the deny/allow files' key. Recorded in the web
    stage's counts (run.json, pen ruling (c)); a web baseline made under another filter is never carried. Raises
    OutsideFetchError when the deny or allow file cannot be read."""
    try:
        return f"{DETECTOR}+{template_safety.DETECTOR}@{template_safety.config_key()}"
    except template_safety.SafetyConfigError as exc:
        raise OutsideFetchError(f"the template safety lists cannot be read: {exc}") from exc


def default_cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "scan-console"


def tree_key(root: Path) -> str:
    """What identifies this tree's contents cheaply: its own `.checksum` (nuclei-templates writes one per release), the
    size and modification time of every template (a template added or edited without a release changes the key; one stat
    each, no parse), and the detector's version."""
    h = hashlib.sha256(f"{filter_id()}|{root}".encode())
    checksum = root / ".checksum"
    h.update(checksum.read_bytes() if checksum.is_file() else b"no-checksum")
    for rel, st in sorted(_templates(root)):               # every template: its path, size and mtime (a stat each, no parse)
        h.update(f"|{rel}|{st.st_size}|{st.st_mtime_ns}".encode())
    return h.hexdigest()[:20]


def _templates(root: Path):
    """(relative path, stat) of every template file of the tree: a .yaml or .yml suffix in any case, the test Pass B's tag
    index uses (nuclei_pass_b), so no file it can hand to -t is left unwalked (r0 review NIT-4); and .json, a template
    format nuclei 3.11 loads too (safety final MIN-1: a .json that is no template is listed, unknown or unreadable)."""
    for p in root.rglob("*"):
        if p.suffix.lower() in TEMPLATE_SUFFIXES and p.is_file():
            yield p.relative_to(root).as_posix(), p.stat()


def _entries_text(entries) -> str:
    return "".join(f"{rel}\n" for rel in entries)


def _trailer(entries) -> str:
    body = _entries_text(entries)
    return f"# end {len(entries)} {hashlib.sha256(body.encode()).hexdigest()}\n"


def render_list(key: str, entries, walked: int = 0, unreadable: int = 0, safety: dict | None = None) -> str:
    """The list file's text: header, entries, one `# walked N unreadable M` line, one `# safety <filter> <key> <rule> <n>
    ...` line (NEXT 352: every key of SAFETY_KEYS), the trailer (count + hash)."""
    counts = {r: (safety or {}).get(r, 0) for r in SAFETY_KEYS}
    fid = filter_id()
    line = f"# safety {fid} {fid.rsplit('@', 1)[1]}" + "".join(f" {r} {n}" for r, n in counts.items()) + "\n"
    return (HEADER.format(key=key) + _entries_text(entries) + f"# walked {walked} unreadable {unreadable}\n" + line
            + _trailer(entries))


def parse_list(text: str, key: str | None = None) -> ListStats:
    """The list is whole, or an OutsideFetchError: its header (naming `key`, when one is given), exactly one stats line, a
    trailer whose count and hash match the entries (a tail cut off or an entry taken out fails), and the pinned floor in it.
    The same check serves the cache (reuse only when whole) and the guard (the bytes it copies into the run)."""
    first, _nl, rest = text.partition("\n")
    m = _HEADER_RE.match(first + "\n")
    if not m or (key is not None and m.group(1) != key):
        raise OutsideFetchError("the outside-fetch list has no valid header for this tree")
    lines = rest.splitlines()
    if not lines or not lines[-1].startswith("# end "):
        raise OutsideFetchError("the outside-fetch list has no trailer")
    body = lines[:-1]
    stats = [_STATS_RE.match(l) for l in body if l.startswith("# walked ")]
    safety = [_SAFETY_RE.match(l) for l in body if l.startswith("# safety ")]
    entries = [l for l in body if not l.startswith("#")]
    if len(stats) != 1 or stats[0] is None or any(l.startswith("#") and not l.startswith(("# walked ", "# safety "))
                                                   for l in body):
        raise OutsideFetchError("the outside-fetch list has no (or a malformed) size line")
    # NEXT 352: exactly one safety line, made by this engine's filter (a list from before 352, or another filter, is not one)
    if len(safety) != 1 or safety[0] is None or safety[0].group(1) != filter_id():
        raise OutsideFetchError("the outside-fetch list has no safety line from this engine's template filter")
    words = safety[0].group(3).split()
    rules = dict(zip(words[0::2], (int(n) for n in words[1::2])))
    if list(rules) != list(SAFETY_KEYS):
        raise OutsideFetchError("the outside-fetch list's safety line does not count every rule")
    if lines[-1] + "\n" != _trailer(entries):
        raise OutsideFetchError("the outside-fetch list's trailer does not match its entries")
    if not set(OUTSIDE_FETCH_TEMPLATES) <= set(entries):
        raise OutsideFetchError("the outside-fetch list lacks a pinned template")
    if not set(_denied()) <= set(entries):
        raise OutsideFetchError("the outside-fetch list lacks a template of the pinned denylist")
    return ListStats(entries=len(entries), walked=int(stats[0].group(1)), unreadable=int(stats[0].group(2)),
                     safety=rules, filter=safety[0].group(1), paths=frozenset(entries))


def _denied() -> dict[str, str]:
    try:
        return template_safety.denied()
    except template_safety.SafetyConfigError as exc:
        raise OutsideFetchError(f"the template safety lists cannot be read: {exc}") from exc


def _allowed() -> dict[str, str]:
    try:
        return template_safety.allowed()
    except template_safety.SafetyConfigError as exc:
        raise OutsideFetchError(f"the template safety lists cannot be read: {exc}") from exc


def _flags(root: Path, rel: str, allow: dict[str, str]) -> tuple[set[str], set[str], bool]:
    """(outside hosts, safety rules, lifted) of one template, parsed once. A safety walk that fails flags `unknown`."""
    path = root / rel
    data = read_template(path)
    hosts = hosts_of_template(data, path)
    if not isinstance(data, dict):
        return hosts, set(), False
    try:
        rules = template_safety.unsafe_reasons(data, root, path)
    except Exception:                       # one template's walk must not refuse every call: it is excluded instead; broad: one template's safety walk must not refuse every call; it is excluded instead
        rules = {"unknown"}
    if rules and template_safety.lifted(rel, path, allow):
        return hosts, set(), True
    return hosts, rules, False


def _valid(target: Path, key: str) -> bool:
    """A cached list is reused only when it is whole (`parse_list`)."""
    try:
        parse_list(target.read_text(encoding="utf-8"), key)
    except (OSError, UnicodeDecodeError, OutsideFetchError):
        return False
    return True


_BUILD_LOCK = threading.Lock()      # one build at a time per process: the first asker builds, the rest wait (NEXT 110 F1)


def exclusion_file(templates_dir, cache_dir=None) -> Path:
    """The cached exclusion list for this tree, built when the tree has changed. Raises OutsideFetchError."""
    tmp = None
    try:
        root = Path(templates_dir).resolve()
        if not root.is_dir():
            raise OutsideFetchError(f"the nuclei templates directory {root} is not a readable folder")
        key = tree_key(root)
        cache = Path(cache_dir) if cache_dir is not None else default_cache_dir()
        target = cache / f"outside-fetch-{key}.list"
        if _valid(target, key):
            return target
        with _BUILD_LOCK:
            if _valid(target, key):                     # another thread built it while this one waited
                return target
            files = [rel for rel, _st in _templates(root)]
            if not files:
                raise OutsideFetchError(f"the nuclei templates directory {root} holds no template: nothing to build "
                                        "the outside-fetch exclusions from")
            allow, deny = _allowed(), _denied()
            flags = {rel: _flags(root, rel, allow) for rel in files}
            hosts = {rel: f[0] for rel, f in flags.items()}
            found = {rel for rel, h in hosts.items() if h} | {rel for rel, f in flags.items() if f[1]}
            unreadable = sum(1 for h in hosts.values() if UNREADABLE in h)
            safety = {r: sum(1 for f in flags.values() if r in f[1]) for r in template_safety.REASONS}
            safety |= {"denied": len(deny), "lifted": sum(1 for f in flags.values() if f[2]),
                       "flagged": len({rel for rel, f in flags.items() if f[1]} | set(deny))}
            if len(files) >= MIN_TREE_FOR_CEILING:
                if unreadable > MAX_UNREADABLE_SHARE * len(files):
                    raise OutsideFetchError(f"{unreadable} of {len(files)} templates are unreadable to the detector "
                                            "(a detector or template-format problem): not excluding them all")
                if len(found) > MAX_EXCLUDED_SHARE * len(files):
                    raise OutsideFetchError(f"{len(found)} of {len(files)} templates would be excluded "
                                            "(a detector problem): not running nuclei on what is left")
            entries = sorted(found | set(OUTSIDE_FETCH_TEMPLATES) | set(deny))
            private_mkdir(cache, exist_ok=True)
            os.chmod(cache, 0o700)
            fd, tmp = tempfile.mkstemp(dir=cache, prefix=".outside-fetch-", suffix=".tmp")      # 0600, its own name
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(render_list(key, entries, walked=len(files), unreadable=unreadable, safety=safety))
                out.flush()
                os.fsync(out.fileno())                  # on disk before the name points at it
            os.replace(tmp, target)                     # atomic: a second run never reads half a list
            tmp = None
            return target
    except OutsideFetchError:
        raise
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        raise OutsideFetchError(f"the outside-fetch exclusion list cannot be built ({type(exc).__name__}: {exc})") from exc
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)                          # a failed write leaves no temp file behind
            except OSError:
                pass


real_exclusion_file = exclusion_file    # the test suite replaces `exclusion_file` with a stub; its own tests use this
