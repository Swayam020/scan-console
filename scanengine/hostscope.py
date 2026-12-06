"""scope.hosts: the optional 4th scope file — which hostnames may be scanned.

scope.allow says which addresses; a name says which hostnames, so a run can probe a host properly
(Host header and SNI and all) instead of poking the address and hoping the vhost answers. One entry
per line, `#` comments and blank lines exactly as load_cidrs reads them (scope.py). An entry is an
exact hostname (`app.example.com`) or a subdomain wildcard (`*.example.com`), stored normalised:
lowercased and, for a non-ASCII name, in the A-label form the DNS actually uses. Addresses, URLs,
ports, paths, bare TLDs and a lone `*` are refused, each with one line naming `file:line`; so is a
`*.` entry whose suffix is a public suffix (`co.uk`, `github.io`) or has public suffixes under it
(`amazonaws.com`), because a wildcard there would put other owners' names in scope (NEXT 90 b).

Nothing here resolves or probes: matching a name against these patterns is a scope question, and a
name that is not in scope never reaches a tool.
"""
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from scanengine.publicsuffix import (PSL_DATE, PublicSuffixError, has_public_suffix_below,
                                     is_public_suffix)

HOSTS_FILE = "scope.hosts"
WILDCARD = "*."                     # a subdomain entry: this plus a name
MAX_LABEL = 63                      # RFC 1035: one label
MAX_NAME = 253                      # ... and one name, dots included, no wildcard prefix
# What a normalised name may hold. `*` is not here: parse_host_line only ever feeds it the part
# after the wildcard, so any `*` still present is one in the wrong place.
BAD_CHARS = re.compile(r"[^a-z0-9.-]")


def normalise(name: str) -> str:
    """The form a name is stored and compared in: lowercase, IDNA-encoded per label to its A-label
    (`exämple.test` → `xn--exmple-cua.test`). ValueError on anything the codec rejects."""
    return ".".join(label.encode("idna").decode("ascii") for label in name.lower().split("."))


def _an_address(name: str) -> bool:
    """True of an IPv4 or IPv6 literal: those are targets, and scope.allow already holds them."""
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class HostPattern:
    """One scope.hosts entry: `text` as the file said it, normalised, and the `suffix` a wildcard
    stands under (an exact entry's own name)."""
    text: str
    wildcard: bool
    suffix: str

    def matches(self, name: str) -> bool:
        """Does this entry cover this name? Case is ignored. A wildcard takes subdomains at any
        depth and never the apex, and a name that merely ends with the suffix (`evil-example.com`)
        is not under it."""
        name = name.lower()
        if not self.wildcard:
            return name == self.text
        return name.endswith("." + self.suffix) and len(name) > len(self.suffix) + 1


def parse_host_line(text: str) -> HostPattern:
    """One entry, as written, with the comments and blanks already taken out. ValueError(reason)
    for anything that is not a hostname; the caller says which file and line said it."""
    raw = text.strip()
    if not raw:
        raise ValueError("an empty entry is not a hostname")
    wildcard = raw.startswith(WILDCARD)
    try:
        name = normalise(raw[len(WILDCARD):] if wildcard else raw)
    except ValueError as exc:
        raise ValueError(f"{raw!r}: the DNS codec refuses it ({exc})") from exc
    if not name:
        raise ValueError(f"{raw!r}: `*.` needs a name after it")
    if "*" in name:
        raise ValueError(f"{raw!r}: the wildcard is a whole leftmost label, not part of one, "
                         f"and `*` alone is every name")
    if _an_address(name):
        raise ValueError(f"{raw!r}: an address is a target, not a name; scope.allow holds ranges")
    bad = sorted(set(BAD_CHARS.findall(name)))
    if bad:
        raise ValueError(f"{raw!r}: {''.join(bad)} cannot be in a hostname: a URL, a port, a path "
                         f"or an underscore")
    labels = name.split(".")
    if "" in labels:
        raise ValueError(f"{raw!r}: an empty label: no leading, doubled or trailing dot")
    if len(labels) < 2:
        raise ValueError(f"{raw!r}: one label: a bare TLD is not a host to scan")
    if any(len(label) > MAX_LABEL for label in labels):
        raise ValueError(f"{raw!r}: a label is over {MAX_LABEL} characters")
    if len(name) > MAX_NAME:
        raise ValueError(f"{raw!r}: a name is over {MAX_NAME} characters")
    if wildcard:
        # NEXT 90(b): a `*.` entry covers every name under its suffix, so a suffix that is a public
        # suffix (or has public suffixes under it) would put other owners' whole tenant space in
        # scope. Fail closed: a wildcard whose suffix cannot be judged is refused with the reason.
        try:
            public = is_public_suffix(name)
            below = has_public_suffix_below(name) if not public else False
        except PublicSuffixError as exc:
            raise ValueError(f"{raw!r}: {exc}: cannot judge the suffix (the pinned list is the "
                             f"{PSL_DATE} snapshot): refusing the wildcard") from exc
        if public:
            raise ValueError(f"{raw!r}: {name} is a public suffix: a wildcard there would put every "
                             f"name under it in scope, not this site's own hosts")
        if below:
            raise ValueError(f"{raw!r}: public suffixes sit under {name}: a wildcard there would put "
                             f"other owners' names in scope")
    return HostPattern(text=WILDCARD + name if wildcard else name, wildcard=wildcard, suffix=name)


def load_host_patterns(path: Path) -> tuple[HostPattern, ...]:
    """scope.hosts as written; a missing file is no entries, because the whole file is optional.
    A bad entry is a ValueError naming `file:line`, the shape load_cidrs uses."""
    if not path.exists():
        return ()
    patterns = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if line:
            try:
                patterns.append(parse_host_line(line))
            except ValueError as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
    return tuple(patterns)


def matches_any(name: str, patterns: Iterable[HostPattern]) -> bool:
    """Is this name covered by one of these entries, however the caller saw it — mixed case, a UTF-8
    name, one from a URL or a certificate? A name that will not normalise matches nothing: an
    unparseable name is not an approved one."""
    try:
        name = normalise(name)
    except ValueError:
        return False
    return any(pattern.matches(name) for pattern in patterns)


def split_hosts(text: str) -> tuple[list[str], list[str]]:
    """A comma- or whitespace-separated list of names, each checked like a scope.hosts entry:
    (the names, normalised, each once, in the order first said; one line per entry refused). A
    `*.` entry is refused too: it approves subdomains in the file, but as input it names no host
    to resolve. The CLI's --hosts/--target and the console's hostnames field both call this, so a
    browser and a shell cannot disagree about what a hostname entry means."""
    names, problems = [], []
    for entry in re.split(r"[,\s]+", text or ""):
        if not entry:
            continue
        try:
            pattern = parse_host_line(entry)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        if pattern.wildcard:
            problems.append(f"{entry}: a *. entry approves subdomains in scope.hosts; "
                            f"name the host itself to scan it")
            continue
        if pattern.text not in names:
            names.append(pattern.text)
    return names, problems
