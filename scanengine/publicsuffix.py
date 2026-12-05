"""Is a name a public suffix (`co.uk`, `github.io`)? A `*.` scope.hosts entry, or a site's discovery domain, must not stand on
one (NEXT 90(b)).

A `*.` scope.hosts entry covers every name under its suffix, and a discovery domain is handed to public sources and to dnsx as
`domain` plus every name under it, so a suffix that is itself a registry would cover or ask about every tenant of that registry.
The data is a vendored copy of the Public Suffix List (unmodified except one comment line, see PROVENANCE)
(config/public_suffix_list.dat, MPL-2.0; its provenance is config/PUBLIC_SUFFIX_PROVENANCE.md) pinned by PSL_SHA256. Nothing here
fetches anything. A missing, unreadable or changed file is a PublicSuffixError, which every caller reads as a refusal (fail closed).

The PSL algorithm, for the question "is this whole name a suffix": an exception rule (`!www.ck`) that matches the name's tail wins
and makes that tail minus its first label the suffix; otherwise the longest matching rule does (a `*.ck` rule matches any label
before `ck`); with no rule the suffix is the last label. The name is a public suffix when the suffix is the whole name.
"""
import hashlib
import re
from functools import lru_cache
from pathlib import Path

PSL = Path(__file__).resolve().parents[1] / "config" / "public_suffix_list.dat"
PSL_SHA256 = "b5eeff68fd7ad11f9951b4b35b4dbc019642851dbc2517b5ed1a1e5eafaab7ee"      # see config/PUBLIC_SUFFIX_PROVENANCE.md
PSL_DATE = "2024-01-07"            # the packaged copy's date (gem version 0.6.20240107; newest dated comment 2024-01-06)
# One rule per line, exactly: an optional `!` or `*.`, then dot-separated labels with no `*`, space or `!` in them. A refresh
# that brings anything else is refused here, at the first load, not misread.
_LABEL = r"[^\s.*!/<>\"'\\#:@%&?=;,()\[\]{}|^`~$+]+"          # any letter, mark or digit, but none of the characters markup or URLs use
RULE_LINE = re.compile(rf"(?:!|\*\.)?{_LABEL}(?:\.{_LABEL})*")


class PublicSuffixError(ValueError):
    """The list cannot be used: callers refuse, they never fall back to 'not a suffix'."""


def _alabel(name: str) -> str:
    """Lower case and per-label IDNA (the form hostscope.normalise stores). An ASCII label needs no codec, only the codec's length
    rule (1-63 characters), which raises UnicodeError as the codec does; a test pins that the two agree."""
    out = []
    for label in name.split("."):
        if not label:
            raise UnicodeError("empty label")
        if label.isascii():
            if len(label) > 63:
                raise UnicodeError("label too long")
            out.append(label.lower())
        else:
            out.append(label.lower().encode("idna").decode("ascii"))
    return ".".join(out)


@lru_cache(maxsize=4)
def _rules(path: str, sha256: str) -> tuple[frozenset, frozenset, frozenset, frozenset]:
    """(normal rules, wildcard bases, exceptions, names with public suffixes under them), every rule in its A-label form."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise PublicSuffixError(f"the public suffix list cannot be read: {exc}") from exc
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise PublicSuffixError("the public suffix list is not the pinned copy (its sha256 differs)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PublicSuffixError(f"the public suffix list is not UTF-8: {exc}") from exc
    normal, wild, exc = set(), set(), set()
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("//"):
            continue
        if not RULE_LINE.fullmatch(line):
            raise PublicSuffixError(f"the public suffix list, line {number}: not exactly one rule")
        try:
            if line.startswith("!"):
                exc.add(_alabel(line[1:]))
            elif line.startswith("*."):
                wild.add(_alabel(line[2:]))
            else:
                normal.add(_alabel(line))
        except UnicodeError as err:
            raise PublicSuffixError(f"the public suffix list, line {number}: the DNS codec refuses it") from err
    below: set[str] = set()                                     # every name that has a public suffix strictly under it
    for rule in normal:
        labels = rule.split(".")
        below.update(".".join(labels[i:]) for i in range(1, len(labels)))
    below.update(wild)                                          # `*.b`: every `x.b` is a suffix, so b has suffixes under it
    for base in wild:
        labels = base.split(".")
        below.update(".".join(labels[i:]) for i in range(1, len(labels)))
    return frozenset(normal), frozenset(wild), frozenset(exc), frozenset(below)


def is_public_suffix(name: str, path: Path | None = None, sha256: str | None = None) -> bool:
    """True when `name` (any case, A-label or Unicode, a trailing dot allowed) is wholly a public suffix. PublicSuffixError when the
    list cannot be trusted. A string the DNS codec refuses answers True: a gate never fails open on what it cannot read."""
    normal, wild, exceptions, _below = _rules(str(PSL if path is None else path), PSL_SHA256 if sha256 is None else sha256)
    try:
        labels = _alabel(name.rstrip(".")).split(".")
    except UnicodeError:
        return True                                             # not a name: refuse it here too (hostname checks refuse it first)
    n = len(labels)
    for k in range(n, 0, -1):
        if ".".join(labels[n - k:]) in exceptions:
            return n == k - 1                                   # an exception's suffix is itself minus its first label
    best = 1                                                    # the default rule `*`
    for k in range(1, n + 1):
        if ".".join(labels[n - k:]) in normal:
            best = max(best, k)
        if k >= 2 and ".".join(labels[n - k + 1:]) in wild:     # `*.b` matches any one label in front of b
            best = max(best, k)
    return n == best


def has_public_suffix_below(name: str, path: Path | None = None, sha256: str | None = None) -> bool:
    """True when some public suffix sits UNDER `name` (`amazonaws.com` has `s3.amazonaws.com`): a discovery domain there opens the
    same tenant space a suffix does. Computed once per list at load. PublicSuffixError when the list cannot be trusted."""
    below = _rules(str(PSL if path is None else path), PSL_SHA256 if sha256 is None else sha256)[3]
    try:
        return _alabel(name.rstrip(".")) in below
    except UnicodeError:
        return True


def refusal(name: str) -> str | None:
    """Why a discovery domain may not be `name`, or None: wholly a public suffix, or public suffixes sit under it."""
    if is_public_suffix(name):
        return "it is a public suffix, not a domain a site owns"
    if has_public_suffix_below(name):
        return "public suffixes sit under it: name the client's own domain"
    return None
