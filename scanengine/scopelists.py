"""Add-only edits of a site's scope.deny and scope.fragile, from the console's scan builder (P5 G3).

These are the very files the guard reads (`Site.scope()` -> `scope.load_cidrs`): nothing is copied and
the console keeps no list of its own. An edit only APPENDS: the old bytes are a prefix of the new bytes
(a newline in between when the old file lacked a final one, so a new line never lands inside a last
comment line that load_cidrs would drop), and no line is ever removed or rewritten. A deny entry only
narrows what is scanned (deny wins) and a fragile entry only lowers how a host is probed, so an
acknowledgement stays valid (authorisation.check_ack flags only removals); an engagement does not
(its scope_sha256 binds these files), so a managed site is refused, as are the template, a deny on a
site that says it excludes nothing (`no_deny_list`, which would then fail to load), and a scope file
that is a link or not a plain file (os.replace would swap the link for a copy).

Input is allow-only: the field may hold digits, dots, slashes, commas and spaces and nothing else; each
entry is a strict dotted quad (`scope.parse_ipv4`) with an optional /0-32 prefix, never a netmask, an
IPv6 address, a '#' or a line break; host bits are refused in `host_bits_refusal`'s words; what is
written is `str(IPv4Network)` (a bare address is a /32), never the typed text. An entry the list already
covers is "already listed" and not written.

The write: the file is read once (no link followed), the would-be text is parsed exactly as load_cidrs
parses a file and must hold every old network and every new one, `onboarding._replace_text` puts it in
place (temp file, fsync, os.replace, mode kept), then the site is loaded again and its scope must hold
every new entry and still cover every old one; then one audit line. Anything that fails after the write
puts the exact old bytes back and refuses (fail closed); a restore that fails too is said in its own
words, and the site then refuses to load until the file is fixed by hand. The caller holds the console
manager's lock and slot lock (app/manager.py `while_site_idle`), so two edits never lose a line and no
scan of this site starts or runs meanwhile.

Every refusal is a fixed sentence: never a path or an exception's text (NEXT 582); the detail goes to the
log.
"""
import ipaddress
import logging
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from scanengine import auditlog, onboarding
from scanengine.scope import Net, host_bits_refusal, parse_cidrs, parse_ipv4
from scanengine.site import Site, load_site

LOG = logging.getLogger("scan-console.scopelists")

# allow-only: the form names a kind, never a file
KINDS = {"deny": "scope.deny", "fragile": "scope.fragile"}
MAX_ENTRIES = 64                  # entries per POST; a longer list is a hand edit
MAX_FIELD = 64 * 20               # characters: 64 entries of the longest spelling, with separators
FIELD_CHARS = re.compile(r"[0-9./, ]*")
SEPARATORS = re.compile(r"[, ]+")
PREFIX = re.compile(r"[0-9]|[12][0-9]|3[0-2]")
COMMENT = "   # added in the console "
AUDIT_EVENT = "scope_list_added"
READ_MAX = 4 * 1024 * 1024        # a scope file bigger than this is not one to append to from a form

MANAGED = ("this site has an approval (engagement): edit its scope files by hand, then write a "
           "new engagement")
TEMPLATE = "this is the template site: make a site of your own with scan site new and add entries there"
NO_DENY = "this site says it excludes nothing; remove no_deny_list from site.yml by hand first"
ENGAGEMENTS_UNREADABLE = ("this site's engagements folder cannot be read, so whether it is managed is "
                          "not known: nothing was changed")
NOTHING = "give at least one IPv4 address or network"
TOO_MANY = f"at most {MAX_ENTRIES} entries at a time: add the rest in another go or by hand"
BAD_CHARS = ("an entry is not an IPv4 address or network: write addresses (198.51.100.7) or networks "
             "(198.51.100.0/24), separated by commas or spaces")
NOT_WRITTEN = "the list could not be written; nothing was changed; the console's log has the detail"
NOT_RESTORED = ("the list could not be written and the old file could not be put back: this site will not "
                "load until its {fname} is fixed by hand; the console's log has the detail")


def not_plain(fname: str) -> str:
    return f"this site's {fname} is a link or not a plain file: edit it by hand"


def unreadable(fname: str) -> str:
    return f"this site's {fname} cannot be read as a scope list: fix it by hand; nothing was changed"


def bad_entry(entry: str) -> str:
    # `entry` holds only digits, dots and slashes here (FIELD_CHARS), so it is safe to repeat
    return (f"{entry} is not an IPv4 address or network: write an address (198.51.100.7) or a network "
            "(198.51.100.0/24)")


class ScopeListRefused(ValueError):
    """A refusal with its fixed words and the HTTP status the console answers it with."""

    def __init__(self, words: str, status: int = 400):
        super().__init__(words)
        self.words, self.status = words, status


@dataclass(frozen=True)
class Added:
    """What one append did: the networks written, in order, and the ones the list already covered."""
    kind: str
    added: tuple[str, ...]
    already: tuple[str, ...]


def parse_entries(text: object) -> list[Net]:
    """The form's entries as networks, in the order typed, a repeat dropped; any bad one refuses all."""
    if not isinstance(text, str) or not text.strip(" ,"):
        raise ScopeListRefused(NOTHING)
    if len(text) > MAX_FIELD or not FIELD_CHARS.fullmatch(text):
        raise ScopeListRefused(BAD_CHARS)
    tokens = [t for t in SEPARATORS.split(text) if t]
    if len(tokens) > MAX_ENTRIES:
        raise ScopeListRefused(TOO_MANY)
    nets: list[Net] = []
    for token in tokens:
        address, slash, prefix = token.partition("/")
        if parse_ipv4(address) is None or (slash and not PREFIX.fullmatch(prefix)):
            raise ScopeListRefused(bad_entry(token))
        refusal = host_bits_refusal(token, "entry")
        if refusal:
            raise ScopeListRefused(refusal)
        net = ipaddress.IPv4Network(token, strict=True)
        if net not in nets:
            nets.append(net)
    return nets


def _managed(site: Site) -> bool:
    """Any engagements/*.yml (D-26, the rule authorisation.site_refusal reads); a folder that cannot be
    listed is not known to be free, so it refuses."""
    d = site.engagements_dir()
    try:
        if not d.exists():
            return False
        return any(e.name.endswith(".yml") for e in os.scandir(d))
    except OSError as exc:
        LOG.warning("site %s: engagements folder cannot be listed: %s", site.name, exc)
        raise ScopeListRefused(ENGAGEMENTS_UNREADABLE) from None


def site_refusal(site: Site, kind: str) -> str | None:
    """Why this site's `kind` list cannot be appended to from the console, or None."""
    if onboarding.template_refusal(site.dir):
        return TEMPLATE
    if _managed(site):
        return MANAGED
    if kind == "deny" and site.no_deny_list is not None:
        return NO_DENY
    return None


def _read_plain(f: Path) -> bytes:
    """The file's bytes, read once without following a link; a link, a non-file or a read error refuses."""
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        LOG.warning("%s: cannot be opened as a plain file: %s", f, exc)
        raise ScopeListRefused(not_plain(f.name)) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ScopeListRefused(not_plain(f.name))
        chunks, size = [], 0
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
            size += len(chunk)
            if size > READ_MAX:
                raise ScopeListRefused(unreadable(f.name))
        return b"".join(chunks)
    except OSError as exc:
        LOG.warning("%s: cannot be read: %s", f, exc)
        raise ScopeListRefused(unreadable(f.name)) from None
    finally:
        os.close(fd)


def _holds(nets, new: list[Net], old: list[Net]) -> bool:
    """Every new network listed as itself, and every old one still covered: nothing was lost."""
    listed = list(nets)
    return all(n in listed for n in new) and all(any(o.subnet_of(c) for c in listed) for o in old)


def _restore(f: Path, old: bytes) -> bool:
    """The exact old bytes back in place (mode kept by _replace_text); True once they are read back."""
    try:
        if f.read_bytes() == old:
            return True
        onboarding._replace_text(f, old.decode("utf-8"))
        return f.read_bytes() == old
    except (OSError, UnicodeDecodeError) as exc:
        LOG.error("%s: the old file could not be put back: %s", f, exc)
        return False


def append_entries(site: Site, kind: str, nets: list[Net], *, now: datetime, audit: Path) -> Added:
    """Append `nets` to `site`'s `kind` list; the caller holds the manager's lock and slot lock."""
    if kind not in KINDS:
        raise ScopeListRefused("the list must be deny or fragile")
    if now.tzinfo is None:
        raise ScopeListRefused(NOT_WRITTEN, 500)
    refusal = site_refusal(site, kind)
    if refusal:
        raise ScopeListRefused(refusal)
    fname = KINDS[kind]
    f = site.dir / fname
    old = _read_plain(f)
    try:
        old_text = old.decode("utf-8")
        old_nets = parse_cidrs(old_text, fname)
    except ValueError as exc:                    # UnicodeDecodeError is a ValueError too
        LOG.warning("site %s: %s cannot be parsed: %s", site.name, fname, exc)
        raise ScopeListRefused(unreadable(fname)) from None
    new = [n for n in nets if not any(n.subnet_of(o) for o in old_nets)]
    already = tuple(str(n) for n in nets if n not in new)
    if not new:
        return Added(kind, (), already)
    stamp = now.isoformat(timespec="seconds")
    text = (old_text + ("" if not old_text or old_text.endswith("\n") else "\n")
            + "".join(f"{n}{COMMENT}{stamp}\n" for n in new))
    if not text.encode("utf-8").startswith(old) or not _holds(parse_cidrs(text, fname), new, old_nets):
        raise ScopeListRefused(NOT_WRITTEN, 500)          # cannot happen: the two checks the write keeps
    try:
        onboarding._replace_text(f, text)
        _verify(site, kind, f, text, new, old_nets)
        auditlog.append(audit, {"ts": stamp, "event": AUDIT_EVENT, "site": site.name, "file": fname,
                                "cidrs": [str(n) for n in new], "by": "console"})
    except Exception as exc:  # noqa: BLE001  # broad: any failure after the write puts the old bytes back (fail closed)
        LOG.error("site %s: appending to %s failed, putting the old file back: %s", site.name, fname, exc)
        if not _restore(f, old):
            raise ScopeListRefused(NOT_RESTORED.format(fname=fname), 500) from None
        raise ScopeListRefused(NOT_WRITTEN, 500) from None
    LOG.info("site %s: added %s to %s from the console", site.name, ", ".join(str(n) for n in new), fname)
    return Added(kind, tuple(str(n) for n in new), already)


def _verify(site: Site, kind: str, f: Path, text: str, new: list[Net], old: list[Net]) -> None:
    """The file holds what was written and the site, loaded again as a run loads it, lists every new entry
    and still covers every old one; raises otherwise."""
    if f.read_bytes() != text.encode("utf-8"):
        raise ValueError(f"{f}: changed under the write")
    scope = load_site(site.name, root=site.dir.parent).scope()
    if not _holds(scope.deny if kind == "deny" else scope.fragile, new, old):
        raise ValueError(f"{f}: the reloaded list does not hold the new entries or lost an old one")
