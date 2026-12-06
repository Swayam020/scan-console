"""Secret files: the kind check every one of them gets, and the one checked byte reader.

Extracted from feat/m6b-win's creds.py (spec §3 l.35-37, m7) so there is one copy of the file-kind
rules on main: a real file, ours, readable by nobody but us, and small. `check_secret_file` only
ever stats; `read_secret_file` is the reader for the secret formats this module opens itself, and it
applies the same rules to the very descriptor it read, so a file swapped after a stat is still
judged on the fd the bytes came from. No message here quotes a value or a byte: a refusal names
`where` and the path, never the content. This module imports nothing from site.py, which is one of
the modules that calls it.

site.yml `cred:` (M6b-win) adds the pieces above the file-kind rules. `parse_cred` checks the
block's SHAPE (its keys, a username, an optional domain, a path string) and nothing about the
filesystem, so the block is read — and may be refused — before anything is opened. Where that path
may live is `load_site`'s rule, because only the loader knows the roots a secret may not sit in;
what KIND of file it is is `check_secret_file`, which only ever stats. `read_one_line` is the one
function for a one-line secret (a Windows login password), layered on `read_secret_file` so the
checked fd is the one copy.
"""
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

SECRET_MAX_BYTES = 4096             # one password or key file, with room for a line ending
CRED_KEYS = ("user", "domain", "secret_file")
# The first character is alphanumeric: a name that starts with "-" is an argument in a future
# command line, not an account (NEXT 623a nit 1).
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$")
# A key's text is quoted only when it looks like a plain lower-case setting name; anything else
# (an access key id used as a key, a pasted value) is "an unknown key" (NEXT 464a m8). Shared with
# cloudgate.py, which imports them from here so there is one copy.
KEY_NAME_RE = re.compile(r"[a-z_][a-z0-9_]{0,39}")
UNKNOWN_KEY = "an unknown key"


class CredError(ValueError):
    pass


def key_name(key) -> str:
    """A key's own text when it is a plain lower-case setting name, else a fixed phrase: a value
    pasted where a key belongs is never echoed (NEXT 464a m8)."""
    text = str(key)
    return text if KEY_NAME_RE.fullmatch(text) else UNKNOWN_KEY


@dataclass(frozen=True)
class SiteCreds:
    """The account, and WHERE its secret sits. The default repr names the path and never the bytes,
    so a Site carrying one is safe to print, to log and to keep in a run's context."""
    user: str
    domain: str | None              # None = a local account on each host, not a domain account
    secret_file: Path               # one line, mode 0600, ours: read_one_line is what reads it


def parse_cred(block, where: str) -> SiteCreds:
    """The `cred:` mapping's shape, checked like coverage:/retention: — a CredError naming `where`
    and the field. No value is echoed: a stray `password:` key is a shape mistake, and its value may
    well BE the secret. The path is kept as written; whether it may live there is the loader's rule."""
    if not isinstance(block, dict):
        raise CredError(f"{where}: cred must be a mapping of user, domain and secret_file")
    unknown = sorted({key_name(k) for k in block if k not in CRED_KEYS})
    if unknown:
        raise CredError(f"{where}: cred: unknown key(s) {', '.join(unknown)} "
                        f"(known: {', '.join(CRED_KEYS)}); the secret is never in site.yml")
    user = block.get("user")
    if user is None:
        raise CredError(f"{where}: cred.user is required")
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        raise CredError(f"{where}: cred.user must be 1-64 characters of [A-Za-z0-9._-], "
                        f"starting with a letter or a digit")
    domain = block.get("domain")
    if domain is not None and (not isinstance(domain, str) or not DOMAIN_RE.fullmatch(domain)):
        raise CredError(f"{where}: cred.domain must be 1-64 characters of [A-Za-z0-9.-], "
                        f"starting with a letter or a digit, or absent")
    secret = block.get("secret_file")
    if secret is None:
        raise CredError(f"{where}: cred.secret_file is required")
    if not isinstance(secret, str) or not secret.strip():
        raise CredError(f"{where}: cred.secret_file must be the path of a one-line secret file")
    path = Path(os.path.expanduser(secret.strip()))
    # A relative path is read against whatever the cwd is at read time, so it can leave every
    # forbidden root between the load and the read (NEXT 464a m4; NEXT 623a minor 1).
    if not path.is_absolute():
        raise CredError(f"{where}: cred.secret_file must be an absolute path")
    return SiteCreds(user=user, domain=domain, secret_file=path)


def _opened(path: Path, where: str) -> tuple[int, os.stat_result]:
    """The fd and its stat, opened only once an lstat says the path is a regular file: a symlink or a
    special file (a device, a fifo) is refused BEFORE the open, because opening some devices has side
    effects and a fifo can block. The open itself is O_NOFOLLOW, and the descriptor's own fstat must
    name the same file the lstat did, so a path swapped between the two is refused too. This runs on
    every site load and every check, so it is the one gate for every secret file (m5). The caller
    closes the fd."""
    try:
        before = os.lstat(path)
    except OSError:
        raise CredError(f"{where}: cred.secret_file {path}: missing, or unreadable") from None
    if stat.S_ISLNK(before.st_mode):
        raise CredError(f"{where}: cred.secret_file {path}: a symlink")
    if not stat.S_ISREG(before.st_mode):
        raise CredError(f"{where}: cred.secret_file {path}: not a regular file")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise CredError(f"{where}: cred.secret_file {path}: missing, or unreadable") from None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        raise CredError(f"{where}: cred.secret_file {path}: cannot be checked") from None
    if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
        os.close(fd)
        raise CredError(f"{where}: cred.secret_file {path}: changed while it was checked")
    return fd, st


def _owner_only_file(path: Path, where: str, st: os.stat_result) -> None:
    """The stat rules, applied to the fd's own stat: a regular file, ours, readable by nobody but us,
    and too small to be anything but one secret."""
    if not stat.S_ISREG(st.st_mode):
        raise CredError(f"{where}: cred.secret_file {path}: not a regular file")
    if st.st_uid != os.geteuid():
        raise CredError(f"{where}: cred.secret_file {path}: not owned by the engine's uid")
    if st.st_mode & 0o077:
        raise CredError(f"{where}: cred.secret_file {path}: must be mode 0600 or stricter")
    if st.st_size > SECRET_MAX_BYTES:
        raise CredError(f"{where}: cred.secret_file {path}: larger than "
                        f"{SECRET_MAX_BYTES} bytes")


def check_secret_file(path: Path, where: str) -> None:
    """All of it, and it is a STAT and nothing else. At load the bytes stay unread, because from
    here on only the reader for that file's format opens it, when it is about to be used."""
    fd, st = _opened(path, where)
    try:
        _owner_only_file(path, where, st)
    finally:
        os.close(fd)


def read_secret_file(path: Path, where: str) -> bytes:
    """The bytes, from the one descriptor the rules were checked on: `read_aws_credentials`'s
    reader. It never quotes what it read; at most SECRET_MAX_BYTES are returned (a bigger file was
    already refused by `_owner_only_file`)."""
    fd, st = _opened(path, where)
    try:
        _owner_only_file(path, where, st)
        return os.read(fd, SECRET_MAX_BYTES + 1)
    finally:
        os.close(fd)


def read_one_line(path: Path) -> str:
    """The one-line secret itself: exactly one trailing LF (or CRLF) stripped and nothing else
    stripped, on the descriptor `read_secret_file` checked. A refusal names the path alone — it
    never quotes a byte of what it read."""
    data = read_secret_file(path, str(path))
    for ending in (b"\r\n", b"\n"):
        if data.endswith(ending):
            data = data[:-len(ending)]
            break
    try:
        line = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CredError(f"{path}: must hold exactly one line of text") from None
    if not line or "\n" in line or "\r" in line:      # empty, a blank line, or more than one line
        raise CredError(f"{path}: must hold exactly one line")
    if "\x00" in line:                                # Popen refuses it, after the ALLOWED line
        raise CredError(f"{path}: must hold text without a NUL byte")
    return line
