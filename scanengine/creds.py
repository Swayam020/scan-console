"""Secret files: the kind check every one of them gets, and the one checked byte reader.

Extracted from feat/m6b-win's creds.py (spec §3 l.35-37, m7) so there is one copy of the file-kind
rules on main: a real file, ours, readable by nobody but us, and small. `check_secret_file` only
ever stats; `read_secret_file` is the reader for the secret formats this module opens itself, and it
applies the same rules to the very descriptor it read, so a file swapped after a stat is still
judged on the fd the bytes came from. No message here quotes a value or a byte: a refusal names
`where` and the path, never the content. This module imports nothing from site.py, which is one of
the modules that calls it.
"""
import os
import stat
from pathlib import Path

SECRET_MAX_BYTES = 4096             # one password or key file, with room for a line ending


class CredError(ValueError):
    pass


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
