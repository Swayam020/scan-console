"""Localhost safety (spec §7 "M2 decisions"), and the read-only LAN mode.

The console has no users and no login on the loopback instance: it is for the machine that
runs it, and that has to be enforced, not assumed.

* `LocalOnly` checks the Host header, so a page that rebound some other name onto 127.0.0.1
  cannot reach us, and it checks the Origin of every request that can change state, so a page in
  the same browser cannot start a scan by posting at us. In `--lan` mode the accepted Host/Origin
  is the address given on the command line, never hard-coded, and not loopback.
* `check_token` is the last layer on the loopback instance: a page on our own origin would pass
  both header checks, so every form also carries the token this process generated at startup.
* `BasicPassword` and `ReadOnlyLan` apply only to the second instance started with `--lan ADDR`:
  every request needs the shared password from ~/.config/scan-console/lan-password, and every
  write is refused before a handler runs.
* Since 24 Nov (UI-MOVE-2 a, UI-MOVE-3) the LAN instance is the client view: `ReadOnlyLan` lets
  through only GET and HEAD on the paths in `LAN_ROUTE_PATTERNS`, sends `/` to `/ui`, refuses
  websockets, and answers everything else with its own plain 404.
"""
import base64
import ipaddress
import posixpath
import re
import secrets
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import HTTPException
from starlette import status
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse, Response
from starlette.websockets import WebSocketClose

from scanengine.run import RUN_ID_MAX

if TYPE_CHECKING:
    from app.console import Console

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
BAD_HOST = "bad host"
CROSS_ORIGIN = "cross-origin request refused"
TOKEN_ERROR = "missing or wrong form token"
READ_ONLY = "this console is read-only"
AUTH_REQUIRED = "password required"
AUTH_REALM = 'Basic realm="scan-console"'
NOT_FOUND = "not found"
LAN_METHODS = ("GET", "HEAD")
# The client view's whole surface on the LAN instance (UI-MOVE-2 a, UI-MOVE-3, N8, B2): anchored,
# matched with `re.fullmatch` on `scope["path"]` (the decoded path the router matches), never
# `raw_path`, never a prefix test, never after stripping a trailing slash. Routes are added only
# inside this list.
LAN_ROUTE_PATTERNS: tuple[str, ...] = (
    r"^/ui$",
    r"^/api/sites$",
    r"^/api/runs/[^/]+/[^/]+/feed$",
    r"^/runs/[^/]+/[^/]+/report$",
    r"^/runs/[^/]+/[^/]+/report\.pdf$",
    r"^/brand/logo$",
    r"^/favicon\.ico$",
    r"^/static/(?!ui/analyst/).+$",
)
LAN_ROUTES = tuple(re.compile(p) for p in LAN_ROUTE_PATTERNS)
# Every segment of a LAN path is made of these characters only. Site names (NAME_RE), run ids
# (RUN_ID_RE) and every file under app/static fit; a backslash, NUL, newline, `;`, space or
# non-ASCII letter never reaches a pattern, the router or StaticFiles.
LAN_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
# ... and is at most this long: a site name is at most 41 characters (NAME_RE) and the longest file
# under app/static far shorter; a run id is at most RUN_ID_MAX (`run_id_ok`), so a 256-character one
# never reaches the filesystem as ENAMETOOLONG (a 500) on the feed and the report routes. One cap,
# defined once in the engine (NEXT 74), so the LAN path check and the run-name check cannot drift.
LAN_SEGMENT_MAX = RUN_ID_MAX


def lan_allowed(path: str) -> bool:
    """Whether the LAN instance may pass this path on to the app: a whole-path match, as given.

    A path that is not already in normal form is refused before any pattern is tried: an empty,
    `.` or `..` segment, or anything `posixpath.normpath` would rewrite. `scope["path"]` is
    decoded (`%2E` is already `.`), and StaticFiles normalises what it serves, so
    `/static/ui/./analyst/x` would pass the `/static/` lookahead and still serve
    `ui/analyst/x`. Only a path the router and StaticFiles will read exactly as matched gets
    through. Each segment must also be made of `LAN_SEGMENT` characters only, and none may start
    with `.`: a dotfile added under app/static later (`/static/.hidden`) is never LAN-reachable.
    No segment may be longer than `LAN_SEGMENT_MAX`."""
    head, *segments = path.split("/")
    if head or not segments or posixpath.normpath(path) != path:
        return False
    if any(len(seg) > LAN_SEGMENT_MAX or seg.startswith(".") or not LAN_SEGMENT.fullmatch(seg)
           for seg in segments):
        return False
    return any(route.fullmatch(path) for route in LAN_ROUTES)


def lan_password_path() -> Path:
    """~/.config/scan-console/lan-password — never a path in the repo, never a CLI argument."""
    return Path.home() / ".config" / "scan-console" / "lan-password"


def validate_lan_addr(value: str) -> str:
    """A concrete unicast IPv4 to bind the read-only instance to. Loopback, 0.0.0.0, multicast
    and broadcast are refused: the address has to be the laptop's LAN IP, given on the command
    line, so we never accidentally listen on every interface."""
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"--lan needs an IPv4 address, not {value!r}") from exc
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or int(addr) == 0xFFFFFFFF:
        raise ValueError(f"--lan cannot bind to {addr}")
    return str(addr)


def load_lan_password(path: Path | None = None) -> str | None:
    """The shared LAN password, or None if it cannot be used: missing, empty, a symlink, or
    readable by group or other (the file must be chmod 600). A trailing newline is stripped so
    a file created with `echo` still works; the password itself may contain spaces."""
    path = Path(path) if path is not None else lan_password_path()
    try:
        if path.is_symlink() or not path.is_file():
            return None
        mode = path.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            return None
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if text.endswith("\r"):
        text = text[:-1]
    return text or None


def _hosts_and_origins(port: int, lan_addr: str | None) -> tuple[frozenset[str], frozenset[str]]:
    if lan_addr:
        return frozenset((f"{lan_addr}:{port}",)), frozenset((f"http://{lan_addr}:{port}",))
    return (frozenset((f"127.0.0.1:{port}", f"localhost:{port}")),
            frozenset((f"http://127.0.0.1:{port}", f"http://localhost:{port}")))


class LocalOnly:
    """ASGI middleware: pass only requests whose Host is this instance's own address."""

    def __init__(self, app, port: int, lan_addr: str | None = None):
        self.app = app
        self.hosts, self.origins = _hosts_and_origins(port, lan_addr)

    async def __call__(self, scope: dict, receive, send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            if headers.get("host", "") not in self.hosts:
                await _refuse(scope, receive, send, 400, BAD_HOST)
                return
            origin = headers.get("origin")       # a same-origin or non-browser POST sends none
            if origin is not None and scope["method"] in WRITE_METHODS \
                    and origin not in self.origins:
                await _refuse(scope, receive, send, 403, CROSS_ORIGIN)
                return
        await self.app(scope, receive, send)


class BasicPassword:
    """HTTP Basic, shared password. Missing, unreadable or wrong → 401. The username is ignored."""

    def __init__(self, app, password: str | None):
        self.app = app
        self.password = password

    async def __call__(self, scope: dict, receive, send) -> None:
        if scope["type"] == "http" and not _basic_ok(Headers(scope=scope), self.password):
            await _refuse(scope, receive, send, 401, AUTH_REQUIRED,
                          headers={"WWW-Authenticate": AUTH_REALM})
            return
        await self.app(scope, receive, send)


class ReadOnlyLan:
    """The LAN instance as the client view: refuse every write, every websocket and every path
    outside `LAN_ROUTE_PATTERNS`, before any handler runs. Off (loopback) it passes everything.

    The checks run in this order, and the order is the contract: the scope type (only `http` and
    `lifespan` pass; a websocket is closed with 1008, anything else dropped), then the method (not
    GET or HEAD → 403, even on a path that does not exist), then `/` (a bare 303 to `/ui`), then the
    allow-list (→ the plain 404). A request with a non-empty `root_path` also gets the plain 404:
    the router strips the root path before it matches, so the path the list checked would not be
    the path that is served."""

    def __init__(self, app, enabled: bool = False):
        self.app = app
        self.enabled = enabled

    async def __call__(self, scope: dict, receive, send) -> None:
        if not self.enabled or scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await WebSocketClose(code=status.WS_1008_POLICY_VIOLATION)(scope, receive, send)
            return
        if scope["method"] not in LAN_METHODS:
            await _refuse(scope, receive, send, 403, READ_ONLY)
            return
        path = scope["path"]
        if path == "/":
            await Response(status_code=303, headers={"Location": "/ui"})(scope, receive, send)
            return
        if scope.get("root_path") or not lan_allowed(path):
            await _refuse(scope, receive, send, 404, NOT_FOUND)
            return
        await self.app(scope, receive, send)


def _basic_ok(headers: Headers, password: str | None) -> bool:
    if not password:
        return False
    header = headers.get("authorization") or ""
    scheme, _, rest = header.partition(" ")
    if scheme.lower() != "basic" or not rest:
        return False
    try:
        decoded = base64.b64decode(rest.encode("ascii"), validate=True).decode("utf-8")
    except (ValueError, UnicodeError):
        return False
    _user, sep, given = decoded.partition(":")
    if not sep:
        return False
    left, right = given.encode("utf-8", "replace"), password.encode("utf-8", "replace")
    if len(left) != len(right):
        # compare_digest still runs, against a dummy of the same length, so a short guess
        # does not fail faster than a long one; the result is discarded.
        secrets.compare_digest(right, right)
        return False
    return secrets.compare_digest(left, right)


async def _refuse(scope: dict, receive, send, status_code: int, message: str,
                  headers: dict | None = None) -> None:
    """One line of plain text, no template: a refused request should cost nothing."""
    await PlainTextResponse(message, status_code=status_code, headers=headers)(scope, receive, send)


def check_token(console: "Console", form_token: str | None) -> None:
    """403 unless the form carried this process's token; compared without leaking its bytes."""
    given = (form_token or "").encode("utf-8", "replace")
    wanted = console.token.encode("utf-8", "replace")
    if not given or not secrets.compare_digest(given, wanted):
        raise HTTPException(status_code=403, detail=TOKEN_ERROR)
