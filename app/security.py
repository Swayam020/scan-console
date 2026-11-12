"""Localhost safety (spec §7 "M2 decisions").

The console has no users and no login: it is for the machine that runs it, and that has to be
enforced, not assumed.

* `LocalOnly` checks the Host header, so a page that rebound some other name onto 127.0.0.1
  cannot reach us, and it checks the Origin of every request that can change state, so a page in
  the same browser cannot start a scan by posting at us.
* `check_token` is the last layer: a page on our own origin would pass both header checks, so
  every form also carries the token this process generated at startup.
"""
import secrets
from typing import TYPE_CHECKING

from fastapi import HTTPException
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse

if TYPE_CHECKING:
    from app.console import Console

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
BAD_HOST = "bad host"
CROSS_ORIGIN = "cross-origin request refused"
TOKEN_ERROR = "missing or wrong form token"


class LocalOnly:
    """ASGI middleware: pass only requests that came from this machine's own browser."""

    def __init__(self, app, port: int):
        self.app = app
        self.hosts = frozenset((f"127.0.0.1:{port}", f"localhost:{port}"))
        self.origins = frozenset((f"http://127.0.0.1:{port}", f"http://localhost:{port}"))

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


async def _refuse(scope: dict, receive, send, status_code: int, message: str) -> None:
    """One line of plain text, no template: a refused request should cost nothing."""
    await PlainTextResponse(message, status_code=status_code)(scope, receive, send)


def check_token(console: "Console", form_token: str | None) -> None:
    """403 unless the form carried this process's token; compared without leaking its bytes."""
    given = (form_token or "").encode("utf-8", "replace")
    wanted = console.token.encode("utf-8", "replace")
    if not given or not secrets.compare_digest(given, wanted):
        raise HTTPException(status_code=403, detail=TOKEN_ERROR)
