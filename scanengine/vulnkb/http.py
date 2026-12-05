"""Shared HTTPS client for knowledge-base fetchers.

Certificate verification is always on and is not configurable off. Tests
inject a stub opener or http_get and must not open a real socket.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import math
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

_CONTENT_LENGTH = re.compile(r"[0-9]{1,19}")   # RFC 9110: 1*DIGIT

ALLOWED_HOSTS: frozenset[str] = frozenset({
    "nvd.nist.gov",
    "services.nvd.nist.gov",
    "security-metadata.canonical.com",
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
})

# Exact URL templates used by fetchers. No caller may pass a URL that is not
# produced by these templates.
NVD_FEED_GZ = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.json.gz"
NVD_FEED_META = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.meta"
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OVAL_USN_BZ2 = "https://security-metadata.canonical.com/oval/com.ubuntu.{release}.usn.oval.xml.bz2"
OVAL_CVE_BZ2 = "https://security-metadata.canonical.com/oval/com.ubuntu.{release}.cve.oval.xml.bz2"
OVAL_LICENSE = "https://security-metadata.canonical.com/oval/LICENSE"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_LICENSE = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
EPSS_CURRENT = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

_NVD_FEED_NAME = re.compile(r"(?:modified|recent|\d{4})$")
_NVD_YEARLY_FEED_PATH = re.compile(r"/nvdcve-2\.0-\d{4}\.json\.gz$")
_RELEASE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*$")

NVD_YEARLY_DEADLINE_S = 30 * 60
DEFAULT_DEADLINE_S = 5 * 60

_monotonic = time.monotonic


def download_deadline_s(url: str) -> float:
    """Overall per-download deadline: 30 min for an NVD yearly feed, 5 min otherwise."""
    path = urlparse(url).path
    if _NVD_YEARLY_FEED_PATH.search(path):
        return NVD_YEARLY_DEADLINE_S
    return DEFAULT_DEADLINE_S


class HttpError(Exception):
    pass


class SizeLimitError(HttpError):
    pass


class UrlNotAllowedError(HttpError):
    pass


class RateLimitError(HttpError):
    pass


class DeadlineExceededError(HttpError):
    """Raised when a download exceeds its overall deadline."""


class NetworkDisabledError(HttpError):
    """Raised when a fetcher is called with allow_network=False."""


@dataclass(frozen=True)
class HttpGetResult:
    final_url: str
    status: int
    last_modified: str | None
    sha256: str
    byte_size: int
    etag: str | None = None
    unchanged: bool = False      # NEXT 446: a 304, or a 200 carrying the stored ETag; nothing was read or written


# --- NEXT 446 (KB-DELTA-3D): conditional requests -----------------------------------------------------------------------
# A validator is kept, and sent, only in its grammar: an RFC 9110 entity-tag (visible ASCII, no quote, no space inside)
# of at most ETAG_MAX characters, or an HTTP-date of at most HTTP_DATE_MAX printable ASCII characters. No CR or LF can
# reach a request header. Validators belong to the URL whose response carried them (EPSS: the dated file its stable URL
# redirects to; safety r0 SHOULD-1): the condition goes only to exactly that URL, on the template's own host, and a
# 304 or an ETag counts only from the hop that carried it, every hop on that host (pen pins, 3 Dec). A 304 whose ETag
# is not the stored one (weak comparison) is an error.
ETAG_MAX = 200
HTTP_DATE_MAX = 64
CONDITION_HEADERS = ("If-None-Match", "If-Modified-Since")
_ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e]*"')


def clean_etag(value: object) -> str | None:
    """The ETag as the server sent it when it is an entity-tag, else None (never stored, never sent)."""
    if isinstance(value, str) and len(value) <= ETAG_MAX and _ETAG.fullmatch(value):
        return value
    return None


def clean_http_date(value: object) -> str | None:
    """The Last-Modified as the server sent it when it is an HTTP-date with a zone, else None."""
    if not isinstance(value, str) or not value or len(value) > HTTP_DATE_MAX:
        return None
    if any(not 0x20 <= ord(c) <= 0x7E for c in value):
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    return value if parsed is not None and parsed.tzinfo is not None else None


@dataclass(frozen=True)
class Validators:
    etag: str | None
    last_modified: str | None
    at_url: str | None = None    # the URL that sent them, when not the template URL itself (EPSS's dated file)

    def headers(self) -> list[tuple[str, str]]:
        """The condition headers, from clean values only."""
        out = []
        if clean_etag(self.etag):
            out.append(("If-None-Match", self.etag))
        if clean_http_date(self.last_modified):
            out.append(("If-Modified-Since", self.last_modified))
        return out


def nvd_api_key_path() -> Path:
    return Path.home() / ".config" / "scan-console" / "nvd-api-key"


def load_nvd_api_key(path: Path | None = None) -> str | None:
    """Return the key or None. Never raise if the file is absent. Reject keys
    that contain whitespace/newlines other than a single trailing newline."""
    key_path = nvd_api_key_path() if path is None else Path(path)
    try:
        text = key_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("nvd api key must be a single line without whitespace")
    return text


def url_is_allowed(url: str, *, redirect: bool = False) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        return False
    if redirect:
        # Redirects: host allowlist only (EPSS current URL 302s to a dated
        # filename on the same host).
        return True
    path = parsed.path
    if host == "nvd.nist.gov":
        prefix = "/feeds/json/cve/2.0/nvdcve-2.0-"
        if path.startswith(prefix) and (
            path.endswith(".json.gz") or path.endswith(".meta")
        ):
            name = path[len(prefix):]
            name = name[: -len(".json.gz")] if name.endswith(".json.gz") else name[: -len(".meta")]
            return bool(_NVD_FEED_NAME.fullmatch(name)) and not parsed.query
        return False
    if host == "services.nvd.nist.gov":
        return path == "/rest/json/cves/2.0"
    if host == "security-metadata.canonical.com":
        if path == "/oval/LICENSE" and not parsed.query:
            return True
        m = re.fullmatch(
            r"/oval/com\.ubuntu\.([a-z0-9]+(?:[.-][a-z0-9]+)*)\.(usn|cve)\.oval\.xml\.bz2",
            path,
        )
        return bool(m) and not parsed.query
    if host == "www.cisa.gov":
        return path in {
            "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "/sites/default/files/licenses/kev/license.txt",
        } and not parsed.query
    if host == "epss.empiricalsecurity.com":
        return path == "/epss_scores-current.csv.gz" and not parsed.query
    return False


def _drop_header(req: urllib.request.Request, name: str) -> None:
    """Remove a header case-insensitively from a urllib Request."""
    name_l = name.lower()
    for store in (req.headers, getattr(req, "unredirected_hdrs", {})):
        for key in list(store):
            if key.lower() == name_l:
                del store[key]
    if hasattr(req, "remove_header"):
        try:
            req.remove_header(name)
        except KeyError:
            pass


class AllowedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def https_request(self, req):
        # NEXT 451: OpenerDirector.open sets req.timeout, then runs this pre-processor, then opens the hop. Re-set the
        # timeout here so a 302 body read between redirect_request and the next open is counted too: the hop opens with
        # the time left at the moment it opens, and none at all once the deadline has passed.
        state = getattr(req, "vulnkb_state", None)
        if state is not None and state["deadline_at"] is not None:
            req.timeout = _hop_timeout(state["timeout"], state["deadline_at"], req.full_url)
        return req

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not url_is_allowed(newurl, redirect=True):
            fp.close()              # urllib reads and closes fp only on the way to the next hop
            raise UrlNotAllowedError(f"redirect not allowed: {newurl}")
        state = getattr(req, "vulnkb_state", None)
        if state is not None and state["deadline_at"] is not None:
            # NEXT 451: urllib opens the next hop with req.timeout (http_error_302: parent.open(new, timeout=req.timeout));
            # the hop gets at most what is left of the deadline, and none at all once it has passed
            try:
                req.timeout = _hop_timeout(state["timeout"], state["deadline_at"], newurl)
            except Exception:  # broad: close the response on any failure, then re-raise
                fp.close()          # urllib reads and closes fp only on the way to the next hop
                raise
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_host = (urlparse(req.full_url).hostname or "").lower()
        new_host = (urlparse(newurl).hostname or "").lower()
        if old_host != new_host:
            # urllib forwards custom headers on redirect; never send the
            # NVD apiKey to a different host.
            _drop_header(new_req, "apiKey")
        for name in CONDITION_HEADERS:   # NEXT 446: never forwarded; re-added only for the URL the validators came from
            _drop_header(new_req, name)
        if state is not None:
            state["trail"].append(new_host)
            state["sent_to"] = None
            # r2 N3: only while every hop so far stayed on the template's host (never on a hop back to it)
            if state["headers"] and newurl == state["target"] and len(set(state["trail"])) == 1:
                for name, value in state["headers"]:
                    new_req.add_header(name, value)
                state["sent_to"] = newurl
            new_req.vulnkb_state = state
        return new_req


def _ssl_context() -> ssl.SSLContext:
    # Verification is always on; this function must not take a disable flag.
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _build_opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    https = urllib.request.HTTPSHandler(context=context)
    return urllib.request.build_opener(https, AllowedRedirectHandler())


def https_get(
    url: str,
    *,
    dest: Path,
    max_bytes: int,
    timeout: float = 60.0,
    api_key: str | None = None,
    min_interval_s: float = 0.0,
    deadline_s: float | None = None,
    condition: Validators | None = None,
) -> HttpGetResult:
    """GET url over HTTPS with certificate verification enabled.
    Write the body to dest as it arrives. Abort and delete dest if more than
    max_bytes are received (honour Content-Length if present and too large,
    and also count bytes actually read). Follow redirects only when the
    redirected host is in ALLOWED_HOSTS. An overall per-download deadline
    (default 30 min for an NVD yearly feed, 5 min otherwise) is checked in
    the read loop, which reads with read1 (at most one recv per call), so a
    slow-drip server cannot hold the download open indefinitely. NEXT 532:
    the same deadline also covers the response head, since the request opens
    with it and every read narrows the socket to the time left. No shell.
    Returns headers plus sha256 of the written file and the final URL.
    NEXT 446: with a `condition` (the stored validators of this template URL), If-None-Match / If-Modified-Since go
    with the request; a 304, or a 200 carrying the stored ETag, returns `unchanged` with nothing read or written. A 304
    is an HttpError when no condition reached that host."""
    if not url_is_allowed(url):
        raise UrlNotAllowedError(f"url not allowed: {url}")
    if min_interval_s > 0:
        time.sleep(min_interval_s)
    if deadline_s is None:
        deadline_s = download_deadline_s(url)
    deadline_at = _monotonic() + deadline_s
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        # NEXT 532: the same deadline the read loop holds covers the response head too (https_get used to pass none).
        response, state = _open(url, timeout=timeout, api_key=api_key, condition=condition, deadline_at=deadline_at)
    except _NotModified as nm:
        dest.unlink(missing_ok=True)
        return nm.result
    except Exception:  # broad: remove the partial download on any failure, then re-raise
        dest.unlink(missing_ok=True)
        raise
    try:
        with response:
            status = getattr(response, "status", None) or response.getcode()
            if status == 429:
                raise RateLimitError(f"http 429 for {url}")
            if status != 200:
                raise HttpError(f"http {status} for {url}")
            same = _same_etag(response, state, condition)
            if same is not None:
                return same          # the stored ETag: closed before any body byte is read
            length = response.headers.get("Content-Length")
            if length is not None and not _CONTENT_LENGTH.fullmatch(length):
                # malformed ("1e6", "1 2", "") or negative: never a bare ValueError, never
                # a skipped pre-check (fix wave 3 item 10)
                raise HttpError(f"malformed content-length {length!r} for {url}")
            if length is not None and int(length) > max_bytes:
                raise SizeLimitError(f"content-length {length} exceeds {max_bytes}")
            hasher = hashlib.sha256()
            written = 0
            with dest.open("wb") as out:
                while True:
                    if _monotonic() > deadline_at:
                        raise DeadlineExceededError(
                            f"download exceeded {deadline_s}s deadline for {url}"
                        )
                    # read1, not read: http.client's read(n) blocks until it has n bytes or
                    # EOF, so a server dripping 1 byte per <timeout would keep one call (and
                    # the deadline check) waiting for weeks. read1 returns after at most one
                    # recv with whatever is buffered, chunked bodies included.
                    chunk = response.read1(64 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise SizeLimitError(f"body exceeded {max_bytes} bytes")
                    hasher.update(chunk)
                    out.write(chunk)
                    if _monotonic() > deadline_at:
                        raise DeadlineExceededError(
                            f"download exceeded {deadline_s}s deadline for {url}"
                        )
            last_modified = response.headers.get("Last-Modified")
            final_url = response.geturl()
            return HttpGetResult(
                final_url=final_url,
                status=int(status),
                last_modified=last_modified,
                sha256=hasher.hexdigest(),
                byte_size=written,
                etag=response.headers.get("ETag"),
            )
    except Exception:  # broad: remove the partial download on any failure, then re-raise
        dest.unlink(missing_ok=True)
        raise


class _NotModified(Exception):
    def __init__(self, result: HttpGetResult):
        super().__init__("not modified")
        self.result = result


def _open(url: str, *, timeout: float, api_key: str | None = None, condition: Validators | None = None,
          deadline_at: float | None = None):
    """Open url (already allow-listed) with today's TLS context and redirect rule: (response, host trail, whether a
    condition was sent). An honoured 304 raises _NotModified; any other HTTP error is an HttpError (429: RateLimitError).
    NEXT 451: with a deadline_at (the `--check` total deadline, _monotonic time) every hop, the first and each redirect,
    opens with min(timeout, time left), computed when the hop opens; with none left no hop starts
    (DeadlineExceededError), and a hop whose socket times out once the deadline has passed is a DeadlineExceededError
    too. NEXT 532: the same deadline is the one watchdog over the open request (status line, headers, body): every
    read of the response narrows its socket to the time left (see _request_watchdog)."""
    hop_timeout = _hop_timeout(timeout, deadline_at, url)
    context = _ssl_context()
    request = urllib.request.Request(url, method="GET")
    request.add_header("User-Agent", "scan-console-vulnkb")
    if api_key:
        # NVD documents the apiKey HTTP header for the 2.0 API.
        request.add_header("apiKey", api_key)
    headers = condition.headers() if condition is not None else []
    state = {"trail": [(urlparse(url).hostname or "").lower()], "headers": headers,
             "target": (condition.at_url or url) if condition is not None else None, "sent_to": None,
             "timeout": timeout, "deadline_at": deadline_at}
    if headers and state["target"] == url:
        for name, value in headers:
            request.add_header(name, value)
        state["sent_to"] = url
    request.vulnkb_state = state
    opener = _build_opener(context)
    try:
        # NEXT 532: the deadline covers the status line and headers too (and every redirect hop): the response's
        # socket is narrowed to the time left before each read, and a read at the wall is the deadline error.
        with _request_watchdog(url, deadline_at):
            response = opener.open(request, timeout=hop_timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            if _carried(state, exc.geturl()) and _etag_agrees(exc.headers.get("ETag") if exc.headers else None,
                                                              condition):
                raise _NotModified(HttpGetResult(final_url=exc.geturl() or url, status=304, last_modified=None,
                                                 sha256="", byte_size=0, etag=None, unchanged=True)) from None
            raise HttpError(f"http 304 for {url} not answering the condition sent (none, another URL, another ETag)"
                            ) from exc
        if exc.code == 429:
            raise RateLimitError(f"http 429 for {url}") from exc
        raise HttpError(f"http {exc.code} for {url}") from exc
    except DeadlineExceededError:
        raise
    except OSError as exc:      # URLError, TimeoutError, ssl and socket errors
        # Only a timeout is the deadline cutting the hop off. A TLS refusal or a refused connection that lands after
        # the deadline keeps its own name (socket.timeout is TimeoutError; ssl handshake/read timeouts raise it too).
        timed_out = isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)
        if timed_out and deadline_at is not None and _time_left(deadline_at) <= 0:
            raise DeadlineExceededError(f"deadline reached during the request for {url}") from exc
        raise
    return response, state


def _carried(state: dict, answered_url: str | None) -> bool:
    """The hop that answered is the one that carried the condition, and every hop stayed on one host."""
    return (state["sent_to"] is not None and answered_url == state["sent_to"]
            and len(set(state["trail"])) == 1)


def _weak(tag: str) -> str:
    return tag.removeprefix("W/")


def _etag_agrees(got: str | None, condition: Validators | None) -> bool:
    """A 304's ETag, when it has one, is the stored one (RFC 9110 weak comparison); none stored: not compared."""
    stored = clean_etag(condition.etag) if condition is not None else None
    return got is None or stored is None or _weak(got) == _weak(stored)


def _same_etag(response, state, condition) -> HttpGetResult | None:
    """A 200 that carries the stored ETag (the server ignored the condition): unchanged, from the hop that carried it."""
    stored = clean_etag(condition.etag) if condition is not None else None
    got = response.headers.get("ETag")
    if stored and _carried(state, response.geturl()) and got == stored:
        return HttpGetResult(final_url=response.geturl(), status=200, last_modified=response.headers.get("Last-Modified"),
                             sha256="", byte_size=0, etag=got, unchanged=True)
    return None


def validator_url(result: HttpGetResult, template_url: str) -> str | None:
    """FeedMeta.validator_url: the URL whose response carried the validators, when not the template URL (a redirect)."""
    has = clean_etag(result.etag) or clean_http_date(result.last_modified)
    return result.final_url if has and result.final_url != template_url else None


def condition_kwargs(condition: Validators | None) -> dict:
    """The keyword a fetcher passes to http_get: none at all without a condition (a plain GET, as before 446)."""
    return {} if condition is None else {"condition": condition}


def unchanged_meta(store, feed: str, condition: Validators | None):
    """The stored meta row of a feed the server said is unchanged. Pen pin (3 Dec): only when a condition was sent
    (the store held a meta row and a validator for this template URL); else an HttpError, never "unchanged"."""
    meta = store.get_meta(feed) if condition is not None else None
    if meta is None:
        raise HttpError(f"{feed}: the server answered 'unchanged' to a request that sent no condition")
    return meta


def _time_left(deadline_at: object) -> float:
    """Seconds left before deadline_at (_monotonic time); 0 for anything that is not a finite int or float (fail
    closed: a deadline that cannot be read has passed)."""
    if isinstance(deadline_at, bool) or not isinstance(deadline_at, (int, float)) or not math.isfinite(deadline_at):
        return 0.0
    left = deadline_at - _monotonic()
    return left if left > 0 else 0.0


def _before_deadline(deadline_at: float | None, url: str) -> None:
    if deadline_at is not None and _time_left(deadline_at) <= 0:
        raise DeadlineExceededError(f"no time left for {url}")


def _hop_timeout(timeout: float, deadline_at: float | None, url: str) -> float:
    """NEXT 451: the timeout one hop opens with: `timeout`, or with a deadline min(timeout, time left); none left
    raises DeadlineExceededError and the hop is not started."""
    if deadline_at is None:
        return timeout
    left = _time_left(deadline_at)
    if left <= 0:
        raise DeadlineExceededError(f"no time left for {url}")
    return min(timeout, left)


# --- NEXT 532: one wall-clock watchdog over a request ---------------------------------------------------------------
# A socket timeout bounds one recv, not a response: a server that sends one byte just inside it can hold the status
# line and headers (and a body) open for ever. While a request runs, its response's file object is wrapped so every
# read first narrows the socket timeout to what is left of the request's own deadline (the same _monotonic clock),
# and a read that reaches that wall is the existing DeadlineExceededError. Outside a watched request the response
# class is the stdlib one and nothing is wrapped.
_WATCH_DEADLINE: ContextVar[float | None] = ContextVar("vulnkb_watch_deadline", default=None)
_WATCH_URL: ContextVar[str | None] = ContextVar("vulnkb_watch_url", default=None)


def _narrow_to_deadline(sock, deadline_at: float, url: str) -> bool:
    """Before one read: narrow the socket to the time left, never widen it. True when the read may run as far as the
    deadline (its timeout is the time left); False when its own shorter timeout still stands. No time left is the
    existing deadline error."""
    left = _time_left(deadline_at)
    if left <= 0:
        raise DeadlineExceededError(f"no time left for {url}")
    try:
        current = sock.gettimeout()
        if current is not None and current < left:
            return False
        # current is None (blocking), wider than the time left, or the narrowing this watchdog set on an earlier
        # read: bind it to the time left. A timeout on a read bound this way is the deadline, not a socket timeout.
        sock.settimeout(left)
    except (AttributeError, OSError):
        return False                  # a socket that cannot be narrowed is left as it was
    return True


class _WatchRaw(io.RawIOBase):
    """The raw socket stream with the request deadline enforced before every read (NEXT 532).

    It sits under http.client's BufferedReader, so one narrowing covers one recv. That is the unit a drip feeds on.
    """

    def __init__(self, raw, sock, deadline_at: float, url: str):
        self._raw = raw
        self._sock = sock
        self._deadline_at = deadline_at
        self._url = url

    def _before_read(self) -> bool:
        return _narrow_to_deadline(self._sock, self._deadline_at, self._url)

    def _read(self, method: str, *args):
        return self._read_fn(getattr(self._raw, method), *args)

    def readable(self):
        return True

    def readinto(self, b):
        return self._read("readinto", b)

    def readinto1(self, b):
        # SocketIO has no readinto1 (a BufferedReader only needs readinto); fall back to it when a raw stream lacks it.
        read = getattr(self._raw, "readinto1", None) or self._raw.readinto
        return self._read_fn(read, b)

    def _read_fn(self, fn, *args):
        at_deadline = self._before_read()
        try:
            return fn(*args)
        except TimeoutError as exc:
            # A read that was given only the time left ran into the deadline: the existing deadline error, not a
            # bare socket timeout. Any other timeout keeps its own name.
            if at_deadline or _time_left(self._deadline_at) <= 0:
                raise DeadlineExceededError(f"no time left for {self._url}") from exc
            raise

    def readall(self):
        # RawIOBase.readall and RawIOBase.read(n) loop over recvs inside the C implementation, under one narrowing.
        # An unbounded body read (urllib reads a redirect body this way) could then drip past the deadline, so each
        # recv is its own narrowed call.
        chunks = []
        while True:
            data = self.read(64 * 1024)
            if not data:
                return b"".join(chunks)
            chunks.append(data)

    def read(self, size=-1):
        if size is None or size < 0:
            return self.readall()
        buf = bytearray(size)
        n = self.readinto(buf)
        return bytes(buf[:n])

    def close(self):
        try:
            return self._raw.close()
        finally:
            super().close()

    def __getattr__(self, name):
        return getattr(self._raw, name)


class _WatchSock:
    """What the response's HTTPResponse sees as its socket: the watchdog goes under its file object's buffer."""

    def __init__(self, sock, deadline_at: float, url: str):
        self._sock = sock
        self._deadline_at = deadline_at
        self._url = url

    def makefile(self, mode="r", *args, **kwargs):
        fp = self._sock.makefile(mode, *args, **kwargs)
        if "r" not in mode or not callable(getattr(self._sock, "settimeout", None)):
            return fp
        if isinstance(fp, io.BufferedReader) and callable(getattr(fp.raw, "readinto", None)):
            return io.BufferedReader(_WatchRaw(fp.detach(), self._sock, self._deadline_at, self._url))
        return _WatchFP(fp, self._sock, self._deadline_at, self._url)

    def __getattr__(self, name):
        return getattr(self._sock, name)


class _WatchFP:
    """Fallback for a response file object that is not a BufferedReader (a duck-typed test double)."""

    def __init__(self, fp, sock, deadline_at: float, url: str):
        self._fp = fp
        self._sock = sock
        self._deadline_at = deadline_at
        self._url = url

    def _read(self, method: str, *args):
        at_deadline = _narrow_to_deadline(self._sock, self._deadline_at, self._url)
        try:
            return getattr(self._fp, method)(*args)
        except TimeoutError as exc:
            if at_deadline or _time_left(self._deadline_at) <= 0:
                raise DeadlineExceededError(f"no time left for {self._url}") from exc
            raise

    def read(self, *args):
        return self._read("read", *args)

    def read1(self, *args):
        return self._read("read1", *args)

    def readline(self, *args):
        return self._read("readline", *args)

    def readinto(self, *args):
        return self._read("readinto", *args)

    def readinto1(self, *args):
        return self._read("readinto1", *args)

    def close(self):
        return self._fp.close()

    def __getattr__(self, name):
        return getattr(self._fp, name)


class _DeadlineHTTPResponse(http.client.HTTPResponse):
    """http.client's response with the request's watchdog on its socket reads (NEXT 532)."""

    def __init__(self, sock, *args, **kwargs):
        deadline_at = _WATCH_DEADLINE.get()
        if deadline_at is not None and callable(getattr(sock, "settimeout", None)):
            sock = _WatchSock(sock, deadline_at, _WATCH_URL.get() or "")
        super().__init__(sock, *args, **kwargs)


# The documented http.client extension point: getresponse() builds self.response_class. Every connection, including
# a test's subclass, gets the watchdog, but it is installed only while _WATCH_DEADLINE is set.
http.client.HTTPConnection.response_class = _DeadlineHTTPResponse


@contextmanager
def _request_watchdog(url: str, deadline_at: float | None):
    """The one deadline every read of this request (status line, headers, body, redirects) is held to."""
    if deadline_at is None:
        yield
        return
    deadline_token = _WATCH_DEADLINE.set(deadline_at)
    url_token = _WATCH_URL.set(url)
    try:
        yield
    finally:
        _WATCH_URL.reset(url_token)
        _WATCH_DEADLINE.reset(deadline_token)


def https_check(url: str, *, condition: Validators | None, timeout: float,
                deadline_at: float | None) -> HttpGetResult:
    """NEXT 446 `--check`: has the file at this template URL changed since `condition`? The same request as https_get
    (allow-list, TLS, redirect rule, condition headers), closed before any body byte is read; nothing is written.
    unchanged = a 304 or the stored ETag (rules as https_get); a 304 with no condition sent is an HttpError."""
    if not url_is_allowed(url):
        raise UrlNotAllowedError(f"url not allowed: {url}")
    _before_deadline(deadline_at, url)
    try:
        response, state = _open(url, timeout=timeout, condition=condition, deadline_at=deadline_at)
    except _NotModified as nm:
        return nm.result
    with response:
        status = getattr(response, "status", None) or response.getcode()
        if status == 429:
            raise RateLimitError(f"http 429 for {url}")
        if status != 200:
            raise HttpError(f"http {status} for {url}")
        same = _same_etag(response, state, condition)
        if same is not None:
            return same
        return HttpGetResult(final_url=response.geturl(), status=200,
                             last_modified=response.headers.get("Last-Modified"), sha256="", byte_size=0,
                             etag=response.headers.get("ETag"), unchanged=False)


def https_get_bytes(url: str, *, max_bytes: int, timeout: float, deadline_at: float | None) -> bytes:
    """NEXT 446 `--check`: a small file (an NVD .meta) into memory, at most max_bytes, nothing written; no API key,
    no condition; the same allow-list, TLS context and redirect rule."""
    if not url_is_allowed(url):
        raise UrlNotAllowedError(f"url not allowed: {url}")
    _before_deadline(deadline_at, url)
    response, _state = _open(url, timeout=timeout, deadline_at=deadline_at)
    with response:
        status = getattr(response, "status", None) or response.getcode()
        if status == 429:
            raise RateLimitError(f"http 429 for {url}")
        if status != 200:
            raise HttpError(f"http {status} for {url}")
        length = response.headers.get("Content-Length")
        if length is not None and not _CONTENT_LENGTH.fullmatch(length):
            raise HttpError(f"malformed content-length {length!r} for {url}")
        if length is not None and int(length) > max_bytes:
            raise SizeLimitError(f"content-length {length} exceeds {max_bytes}")
        body = bytearray()
        while True:
            _before_deadline(deadline_at, url)
            chunk = response.read1(64 * 1024)
            if not chunk:
                return bytes(body)
            body += chunk
            if len(body) > max_bytes:
                raise SizeLimitError(f"body exceeded {max_bytes} bytes")


class NvdRateLimiter:
    def __init__(
        self,
        *,
        has_api_key: bool,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._max = 50 if has_api_key else 5
        self._window = 30.0
        self._min_interval = 6.0
        self._clock = clock
        self._sleeper = sleeper
        self._times: list[float] = []
        self._last: float | None = None

    def wait(self) -> None:
        """Block until a request is permitted. Without a key: at most 5
        requests per rolling 30 s, and at least 6 s since the last request.
        With a key: at most 50 per rolling 30 s, and at least 6 s since the
        last request."""
        while True:
            now = self._clock()
            self._times = [t for t in self._times if now - t < self._window]
            delay = 0.0
            if self._last is not None:
                delay = max(delay, self._min_interval - (now - self._last))
            if len(self._times) >= self._max:
                delay = max(delay, self._window - (now - self._times[0]))
            if delay > 0:
                self._sleeper(delay)
                continue
            self._times.append(now)
            self._last = now
            return
