"""NEXT 343 T3 (FRAGILE-TIERS-1N, spec v6 §2.1, MF8): the light reads behind `Guard.lightread`. Only scanengine/guard.py
imports this module (a static test pins it, as for hvwire): the guard vets each read against its plan, then calls `read`
once. No retry; every failure is named in `LightAnswer.error`; `read` never raises.

Common to every kind: the address must be an IPv4 literal (a canonical dotted quad in ASCII digits); anything else is
refused before a socket exists, so no name is ever resolved and no SNI is ever sent. Wall clocks as hvwire: connect 5 s,
TLS handshake 5 s, the whole read 10 s. `register(sock)` is asked before the connect and again after it (and for the TLS
socket): False means the run was stopped, and nothing more is sent.
- ssh: one TCP connection; at most 255 bytes of the identification line are read (up to its first newline); nothing is
  sent.
- tls: one handshake with the pinned context (below); the protocol, the cipher and the peer certificate as raw DER,
  unverified and unparsed (T4 adds a pure DER reader). Nothing is sent after the handshake.
- http: exactly one `GET / HTTP/1.1` with `Host: <ip>`, a fixed User-Agent and `Connection: close`; the answer is parsed by
  http.client under a 64 KiB cap on the bytes taken from the connection; no redirect is followed (a 3xx is recorded);
  status, the Server header and the <title> are recorded. `https=True` (the guard's call: only where that port's tls read
  succeeded) runs it over one handshake with the same pinned context.

The pinned context (MF8): PROTOCOL_TLS_CLIENT, no hostname check, CERT_NONE, TLSv1 to TLSv1.3, ciphers ALL:@SECLEVEL=0
(TLS 1.0 and 1024-bit keys stay readable), the one curve prime256v1 (P-256 only: no X25519, no ML-KEM share), no session
ticket and no renegotiation (as hvwire). It is built once at import; when it cannot be built (no TLSv1 in this build, no
set_ecdh_curve, any step refused) `_PIN` is None, `tls_ready()` is False, and every tls and https read is refused: fail
closed.

`answered` is False when the device gave no answer at all: the connect failed, or the connection gave nothing back (no
byte, no TLS record) before it closed or the wall clock ran out. The guard's N10 rule reads it."""
import http.client
import io
import re
import socket
import ssl
import time
import warnings
from dataclasses import dataclass

CAP = 64 * 1024                    # bytes an http read takes from its connection, headers included
BANNER_CAP = 255                   # bytes an ssh read takes
TEXT_CAP = 256                     # characters kept of a Server header or a title
CONNECT_S, HANDSHAKE_S, WALL_S = 5.0, 5.0, 10.0
SSH, TLS, HTTP = "ssh", "tls", "http"
KINDS = (SSH, TLS, HTTP)
USER_AGENT = "scan-console-lightread/1"
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
_TAG_END = frozenset(b">/ \t\n\r\f")       # what may follow "<title" for it to be the title tag
_SPACE = frozenset(b" \t\n\r\f")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class LightAnswer:
    """One light read as the wire saw it. `cert_der` is the peer certificate exactly as sent (tls, https)."""
    kind: str
    error: str | None
    answered: bool
    seconds: float = 0.0
    bytes_read: int = 0
    writes: int = 0
    banner: bytes = b""
    protocol: str | None = None
    cipher: tuple | None = None
    cert_der: bytes | None = None
    scheme: str | None = None
    status: int | None = None
    server: str | None = None
    title: str | None = None
    truncated: bool = False


def ipv4_literal(ip) -> bool:
    """A canonical dotted quad in ASCII digits: no name, no leading zero, no space, no other spelling."""
    return type(ip) is str and ip.isascii() and _IPV4.fullmatch(ip) is not None        # exact str: no lying subclass


def _port_ok(port) -> bool:
    return type(port) is int and 1 <= port <= 65535


def _build_pin(ssl_mod):
    """The pinned client context (module doc), or None when any part of the pin cannot be built or read back."""
    try:
        if getattr(ssl_mod, "HAS_TLSv1", False) is not True:
            return None
        version = getattr(ssl_mod, "OPENSSL_VERSION_INFO", None)
        if type(version) is not tuple or not version or type(version[0]) is not int or version[0] < 3:
            return None                          # before OpenSSL 3, set_ecdh_curve does not narrow a client's groups
        floor = getattr(ssl_mod.TLSVersion, "TLSv1", None)
        ceiling = getattr(ssl_mod.TLSVersion, "TLSv1_3", None)
        if floor is None or ceiling is None:
            return None
        ctx = ssl_mod.SSLContext(ssl_mod.PROTOCOL_TLS_CLIENT)
        curve = getattr(ctx, "set_ecdh_curve", None)
        if not callable(curve):
            return None
        ctx.check_hostname = False
        ctx.verify_mode = ssl_mod.CERT_NONE
        with warnings.catch_warnings():          # TLSv1 is deprecated in Python: reading old devices is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = floor
            ctx.maximum_version = ceiling
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        curve("prime256v1")
        ctx.options |= ssl_mod.OP_NO_TICKET | ssl_mod.OP_NO_RENEGOTIATION
        if (ctx.check_hostname is not False or ctx.verify_mode != ssl_mod.CERT_NONE
                or ctx.minimum_version != floor or ctx.maximum_version != ceiling):
            return None
        return ctx
    except Exception:
        return None


_PIN = _build_pin(ssl)


def tls_ready() -> bool:
    """Whether the pinned context exists: without it no tls or https read is made."""
    return _PIN is not None


def request_bytes(ip: str) -> bytes:
    """The one http request: GET / with Host: <ip>, the fixed User-Agent and Connection: close."""
    if not ipv4_literal(ip):
        raise ValueError("an http light read names an IPv4 literal only")
    return (b"GET / HTTP/1.1\r\nHost: " + ip.encode("ascii") + b"\r\nUser-Agent: " + USER_AGENT.encode("ascii")
            + b"\r\nConnection: close\r\n\r\n")


def _tcp_socket():
    """The one place a socket is made (a test counts them)."""
    return socket.socket(socket.AF_INET, socket.SOCK_STREAM)


class _Wall(TimeoutError):
    pass


class _Capped(io.RawIOBase):
    """The connection as a raw stream that ends (EOF) once `cap` bytes were taken and raises at the wall clock."""

    def __init__(self, sock, deadline: float, cap: int):
        self.sock, self.deadline, self.cap, self.total = sock, deadline, cap, 0

    def readable(self):
        return True

    def readinto(self, b):
        room = self.cap - self.total
        if room <= 0:
            return 0
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise _Wall("wall clock")
        self.sock.settimeout(left)
        n = self.sock.recv_into(memoryview(b)[:max(1, min(len(b), room))])
        self.total += n
        return n


class _AsSock:
    """What http.client.HTTPResponse reads from: only makefile()."""

    def __init__(self, raw: _Capped):
        self.raw = raw

    def makefile(self, mode, *a, **k):
        return io.BufferedReader(self.raw)


def _text(value) -> str | None:
    """A device's text as kept: control characters dropped, white space collapsed, at most TEXT_CAP characters."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return None
    value = " ".join(_CONTROL.sub(" ", value).split())[:TEXT_CAP]
    return value or None


def read(ip, port, kind, *, https=False, connect_s: float = CONNECT_S, handshake_s: float = HANDSHAKE_S,
         wall_s: float = WALL_S, cap: int = CAP, register=None, unregister=None) -> LightAnswer:
    """One light read (module doc). `register(sock)` / `unregister(sock)`: the guard's hooks, so Stop can shut it."""
    start = time.monotonic()
    deadline = start + wall_s
    socks = []
    st = {"in": 0, "writes": 0, "answered": False}
    label = kind if isinstance(kind, str) and kind in KINDS else "?"

    def done(error, **kw):
        return LightAnswer(kind=label, error=error, answered=st["answered"],
                           seconds=round(time.monotonic() - start, 3), bytes_read=st["in"], writes=st["writes"], **kw)

    def left(cap_s):
        return max(0.01, min(cap_s, deadline - time.monotonic()))

    try:
        if not ipv4_literal(ip):
            return done("not_ipv4")
        if not _port_ok(port):
            return done("bad_port")
        if label == "?" or type(https) is not bool or (https and label != HTTP):
            return done("bad_kind")
        ctx = None
        if label == TLS or https:
            ctx = _PIN
            if ctx is None:
                return done("tls_disabled")
        raw = _tcp_socket()
        socks.append(raw)
        if register and register(raw) is False:
            return done("stopped")
        try:
            raw.settimeout(left(connect_s))
            raw.connect((ip, port))
        except ConnectionRefusedError:
            return done("refused")
        except TimeoutError:
            return done("timeout")
        except OSError:
            return done("unreachable")
        if register and register(raw) is False:           # a Stop between register() and connect(): nothing sent
            return done("stopped")
        if label == SSH:
            return _ssh(raw, deadline, st, done)
        sock, scheme = raw, "http"
        if ctx is not None:
            tls = ctx.wrap_socket(raw, server_hostname=None, do_handshake_on_connect=False)
            socks.append(tls)
            if register and register(tls) is False:
                return done("stopped")
            try:
                tls.settimeout(left(handshake_s))
                tls.do_handshake()
            except TimeoutError:
                return done("timeout")
            except (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionError):
                return done("closed")                      # closed with no TLS answer
            except ssl.SSLError:
                st["answered"] = True                      # an alert, or bytes that are not TLS: an answer
                return done("tls")
            except OSError:
                return done("closed")
            st["answered"] = True
            if label == TLS:
                return done(None, protocol=tls.version(), cipher=tls.cipher(),
                            cert_der=tls.getpeercert(binary_form=True) or b"")
            sock, scheme = tls, "https"
        return _http(sock, ip, deadline, cap, st, done, scheme)
    except Exception:                      # never raises: an unforeseen failure is named
        return done("error")
    finally:
        for s in reversed(socks):
            try:
                s.close()
            except OSError:
                pass
            if unregister:
                unregister(s)


def _ssh(sock, deadline: float, st: dict, done) -> LightAnswer:
    buf = b""
    error = None
    try:
        while len(buf) < BANNER_CAP and b"\n" not in buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise _Wall("wall clock")
            sock.settimeout(left)
            chunk = sock.recv(BANNER_CAP - len(buf))
            if not chunk:
                break
            buf += chunk
            st["in"] = len(buf)
            st["answered"] = True
    except TimeoutError:
        error = "timeout"
    except OSError:
        error = "closed"
    cut = buf.find(b"\n")
    line = buf if cut < 0 else buf[:cut + 1]
    if not buf:
        return done(error or "no_banner")
    if cut < 0 and len(buf) < BANNER_CAP:
        return done("incomplete", banner=line)
    return done(None, banner=line)


def _http(sock, ip: str, deadline: float, cap: int, st: dict, done, scheme: str) -> LightAnswer:
    try:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        sock.sendall(request_bytes(ip))
        st["writes"] = 1
    except TimeoutError:
        return done("timeout", scheme=scheme)
    except OSError:
        return done("closed", scheme=scheme)
    reader = _Capped(sock, deadline, cap)
    resp = http.client.HTTPResponse(_AsSock(reader))

    def seen():
        st["in"] = reader.total
        st["answered"] = st["answered"] or reader.total > 0

    try:
        resp.begin()
    except TimeoutError:
        seen()
        return done("timeout", scheme=scheme)
    except http.client.RemoteDisconnected:
        seen()
        return done("no_http" if reader.total == 0 else "garbage", scheme=scheme)
    except (http.client.HTTPException, ValueError):
        seen()
        return done("garbage", scheme=scheme)
    except OSError:
        seen()
        return done("no_http" if reader.total == 0 else "incomplete", scheme=scheme)
    seen()
    status, server = resp.status, _text(resp.getheader("Server"))
    if reader.total >= cap:                        # the header block alone filled the cap: not read as an answer
        return done("too_large", scheme=scheme, status=status, truncated=True)
    body, error = b"", None
    try:
        while len(body) < cap:
            chunk = resp.read1(cap - len(body))   # at most one read of the connection: a wall loses nothing taken
            if not chunk:
                break
            body += chunk
    except http.client.IncompleteRead as exc:
        body += exc.partial or b""
        error = None if reader.total >= cap else "incomplete"
    except TimeoutError:
        error = "timeout"
    except (http.client.HTTPException, ValueError):
        error = "garbage"
    except OSError:
        error = "incomplete"
    seen()
    return done(error, scheme=scheme, status=status, server=server, title=_title(body), truncated=reader.total >= cap)


def _title(body: bytes) -> str | None:
    """The first <title>…</title> text, found in linear time: each scan is a forward find that never steps back, so a
    hostile 64 KiB body costs one pass (MUST-1, r1: the old backtracking regex was quadratic and held the GIL). A tag
    name must end right after "title"; the closer is "</title", optional white space, then ">"."""
    low, n = body.lower(), len(body)                    # bytes.lower is ASCII-only: offsets stay the same
    at = low.find(b"<title")
    while at >= 0 and (at + 6 >= n or low[at + 6] not in _TAG_END):
        at = low.find(b"<title", at + 6)
    if at < 0:
        return None
    start = low.find(b">", at + 6)
    if start < 0:
        return None
    start += 1
    close = low.find(b"</title", start)
    while close >= 0:
        k = close + 7
        while k < n and low[k] in _SPACE:
            k += 1
        if k < n and low[k] == 0x3E:
            return _text(body[start:close])
        close = low.find(b"</title", k)
    return None
