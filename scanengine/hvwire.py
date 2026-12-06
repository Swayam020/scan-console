"""HYPERVISOR-CHECK-30N (plan v4 §2 limits, §10): the one-shot wire read behind `Guard.hvread`. Only scanengine/guard.py
imports this module (a static test pins it): the guard vets the read, then calls `exchange` once.

One read is: one TCP connection to an IPv4 literal (no DNS), one TLS handshake (TLS 1.2+, default ciphers, no SNI, no
session ticket, the certificate not verified but its DER kept as evidence), one write of exactly the request, and the answer
parsed by http.client under a 64 KiB cap and a wall clock (connect 5 s, handshake 5 s, the whole read 10 s). No retry, no
redirect followed, no plain-HTTP fallback. Every failure is named in `Answer.error`; `exchange` never raises.
`register(sock)` returns False once the run is stopped: then nothing more is sent. The check is made before the
connect and again after it (review 7d987276 N1): a Stop that lands between `register()` and `connect()` can still
open the TCP connection, and the post-connect check then closes it before TLS, with nothing written."""
import http.client
import io
import socket
import ssl
import time

from scanengine.hvread import Answer

CAP = 64 * 1024
CONNECT_S, HANDSHAKE_S, WALL_S = 5.0, 5.0, 10.0


class _TooLarge(Exception):
    pass


class _Wall(TimeoutError):
    pass


class _Capped(io.RawIOBase):
    """The socket as a raw stream that stops at the wall clock and at CAP + 1 bytes."""

    def __init__(self, sock, deadline: float, cap: int):
        self.sock, self.deadline, self.cap, self.total = sock, deadline, cap, 0

    def readable(self):
        return True

    def readinto(self, b):
        if self.total > self.cap:
            raise _TooLarge()
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise _Wall("wall clock")
        self.sock.settimeout(left)
        view = memoryview(b)[:max(1, min(len(b), self.cap + 1 - self.total))]
        n = self.sock.recv_into(view)
        self.total += n
        if self.total > self.cap:
            raise _TooLarge()
        return n


class _AsSock:
    """What http.client.HTTPResponse reads from: only makefile()."""

    def __init__(self, raw: _Capped):
        self.raw = raw

    def makefile(self, mode, *a, **k):
        return io.BufferedReader(self.raw)


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_TICKET                    # no resumption
    ctx.options |= ssl.OP_NO_RENEGOTIATION             # one handshake (review de5fe250 S1)
    return ctx


def exchange(ip: str, port: int, request: bytes, *, connect_s: float = CONNECT_S, handshake_s: float = HANDSHAKE_S,
             wall_s: float = WALL_S, cap: int = CAP, register=None, unregister=None) -> Answer:
    """One read (module doc). `register(sock)` / `unregister(sock)`: the guard's hooks, so Stop can shut a read down."""
    start = time.monotonic()
    deadline = start + wall_s
    socks = []
    reader = None
    state = {"writes": 0, "cert": None}

    def done(error, **kw):
        return Answer(error=error, cert_der=state["cert"], bytes_read=reader.total if reader else 0,
                      writes=state["writes"], seconds=round(time.monotonic() - start, 3), **kw)

    def left(cap_s):
        return max(0.01, min(cap_s, deadline - time.monotonic()))

    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socks.append(raw)
        # review de5fe250 M1: register answers False once the run is stopped; a shutdown cannot stop a connect that has
        # not started, so it is asked before the connect and again before the handshake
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
            return done("reset")
        if register and register(raw) is False:
            return done("stopped")
        try:
            tls = _tls_context().wrap_socket(raw, server_hostname=None, do_handshake_on_connect=False)
            socks.append(tls)
            if register and register(tls) is False:
                return done("stopped")
            tls.settimeout(left(handshake_s))
            tls.do_handshake()
        except TimeoutError:
            return done("timeout")
        except (ssl.SSLError, OSError):
            return done("tls")
        state["cert"] = tls.getpeercert(binary_form=True) or b""
        try:
            tls.settimeout(left(wall_s))
            tls.sendall(request)
            state["writes"] = 1
        except TimeoutError:
            return done("timeout")
        except OSError:
            return done("reset")
        reader = _Capped(tls, deadline, cap)
        resp = http.client.HTTPResponse(_AsSock(reader))
        try:
            resp.begin()
        except _TooLarge:
            return done("too_large")
        except TimeoutError:
            return done("timeout")
        except http.client.RemoteDisconnected:
            return done("no_http" if reader.total == 0 else "incomplete")
        except (http.client.HTTPException, ValueError):
            return done("garbage")
        except OSError:
            return done("no_http" if reader.total == 0 else "incomplete")
        # review 4dcda033: a header line the parser could not read drops it and every line after it (defects), and a
        # Transfer-Encoding http.client did not take as chunked leaves the framing in the body: neither is an answer
        if resp.msg.defects or (resp.getheader("Transfer-Encoding") is not None and not resp.chunked):
            return done("garbage")
        # review 9ad509af: http.client frames by the FIRST Content-Length and int() takes '+6' or '0_6'; other parsers
        # would read such an answer differently, so a value that is not plain digits, or two that differ, is garbage. A 204
        # that announces a body is one too (http.client reads none, so its marker would go unseen).
        lengths = [str(v).strip() for v in (resp.msg.get_all("Content-Length") or [])]
        if any(not v.isascii() or not v.isdigit() for v in lengths) or len({int(v) for v in lengths}) > 1:
            return done("garbage")
        if resp.status == 204 and any(int(v) != 0 for v in lengths):
            return done("garbage")
        try:
            body = resp.read()
        except _TooLarge:
            return done("too_large")
        except TimeoutError:
            return done("timeout")
        except http.client.IncompleteRead:
            return done("incomplete")
        except (http.client.HTTPException, ValueError):
            return done("garbage")
        except OSError:
            return done("incomplete")
        return done(None, version=resp.version, status=resp.status, reason=resp.reason or "",
                    headers=tuple(resp.getheaders()), body=body)
    except Exception:                      # never raises: an unforeseen failure is no answer; broad: never raises: an unforeseen failure is one error answer, not a crash
        return done("error")
    finally:
        for s in reversed(socks):
            try:
                s.close()
            except OSError:
                pass
            if unregister:
                unregister(s)
