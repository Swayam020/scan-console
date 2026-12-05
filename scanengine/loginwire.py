"""NEXT 409: the one-shot wire read behind `Guard.loginread` — the login sibling of
`scanengine/hvwire.py` (imported by the guard alone; a static test pins it). The guard vets the
read, then calls `exchange_plain` once.

One read is: one TCP connection to an IPv4 literal (no DNS), no TLS (http only, so no camera
certificate is trusted with a credential in the request), one write of exactly the request, and the
answer parsed by http.client under a 64 KiB cap and a wall clock (connect 5 s, the whole read 10 s).
No retry, no redirect followed, no TLS upgrade. Every failure is named in `Answer.error`;
`exchange_plain` never raises. `register(sock)` returns False once the run is stopped: then nothing
more is sent, and a Stop that lands between register() and connect() is caught again after the
connect, before anything is written.

HTTP only on purpose: a default password is a shared secret, and a plain-HTTP camera answers the
same request https deployments answer on 443 with a certificate a scanner cannot pin; the stage
probes the row's http ports and a device that only serves https is recorded not-checked, never
guessed at over a channel this read does not speak.
"""
import http.client
import io
import socket
import time

from scanengine.hvread import Answer

CAP = 64 * 1024
CONNECT_S, WALL_S = 5.0, 10.0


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


def exchange_plain(ip: str, port: int, request: bytes, *, connect_s: float = CONNECT_S,
                   wall_s: float = WALL_S, cap: int = CAP, register=None, unregister=None) -> Answer:
    """One plain-HTTP read (module doc). `register(sock)` / `unregister(sock)`: the guard's hooks,
    so Stop can shut a read down. Never raises: an unforeseen failure is `error`."""
    start = time.monotonic()
    deadline = start + wall_s
    sock = None
    reader = None
    state = {"writes": 0}

    def done(error, **kw):
        return Answer(error=error, cert_der=None, bytes_read=reader.total if reader else 0,
                      writes=state["writes"], seconds=round(time.monotonic() - start, 3), **kw)

    def left(cap_s):
        return max(0.01, min(cap_s, deadline - time.monotonic()))

    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock = raw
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
            raw.settimeout(left(wall_s))
            raw.sendall(request)
            state["writes"] = 1
        except TimeoutError:
            return done("timeout")
        except OSError:
            return done("reset")
        reader = _Capped(raw, deadline, cap)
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
        # the same answer-hygiene rules as the hypervisor read (hvwire): a defect line, a chunked
        # answer this parser does not frame, or a Content-Length a second parser would read
        # differently, is not an answer
        if resp.msg.defects or (resp.getheader("Transfer-Encoding") is not None and not resp.chunked):
            return done("garbage")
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
        if sock is not None:
            if unregister:
                unregister(sock)
            try:
                sock.close()
            except OSError:
                pass
