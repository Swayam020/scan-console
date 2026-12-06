"""NEXT 532 (C6): the one wall-clock watchdog over a vulnkb request.

The request's response file object is wrapped under http.client's buffer, so every recv first narrows the socket to
the time left on the request's own deadline (http._monotonic, the one clock); a read at the wall is the existing
DeadlineExceededError. These tests exercise the wrapper itself with fake raw streams and fake clocks: no socket,
no network, no real sleep. The end-to-end acceptance is tests/test_next532_acceptance.py.
"""
from __future__ import annotations

import io

import pytest

from scanengine.vulnkb import http
from scanengine.vulnkb.http import (
    KEV_JSON,
    DeadlineExceededError,
    Validators,
    _DeadlineHTTPResponse,
    _request_watchdog,
    _WatchFP,
    _WatchRaw,
    _WatchSock,
    https_check,
    https_get,
)

URL = "https://example.com/x"
READ_CAP = 100_000


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class TooManyReads(AssertionError):
    pass


class DripRaw(io.RawIOBase):
    """One byte per read, each costing 0.9 x the socket's current timeout (as the acceptance fake).

    payload=None is a server that never stops sending (an endless body, for readall); a byte string ends after it.
    """

    def __init__(self, sock, clock, payload=b"", cost=0.9):
        self.sock, self.clock = sock, clock
        self.payload = None if payload is None else bytearray(payload)
        self.cost = cost
        self.reads = 0

    def readable(self):
        return True

    def readinto(self, buf):
        self.reads += 1
        if self.reads > READ_CAP:
            raise TooManyReads(f"{READ_CAP} reads and the stream is still open: no watchdog")
        timeout = self.sock.timeout
        if timeout is None:
            raise TooManyReads("a blocking socket (no timeout) cannot be stopped")
        if timeout <= 0:
            raise TimeoutError("timed out")
        self.clock.t += self.cost * timeout
        if self.payload is None:
            buf[0] = 0
            return 1
        if not self.payload:
            return 0
        buf[0] = self.payload.pop(0)
        return 1


class Sock:
    def __init__(self, timeout):
        self.timeout = timeout
        self.timeouts_seen: list[float | None] = []

    def settimeout(self, value):
        self.timeout = value
        self.timeouts_seen.append(value)

    def gettimeout(self):
        return self.timeout


def _watched(monkeypatch, raw, sock, deadline_at, clock):
    monkeypatch.setattr(http, "_monotonic", clock)
    return _WatchRaw(raw, sock, deadline_at, URL)


# --- the wrapper bounds the read that would otherwise drip forever -------------------------------------------------
def test_readall_narrows_before_every_recv_and_stops_at_the_deadline(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(30.0)
    raw = DripRaw(sock, clock, payload=None)   # a body that never ends
    wrapped = _watched(monkeypatch, raw, sock, deadline_at=100.0, clock=clock)
    with pytest.raises(DeadlineExceededError):
        wrapped.readall()
    assert raw.reads < READ_CAP                  # the watchdog stopped it, not the cap
    assert clock.t <= 100.0                      # no read runs past the wall
    assert all(t <= 30.0 for t in sock.timeouts_seen)   # never widened beyond the caller's timeout
    assert sock.timeouts_seen[-1] < 30.0         # narrowed to the last time left


def test_readall_stays_under_the_watchdog_even_when_a_readall_would_loop():
    """The redirect-body hole: urllib's fp.read() (read-all) must narrow per recv, not once."""
    clock = Clock(0.0)
    sock = Sock(30.0)
    raw = DripRaw(sock, clock, payload=None)
    wrapped = _WatchRaw(raw, sock, 100.0, URL)
    with pytest.raises(DeadlineExceededError):
        _WatchRaw.readall(wrapped)
    assert raw.reads < READ_CAP


def test_a_read_of_one_buffer_is_bounded_by_the_socket_timeout(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(30.0)
    raw = DripRaw(sock, clock, payload=b"A")
    wrapped = _watched(monkeypatch, raw, sock, deadline_at=10.0, clock=clock)
    assert wrapped.read(64 * 1024) == b"A"        # one recv: the socket timeout, not the watchdog, ends it
    assert sock.timeouts_seen == [10.0]           # narrowed to the time left; never widened
    assert clock.t == 9.0


def test_a_read_that_is_given_the_time_left_narrows_again_on_the_next_read(monkeypatch):
    clock = Clock(99.0)
    sock = Sock(30.0)
    raw = DripRaw(sock, clock, payload=b"AB")
    wrapped = _watched(monkeypatch, raw, sock, deadline_at=100.0, clock=clock)
    assert wrapped.read(64 * 1024) == b"A"        # 1 s left: the byte costs 0.9 s
    assert wrapped.read(64 * 1024) == b"B"        # 0.1 s left: narrowed again, the byte costs 0.09 s
    assert sock.timeouts_seen[0] == 1.0
    assert sock.timeouts_seen[1] == pytest.approx(0.1)
    assert clock.t == pytest.approx(99.99)


def test_readinto1_falls_back_to_readinto_for_a_socket_raw_stream(monkeypatch):
    """SocketIO has no readinto1: BufferedReader only uses readinto, but a raw stream that offers no readinto1 must
    still be readable through readinto1."""
    clock = Clock(0.0)
    monkeypatch.setattr(http, "_monotonic", clock)

    class RawNoReadinto1(io.RawIOBase):
        def __init__(self):
            self.data = bytearray(b"abc")

        def readable(self):
            return True

        def readinto(self, b):
            if not self.data:
                return 0
            b[0] = self.data.pop(0)
            return 1

    wrapped = _WatchRaw(RawNoReadinto1(), Sock(30.0), 100.0, URL)
    out = bytearray(1)
    assert wrapped.readinto1(out) == 1 and out == b"a"
    out = bytearray(1)
    assert wrapped.readinto(out) == 1 and out == b"b"
    out = bytearray(1)
    assert wrapped.readinto(out) == 1 and out == b"c"
    assert wrapped.readinto(bytearray(1)) == 0


def test_readall_returns_the_bytes_when_the_stream_ends_before_the_deadline(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(30.0)
    payload = b"HTTP/1.1 200 OK\r\n\r\nhello"
    wrapped = _watched(monkeypatch, DripRaw(sock, clock, payload, cost=0.001), sock, deadline_at=100.0, clock=clock)
    assert wrapped.readall() == payload
    assert clock.t < 100.0


def test_a_timeout_that_is_shorter_than_the_time_left_is_left_alone(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(5.0)
    raw = DripRaw(sock, clock)
    wrapped = _watched(monkeypatch, raw, sock, deadline_at=100.0, clock=clock)
    assert wrapped._before_read() is False
    assert sock.timeout == 5.0                   # not widened to the 100 s deadline


def test_a_blocking_socket_is_narrowed_to_the_time_left(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(None)
    wrapped = _watched(monkeypatch, DripRaw(sock, clock), sock, deadline_at=10.0, clock=clock)
    assert wrapped._before_read() is True
    assert sock.timeout == 10.0


def test_a_read_that_runs_into_the_wall_is_the_deadline_error_not_a_bare_timeout(monkeypatch):
    clock = Clock(0.0)
    sock = Sock(30.0)
    raw = DripRaw(sock, clock)

    def at_wall(buf, nbytes=0):
        clock.t = 100.0
        raise TimeoutError("timed out")

    monkeypatch.setattr(http, "_monotonic", clock)
    raw.readinto = at_wall
    wrapped = _WatchRaw(raw, sock, 100.0, URL)
    with pytest.raises(DeadlineExceededError):
        wrapped.readinto(bytearray(1))


# --- what gets wrapped -----------------------------------------------------------------------------------------------

def test_a_socket_without_settimeout_is_not_wrapped():
    class NoTimeout:
        def __init__(self, fp):
            self.fp = fp

        def makefile(self, mode="r", *a, **k):
            return self.fp

    raw = io.BytesIO(b"x")
    fp = io.BufferedReader(raw)
    assert _WatchSock(NoTimeout(fp), 100.0, URL).makefile("rb") is fp


def test_a_buffered_file_object_is_wrapped_below_the_buffer_and_keeps_its_bytes(monkeypatch):
    clock = Clock(0.0)
    monkeypatch.setattr(http, "_monotonic", clock)

    class Sock2(Sock):
        def makefile(self, mode="r", *a, **k):
            return io.BufferedReader(io.BytesIO(b"HTTP/1.1 200 OK\r\n\r\nhello"))

    fp = _WatchSock(Sock2(30.0), 100.0, URL).makefile("rb")
    assert isinstance(fp, io.BufferedReader)
    assert isinstance(fp.raw, _WatchRaw)
    assert fp.readline() == b"HTTP/1.1 200 OK\r\n"
    assert fp.read() == b"\r\nhello"
    fp.close()


def test_a_non_buffered_file_object_uses_the_fallback_wrapper(monkeypatch):
    clock = Clock(0.0)
    monkeypatch.setattr(http, "_monotonic", clock)

    class Sock2(Sock):
        def makefile(self, mode="r", *a, **k):
            return io.BytesIO(b"hello")

    fp = _WatchSock(Sock2(30.0), 100.0, URL).makefile("rb")
    assert isinstance(fp, _WatchFP)
    assert fp.read() == b"hello"


def test_the_response_class_wraps_only_inside_a_watched_request(monkeypatch):
    clock = Clock(0.0)
    monkeypatch.setattr(http, "_monotonic", clock)

    class Sock2(Sock):
        def makefile(self, mode="r", *a, **k):
            return io.BytesIO(b"")

    plain = Sock2(30.0)
    _DeadlineHTTPResponse(plain)                  # no watchdog active: HTTPResponse gets the socket itself
    assert not isinstance(plain, _WatchSock)

    with _request_watchdog(URL, 100.0):
        watched = Sock2(30.0)
        response = _DeadlineHTTPResponse(watched)
        assert response.fp is not None            # built through _WatchSock -> the watchdog's fallback wrapper
        assert isinstance(response.fp, _WatchFP)
    assert http._WATCH_DEADLINE.get() is None     # the context resets
    assert http._WATCH_URL.get() is None

    with pytest.raises(RuntimeError), _request_watchdog(URL, 100.0):
        raise RuntimeError("boom")
    assert http._WATCH_DEADLINE.get() is None     # and resets on an exception
    assert http._WATCH_URL.get() is None


def test_no_deadline_means_no_watchdog_context():
    with _request_watchdog(URL, None):
        assert http._WATCH_DEADLINE.get() is None
        assert http._WATCH_URL.get() is None


# --- the whole request, through the real urllib chain ---------------------------------------------------------------

class _BaseSock:
    """The settimeout/gettimeout half of a socket; the tests' fakes add the wire."""

    def __init__(self, timeout):
        self.timeout = timeout

    def settimeout(self, value):
        self.timeout = value

    def gettimeout(self):
        return self.timeout


def _install_socket(monkeypatch, clock, payload, cost=0.9):
    """A fake HTTPSConnection whose response is the real http.client.HTTPResponse over a drip socket."""
    import http.client as hc
    import ssl
    import urllib.request

    socks: list = []

    class Raw(io.RawIOBase):
        def __init__(self, sock):
            self.sock = sock

        def readable(self):
            return True

        def readinto(self, buf):
            return self.sock.recv_into(buf)

    class Sock(_BaseSock):
        def __init__(self):
            super().__init__(30.0)
            self.payload = bytearray(payload)
            self.cost = cost
            self.reads = 0

        def recv_into(self, buf, nbytes=0):
            self.reads += 1
            if self.reads > READ_CAP:
                raise TooManyReads("no watchdog")
            if self.timeout is None:
                raise TooManyReads("a blocking socket (no timeout) cannot be stopped")
            if self.timeout <= 0:
                raise TimeoutError("timed out")
            clock.t += self.cost * self.timeout
            if not self.payload:
                return 0
            buf[0] = self.payload.pop(0)
            return 1

        def makefile(self, mode="r", *a, **k):
            return io.BufferedReader(Raw(self), buffer_size=1)

        def sendall(self, data):
            pass

        def close(self):
            pass

    class FakeConn(hc.HTTPSConnection):
        def connect(self):
            self.sock = Sock()
            socks.append(self.sock)

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(FakeConn, req, context=self._context)

    def build(context: ssl.SSLContext):
        return urllib.request.build_opener(Handler(context=context), http.AllowedRedirectHandler())

    monkeypatch.setattr(http, "_build_opener", build)
    monkeypatch.setattr(http, "_monotonic", clock)
    return socks


def test_a_redirect_body_that_drips_past_the_deadline_is_the_deadline(monkeypatch):
    """The hole NEXT 451 left open: urllib reads the 302 body before it opens the next hop. The watchdog is on that
    read too (its raw readall narrows per recv), so the request stops at the deadline instead of dripping for ever."""
    clock = Clock(0.0)
    head = (b"HTTP/1.1 302 Found\r\nLocation: " + KEV_JSON.encode() + b"\r\nContent-Length: 100000\r\n\r\n")
    socks = _install_socket(monkeypatch, clock, head + b"y" * 100_000)
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=Validators(etag='"x"', last_modified=None), timeout=30.0, deadline_at=100.0)
    assert socks[0].reads < READ_CAP
    assert clock.t <= 100.0


def test_a_body_that_drips_past_the_deadline_is_the_deadline_and_leaves_no_file(monkeypatch, tmp_path):
    clock = Clock(0.0)
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
    socks = _install_socket(monkeypatch, clock, head + b"x" * 100_000)
    dest = tmp_path / "d"
    with pytest.raises(DeadlineExceededError):
        https_get(KEV_JSON, dest=dest, max_bytes=10_000_000, timeout=30.0, deadline_s=100.0)
    assert socks[0].reads < READ_CAP
    assert clock.t <= 100.0
    assert not dest.exists()


def test_an_expired_deadline_opens_nothing_and_leaves_no_file(monkeypatch, tmp_path):
    clock = Clock(100.0)
    socks = _install_socket(monkeypatch, clock, b"")
    dest = tmp_path / "d"
    with pytest.raises(DeadlineExceededError):
        https_get(KEV_JSON, dest=dest, max_bytes=1024, timeout=30.0, deadline_s=0.0)
    assert socks == []                             # no hop opened
    assert not dest.exists()                       # the partial file is cleaned up


def test_a_redirect_off_the_allow_list_is_still_refused_before_any_body_read(monkeypatch):
    clock = Clock(0.0)
    head = (b"HTTP/1.1 302 Found\r\nLocation: https://example.com/x\r\nContent-Length: 100000\r\n\r\n")
    _install_socket(monkeypatch, clock, head + b"y" * 100_000, cost=0.001)   # the head arrives in time
    with pytest.raises(http.UrlNotAllowedError):
        https_check(KEV_JSON, condition=Validators(etag='"x"', last_modified=None), timeout=30.0, deadline_at=100.0)
    assert clock.t < 100.0                         # refused at the allow-list, not at the deadline