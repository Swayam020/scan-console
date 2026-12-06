"""NEXT 532 (C6) acceptance tests, written RED before the builder starts: one wall-clock watchdog over vulnkb requests.

The hole: the deadline of https_get is only checked between body reads, and check_kb's deadline_at only before a hop
opens; while urllib/http.client wait for the status line and headers (and in https_get from the first byte, since
https_get passes no deadline to _open) a server that drips one byte just inside each per-read socket timeout holds
the request open without limit. The required behaviour: however the server drips, the request ends with the existing
DeadlineExceededError (check_kb: "error: deadline") no later than deadline + one read's timeout of fake time.

Fakes only: a fake clock (monkeypatched over http._monotonic, as the NEXT 451 tests do) and a fake socket behind a
HTTPSConnection subclass whose connect() makes no connection. Each fake recv honours the socket's CURRENT timeout (a
read costs 0.9 x that timeout of fake time, one byte arrives; timeout <= 0 raises TimeoutError), so the seam the
builder must use is the real one: the watchdog narrows the socket timeout to the time left (sock.settimeout) before
each read, or otherwise stops the read, against http._monotonic. No new keyword is required; the existing
deadline_s / deadline_at / http._monotonic / clock= are the only clocks. No real sleep, network or thread; the fake
caps its own reads at 10,000 so a missing watchdog fails fast instead of hanging.
"""
from __future__ import annotations

import http.client as hc
import io
import ssl
import urllib.request
from datetime import datetime, timezone

import pytest

from scanengine.vulnkb import http, update
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    KEV_JSON,
    NVD_FEED_META,
    DeadlineExceededError,
    Validators,
    https_check,
    https_get,
    https_get_bytes,
)
from scanengine.vulnkb.store import FeedMeta, VulnStore

ETAG = '"5f2a-61c0e3"'
META = NVD_FEED_META.format(name="2024")
READ_CAP = 10_000
_REAL_CONN = hc.HTTPSConnection


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class TooManyReads(AssertionError):
    pass


class _Raw(io.RawIOBase):
    """The socket's read side: one byte per recv, each costing 0.9 x the socket's current timeout."""

    def __init__(self, sock):
        self._sock = sock

    def readable(self):
        return True

    def readinto(self, buf):
        return self._sock.recv_into(buf)


class DripSocket:
    def __init__(self, clock, payload, timeout, cost=0.9):
        self.clock, self.payload, self.timeout, self.cost = clock, bytearray(payload), timeout, cost
        self.reads = 0
        self.timeouts_seen: list[float | None] = []

    def settimeout(self, t):
        self.timeout = t

    def gettimeout(self):
        return self.timeout

    def sendall(self, data):
        pass

    def recv_into(self, buf, nbytes=0):
        self.reads += 1
        if self.reads > READ_CAP:
            raise TooManyReads(f"{READ_CAP} reads and the request is still open: no watchdog")
        t = self.timeout
        self.timeouts_seen.append(t)
        if t is None:
            raise TooManyReads("a blocking socket (no timeout) cannot be stopped")
        if t <= 0:
            raise TimeoutError("timed out")
        self.clock.t += self.cost * t          # the byte arrives just inside the per-read timeout
        if not self.payload:
            return 0
        buf[0] = self.payload.pop(0)
        return 1

    def makefile(self, mode="r", *a, **k):
        return io.BufferedReader(_Raw(self), buffer_size=1)

    def close(self):
        pass


def _use_conn(monkeypatch, conn_class):
    """The code's own opener (redirect handler included), with the connection class swapped under urllib."""

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(conn_class, req, context=self._context)

    def build(context: ssl.SSLContext):
        return urllib.request.build_opener(Handler(context=context), http.AllowedRedirectHandler())

    monkeypatch.setattr(http, "_build_opener", build)


def _install_drip(monkeypatch, clock, payload, cost=0.9):
    socks: list[DripSocket] = []

    class FakeConn(_REAL_CONN):
        def connect(self):
            self.sock = DripSocket(clock, payload, self.timeout, cost)
            socks.append(self.sock)

    _use_conn(monkeypatch, FakeConn)
    monkeypatch.setattr(http, "_monotonic", clock)
    monkeypatch.setattr("socket.socket", lambda *a, **k: (_ for _ in ()).throw(AssertionError("real socket")))
    return socks


# a status line that never ends (under http.client's 64 KiB line cap): the header phase, one byte per read
HEADER_DRIP = b"HTTP/1.1 200 OK" + b"x" * 60_000 + b"\r\n\r\n"
NORMAL = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _store(tmp_path, feed, url, now):
    path = tmp_path / "kb.sqlite"
    store = VulnStore(path)
    store.initialize()
    store.set_meta(FeedMeta(feed=feed, source_url=url, retrieved_at=now.isoformat(), last_modified="x",
                            content_sha256="0" * 64, byte_size=1, license_name="L", attribution="A", etag=ETAG))
    store.close()
    return path


# (a) RED: https_get, a server dripping the response head
def test_a_https_get_head_drip_ends_with_the_deadline_error(monkeypatch, tmp_path):
    clock = Clock(0.0)
    socks = _install_drip(monkeypatch, clock, HEADER_DRIP)
    with pytest.raises(DeadlineExceededError):
        https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, timeout=30.0, deadline_s=100.0)
    assert clock.t <= 100.0 + 30.0                 # deadline plus one read's timeout
    assert not (tmp_path / "d").exists()


# (b1) RED: check_kb, the NVD .meta read (get_bytes default = https_get_bytes) dripped
def test_b_check_kb_meta_drip_is_error_deadline_within_the_deadline(monkeypatch, tmp_path):
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    path = _store(tmp_path, "nvd-2024", META, now)
    clock = Clock(0.0)
    socks = _install_drip(monkeypatch, clock, HEADER_DRIP)
    r = update.check_kb(store_path=path, allow_network=True, feeds=["nvd"], nvd_names=["2024"], now=now,
                        deadline_s=300.0, clock=clock, sleeper=lambda s: None)
    assert "nvd-2024: error: deadline" in r.lines and r.exit_code == 1
    assert clock.t <= update.CHECK_DEADLINE_S + update.CHECK_REQUEST_TIMEOUT_S


# (b2) RED: check_kb, the conditional probe (probe default = https_check) dripped
def test_b_check_kb_probe_drip_is_error_deadline_within_the_deadline(monkeypatch, tmp_path):
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    path = _store(tmp_path, "epss", EPSS_CURRENT, now)
    clock = Clock(0.0)
    _install_drip(monkeypatch, clock, HEADER_DRIP)
    r = update.check_kb(store_path=path, allow_network=True, feeds=["epss"], now=now, deadline_s=300.0,
                        clock=clock, sleeper=lambda s: None)
    assert "epss: error: deadline" in r.lines and r.exit_code == 1
    assert clock.t <= update.CHECK_DEADLINE_S + update.CHECK_REQUEST_TIMEOUT_S


# (c) guard: a normal fast response is unaffected by the watchdog (passes on base; must still pass)
def test_c_fast_response_is_unaffected(monkeypatch, tmp_path):
    clock = Clock(0.0)
    _install_drip(monkeypatch, clock, NORMAL, cost=0.001)
    res = https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, timeout=30.0, deadline_s=100.0)
    assert (tmp_path / "d").read_bytes() == b"hello" and res.byte_size == 5 and res.status == 200
    clock.t = 0.0
    _install_drip(monkeypatch, clock, NORMAL, cost=0.001)
    assert https_get_bytes(META, max_bytes=4096, timeout=30.0, deadline_at=100.0) == b"hello"


# (d) guard, NOT RED (NEXT 451 NIT-A): a raw TimeoutError from getresponse() after the deadline is the deadline error
def test_d_raw_timeout_from_getresponse_after_the_deadline_is_the_deadline_error(monkeypatch):
    clock = Clock(0.0)

    class TimingOut(_REAL_CONN):
        def connect(self):
            self.sock = object()

        def request(self, *a, **k):
            pass

        def getresponse(self):
            clock.t += self.timeout
            raise TimeoutError("timed out")

    _use_conn(monkeypatch, TimingOut)
    monkeypatch.setattr(http, "_monotonic", clock)
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=Validators(etag=ETAG, last_modified=None), timeout=30.0, deadline_at=5.0)
