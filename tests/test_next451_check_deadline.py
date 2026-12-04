"""NEXT 451 (C6, from NEXT 446 nit 7): the `update-kb --check` total deadline holds inside a request too.

Every hop of a request, the first and each redirect, opens with a timeout of at most the time left on the deadline
(min(per-request timeout, left)); with zero or less left (or a deadline that is not a number) no hop starts and the
request is a DeadlineExceededError, which check_kb reports as "error: deadline" (its existing deadline path). A hop
whose socket times out once the deadline has passed is reported the same way. With no deadline (https_get, the normal
update) every hop keeps the caller's timeout, as before.
Fake clock + scripted urllib handler only: no socket."""
from __future__ import annotations

import io
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage

import pytest

from scanengine.vulnkb import http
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

ETAG = '"5f2a-61c0e3"'
COND = Validators(etag=ETAG, last_modified=None)
HOP = "https://epss.empiricalsecurity.com/epss_scores-hop{n}.csv.gz"
META = NVD_FEED_META.format(name="2024")


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


class FakeResponse:
    def __init__(self, *, status, headers, body, url):
        self._fp = io.BytesIO(body)
        self.headers, self._url, self.status, self.code, self.msg = headers, url, status, status, "OK"

    def read(self, size=-1):
        return self._fp.read(size)

    def read1(self, size=-1):
        return self._fp.read1(size)

    def geturl(self):
        return self._url

    def getcode(self):
        return self.status

    def info(self):
        return self.headers

    def close(self):
        self._fp.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _hdrs(headers):
    h = EmailMessage()
    for k, v in (headers or {}).items():
        h[k] = v
    return h


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class Hops(urllib.request.BaseHandler):
    """Each hop: record its URL and the timeout urllib opens it with, spend `cost` seconds of the fake clock (at most
    that timeout, as one socket operation would), answer."""
    handler_order = 200

    def __init__(self, clock, script):
        self.clock, self.script = clock, list(script)
        self.urls: list[str] = []
        self.timeouts: list[float] = []
        self.started_at: list[float] = []

    def https_open(self, req):
        self.urls.append(req.get_full_url())
        self.timeouts.append(req.timeout)
        self.started_at.append(self.clock.t)
        cost, answer = self.script.pop(0)
        self.clock.t += min(cost, req.timeout)   # a hop cannot outlast its socket timeout
        if isinstance(answer, BaseException):
            raise answer
        status, headers, body = answer
        return FakeResponse(status=status, headers=_hdrs(headers), body=body, url=req.get_full_url())


def _install(monkeypatch, clock, script):
    handler = Hops(clock, script)

    def build(context: ssl.SSLContext):
        return urllib.request.build_opener(handler, http.AllowedRedirectHandler())

    monkeypatch.setattr(http, "_build_opener", build)
    monkeypatch.setattr(http, "_monotonic", clock)
    return handler


def _to(n):
    return (302, {"Location": HOP.format(n=n)}, b"")


# (a) a request started with 5 s left gets a timeout no larger than 5 s
def test_a_check_started_with_5s_left_opens_with_at_most_5s(monkeypatch):
    clock = Clock(95.0)
    h = _install(monkeypatch, clock, [(0.1, (200, {}, b""))])
    https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=100.0)
    assert h.timeouts == [5.0]


def test_a_meta_read_started_with_5s_left_opens_with_at_most_5s(monkeypatch):
    clock = Clock(95.0)
    h = _install(monkeypatch, clock, [(0.1, (200, {}, b"lastModifiedDate:x\r\n"))])
    https_get_bytes(META, max_bytes=4096, timeout=30.0, deadline_at=100.0)
    assert h.timeouts == [5.0]


def test_plenty_left_keeps_the_per_request_timeout(monkeypatch):
    h = _install(monkeypatch, Clock(0.0), [(0.1, (200, {}, b""))])
    https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=300.0)
    assert h.timeouts == [30.0]


# (b) a redirect chain whose hops each take most of the time cannot overrun the deadline
def test_each_redirect_hop_opens_with_at_most_the_time_left(monkeypatch):
    clock = Clock(0.0)
    # deadline 10 s, per-request 30 s; every hop spends 80 % of what it was given, then redirects (same host)
    script = [(8.0, _to(1)), (1.6, _to(2)), (0.32, _to(3)), (0.064, _to(4)), (0.0128, (200, {}, b""))]
    h = _install(monkeypatch, clock, script)
    https_check(EPSS_CURRENT, condition=COND, timeout=30.0, deadline_at=10.0)
    assert len(h.urls) == 5
    for start, t in zip(h.started_at, h.timeouts):
        assert t <= 10.0 - start + 1e-9          # no hop may run past the deadline
    assert h.timeouts[0] == 10.0 and h.timeouts[1] == pytest.approx(2.0)


def test_a_chain_whose_hops_use_their_whole_timeout_stops_at_the_deadline(monkeypatch):
    clock = Clock(0.0)
    # without the fix: 11 hops x 30 s = 330 s for one request under a 10 s deadline
    script = [(10.0, _to(1))] + [(30.0, _to(n)) for n in range(2, 12)]
    h = _install(monkeypatch, clock, script)
    with pytest.raises(DeadlineExceededError):
        https_check(EPSS_CURRENT, condition=COND, timeout=30.0, deadline_at=10.0)
    assert h.urls == [EPSS_CURRENT]            # the redirect found no time left: hop 2 never started
    assert clock.t <= 10.0


def test_the_meta_read_redirect_chain_is_bounded_too(monkeypatch):
    clock = Clock(0.0)
    nvd_hop = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.meta"
    h = _install(monkeypatch, clock, [(4.0, (302, {"Location": nvd_hop}, b"")), (0.5, (200, {}, b"x"))])
    https_get_bytes(META, max_bytes=4096, timeout=30.0, deadline_at=5.0)
    assert h.timeouts == [5.0, 1.0]


# (c) no request starts once the deadline has passed
@pytest.mark.parametrize("now", [100.0, 100.5])
def test_check_at_or_past_the_deadline_opens_nothing(monkeypatch, now):
    h = _install(monkeypatch, Clock(now), [(0.0, (200, {}, b""))])
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=100.0)
    assert h.urls == []


def test_meta_read_past_the_deadline_opens_nothing(monkeypatch):
    h = _install(monkeypatch, Clock(100.0), [(0.0, (200, {}, b"x"))])
    with pytest.raises(DeadlineExceededError):
        https_get_bytes(META, max_bytes=4096, timeout=30.0, deadline_at=100.0)
    assert h.urls == []


def test_a_redirect_landing_exactly_on_the_deadline_opens_no_next_hop(monkeypatch):
    clock = Clock(0.0)
    h = _install(monkeypatch, clock, [(10.0, _to(1)), (0.0, (200, {}, b""))])
    with pytest.raises(DeadlineExceededError):
        https_check(EPSS_CURRENT, condition=COND, timeout=30.0, deadline_at=10.0)
    assert h.urls == [EPSS_CURRENT]


@pytest.mark.parametrize("bad", [float("nan"), "300", object()])
def test_a_deadline_that_is_not_a_number_opens_nothing(monkeypatch, bad):
    # fail closed: a deadline that cannot be compared is treated as passed
    h = _install(monkeypatch, Clock(0.0), [(0.0, (200, {}, b""))])
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=bad)
    assert h.urls == []


def test_a_hop_that_times_out_at_the_deadline_is_reported_as_the_deadline(monkeypatch):
    clock = Clock(0.0)
    _install(monkeypatch, clock, [(5.0, urllib.error.URLError(TimeoutError("timed out")))])
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=5.0)


def test_a_hop_that_fails_before_the_deadline_keeps_its_own_error(monkeypatch):
    clock = Clock(0.0)
    _install(monkeypatch, clock, [(1.0, urllib.error.URLError(TimeoutError("timed out")))])
    with pytest.raises(urllib.error.URLError) as ei:
        https_check(KEV_JSON, condition=COND, timeout=30.0, deadline_at=5.0)
    assert not isinstance(ei.value, DeadlineExceededError)


# the normal update (https_get, no check deadline) keeps every hop at the caller's timeout, as before
def test_https_get_hops_keep_the_callers_timeout(monkeypatch, tmp_path):
    clock = Clock(0.0)
    h = _install(monkeypatch, clock, [(20.0, _to(1)), (20.0, (200, {}, b"body"))])
    https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024, timeout=60.0)
    assert h.timeouts == [60.0, 60.0]


# check_kb end to end through the real https_check: a chain that eats the deadline is the existing "error: deadline"
def test_check_kb_reports_a_deadline_hit_inside_a_redirect_chain(monkeypatch, tmp_path):
    from scanengine.vulnkb import update
    from scanengine.vulnkb.store import FeedMeta, VulnStore
    from datetime import datetime, timezone

    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    path = tmp_path / "kb.sqlite"
    store = VulnStore(path)
    store.initialize()
    store.set_meta(FeedMeta(feed="epss", source_url=EPSS_CURRENT, retrieved_at=now.isoformat(), last_modified="x",
                            content_sha256="0" * 64, byte_size=1, license_name="L", attribution="A", etag=ETAG))
    store.close()
    clock = Clock(0.0)
    # 11 hops that each run to their 30 s timeout: 330 s for one request without the fix; 10 hops fill the 300 s
    h = _install(monkeypatch, clock, [(30.0, _to(n)) for n in range(1, 11)] + [(30.0, (200, {}, b""))])
    r = update.check_kb(store_path=path, allow_network=True, feeds=["epss"], now=now, clock=clock,
                        sleeper=lambda s: None)
    assert "epss: error: deadline" in r.lines and r.exit_code == 1
    assert clock.t <= update.CHECK_DEADLINE_S
    assert len(h.urls) == 10
    assert all(t <= update.CHECK_DEADLINE_S - s + 1e-9 for s, t in zip(h.started_at, h.timeouts))
