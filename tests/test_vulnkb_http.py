"""HTTPS client tests. Fixture/stub only — no real sockets."""
from __future__ import annotations

import io
import ssl
import urllib.request
from email.message import EmailMessage
from pathlib import Path

import pytest

from scanengine.vulnkb import http
from scanengine.vulnkb.http import (
    ALLOWED_HOSTS,
    NVD_API_BASE,
    NVD_FEED_GZ,
    DeadlineExceededError,
    HttpGetResult,
    NvdRateLimiter,
    SizeLimitError,
    UrlNotAllowedError,
    https_get,
    load_nvd_api_key,
    nvd_api_key_path,
)


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


ALLOWED_URL = NVD_FEED_GZ.format(name="2024")


class FakeResponse:
    """Minimal urllib-style response that does not open a socket."""

    def __init__(self, *, status, headers, body, url):
        self._fp = io.BytesIO(body)
        self.headers = headers
        self._url = url
        self.status = status
        self.code = status
        self.msg = "OK" if status == 200 else "Redirect"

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


def _response(req, *, status=200, headers=None, body=b"", url=None):
    hdrs = EmailMessage()
    for key, value in (headers or {}).items():
        hdrs[key] = value
    return FakeResponse(
        status=status, headers=hdrs, body=body, url=url or req.get_full_url()
    )


def _install_handler(monkeypatch, handler):
    def _build_opener(context: ssl.SSLContext):
        handler.context = context
        return urllib.request.build_opener(
            handler, http.AllowedRedirectHandler()
        )

    monkeypatch.setattr(http, "_build_opener", _build_opener)
    return handler


class ScriptedHandler(urllib.request.BaseHandler):
    """Serves scripted HTTPS responses without opening a socket."""

    handler_order = 200

    def __init__(self, script):
        self.script = list(script)  # (status, headers, body) or callable
        self.urls: list[str] = []
        self.header_maps: list[dict[str, str]] = []
        self.context = None

    def https_open(self, req):
        self.urls.append(req.get_full_url())
        self.header_maps.append({k: v for k, v in req.header_items()})
        item = self.script.pop(0)
        if callable(item):
            return item(req)
        status, headers, body = item
        return _response(req, status=status, headers=headers, body=body)


def test_https_get_rejects_non_allowlisted_url(tmp_path):
    dest = tmp_path / "body"
    with pytest.raises(UrlNotAllowedError):
        https_get("https://example.com/feeds/nvdcve.json.gz", dest=dest, max_bytes=1024)
    assert not dest.exists()


def test_https_get_rejects_redirect_to_other_host(tmp_path, monkeypatch):
    dest = tmp_path / "body"

    def first(req):
        return _response(
            req,
            status=302,
            headers={"Location": "https://example.com/stolen"},
            body=b"",
        )

    _install_handler(monkeypatch, ScriptedHandler([first]))
    with pytest.raises(UrlNotAllowedError):
        https_get(ALLOWED_URL, dest=dest, max_bytes=1024)
    assert not dest.exists()


def test_https_get_enforces_max_bytes(tmp_path, monkeypatch):
    dest = tmp_path / "body"
    payload = b"X" * 2048
    _install_handler(
        monkeypatch, ScriptedHandler([(200, {"Content-Type": "application/gzip"}, payload)])
    )
    with pytest.raises(SizeLimitError):
        https_get(ALLOWED_URL, dest=dest, max_bytes=1024)
    assert not dest.exists()


def test_https_get_does_not_disable_tls_verify(tmp_path, monkeypatch):
    dest = tmp_path / "body"
    handler = ScriptedHandler([(200, {}, b"ok")])
    _install_handler(monkeypatch, handler)
    result = https_get(ALLOWED_URL, dest=dest, max_bytes=1024)
    assert dest.read_bytes() == b"ok"
    assert isinstance(result, HttpGetResult)
    ctx = handler.context
    assert ctx is not None
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_nvd_rate_limiter_without_key_min_interval():
    class Clock:
        def __init__(self):
            self.t = 100.0
            self.sleeps: list[float] = []

        def now(self):
            return self.t

        def sleep(self, seconds):
            assert seconds >= 0
            self.sleeps.append(seconds)
            self.t += seconds

    clock = Clock()
    limiter = NvdRateLimiter(has_api_key=False, clock=clock.now, sleeper=clock.sleep)
    limiter.wait()
    first = clock.t
    limiter.wait()
    assert clock.t - first >= 6.0
    limiter.wait()
    limiter.wait()
    limiter.wait()  # 5th request
    before_sixth = clock.t
    # still inside a 30 s window of the first request unless we waited enough
    limiter.wait()  # 6th — must wait so the rolling window permits it, and >= 6 s
    assert clock.t - before_sixth >= 6.0
    assert any(s > 0 for s in clock.sleeps)
    # 6 requests landed with at least 6 s between each, and the 6th is not
    # inside the first request's 30 s window without a wait.
    assert clock.t - first >= 30.0 or (before_sixth - first) >= 30.0 or clock.sleeps[-1] > 0


def test_load_nvd_api_key_absent_and_not_from_cwd(tmp_path, monkeypatch):
    cwd_key = tmp_path / "nvd-api-key"
    cwd_key.write_text("cwd-secret-key\n", encoding="utf-8")
    repo_key = Path(__file__).resolve().parents[1] / "nvd-api-key"
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    assert nvd_api_key_path() == home / ".config" / "scan-console" / "nvd-api-key"
    assert load_nvd_api_key() is None
    assert (Path.cwd() / "nvd-api-key").resolve() != nvd_api_key_path().resolve()
    # explicit path still works; cwd/repo files are not auto-loaded
    assert load_nvd_api_key(cwd_key) == "cwd-secret-key"
    assert not repo_key.exists()



def _has_apikey(headers: dict[str, str]) -> bool:
    return any(k.lower() == "apikey" for k in headers)


def test_https_get_drops_apikey_on_redirect_to_other_host(tmp_path, monkeypatch):
    dest = tmp_path / "body"
    other = NVD_API_BASE  # services.nvd.nist.gov — allowlisted, different host

    def redirect(req):
        return _response(req, status=302, headers={"Location": other}, body=b"")

    def ok(req):
        return _response(req, status=200, headers={}, body=b"ok", url=other)

    handler = ScriptedHandler([redirect, ok])
    _install_handler(monkeypatch, handler)
    result = https_get(
        ALLOWED_URL, dest=dest, max_bytes=1024, api_key="secret-nvd-key"
    )
    assert result.status == 200
    assert dest.read_bytes() == b"ok"
    assert len(handler.header_maps) == 2
    assert _has_apikey(handler.header_maps[0])
    assert not _has_apikey(handler.header_maps[1])


def test_https_get_keeps_apikey_on_same_host_redirect(tmp_path, monkeypatch):
    dest = tmp_path / "body"
    same_host = NVD_FEED_GZ.format(name="modified")

    def redirect(req):
        return _response(req, status=302, headers={"Location": same_host}, body=b"")

    def ok(req):
        return _response(req, status=200, headers={}, body=b"ok", url=same_host)

    handler = ScriptedHandler([redirect, ok])
    _install_handler(monkeypatch, handler)
    https_get(ALLOWED_URL, dest=dest, max_bytes=1024, api_key="secret-nvd-key")
    assert len(handler.header_maps) == 2
    assert _has_apikey(handler.header_maps[0])
    assert _has_apikey(handler.header_maps[1])


def test_https_get_enforces_overall_deadline(tmp_path, monkeypatch):
    dest = tmp_path / "body"
    clock = {"t": 0.0}

    class SlowBody(FakeResponse):
        def read1(self, size=-1):
            clock["t"] += 20
            return super().read1(size)

    def ok(req):
        return SlowBody(status=200, headers=EmailMessage(), body=b"abcdefghij" * 100, url=req.get_full_url())

    _install_handler(monkeypatch, ScriptedHandler([ok]))
    monkeypatch.setattr(http, "_monotonic", lambda: clock["t"])
    with pytest.raises(DeadlineExceededError):
        https_get(ALLOWED_URL, dest=dest, max_bytes=10_000, deadline_s=10)
    assert not dest.exists()


def test_https_get_slow_drip_trips_the_deadline_via_read1(tmp_path, monkeypatch):
    """m2: a server sending 1 byte per call never trips the socket timeout. https_get must read
    with read1 (returns what is buffered) so the deadline check runs between drips; a read(64 KiB)
    would block for the whole body and is refused here."""
    dest = tmp_path / "body"
    clock = {"t": 0.0}
    calls = {"read1": 0}

    class SlowDrip(FakeResponse):
        def read(self, size=-1):
            raise AssertionError("read() blocks until size bytes; https_get must use read1")

        def read1(self, size=-1):
            calls["read1"] += 1
            clock["t"] += 1.0                      # one byte per second, forever
            return b"x"

    def ok(req):
        return SlowDrip(status=200, headers=EmailMessage(), body=b"", url=req.get_full_url())

    _install_handler(monkeypatch, ScriptedHandler([ok]))
    monkeypatch.setattr(http, "_monotonic", lambda: clock["t"])
    with pytest.raises(DeadlineExceededError):
        https_get(ALLOWED_URL, dest=dest, max_bytes=10_000_000, deadline_s=10)
    assert not dest.exists()
    assert 5 <= calls["read1"] <= 12                # stopped near the deadline, not at max_bytes


def test_nvd_yearly_feed_path_is_a_module_constant():
    assert http._NVD_YEARLY_FEED_PATH.search("/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz")
    assert not http._NVD_YEARLY_FEED_PATH.search("/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz")


def test_download_deadline_yearly_vs_default():
    assert http.download_deadline_s(NVD_FEED_GZ.format(name="2024")) == 30 * 60
    assert http.download_deadline_s(NVD_FEED_GZ.format(name="modified")) == 5 * 60
    assert http.download_deadline_s(NVD_API_BASE) == 5 * 60


# fix wave 3 item 10: a malformed or negative Content-Length is an HttpError, and dest is gone
@pytest.mark.parametrize("length", ["1e6", "1 2", "-5", "abc", "+7", ""])
def test_wave3_item10_bad_content_length_is_http_error(tmp_path, monkeypatch, length):
    _install_handler(monkeypatch, ScriptedHandler([(200, {"Content-Length": length}, b"ok")]))
    dest = tmp_path / "body"
    with pytest.raises(http.HttpError, match="content-length"):
        https_get(ALLOWED_URL, dest=dest, max_bytes=1024)
    assert not dest.exists()


def test_wave3_item10_a_plain_content_length_still_works(tmp_path, monkeypatch):
    _install_handler(monkeypatch, ScriptedHandler([(200, {"Content-Length": "2"}, b"ok")]))
    result = https_get(ALLOWED_URL, dest=tmp_path / "body", max_bytes=1024)
    assert result.byte_size == 2
