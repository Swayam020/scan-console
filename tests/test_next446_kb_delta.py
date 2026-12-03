"""NEXT 446 (KB-DELTA-3D, C6): the KB updater downloads only what changed, and `update-kb --check` says what did.

Part 1: KEV, EPSS and OVAL keep the server's ETag / Last-Modified beside their meta row (one transaction) and send
If-None-Match / If-Modified-Since; a 304 (or a 200 carrying the stored ETag) = unchanged, nothing written or imported.
Pen pins (3 Dec): a 304 counts only when the store holds a meta row AND a validator for that exact template URL (a 304
with no condition sent is an error); condition headers follow a redirect only to the same host (the allow-list rule for
redirects is today's), and a 304 or an ETag from another host never counts. A validator older than 7 days sends no
condition (one plain GET).
Part 2: check_kb / `update-kb --check`: needs the consent flag (not --download), store opened read-only, nothing
written, one line per feed, exit 0 changed / 10 none / 1 error (error wins) / 2 usage; 300 s total, 30 s per request.
Stub openers and stub getters only: no socket."""
from __future__ import annotations

import hashlib
import io
import os
import sqlite3
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

import pytest

from scanengine.vulnkb import __main__ as cli
from scanengine.vulnkb import http, update
from scanengine.vulnkb.epss import fetch_epss
from scanengine.vulnkb.http import (
    EPSS_CURRENT,
    KEV_JSON,
    KEV_LICENSE,
    NVD_FEED_META,
    OVAL_CVE_BZ2,
    OVAL_LICENSE,
    OVAL_USN_BZ2,
    DeadlineExceededError,
    HttpError,
    HttpGetResult,
    UrlNotAllowedError,
    Validators,
    clean_etag,
    clean_http_date,
    https_check,
    https_get,
    https_get_bytes,
)
from scanengine.vulnkb.kev import fetch_kev
from scanengine.vulnkb.oval import fetch_ubuntu_oval
from scanengine.vulnkb.store import FeedMeta, VulnStore

ETAG = '"5f2a-61c0e3"'
LM = "Tue, 02 Dec 2026 10:00:00 GMT"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


# --- a scripted opener (as tests/test_vulnkb_http.py) ------------------------------------------------------------------

class FakeResponse:
    def __init__(self, *, status, headers, body, url):
        self._fp = io.BytesIO(body)
        self.headers, self._url, self.status, self.code = headers, url, status, status
        self.msg = "OK"
        self.reads = 0

    def read(self, size=-1):
        self.reads += 1
        return self._fp.read(size)

    def read1(self, size=-1):
        self.reads += 1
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


def _response(req, *, status=200, headers=None, body=b"", url=None):
    url = url or req.get_full_url()
    if status == 304:            # urllib turns any non-2xx without a handler into an HTTPError
        raise urllib.error.HTTPError(url, 304, "Not Modified", _hdrs(headers), io.BytesIO(b""))
    return FakeResponse(status=status, headers=_hdrs(headers), body=body, url=url)


class Scripted(urllib.request.BaseHandler):
    handler_order = 200

    def __init__(self, script):
        self.script = list(script)
        self.urls: list[str] = []
        self.headers: list[dict[str, str]] = []
        self.responses: list[FakeResponse] = []
        self.context = None

    def https_open(self, req):
        self.urls.append(req.get_full_url())
        self.headers.append({k.lower(): v for k, v in req.header_items()})
        item = self.script.pop(0)
        resp = item(req) if callable(item) else _response(req, status=item[0], headers=item[1], body=item[2])
        self.responses.append(resp)
        return resp


def _install(monkeypatch, script):
    handler = Scripted(script)

    def build(context: ssl.SSLContext):
        handler.context = context
        return urllib.request.build_opener(handler, http.AllowedRedirectHandler())

    monkeypatch.setattr(http, "_build_opener", build)
    return handler


COND = Validators(etag=ETAG, last_modified=LM)


# --- validators: what may be stored and sent ----------------------------------------------------------------------------

@pytest.mark.parametrize("value, ok", [
    ('"abc"', True), ('W/"abc"', True), ('""', True), ('"5f2a-61c0e3"', True),
    ("abc", False), ('"a"b"', False), ('"abc"\r\nX-Evil: 1', False), ('"a\nb"', False), ('"a b"', False),
    ('"' + "a" * 199 + '"', False), (None, False), (3, False), ('"é"', False), ('w/"abc"', False),
])
def test_an_etag_is_kept_only_when_it_is_an_rfc_entity_tag(value, ok):
    assert clean_etag(value) == (value if ok else None)


@pytest.mark.parametrize("value, ok", [
    (LM, True), ("Wed, 21 Oct 2015 07:28:00 GMT", True),
    ("yesterday", False), (LM + "\r\nX: y", False), ("Tue, 02 Dec 2026 10:00:00 GMT" + " " * 40, False),
    (None, False), ("", False), ("Mon, 01 Jan 0000", False),
])
def test_a_last_modified_is_kept_only_when_it_is_an_http_date(value, ok):
    assert clean_http_date(value) == (value if ok else None)


# --- https_get with a condition -----------------------------------------------------------------------------------------

def test_the_condition_headers_are_sent(tmp_path, monkeypatch):
    h = _install(monkeypatch, [(200, {}, b"body")])
    https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, condition=COND)
    assert h.headers[0]["if-none-match"] == ETAG and h.headers[0]["if-modified-since"] == LM


def test_no_condition_no_condition_headers(tmp_path, monkeypatch):
    h = _install(monkeypatch, [(200, {}, b"body")])
    https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024)
    assert "if-none-match" not in h.headers[0] and "if-modified-since" not in h.headers[0]


def test_a_304_with_a_condition_is_unchanged_and_writes_nothing(tmp_path, monkeypatch):
    _install(monkeypatch, [(304, {"ETag": ETAG}, b"")])
    dest = tmp_path / "w" / "d"
    r = https_get(KEV_JSON, dest=dest, max_bytes=1024, condition=COND)
    assert r.unchanged is True and r.status == 304 and r.byte_size == 0
    assert not dest.exists()


def test_pen_pin_a_304_without_a_condition_is_an_error(tmp_path, monkeypatch):
    _install(monkeypatch, [(304, {}, b"")])
    dest = tmp_path / "d"
    with pytest.raises(HttpError, match="304"):
        https_get(KEV_JSON, dest=dest, max_bytes=1024)
    assert not dest.exists()


def test_a_200_with_the_stored_etag_is_unchanged_and_no_body_byte_is_read(tmp_path, monkeypatch):
    h = _install(monkeypatch, [(200, {"ETag": ETAG}, b"x" * 5000)])
    dest = tmp_path / "d"
    r = https_get(KEV_JSON, dest=dest, max_bytes=1 << 20, condition=COND)
    assert r.unchanged is True and r.status == 200 and r.byte_size == 0
    assert h.responses[0].reads == 0 and not dest.exists()


def test_a_200_with_another_etag_is_a_full_download_that_reports_its_validators(tmp_path, monkeypatch):
    _install(monkeypatch, [(200, {"ETag": '"new"', "Last-Modified": LM}, b"body")])
    dest = tmp_path / "d"
    r = https_get(KEV_JSON, dest=dest, max_bytes=1024, condition=COND)
    assert r.unchanged is False and dest.read_bytes() == b"body"
    assert r.etag == '"new"' and r.last_modified == LM


def test_a_condition_never_sends_an_unclean_value(tmp_path, monkeypatch):
    h = _install(monkeypatch, [(200, {}, b"body")])
    https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024,
              condition=Validators(etag='"a"\r\nX-Evil: 1', last_modified="soon"))
    assert "if-none-match" not in h.headers[0] and "if-modified-since" not in h.headers[0]
    assert "x-evil" not in h.headers[0]


# pen pin 2: redirects (EPSS's stable URL -> a dated file)
def _redirect_to(target):
    def first(req):
        return _response(req, status=302, headers={"Location": target})
    return first


DATED = "https://epss.empiricalsecurity.com/epss_scores-2026-12-03.csv.gz"
DATED_NEXT = "https://epss.empiricalsecurity.com/epss_scores-2026-12-04.csv.gz"


def test_a_same_host_redirect_keeps_the_condition_and_its_304_counts(tmp_path, monkeypatch):
    # r1 (safety r0 SHOULD-1): the condition goes to the URL whose response gave the validators (the dated file)
    h = _install(monkeypatch, [_redirect_to(DATED), (304, {}, b"")])
    r = https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))
    assert r.unchanged is True
    assert "if-none-match" not in h.headers[0] and "if-modified-since" not in h.headers[0]
    assert h.headers[1]["if-none-match"] == ETAG and h.headers[1]["if-modified-since"] == LM


def test_r1_a_304_from_the_stable_url_itself_is_an_error(tmp_path, monkeypatch):
    # safety r0 SHOULD-1: the stable URL answering 304 for the dated file's validators would freeze EPSS for 7 days
    h = _install(monkeypatch, [(304, {}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))
    assert "if-none-match" not in h.headers[0] and "if-modified-since" not in h.headers[0]


def test_r1_a_redirect_to_a_new_dated_file_sends_no_condition(tmp_path, monkeypatch):
    h = _install(monkeypatch, [_redirect_to(DATED_NEXT), (200, {"ETag": ETAG}, b"new day")])
    dest = tmp_path / "d"
    r = https_get(EPSS_CURRENT, dest=dest, max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))
    assert "if-none-match" not in h.headers[1] and "if-modified-since" not in h.headers[1]
    assert r.unchanged is False and dest.read_bytes() == b"new day" and r.final_url == DATED_NEXT


def test_r1_a_304_on_a_new_dated_file_is_an_error(tmp_path, monkeypatch):
    _install(monkeypatch, [_redirect_to(DATED_NEXT), (304, {}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))


def test_r1_check_a_304_from_the_stable_url_itself_is_an_error(monkeypatch):
    _install(monkeypatch, [(304, {}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_check(EPSS_CURRENT, condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED), timeout=30.0,
                    deadline_at=None)


@pytest.mark.parametrize("sent_back", ['"other"', 'W/"other"'])
def test_r1_a_304_carrying_another_etag_is_an_error(tmp_path, monkeypatch, sent_back):
    # safety r0 nit 5
    _install(monkeypatch, [(304, {"ETag": sent_back}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, condition=COND)


def test_r1_a_304_carrying_the_weak_form_of_the_stored_etag_counts(tmp_path, monkeypatch):
    _install(monkeypatch, [(304, {"ETag": "W/" + ETAG}, b"")])
    assert https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, condition=COND).unchanged is True


def test_pen_pin_a_redirect_to_another_allowed_host_drops_the_condition(tmp_path, monkeypatch):
    other = KEV_LICENSE          # www.cisa.gov: on the allow-list, another host
    h = _install(monkeypatch, [_redirect_to(other), lambda req: _response(req, body=b"full", url=other)])
    dest = tmp_path / "d"
    r = https_get(EPSS_CURRENT, dest=dest, max_bytes=1024, condition=COND)
    assert h.urls == [EPSS_CURRENT, other]
    assert "if-none-match" not in h.headers[1] and "if-modified-since" not in h.headers[1]
    assert r.unchanged is False and dest.read_bytes() == b"full"


def test_pen_pin_a_304_from_another_host_never_counts(tmp_path, monkeypatch):
    other = KEV_LICENSE
    _install(monkeypatch, [_redirect_to(other), lambda req: _response(req, status=304, url=other)])
    dest = tmp_path / "d"
    with pytest.raises(HttpError, match="304"):
        https_get(EPSS_CURRENT, dest=dest, max_bytes=1024, condition=COND)
    assert not dest.exists()


def test_an_etag_from_another_host_never_counts(tmp_path, monkeypatch):
    other = KEV_LICENSE
    _install(monkeypatch, [_redirect_to(other),
                           lambda req: _response(req, headers={"ETag": ETAG}, body=b"full", url=other)])
    dest = tmp_path / "d"
    r = https_get(EPSS_CURRENT, dest=dest, max_bytes=1024, condition=COND)
    assert r.unchanged is False and dest.read_bytes() == b"full"


def test_a_redirect_off_the_allow_list_is_refused_as_today(tmp_path, monkeypatch):
    h = _install(monkeypatch, [_redirect_to("https://example.com/x")])
    with pytest.raises(UrlNotAllowedError):
        https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024, condition=COND)
    assert h.urls == [EPSS_CURRENT]


def test_the_condition_keeps_tls_verification(tmp_path, monkeypatch):
    h = _install(monkeypatch, [(304, {}, b"")])
    https_get(KEV_JSON, dest=tmp_path / "d", max_bytes=1024, condition=COND)
    assert h.context.check_hostname is True and h.context.verify_mode == ssl.CERT_REQUIRED


# --- https_check / https_get_bytes: read-only probes -----------------------------------------------------------------

def test_check_a_304_is_unchanged(monkeypatch):
    _install(monkeypatch, [(304, {}, b"")])
    assert https_check(KEV_JSON, condition=COND, timeout=30, deadline_at=None).unchanged is True


def test_check_a_200_is_changed_and_no_body_byte_is_read(monkeypatch, tmp_path):
    h = _install(monkeypatch, [(200, {"ETag": '"new"'}, b"x" * 5000)])
    before = sorted(tmp_path.rglob("*"))
    r = https_check(KEV_JSON, condition=COND, timeout=30, deadline_at=None)
    assert r.unchanged is False and r.byte_size == 0 and h.responses[0].reads == 0
    assert sorted(tmp_path.rglob("*")) == before


def test_check_a_200_with_the_stored_etag_is_unchanged(monkeypatch):
    _install(monkeypatch, [(200, {"ETag": ETAG}, b"x")])
    assert https_check(KEV_JSON, condition=COND, timeout=30, deadline_at=None).unchanged is True


def test_pen_pin_check_a_304_without_a_condition_is_an_error(monkeypatch):
    _install(monkeypatch, [(304, {}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_check(KEV_JSON, condition=None, timeout=30, deadline_at=None)


def test_check_refuses_a_url_off_the_templates():
    with pytest.raises(UrlNotAllowedError):
        https_check("https://www.cisa.gov/other.json", condition=COND, timeout=30, deadline_at=None)


def test_check_a_redirect_to_another_host_drops_the_condition_and_its_304_is_an_error(monkeypatch):
    h = _install(monkeypatch, [_redirect_to(KEV_LICENSE), lambda req: _response(req, status=304, url=KEV_LICENSE)])
    with pytest.raises(HttpError, match="304"):
        https_check(EPSS_CURRENT, condition=COND, timeout=30, deadline_at=None)
    assert "if-none-match" not in h.headers[1]


def test_check_past_its_deadline_makes_no_request(monkeypatch):
    h = _install(monkeypatch, [(304, {}, b"")])
    monkeypatch.setattr(http, "_monotonic", lambda: 100.0)
    with pytest.raises(DeadlineExceededError):
        https_check(KEV_JSON, condition=COND, timeout=30, deadline_at=99.0)
    assert h.urls == []


def test_get_bytes_reads_into_memory_capped(monkeypatch, tmp_path):
    _install(monkeypatch, [(200, {}, b"lastModifiedDate:x\r\n")])
    before = sorted(tmp_path.rglob("*"))
    url = NVD_FEED_META.format(name="2024")
    assert https_get_bytes(url, max_bytes=4096, timeout=30, deadline_at=None) == b"lastModifiedDate:x\r\n"
    assert sorted(tmp_path.rglob("*")) == before
    _install(monkeypatch, [(200, {}, b"x" * 5000)])
    with pytest.raises(http.SizeLimitError):
        https_get_bytes(url, max_bytes=4096, timeout=30, deadline_at=None)


def test_get_bytes_never_sends_the_nvd_key(monkeypatch):
    h = _install(monkeypatch, [(200, {}, b"x")])
    https_get_bytes(NVD_FEED_META.format(name="2024"), max_bytes=4096, timeout=30, deadline_at=None)
    assert not any(k.lower() == "apikey" for k in h.headers[0])


# --- the store: validators beside the meta row ------------------------------------------------------------------------

def _meta(feed="kev", url=KEV_JSON, *, etag=ETAG, lm=LM, at=NOW - timedelta(days=1)):
    return FeedMeta(feed=feed, source_url=url, retrieved_at=at.isoformat(), last_modified="x",
                    content_sha256="0" * 64, byte_size=1, license_name="L", attribution="A",
                    etag=etag, http_last_modified=lm)


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "kb" / "vulnkb.sqlite")
    s.initialize()
    yield s
    s.close()


def test_the_validator_is_kept_and_read_back(store):
    store.set_meta(_meta())
    assert store.condition("kev", KEV_JSON, now=NOW) == Validators(etag=ETAG, last_modified=LM)
    got = store.get_meta("kev")
    assert got.etag == ETAG and got.http_last_modified == LM


def test_no_meta_row_no_condition(store):
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_pen_pin_a_validator_without_its_meta_row_gives_no_condition(store):
    store.set_meta(_meta())
    store._db.execute("DELETE FROM meta WHERE feed = 'kev'")          # an orphan validator (not reachable by the API)
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_pen_pin_a_validator_for_another_url_gives_no_condition(store):
    store.set_meta(_meta(url=KEV_LICENSE))
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_delete_meta_drops_the_validator(store):
    store.set_meta(_meta())
    store.delete_meta("kev")
    assert store.condition("kev", KEV_JSON, now=NOW) is None
    assert store._db.execute("SELECT COUNT(*) FROM validators").fetchone()[0] == 0


def test_a_meta_row_without_validators_clears_the_old_ones(store):
    store.set_meta(_meta())
    store.set_meta(_meta(etag=None, lm=None))
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_unclean_validators_are_not_stored(store):
    store.set_meta(_meta(etag="no-quotes", lm="later"))
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_r1_unclean_validators_never_reach_the_table(store):
    # safety r0 M22: cleaned on write, not only on read
    store.set_meta(_meta(etag="no-quotes", lm=LM))
    assert [tuple(r) for r in store._db.execute("SELECT etag, last_modified FROM validators")] == [(None, LM)]
    store.set_meta(_meta(etag=ETAG, lm="later"))
    assert [tuple(r) for r in store._db.execute("SELECT etag, last_modified FROM validators")] == [(ETAG, None)]


def test_r1_the_validators_keep_the_url_that_sent_them(store):
    store.set_meta(FeedMeta(**{**_meta("epss", EPSS_CURRENT).__dict__, "validator_url": DATED}))
    assert store.condition("epss", EPSS_CURRENT, now=NOW) == Validators(etag=ETAG, last_modified=LM, at_url=DATED)


def test_r1_validators_from_another_host_are_not_kept(store):
    store.set_meta(FeedMeta(**{**_meta("epss", EPSS_CURRENT).__dict__, "validator_url": KEV_JSON}))
    assert store.condition("epss", EPSS_CURRENT, now=NOW) is None
    assert store._db.execute("SELECT COUNT(*) FROM validators").fetchone()[0] == 0


@pytest.mark.parametrize("age, sent", [(timedelta(days=6, hours=23), True), (timedelta(days=7, seconds=1), False),
                                       (timedelta(days=-2), False)])
def test_a_validator_older_than_seven_days_sends_no_condition(store, age, sent):
    store.set_meta(_meta(at=NOW - age))
    assert (store.condition("kev", KEV_JSON, now=NOW) is not None) is sent


def test_an_unreadable_retrieved_at_sends_no_condition(store):
    store.set_meta(_meta())
    store._db.execute("UPDATE meta SET retrieved_at = 'soon' WHERE feed = 'kev'")
    assert store.condition("kev", KEV_JSON, now=NOW) is None


def test_the_meta_row_and_its_validator_are_one_transaction(store, monkeypatch):
    store.set_meta(_meta(etag='"old"'))
    real = store._db

    class Boom:
        in_transaction = property(lambda self: real.in_transaction)

        def execute(self, sql, *a):
            if "validators" in sql and "INSERT" in sql:
                raise sqlite3.OperationalError("disk full")
            return real.execute(sql, *a)

        def __getattr__(self, name):
            return getattr(real, name)

    monkeypatch.setattr(type(store), "_db", property(lambda self: Boom()))
    newer = FeedMeta(**{**_meta(etag='"new"').__dict__, "retrieved_at": NOW.isoformat(), "content_sha256": "1" * 64})
    with pytest.raises(sqlite3.OperationalError):
        store.set_meta(newer)
    monkeypatch.undo()
    got = store.get_meta("kev")          # r1 (safety r0 M12): the meta row did not move either
    assert got.etag == '"old"' and got.content_sha256 == "0" * 64 and got.retrieved_at == _meta().retrieved_at


def test_an_old_store_without_the_table_reads_no_condition(tmp_path):
    path = tmp_path / "old.sqlite"
    s = VulnStore(path)
    s.initialize()
    s.set_meta(_meta())
    s._db.execute("DROP TABLE validators")
    s.close()
    ro = VulnStore.open_readonly(path)
    try:
        assert ro.condition("kev", KEV_JSON, now=NOW) is None
        assert ro.get_meta("kev").etag is None
    finally:
        ro.close()


# --- the fetchers ---------------------------------------------------------------------------------------------------

FX = Path(__file__).resolve().parent / "fixtures" / "m5b"


def _server(files, calls, *, unchanged=(), etag=ETAG):
    def http_get(url, *, dest, max_bytes, **kw):
        calls.append((url, kw.get("condition")))
        if url in unchanged:
            return HttpGetResult(final_url=url, status=304, last_modified=None, sha256="", byte_size=0,
                                 etag=None, unchanged=True)
        body = files[url]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return HttpGetResult(final_url=url, status=200, last_modified=LM, sha256=hashlib.sha256(body).hexdigest(),
                             byte_size=len(body), etag=etag)
    return http_get


def _kev_files():
    from scanengine.vulnkb.kev import KEV_LICENSE_PARAGRAPH
    return {KEV_JSON: (FX / "kev" / "known_exploited_vulnerabilities.synthetic.json").read_bytes(),
            KEV_LICENSE: (KEV_LICENSE_PARAGRAPH + "\n").encode()}


def test_kev_stores_its_validators_then_sends_them(store, tmp_path):
    calls: list = []
    fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), calls), work_dir=tmp_path / "w")
    assert calls[0] == (KEV_JSON, None)
    assert store.get_meta("kev").etag == ETAG and store.get_meta("kev").http_last_modified == LM
    calls.clear()
    before = store.get_meta("kev")
    meta = fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), calls, unchanged={KEV_JSON}),
                     work_dir=tmp_path / "w")
    assert calls == [(KEV_JSON, Validators(etag=ETAG, last_modified=LM))]       # no licence fetch when unchanged
    assert meta == before and store.get_meta("kev") == before
    assert store.is_kev("CVE-0000-3001")


def test_r1_kev_unchanged_with_a_meta_row_but_no_validator_is_an_error(store, tmp_path):
    # safety r0 M5: pen pin 1's "meta row present, no validator" case at the fetcher
    calls: list = []
    store.set_meta(_meta(etag=None, lm=None))
    before = store.get_meta("kev")
    with pytest.raises(HttpError):
        fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), calls, unchanged={KEV_JSON}),
                  work_dir=tmp_path / "w")
    assert calls == [(KEV_JSON, None)] and store.get_meta("kev") == before


def test_r1_a_failed_epss_import_drops_its_validator(store, tmp_path, monkeypatch):
    # safety r0 nit 6: rows partly replaced + the old validator = a 304 would keep the half table for 7 days
    import gzip
    from scanengine.vulnkb import epss as epss_mod
    files = {EPSS_CURRENT: gzip.compress((FX / "epss" / "epss_scores-synthetic.csv").read_bytes())}
    fetch_epss(store, allow_network=True, http_get=_server(files, []), work_dir=tmp_path / "w")
    assert store.condition("epss", EPSS_CURRENT, now=datetime.now(timezone.utc)) is not None

    def half(fp, s):
        s._db.execute("DELETE FROM epss")        # committed chunks of a replace that then fails
        s._maybe_commit()
        raise ValueError("bad row")

    monkeypatch.setattr(epss_mod, "stream_import_epss_csv", half)
    with pytest.raises(ValueError):
        fetch_epss(store, allow_network=True, http_get=_server(files, [], etag='"new"'), work_dir=tmp_path / "w")
    assert store.condition("epss", EPSS_CURRENT, now=datetime.now(timezone.utc)) is None


def test_r1_epss_keeps_the_dated_url_its_validators_came_from(store, tmp_path):
    import gzip
    files = {EPSS_CURRENT: gzip.compress((FX / "epss" / "epss_scores-synthetic.csv").read_bytes())}
    base = _server(files, [])

    def redirected(url, **kw):
        r = base(url, **kw)
        return HttpGetResult(**{**r.__dict__, "final_url": DATED})

    fetch_epss(store, allow_network=True, http_get=redirected, work_dir=tmp_path / "w")
    assert store.condition("epss", EPSS_CURRENT, now=datetime.now(timezone.utc)).at_url == DATED


def test_r1_an_oval_licence_failure_stops_the_run(store, tmp_path):
    # safety r0 SHOULD-3: one licence try, not one per changed file (base 6b5c5fa0: 1 request)
    files, calls = _oval_files(), []
    inner = _server(files, calls)

    def http_get(url, **kw):
        if url == OVAL_LICENSE:
            calls.append((url, None))
            raise HttpError("http 503")
        return inner(url, **kw)

    with pytest.raises(HttpError):
        fetch_ubuntu_oval(store, allow_network=True, http_get=http_get, work_dir=tmp_path / "w",
                          releases=("jammy", "noble"))
    assert [u for u, _ in calls] == [OVAL_CVE_BZ2.format(release="jammy"), OVAL_LICENSE]
    assert list(store.iter_meta()) == [] and not list((tmp_path / "w").glob("*.bz2"))


def test_pen_pin_kev_unchanged_without_a_condition_is_an_error(store, tmp_path):
    calls: list = []
    with pytest.raises(HttpError):
        fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), calls, unchanged={KEV_JSON}),
                  work_dir=tmp_path / "w")
    assert store.get_meta("kev") is None


def test_epss_stores_the_http_date_apart_from_the_score_date(store, tmp_path):
    import gzip
    calls: list = []
    files = {EPSS_CURRENT: gzip.compress((FX / "epss" / "epss_scores-synthetic.csv").read_bytes())}
    fetch_epss(store, allow_network=True, http_get=_server(files, calls), work_dir=tmp_path / "w")
    m = store.get_meta("epss")
    assert m.http_last_modified == LM and m.last_modified != LM and m.etag == ETAG
    calls.clear()
    fetch_epss(store, allow_network=True, http_get=_server(files, calls, unchanged={EPSS_CURRENT}),
               work_dir=tmp_path / "w")
    assert calls == [(EPSS_CURRENT, Validators(etag=ETAG, last_modified=LM))]
    assert store.get_meta("epss") == m


def _oval_files(release="jammy"):
    import bz2
    return {OVAL_LICENSE: b"Attribution-ShareAlike 4.0 International\n",
            OVAL_CVE_BZ2.format(release=release): bz2.compress(
                (FX / "oval" / "com.ubuntu.jammy.cve.synthetic.xml").read_bytes()),
            OVAL_USN_BZ2.format(release=release): bz2.compress(
                (FX / "oval" / "com.ubuntu.jammy.usn.synthetic.xml").read_bytes())}


def test_oval_all_unchanged_fetches_no_licence(store, tmp_path):
    files, calls = _oval_files(), []
    fetch_ubuntu_oval(store, allow_network=True, http_get=_server(files, calls), work_dir=tmp_path / "w",
                      releases=("jammy",))
    assert OVAL_LICENSE in [u for u, _ in calls]
    calls.clear()
    before = {m.feed: m for m in store.iter_meta()}
    fetch_ubuntu_oval(store, allow_network=True,
                      http_get=_server(files, calls, unchanged={OVAL_CVE_BZ2.format(release="jammy"),
                                                                OVAL_USN_BZ2.format(release="jammy")}),
                      work_dir=tmp_path / "w", releases=("jammy",))
    assert [u for u, _ in calls] == [OVAL_CVE_BZ2.format(release="jammy"), OVAL_USN_BZ2.format(release="jammy")]
    assert {m.feed: m for m in store.iter_meta()} == before


def test_oval_one_changed_fetches_the_licence_and_imports_only_it(store, tmp_path):
    files, calls = _oval_files(), []
    fetch_ubuntu_oval(store, allow_network=True, http_get=_server(files, calls), work_dir=tmp_path / "w",
                      releases=("jammy",))
    calls.clear()
    usn_before = store.get_meta("oval-jammy-usn")
    fetch_ubuntu_oval(store, allow_network=True,
                      http_get=_server(files, calls, unchanged={OVAL_USN_BZ2.format(release="jammy")}),
                      work_dir=tmp_path / "w", releases=("jammy",))
    assert sorted(u for u, _ in calls) == sorted([OVAL_CVE_BZ2.format(release="jammy"), OVAL_LICENSE,
                                                  OVAL_USN_BZ2.format(release="jammy")])
    assert store.get_meta("oval-jammy-usn") == usn_before


def test_update_kb_records_an_unchanged_feed(tmp_path):
    calls: list = []
    files = {**_kev_files()}
    path = tmp_path / "kb" / "vulnkb.sqlite"
    update.update_kb(store_path=path, allow_network=True, feeds=["kev"], http_get=_server(files, calls))
    r = update.update_kb(store_path=path, allow_network=True, feeds=["kev"],
                         http_get=_server(files, calls, unchanged={KEV_JSON}))
    assert r.ok and any(n == "kev: unchanged" for n in r.notes), r.notes
    assert [(d.url, d.unchanged, d.byte_size) for d in r.downloads] == [(KEV_JSON, True, 0)]


# --- check_kb ---------------------------------------------------------------------------------------------------------

class Net:
    """Stub probe + get_bytes: answers per URL; records calls."""

    def __init__(self, answers=None, meta=None, clock=None):
        self.answers, self.meta, self.calls, self.clock = answers or {}, meta or {}, [], clock

    def probe(self, url, *, condition, timeout, deadline_at):
        self.calls.append(("probe", url, condition, timeout))
        a = self.answers.get(url, "304")
        if isinstance(a, Exception):
            raise a
        if a == "304":
            if condition is None:
                raise HttpError("http 304 without a condition")
            return HttpGetResult(final_url=url, status=304, last_modified=None, sha256="", byte_size=0,
                                 etag=None, unchanged=True)
        return HttpGetResult(final_url=url, status=200, last_modified=None, sha256="", byte_size=0,
                             etag='"new"', unchanged=False)

    def get_bytes(self, url, *, max_bytes, timeout, deadline_at):
        self.calls.append(("bytes", url, max_bytes, timeout))
        a = self.meta[url]
        if isinstance(a, Exception):
            raise a
        return a


def _kb(tmp_path, feeds=("kev", "epss", "oval", "nvd"), *, at=NOW - timedelta(days=1), validators=True):
    path = tmp_path / "kb" / "vulnkb.sqlite"
    s = VulnStore(path)
    s.initialize()
    e, lm = (ETAG, LM) if validators else (None, None)
    if "kev" in feeds:
        s.set_meta(_meta("kev", KEV_JSON, etag=e, lm=lm, at=at))
    if "epss" in feeds:
        s.set_meta(_meta("epss", EPSS_CURRENT, etag=e, lm=lm, at=at))
    if "oval" in feeds:
        for kind, t in (("cve", OVAL_CVE_BZ2), ("usn", OVAL_USN_BZ2)):
            s.set_meta(_meta(f"oval-jammy-{kind}", t.format(release="jammy"), etag=e, lm=lm, at=at))
    if "nvd" in feeds:
        s.set_meta(FeedMeta(feed="nvd-2024", source_url="x", retrieved_at=at.isoformat(),
                            last_modified="2026-12-01T00:00:00-05:00", content_sha256="ab" * 32, byte_size=1,
                            license_name="L", attribution="A"))
    s.close()
    return path


NVD_SAME = b"lastModifiedDate:2026-12-01T00:00:00-05:00\r\nsize:1\r\nsha256:" + b"AB" * 32 + b"\r\n"
NVD_NEW = b"lastModifiedDate:2026-12-03T00:00:00-05:00\r\nsize:1\r\nsha256:" + b"cd" * 32 + b"\r\n"
META_2024 = NVD_FEED_META.format(name="2024")


def _check(path, net, **kw):
    kw.setdefault("ubuntu_releases", ("jammy",))
    kw.setdefault("nvd_names", ["2024"])
    kw.setdefault("now", NOW)
    return update.check_kb(store_path=path, allow_network=True, probe=net.probe, get_bytes=net.get_bytes,
                           sleeper=lambda s: None, **kw)


def test_check_needs_allow_network():
    with pytest.raises(http.NetworkDisabledError):
        update.check_kb(store_path=Path("/nonexistent"), probe=None, get_bytes=None)


def test_check_nothing_changed_exits_10(tmp_path):
    path = _kb(tmp_path)
    r = _check(path, Net(meta={META_2024: NVD_SAME}))
    assert r.exit_code == 10 and r.changed == [] and r.errors == []
    assert r.lines == ["kev: unchanged (304)", "epss: unchanged (304)", "oval-jammy-cve: unchanged (304)",
                       "oval-jammy-usn: unchanged (304)", "nvd-2024: unchanged (.meta matches)", "changed: none"]


def test_check_one_changed_exits_0_and_names_its_feed(tmp_path):
    path = _kb(tmp_path)
    net = Net(answers={OVAL_USN_BZ2.format(release="jammy"): "200"}, meta={META_2024: NVD_NEW})
    r = _check(path, net)
    assert r.exit_code == 0 and r.changed == ["oval", "nvd"]
    assert "oval-jammy-usn: changed (the server sent the file)" in r.lines
    assert "nvd-2024: changed (.meta differs)" in r.lines and r.lines[-1] == "changed: oval,nvd"


def test_check_sends_the_stored_condition_with_30s_per_request(tmp_path):
    path = _kb(tmp_path, feeds=("kev",))
    net = Net()
    _check(path, net, feeds=["kev"])
    assert net.calls == [("probe", KEV_JSON, Validators(etag=ETAG, last_modified=LM), 30.0)]


def test_check_a_feed_not_in_the_store_is_changed_without_a_request(tmp_path):
    path = _kb(tmp_path, feeds=("kev",))
    net = Net()
    r = _check(path, net, feeds=["kev", "epss"])
    assert "epss: changed (not in the store)" in r.lines and r.changed == ["epss"] and r.exit_code == 0
    assert [c[1] for c in net.calls] == [KEV_JSON]


def test_check_no_validator_or_a_stale_one_is_changed_without_a_request(tmp_path):
    net = Net()
    r = _check(_kb(tmp_path / "a", feeds=("kev",), validators=False), net, feeds=["kev"])
    assert r.lines[0] == "kev: changed (no validator stored)" and net.calls == []
    r = _check(_kb(tmp_path / "b", feeds=("kev",), at=NOW - timedelta(days=8)), net, feeds=["kev"])
    assert r.lines[0] == "kev: changed (validator older than 7 days)" and net.calls == []


def test_check_error_wins(tmp_path):
    path = _kb(tmp_path)
    net = Net(answers={KEV_JSON: "200", EPSS_CURRENT: HttpError("http 500 for x")}, meta={META_2024: NVD_SAME})
    r = _check(path, net)
    assert r.exit_code == 1 and "epss: error: HttpError" in r.lines and r.errors == ["epss"]
    assert all("http 500" not in line for line in r.lines)          # the type, never the message (no URL, no key)


def test_check_a_missing_store_is_an_error_and_creates_nothing(tmp_path):
    r = _check(tmp_path / "kb" / "vulnkb.sqlite", Net())
    assert r.exit_code == 1 and list(tmp_path.iterdir()) == []


def _snapshot(root: Path):
    return {p: (p.read_bytes(), os.stat(p).st_mtime_ns) for p in sorted(root.rglob("*")) if p.is_file()}


def test_check_writes_nothing(tmp_path):
    path = _kb(tmp_path)
    before = _snapshot(tmp_path)
    r = _check(path, Net(answers={KEV_JSON: "200"}, meta={META_2024: NVD_NEW}))
    assert r.exit_code == 0
    assert _snapshot(tmp_path) == before


def test_check_reads_an_old_store_without_the_validators_table(tmp_path):
    path = _kb(tmp_path, feeds=("kev",))
    con = sqlite3.connect(path)
    con.execute("DROP TABLE validators")
    con.commit()
    con.close()
    before = _snapshot(tmp_path)
    r = _check(path, Net(), feeds=["kev"])
    assert r.lines[0] == "kev: changed (no validator stored)" and _snapshot(tmp_path) == before


def test_check_reads_nvd_meta_in_memory_capped(tmp_path):
    path = _kb(tmp_path, feeds=("nvd",))
    net = Net(meta={META_2024: NVD_SAME})
    _check(path, net, feeds=["nvd"])
    assert net.calls == [("bytes", META_2024, 4096, 30.0)]


def test_check_has_one_total_deadline(tmp_path):
    path = _kb(tmp_path)
    t = {"now": 0.0}

    class Slow(Net):
        def probe(self, url, **kw):
            t["now"] += 200.0
            return super().probe(url, **kw)

    net = Slow(meta={META_2024: NVD_SAME})
    r = _check(path, net, clock=lambda: t["now"])
    assert r.exit_code == 1
    assert r.lines[:2] == ["kev: unchanged (304)", "epss: unchanged (304)"]
    assert "oval-jammy-cve: error: deadline" in r.lines and "nvd-2024: error: deadline" in r.lines
    assert len([c for c in net.calls if c[0] == "probe"]) == 2


def test_check_the_last_request_gets_only_what_is_left(tmp_path):
    path = _kb(tmp_path, feeds=("kev", "epss"))
    t = {"now": 0.0}

    class Slow(Net):
        def probe(self, url, **kw):
            out = super().probe(url, **kw)
            t["now"] += 285.0
            return out

    net = Slow()
    _check(path, net, feeds=["kev", "epss"], clock=lambda: t["now"])
    assert [c[3] for c in net.calls] == [30.0, 15.0]


def test_check_the_nvd_wait_counts_against_the_deadline(tmp_path):
    path = _kb(tmp_path, feeds=("nvd",))
    s = VulnStore(path)
    s.initialize()
    s.set_meta(FeedMeta(feed="nvd-2025", source_url="x", retrieved_at=NOW.isoformat(),
                        last_modified="2026-12-01T00:00:00-05:00", content_sha256="ab" * 32, byte_size=1,
                        license_name="L", attribution="A"))
    s.close()
    t = {"now": 0.0}
    waits = []

    def sleeper(s):
        waits.append(s)
        t["now"] += s

    net = Net(meta={NVD_FEED_META.format(name=n): NVD_SAME for n in ("2024", "2025")})
    r = update.check_kb(store_path=path, allow_network=True, probe=net.probe, get_bytes=net.get_bytes,
                        sleeper=sleeper, clock=lambda: t["now"], now=NOW, nvd_names=["2024", "2025"],
                        feeds=["nvd"], deadline_s=3.0)
    assert r.exit_code == 1 and "nvd-2025: error: deadline" in r.lines
    assert sum(waits) <= 3.0


# --- the CLI ----------------------------------------------------------------------------------------------------------

def test_cli_check_without_the_consent_flag_makes_no_call(tmp_path, monkeypatch, capsys):
    def boom(**_k):
        raise AssertionError("check_kb must not be called")

    monkeypatch.setattr(cli, "check_kb", boom)
    assert cli.main(["update", "--check", "--store", str(tmp_path / "kb.sqlite")]) == 2
    assert "no network call made" in capsys.readouterr().err
    assert not (tmp_path / "kb.sqlite").exists()


def test_cli_check_with_download_is_a_usage_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "check_kb", lambda **_k: (_ for _ in ()).throw(AssertionError("no")))
    assert cli.main(["update", "--check", "--download", cli.CONFIRM_FLAG, "--store", str(tmp_path / "k")]) == 2


def test_cli_check_prints_the_lines_and_returns_the_code(tmp_path, monkeypatch, capsys):
    path = _kb(tmp_path, feeds=("kev",))
    net = Net(answers={KEV_JSON: "200"})
    real = update.check_kb
    monkeypatch.setattr(cli, "check_kb", lambda **kw: real(probe=net.probe, get_bytes=net.get_bytes, now=NOW, **kw))
    rc = cli.main(["update", "--check", cli.CONFIRM_FLAG, "--feeds", "kev", "--store", str(path)])
    out = capsys.readouterr().out
    assert rc == 0 and out.splitlines() == ["kev: changed (the server sent the file)", "changed: kev"]


def test_scan_update_kb_has_the_check(tmp_path, monkeypatch, capsys):
    from scanengine import cli as scan_cli
    monkeypatch.setattr(cli, "check_kb", lambda **_k: (_ for _ in ()).throw(AssertionError("no")))
    assert scan_cli.main(["update-kb", "--check", "--store", str(tmp_path / "kb.sqlite")]) == 2
    assert "no network call made" in capsys.readouterr().err


def test_check_refuses_a_store_with_an_unfinished_wal(tmp_path):
    path = _kb(tmp_path, feeds=("kev",))
    Path(str(path) + "-wal").write_bytes(b"x" * 64)
    before = _snapshot(tmp_path)
    r = _check(path, Net(), feeds=["kev"])
    assert r.exit_code == 1 and r.lines[0] == "store: error: OperationalError" and _snapshot(tmp_path) == before


def test_r1_check_follows_a_symlinked_store_to_its_wal(tmp_path):
    # safety r0 SHOULD-2: SQLite keeps the -wal beside the target, not beside the link
    path = _kb(tmp_path, feeds=("kev",))
    link = tmp_path / "link.sqlite"
    link.symlink_to(path)
    Path(str(path) + "-wal").write_bytes(b"x" * 64)
    r = _check(link, Net(), feeds=["kev"])
    assert r.exit_code == 1 and r.lines[0] == "store: error: OperationalError"


def test_r1_check_refuses_a_store_with_a_leftover_rollback_journal(tmp_path):
    path = _kb(tmp_path, feeds=("kev",))
    Path(str(path) + "-journal").write_bytes(b"x" * 64)
    r = _check(path, Net(), feeds=["kev"])
    assert r.exit_code == 1 and r.lines[0] == "store: error: OperationalError"


# --- r2 (critical r1 N1-N4) ---------------------------------------------------------------------------------------------

def test_r2_a_304_from_a_hop_after_the_one_that_carried_the_condition_is_an_error(tmp_path, monkeypatch):
    # N1: S -> D1 (carries the condition) -> D1b answers 304: not the hop that carried it
    later = "https://epss.empiricalsecurity.com/epss_scores-2026-12-03b.csv.gz"
    h = _install(monkeypatch, [_redirect_to(DATED), _redirect_to(later), (304, {}, b"")])
    with pytest.raises(HttpError, match="304"):
        https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))
    assert h.headers[1]["if-none-match"] == ETAG and "if-none-match" not in h.headers[2]


def test_r2_an_at_url_on_another_allowed_host_gets_no_condition(tmp_path, monkeypatch):
    # N2: even redirected to exactly that URL, another host never receives the condition
    other = KEV_LICENSE
    h = _install(monkeypatch, [_redirect_to(other), lambda req: _response(req, body=b"full", url=other)])
    r = https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
                  condition=Validators(etag=ETAG, last_modified=LM, at_url=other))
    assert "if-none-match" not in h.headers[1] and "if-modified-since" not in h.headers[1] and not r.unchanged


def test_r2_a_hop_back_to_the_first_host_gets_no_condition(tmp_path, monkeypatch):
    # N3: A -> B -> A: once the chain left the host, the condition is not sent again
    h = _install(monkeypatch, [_redirect_to(KEV_LICENSE), _redirect_to(DATED),
                               lambda req: _response(req, body=b"full", url=DATED)])
    https_get(EPSS_CURRENT, dest=tmp_path / "d", max_bytes=1024,
              condition=Validators(etag=ETAG, last_modified=LM, at_url=DATED))
    assert all("if-none-match" not in x and "if-modified-since" not in x for x in h.headers)


def test_r2_a_failed_oval_import_drops_its_validator(store, tmp_path, monkeypatch):
    # N4: OVAL rows are committed before set_meta; a 0-row file must not leave a validator behind
    from scanengine.vulnkb import oval as oval_mod
    files = _oval_files()
    fetch_ubuntu_oval(store, allow_network=True, http_get=_server(files, []), work_dir=tmp_path / "w",
                      releases=("jammy",))
    now = datetime.now(timezone.utc)
    assert store.condition("oval-jammy-cve", OVAL_CVE_BZ2.format(release="jammy"), now=now) is not None
    monkeypatch.setattr(oval_mod, "stream_import_oval_xml", lambda *a, **k: 0)
    with pytest.raises(Exception):
        fetch_ubuntu_oval(store, allow_network=True, http_get=_server(files, [], etag='"new"'),
                          work_dir=tmp_path / "w", releases=("jammy",))
    assert store.condition("oval-jammy-cve", OVAL_CVE_BZ2.format(release="jammy"), now=now) is None


def test_r2_a_failed_kev_import_drops_its_validator(store, tmp_path, monkeypatch):
    # N4: KEV
    from scanengine.vulnkb import kev as kev_mod
    fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), []), work_dir=tmp_path / "w")
    now = datetime.now(timezone.utc)
    assert store.condition("kev", KEV_JSON, now=now) is not None

    def boom(*a, **k):
        raise ValueError("bad json")

    monkeypatch.setattr(kev_mod, "import_kev_json", boom)
    with pytest.raises(ValueError):
        fetch_kev(store, allow_network=True, http_get=_server(_kev_files(), [], etag='"new"'), work_dir=tmp_path / "w")
    assert store.condition("kev", KEV_JSON, now=now) is None and store.is_kev("CVE-0000-3001")
