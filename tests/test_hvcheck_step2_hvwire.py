"""HYPERVISOR-CHECK-30N step 2b (plan v4 §2 limits, §10): `scanengine/hvwire.py`, the one-shot wire read only the guard
calls. One TCP connection, one TLS handshake (TLS 1.2+, no SNI, no ticket, certificate not verified but its DER kept), one
write of exactly the request, an answer parsed by http.client under a 64 KiB cap and a wall clock. Every failure is named
in `Answer.error`; nothing raises out of it. Every server here is a local test server on 127.0.0.1 with a throwaway
self-signed certificate (made by the openssl CLI in tmp_path): no real host, no real answer."""
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

from scanengine import hvwire

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI for a test certificate")
REQ = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\nUser-Agent: t\r\n\r\n"


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("cert")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                    "/CN=login.example.test/O=Example Org", "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem")],
                   check=True, capture_output=True)
    return d / "c.pem", d / "k.pem"


class Server:
    """One listening socket on 127.0.0.1. `script(conn)` answers each connection; it counts connections, handshakes and
    what each sent."""

    def __init__(self, cert, script, tls=True):
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(8)
        self.port = self.lsock.getsockname()[1]
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*map(str, cert))
        self.script, self.tls = script, tls
        self.connections, self.handshakes, self.received, self.sni = 0, 0, [], []
        self.ctx.sni_callback = lambda s, name, c: self.sni.append(name)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.lsock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            conn.settimeout(5)
            if self.tls:
                conn = self.ctx.wrap_socket(conn, server_side=True)
                self.handshakes += 1
            self.script(self, conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def read_request(self, conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        self.received.append(data)
        return data

    def close(self):
        self.lsock.close()


def answer_with(raw):
    def script(srv, conn):
        srv.read_request(conn)
        conn.sendall(raw)
    return script


@pytest.fixture
def serve(cert):
    made = []

    def make(script, tls=True):
        s = Server(cert, script, tls)
        made.append(s)
        return s
    yield make
    for s in made:
        s.close()


def go(srv, **kw):
    return hvwire.exchange("127.0.0.1", srv.port, REQ, **kw)


def test_a_complete_answer_is_read_once_over_one_connection_and_one_handshake(serve):
    srv = serve(answer_with(b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\n"
                            b"Content-Length: 5\r\n\r\nhello"))
    a = go(srv)
    assert a.error is None and (a.version, a.status, a.body) == (11, 404, b"hello"), a
    assert ("Server", "nginx") in a.headers
    assert a.writes == 1 and srv.received == [REQ]
    assert srv.connections == 1 and srv.handshakes == 1
    assert srv.sni == [None]                                   # no SNI
    assert b"login.example.test" in a.cert_der


def test_a_chunked_answer_and_a_close_delimited_one_are_complete(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
    assert (go(srv).error, go(srv).body) == (None, b"abc")
    srv = serve(answer_with(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nto the close"))
    a = go(srv)
    assert (a.error, a.version, a.body) == (None, 10, b"to the close")


def test_a_closed_port_is_refused(serve):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert hvwire.exchange("127.0.0.1", port, REQ).error == "refused"


def test_plain_http_on_the_tls_port_is_a_tls_failure_and_never_retried_in_plain(serve):
    def plain(srv, conn):                  # a plain server answers the TLS hello with an HTTP 400, as a real one does
        srv.received.append(conn.recv(4096))
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
    srv = serve(plain, tls=False)
    a = go(srv)
    assert a.error == "tls" and a.writes == 0 and srv.connections == 1


def test_tls_then_a_close_is_no_http(serve):
    srv = serve(lambda s, conn: s.read_request(conn))
    assert go(srv).error == "no_http"


class _Ticks:
    """hvwire's own clock, injected (NEXT 573): `monotonic` takes one fixed step per call, so the read's wall is
    reached after a fixed number of reads and a loaded machine cannot stretch it. The old `time.monotonic() - t <
    2.5` bounds failed at 2.6 s under load: the 1.0 s wall had passed on the real clock but the process was not
    scheduled to notice it, and how long that takes is load's business, not the product's."""

    def __init__(self, step: float = 0.1):
        self.now, self.step = 1000.0, step

    def monotonic(self) -> float:
        now, self.now = self.now, self.now + self.step
        return now


class _RecordTimeouts:
    """Every timeout the read gives its own sockets, recorded at settimeout and filtered to the sockets its register
    hook is shown (NEXT 573 r1): a blocking recv's real bound is its socket's timeout, so the pin holds on a loaded
    machine, where `seconds` (a count of injected clock reads) says nothing about the real wait. `values()` is the
    last registered socket's list: the socket the final wait blocks on."""

    def __init__(self, monkeypatch):
        self._by_sock = []                                   # [(sock, [values])], in registration order
        real = socket.socket.settimeout

        def settimeout(sock, value):
            for watched, values in self._by_sock:
                if watched is sock:
                    values.append(value)
                    break
            real(sock, value)
        monkeypatch.setattr(socket.socket, "settimeout", settimeout)

    def register(self, sock):
        if not any(watched is sock for watched, _ in self._by_sock):
            self._by_sock.append((sock, []))
        return True

    def values(self):
        return self._by_sock[-1][1] if self._by_sock else []


def test_tls_then_silence_is_a_timeout_within_the_wall(serve, monkeypatch):
    """The server sends nothing after the handshake: the read is cut at the wall (its own clock, injected), never
    waits for the server's silence to end. NEXT 573 r1: the timeouts the read gives its own sockets are recorded
    too, and the largest is within the wall, so no real recv can outlast it however loaded the machine is. NEXT 573k:
    the server is held silent until this test releases it, so a server close can never end the read first."""
    monkeypatch.setattr(hvwire, "time", _Ticks())
    release = threading.Event()

    def silent(srv, conn):
        release.wait(60)                                 # no server read: its 5 s conn timeout could close first

    srv = serve(silent)
    watch = _RecordTimeouts(monkeypatch)
    try:
        a = go(srv, wall_s=1.0, register=watch.register)
    finally:
        release.set()
    assert a.error == "timeout", a
    assert a.seconds <= 1.2, a.seconds                  # its own clock: the wall passed, no more than a step beyond
    assert watch.values() and max(watch.values()) <= 1.0, watch.values()


def test_a_slow_drip_is_cut_at_the_wall(serve, monkeypatch):
    """A server that drips its body is cut at the read's wall (its own clock, injected), not when its drip ends: the
    status line and the first bytes are taken, the rest of the body is not. NEXT 573k: the drip runs until this test
    releases it and a watchdog is the hang ceiling, so a starved read cannot outrun the drip; "the drip was still
    running when exchange() returned" is the pin, never a count of a real-time drip."""
    monkeypatch.setattr(hvwire, "time", _Ticks())
    release, finished = threading.Event(), threading.Event()

    def drip(s, conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        try:
            while not release.is_set():
                try:
                    conn.sendall(b"x")
                except OSError:
                    pass                       # the read is gone at its wall: keep dripping until the test releases
                time.sleep(0.02)
        finally:
            finished.set()

    srv = serve(drip)
    watchdog = threading.Timer(10.0, release.set)      # hang ceiling: no wall means a red test, never a hung suite
    watchdog.start()
    try:
        a = go(srv, wall_s=1.0)
        still_dripping = not finished.is_set()          # the server had not stopped by itself when exchange() returned
    finally:
        release.set()
        watchdog.cancel()
    assert a.error == "timeout", a
    assert a.seconds <= 1.2, a.seconds                  # its own clock: the wall passed, no more than a step beyond
    assert still_dripping, "the drip had stopped by the time exchange() returned"


def test_a_partial_body_is_incomplete(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly ten.."))
    assert go(srv).error == "incomplete"


def test_over_the_cap_is_too_large(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n" + b"a" * 70000))
    a = go(srv)
    assert a.error == "too_large" and a.bytes_read <= hvwire.CAP + 1


@pytest.mark.parametrize("raw", [b"SSH-2.0-OpenSSH_9.6\r\n", b"\x00\x01\x02\x03binary\r\n\r\n",
                                 b"HTTP/2.0 200 OK\r\n\r\n", b"HTTP/1.1 abc OK\r\n\r\n"])
def test_a_garbage_answer_is_garbage(serve, raw):
    srv = serve(answer_with(raw))
    assert go(srv).error == "garbage"


def test_a_redirect_is_returned_never_followed(serve):
    srv = serve(answer_with(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:1/x\r\nContent-Length: 0\r\n\r\n"))
    a = go(srv)
    assert (a.error, a.status, srv.connections) == (None, 302, 1)


def test_the_tls_context_is_tls12_plus_unverified_and_ticketless():
    ctx = hvwire._tls_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_NONE and ctx.check_hostname is False
    assert ctx.options & ssl.OP_NO_TICKET
    assert ctx.options & ssl.OP_NO_RENEGOTIATION                    # review de5fe250 S1: one handshake


def test_register_sees_every_socket_and_a_shutdown_stops_the_read(serve):
    """The guard registers each socket so Stop can shut it down mid-read. NEXT 573 r1: the server is held silent
    until this test releases it, so a read that missed the shutdown has no server close to end it and can only reach
    the wall ("timeout", refused below); the old server slept 4 s and closed, and that close made a missed shutdown
    look like a clean "no_http"."""
    release = threading.Event()
    srv = serve(lambda s, conn: (s.read_request(conn), release.wait(60)))
    seen = []

    def register(sock):
        seen.append(sock)
        threading.Timer(0.3, lambda: _shut(sock)).start()
    try:
        a = go(srv, register=register, unregister=lambda sock: None)
    finally:
        release.set()
    # the shutdown ends the read with one of its named errors: "timeout" is the wall, i.e. the shutdown missed the
    # socket the read actually blocks on (mutant HV3), so it is refused by name.
    assert seen and a.error in ("no_http", "incomplete", "tls", "reset") and a.error != "timeout", a


def _shut(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def test_exchange_never_raises(serve, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("synthetic")
    monkeypatch.setattr(hvwire, "_tls_context", boom)
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\n\r\n"))
    assert go(srv).error == "error"


# --- review de5fe250 M1: a Stop before the connect means no TCP connect at all ---------------------------------------------
def test_a_register_that_says_stopped_means_no_connect(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
    a = go(srv, register=lambda sock: False, unregister=lambda sock: None)
    time.sleep(0.2)
    assert (a.error, a.writes, srv.connections) == ("stopped", 0, 0)


def test_a_stop_between_connect_and_handshake_sends_nothing(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
    calls = []

    def register(sock):                # alive for the first check (before connect), stopped for the one after it
        calls.append(sock)
        return len(calls) == 1
    a = go(srv, register=register, unregister=lambda sock: None)
    time.sleep(0.2)
    assert (a.error, a.writes, srv.handshakes) == ("stopped", 0, 0)


# --- review 4dcda033 SHOULD-1 holes: a real parse that would read a body raw, or drop headers, is garbage -----------------
@pytest.mark.parametrize("te", [b"chunked ", b"chunked\t", b"Chunked2"])
def test_a_transfer_encoding_http_client_does_not_unchunk_is_garbage(serve, te):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: " + te +
                            b"\r\n\r\n9\r\n<html>VMw\r\n6\r\nare ES\r\n9\r\nXi</html>\r\n0\r\n\r\n"))
    assert go(srv).error == "garbage"


def test_a_malformed_header_line_is_garbage(serve):
    import gzip
    body = gzip.compress(b"<html>VMware ESXi</html>")
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Encoding : gzip\r\n"
                            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body))
    assert go(srv).error == "garbage"


def test_a_plain_chunked_answer_still_reads(serve):
    srv = serve(answer_with(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
                            b"3\r\nabc\r\n0\r\n\r\n"))
    a = go(srv)
    assert (a.error, a.body) == (None, b"abc")


# --- review 9ad509af SHOULD-1 / NIT-1: a Content-Length the parsers would read differently is garbage ----------------------
MARK = b"<html>VMware ESXi</html>"


@pytest.mark.parametrize("cl", [[b"6", str(len(MARK)).encode()], [b"+24"], [b"0_6"], [b" 6x"]])
def test_a_content_length_other_parsers_read_differently_is_garbage(serve, cl):
    head = b"".join(b"Content-Length: " + v + b"\r\n" for v in cl)
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + head + b"\r\n" + MARK))
    assert go(srv).error == "garbage"


def test_a_repeated_identical_content_length_still_reads(serve):
    n = str(len(MARK)).encode()
    srv = serve(answer_with(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: " + n +
                            b"\r\nContent-Length: " + n + b"\r\n\r\n" + MARK))
    assert (go(srv).error, go(srv).body) == (None, MARK)


def test_a_204_that_announces_a_body_is_garbage(serve):
    srv = serve(answer_with(b"HTTP/1.1 204 No Content\r\nContent-Length: 24\r\n\r\n" + MARK))
    assert go(srv).error == "garbage"
    srv = serve(answer_with(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
    assert go(srv).error is None
