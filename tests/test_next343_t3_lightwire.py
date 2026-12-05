"""NEXT 343 T3 (spec v6 §2.1, MF8; pen pins 1 and 2): `scanengine/lightwire.py`, the light reads only the guard calls.

- Common: an IPv4 literal only (a name is refused before any socket: no resolution, no SNI); wall clocks as hvwire (connect
  5 s, handshake 5 s, the whole read 10 s); no retry; every failure named; a read never raises; `register(sock)` asked
  before and after the connect (False: stopped, nothing sent).
- ssh: connect, read at most 255 bytes of the identification line, send nothing, close.
- tls: one handshake with the pinned context (TLS_CLIENT, no hostname check, CERT_NONE, TLSv1..TLSv1_3, ALL:@SECLEVEL=0,
  P-256 only); protocol, cipher and the certificate as raw DER, unverified and unparsed. No pin, no tls read.
- http: exactly one `GET / HTTP/1.1` with Host: <ip>, a fixed User-Agent and Connection: close; no redirect followed; a 64 KiB
  cap; status, Server and <title>. https (the same pinned context) only when the caller says so.
`answered` is False when the device gave no answer at all (connect failed, or nothing came back): the guard's N10 rule.
Every server is a local test server on 127.0.0.1 with throwaway certificates made by the openssl CLI in tmp_path."""
import ast
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import warnings
from pathlib import Path

import pytest

from scanengine import lightwire

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI for test certificates")
REPO = Path(__file__).resolve().parents[1]
LOCAL = "127.0.0.1"


def _make_cert(d: Path, bits: int):
    subprocess.run(["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes", "-days", "1", "-subj",
                    f"/CN=device{bits}.example.test/O=Example Org", "-keyout", str(d / f"k{bits}.pem"),
                    "-out", str(d / f"c{bits}.pem")], check=True, capture_output=True)
    return d / f"c{bits}.pem", d / f"k{bits}.pem"


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("lightcerts")
    return {2048: _make_cert(d, 2048), 1024: _make_cert(d, 1024)}


def ctx_modern(certs):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(*map(str, certs[2048]))
    return c


def ctx_tls10(certs):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(*map(str, certs[2048]))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1
    c.set_ciphers("ALL:@SECLEVEL=0")
    return c


def ctx_rsa1024(certs):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.set_ciphers("ALL:@SECLEVEL=0")              # before load_cert_chain, or the 1024-bit key is refused
    c.load_cert_chain(*map(str, certs[1024]))
    return c


class Server:
    """One listening socket on 127.0.0.1; `script(srv, conn)` answers each connection. Counts accepted connections and
    keeps what each client sent and the SNI each handshake carried."""

    def __init__(self, script, ctx=None):
        self.lsock = socket.socket()
        self.lsock.bind((LOCAL, 0))
        self.lsock.listen(8)
        self.port = self.lsock.getsockname()[1]
        self.script, self.ctx = script, ctx
        self.connections, self.handshakes, self.received, self.sni, self.errors = 0, 0, [], [], []
        if ctx is not None:
            ctx.sni_callback = lambda s, name, c: self.sni.append(name)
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
            if self.ctx is not None:
                conn = self.ctx.wrap_socket(conn, server_side=True)
                self.handshakes += 1
            self.script(self, conn)
        except Exception as exc:
            self.errors.append(exc)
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

    def read_rest(self, conn):
        """Everything the client sends until it closes (it must send nothing for ssh)."""
        data = b""
        try:
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        self.received.append(data)

    def close(self):
        self.lsock.close()


@pytest.fixture
def serve():
    made = []

    def make(script, ctx=None):
        s = Server(script, ctx)
        made.append(s)
        return s
    yield make
    for s in made:
        s.close()


def answer_with(raw):
    def script(srv, conn):
        srv.read_request(conn)
        conn.sendall(raw)
    return script


def banner(raw):
    def script(srv, conn):
        conn.sendall(raw)
        srv.read_rest(conn)
    return script


def wait_for(cond, limit=3.0):
    end = time.monotonic() + limit
    while time.monotonic() < end and not cond():
        time.sleep(0.01)
    return cond()


def closed_port():
    s = socket.socket()
    s.bind((LOCAL, 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --- the answer record ------------------------------------------------------------------------------------------------

def test_the_answer_keeps_the_certificate_as_der_and_names_no_parsed_field():
    fields = set(lightwire.LightAnswer.__dataclass_fields__)
    assert {"kind", "error", "answered", "seconds", "bytes_read", "writes", "banner", "protocol", "cipher", "cert_der",
            "scheme", "status", "server", "title", "truncated"} <= fields
    assert not fields & {"subject", "issuer", "not_after", "not_before", "key_type", "key_bits", "expiry", "san"}


def test_the_limits_are_hvwires():
    assert (lightwire.CONNECT_S, lightwire.HANDSHAKE_S, lightwire.WALL_S) == (5.0, 5.0, 10.0)
    assert lightwire.CAP == 64 * 1024 and lightwire.BANNER_CAP == 255


# --- ssh ------------------------------------------------------------------------------------------------------------------

def test_ssh_reads_the_identification_line_and_sends_nothing(serve):
    srv = serve(banner(b"SSH-2.0-OpenSSH_9.6\r\n"))
    a = lightwire.read(LOCAL, srv.port, "ssh")
    assert (a.kind, a.error, a.answered, a.writes) == ("ssh", None, True, 0), a
    assert a.banner == b"SSH-2.0-OpenSSH_9.6\r\n"
    assert wait_for(lambda: srv.received == [b""]), srv.received          # the client sent nothing at all
    assert srv.connections == 1


def test_ssh_stops_at_255_bytes(serve):
    srv = serve(banner(b"A" * 1000))
    a = lightwire.read(LOCAL, srv.port, "ssh")
    assert len(a.banner) == 255 and a.bytes_read == 255 and a.answered and a.writes == 0, a
    assert wait_for(lambda: srv.received == [b""]), srv.received


def test_ssh_keeps_only_the_first_line(serve):
    srv = serve(banner(b"SSH-2.0-dropbear_2014.63\r\nSSH-KEXINIT-bytes-follow"))
    a = lightwire.read(LOCAL, srv.port, "ssh")
    assert a.error is None and a.banner == b"SSH-2.0-dropbear_2014.63\r\n", a


def test_a_silent_ssh_port_is_no_answer_at_the_wall(serve, monkeypatch):
    monkeypatch.setattr(lightwire, "time", _Ticks())     # NEXT 573: its own clock, not a real 1.5 s bound
    release = threading.Event()
    srv = serve(lambda s, conn: release.wait(60))        # NEXT 573k: held silent until this test releases it, so no server
    watch = _RecordTimeouts(monkeypatch)                 # close can end the read before its own timeout does
    try:
        a = lightwire.read(LOCAL, srv.port, "ssh", wall_s=0.3, register=watch.register)
    finally:
        release.set()
    assert a.error == "timeout" and a.answered is False and a.banner == b"", a
    assert a.seconds <= 0.5, a.seconds
    assert watch.values() and max(watch.values()) <= 0.3, watch.values()   # r1: the recv's real timeout is within the wall


def test_an_ssh_port_that_closes_at_once_is_no_answer(serve):
    srv = serve(lambda s, conn: None)
    a = lightwire.read(LOCAL, srv.port, "ssh")
    assert a.error == "no_banner" and a.answered is False, a


def test_a_partial_banner_at_the_wall_is_kept_and_answered(serve, monkeypatch):
    monkeypatch.setattr(lightwire, "time", _Ticks())     # r1 M1: its own clock, so a client stalled after connect
    release = threading.Event()                          # cannot spend the wall before the partial banner is read
    sent = threading.Event()                             # r2 M1: the server's byte is out before the client's read

    def partial(srv, conn):
        conn.sendall(b"SSH-2.0-slow")
        sent.set()                                       # NEXT 573k r2 M1: gate the client on this, not its recv bound
        release.wait(60)                                 # NEXT 573k: the wall ends the read, never a server close

    srv = serve(partial)
    real = lightwire._tcp_socket
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: _GatedSock(real(), sent))
    try:
        a = lightwire.read(LOCAL, srv.port, "ssh", wall_s=0.3)
    finally:
        release.set()
    assert a.error == "incomplete" and a.answered is True and a.banner == b"SSH-2.0-slow", a


# --- http ------------------------------------------------------------------------------------------------------------------

PAGE_BODY = b"<html><head><TITLE> Router\n  Login </TITLE></head><body></body></html>"
PAGE = (b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.35\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n"
        % len(PAGE_BODY) + PAGE_BODY)


def test_the_request_is_exactly_one_get_with_host_user_agent_and_close():
    req = lightwire.request_bytes("192.0.2.7")
    assert req == (b"GET / HTTP/1.1\r\nHost: 192.0.2.7\r\nUser-Agent: " + lightwire.USER_AGENT.encode()
                   + b"\r\nConnection: close\r\n\r\n")
    assert lightwire.USER_AGENT.isascii() and "\r" not in lightwire.USER_AGENT and "\n" not in lightwire.USER_AGENT


def test_http_records_status_server_and_title(serve):
    srv = serve(answer_with(PAGE))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert (a.error, a.answered, a.scheme, a.status, a.writes) == (None, True, "http", 200, 1), a
    assert a.server == "lighttpd/1.4.35" and a.title == "Router Login"
    assert srv.received == [lightwire.request_bytes(LOCAL)] and srv.connections == 1


def test_http_with_no_title_or_server_records_none(serve):
    srv = serve(answer_with(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno"))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert (a.error, a.status, a.server, a.title) == (None, 404, None, None), a


def test_http_stops_at_the_64_kib_cap_and_keeps_what_it_read(serve):
    body = b"<html><title>Big Box</title>" + b"x" * (1024 * 1024)
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nServer: big\r\nContent-Length: %d\r\n\r\n" % len(body) + body))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert a.bytes_read <= lightwire.CAP and a.truncated is True, a
    assert (a.status, a.server, a.title, a.answered) == (200, "big", "Big Box", True)


def test_headers_past_the_cap_are_garbage_and_read_no_further(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nX-Pad: " + b"p" * (200 * 1024) + b"\r\n\r\n"))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert a.error in ("garbage", "too_large") and a.bytes_read <= lightwire.CAP and a.answered, a


class _Ticks:
    """lightwire's own clock, injected (NEXT 573): `monotonic` takes one fixed step per call, so the read's wall is
    reached after a fixed number of reads and a loaded machine cannot stretch it. The old `time.monotonic() - t0 <
    2.0` bound failed at 2.18 s under two -n 8 suites: the 0.6 s wall had passed on the real clock but the process
    was not scheduled to notice it, and how long that takes is load's business, not the product's."""

    def __init__(self, step: float = 0.1):
        self.now, self.step = 1000.0, step

    def monotonic(self) -> float:
        now, self.now = self.now, self.now + self.step
        return now


class _RecordTimeouts:
    """Every timeout the read gives its own sockets, recorded at settimeout and filtered to the sockets its register
    hook is shown (NEXT 573 r1): a blocking recv's real bound is its socket's timeout, so the pin holds on a loaded
    machine, where `seconds` (a count of injected clock reads) says nothing about the real wait. `values()` is the
    last registered socket's list: the socket the final wait blocks on (the TLS socket for a tls/https read)."""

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


class _GatedSock:
    """The real client socket, with every read gated on the server's `sent` event (NEXT 573k r2 M1): a loaded server
    thread can take longer than the client's own recv timeout to accept and send its first byte, and the read then
    failed with an unnamed 'timeout' before the byte was ever due. `sent.wait(60)` is a named hang ceiling, not a pass
    bound: once the server's sendall returns its bytes are in the kernel buffer, so the real recv timeout (the
    0.3/0.5 wall) still bounds everything after it. recv wraps ssh, recv_into wraps http (`_Capped`)."""

    def __init__(self, sock, sent):
        self._sock, self._sent = sock, sent

    def _gate(self):
        if not self._sent.wait(60):
            pytest.fail("the server never set `sent` within 60 s: its sendall was not reached")

    def recv(self, *args, **kwargs):
        self._gate()
        return self._sock.recv(*args, **kwargs)

    def recv_into(self, *args, **kwargs):
        self._gate()
        return self._sock.recv_into(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def test_a_slow_http_server_hits_the_wall_clock(serve, monkeypatch):
    """A server that never ends its headers is cut at the read's wall clock with its status line already taken
    (answered, no status yet), not when the server finally stops. NEXT 573 r1: the server drips until this test
    releases it (a read whose wall is broken ends red at the hang ceiling instead of hanging the suite), and the fake
    wall is long enough that a server thread stalled for seconds before its first byte cannot fail the read.
    NEXT 573k (r1 M3, the same pattern): the ceiling is 60 s (the holds' class) and records that it fired, so a
    starved read fails by that named ceiling, never with a count of a real-time drip."""
    monkeypatch.setattr(lightwire, "time", _Ticks())
    release = threading.Event()

    def drip(srv, conn):
        srv.read_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\n")
        while not release.is_set():
            try:
                conn.sendall(b"X")
            except OSError:
                pass                       # the read is gone at its wall: keep dripping until the test releases
            time.sleep(0.02)

    srv = serve(drip)
    fired = threading.Event()

    def hang_ceiling():
        fired.set()
        release.set()

    watchdog = threading.Timer(60.0, hang_ceiling)     # the holds' class: a named hang ceiling, never a pass bound
    watchdog.start()
    try:
        a = lightwire.read(LOCAL, srv.port, "http", wall_s=6.0)
    finally:
        release.set()
        watchdog.cancel()
    assert not fired.is_set(), ("hang ceiling 60 s fired before read() returned: the read did not reach its 6 s "
                                "wall (the drip was still running)")
    assert a.error == "timeout" and a.answered is True and a.status is None, a
    assert a.seconds <= 6.2, a.seconds                 # its own clock: the wall passed, no more than a step beyond


def test_a_slow_body_at_the_wall_keeps_the_status(serve, monkeypatch):
    monkeypatch.setattr(lightwire, "time", _Ticks())     # r1 M1: its own clock, so a client stalled after connect
    release = threading.Event()                          # cannot spend the wall before the status and body are read
    sent = threading.Event()                             # r2 M1: the server's bytes are out before the client's read

    def drip(srv, conn):
        conn.sendall(b"HTTP/1.1 200 OK\r\nServer: s\r\nContent-Length: 1000\r\n\r\n<title>T</title>")
        sent.set()                                       # NEXT 573k r2 M1: gate the client on this, not its recv bound
        release.wait(60)                                 # NEXT 573k: the wall ends the read, never a server close

    srv = serve(drip)
    real = lightwire._tcp_socket
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: _GatedSock(real(), sent))
    try:
        a = lightwire.read(LOCAL, srv.port, "http", wall_s=0.5)   # its own clock: the status is read before it fires
    finally:
        release.set()
    assert (a.error, a.status, a.server, a.title) == ("timeout", 200, "s", "T"), a


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_a_redirect_to_another_host_is_recorded_and_never_followed(serve, monkeypatch, code):
    """Pen pin 2: one connection only, counted on both sides; nothing resolves the Location's name."""
    srv = serve(answer_with(b"HTTP/1.1 %d Moved\r\nLocation: http://198.51.100.7/login\r\nContent-Length: 0\r\n\r\n"
                            % code))
    made = []
    real = lightwire._tcp_socket

    def counting():
        s = real()
        made.append(s)
        return s
    monkeypatch.setattr(lightwire, "_tcp_socket", counting)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
        monkeypatch.setattr(socket, name, lambda *a, **k: (_ for _ in ()).throw(AssertionError("resolved")))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert (a.error, a.status) == (None, code), a
    time.sleep(0.2)
    assert len(made) == 1 and srv.connections == 1 and len(srv.received) == 1


def test_an_http_port_that_closes_without_a_byte_is_no_answer(serve):
    srv = serve(lambda s, conn: s.read_request(conn))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert a.error == "no_http" and a.answered is False and a.writes == 1, a


def test_a_non_http_answer_is_garbage_but_answered(serve):
    srv = serve(answer_with(b"SSH-2.0-OpenSSH_9.6\r\n\r\n"))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert a.error == "garbage" and a.answered is True and a.status is None, a


def test_https_reads_over_the_pinned_context_with_no_sni(serve, certs):
    srv = serve(answer_with(PAGE), ctx_modern(certs))
    a = lightwire.read(LOCAL, srv.port, "http", https=True)
    assert (a.error, a.scheme, a.status, a.title, a.server) == (None, "https", 200, "Router Login", "lighttpd/1.4.35"), a
    assert srv.sni == [None] and srv.handshakes == 1 and srv.connections == 1
    assert srv.received == [lightwire.request_bytes(LOCAL)]


def test_https_on_a_plain_port_is_a_tls_failure_with_nothing_sent(serve):
    srv = serve(lambda s, conn: (conn.recv(4096), conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")))
    a = lightwire.read(LOCAL, srv.port, "http", https=True)
    assert a.error == "tls" and a.writes == 0 and a.answered is True and a.status is None, a


# --- tls --------------------------------------------------------------------------------------------------------------------

def _der(path):
    return ssl.PEM_cert_to_DER_cert(Path(path).read_text())


def test_a_modern_server_is_read_and_its_certificate_kept_as_der(serve, certs):
    srv = serve(lambda s, conn: s.read_rest(conn), ctx_modern(certs))
    a = lightwire.read(LOCAL, srv.port, "tls")
    assert (a.error, a.answered, a.writes) == (None, True, 0), a
    assert a.protocol in ("TLSv1.3", "TLSv1.2") and a.cipher and isinstance(a.cipher[0], str)
    assert a.cert_der == _der(certs[2048][0])
    assert srv.sni == [None]
    assert wait_for(lambda: srv.received == [b""]), srv.received          # nothing sent after the handshake


def test_a_tls_1_0_only_server_is_read(serve, certs):
    srv = serve(lambda s, conn: s.read_rest(conn), ctx_tls10(certs))
    a = lightwire.read(LOCAL, srv.port, "tls")
    assert (a.error, a.protocol) == (None, "TLSv1"), a
    assert a.cert_der == _der(certs[2048][0])


def test_a_1024_bit_rsa_server_is_read(serve, certs):
    srv = serve(lambda s, conn: s.read_rest(conn), ctx_rsa1024(certs))
    a = lightwire.read(LOCAL, srv.port, "tls")
    assert a.error is None and a.cert_der == _der(certs[1024][0]), a


def test_a_silent_tls_port_is_no_answer(serve, monkeypatch):
    monkeypatch.setattr(lightwire, "time", _Ticks())     # NEXT 573: its own clock, not a real 1.5 s bound
    release = threading.Event()
    srv = serve(lambda s, conn: release.wait(60))        # NEXT 573k: held silent until this test releases it, so no server
    watch = _RecordTimeouts(monkeypatch)                 # close can end the handshake before its own timeout does
    try:
        a = lightwire.read(LOCAL, srv.port, "tls", handshake_s=0.3, register=watch.register)
    finally:
        release.set()
    assert a.error == "timeout" and a.answered is False, a
    assert a.seconds <= 0.5, a.seconds
    assert watch.values() and max(watch.values()) <= 0.3, watch.values()   # r1: the handshake's real timeout is within handshake_s


def test_a_tls_port_that_closes_without_a_byte_is_no_answer(serve):
    srv = serve(lambda s, conn: conn.recv(4096))
    a = lightwire.read(LOCAL, srv.port, "tls")
    assert a.error == "closed" and a.answered is False, a


def test_a_plain_http_server_on_a_tls_read_answered(serve):
    srv = serve(lambda s, conn: (conn.recv(4096), conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")))
    a = lightwire.read(LOCAL, srv.port, "tls")
    assert a.error == "tls" and a.answered is True and a.cert_der is None, a


def _client_hello(serve):
    """The bytes of the first recv() a raw listener gets from one tls read, and the parsed ClientHello."""
    got = []

    def grab(srv, conn):
        conn.settimeout(3)
        got.append(conn.recv(65536))
    srv = serve(grab)
    lightwire.read(LOCAL, srv.port, "tls", handshake_s=1.0)
    assert wait_for(lambda: got)
    rec = got[0]
    assert rec[0] == 22 and len(rec) >= 5
    body = rec[5:5 + struct.unpack(">H", rec[3:5])[0]]
    assert body[0] == 1                                                    # ClientHello
    p = 4 + 2 + 32
    p += 1 + body[p]                                                       # session id
    p += 2 + struct.unpack(">H", body[p:p + 2])[0]                         # cipher suites
    p += 1 + body[p]                                                       # compression
    end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
    p += 2
    ext = {}
    while p < end:
        t, n = struct.unpack(">HH", body[p:p + 4])
        assert t not in ext
        ext[t] = body[p + 4:p + 4 + n]
        p += 4 + n
    return rec, ext


ML_KEM = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399, 0x639A}


def test_the_client_hello_is_one_record_in_one_segment_offering_p256_only_and_no_sni(serve):
    rec, ext = _client_hello(serve)
    assert len(rec) == 5 + struct.unpack(">H", rec[3:5])[0]                # the whole record in the first recv
    groups = ext[10]
    assert struct.unpack(f">{len(groups) // 2 - 1}H", groups[2:]) == (0x0017,)
    shares, q, body = [], 2, ext[51]
    while q < len(body):
        g, n = struct.unpack(">HH", body[q:q + 4])
        shares.append((g, n))
        q += 4 + n
    assert shares == [(0x0017, 65)]
    assert not {g for g, _ in shares} & ML_KEM
    assert 0 not in ext                                                    # no server_name extension


# --- the pinned context ---------------------------------------------------------------------------------------------

def test_the_pin_is_built_as_ruled():
    assert lightwire.tls_ready() is True
    ctx = lightwire._PIN
    assert ctx.protocol == ssl.PROTOCOL_TLS_CLIENT
    assert ctx.check_hostname is False and ctx.verify_mode == ssl.CERT_NONE
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1 and ctx.maximum_version == ssl.TLSVersion.TLSv1_3


class _FakeCtx:
    def __init__(self, *a, fail=None):
        self.fail = fail
        self.check_hostname, self.verify_mode, self.options = True, None, 0

    def set_ciphers(self, s):
        if self.fail == "ciphers":
            raise ssl.SSLError("no ciphers")

    def set_ecdh_curve(self, name):
        if self.fail == "curve":
            raise ValueError("unknown curve")


class _NoCurveCtx(_FakeCtx):
    set_ecdh_curve = None


def _fake_ssl(**over):
    class TLSVersion:
        TLSv1, TLSv1_3 = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3
    ns = {"SSLContext": _FakeCtx, "PROTOCOL_TLS_CLIENT": ssl.PROTOCOL_TLS_CLIENT, "CERT_NONE": ssl.CERT_NONE,
          "TLSVersion": TLSVersion, "HAS_TLSv1": True, "OP_NO_TICKET": 0, "OP_NO_RENEGOTIATION": 0,
          "OPENSSL_VERSION_INFO": (3, 5, 9, 0, 15)}
    ns.update(over)
    return type("FakeSsl", (), ns)


@pytest.mark.parametrize("over", [
    {"TLSVersion": type("V", (), {"TLSv1_3": ssl.TLSVersion.TLSv1_3})},          # no TLSv1 in this build
    {"HAS_TLSv1": False},
    {"SSLContext": _NoCurveCtx},
    {"SSLContext": lambda *a: _FakeCtx(fail="curve")},
    {"SSLContext": lambda *a: _FakeCtx(fail="ciphers")},
    {"SSLContext": lambda *a: (_ for _ in ()).throw(ssl.SSLError("no context"))},
], ids=["no-tlsv1", "has-tlsv1-false", "no-set-ecdh-curve", "curve-refused", "ciphers-refused", "context-fails"])
def test_a_pin_that_cannot_be_built_is_none(over):
    assert lightwire._build_pin(_fake_ssl(**over)) is None


def test_the_fake_ssl_module_builds_a_pin_when_nothing_fails():
    """The control for the cases above and below: each one fails for its own reason only."""
    assert lightwire._build_pin(_fake_ssl()) is not None


class _StuckVersionCtx(_FakeCtx):
    """A context whose version setters are silently ignored: it reads back TLS 1.2 to 1.2."""
    minimum_version = property(lambda self: ssl.TLSVersion.TLSv1_2, lambda self, v: None)
    maximum_version = property(lambda self: ssl.TLSVersion.TLSv1_2, lambda self, v: None)


def test_a_pin_whose_versions_do_not_read_back_is_none():
    """Mutant W13 (ui-3, 5ca85cc5): a floor or ceiling that did not stick means no pin (fail closed)."""
    assert lightwire._build_pin(_fake_ssl(SSLContext=_StuckVersionCtx)) is None


def test_the_real_ssl_module_builds_the_pin_even_with_warnings_as_errors():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert lightwire._build_pin(ssl) is not None


def test_with_no_pin_no_tls_read_and_no_https_opens_a_socket(monkeypatch):
    monkeypatch.setattr(lightwire, "_PIN", None)
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(AssertionError("socket")))
    assert lightwire.tls_ready() is False
    assert lightwire.read(LOCAL, 443, "tls").error == "tls_disabled"
    assert lightwire.read(LOCAL, 443, "http", https=True).error == "tls_disabled"


# --- register: Stop before and after the connect ----------------------------------------------------------------------

def test_a_stop_before_the_connect_reaches_no_host(serve):
    srv = serve(answer_with(PAGE))
    seen = []
    a = lightwire.read(LOCAL, srv.port, "http", register=lambda s: seen.append(s) or False,
                       unregister=lambda s: seen.append(("un", s)))
    assert a.error == "stopped" and a.writes == 0 and a.answered is False, a
    time.sleep(0.2)
    assert srv.connections == 0
    assert ("un", seen[0]) in seen


@pytest.mark.parametrize("kind", ["http", "ssh", "tls"])
def test_a_stop_after_the_connect_sends_nothing(serve, kind):
    srv = serve(lambda s, conn: s.read_rest(conn))
    calls = []

    def register(sock):
        calls.append(sock)
        return len(calls) < 2                                              # the post-connect check says stopped
    a = lightwire.read(LOCAL, srv.port, kind, register=register)
    assert a.error == "stopped" and a.writes == 0, a
    assert wait_for(lambda: srv.received == [b""]), srv.received
    assert len(calls) == 2


def test_https_asks_register_for_the_tls_socket_too(serve, certs):
    srv = serve(answer_with(PAGE), ctx_modern(certs))
    calls = []

    def register(sock):
        calls.append(sock)
        return len(calls) < 3
    a = lightwire.read(LOCAL, srv.port, "http", https=True, register=register)
    assert a.error == "stopped" and a.writes == 0 and len(calls) == 3, a


def test_every_registered_socket_is_unregistered(serve):
    srv = serve(answer_with(PAGE))
    reg, unreg = [], []
    lightwire.read(LOCAL, srv.port, "http", register=lambda s: reg.append(s) or True, unregister=unreg.append)
    assert reg and set(map(id, reg)) <= set(map(id, unreg))


# --- every failure is named; nothing raises --------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["ssh", "tls", "http"])
def test_a_closed_port_is_refused_and_no_answer(kind):
    a = lightwire.read(LOCAL, closed_port(), kind)
    assert a.error == "refused" and a.answered is False, a


def test_an_unforeseen_failure_is_an_error_not_a_raise(monkeypatch):
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    a = lightwire.read(LOCAL, 80, "http")
    assert a.error == "error" and a.answered is False


@pytest.mark.parametrize("port", [0, 65536, -1, "80", 80.0, True, None])
def test_a_bad_port_opens_no_socket(monkeypatch, port):
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(AssertionError("socket")))
    assert lightwire.read(LOCAL, port, "http").error == "bad_port"


@pytest.mark.parametrize("kind", ["https", "TLS", "", None, "smb"])
def test_a_bad_kind_opens_no_socket(monkeypatch, kind):
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(AssertionError("socket")))
    assert lightwire.read(LOCAL, 80, kind).error == "bad_kind"


@pytest.mark.parametrize("kind", ["ssh", "tls"])
def test_https_is_only_an_http_read(monkeypatch, kind):
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(AssertionError("socket")))
    assert lightwire.read(LOCAL, 443, kind, https=True).error == "bad_kind"


# --- pen pin 1: no name is ever resolved -------------------------------------------------------------------------------

NAMES = ["example.com", "localhost", "127.1", "0x7f.0.0.1", "0177.0.0.1", "127.0.0.01", " 127.0.0.1", "127.0.0.1\n",
         "127.0.0.1.", "::1", "", "192.0.2.256", "2130706433", None, b"127.0.0.1", 2130706433, "192.0.2.1:80",
         "192.0.2.1/32", "١٢٧.0.0.1"]


@pytest.mark.parametrize("name", NAMES, ids=repr)
@pytest.mark.parametrize("kind", ["ssh", "tls", "http"])
def test_anything_but_an_ipv4_literal_is_refused_before_any_socket(monkeypatch, name, kind):
    def boom(*a, **k):
        raise AssertionError("a socket or a resolver was reached")
    monkeypatch.setattr(lightwire, "_tcp_socket", boom)
    for fn in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection", "socket"):
        monkeypatch.setattr(socket, fn, boom)
    a = lightwire.read(name, 80, kind)
    assert a.error == "not_ipv4" and a.answered is False and a.writes == 0


def test_ipv4_literal_takes_only_canonical_dotted_quads():
    assert lightwire.ipv4_literal("192.0.2.1") and lightwire.ipv4_literal("198.51.100.255")
    assert lightwire.ipv4_literal("0.0.0.0") and lightwire.ipv4_literal("255.255.255.255")
    assert not any(lightwire.ipv4_literal(n) for n in NAMES)


RESOLVERS = {"getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getfqdn", "getnameinfo",
             "create_connection", "create_server", "HTTPConnection", "HTTPSConnection", "urlopen", "Request"}


def _tree():
    return ast.parse((REPO / "scanengine" / "lightwire.py").read_text())


def test_lightwire_names_no_resolver_and_no_connection_helper():
    tree = _tree()
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
        {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not used & RESOLVERS, used & RESOLVERS
    consts = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert not consts & RESOLVERS


def test_every_server_hostname_is_none_and_every_wrap_names_it():
    tree = _tree()
    wraps = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr in ("wrap_socket", "wrap_bio")]
    assert wraps
    for call in wraps:
        kws = {k.arg: k.value for k in call.keywords}
        assert "server_hostname" in kws and isinstance(kws["server_hostname"], ast.Constant) \
            and kws["server_hostname"].value is None
        assert None not in kws                                             # no **kwargs that could carry one
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "server_hostname":
            assert isinstance(node.value, ast.Constant) and node.value.value is None


def test_one_socket_maker_and_one_connect():
    tree = _tree()
    makers = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr == "socket"]
    assert len(makers) == 1
    fn = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "_tcp_socket")
    assert makers[0] in list(ast.walk(fn))
    connects = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("connect", "connect_ex")]
    assert len(connects) == 1 and connects[0].attr == "connect"


LIGHTWIRE_IMPORTS = {"dataclasses", "http.client", "io", "re", "socket", "ssl", "time", "warnings"}


def test_lightwire_imports_only_what_a_wire_needs():
    tree = _tree()
    got = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            got |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            got.add(node.module or "")
    assert got <= LIGHTWIRE_IMPORTS, got - LIGHTWIRE_IMPORTS
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"__import__", "exec", "eval", "compile", "open", "subprocess", "os"}


# --- added with the code commit: other framings ------------------------------------------------------------------------

def test_a_chunked_and_a_close_delimited_answer_give_the_title(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                            b"8\r\n<title>C\r\n9\r\nhunked</t\r\n6\r\nitle>x\r\n0\r\n\r\n"))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert (a.error, a.status, a.title) == (None, 200, "Chunked"), a
    srv = serve(answer_with(b"HTTP/1.0 200 OK\r\nServer: old\r\n\r\n<html><title>Closed</title>"))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert (a.error, a.server, a.title) == (None, "old", "Closed"), a


def test_control_characters_in_a_title_or_server_are_dropped_and_long_text_cut(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nServer: a\x01b" + b"s" * 400 + b"\r\nContent-Length: 30\r\n\r\n"
                            b"<title>x\x1b[31my\x00z</title>    "))
    a = lightwire.read(LOCAL, srv.port, "http")
    assert a.title == "x [31my z" and a.server.startswith("a b") and len(a.server) == lightwire.TEXT_CAP, a


# --- r1 (safety r0 36158915) ---------------------------------------------------------------------------------------------

TITLE_BOMBS = {
    "openers": b"<title>" * 9362,
    "open-no-gt": b"<title" * 10922,
    "closers-only": b"</title>" * 8192,
    "open-then-closers-no-gt": b"<title" + b"</title" * 9361,
    "mixed": (b"<TiTlE x='1'" + b"<" * 50 + b"</tItLe") * 1000,
}


@pytest.mark.parametrize("name", sorted(TITLE_BOMBS))
def test_title_extraction_is_linear_on_hostile_bodies(name):
    """MUST-1: the title of a 64 KiB body is found in well under 0.1 s of CPU, whatever its shape."""
    body = TITLE_BOMBS[name][:lightwire.CAP]
    t0 = time.process_time()
    lightwire._title(body)
    assert time.process_time() - t0 < 0.1


@pytest.mark.parametrize("body, title", [
    (b"<html><title>Plain</title>", "Plain"),
    (b"<TITLE lang='en'> Mixed  Case </TiTlE >", "Mixed Case"),
    (b"<titlebar>no</titlebar><title>Real</title>", "Real"),
    (b"<title>Unclosed", None),
    (b"<title", None),
    (b"no title here", None),
    (b"</title><title>Second</title>", "Second"),
    (b"<title>\xc3\xa9t\xc3\xa9</title>", "été"),
    (b"<title></title>", None),
])
def test_title_extraction_shapes(body, title):
    assert lightwire._title(body) == title


class _ConnectRecorder:
    """A socket that records each settimeout and raises TimeoutError at connect (MINOR-1, mutant M3)."""

    def __init__(self):
        self.timeouts, self.at_connect = [], None

    def settimeout(self, t):
        self.timeouts.append(t)

    def connect(self, addr):
        self.at_connect = self.timeouts[-1]
        raise TimeoutError("timed out")

    def close(self):
        pass


def test_the_connect_is_capped_by_the_wall(monkeypatch):
    sock = _ConnectRecorder()
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: sock)
    a = lightwire.read(LOCAL, 22, "ssh", wall_s=1.0)
    assert a.error == "timeout" and sock.at_connect is not None and sock.at_connect <= 1.0, sock.timeouts


class _RecordTimeout:
    """The real socket, with every timeout it is given recorded (NEXT 573): the wall's value is pinned without
    timing a loaded machine."""

    def __init__(self, sock):
        self._sock, self.timeouts = sock, []

    def settimeout(self, value):
        self.timeouts.append(value)
        self._sock.settimeout(value)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def test_a_syn_dropping_listener_ends_at_the_wall(monkeypatch):
    """MINOR-1 on a real socket: a listener with a full backlog drops SYNs on Linux loopback."""
    monkeypatch.setattr(lightwire, "time", _Ticks())     # NEXT 573: its own clock, not a real 1.5 s bound
    real = lightwire._tcp_socket
    made = []
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: made.append(_RecordTimeout(real())) or made[-1])
    s = socket.socket()
    s.bind((LOCAL, 0))
    s.listen(0)
    port = s.getsockname()[1]
    fill = []
    try:
        for _ in range(8):
            c = socket.socket()
            c.setblocking(False)
            try:
                c.connect((LOCAL, port))
            except BlockingIOError:
                pass
            fill.append(c)
        time.sleep(0.3)
        probe = socket.socket()
        probe.settimeout(0.3)
        try:
            probe.connect((LOCAL, port))
            pytest.skip("this kernel did not drop the SYN")
        except TimeoutError:
            pass
        finally:
            probe.close()
        a = lightwire.read(LOCAL, port, "ssh", wall_s=1.0)
        assert a.error == "timeout" and a.answered is False and a.seconds <= 1.2, a
        assert made and made[0].timeouts[0] <= 1.0, made[0].timeouts if made else None   # the wall capped the connect, not connect_s (5 s)
    finally:
        for c in fill:
            c.close()
        s.close()


def test_the_handshake_is_capped_by_the_wall(serve, monkeypatch):
    """MINOR-1 (mutant M4): a silent TLS peer with the default handshake_s and wall_s=1 ends in about 1 s. NEXT 573k:
    the peer reads nothing and holds the connection until this test releases it (a server read's own 5 s timeout could
    close first, so it does not read), and the wall ends the handshake, never a server close, however loaded."""
    monkeypatch.setattr(lightwire, "time", _Ticks())     # NEXT 573: its own clock, not a real 1.5 s bound
    release = threading.Event()

    def silent(srv, conn):
        release.wait(60)                                 # no server read: its 5 s conn timeout could close first

    srv = serve(silent)
    watch = _RecordTimeouts(monkeypatch)
    try:
        a = lightwire.read(LOCAL, srv.port, "tls", wall_s=1.0, register=watch.register)
    finally:
        release.set()
    assert a.error == "timeout" and a.answered is False and a.seconds <= 1.2, a
    assert watch.values() and max(watch.values()) <= 1.0, watch.values()   # r1: the handshake's real timeout is within the wall


def test_the_https_handshake_is_capped_by_the_wall(serve, monkeypatch):
    monkeypatch.setattr(lightwire, "time", _Ticks())     # NEXT 573: its own clock, not a real 1.5 s bound
    release = threading.Event()

    def silent(srv, conn):
        release.wait(60)                                 # NEXT 573k: the wall ends the handshake, never a server close

    srv = serve(silent)
    watch = _RecordTimeouts(monkeypatch)
    try:
        a = lightwire.read(LOCAL, srv.port, "http", https=True, wall_s=1.0, register=watch.register)
    finally:
        release.set()
    assert a.error == "timeout" and a.seconds <= 1.2, a
    assert watch.values() and max(watch.values()) <= 1.0, watch.values()   # r1: the handshake's real timeout is within the wall


def test_an_openssl_older_than_3_builds_no_pin():
    """NIT-3: on 1.1.1 set_ecdh_curve does not narrow a client's offered groups, so the single-group pin is unproven."""
    assert lightwire._build_pin(_fake_ssl(OPENSSL_VERSION_INFO=(1, 1, 1, 23, 15))) is None
    assert lightwire._build_pin(_fake_ssl(OPENSSL_VERSION_INFO=None)) is None
    assert lightwire._build_pin(_fake_ssl(OPENSSL_VERSION_INFO=(3, 0, 0, 0, 0))) is not None


class _LyingStr(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


def test_a_str_subclass_is_no_ipv4_literal(monkeypatch):
    """NIT-2: only an exact str is an address."""
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: (_ for _ in ()).throw(AssertionError("socket")))
    assert not lightwire.ipv4_literal(_LyingStr("127.0.0.1"))
    assert lightwire.read(_LyingStr("127.0.0.1"), 22, "ssh").error == "not_ipv4"


@pytest.mark.parametrize("name", ["openers", "open-no-gt"])
def test_a_hostile_page_read_end_to_end_costs_no_extra_cpu(serve, name):
    """MUST-1 through read() itself (the call site, not only `_title`): a 127.0.0.1 page of almost CAP hostile bytes is
    read in well under a second of this process's CPU (the old regex took about 6 s on "openers")."""
    body = TITLE_BOMBS[name][:lightwire.CAP - 200]
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body))
    t0 = time.process_time()
    a = lightwire.read(LOCAL, srv.port, "http", wall_s=5.0)
    assert a.error is None and a.status == 200 and a.title is None, a
    assert time.process_time() - t0 < 0.5
