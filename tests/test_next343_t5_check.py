"""NEXT 343 T5 (spec v6 §3 "What it times", §5.2): `lightwire.check(ip, port, kind, https=...)`, the health check's wire.

It times the application's answer of the port's kind, never a bare TCP connect, with the light read's rules: an IPv4
literal only, the same walls (connect 5 s, handshake 5 s, whole 10 s), the same pinned TLS context (no SNI), the same
register/unregister hooks, never raises, no retry. `seconds` runs from the connect's start to:
- ssh: the first line complete (up to its LF, at most 255 bytes); it must start "SSH-", else "wrong_kind". Nothing sent.
- tls: the finished handshake (a fresh connection). Nothing sent after it.
- http(s): the first byte of the answer, which must be a status line `HTTP/1.x NNN` ending in LF within 256 bytes, else
  "wrong_kind". Exactly the light read's one GET /; the read stops at the status line and closes: no header past it, no
  body, no redirect (https: a fresh TLS connection with the pinned context).
`ok` is True only for a clean answer (error None). Every server is a local test server on 127.0.0.1."""
import socket
import threading
import time

import pytest

from scanengine import lightwire
from test_next343_t3_lightwire import (LOCAL, _Ticks, answer_with, banner, certs, closed_port, ctx_modern,  # noqa: F401
                                       ctx_tls10, pytestmark, serve, wait_for)


def test_the_answer_record():
    fields = set(lightwire.CheckAnswer.__dataclass_fields__)
    assert {"kind", "ok", "error", "seconds", "bytes_read", "writes", "scheme"} <= fields
    assert lightwire.STATUS_CAP == 256


# --- ssh -----------------------------------------------------------------------------------------------------------------

def test_ssh_times_the_identification_line_and_sends_nothing(serve):
    srv = serve(banner(b"SSH-2.0-OpenSSH_9.6\r\n"))
    a = lightwire.check(LOCAL, srv.port, "ssh")
    assert (a.kind, a.ok, a.error, a.writes) == ("ssh", True, None, 0), a
    assert 0 <= a.seconds < 2.0 and type(a.seconds) is float
    assert wait_for(lambda: srv.received == [b""]), srv.received
    assert srv.connections == 1


def test_ssh_seconds_run_to_the_end_of_the_line(serve):
    def slow(srv, conn):
        conn.sendall(b"SSH-2.0-")
        time.sleep(0.3)
        conn.sendall(b"x\r\n")
        srv.read_rest(conn)
    srv = serve(slow)
    a = lightwire.check(LOCAL, srv.port, "ssh")
    assert a.ok and a.seconds >= 0.25, a


@pytest.mark.parametrize("raw", [b"HTTP/1.1 400 Bad\r\n", b"ssh-2.0-lower\r\n", b"Not SSH\r\nSSH-2.0-x\r\n",
                                 b"SSH-" + b"A" * 300])
def test_ssh_with_a_first_line_that_is_not_ssh_is_the_wrong_kind(serve, raw):
    srv = serve(banner(raw))
    a = lightwire.check(LOCAL, srv.port, "ssh")
    assert (a.ok, a.error) == (False, "wrong_kind"), a
    assert a.bytes_read <= lightwire.BANNER_CAP


def test_ssh_that_closes_mid_line_is_not_an_answer(serve):
    srv = serve(lambda s, conn: conn.sendall(b"SSH-2.0-cut"))
    a = lightwire.check(LOCAL, srv.port, "ssh")
    assert a.ok is False and a.error in ("closed", "wrong_kind"), a


def _held(release):
    """A server script that says nothing until the test releases it (at most 60 s): only the client's wall ends the
    check (r1 N2: the bounds below stay far from the wall the test sets and far below the 10 s default)."""
    return lambda s, conn: release.wait(60)


def test_a_silent_ssh_port_times_out_at_the_wall(serve):
    release = threading.Event()
    srv = serve(_held(release))
    try:
        t0 = time.monotonic()
        a = lightwire.check(LOCAL, srv.port, "ssh", wall_s=0.3)
        took = time.monotonic() - t0
    finally:
        release.set()
    assert (a.ok, a.error) == (False, "timeout"), a
    assert took < 5.0


def test_a_refused_port_fails():
    a = lightwire.check(LOCAL, closed_port(), "ssh")
    assert (a.ok, a.error) == (False, "refused"), a


# --- tls -----------------------------------------------------------------------------------------------------------------

def test_tls_times_the_handshake_with_no_sni_and_sends_nothing_after(serve, certs):
    srv = serve(lambda s, conn: s.read_rest(conn), ctx_modern(certs))
    a = lightwire.check(LOCAL, srv.port, "tls")
    assert (a.ok, a.error, a.writes) == (True, None, 0), a
    assert wait_for(lambda: srv.handshakes == 1) and srv.sni == [None]       # the server counts after the client returns
    assert wait_for(lambda: srv.received == [b""]), srv.received


def test_tls_reads_a_tls_1_0_only_server(serve, certs):
    srv = serve(lambda s, conn: s.read_rest(conn), ctx_tls10(certs))
    assert lightwire.check(LOCAL, srv.port, "tls").ok


def test_a_plain_port_on_a_tls_check_fails(serve):
    srv = serve(lambda s, conn: (conn.recv(4096), conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")))
    a = lightwire.check(LOCAL, srv.port, "tls")
    assert a.ok is False and a.error == "tls", a


def test_a_refused_tls_port_fails():
    a = lightwire.check(LOCAL, closed_port(), "tls")
    assert (a.ok, a.error) == (False, "refused"), a


def test_with_no_pin_a_tls_or_https_check_is_refused_before_a_socket(monkeypatch):
    monkeypatch.setattr(lightwire, "_PIN", None)
    made = []
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: made.append(1))
    assert lightwire.check(LOCAL, 443, "tls").error == "tls_disabled"
    assert lightwire.check(LOCAL, 443, "http", https=True).error == "tls_disabled"
    assert made == []


# --- http ----------------------------------------------------------------------------------------------------------------

def test_http_times_the_status_line_after_the_one_get(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\nServer: s\r\nContent-Length: 5\r\n\r\nhello"))
    a = lightwire.check(LOCAL, srv.port, "http")
    assert (a.ok, a.error, a.writes, a.scheme) == (True, None, 1, "http"), a
    assert srv.received == [lightwire.request_bytes(LOCAL)] and srv.connections == 1


@pytest.mark.parametrize("line", [b"HTTP/1.0 404 Not Found\r\n", b"HTTP/1.1 302 Found\n", b"HTTP/1.1 500\r\n"])
def test_any_http_status_line_is_an_answer(serve, line):
    srv = serve(answer_with(line + b"Location: http://198.51.100.7/\r\n\r\n"))
    a = lightwire.check(LOCAL, srv.port, "http")
    assert a.ok, a
    time.sleep(0.1)
    assert srv.connections == 1                         # no redirect followed


def test_the_read_stops_at_the_status_line(serve):
    """No header past the status line and no body is read: a 1 MiB answer costs at most STATUS_CAP bytes."""
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\n" + b"X-Pad: " + b"p" * (1024 * 1024) + b"\r\n\r\n"))
    a = lightwire.check(LOCAL, srv.port, "http")
    assert a.ok and a.bytes_read <= lightwire.STATUS_CAP, a


@pytest.mark.parametrize("raw", [b"SSH-2.0-OpenSSH_9.6\r\n", b"HTTP/2 200\r\n", b"HTTP/1.1 20\r\n",
                                 b"HTTP/1.1 OK 200\r\n", b"http/1.1 200 OK\r\n", b" HTTP/1.1 200 OK\r\n",
                                 b"HTTP/1.1 200 " + b"x" * 400 + b"\r\n", b"HTTP/1.1 999 Odd\r\n"])
def test_garbage_is_the_wrong_kind(serve, raw):
    srv = serve(answer_with(raw))
    a = lightwire.check(LOCAL, srv.port, "http")
    assert (a.ok, a.error) == (False, "wrong_kind"), a
    assert a.bytes_read <= lightwire.STATUS_CAP


def test_an_http_port_that_closes_without_a_byte_fails(serve):
    srv = serve(lambda s, conn: s.read_request(conn))
    a = lightwire.check(LOCAL, srv.port, "http")
    assert a.ok is False and a.error == "no_answer", a


def test_a_slow_http_server_times_out_at_the_wall(serve):
    release = threading.Event()

    def drip(srv, conn):
        srv.read_request(conn)
        release.wait(60)
    srv = serve(drip)
    try:
        t0 = time.monotonic()
        a = lightwire.check(LOCAL, srv.port, "http", wall_s=0.4)
        took = time.monotonic() - t0
    finally:
        release.set()
    assert (a.ok, a.error) == (False, "timeout"), a
    assert took < 5.0


def test_a_status_line_dripped_past_the_wall_times_out(serve, monkeypatch):
    """NEXT 573k (r1 MF1): the drip is the client's own — one non-newline byte per client read, keyed on the client
    socket — so it outlasts any idle timeout and only the read's wall can end it. The wall is the injected clock (a
    fixed number of reads), so a starved client cannot change the outcome. A correct read gives "timeout"; one that
    ignored its wall keeps reading the drip to STATUS_CAP and gives "wrong_kind"."""
    monkeypatch.setattr(lightwire, "time", _Ticks())
    release = threading.Event()
    conns = []

    def drip(srv, conn):
        conns.append(conn)
        conn.sendall(b"X")                               # the first non-LF byte; the client's own reads drive the rest
        release.wait(60)                                 # held until this test releases it; the read's wall ends it

    srv = serve(drip)
    client = []
    real_socket = lightwire._tcp_socket
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: client.append(real_socket()) or client[-1])
    real_recv = socket.socket.recv

    def recv(sock, *args):
        data = real_recv(sock, *args)
        if data and client and sock is client[0] and conns:
            try:
                conns[0].sendall(b"X")                   # one byte per read: an idle timeout can never fire
            except OSError:
                pass
        return data

    monkeypatch.setattr(socket.socket, "recv", recv)
    try:
        a = lightwire.check(LOCAL, srv.port, "http", wall_s=0.5)
    finally:
        release.set()
    assert (a.ok, a.error) == (False, "timeout"), a


def test_http_seconds_run_to_the_first_byte(serve):
    def late(srv, conn):
        srv.read_request(conn)
        time.sleep(0.3)
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    srv = serve(late)
    a = lightwire.check(LOCAL, srv.port, "http")
    assert a.ok and a.seconds >= 0.25, a


def test_https_runs_over_a_fresh_pinned_handshake(serve, certs):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\n\r\n"), ctx_modern(certs))
    a = lightwire.check(LOCAL, srv.port, "http", https=True)
    assert (a.ok, a.scheme) == (True, "https"), a
    assert srv.sni == [None] and srv.handshakes == 1 and srv.received == [lightwire.request_bytes(LOCAL)]


def test_https_on_a_plain_port_fails_with_nothing_sent(serve):
    srv = serve(lambda s, conn: (conn.recv(4096), conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")))
    a = lightwire.check(LOCAL, srv.port, "http", https=True)
    assert a.ok is False and a.error == "tls" and a.writes == 0, a


# --- common rules --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("args, kw, error", [
    (("example.com", 22, "ssh"), {}, "not_ipv4"), (("192.0.2.010", 22, "ssh"), {}, "not_ipv4"),
    ((LOCAL, 0, "ssh"), {}, "bad_port"), ((LOCAL, "22", "ssh"), {}, "bad_port"), ((LOCAL, True, "ssh"), {}, "bad_port"),
    ((LOCAL, 22, "ping"), {}, "bad_kind"), ((LOCAL, 22, None), {}, "bad_kind"),
    ((LOCAL, 22, "ssh"), {"https": True}, "bad_kind"), ((LOCAL, 443, "tls"), {"https": True}, "bad_kind"),
    ((LOCAL, 443, "http"), {"https": 1}, "bad_kind"),
], ids=repr)
def test_bad_arguments_are_refused_before_any_socket(monkeypatch, args, kw, error):
    made = []
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: made.append(1))
    for name in ("getaddrinfo", "gethostbyname", "create_connection"):
        monkeypatch.setattr(socket, name, lambda *a, **k: (_ for _ in ()).throw(AssertionError("resolved")))
    a = lightwire.check(*args, **kw)
    assert (a.ok, a.error) == (False, error), a
    assert made == []


def test_register_false_sends_nothing(serve):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\n\r\n"))
    a = lightwire.check(LOCAL, srv.port, "http", register=lambda s: False, unregister=lambda s: None)
    assert (a.ok, a.error, a.writes) == (False, "stopped", 0), a


def test_register_and_unregister_see_every_socket(serve, certs):
    srv = serve(answer_with(b"HTTP/1.1 200 OK\r\n\r\n"), ctx_modern(certs))
    seen, gone = [], []
    a = lightwire.check(LOCAL, srv.port, "http", https=True, register=lambda s: seen.append(s) or True,
                        unregister=gone.append)
    assert a.ok
    assert set(map(id, seen)) == set(map(id, gone)) and len(set(map(id, gone))) == 2


def test_a_shut_socket_ends_the_check(serve):
    """Stop shuts the registered socket (guard._shut): the check ends at once, not at its wall (a 30 s wall; the
    server holds the connection silent until released: r1 N2, a load-tolerant bound)."""
    release = threading.Event()
    srv = serve(_held(release))
    socks = []

    def reg(s):
        socks.append(s)
        return True
    t = threading.Thread(target=lambda: (wait_for(lambda: len(socks) >= 2, 15.0), socks[-1].shutdown(socket.SHUT_RDWR)))
    t.start()
    try:
        t0 = time.monotonic()
        a = lightwire.check(LOCAL, srv.port, "ssh", wall_s=30.0, register=reg, unregister=lambda s: None)
        took = time.monotonic() - t0
        t.join()
    finally:
        release.set()
    assert a.ok is False and a.error != "timeout" and took < 15.0, a


def test_check_never_raises(monkeypatch):
    def boom():
        raise RuntimeError("boom")
    monkeypatch.setattr(lightwire, "_tcp_socket", boom)
    a = lightwire.check(LOCAL, 22, "ssh")
    assert (a.ok, a.error) == (False, "error"), a


def test_the_walls_are_the_light_reads():
    import inspect
    sig = inspect.signature(lightwire.check).parameters
    assert sig["connect_s"].default == lightwire.CONNECT_S == 5.0
    assert sig["handshake_s"].default == lightwire.HANDSHAKE_S == 5.0
    assert sig["wall_s"].default == lightwire.WALL_S == 10.0


# --- mutant pins ----------------------------------------------------------------------------------------------------------

class _GatedTicks:
    """lightwire's clock, injected (NEXT 573k): it stays at T0 until the client's first recv has returned and the first
    clock read after it has been taken (that read is first_at), then reads T0 + 1.0. A `seconds` stamped at the first
    byte is exactly 0.0; one stamped at the line end is 1.0, whatever the load: no real-time bound anywhere."""

    def __init__(self):
        self.first_byte = False                          # set by the test's recv wrapper once a client recv got data
        self.release = threading.Event()
        self.now = 1000.0

    def monotonic(self) -> float:
        if self.release.is_set():
            return self.now + 1.0
        if self.first_byte:
            self.release.set()                           # the first clock read after the first byte: let the rest go
        return self.now


def test_http_seconds_stop_at_the_first_byte_not_the_line_end(serve, monkeypatch):
    """Mutant pin (T5): seconds is stamped at the first byte, not when the status line ends. NEXT 573k: the server
    sends "H" and holds the rest until the client's own first recv has returned (causal, so the first read can never
    hold the rest, however loaded the box is), and the injected clock makes 0.0 the first-byte stamp and 1.0 the line
    end's: a line-end stamp reads 1.0 and is RED."""
    ticks = _GatedTicks()
    monkeypatch.setattr(lightwire, "time", ticks)

    def drip(srv, conn):
        conn.sendall(b"H")                               # no server read: its 5 s conn timeout could close first
        ticks.release.wait(60)                           # hang ceiling: never leaves this server thread behind
        conn.sendall(b"TTP/1.1 200 OK\r\n\r\n")

    srv = serve(drip)
    client = []
    real_socket = lightwire._tcp_socket
    monkeypatch.setattr(lightwire, "_tcp_socket", lambda: client.append(real_socket()) or client[-1])
    real_recv = socket.socket.recv

    def recv(sock, *args):
        data = real_recv(sock, *args)
        if data and client and sock is client[0]:
            ticks.first_byte = True
        return data

    monkeypatch.setattr(socket.socket, "recv", recv)
    try:
        a = lightwire.check(LOCAL, srv.port, "http", wall_s=30.0)
    finally:
        ticks.release.set()
    assert a.ok and a.seconds == 0.0, a.seconds        # the first byte's tick; a line-end stamp is 1.0
