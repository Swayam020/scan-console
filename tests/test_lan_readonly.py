"""Read-only LAN mode: a second instance bound to a given address, with a shared password.

The loopback console is unchanged (starts scans, no login). `--lan ADDR` starts a second process
bound to ADDR only (never hard-coded, never 0.0.0.0) that can show results and cannot act.
Synthetic data only (RFC 5737 addresses); no real network, no engine child, no listening socket.
"""
import base64
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app import security, server
from app.main import create_app
from scanengine.run import RunState, StageState

SITE = "lab"
RUN_ID = "20261112_145000"
LAN = "192.0.2.83"
PORT = 8765
PASSWORD = "correct-horse-lan"
LAN_BASE = f"http://{LAN}:{PORT}"
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
WRITE_ROUTES = (
    ("/scans", {}),
    (f"/runs/{SITE}/{RUN_ID}/stop", {}),
    (f"/runs/{SITE}/{RUN_ID}/report", {}),
    (f"/runs/{SITE}/{RUN_ID}/analyst", {}),
)


def make_site(sites_root: Path, name: str = SITE) -> Path:
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def plant_run(runs_root: Path):
    run_dir = runs_root / SITE / RUN_ID
    run_dir.mkdir(parents=True)
    RunState(id=RUN_ID, range="192.0.2.0/29", profile="quick",
             started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
             stages={"discover": StageState(state="done", counts={"live": 3})},
             state="done", finished="2026-11-12T14:52:00+05:30",
             site=SITE, engagement="2026-11-lab", scope_sha256=None).save(run_dir)
    return run_dir


def roots(tmp_path):
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    runs_root.mkdir()
    sites_root.mkdir()
    make_site(sites_root)
    plant_run(runs_root)
    return runs_root, sites_root


def lan_client(tmp_path, *, password=PASSWORD, lan_addr=LAN, port=PORT):
    """A TestClient talking to a read-only LAN app; the client does not listen on the network."""
    runs_root, sites_root = roots(tmp_path)
    app = create_app(runs_root, sites_root, port=port, lan_addr=lan_addr, lan_password=password)
    return app, TestClient(app, base_url=f"http://{lan_addr}:{port}")


def loopback_client(tmp_path):
    runs_root, sites_root = roots(tmp_path)
    app = create_app(runs_root, sites_root)
    return app, TestClient(app, base_url="http://127.0.0.1:8765")


def auth_header(password: str, user: str = "colleague") -> dict:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"authorization": f"Basic {token}"}


# --- bind address and Host / Origin --------------------------------------------------------------

@pytest.mark.parametrize("addr", ["0.0.0.0", "127.0.0.1", "255.255.255.255", "224.0.0.1",
                                  "localhost", "not-an-ip", "2001:db8::1", ""])
def test_lan_addr_rejects_anything_that_is_not_a_unicast_ipv4(addr):
    with pytest.raises(ValueError):
        security.validate_lan_addr(addr)


def test_lan_addr_accepts_a_private_or_documentation_ipv4():
    assert security.validate_lan_addr("192.0.2.83") == "192.0.2.83"
    assert security.validate_lan_addr("10.0.0.5") == "10.0.0.5"


def test_server_refuses_a_non_loopback_host_without_starting_uvicorn(monkeypatch):
    """The existing refusal stays: --host 0.0.0.0 without --lan never starts the server."""
    def boom(*args, **kwargs):
        raise AssertionError("uvicorn.run must not be called for a refused host")

    monkeypatch.setattr("uvicorn.run", boom)
    with pytest.raises(SystemExit) as exc:
        server.main(["--host", "0.0.0.0"])
    assert exc.value.code == 2


def test_server_refuses_lan_zero_zero_without_starting_uvicorn(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("uvicorn.run must not be called for --lan 0.0.0.0")

    monkeypatch.setattr("uvicorn.run", boom)
    with pytest.raises(SystemExit) as exc:
        server.main(["--lan", "0.0.0.0"])
    assert exc.value.code == 2


def test_server_lan_binds_to_the_address_on_the_command_line(tmp_path, monkeypatch):
    captured = {}

    def fake_run(app, host="127.0.0.1", port=8765, **kwargs):
        captured.update(host=host, port=port, app=app)

    monkeypatch.setattr("uvicorn.run", fake_run)
    home = tmp_path / "home"
    pwd = home / ".config" / "scan-console" / "lan-password"
    pwd.parent.mkdir(parents=True)
    pwd.write_text(PASSWORD + "\n", encoding="utf-8")
    pwd.chmod(0o600)
    monkeypatch.setattr(security, "lan_password_path", lambda: pwd)
    runs_root, sites_root = roots(tmp_path)
    assert server.main(["--lan", LAN, "--port", "8767",
                        "--runs", str(runs_root), "--sites", str(sites_root)]) == 0
    assert captured["host"] == LAN
    assert captured["port"] == 8767
    client = TestClient(captured["app"], base_url=f"http://{LAN}:8767")
    resp = client.get("/", auth=("colleague", PASSWORD), follow_redirects=False)
    assert (resp.status_code, resp.headers["location"]) == (303, "/ui")   # the LAN client view


def _planted_password(tmp_path, monkeypatch):
    pwd = tmp_path / "home" / ".config" / "scan-console" / "lan-password"
    pwd.parent.mkdir(parents=True)
    pwd.write_text(PASSWORD + "\n", encoding="utf-8")
    pwd.chmod(0o600)
    monkeypatch.setattr(security, "lan_password_path", lambda: pwd)
    return pwd


def _running_run(runs_root: Path) -> Path:
    """A run the loopback console is still working on: run.json running, analyst running."""
    run_dir = runs_root / SITE / "20261112_150000"
    run_dir.mkdir(parents=True)
    RunState(id=run_dir.name, range="192.0.2.0/29", profile="quick",
             started="2026-11-12T15:00:00+05:30", scanner_ip="192.0.2.6", privileged=False,
             stages={"discover": StageState(state="running")}, state="running",
             site=SITE, engagement="2026-11-lab", scope_sha256=None).save(run_dir)
    (run_dir / "analyst.status").write_text("running", encoding="utf-8")
    return run_dir


@pytest.mark.parametrize("password_file", ["missing", "empty", "group-readable"])
def test_server_lan_refuses_to_start_without_a_usable_password(tmp_path, monkeypatch,
                                                               password_file):
    """Fail loud: no usable password means exit 2, not a console that answers 401 to everyone."""
    def boom(*args, **kwargs):
        raise AssertionError("uvicorn.run must not be called without a LAN password")

    monkeypatch.setattr("uvicorn.run", boom)
    pwd = tmp_path / "lan-password"
    if password_file == "empty":
        pwd.write_text("", encoding="utf-8")
        pwd.chmod(0o600)
    elif password_file == "group-readable":
        pwd.write_text(PASSWORD, encoding="utf-8")
        pwd.chmod(0o640)
    monkeypatch.setattr(security, "lan_password_path", lambda: pwd)
    runs_root, sites_root = roots(tmp_path)
    with pytest.raises(SystemExit) as exc:
        server.main(["--lan", LAN, "--runs", str(runs_root), "--sites", str(sites_root)])
    assert exc.value.code == 2


def test_server_lan_start_never_writes_to_a_live_loopback_run(tmp_path, monkeypatch):
    """I1: a LAN start must not run recover()/recover_analyst(): it does not own the loopback
    console's engine or analyst, so it would mark a live run interrupted and its analyst failed."""
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    _planted_password(tmp_path, monkeypatch)
    runs_root, sites_root = roots(tmp_path)
    run_dir = _running_run(runs_root)
    before = {name: (run_dir / name).read_bytes() for name in ("run.json", "analyst.status")}
    mtimes = {name: (run_dir / name).stat().st_mtime_ns for name in before}
    assert server.main(["--lan", LAN, "--runs", str(runs_root), "--sites", str(sites_root)]) == 0
    for name, data in before.items():
        assert (run_dir / name).read_bytes() == data, name
        assert (run_dir / name).stat().st_mtime_ns == mtimes[name], name


def test_server_loopback_start_still_recovers_a_dead_analyst(tmp_path, monkeypatch):
    """The loopback console keeps its recovery: an analyst no thread owns becomes failed."""
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    runs_root, sites_root = roots(tmp_path)
    run_dir = _running_run(runs_root)
    assert server.main(["--runs", str(runs_root), "--sites", str(sites_root)]) == 0
    assert (run_dir / "analyst.status").read_text(encoding="utf-8").startswith("failed")


def test_server_lan_start_line_says_the_password_is_cleartext(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    _planted_password(tmp_path, monkeypatch)
    runs_root, sites_root = roots(tmp_path)
    assert server.main(["--lan", LAN, "--runs", str(runs_root), "--sites", str(sites_root)]) == 0
    out = capsys.readouterr().out
    assert "cleartext" in out and "unique password" in out


def test_lan_instance_accepts_only_the_given_addr_as_host(tmp_path):
    _app, client = lan_client(tmp_path)
    headers = auth_header(PASSWORD)
    assert client.get("/", headers=headers, follow_redirects=False).status_code == 303
    bad = client.get("/", headers={**headers, "host": "127.0.0.1:8765"})
    assert bad.status_code == 400
    assert bad.text == "bad host"
    evil = client.get("/", headers={**headers, "host": "evil.example:8765"})
    assert evil.status_code == 400
    assert evil.text == "bad host"


def test_lan_instance_refuses_a_foreign_origin_on_a_write(tmp_path):
    _app, client = lan_client(tmp_path)
    resp = client.post("/scans", headers={**auth_header(PASSWORD),
                                          "origin": "http://evil.example"})
    assert resp.status_code == 403
    assert "cross-origin request refused" in resp.text


# --- password ------------------------------------------------------------------------------------

def test_lan_request_without_a_password_is_401(tmp_path):
    _app, client = lan_client(tmp_path)
    resp = client.get("/")
    assert resp.status_code == 401
    assert "www-authenticate" in {k.lower() for k in resp.headers}
    assert "Basic" in resp.headers["www-authenticate"]


def test_lan_request_with_the_wrong_password_is_401(tmp_path):
    _app, client = lan_client(tmp_path)
    resp = client.get("/", headers=auth_header("wrong-password"))
    assert resp.status_code == 401


def test_lan_request_with_the_right_password_is_200(tmp_path):
    """`/` on LAN is only a redirect now, so the 200 is the run's report, a page LAN still serves."""
    _app, client = lan_client(tmp_path)
    (tmp_path / "runs" / SITE / RUN_ID / "report.html").write_text(
        "<!doctype html><p>Lab Org report</p>", encoding="utf-8")
    resp = client.get(f"/runs/{SITE}/{RUN_ID}/report", headers=auth_header(PASSWORD, user="anybody"))
    assert resp.status_code == 200
    assert "Lab Org report" in resp.text


def test_lan_instance_with_no_password_configured_is_401(tmp_path):
    """create_app without a password is not an open console: every request is 401 (server.main
    refuses to start in that case; this is the layer underneath)."""
    _app, client = lan_client(tmp_path, password=None)
    assert client.get("/").status_code == 401
    assert client.get("/", headers=auth_header("anything")).status_code == 401


def test_load_lan_password_reads_a_mode_600_file_and_strips_one_newline(tmp_path):
    path = tmp_path / "lan-password"
    path.write_text("s3cret\n", encoding="utf-8")
    path.chmod(0o600)
    assert security.load_lan_password(path) == "s3cret"


def test_load_lan_password_rejects_a_world_or_group_readable_file(tmp_path):
    path = tmp_path / "lan-password"
    path.write_text("s3cret\n", encoding="utf-8")
    path.chmod(0o644)
    assert security.load_lan_password(path) is None
    path.chmod(0o660)
    assert security.load_lan_password(path) is None


def test_load_lan_password_is_none_when_the_file_is_missing(tmp_path):
    assert security.load_lan_password(tmp_path / "no-such") is None


# --- write routes and the new-scan page ----------------------------------------------------------

@pytest.mark.parametrize("path,data", WRITE_ROUTES)
def test_every_write_route_is_403_in_lan_mode_before_the_handler(tmp_path, path, data):
    """The body is the middleware's own line, not a handler's token or validation error."""
    _app, client = lan_client(tmp_path)
    resp = client.post(path, headers=auth_header(PASSWORD), data={"token": "x"})
    assert resp.status_code == 403
    assert resp.text == security.READ_ONLY


def test_get_scans_new_and_the_dashboard_are_closed_in_lan_mode(tmp_path):
    """The new-scan form is the middleware's own 404, and the dashboard that linked it is not
    served on LAN at all: `/` is a bare redirect to the client view."""
    _app, client = lan_client(tmp_path)
    headers = auth_header(PASSWORD)
    for resp in (client.get("/scans/new", headers=headers),
                 client.get("/scans/new", params={"site": SITE}, headers=headers),
                 client.get("/scans/new/", headers=headers)):
        assert (resp.status_code, resp.text) == (404, "not found")
    home = client.get("/", headers=headers, follow_redirects=False)
    assert (home.status_code, home.headers["location"], home.content) == (303, "/ui", b"")


# --- loopback instance unchanged -----------------------------------------------------------------

def test_loopback_instance_needs_no_password_and_still_offers_a_new_scan(tmp_path):
    _app, client = loopback_client(tmp_path)
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui"     # P2b: / opens the new console
    ui = client.get("/ui")                                                         # the console (/classic went, NEXT 458a)
    assert ui.status_code == 200 and "internal and sensitive" not in ui.text
    assert client.get("/scans/new").status_code == 200                             # the /ui Advanced form's server (until 458d)
    # a write is not refused as read-only: it reaches the handler (wrong token → 403 token); the run page's POST stop went
    # with it (458a), so the console's own Stop is the write here
    stop = client.post("/ui/scan", data={"token": "wrong", "action": "stop", "run": RUN_ID})
    assert stop.status_code == 403
    assert security.TOKEN_ERROR in stop.text or "token" in stop.text.lower()
    assert stop.text != security.READ_ONLY


def test_loopback_instance_still_rejects_a_wrong_host(tmp_path):
    _app, client = loopback_client(tmp_path)
    resp = client.get("/", headers={"host": "evil.example:8765"})
    assert resp.status_code == 400
    assert resp.text == "bad host"
    # a LAN address is not accepted on the loopback instance
    lan = client.get("/", headers={"host": f"{LAN}:8765"})
    assert lan.status_code == 400


def test_33_a_browser_gets_the_refusal_as_a_page_with_the_same_words(tmp_path):
    """33-client-login-refused: a browser's own navigation (Accept names text/html) gets a constant page around the same words;
    every other caller keeps the plain line. Nothing about the network is on it."""
    _app, client = lan_client(tmp_path)
    html = {"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
    r = client.get("/ui", headers=html)
    assert r.status_code == 401 and r.headers["www-authenticate"] == security.AUTH_REALM
    assert r.headers["content-type"].startswith("text/html") and "401 · password required" in r.text and "Password required." in r.text
    assert r.headers["cache-control"] == "no-store" and "default-src 'none'" in r.headers["content-security-policy"]
    assert "192.0.2" not in r.text and "198.51.100" not in r.text and "<script" not in r.text
    plain = client.get("/ui")
    assert plain.status_code == 401 and plain.text == security.AUTH_REQUIRED
    w = client.post("/ui/scan", headers={**auth_header(PASSWORD), **html}, data={"token": "x"})
    assert w.status_code == 403 and "403 · this console is read-only" in w.text
    assert client.post("/ui/scan", headers=auth_header(PASSWORD), data={"token": "x"}).text == security.READ_ONLY


def test_33_the_refusal_page_is_constant_and_only_for_the_401_and_the_read_only_403(tmp_path):
    """The page is built once from constants (no request value, no site, no address, no script, nothing loaded) and is used
    only by the password's 401 and the read-only 403; the bad-host 400, cross-origin 403 and the 404 stay one plain line."""
    for code, page in security._REFUSAL_PAGES.items():
        text = page.decode("utf-8")
        assert code in (401, 403) and "{" not in text.split("<style>")[0] + text.split("</style>")[1]   # every slot filled
        assert "<script" not in text and "src=" not in text and "<link" not in text and "@import" not in text and "url(" not in text
        assert "192.0.2" not in text and "198.51.100" not in text and "example" not in text
    assert "401 · password required" in security._REFUSAL_PAGES[401].decode() and "403 · this console is read-only" in security._REFUSAL_PAGES[403].decode()
    src = (Path(security.__file__)).read_text()
    assert src.count("page=True") == 2                                       # BasicPassword's 401 and ReadOnlyLan's method 403 only
    assert "await _refuse(scope, receive, send, 404, NOT_FOUND)" in src and "await _refuse(scope, receive, send, 400, BAD_HOST)" in src
    assert "await _refuse(scope, receive, send, 403, CROSS_ORIGIN)" in src
    _app, client = lan_client(tmp_path)
    html = {"accept": "text/html"}
    nf = client.get("/no-such-page", headers={**auth_header(PASSWORD), **html})
    assert nf.status_code == 404 and not nf.headers["content-type"].startswith("text/html")
    head = client.head("/ui", headers=html)
    assert head.status_code == 401 and head.headers["www-authenticate"] == security.AUTH_REALM
    wrong = client.get("/ui", headers={**auth_header("not-the-password"), **html})
    assert wrong.status_code == 401 and wrong.content == security._REFUSAL_PAGES[401]


def test_33_the_client_views_planned_pages_sit_on_paper_and_the_teams_stay_carbon():
    """33-client-planned (b3 card, pen Q10): every planned tab in the client view opens the one planned frame on paper; the team's
    planned pages stay carbon (nav-3). The branch keys on the instance's shape (LAN, from the page's meta), never the URL."""
    frame = (Path(security.__file__).parent / "static/ui/frame.js").read_text()
    assert ("const paintSurface = (r) => { document.body.dataset.surface = LAN && r === 'planned' ? 'paper' : SURFACE[r] || 'carbon'; };") in frame
    assert "planned: 'carbon'" in frame                                        # the team's planned frame keeps nav-3's carbon
    assert frame.index("const LAN = meta('scan-shape') === 'lan';") < frame.index("const paintSurface = ")   # LAN is set before the first paint


def test_33_nit1_the_refusal_pages_own_headers_win_over_a_callers():
    """33 review NIT-1: a caller's headers never override the page's no-store, nosniff or policy (merge order: the page's last)."""
    src = Path(security.__file__).read_text()
    assert "headers={**(headers or {}), **_REFUSAL_HEADERS}" in src and "{**_REFUSAL_HEADERS, **(headers or {})}" not in src
    import asyncio
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b""}

    scope = {"type": "http", "method": "GET", "path": "/ui", "headers": [(b"accept", b"text/html")]}
    asyncio.run(security._refuse(scope, receive, send, 401, security.AUTH_REQUIRED,
                                 headers={"Cache-Control": "public, max-age=600", "WWW-Authenticate": security.AUTH_REALM}, page=True))
    got = {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]}
    assert sent[0]["status"] == 401 and got["cache-control"] == "no-store" and got["www-authenticate"] == security.AUTH_REALM
    assert got["content-type"].startswith("text/html") and "default-src 'none'" in got["content-security-policy"]


# --- csec-f1 (security-review F1 + F11): no console response may be framed -------------------------------------------------
# A hostile page could iframe /ui or /scans/new and clickjack Start/Stop (frame.js reads the token inside the frame). Every http
# response of both instances, including the middlewares' own refusals, static files and errors, refuses framing twice over.

def _framing_refused(resp) -> bool:
    """Exactly one X-Frame-Options, DENY, and some Content-Security-Policy header with the directive frame-ancestors 'none'."""
    directives = {" ".join(d.lower().split()) for v in resp.headers.get_list("content-security-policy")
                  for policy in v.split(",") for d in policy.split(";")}
    return resp.headers.get_list("x-frame-options") == ["DENY"] and "frame-ancestors 'none'" in directives


def _with_report(tmp_path):
    (tmp_path / "runs" / SITE / RUN_ID / "report.html").write_text("<!doctype html><p>Lab Org report</p>", encoding="utf-8")


_STATIC_ETAG = "csec-f1-etag"         # replaced in the test by the file's real etag, so the reply is a 304


@pytest.mark.parametrize("method,path,headers,code", [
    ("GET", "/ui", {}, 200),
    ("GET", f"/scans/new?site={SITE}&profile=quick", {}, 200),
    ("GET", "/static/ui/frame.js", {}, 200),
    ("GET", f"/runs/{SITE}/{RUN_ID}/report", {}, 200),
    ("HEAD", f"/runs/{SITE}/{RUN_ID}/report", {}, 200),                                         # r1 N1
    ("GET", "/static/ui/frame.js", {"if-none-match": _STATIC_ETAG}, 304),                       # r1 N1
    ("GET", "/", {}, 303),
    ("GET", "/no-such-page", {"accept": "text/html"}, 404),
    ("GET", "/ui", {"host": "evil.example:8765"}, 400),                                        # LocalOnly bad host
    ("POST", "/ui/scan", {"origin": "http://evil.example"}, 403),                               # LocalOnly cross-origin
    ("POST", "/ui/scan", {}, 403),                                                              # check_token, no token
])
def test_csec_f1_every_loopback_response_refuses_to_be_framed(tmp_path, method, path, headers, code):
    _app, client = loopback_client(tmp_path)
    _with_report(tmp_path)
    if headers.get("if-none-match") == _STATIC_ETAG:
        headers = {"if-none-match": client.get(path).headers["etag"]}
    resp = client.request(method, path, headers=headers, follow_redirects=False)
    assert resp.status_code == code and _framing_refused(resp), (path, resp.status_code, resp.headers)


@pytest.mark.parametrize("method,path,headers,code", [
    ("GET", "/ui", auth_header(PASSWORD), 200),
    ("GET", f"/runs/{SITE}/{RUN_ID}/report", auth_header(PASSWORD), 200),
    ("GET", "/static/ui/frame.js", auth_header(PASSWORD), 200),
    ("GET", "/", auth_header(PASSWORD), 303),                                                    # ReadOnlyLan's redirect
    ("GET", "/ui", {}, 401),                                                                     # BasicPassword, plain line
    ("GET", "/ui", {"accept": "text/html"}, 401),                                                # BasicPassword, the page
    ("POST", "/ui/scan", {**auth_header(PASSWORD), "accept": "text/html"}, 403),                 # ReadOnlyLan, the page
    ("POST", "/ui/scan", auth_header(PASSWORD), 403),                                            # ReadOnlyLan, plain line
    ("GET", f"/scans/new?site={SITE}", auth_header(PASSWORD), 404),                              # ReadOnlyLan allow-list
    ("GET", "/ui", {**auth_header(PASSWORD), "host": "127.0.0.1:8765"}, 400),                    # LocalOnly on LAN
])
def test_csec_f1_every_lan_response_refuses_to_be_framed(tmp_path, method, path, headers, code):
    _app, client = lan_client(tmp_path)
    _with_report(tmp_path)
    resp = client.request(method, path, headers=headers, follow_redirects=False)
    assert resp.status_code == code and _framing_refused(resp), (path, resp.status_code, resp.headers)


def test_csec_f1_the_refusal_pages_own_policy_is_kept_whole_and_not_doubled(tmp_path):
    """The 401/403 page already says frame-ancestors 'none' in its own policy: that header stays exactly as it was, alone."""
    _app, client = lan_client(tmp_path)
    resp = client.get("/ui", headers={"accept": "text/html"})
    assert resp.status_code == 401 and _framing_refused(resp)
    assert resp.headers.get_list("content-security-policy") == [security._REFUSAL_HEADERS["Content-Security-Policy"]]


def test_csec_f1_an_unhandled_error_still_refuses_to_be_framed(tmp_path):
    """The frame refusal sits outside Starlette's own error handler, so even the bare 500 carries it."""
    app, _client = loopback_client(tmp_path)

    @app.get("/csec-f1-boom")
    def boom():
        raise RuntimeError("boom")

    resp = TestClient(app, base_url="http://127.0.0.1:8765", raise_server_exceptions=False).get("/csec-f1-boom")
    assert resp.status_code == 500 and _framing_refused(resp)


def _drive(middleware_app, scope):
    import asyncio
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b""}

    asyncio.run(middleware_app(scope, receive, send))
    return sent, send


def _inner(headers):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": list(headers)})
        await send({"type": "http.response.body", "body": b"x"})
    return app


@pytest.mark.parametrize("given,kept_csp", [
    ([(b"x-frame-options", b"SAMEORIGIN")], []),                                                 # never two, never weaker
    ([(b"X-Frame-Options", b"ALLOW-FROM http://evil.example")], []),
    ([(b"content-security-policy", b"frame-ancestors 'self'")], [b"frame-ancestors 'self'"]),     # kept, refusal added beside it
    ([(b"content-security-policy", b"frame-ancestors 'none' http://evil.example")],
     [b"frame-ancestors 'none' http://evil.example"]),                                           # not exactly 'none': added
    ([(b"content-security-policy", b"default-src 'none'")], [b"default-src 'none'"]),
    ([(b"content-security-policy", b"frame-ancestors \xff'none'")], [b"frame-ancestors \xff'none'"]),  # unparsable: added
    ([(b"content-security-policy", b"frame-ancestors *; frame-ancestors 'none'")],
     [b"frame-ancestors *; frame-ancestors 'none'"]),                                            # r1 D1: the first one wins
    ([(b"content-security-policy", b"frame-ancestors 'self'; frame-ancestors 'none'")],
     [b"frame-ancestors 'self'; frame-ancestors 'none'"]),                                       # r1 D2
    ([(b"content-security-policy", b"frame-ancestors\x0b'none'")], [b"frame-ancestors\x0b'none'"]),  # r1 N2: VT is not CSP space
])
def test_csec_f1_the_middleware_adds_its_refusal_and_never_weakens_one(given, kept_csp):
    sent, _send = _drive(security.FrameRefusal(_inner(given)), {"type": "http", "method": "GET", "path": "/", "headers": []})
    headers = sent[0]["headers"]
    assert [v for k, v in headers if k.lower() == b"x-frame-options"] == [b"DENY"]
    assert [v for k, v in headers if k.lower() == b"content-security-policy"] == kept_csp + [b"frame-ancestors 'none'"]
    assert sent[1] == {"type": "http.response.body", "body": b"x"}


def test_csec_f1_the_middleware_leaves_an_exact_refusal_alone():
    given = [(b"content-security-policy", b"default-src 'none'; FRAME-ANCESTORS  'NONE'")]
    sent, _send = _drive(security.FrameRefusal(_inner(given)), {"type": "http", "method": "GET", "path": "/", "headers": []})
    assert sent[0]["headers"] == given + [(b"x-frame-options", b"DENY")]


@pytest.mark.parametrize("scope_type", ["websocket", "lifespan"])
def test_csec_f1_the_middleware_passes_other_scopes_untouched(scope_type):
    seen = {}
    messages = [{"type": "websocket.accept", "headers": [(b"x-a", b"b")]}, {"type": "websocket.close", "code": 1000}]

    async def app(scope, receive, send):
        seen["send"] = send
        for m in messages:
            await send(m)

    sent, send = _drive(security.FrameRefusal(app), {"type": scope_type})
    assert sent == messages and seen["send"] is send                   # the server's own send, not a wrapper
