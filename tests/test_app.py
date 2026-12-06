"""The M2 console skeleton: dashboard, layout and localhost-only safety.

TestClient always uses base_url "http://127.0.0.1:8765" so the default Host matches the app's
default port; individual tests override the Host/Origin headers to exercise the guards.
Synthetic data only (RFC 5737 ranges); no real network, no real scan, no engine child process.
"""
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from app import server
from scanengine.run import RunState, StageState

SITE = "lab"
RUN_ID = "20261112_145000"            # matches scanengine.run.RUN_ID_RE
RANGE = "192.0.2.0/29"
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}


def make_site(sites_root: Path, name: str = SITE) -> Path:
    """Write a minimal loadable site (siem type none) so the site listing has one entry."""
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def plant_run(runs_root: Path, *, site: str = SITE, run_id: str = RUN_ID,
              range: str = RANGE, profile: str = "quick", state: str = "done",
              counts: dict | None = None):
    """Write runs_root/<site>/<run_id>/run.json so the dashboard can read it back."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    stages = {"discover": StageState(state="done", counts={"live": 3})}
    if counts is not None:
        stages["analyse"] = StageState(state="done", counts=counts)
    RunState(id=run_id, range=range, profile=profile,
             started="2026-11-12T14:50:00+05:30", scanner_ip="192.0.2.6", privileged=False,
             stages=stages, state=state, finished="2026-11-12T14:52:00+05:30",
             site=site, engagement="2026-11-lab", scope_sha256=None).save(run_dir)
    return run_dir


def build_client(tmp_path, monkeypatch):
    """An app over tmp runs/sites roots with one valid site and no runs."""
    runs_root = tmp_path / "runs"
    sites_root = tmp_path / "sites"
    runs_root.mkdir()
    sites_root.mkdir()
    make_site(sites_root)
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    app = create_app(runs_root, sites_root)
    return app, TestClient(app, base_url="http://127.0.0.1:8765")


def test_a_missing_winreg_reader_never_warns_on_the_dashboard(monkeypatch):
    """nit 8 (the plan's Task 6 test): a site with no cred: block can never use the reader, so the
    dashboard's one warning line leaves the credentialed tools out. Dropping
    `and name not in tools.CREDENTIALED_TOOLS` from app.main.missing_tools must fail this."""
    from app import main
    from scanengine import tools
    infos = {name: tools.ToolInfo(name, f"/usr/bin/{name}", False) for name in tools.STAGE_TOOLS}
    infos["winreg-inv"] = tools.ToolInfo("winreg-inv", None, False)
    monkeypatch.setattr(main.tools, "inventory", lambda *a, **k: dict(infos))
    assert main.missing_tools() == []                    # the reader alone is no warning
    infos["nmap"] = tools.ToolInfo("nmap", None, False)
    assert main.missing_tools() == ["nmap"]              # an ordinary tool still is


def test_dashboard_get_root_is_html_with_empty_state(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/classic")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "SecureWatch Scan" in resp.text            # base shell title (the visible name, Swayam 29 Nov)
    assert "New scan" in resp.text                # the empty state still offers a scan
    assert RUN_ID not in resp.text                # nothing was planted


def test_dashboard_lists_a_planted_run(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", counts={"devices": 3, "findings": 2, "addresses": 3,
                                         "rule_errors": 0})
    resp = client.get("/classic")
    assert resp.status_code == 200
    assert RUN_ID in resp.text                    # the run's id (links to it)
    assert RANGE in resp.text                     # the range it scanned
    assert "quick" in resp.text                    # its profile
    assert "done" in resp.text                    # it is shown as finished


def test_the_page_carries_its_own_icon_as_an_inline_svg(tmp_path, monkeypatch):
    """No file to fetch and no 404 to explain: every page names its own mark, as a percent-encoded
    SVG so the attribute cannot be broken out of and the tab shows something."""
    _app, client = build_client(tmp_path, monkeypatch)
    link = re.search(r'<link rel="icon" href="([^"]*)">', client.get("/classic").text)
    assert link, "no favicon link on the page"
    href = link.group(1)
    assert href.startswith("data:image/svg+xml,")
    assert "%3Csvg" in href and "%3C/svg%3E" in href        # encoded, so no raw tag in the attribute
    assert "#" not in href                                  # a bare # would end the URI
    assert "favicon.ico" not in href                        # it is the icon, not a pointer to a path


def test_favicon_ico_is_answered_with_nothing_to_serve(tmp_path, monkeypatch):
    """The one path every browser asks for and no page of ours points at: the answer is "no
    content", so the console's log stays clean and nothing is served that nothing links to."""
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/favicon.ico")
    assert resp.status_code == 204
    assert not resp.content


def test_wrong_host_is_rejected_with_bad_host(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/classic", headers={"host": "evil.example:8765"})
    assert resp.status_code == 400
    assert resp.text == "bad host"


def test_localhost_host_is_allowed(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/classic", headers={"host": "localhost:8765"})
    assert resp.status_code == 200


def test_post_from_a_foreign_origin_is_refused(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.post("/", headers={"origin": "http://evil.example"})
    assert resp.status_code == 403
    assert "cross-origin request refused" in resp.text


def test_missing_path_is_an_html_error_page_for_html_accept(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/does-not-exist", headers={"accept": "text/html"})
    assert resp.status_code == 404
    assert "text/html" in resp.headers["content-type"]


def test_missing_path_is_json_for_json_accept(tmp_path, monkeypatch):
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get("/does-not-exist", headers={"accept": "application/json"})
    assert resp.status_code == 404
    assert "detail" in resp.json()


def test_server_refuses_a_non_loopback_host_without_starting_uvicorn(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("uvicorn.run must not be called for a refused host")

    monkeypatch.setattr("uvicorn.run", boom)
    with pytest.raises(SystemExit) as exc:
        server.main(["--host", "0.0.0.0"])
    assert exc.value.code == 2


def test_the_scope_page_shows_scope_hosts_only_when_it_exists(tmp_path, monkeypatch):
    """The 4th scope file is optional, so its read-only block is too: no file, no block; the
    file's own text when the site has one."""
    _app, client = build_client(tmp_path, monkeypatch)
    resp = client.get(f"/sites/{SITE}/scope")
    assert resp.status_code == 200
    assert "scope.hosts" not in resp.text           # the fixture site has three files only
    (tmp_path / "sites" / SITE / "scope.hosts").write_text("app.example.com\n", encoding="utf-8")
    resp = client.get(f"/sites/{SITE}/scope")
    assert resp.status_code == 200
    assert "scope.hosts" in resp.text               # the block names the file...
    assert "app.example.com" in resp.text           # ...and shows its text
