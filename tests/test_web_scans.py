"""The M2 new-scan page (Task 4): GET /scans/new and POST /scans.

Sites are built in tmp_path over RFC 5737 ranges and the engine is a fake launcher that only
records argv, so these tests cover the form's own promises — what it lists, what it refuses and
with which message, and the command line it hands the manager — without a child process or a
network. `local_ips` is monkeypatched on app.web_scans so the target preview and the hosts check
see a machine with no addresses in the test ranges.
"""
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine.engagement import new_engagement
from scanengine.site import load_site

SITE = "lab"
BROKEN = "broken"                              # a site folder that will not load
EID = "2026-11-lab"                            # engagement whose window holds now
EID_EXPIRED = "2025-10-lab"                    # engagement whose window has passed
RANGE = "192.0.2.0/29"                         # inside the engagement and the site scope
OUT_RANGE = "198.51.100.0/29"                  # in site scope but not in the engagement
STAGES = ["discover", "ports"]
IST = timezone(timedelta(hours=5, minutes=30))
NOW = datetime.now(IST)                        # windows are built around the real clock
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n198.51.100.0/24\n",
               "scope.deny": "192.0.2.250/32\n", "scope.fragile": "192.0.2.50/32\n"}


def make_site(sites_root: Path, name: str = SITE, baseline_file: Path | None = None) -> Path:
    """Write a minimal loadable site (siem type none); baseline_file only for the site that has one."""
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if baseline_file is not None:
        cfg["baseline_file"] = str(baseline_file)
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def write_engagement(sites_root: Path, eid: str, *, start: datetime, end: datetime,
                     ranges: tuple[str, ...] = (RANGE,),
                     profiles: tuple[str, ...] = ("quick", "standard")) -> Path:
    """Approve an engagement over the site's current scope (new_engagement hashes it itself)."""
    return new_engagement(load_site(SITE, sites_root), eid, "A Approver", "CISO",
                          "a@example.com", list(ranges), list(profiles), start, end,
                          start.date())


class FakeProc:
    """A child that lives until `finish()`: the manager holds its run slot while poll() is None."""

    def __init__(self):
        self.pid = 424242                       # never used beyond stop(), which we do not call
        self._done = threading.Event()

    def poll(self):
        return 0 if self._done.is_set() else None

    def wait(self, timeout=None):
        done = self._done.wait(timeout)
        return 0 if done else None

    def finish(self):
        self._done.set()


class FakeLauncher:
    """The manager's seam: records every (argv, log_path) and starts nothing real."""

    def __init__(self):
        self.argvs: list[list[str]] = []
        self.log_paths: list[Path] = []
        self.procs: list[FakeProc] = []

    def __call__(self, argv, log_path):
        self.argvs.append(list(argv))
        self.log_paths.append(Path(log_path))
        proc = FakeProc()
        self.procs.append(proc)
        return proc


def build(tmp_path, monkeypatch, *, baseline_site=False):
    """The page over tmp roots: a valid site with a live and an expired engagement, a site that
    will not load, and optionally a third site that has a baseline_file."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / SITE).mkdir(parents=True)
    sites_root.mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.setattr("app.web_scans.local_ips", lambda: set())
    make_site(sites_root)
    (sites_root / BROKEN).mkdir()
    (sites_root / BROKEN / "scope.allow").write_text("203.0.113.0/24\n")   # no site.yml: broken
    write_engagement(sites_root, EID, start=NOW - timedelta(hours=1),
                     end=NOW + timedelta(hours=1))
    write_engagement(sites_root, EID_EXPIRED, start=NOW - timedelta(hours=3),
                     end=NOW - timedelta(hours=1))
    if baseline_site:
        make_site(sites_root, "base", baseline_file=tmp_path / "known-context.md")
    launcher = FakeLauncher()
    app = create_app(runs_root, sites_root, launcher=launcher)
    return app, launcher, TestClient(app, base_url="http://127.0.0.1:8765")


def post(client, app, **overrides):
    """The form a valid click posts, with the caller's overrides (None drops the field)."""
    data = {"token": app.state.console.token, "site": SITE, "engagement": EID,
            "range": RANGE, "profile": "quick", "stages": list(STAGES), "baseline": "on"}
    data.update(overrides)
    return client.post("/scans", data={k: v for k, v in data.items() if v is not None},
                       follow_redirects=False)


def option_values(html: str) -> list[str]:
    """Every <option value="…"> on the page: what the form can actually select."""
    return re.findall(r'<option\b[^>]*\bvalue="([^"]*)"', html)


def flag(argv: list[str], name: str) -> str:
    assert name in argv, f"{name} missing from the engine command line: {argv}"
    return argv[argv.index(name) + 1]


def test_get_offers_loadable_sites_and_the_engagements_still_in_window(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new")
    assert resp.status_code == 200
    options = option_values(resp.text)
    assert SITE in options                                   # the loadable site can be picked
    assert BROKEN not in options                             # the broken one cannot…
    assert BROKEN in resp.text and "site.yml" in resp.text   # …but is listed with its error
    resp = client.get(f"/scans/new?site={SITE}")
    assert resp.status_code == 200
    options = option_values(resp.text)
    assert EID in options                                    # a valid engagement is selectable
    assert EID_EXPIRED not in options                        # an expired one is not selectable…
    assert EID_EXPIRED in resp.text                          # …but is listed…
    assert "engagement window is" in resp.text               # …greyed, with the reason
    assert RANGE in resp.text                                # the range field, prefilled


def test_get_shows_the_baseline_box_only_for_a_site_that_has_one(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch, baseline_site=True)
    assert "Log the window to the triage baseline" not in client.get(
        f"/scans/new?site={SITE}").text                       # no baseline_file: hidden
    resp = client.get("/scans/new?site=base")
    assert resp.status_code == 200
    assert "Log the window to the triage baseline" in resp.text


def test_post_without_the_form_token_is_refused(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, token=None)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "missing or wrong form token"
    assert launcher.argvs == []                              # nothing was launched


def test_post_after_the_engagement_window_is_refused_and_launches_nothing(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, engagement=EID_EXPIRED)
    assert resp.status_code == 400
    assert "engagement window is" in resp.text               # the check's own message
    assert RANGE in resp.text                                # the user's values are kept
    assert launcher.argvs == []


def test_post_of_a_range_outside_the_engagement_is_refused(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, range=OUT_RANGE)
    assert resp.status_code == 400
    assert "is not covered by engagement" in resp.text
    assert OUT_RANGE in resp.text                            # the refused range, kept in the form
    assert launcher.argvs == []


def test_post_with_no_stages_selected_is_refused(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, stages=None)
    assert resp.status_code == 400
    assert "stage" in resp.text.lower()                      # says what is wrong
    assert launcher.argvs == []


def test_a_valid_post_starts_the_run_and_redirects_to_its_page(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app)
    assert resp.status_code == 303
    location = resp.headers["location"]
    match = re.fullmatch(rf"/runs/{re.escape(SITE)}/(\d{{8}}_\d{{6}}(?:-\d+)?)", location)
    assert match, f"not a redirect to a run page: {location}"
    assert len(launcher.argvs) == 1
    argv = launcher.argvs[0]
    assert argv[:3] == [sys.executable, "-m", "scanengine.cli"]
    assert argv[3] == "run"
    assert flag(argv, "--site") == SITE
    assert flag(argv, "--engagement") == EID
    assert flag(argv, "--range") == RANGE
    assert flag(argv, "--profile") == "quick"
    assert flag(argv, "--stages") == "discover,ports"
    assert flag(argv, "--run-id") == match.group(1)           # the id the page redirects to
    assert "--no-baseline" not in argv                        # baseline was ticked
    assert launcher.log_paths == [tmp_path / "runs" / SITE / f".{match.group(1)}.engine.log"]


def test_a_valid_post_with_the_baseline_box_unticked_passes_no_baseline(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, baseline=None)
    assert resp.status_code == 303
    assert launcher.argvs[0][-1] == "--no-baseline"


def test_a_second_scan_while_one_is_running_is_refused_with_a_link(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    first = post(client, app)
    assert first.status_code == 303
    resp = post(client, app)
    assert resp.status_code == 409
    assert "A scan is already running" in resp.text
    assert first.headers["location"] in resp.text            # a link to the run under way
    assert len(launcher.argvs) == 1                          # the refusal launched nothing
