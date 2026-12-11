"""The M2 new-scan page (Task 4): GET /scans/new and POST /scans.

Sites are built in tmp_path over RFC 5737 ranges and the engine is a fake launcher that only
records argv, so these tests cover the form's own promises — what it lists, what it refuses and
with which message, and the command line it hands the manager — without a child process or a
network. `local_ips` is monkeypatched on app.web_scans so the target preview and the hosts check
see a machine with no addresses in the test ranges, and `tools.inventory` is faked to a host with
every stage tool (`host_infos`), because the doctor's gate the page runs asks that host the
probing question a run asks (`app/web_scans.py`: `_probed_inventory`, a clean answer once per process) and would
otherwise pass or fail on what this checkout's machine happens to have installed and answer back.
The KB is planted the same way (`stale_kb`): `SCAN_VULNKB` points at a store of the test's own, so
no test here dates this host's knowledge or lacks it by accident.

The site also carries scope.hosts, so an approval can name hostnames beside its range: every name
these tests type sits under the `*.example.com` entry.
"""
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app import web_scans
from app.main import create_app
from app.manager import ScanRequest
import pytest

from scanengine import estimate, oui, hostscope, prestart
from scanengine.cli import build_parser
from scanengine.intensity import Intensity, resolve_intensity
from scanengine import tiers, tools
from scanengine.doctor import INSTALL          # the doctor's own fix line, the words the page must show
from scanengine.engagement import Credentialed, new_engagement
from scanengine.pipeline import STAGE_ORDER as ENGINE_STAGE_ORDER
from scanengine.site import load_site
from scanengine.vulnkb.store import FeedMeta, VulnStore
from scanengine.vulnkb.update import ALL_FEEDS
from scanengine.vulns import GET_A_KB

SITE = "lab"
BROKEN = "broken"                              # a site folder that will not load
EID = "2026-11-lab"                            # engagement whose window holds now
EID_EXPIRED = "2025-10-lab"                    # engagement whose window has passed
EID_WIDE = "2026-12-lab"                       # engagement over the whole /24, newest id first
EID_NAMES = "2026-11-lab-names"                # the same range, approving two hostnames as well
EID_HOSTS_ONLY = "2026-11-lab-namesonly"       # hostnames and no range at all: ranges: []
EID_CRED = "2026-12-lab-cred"                  # newest id: an approval whose clause carries smb-registry
RANGE = "192.0.2.0/29"                         # inside the engagement and the site scope
WIDE_RANGE = "192.0.2.0/24"                    # the whole allowed /24, for the target preview
OUT_RANGE = "198.51.100.0/29"                  # in site scope but not in the engagement
HOST = "app.example.com"                       # a name the site allows and EID approves
STAGES = ["discover", "ports"]
# The page's two headings about this host: the standing invitation on a form nothing was refused on
# yet, and the refusal a POST gives. One line, one heading, never the gap shown both ways at once.
GAPS_HEADING = "Before this scan can start:"
REFUSAL_HEADING = "This scan cannot start:"
IST = timezone(timedelta(hours=5, minutes=30))
NOW = datetime.now(IST)                        # windows are built around the real clock
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n198.51.100.0/24\n",
               "scope.deny": "192.0.2.250/32\n", "scope.fragile": "192.0.2.50/32\n",
               "scope.hosts": "*.example.com\n"}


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
                     profiles: tuple[str, ...] = ("quick", "standard"),
                     hosts: tuple[str, ...] = (),
                     credentialed: Credentialed | None = None) -> Path:
    """Approve an engagement over the site's current scope (new_engagement hashes it itself).
    `hosts` are the names it approves; `ranges=()` is an approval of names alone; `credentialed`
    is the optional clause (its hosts must sit inside the approved ranges)."""
    return new_engagement(load_site(SITE, sites_root), eid, "A Approver", "CISO",
                          "a@example.com", list(ranges), list(profiles), start, end,
                          start.date(), hosts=list(hosts), credentialed=credentialed)


def host_infos(missing: tuple[str, ...] = ()) -> dict:
    """What this machine has, as the page reads it: every tool a stage calls, found and uncapped, less
    the ones a test says are missing — kept as a key with no path, the shape `tools.inventory` answers
    with (`scanengine/tools.py:150-158`). The page's gate asks for a **probing** inventory, the one a
    run gets (`app/web_scans.py`: `_probed_inventory`, a clean answer probed once per process), and this fake answers
    both ways, so a tool a test removes is one that is *not found* and no identity check is planted
    beside it."""
    return {name: tools.ToolInfo(name, None if name in missing else f"/opt/{name}", False)
            for name in tools.STAGE_TOOLS}


def stale_kb(tmp_path: Path, monkeypatch, *, days: int) -> Path:
    """A knowledge base whose every feed the updater knows was fetched `days` ago, pointed at by
    `SCAN_VULNKB`: one row per family, dated, and nothing else — `vulns.kb_meta_rows()` reads meta rows
    and no CVEs, and the doctor folds them by family (`scanengine/doctor.py`: `_is_feed`). Nothing
    here depends on a KB this checkout's host happens to have."""
    stamp = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    path = tmp_path / "kb-stale.sqlite"
    store = VulnStore(path)
    store.initialize()
    for feed in ALL_FEEDS:
        store.set_meta(FeedMeta(feed, f"https://example.invalid/{feed}", stamp, None, None, None,
                                "synthetic", "synthetic"))
    store.close()
    monkeypatch.setenv("SCAN_VULNKB", str(path))
    return path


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
    """The manager's seam: records every argv, log path and env and starts nothing real."""

    def __init__(self):
        self.argvs: list[list[str]] = []
        self.log_paths: list[Path] = []
        self.envs: list[dict] = []                  # what the manager told each child
        self.procs: list[FakeProc] = []

    def __call__(self, argv, log_path, env):
        self.argvs.append(list(argv))
        self.log_paths.append(Path(log_path))
        self.envs.append(dict(env))
        proc = FakeProc()
        self.procs.append(proc)
        return proc


def build(tmp_path, monkeypatch, *, baseline_site=False, missing=()):
    """The page over tmp roots: a valid site with a live and an expired engagement, a site that
    will not load, optionally a third site that has a baseline_file, and this machine's stage tools:
    all found, less `missing`. The doctor's gate the page now runs reads that inventory, so without
    the fake every test here would pass or fail on what this checkout's host happens to install."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / SITE).mkdir(parents=True)
    sites_root.mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.setattr(tools, "inventory", lambda search=None, probe=False: host_infos(missing))
    monkeypatch.setattr("app.web_scans.local_ips", lambda: set())
    # a vendor table of its own, never this machine's: a missing one blocks the gate (DQ3)
    table = tmp_path / "oui.csv"
    table.write_text('RegId,Assigned,Name\n00-11-22,"MA-L",Lab Org\n', encoding="utf-8")
    monkeypatch.setattr(oui, "DEFAULT_OUI", table)
    make_site(sites_root)
    (sites_root / BROKEN).mkdir()
    (sites_root / BROKEN / "scope.allow").write_text("203.0.113.0/24\n")   # no site.yml: broken
    write_engagement(sites_root, EID, start=NOW - timedelta(hours=1),
                     end=NOW + timedelta(hours=1), hosts=(HOST,))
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


def values_of(argv: list[str], name: str) -> list[str]:
    """Every value passed to a repeatable flag, in the order it was passed."""
    return [argv[i + 1] for i, a in enumerate(argv) if a == name]


def field_value(html_text: str, name: str) -> str | None:
    """The `value="…"` of the named text input, whatever order the tag writes its attributes in."""
    for tag in re.findall(r"<input\b[^>]*>", html_text):
        if f'name="{name}"' in tag:
            match = re.search(r'\bvalue="([^"]*)"', tag)
            return unescape(match.group(1)) if match else None
    return None


def record_requests(app, monkeypatch) -> list:
    """Every ScanRequest the page hands the manager; the real `start` still runs it."""
    seen: list = []
    real = app.state.manager.start

    def spy(req):
        seen.append(req)
        return real(req)

    monkeypatch.setattr(app.state.manager, "start", spy)
    return seen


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


def test_the_form_offers_the_engagements_hosts(tmp_path, monkeypatch):
    """An approval can name hostnames beside its ranges, so the form has a field for them and it
    opens holding the selected engagement's own names, kept exactly as the range is kept."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    body = client.get(f"/scans/new?site={SITE}").text
    assert 'name="hosts"' in body                              # the field is there to type into
    assert field_value(body, "hosts") == HOST                   # the engagement's own names


def test_a_hosts_only_engagement_is_selectable(tmp_path, monkeypatch):
    """An approval over names and no range has an empty `ranges`: deciding whether it is usable by
    reading ranges[0] was an IndexError and a 500, not a selectable line."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    write_engagement(tmp_path / "sites", EID_HOSTS_ONLY, ranges=(), hosts=(HOST,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    body = client.get(f"/scans/new?site={SITE}").text
    assert EID_HOSTS_ONLY in option_values(body)                # selectable, range or no range
    assert f"{EID_HOSTS_ONLY} is not selectable" not in body    # nothing is held against it


def test_get_shows_the_baseline_box_only_for_a_site_that_has_one(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch, baseline_site=True)
    assert "Log the window to the triage baseline" not in client.get(
        f"/scans/new?site={SITE}").text                       # no baseline_file: hidden
    resp = client.get("/scans/new?site=base")
    assert resp.status_code == 200
    assert "Log the window to the triage baseline" in resp.text


def test_the_target_preview_names_who_is_left_out_and_counts_the_rest(tmp_path, monkeypatch):
    """One denied address, this machine's own address and one fragile host inside the range: the
    page lists all three, marks the fragile one ports-only, and counts the run's targets without
    the first two — a fragile host is still a target, only a quieter one."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.local_ips", lambda: {"192.0.2.7"})     # in the range
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(WIDE_RANGE,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    body = client.get(f"/scans/new?site={SITE}").text
    assert WIDE_RANGE in body                                  # the engagement's own range, prefilled
    assert "252 in-scope targets in 192.0.2.0/24" in body       # 254 hosts − 1 denied − our own
    assert re.search(r"excluded, scope\.deny[^<]*192\.0\.2\.250", body)
    assert re.search(r"excluded, this machine[^<]*192\.0\.2\.7(?![0-9])", body)
    assert re.search(r"ports only, fragile[^<]*192\.0\.2\.50", body)


def test_the_stage_list_mirrors_the_engine_exactly():
    """The form's stages are a copy of the engine's own order — app/web_scans.py explains why it
    cannot import it — so the copy is checked against the original instead of against itself."""
    assert web_scans.STAGE_ORDER == ENGINE_STAGE_ORDER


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


def test_posting_a_name_starts_a_run_with_two_target_flags(tmp_path, monkeypatch):
    """Names typed beside a range reach the engine as one --target per name, in the order they were
    typed, with the range still its own flag — the manager is handed what the form posted."""
    app, launcher, client = build(tmp_path, monkeypatch)
    seen = record_requests(app, monkeypatch)
    write_engagement(tmp_path / "sites", EID_NAMES, hosts=("a.example.com", "b.example.com"),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    resp = post(client, app, engagement=EID_NAMES, hosts="a.example.com, b.example.com")
    assert resp.status_code == 303
    assert len(seen) == 1
    req = seen[0]
    assert isinstance(req, ScanRequest)
    assert req.hosts == ("a.example.com", "b.example.com")
    assert req.range == RANGE
    assert values_of(launcher.argvs[0], "--target") == ["a.example.com", "b.example.com"]
    assert flag(launcher.argvs[0], "--range") == RANGE


def test_posting_only_names_starts_a_run_with_no_range(tmp_path, monkeypatch):
    """A range left empty posts empty, so the engine gets no --range at all: an empty flag value
    would be a CIDR of "" to the CLI, not the absence of one."""
    app, launcher, client = build(tmp_path, monkeypatch)
    seen = record_requests(app, monkeypatch)
    write_engagement(tmp_path / "sites", EID_HOSTS_ONLY, ranges=(), hosts=(HOST,),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))
    resp = post(client, app, engagement=EID_HOSTS_ONLY, range="", hosts=HOST)
    assert resp.status_code == 303
    assert seen[0].range == ""
    assert seen[0].hosts == (HOST,)
    argv = launcher.argvs[0]
    assert "--range" not in argv
    assert values_of(argv, "--target") == [HOST]


def test_a_name_the_engagement_does_not_cover_is_a_form_error_and_starts_nothing(
        tmp_path, monkeypatch):
    """A name the site's scope.hosts allows but this approval does not carry is refused by the
    engine's own check, on the page, with the typed names still in the field."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, hosts="www.example.com")           # allowed, but not approved
    assert resp.status_code == 400
    assert "host www.example.com is not covered by engagement" in resp.text
    assert field_value(resp.text, "hosts") == "www.example.com"  # kept, as the range is
    assert launcher.argvs == []


def test_neither_range_nor_hosts_is_a_form_error(tmp_path, monkeypatch):
    """A run has to have a target: an address range, a name, or both."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, range="", hosts=None)
    assert resp.status_code == 400
    assert "give a range or at least one hostname" in resp.text
    assert launcher.argvs == []


def test_a_url_in_the_hosts_field_is_a_form_error_naming_the_field(tmp_path, monkeypatch):
    """The hosts field is checked by hostscope.split_hosts, the same function the CLI's --target
    calls, so the browser is refused in the engine's own words, entry by entry."""
    app, launcher, client = build(tmp_path, monkeypatch)
    typed = "https://app.example.com/"
    resp = post(client, app, hosts=typed)
    assert resp.status_code == 400
    names, problems = hostscope.split_hosts(typed)
    assert names == [] and len(problems) == 1                    # the one entry, refused
    assert problems[0] in unescape(resp.text)                    # the engine's line, verbatim
    assert launcher.argvs == []


def test_post_with_no_stages_selected_is_refused(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, stages=None)
    assert resp.status_code == 400
    assert "stage" in resp.text.lower()                      # says what is wrong
    assert launcher.argvs == []


def test_post_with_a_stage_outside_the_profile_is_refused(tmp_path, monkeypatch):
    """SAFE1: the form refuses what `scan run` refuses — a `quick` run asking for `versions` — in
    the engine's own line (`engagement.stage_problems`), and launches nothing."""
    from scanengine.engagement import load_profiles, stage_problems
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, stages=["discover", "versions"])
    assert resp.status_code == 400
    expected = stage_problems(load_profiles(web_scans.PROFILES_FILE), "quick", ["versions"])
    assert expected and expected[0] in unescape(resp.text)
    assert launcher.argvs == []


def test_post_with_a_subset_of_the_profiles_stages_starts_the_run(tmp_path, monkeypatch):
    """SAFE1: narrowing is allowed — `standard` with only ports and web is launched as asked."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="standard", stages=["ports", "web"])
    assert resp.status_code == 303
    assert flag(launcher.argvs[0], "--stages") == "ports,web"


def test_the_standard_post_leaves_winreg_out_and_starts_the_run(tmp_path, monkeypatch):
    """must-fix 1, end to end: the form's own default for standard, posted as the page renders it,
    launches with a --stages that holds no winreg — the console's default is never an ask."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="standard", stages=web_scans._default_stages("standard"))
    assert resp.status_code == 303
    assert "winreg" not in flag(launcher.argvs[0], "--stages").split(",")


def test_a_ticked_winreg_without_the_credentialed_clause_is_refused_on_the_form(
        tmp_path, monkeypatch):
    """must-fix 1: the engine reads a winreg in --stages as a credentialed ask, so the form refuses
    a ticked winreg on an engagement with no such clause itself — in the engine's own sentence,
    before a run folder or a child process exists, rather than letting `scan run` exit 2 into the
    engine log."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="standard",
                stages=["discover", "ports", "versions", "smb", "winreg"])
    assert resp.status_code == 400
    assert (f"engagement {EID} has no credentialed clause with smb-registry; "
            "the winreg stage cannot run") in unescape(resp.text)
    assert launcher.argvs == []


NARROW_HELP = "a run may only narrow its profile's stages"


def stage_boxes(html: str) -> dict[str, str]:
    """Each stage checkbox on the page, by stage name, mapped to the rest of its <input> tag."""
    return {m.group(2): m.group(1) + m.group(3) for m in re.finditer(
        r'<input type="checkbox" name="stages"([^>]*?)value="([^"]*)"([^>]*)>', html)}


def disabled(boxes: dict[str, str]) -> set[str]:
    return {name for name, attrs in boxes.items() if re.search(r"\bdisabled\b", attrs)}


def test_get_disables_the_stages_outside_the_selected_profile(tmp_path, monkeypatch):
    """SAFE1 follow-up: the form opens on the engagement's first profile (quick) and every stage quick
    does not run is shown disabled, with the rule said beside them; quick's own stages stay ticked."""
    app, _, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new", params={"site": SITE})
    assert resp.status_code == 200
    boxes = stage_boxes(resp.text)
    shown = set(web_scans.STAGE_ORDER)                   # T11: the tiers are on, so the fragile box is offered too
    assert set(boxes) == shown and "fragile" in disabled(boxes)     # quick does not run it
    quick = web_scans._profile_stages("quick")
    assert disabled(boxes) == shown - set(quick)
    assert all("checked" in boxes[s] for s in quick)
    assert NARROW_HELP in unescape(resp.text)


def test_get_with_a_profile_shows_that_profiles_stages(tmp_path, monkeypatch):
    """`?profile=standard` (the link the page offers for each other approved profile) renders the form
    for standard: standard selected and every standard stage enabled. All are ticked except winreg:
    the console always hands the checked stages to the engine as `--stages`, and the engine reads a
    winreg there as a credentialed ask, so the default leaves it unticked on an engagement whose
    clause carries no smb-registry (must-fix 1; the clause's own case is the test below)."""
    app, _, client = build(tmp_path, monkeypatch)
    first = client.get("/scans/new", params={"site": SITE}).text
    assert f'href="/scans/new?site={SITE}&amp;profile=standard"' in first
    resp = client.get("/scans/new", params={"site": SITE, "profile": "standard"})
    assert resp.status_code == 200
    assert re.search(r'<option value="standard"\s+selected>', resp.text)
    boxes = stage_boxes(resp.text)
    standard = web_scans._profile_stages("standard")
    ticked = web_scans._default_stages("standard")
    assert "fragile" in standard and "fragile" in ticked   # T11: the profile's fragile stage is offered and ticked
    assert "winreg" in standard and "winreg" not in ticked   # the default is never a credentialed ask
    assert disabled(boxes) == set(web_scans.STAGE_ORDER) - set(standard)
    assert all("checked" in boxes[s] for s in ticked)
    assert "checked" not in boxes["winreg"]               # offered, just not ticked
    assert "disabled" not in boxes["winreg"]


def test_the_standard_form_ticks_winreg_with_the_credentialed_clause(tmp_path, monkeypatch):
    """must-fix 1, the other way: an engagement whose clause carries smb-registry makes winreg part
    of the form's default again, so a credentialed standard scan opens with its own stage ticked."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    write_engagement(tmp_path / "sites", EID_CRED, profiles=("standard",),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1),
                     credentialed=Credentialed(hosts=("192.0.2.2/32",),
                                               methods=("smb-registry",)))
    boxes = stage_boxes(client.get("/scans/new", params={"site": SITE, "profile": "standard"}).text)
    assert "checked" in boxes["winreg"]
    assert "winreg" in web_scans._default_stages("standard", ("smb-registry",))


def test_the_form_shows_no_fragile_box_while_tiers_are_off(tmp_path, monkeypatch):
    """NEXT 343 T8 review r0 MF-2 (spec v6 §5.4): in shadow mode there is no fragile stage, so the standard form offers
    no box for it and the profile's own stage list, as the form reads it, leaves it out. T11: on since, so patched off."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    app, _, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new", params={"site": SITE, "profile": "standard"})
    assert resp.status_code == 200
    assert "fragile" not in stage_boxes(resp.text)
    assert "fragile" not in web_scans._profile_stages("standard")


def test_a_stale_post_naming_fragile_while_tiers_are_off_launches_no_fragile_stage(tmp_path, monkeypatch):
    """A page rendered before the stage was withdrawn can still post `fragile`; in shadow mode it is planned as no stage,
    so the engine command line never names it (the CLI drops a profile's entry and refuses a hand-written one). T11: on
    since, so patched off."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="standard", stages=["ports", "fragile"])
    assert resp.status_code == 303
    assert flag(launcher.argvs[0], "--stages") == "ports"


def test_with_the_tiers_on_a_stale_post_naming_fragile_launches_it(tmp_path, monkeypatch):
    """Tests review r1 MINOR-3, the on-counterpart: with the tiers on the form's filter keeps `fragile`, so a stale or
    hand-made post naming it reaches the engine command line. What that run may touch is the CLI's and the guard's to
    decide (test_fragile_tiers_on_pins: `--stages ports,fragile` on a site with no fragile mode reaches nothing)."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", True)
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, profile="standard", stages=["ports", "fragile"])
    assert resp.status_code == 303
    assert flag(launcher.argvs[0], "--stages") == "ports,fragile"


def test_the_stage_refusal_lines_offer_only_the_stages_shown_while_tiers_are_off(tmp_path, monkeypatch):
    """NEXT 343 T8 review r1 n2: the refusal lines that list the stages a run may choose do not offer `fragile` while
    the tiers are off: choosing it there would only be dropped (a stale post) or refused (a hand-written --stages). T11:
    on since, so patched off."""
    monkeypatch.setattr(tiers, "FRAGILE_TIERS_ON", False)
    app, _, client = build(tmp_path, monkeypatch)
    shown_now = ", ".join(web_scans._shown_stages())
    assert "fragile" not in shown_now
    unknown = unescape(post(client, app, stages=["bogus"]).text)
    assert f"unknown stage 'bogus'; choose from {shown_now}" in unknown
    empty = unescape(post(client, app, stages=None).text)
    assert f"choose at least one stage: {shown_now}" in empty


def test_get_with_a_profile_the_engagement_does_not_approve_opens_on_its_first(tmp_path, monkeypatch):
    """A hand-typed `?profile=full` that the engagement does not approve is not offered: the form
    opens on the engagement's first profile, as it does with no profile at all."""
    app, _, client = build(tmp_path, monkeypatch)
    resp = client.get("/scans/new", params={"site": SITE, "profile": "full"})
    assert resp.status_code == 200
    assert "full" not in option_values(resp.text)
    assert disabled(stage_boxes(resp.text)) == (set(web_scans.STAGE_ORDER)       # T11: fragile is offered too
                                                - set(web_scans._profile_stages("quick")))


def test_a_refused_post_shows_the_stage_outside_its_profile_disabled(tmp_path, monkeypatch):
    """The re-render of a refused quick+versions POST marks versions as not allowed, next to the
    engine's refusal line, so the page and the refusal say the same thing."""
    app, launcher, client = build(tmp_path, monkeypatch)
    resp = post(client, app, stages=["discover", "versions"])
    assert resp.status_code == 400
    boxes = stage_boxes(resp.text)
    assert "versions" in disabled(boxes) and "discover" not in disabled(boxes)
    assert NARROW_HELP in unescape(resp.text)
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


def test_the_full_web_box_passes_full_web_and_is_off_by_default(tmp_path, monkeypatch):
    app, launcher, client = build(tmp_path, monkeypatch)
    assert 'name="full_web"' in client.get(f"/scans/new?site={SITE}").text
    assert post(client, app).status_code == 303
    assert "--full-web" not in launcher.argvs[0]
    app, launcher, client = build(tmp_path / "again", monkeypatch)
    assert post(client, app, full_web="on").status_code == 303
    assert "--full-web" in launcher.argvs[0]


def test_the_page_shows_the_gap_the_cli_refuses_on_and_refuses_the_post_with_it(tmp_path, monkeypatch):
    """Decision E1, the console's half: a host with no nmap cannot run the discover stage the form
    selects, so the page says the doctor's own line, on the GET that opens the form and on the POST that
    refuses to start the run — one wording, the CLI's, and no engine command line was built."""
    app, launcher, client = build(tmp_path, monkeypatch, missing=("nmap",))
    assert INSTALL in client.get(f"/scans/new?site={SITE}").text
    resp = post(client, app)
    assert resp.status_code == 400
    assert INSTALL in resp.text
    assert RANGE in resp.text                                  # the refused run's own values, kept
    assert launcher.argvs == []


def test_a_stale_kb_is_a_gap_the_page_shows_and_the_post_refuses(tmp_path, monkeypatch):
    """The other two families the CLI refuses on and this page could not see (review #3): a KB whose
    newest feed row is 40 days old answers a lookup wrongly, so it blocks (`doctor._kb_check`,
    `KB_HARD_MAX_AGE_DAYS`), and the gate now dates the same rows the run's gate dates. The page says
    the KB's own fix and shows the box that answers `--allow-gaps`; unticked the POST is refused on the
    form, and no engine command line was built — before, the run started, the engine refused, and the
    operator got a 404 run page."""
    app, launcher, client = build(tmp_path, monkeypatch)
    stale_kb(tmp_path, monkeypatch, days=40)
    body = client.get(f"/scans/new?site={SITE}").text
    assert GET_A_KB in body                                      # the vulns step's own words
    assert 'name="allow_gaps"' in body                            # the box the CLI's flag answers
    resp = post(client, app)
    assert resp.status_code == 400
    assert GET_A_KB in resp.text                # the refused launch, said on the form that starts it
    assert launcher.argvs == []
    assert post(client, app, allow_gaps="on").status_code == 303
    assert "--allow-gaps" in launcher.argvs[0]


def test_a_fresh_form_shows_the_gaps_as_gaps_and_a_refused_post_as_a_refusal(tmp_path, monkeypatch):
    """The page a person lands on has had nothing refused: what this host lacks is shown under
    "Before this scan can start:", beside the box that starts it anyway, and not under "This scan
    cannot start:" — the heading for a launch this page refused, which is what `scan run` would have
    answered with (`scanengine/cli.py`: the same blocking checks, exit 2). After a POST without the
    box, the gaps are the refusal, so the refusal heading appears and the standing invitation does not."""
    app, launcher, client = build(tmp_path, monkeypatch)
    stale_kb(tmp_path, monkeypatch, days=40)
    body = client.get(f"/scans/new?site={SITE}").text
    assert GAPS_HEADING in body                                   # a thing to fix, not a refusal
    assert REFUSAL_HEADING not in body
    assert launcher.argvs == []
    resp = post(client, app)
    assert resp.status_code == 400
    assert REFUSAL_HEADING in resp.text                           # now something was refused
    assert GAPS_HEADING not in resp.text                          # once, under the one heading
    assert GET_A_KB in resp.text


def test_a_fresh_kb_costs_the_form_no_gap(tmp_path, monkeypatch):
    """The same store, fetched today: the KB family is dated, not missing, and nothing blocks. Pinned
    against the stale test above, so neither can pass on a KB check that never ran."""
    app, launcher, client = build(tmp_path, monkeypatch)
    stale_kb(tmp_path, monkeypatch, days=1)
    body = client.get(f"/scans/new?site={SITE}").text
    assert GET_A_KB not in body
    assert 'name="allow_gaps"' not in body
    assert post(client, app).status_code == 303


def test_a_binary_that_fails_its_identity_check_is_a_gap_only_a_probe_can_find(tmp_path,
                                                                              monkeypatch):
    """The second family a page could not see: a binary that is *there* but is not the tool
    (`ToolInfo.rejected`, set only by a probing inventory, `scanengine/tools.py:153-155`). The gate
    asks the probing question, so the page says the run's own sentence — replace it, not install it —
    and refuses the POST the CLI would refuse."""
    app, launcher, client = build(tmp_path, monkeypatch)
    infos = host_infos()
    infos["nmap"] = tools.ToolInfo("nmap", "/opt/nmap", False, None,
                                   "not nmap: identity check failed")
    monkeypatch.setattr(tools, "inventory",
                        lambda search=None, probe=False: dict(infos))    # a different host, probed
    body = client.get(f"/scans/new?site={SITE}").text
    assert "replace it: the binary at /opt/nmap is not nmap" in body
    assert INSTALL not in body                                 # the binary is there; installing is not
    assert post(client, app).status_code == 400
    assert launcher.argvs == []


def test_a_tool_too_busy_to_confirm_is_a_busy_gap_and_is_probed_again_next_time(tmp_path, monkeypatch):
    """NEXT 393: a probe that ran out of time says "busy, try again", never "replace it", and still
    refuses the POST the CLI would refuse; the console does not keep that answer for the life of the
    process (it is about this moment's load, not this host): it keeps it for
    `BUSY_REPROBE_AFTER_S` (r1 MINOR-1: no 40 s probe per page view), the POST inside that minute is
    refused on the kept answer, the first page after it probes again, and a clean answer is then kept
    as before."""
    app, launcher, client = build(tmp_path, monkeypatch)
    now = [5000.0]
    monkeypatch.setattr(web_scans, "_clock", lambda: now[0])
    busy = host_infos()
    busy["nmap"] = tools.ToolInfo("nmap", "/opt/nmap", False, None,
                                  tools.TIMED_OUT.format(name="nmap"), timed_out=True)
    answers, probes = [busy, busy, host_infos()], []

    def seam(search=None, probe=False):
        probes.append(probe)
        return dict(answers[min(len(probes) - 1, 2)])
    monkeypatch.setattr(tools, "inventory", seam)
    body = unescape(client.get(f"/scans/new?site={SITE}").text)
    assert ("try again in a few minutes: the machine was too busy to confirm nmap; if a quiet machine "
            "still says this, run /opt/nmap --version by hand") in body
    assert "replace it" not in body and INSTALL not in body
    assert post(client, app).status_code == 400 and launcher.argvs == []    # the kept answer refuses
    assert probes == [True]
    now[0] += web_scans.BUSY_REPROBE_AFTER_S
    assert post(client, app).status_code == 400 and launcher.argvs == []    # probed again: still busy
    now[0] += web_scans.BUSY_REPROBE_AFTER_S
    body = unescape(client.get(f"/scans/new?site={SITE}").text)
    assert "too busy" not in body
    now[0] += 10 ** 6
    client.get(f"/scans/new?site={SITE}")
    assert probes == [True, True, True]          # busy, busy (the POST after the minute), clean; then kept


def test_a_broken_exceptions_file_costs_the_form_nothing_and_starts_the_run(tmp_path, monkeypatch):
    """The page's gate reads the site's `exceptions.yml` as the CLI's does, so both ask the same
    questions of one folder — and an unreadable item is an annotation on the run, never a reason to
    refuse a launch (`scanengine/doctor.py`: `_exception_checks`, blocking False). The loader's line
    belongs to the findings page, not to this form, and it costs the run no gap box either."""
    app, launcher, client = build(tmp_path, monkeypatch)
    (tmp_path / "sites" / SITE / "exceptions.yml").write_text(
        "exceptions:\n  - rule: smbv1-enabled\n    device: 192.0.2.10\n", encoding="utf-8")
    body = client.get(f"/scans/new?site={SITE}").text
    assert "missing reason" not in body                        # said nowhere on the launch form
    assert 'name="allow_gaps"' not in body                     # nothing blocking, so no box
    assert post(client, app).status_code == 303
    assert "--allow-gaps" not in launcher.argvs[0]


def test_the_gaps_box_starts_the_run_anyway_and_passes_the_flag(tmp_path, monkeypatch):
    """The checkbox the CLI's `--allow-gaps` answers: unticked, the gap above is a refusal; ticked, the
    launch goes ahead with the flag and the engine records what it started despite. A host with every
    tool is shown no gap at all, and an unticked box there costs nothing."""
    app, launcher, client = build(tmp_path, monkeypatch, missing=("nmap",))
    assert 'name="allow_gaps"' in client.get(f"/scans/new?site={SITE}").text
    assert post(client, app).status_code == 400
    assert post(client, app, allow_gaps="on").status_code == 303
    assert "--allow-gaps" in launcher.argvs[0]
    app, launcher, client = build(tmp_path / "again", monkeypatch)
    assert INSTALL not in client.get(f"/scans/new?site={SITE}").text     # nothing to warn about
    assert post(client, app).status_code == 303
    assert "--allow-gaps" not in launcher.argvs[0]


def test_the_new_scan_page_says_a_retired_site_key_does_nothing(tmp_path, monkeypatch):
    # NEXT 70 (b): the console says what `scan doctor` prints as `scan: note:`, as a note, not a gap
    import yaml
    from scanengine.site import HIDE_LOW_NOFIX_GONE
    app, _, client = build(tmp_path, monkeypatch)
    assert "site-notices" not in client.get("/scans/new", params={"site": SITE}).text
    yml = tmp_path / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(yml.read_text())
    cfg["vulns"] = {"hide_low_nofix": True}
    yml.write_text(yaml.safe_dump(cfg))
    html = client.get("/scans/new", params={"site": SITE}).text
    assert "site-notices" in html and HIDE_LOW_NOFIX_GONE in html
    assert "Before this scan can start:" not in html          # it stops nothing


def test_a_refused_post_still_shows_the_site_note_outside_the_cannot_start_box(tmp_path,
                                                                               monkeypatch):
    # NEXT 70 (f): a POST refused for another reason (no stage) still says the retired key's note,
    # in its own box, never as one of the reasons the scan cannot start
    import yaml
    from scanengine.site import HIDE_LOW_NOFIX_GONE
    app, _, client = build(tmp_path, monkeypatch)
    yml = tmp_path / "sites" / SITE / "site.yml"
    cfg = yaml.safe_load(yml.read_text())
    cfg["vulns"] = {"hide_low_nofix": True}
    yml.write_text(yaml.safe_dump(cfg))
    resp = post(client, app, stages=None)
    assert resp.status_code == 400
    html = resp.text
    assert "site-notices" in html and HIDE_LOW_NOFIX_GONE in html
    start = html.index("This scan cannot start:")
    refused = html[start:html.index("</div>", start)]          # the refusal box, up to its end
    assert HIDE_LOW_NOFIX_GONE not in refused and "site-notices" not in refused


# the two refusals with no run to name (X NIT-5): the texts, pinned as the page shows them
REFUSED_ELSEWHERE = "another console's scan is starting: one scan at a time"
REFUSED_HERE = "a scan is starting: one scan at a time"


def test_another_consoles_starting_scan_never_reads_none(tmp_path, monkeypatch):
    """Pen xhigh R3 item 4 (MINOR-2): a SlotBusy, or another console's marker with no site yet, is a
    409 that says another console's scan is starting: never "None · None" or /runs/None/…."""
    from app.manager import RunInProgress, SlotBusy
    ANOTHER_CONSOLE, A_SCAN_STARTING = REFUSED_ELSEWHERE, REFUSED_HERE
    app, launcher, client = build(tmp_path, monkeypatch)
    for refusal in (SlotBusy(), RunInProgress(None, "20261112_145000"), RunInProgress(SITE, None)):
        def refuse(req, refusal=refusal):
            raise refusal

        monkeypatch.setattr(app.state.manager, "start", refuse)
        resp = post(client, app)
        assert resp.status_code == 409, refusal
        assert "None" not in resp.text and "/runs/None" not in resp.text, refusal
        assert "scan is starting" in resp.text, refusal
        assert ANOTHER_CONSOLE in unescape(resp.text) and A_SCAN_STARTING not in unescape(resp.text), refusal
    assert launcher.argvs == []


def test_this_consoles_own_starting_call_is_not_another_consoles(tmp_path, monkeypatch):
    """X NIT-5: this console's own quickstart call, before its run folder (no site yet), refuses a classic
    start with the same 409, but says "a scan is starting", never "another console's"."""
    from app.manager import RunInProgress
    ANOTHER_CONSOLE, A_SCAN_STARTING = REFUSED_ELSEWHERE, REFUSED_HERE
    app, launcher, client = build(tmp_path, monkeypatch)

    def refuse(req):
        raise RunInProgress(None, "20261112_145000", here=True)

    monkeypatch.setattr(app.state.manager, "start", refuse)
    resp = post(client, app)
    assert resp.status_code == 409
    page = unescape(resp.text)
    assert A_SCAN_STARTING in page and ANOTHER_CONSOLE not in page and "another console" not in page
    assert "None" not in resp.text and "/runs/None" not in resp.text
    assert launcher.argvs == []


def test_a_start_that_fails_with_an_os_error_is_a_500_never_cached(tmp_path, monkeypatch):
    """Pen xhigh R3 item 6 (NIT-2): the manager's fail-closed marker write (an OSError) is a 500
    with no-store and a line that says the scan did not start, never the error's own text."""
    app, launcher, client = build(tmp_path, monkeypatch)

    def broken(req):
        raise OSError(28, "No space left on device (test)", "/runs/.quickstart/x.pid")

    monkeypatch.setattr(app.state.manager, "start", broken)
    resp = post(client, app)
    assert resp.status_code == 500 and resp.headers["cache-control"] == "no-store"
    assert "could not be started" in resp.text and ".quickstart" not in resp.text


def test_a_start_while_a_failed_stops_tool_lives_shows_that_sentence(tmp_path, monkeypatch):
    """P2 O-1 / fix-round F-3: the New-scan page names the run and says why, never "open it to stop it"."""
    import os
    import shutil
    import signal
    import subprocess

    from app.manager import TOOL_LEFT_RUNNING
    from scanengine.run import RunState, StageState
    app, launcher, client = build(tmp_path, monkeypatch)
    run_id = "20261112_100000"
    run_dir = tmp_path / "runs" / SITE / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range="192.0.2.0/29", profile="quick", started="2026-11-12T10:00:00+05:30",
             scanner_ip="192.0.2.6", privileged=False, state="stopped", site=SITE, engagement=None,
             scope_sha256=None, stages={"discover": StageState(state="stopped")},
             tools={"sleep": {"path": shutil.which("sleep") or "/bin/sleep", "version": None,
                              "privileged": False}}).save(run_dir)
    tool = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        (run_dir / "tool-pgids").write_text(f"{tool.pid}\n")
        app.state.manager.last_stop_failed = {"site": SITE, "run_id": run_id, "kind": "classic"}
        resp = post(client, app)
        assert resp.status_code == 409
        assert TOOL_LEFT_RUNNING in resp.text and f"/runs/{SITE}/{run_id}" in resp.text
        assert "open it to watch or stop it" not in resp.text
        assert launcher.argvs == []
    finally:
        os.killpg(tool.pid, signal.SIGKILL)
        tool.wait(timeout=30)


# ---- P5 G1: the builder produces the run the CLI would run ------------------------------------------------------
EID_ALL = "2026-12-lab-all"            # every profile, and the credentialed clause winreg needs
PROFILE_NAMES = ("quick", "standard", "full")


def all_profiles_app(tmp_path, monkeypatch, *, analyst=False):
    """build() plus an approval of all three profiles whose clause carries smb-registry (so a ticked winreg is an
    ask the engagement covers), and optionally a site with an analyst block (so the analyst box is offered)."""
    app, launcher, client = build(tmp_path, monkeypatch)
    sites = tmp_path / "sites"
    if analyst:
        cfg = yaml.safe_load((sites / SITE / "site.yml").read_text())
        cfg["analyst"] = {"url": "http://192.0.2.9:8080", "model": "m"}
        (sites / SITE / "site.yml").write_text(yaml.safe_dump(cfg))
    write_engagement(sites, EID_ALL, profiles=PROFILE_NAMES, hosts=(HOST, "www.example.com"), start=NOW - timedelta(hours=1),
                     end=NOW + timedelta(hours=1),
                     credentialed=Credentialed(hosts=("192.0.2.2/32",), methods=("smb-registry",)))
    return app, launcher, client


def engine_namespace(argv: list[str]):
    """The CLI's own parse of the words after `python -m scanengine.cli`."""
    return build_parser().parse_args(argv[3:])


def typed(profile, stages, *, hosts=(), baseline=True, analyst=True, full_web=False, allow_gaps=False, run_id):
    """The `scan run` line an operator would type for the same choices."""
    line = ["run", "--site", SITE, "--engagement", EID_ALL, "--range", RANGE, "--profile", profile,
            "--stages", ",".join(stages), "--run-id", run_id]
    for name in hosts:
        line += ["--target", name]
    for on, opt in ((baseline, "--no-baseline"), (analyst, "--no-analyst"), (full_web, "--full-web"),
                    (allow_gaps, "--allow-gaps")):
        if (on and opt == "--full-web") or (on and opt == "--allow-gaps") or (not on and opt in ("--no-baseline", "--no-analyst")):
            line.append(opt)
    return line


def stage_cases():
    """Per profile: every stage the profile offers toggled off on its own, and all on."""
    out = []
    for profile in PROFILE_NAMES:
        offered = web_scans._profile_stages(profile)
        out.append((profile, offered))
        out += [(profile, [s for s in offered if s != off]) for off in offered if len(offered) > 1]
    return out


@pytest.mark.parametrize("profile,stages", stage_cases(), ids=lambda v: v if isinstance(v, str) else ",".join(v))
def test_the_builder_posts_the_run_the_cli_parses_the_same(tmp_path, monkeypatch, profile, stages):
    """THE GATE: for each profile and each stage toggled off (and all on) the argv the manager builds parses, with the
    CLI's own parser, to the namespace the hand-written `scan run` line parses to."""
    app, launcher, client = all_profiles_app(tmp_path, monkeypatch)
    resp = post(client, app, engagement=EID_ALL, profile=profile, stages=stages)
    assert resp.status_code == 303
    argv = launcher.argvs[0]
    run_id = flag(argv, "--run-id")
    assert engine_namespace(argv) == build_parser().parse_args(typed(profile, stages, run_id=run_id))


@pytest.mark.parametrize("opts", [
    {}, {"baseline": False}, {"analyst": False}, {"full_web": True}, {"allow_gaps": True},
    {"hosts": (HOST,)}, {"hosts": (HOST, "www.example.com")},
    {"baseline": False, "analyst": False, "full_web": True, "allow_gaps": True, "hosts": (HOST,)}],
    ids=lambda o: ",".join(sorted(o)) or "defaults")
@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_the_builders_options_parse_the_same_as_the_typed_flags(tmp_path, monkeypatch, profile, opts):
    """baseline, analyst, full web, allow-gaps and hostnames: on and off, on a site that offers the analyst box."""
    app, launcher, client = all_profiles_app(tmp_path, monkeypatch, analyst=True)
    stages = web_scans._profile_stages(profile)[:2]
    form = {"hosts": ",".join(opts["hosts"]) if "hosts" in opts else None,
            "baseline": "on" if opts.get("baseline", True) else None,
            "analyst": "on" if opts.get("analyst", True) else None,
            "full_web": "on" if opts.get("full_web") else None,
            "allow_gaps": "on" if opts.get("allow_gaps") else None}
    resp = post(client, app, engagement=EID_ALL, profile=profile, stages=stages, **form)
    assert resp.status_code == 303
    argv = launcher.argvs[0]
    run_id = flag(argv, "--run-id")
    typed_line = typed(profile, stages, run_id=run_id, **opts)
    assert engine_namespace(argv) == build_parser().parse_args(typed_line)
    assert engine_namespace(argv).no_analyst is (not opts.get("analyst", True))     # the box really reached the flag


def test_a_ticked_winreg_without_the_clause_is_refused_where_the_cli_refuses_it(tmp_path, monkeypatch):
    """The one combination the form cannot post: standard with every stage on for an approval with no credentialed
    clause. The form refuses with the engine's sentence and starts nothing (the CLI exits 2 on the same words)."""
    app, launcher, client = all_profiles_app(tmp_path, monkeypatch)
    resp = post(client, app, engagement=EID, profile="standard", stages=web_scans._profile_stages("standard"))
    assert resp.status_code == 400 and launcher.argvs == []
    assert "has no credentialed clause with smb-registry; the winreg stage cannot run" in unescape(resp.text)


@pytest.mark.parametrize("tiers", [False, True])
def test_a_fragile_box_posts_only_while_the_tiers_are_on(tmp_path, monkeypatch, tiers):
    """Tiers off: the form does not offer fragile and a stale post drops it (the CLI drops a profile's own fragile).
    Tiers on: it is offered and reaches --stages exactly as typed."""
    monkeypatch.setattr(web_scans, "_tiers_on", lambda: tiers)
    app, launcher, client = all_profiles_app(tmp_path, monkeypatch)
    resp = post(client, app, engagement=EID_ALL, profile="standard", stages=["ports", "fragile"])
    assert resp.status_code == 303
    expected = ["ports", "fragile"] if tiers else ["ports"]
    assert engine_namespace(launcher.argvs[0]) == build_parser().parse_args(
        typed("standard", expected, run_id=flag(launcher.argvs[0], "--run-id")))


# ---- P5 G1: estimated time and effective rates -----------------------------------------------------------------
SCALE_SITE = Intensity(preset="scale")


def run_estimate(targets, stages, *, site=SCALE_SITE, eng=None, profile="standard", naabu=True, budget_s=None):
    return prestart.form_estimate(targets, stages, site_intensity=site, engagement_intensity=eng, profile_name=profile,
                                  ports_extra=(), site_rules=None, naabu=naabu, budget_s=budget_s)


def test_form_estimate_is_the_engines_own_figure_under_the_runs_resolved_intensity():
    eng = Intensity(preset="today")                      # an approval that caps the site's scale preset
    resolved, notes = resolve_intensity(SCALE_SITE, eng)
    got = run_estimate(6, ["discover", "ports", "versions", "web", "tls", "smb", "wazuh"], eng=eng)
    assert got["discover"] == estimate.duration_text(estimate.estimate("discover", {"targets": 6}, resolved))
    assert resolved.preset == "today" and resolved != resolve_intensity(SCALE_SITE)[0]    # the cap is in the figures
    assert got["ports"] == prestart.words(prestart.ports_bound([("0.0.0.0/0", None, 6)], deny=[], intensity=SCALE_SITE,
                                          ports_extra=(), site_rules=None, naabu=True, engagement_intensity=eng))
    assert [s for s, _ in got["later"]] == ["versions", "web", "tls"]
    assert got["no_estimate"] == ["smb", "wazuh"]            # no model: said so, never a number
    assert got["notes"] == notes and notes
    assert dict(got["rates"]) == {"Web requests per second": resolved.web_rps, "Web requests at once": resolved.web_concurrency,
                                  "TLS checks at once": resolved.tls_parallel, "Port-scan packets per second": resolved.port_rate}


def test_form_estimate_later_stage_is_the_models_figure_with_every_address_answering():
    """The exact keys (hosts, services, targets = the address count) win over the office shares, so the figure
    assumes one web and one TLS service per address; a host with 6 TLS ports takes 6x the TLS time."""
    resolved, _ = resolve_intensity(SCALE_SITE)
    every = {"hosts": 253, "services": 253, "targets": 253, "nuclei": True, "web_split": False}
    share = {"with_open": 253, "nuclei": True, "web_split": False}
    got = dict(run_estimate(253, ["versions", "web", "tls"])["later"])
    assert got == {s: estimate.duration_text(estimate.estimate(s, every, resolved)) for s in ("versions", "web", "tls")}
    for stage in ("versions", "web", "tls"):
        assert estimate.estimate(stage, every, resolved) > estimate.estimate(stage, share, resolved)
        assert got[stage] != estimate.duration_text(estimate.estimate(stage, share, resolved))


@pytest.mark.parametrize("targets,stages", [(None, ["discover", "ports"]), (0, ["ports"]), (1, ["discover"])])
def test_form_estimate_with_no_count_or_no_address_never_raises_and_claims_nothing_false(targets, stages):
    got = run_estimate(targets, stages)
    assert got["known"] is (targets is not None)
    if targets is None:
        assert got["discover"] is None and got["ports"] is None and got["later"] == []
    assert dict(got["rates"])["Web requests per second"] > 0          # the rates are known without a range


def test_form_estimate_an_unticked_stage_has_no_figure_and_the_budget_sentence_names_the_runs_budget():
    """The run uses effective_time_budget (the min of site and engagement), so the page names the run's budget,
    not "this site's". Probe H1: site 2 h, engagement 15 min -> page shows 15 min (the run's budget)."""
    got = run_estimate(6, ["web"], budget_s=60)
    assert got["discover"] is None and got["ports"] is None and [s for s, _ in got["later"]] == ["web"]
    assert "time budget of 1 min" in got["budget"]
    assert "this site's" not in got["budget"]                        # MUST-1: names the run's, not site's
    assert run_estimate(6, ["web"])["budget"] == ""


def test_form_estimate_with_engagement_budget_below_site_shows_the_lower():
    """Budget passed directly: the effective budget (900 s = 15 min) is shown."""
    eng_scale = Intensity(preset="scale", web_rps=10)
    got = run_estimate(6, ["web"], budget_s=900, eng=eng_scale)
    assert "time budget of 15 min" in got["budget"]                 # shows the budget_s that was passed
    assert "this site's" not in got["budget"]


def test_the_later_stage_list_is_the_pipelines():
    assert prestart.LATER_STAGES == tuple(ENGINE_STAGE_ORDER[ENGINE_STAGE_ORDER.index("ports") + 1:])


def test_get_shows_the_estimate_and_the_rates_the_engine_computes(tmp_path, monkeypatch):
    app, _, client = build(tmp_path, monkeypatch)
    monkeypatch.setattr("app.web_scans.tools.find", lambda name, search=None: "/opt/naabu")
    html = unescape(client.get("/scans/new", params={"site": SITE, "profile": "standard"}).text)
    site = load_site(SITE, tmp_path / "sites")
    resolved, _ = resolve_intensity(site.intensity)
    targets = len(site.scope().hosts(RANGE, exclude=set(), links=web_scans.attached_links()))
    assert f"Finding devices ({targets} addresses): about " \
           f"{estimate.duration_text(estimate.estimate('discover', {'targets': targets}, resolved))}" in html
    assert "for each device found" in html and "if all" in html
    assert "if every address answered and had one open service per stage" in html
    assert "No estimate for: smb, login, ssh, fragile, wazuh." in html   # T11 on main: fragile runs, no model
    assert f"Web requests per second: {resolved.web_rps}" in html and f"Port-scan packets per second: {resolved.port_rate}" in html
    assert "read-only" in html and "not limits" in html


def test_a_posted_range_and_profile_move_the_estimate(tmp_path, monkeypatch):
    """A refused POST re-renders the figures for what was posted: a wider range is a bigger discover figure, and another
    profile is another ports line; the page also says the figures are for the form as it loaded."""
    app, _, client = build(tmp_path, monkeypatch)
    write_engagement(tmp_path / "sites", EID_WIDE, ranges=(WIDE_RANGE,), profiles=("quick", "standard"),
                     start=NOW - timedelta(hours=1), end=NOW + timedelta(hours=1))

    def page(**kw):
        return unescape(post(client, app, stages=["discover", "ports", "bogus"], **kw).text)

    def line(html, start):
        return re.search(rf"<li>{start}[^<]*</li>", html).group(0)

    small, wide = page(profile="quick"), page(engagement=EID_WIDE, range=WIDE_RANGE, profile="quick")
    standard = page(engagement=EID_WIDE, range=WIDE_RANGE, profile="standard")
    assert "Finding devices (253 addresses)" in wide      # /24 less the denied .250
    assert line(small, "Finding devices") != line(wide, "Finding devices")
    assert line(wide, "Ports:") != line(standard, "Ports:")
    assert "as this page loaded" in wide and "Changing them here does not update the figures" in wide
    assert "The versions figure includes a typical slowest call" not in wide


def test_the_versions_footnote_appears_with_a_versions_figure(tmp_path, monkeypatch):
    app, _, client = build(tmp_path, monkeypatch)
    html = unescape(post(client, app, profile="standard", stages=["versions", "bogus"]).text)
    assert "The versions figure includes a typical slowest call, so it is not a bound." in html


@pytest.mark.parametrize("engagement,rng,why", [
    (EID_HOSTS_ONLY, "", "No range, so the estimated time is not known"),
    (EID, "192.0.2.0/33", "this range cannot be counted"),
    (EID, "203.0.113.0/29", "this range cannot be counted")])
def test_no_range_or_an_uncountable_one_says_the_estimate_is_not_known(tmp_path, monkeypatch, engagement, rng, why):
    app, _, client = build(tmp_path, monkeypatch)
    write_engagement(tmp_path / "sites", EID_HOSTS_ONLY, ranges=(), hosts=(HOST,), start=NOW - timedelta(hours=1),
                     end=NOW + timedelta(hours=1))
    resp = post(client, app, engagement=engagement, range=rng, hosts=HOST if not rng else None, stages=["discover", "bogus"])
    assert resp.status_code == 400
    page = unescape(resp.text)
    assert why in page and "Finding devices" not in page
    assert "Web requests per second" in page          # the rates are still shown


def test_the_estimate_text_has_no_path_exception_or_extra_address(tmp_path, monkeypatch):
    app, _, client = build(tmp_path, monkeypatch)
    html = unescape(client.get("/scans/new", params={"site": SITE}).text)
    section = html[html.index("Estimated time"):html.index("Log the window") if "Log the window" in html else None]
    assert str(tmp_path) not in section and "Traceback" not in section and "/opt/" not in section


# ---- Page-level tests for effective_time_budget (G1 r4 R1) ----------------------
def test_page_shows_engagement_budget_when_below_site_budget(tmp_path, monkeypatch):
    """R1 H1: site 120 min, engagement 15 min -> page shows 'time budget of 15 min'.
    This would fail with web_scans.py:314 reverted to site.time_budget_s (would show 2 h)."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / SITE).mkdir(parents=True)
    sites_root.mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.setattr(tools, "inventory", lambda search=None, probe=False: host_infos(()))
    monkeypatch.setattr("app.web_scans.local_ips", lambda: set())
    table = tmp_path / "oui.csv"
    table.write_text('RegId,Assigned,Name\n00-11-22,"MA-L",Lab Org\n', encoding="utf-8")
    monkeypatch.setattr(oui, "DEFAULT_OUI", table)

    # Site with 120 min budget
    site_dir = sites_root / SITE
    site_dir.mkdir(parents=True)
    cfg = {"name": SITE, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": str(Path.home() / "nuclei-templates"),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"},
           "time_budget_minutes": 120}
    (site_dir / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in SCOPE_FILES.items():
        (site_dir / fname).write_text(text, encoding="utf-8")

    # Engagement with 15 min budget (written directly)
    eid = "2026-12-lab-budget"
    eng_path = site_dir / "engagements" / f"{eid}.yml"
    eng_path.parent.mkdir(parents=True)
    site = load_site(SITE, sites_root)
    from scanengine.site import scope_sha256
    from scanengine.engagement import checksum as eng_checksum
    sha = scope_sha256(site.dir)
    eng_doc = {
        "id": eid, "site": SITE,
        "approver": {"name": "A Approver", "role": "CISO", "email": "a@example.com"},
        "approved_on": NOW.date(),  # date object, not isoformat string
        "window": {"start": (NOW - timedelta(hours=1)), "end": (NOW + timedelta(hours=1))},
        "ranges": [RANGE], "profiles": ["quick", "standard"],
        "scope_sha256": sha,
        "time_budget_minutes": 15,
    }
    eng_doc["checksum"] = eng_checksum(eng_doc, eid, SITE)
    eng_path.write_text(yaml.safe_dump(eng_doc), encoding="utf-8")

    app = create_app(runs_root, sites_root, launcher=FakeLauncher())
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    html = unescape(client.get("/scans/new", params={"site": SITE, "engagement": eid, "profile": "standard"}).text)
    assert "time budget of 15 min" in html
    assert "time budget of 2 h" not in html


def test_page_shows_engagement_budget_when_site_has_none(tmp_path, monkeypatch):
    """R1 H2: site has no budget, engagement 15 min -> page shows 'time budget of 15 min'.
    This would fail with web_scans.py:314 reverted (would show no budget sentence)."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / SITE).mkdir(parents=True)
    sites_root.mkdir()
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.setattr(tools, "inventory", lambda search=None, probe=False: host_infos(()))
    monkeypatch.setattr("app.web_scans.local_ips", lambda: set())
    table = tmp_path / "oui.csv"
    table.write_text('RegId,Assigned,Name\n00-11-22,"MA-L",Lab Org\n', encoding="utf-8")
    monkeypatch.setattr(oui, "DEFAULT_OUI", table)

    # Site with NO budget
    make_site(sites_root)

    # Engagement with 15 min budget (written directly)
    eid = "2026-12-lab-eng-only"
    site = load_site(SITE, sites_root)
    from scanengine.site import scope_sha256
    from scanengine.engagement import checksum as eng_checksum
    sha = scope_sha256(site.dir)
    eng_path = sites_root / SITE / "engagements" / f"{eid}.yml"
    eng_path.parent.mkdir(parents=True)
    eng_doc = {
        "id": eid, "site": SITE,
        "approver": {"name": "A Approver", "role": "CISO", "email": "a@example.com"},
        "approved_on": NOW.date(),  # date object, not isoformat string
        "window": {"start": (NOW - timedelta(hours=1)), "end": (NOW + timedelta(hours=1))},
        "ranges": [RANGE], "profiles": ["quick", "standard"],
        "scope_sha256": sha,
        "time_budget_minutes": 15,
    }
    eng_doc["checksum"] = eng_checksum(eng_doc, eid, SITE)
    eng_path.write_text(yaml.safe_dump(eng_doc), encoding="utf-8")

    app = create_app(runs_root, sites_root, launcher=FakeLauncher())
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    html = unescape(client.get("/scans/new", params={"site": SITE, "engagement": eid, "profile": "standard"}).text)
    assert "time budget of 15 min" in html


def test_estimate_panel_is_absent_on_form_estimate_exception(tmp_path, monkeypatch):
    """NIT 4 optional test: form_estimate raises -> panel absent, page still 200."""
    app, _, client = build(tmp_path, monkeypatch)
    def boom(*args, **kwargs):
        raise TypeError("boom")
    monkeypatch.setattr(prestart, "form_estimate", boom)
    resp = client.get("/scans/new", params={"site": SITE, "profile": "standard"})
    assert resp.status_code == 200
    html = unescape(resp.text)
    assert "Estimated time" not in html or '<div class="estimate">' not in html
# -- the scope lists: append to scope.deny / scope.fragile from the builder (P5 G3) -----------------
# The page edits the very files the guard reads (Site.scope() -> scope.load_cidrs), add-only. FREE
# is a site with no engagement (free / acknowledgement-only); SITE ("lab") is managed. The console's
# clock is injected (STAMP), so the comment each written line carries is known here.

FREE = "free"
STAMP = datetime(2026, 12, 9, 22, 0, tzinfo=IST)
STAMP_ISO = "2026-12-09T22:00:00+05:30"
FREE_FILES = {"scope.allow": "198.51.100.0/24\n", "scope.deny": "# hand list\n198.51.100.1/32\n",
              "scope.fragile": "198.51.100.50/32\n"}
MANAGED_WORDS = ("this site has an approval (engagement): edit its scope files by hand, then write a "
                 "new engagement")
NO_DENY_WORDS = "this site says it excludes nothing; remove no_deny_list from site.yml by hand first"
RUNNING_WORDS = "a scan of this site is running or starting, or its run data is in use: add entries after it ends"
NOT_WRITTEN_WORDS = "nothing was changed"


def added(cidr: str) -> bytes:
    return f"{cidr}   # added in the console {STAMP_ISO}\n".encode()


def build_free(tmp_path, monkeypatch, files: dict | None = None, name: str = FREE):
    """The page over tmp roots (`build`) plus a site with no engagement, and the console clock at STAMP."""
    app, launcher, client = build(tmp_path, monkeypatch)
    d = make_site(tmp_path / "sites", name)
    for fname, text in (files or FREE_FILES).items():
        (d / fname).write_text(text, encoding="utf-8")
    app.state.manager.clock = lambda: STAMP
    return app, launcher, client, d


def post_list(client, app, name: str = FREE, **fields):
    data = {"token": app.state.console.token, "site": name, "kind": "deny", "entries": "198.51.100.7"}
    data.update(fields)
    return client.post("/scans/scope-lists", data={k: v for k, v in data.items() if v is not None},
                       follow_redirects=False)


def scope_bytes(d: Path) -> dict:
    return {f: (d / f).read_bytes() for f in ("scope.allow", "scope.deny", "scope.fragile")
            if (d / f).is_file()}


def audit_records(tmp_path: Path, name: str = FREE) -> list[dict]:
    import json
    f = tmp_path / "runs" / name / "audit.jsonl"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def free_network():
    from scanengine.scopeprop import propose
    addr = "2: eth0    inet 198.51.100.10/24 brd 198.51.100.255 scope global eth0\\       valid_lft forever\n"
    route = "203.0.113.1 via 198.51.100.1 dev eth0 src 198.51.100.10 uid 0\n    cache\n"
    neigh = "198.51.100.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
    (n,) = propose(addr, route, neigh).networks
    return n


@pytest.mark.parametrize("kind", ["deny", "fragile"])
def test_an_appended_entry_is_what_the_guard_reads_and_keeps_the_acknowledgement(tmp_path, monkeypatch, kind):
    """G3 RED 1: on an acknowledgement-only site the new line is the old bytes plus one canonical line,
    the reloaded scope holds it, the acknowledgement still stands (an addition only narrows), the
    preview excludes it, the page lists it and the site's audit log has one line for it."""
    import ipaddress
    from scanengine import authorisation
    from scanengine.authorisation import acknowledge, check_ack, load_acknowledgement, network_token
    app, _, client, d = build_free(tmp_path, monkeypatch)
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("SUDO_USER", "operator")
    monkeypatch.setattr(authorisation, "_uid", lambda: 0)
    site, network = load_site(FREE, tmp_path / "sites"), free_network()
    acknowledge(site, network, token=network_token(site, network), now=STAMP)
    assert check_ack(load_acknowledgement(site), site, network) == []
    fname = f"scope.{kind}"
    old = (d / fname).read_bytes()
    resp = post_list(client, app, kind=kind)
    assert resp.status_code == 303
    assert resp.headers["location"].split("&")[0] == f"/scans/scope-lists?site={FREE}"   # the add page
    assert (d / fname).read_bytes() == old + added("198.51.100.7/32")
    site = load_site(FREE, tmp_path / "sites")
    listed = site.scope().deny if kind == "deny" else site.scope().fragile
    assert ipaddress.IPv4Network("198.51.100.7/32") in listed
    assert check_ack(load_acknowledgement(site), site, network) == []
    lines = web_scans._preview(site, "198.51.100.0/28")["lines"]      # .7 is a host of the /28
    word = "excluded, scope.deny: " if kind == "deny" else "ports only, fragile: "
    assert any(line.startswith(word) and "198.51.100.7" in line for line in lines), lines
    page = client.get(resp.headers["location"]).text
    assert "198.51.100.7/32" in page
    assert "198.51.100.7/32" in client.get(f"/scans/new?site={FREE}").text     # the builder lists it, read-only
    records = [r for r in audit_records(tmp_path) if r.get("event") == "scope_list_added"]
    assert [(r["site"], r["file"], r["cidrs"], r["ts"]) for r in records] == [
        (FREE, fname, ["198.51.100.7/32"], STAMP_ISO)]


@pytest.mark.parametrize("kind", ["deny", "fragile"])
def test_an_entry_after_a_last_comment_line_with_no_newline_is_not_swallowed(tmp_path, monkeypatch, kind):
    """G3 RED 2: a hand file whose last line is a comment with no final newline: the new CIDR goes on a
    line of its own (a newline first), never inside that comment where load_cidrs would drop it."""
    import ipaddress
    files = {**FREE_FILES, f"scope.{kind}": "198.51.100.1/32   # gateway"}
    app, _, client, d = build_free(tmp_path, monkeypatch, files)
    old = (d / f"scope.{kind}").read_bytes()
    assert post_list(client, app, kind=kind).status_code == 303
    assert (d / f"scope.{kind}").read_bytes() == old + b"\n" + added("198.51.100.7/32")
    scope = load_site(FREE, tmp_path / "sites").scope()
    assert ipaddress.IPv4Network("198.51.100.7/32") in (scope.deny if kind == "deny" else scope.fragile)


def _managed(tmp_path, d):
    return SITE, {}


def _template(tmp_path, d):
    make_site(tmp_path / "sites", "example")
    return "example", {}


def _no_deny_list(tmp_path, d):
    with open(d / "site.yml", "a", encoding="utf-8") as f:
        f.write('no_deny_list: "lab bench: nothing to exclude"\n')
    (d / "scope.deny").write_text("# nothing excluded\n", encoding="utf-8")
    return FREE, {}


def _symlinked_deny(tmp_path, d):
    target = tmp_path / "shared.deny"
    target.write_text("198.51.100.1/32\n", encoding="utf-8")
    (d / "scope.deny").unlink()
    (d / "scope.deny").symlink_to(target)
    return FREE, {}


def _hardlinked_deny(tmp_path, d):
    import os
    os.link(d / "scope.deny", tmp_path / "other-site.deny")        # one file under two names
    return FREE, {}


def _template_copy_deny(tmp_path, d):
    from scanengine import onboarding
    (d / "scope.deny").write_bytes((onboarding.TEMPLATE_DIR / "scope.deny").read_bytes())
    return FREE, {}


def _entries(text):
    return lambda tmp_path, d: (FREE, {"entries": text})


REFUSALS = {
    "managed site": (_managed, 400, MANAGED_WORDS),
    "template site": (_template, 400, "template"),
    "no_deny_list site, deny": (_no_deny_list, 400, NO_DENY_WORDS),
    "symlinked scope.deny": (_symlinked_deny, 400, "not a plain file"),
    "hardlinked scope.deny": (_hardlinked_deny, 400, "not a plain file"),
    "template copy of scope.deny": (_template_copy_deny, 400, "replace the template's sample lines by hand first"),
    "host bits": (_entries("198.51.100.7/24"), 400, "has host bits set"),
    "netmask form": (_entries("198.51.100.0/255.255.255.0"), 400, "not an IPv4 address"),
    "hostmask form": (_entries("198.51.100.0/0.0.0.255"), 400, "not an IPv4 address"),
    "newline injection": (_entries("198.51.100.7\n198.51.100.8"), 400, "not an IPv4 address"),
    "carriage return injection": (_entries("198.51.100.7\r198.51.100.8"), 400, "not an IPv4 address"),
    "comment injection": (_entries("198.51.100.7 # 198.51.100.8"), 400, "not an IPv4 address"),
    "comment glued": (_entries("198.51.100.7#"), 400, "not an IPv4 address"),
    "ipv6": (_entries("2001:db8::1"), 400, "not an IPv4 address"),
    "leading zero": (_entries("198.51.100.07"), 400, "not an IPv4 address"),
    "octet over 255": (_entries("198.51.100.256"), 400, "not an IPv4 address"),
    "prefix over 32": (_entries("198.51.100.7/33"), 400, "not an IPv4 address"),
    "prefix leading zero": (_entries("198.51.100.0/024"), 400, "not an IPv4 address"),
    "integer address": (_entries("3325256711"), 400, "not an IPv4 address"),
    "hostname": (_entries("printer.example.com"), 400, "not an IPv4 address"),
    "nothing given": (_entries(""), 400, "give at least one"),
    "too many": (_entries(",".join(f"198.51.100.{i}" for i in range(100, 165))), 400, "at most 64"),
    "bad kind allow": (lambda t, d: (FREE, {"kind": "allow"}), 400, "deny or fragile"),
    "bad kind file name": (lambda t, d: (FREE, {"kind": "scope.deny"}), 400, "deny or fragile"),
    "bad kind traversal": (lambda t, d: (FREE, {"kind": "../site.yml"}), 400, "deny or fragile"),
    "bad kind repeated": (lambda t, d: (FREE, {"kind": ["deny", "fragile"]}), 400, "once"),
    "entries repeated": (lambda t, d: (FREE, {"entries": ["198.51.100.7", "198.51.100.8"]}), 400, "once"),
    "site repeated": (lambda t, d: (FREE, {"site": [FREE, SITE]}), 400, "once"),
    "site missing": (lambda t, d: (FREE, {"site": None}), 400, "once"),
    "a removal field": (lambda t, d: (FREE, {"remove": "198.51.100.1/32"}), 400, "only adds"),
    "site name not a name": (lambda t, d: ("Free_Site", {}), 400, "not a valid site name"),
    "no such site": (lambda t, d: ("nosuchsite", {}), 400, "cannot be used"),
    "bad token": (lambda t, d: (FREE, {"token": "x" * 43}), 403, ""),
    "missing token": (lambda t, d: (FREE, {"token": None}), 403, ""),
}


@pytest.mark.parametrize("case", list(REFUSALS))
def test_every_scope_list_refusal_changes_no_byte_and_shows_no_path(tmp_path, monkeypatch, case):
    """G3 RED 3: each refusal is its own case: fixed words, no path or exception text, and every scope
    file of every site byte-identical (the managed site's too)."""
    setup, status, words = REFUSALS[case]
    app, launcher, client, d = build_free(tmp_path, monkeypatch)
    name, fields = setup(tmp_path, d)
    before = {p: scope_bytes(p) for p in (tmp_path / "sites").iterdir() if p.is_dir()}
    resp = post_list(client, app, name=name, **fields)
    assert resp.status_code == status, resp.text
    assert words in unescape(resp.text)
    assert str(tmp_path) not in resp.text and "Traceback" not in resp.text and "Error" not in resp.text
    assert {p: scope_bytes(p) for p in (tmp_path / "sites").iterdir() if p.is_dir()} == before
    assert [r for r in audit_records(tmp_path, name) if r.get("event") == "scope_list_added"] == []
    assert launcher.argvs == []


def test_a_no_deny_list_site_may_still_add_to_its_fragile_list(tmp_path, monkeypatch):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    _no_deny_list(tmp_path, d)
    old = (d / "scope.fragile").read_bytes()
    assert post_list(client, app, kind="fragile").status_code == 303
    assert (d / "scope.fragile").read_bytes() == old + added("198.51.100.7/32")


def test_entries_are_written_canonical_and_one_already_listed_is_not_written_again(tmp_path, monkeypatch):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    old = (d / "scope.deny").read_bytes()
    resp = post_list(client, app, entries="198.51.100.1, 198.51.100.64/27 198.51.100.7,198.51.100.7")
    assert resp.status_code == 303
    assert (d / "scope.deny").read_bytes() == old + added("198.51.100.64/27") + added("198.51.100.7/32")
    page = unescape(client.get(resp.headers["location"]).text)
    assert "2 added to scope.deny" in page and "1 already listed" in page
    again = post_list(client, app, entries="198.51.100.70")          # inside the /27 just added
    assert again.status_code == 303
    assert (d / "scope.deny").read_bytes() == old + added("198.51.100.64/27") + added("198.51.100.7/32")


def _run_of_this_site(app, monkeypatch):
    app.state.manager.start(ScanRequest(site=FREE, engagement=None, range="198.51.100.0/29",
                                        profile="quick", stages=["discover"], baseline=False))


def _starting_call_with_no_site(app, monkeypatch):
    """A quickstart call's slot in this console, before its engine named a site (r1: was a patched _running_locked)."""
    monkeypatch.setattr(app.state.manager, "_active", {"kind": "quickstart", "site": None,
                                                         "run_id": "20261209_220000", "proc": FakeProc()})


def _another_console_holds_the_slot(app, monkeypatch):
    import fcntl
    import os
    qdir = app.state.manager.runs_root / ".quickstart"
    qdir.mkdir(parents=True, exist_ok=True)
    fd = os.open(qdir / ".slot.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    app.state.manager.slot_lock_wait = 0.1
    return fd


@pytest.mark.parametrize("busy", [_run_of_this_site, _starting_call_with_no_site,
                                  _another_console_holds_the_slot])
def test_a_scan_running_or_starting_refuses_the_edit_with_409(tmp_path, monkeypatch, busy):
    """G3 RED 4a: the running scan keeps the lists it started with, so the edit waits for it: 409,
    file unchanged. A call with no site yet may be this site's: refused too."""
    import os
    app, launcher, client, d = build_free(tmp_path, monkeypatch)
    before = scope_bytes(d)
    held = busy(app, monkeypatch)
    try:
        resp = post_list(client, app)
    finally:
        if isinstance(held, int):
            os.close(held)
        for proc in launcher.procs:
            proc.finish()
    assert resp.status_code == 409
    assert scope_bytes(d) == before
    assert str(tmp_path) not in resp.text


def test_a_run_of_another_site_does_not_stop_the_edit(tmp_path, monkeypatch):
    app, launcher, client, d = build_free(tmp_path, monkeypatch)
    app.state.manager.start(ScanRequest(site=SITE, engagement=EID, range=RANGE, profile="quick",
                                        stages=["discover"], baseline=False))
    try:
        assert post_list(client, app).status_code == 303
    finally:
        for proc in launcher.procs:
            proc.finish()
    assert (d / "scope.deny").read_bytes().endswith(added("198.51.100.7/32"))


def test_two_appends_at_once_both_land(tmp_path, monkeypatch):
    """G3 RED 4b: two tabs posting at once never lose a line (read, write and check under one lock)."""
    import time as _time
    from scanengine import onboarding
    app, _, client, d = build_free(tmp_path, monkeypatch)
    old = (d / "scope.deny").read_bytes()
    real = onboarding._replace_text

    def slow(f, text):
        _time.sleep(0.3)                     # a slow disk: the other POST arrives meanwhile
        real(f, text)

    monkeypatch.setattr(onboarding, "_replace_text", slow)
    answers: list = []
    threads = [threading.Thread(target=lambda e=e: answers.append(post_list(client, app, entries=e).status_code))
               for e in ("198.51.100.7", "198.51.100.8")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert answers == [303, 303]
    data = (d / "scope.deny").read_bytes()
    assert data.startswith(old)
    assert added("198.51.100.7/32") in data and added("198.51.100.8/32") in data


def _reload_raises(monkeypatch):
    from scanengine import scope
    real = scope.load_cidrs

    def load(path):
        if b"198.51.100.7" in Path(path).read_bytes():
            raise ValueError(f"{path}:9: forced reload failure")
        return real(path)

    monkeypatch.setattr(scope, "load_cidrs", load)


def _reload_drops_the_entry(monkeypatch):
    import ipaddress
    from scanengine import scope
    real = scope.load_cidrs
    monkeypatch.setattr(scope, "load_cidrs", lambda path: [n for n in real(path)
                                                           if n != ipaddress.IPv4Network("198.51.100.7/32")])


def _write_fails(monkeypatch):
    from scanengine import onboarding

    def broken(f, text):
        raise OSError(28, "No space left on device (test)", str(f))

    monkeypatch.setattr(onboarding, "_replace_text", broken)


def _audit_fails(monkeypatch):
    from scanengine import auditlog

    def broken(path, record):
        raise OSError(28, "No space left on device (test)", str(path))

    monkeypatch.setattr(auditlog, "append", broken)


@pytest.mark.parametrize("fault", [_reload_raises, _reload_drops_the_entry, _write_fails, _audit_fails])
def test_a_failure_after_the_write_puts_back_the_exact_old_file(tmp_path, monkeypatch, fault):
    """G3 RED 5: a write that fails, a reload that refuses or does not hold the new entry, or an audit
    line that cannot be written: the exact old bytes and mode are back and the page refuses in fixed words."""
    import os
    import stat
    app, _, client, d = build_free(tmp_path, monkeypatch)
    os.chmod(d / "scope.deny", 0o640)
    before = scope_bytes(d)
    fault(monkeypatch)
    resp = post_list(client, app)
    assert resp.status_code in (400, 500)
    assert NOT_WRITTEN_WORDS in unescape(resp.text)
    assert str(tmp_path) not in resp.text and "forced" not in resp.text and "No space" not in resp.text
    assert scope_bytes(d) == before
    assert stat.S_IMODE((d / "scope.deny").stat().st_mode) == 0o640
    assert [p.name for p in d.iterdir() if p.name.endswith(".tmp")] == []


def test_a_restore_that_fails_too_says_so_in_fixed_words(tmp_path, monkeypatch):
    from scanengine import onboarding
    _reload_raises(monkeypatch)
    app, _, client, d = build_free(tmp_path, monkeypatch)
    real, calls = onboarding._replace_text, []

    def first_only(f, text):
        calls.append(text)
        if len(calls) > 1:
            raise OSError(28, "No space left on device (test)", str(f))
        real(f, text)

    monkeypatch.setattr(onboarding, "_replace_text", first_only)
    resp = post_list(client, app)
    assert resp.status_code == 500
    assert "could not be put back" in unescape(resp.text) and str(tmp_path) not in resp.text


def test_the_new_scan_page_shows_both_lists_read_only_with_no_form(tmp_path, monkeypatch):
    """/scans/new is what the /ui Advanced view copies (advanced.js takes no form but the page's own two, and no
    field name of its own): the lists are text there, and the add page's address is text, not a form or a link."""
    app, _, client, d = build_free(tmp_path, monkeypatch)
    free = client.get(f"/scans/new?site={FREE}").text
    assert "198.51.100.1/32" in free and "198.51.100.50/32" in free        # both lists shown
    assert 'action="/scans/scope-lists"' not in free and 'name="entries"' not in free and 'name="kind"' not in free
    assert 'href="/scans/scope-lists' not in free
    assert f"<code>/scans/scope-lists?site={FREE}</code>" in free
    managed = unescape(client.get(f"/scans/new?site={SITE}").text)
    assert MANAGED_WORDS in managed and "192.0.2.250/32" in managed
    assert "/scans/scope-lists" not in managed                             # nothing to add there: no address


def test_the_add_page_offers_a_form_per_list_where_adding_is_allowed(tmp_path, monkeypatch):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    page = client.get(f"/scans/scope-lists?site={FREE}")
    assert page.status_code == 200
    html = page.text
    assert html.count('action="/scans/scope-lists"') == 2 and 'name="site" value="free"' in html
    assert 'name="kind" value="deny"' in html and 'name="kind" value="fragile"' in html
    assert f'value="{app.state.console.token}"' in html
    assert "198.51.100.1/32" in html and "198.51.100.50/32" in html


@pytest.mark.parametrize("case", ["managed", "template", "no_deny_list"])
def test_the_add_page_says_why_adding_is_not_offered(tmp_path, monkeypatch, case):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    if case == "managed":
        name, words, forms = SITE, [MANAGED_WORDS, MANAGED_WORDS], 0
    elif case == "template":
        make_site(tmp_path / "sites", "example")
        name, words, forms = "example", ["this is the template site"], 0
    else:
        _no_deny_list(tmp_path, d)
        name, words, forms = FREE, [NO_DENY_WORDS], 1                      # fragile is still offered
    html = unescape(client.get(f"/scans/scope-lists?site={name}").text)
    assert all(w in html for w in words), html
    assert html.count('action="/scans/scope-lists"') == forms


@pytest.mark.parametrize("query, status, words", [
    ("site=Free_Site", 400, "not a valid site name"),
    ("", 400, "not a valid site name"),
    ("site=nosuchsite", 400, "cannot be used"),
    ("site=free&site=lab", 400, "a site name and nothing else"),
    ("site=free&remove=198.51.100.1", 400, "a site name and nothing else"),
])
def test_the_add_page_refuses_a_query_it_does_not_take(tmp_path, monkeypatch, query, status, words):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    resp = client.get(f"/scans/scope-lists?{query}")
    assert resp.status_code == status
    assert words in unescape(resp.text) and str(tmp_path) not in resp.text and 'name="entries"' not in resp.text


# -- G3 fix round 1 (safety review of f2992608) -------------------------------------------------------
FAKE_ENGINE = 424243                    # a pid the manager is told is a live engine; no process runs


def fake_engine(app, monkeypatch, site: str, run_id: str, state: str | None):
    """A CLI run folder of `site` whose engine.pid names FAKE_ENGINE, and the manager's one identity
    check answering True for it: no process with an engine's command line exists (builder-pitfalls)."""
    from app.manager import ScanManager
    from scanengine.run import RunState, StageState
    monkeypatch.setattr(ScanManager, "_engine_identity", staticmethod(lambda pid, *, record: pid == FAKE_ENGINE))
    run_dir = app.state.manager.runs_root / site / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "engine.pid").write_text(f"{FAKE_ENGINE}\n")
    if state is not None:
        RunState(id=run_id, range="198.51.100.0/29", profile="quick", started="2026-12-09T21:00:00+05:30",
                 scanner_ip="198.51.100.6", privileged=False, state=state, site=site, engagement=None,
                 scope_sha256=None, stages={"discover": StageState(state="running")}, tools={}).save(run_dir)


def _console_lab_and_cli_free(app, monkeypatch):
    app.state.manager.start(ScanRequest(site=SITE, engagement=EID, range=RANGE, profile="quick",
                                        stages=["discover"], baseline=False))
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "running")


def _cli_lab_and_cli_free_starting(app, monkeypatch):
    fake_engine(app, monkeypatch, SITE, "20261209_205900", "running")
    fake_engine(app, monkeypatch, FREE, "20261209_210000", None)       # engine.pid, no run.json yet


def _cli_lab_and_cli_free(app, monkeypatch):
    fake_engine(app, monkeypatch, SITE, "20261209_205900", "running")
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "running")


def _cli_free_run_json_not_running(app, monkeypatch):
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "finished")   # whatever run.json says


def _cli_free_holds_the_site_lock(app, monkeypatch):
    from scanengine.sitelock import acquire
    return acquire(app.state.manager.runs_root / FREE, shared=True)     # cli.py takes it before engine.pid


@pytest.mark.parametrize("busy", [_console_lab_and_cli_free, _cli_lab_and_cli_free_starting, _cli_lab_and_cli_free,
                                  _cli_free_run_json_not_running, _cli_free_holds_the_site_lock])
def test_a_scan_of_this_site_is_seen_whatever_else_runs(tmp_path, monkeypatch, busy):
    """r1 MF1: every live run of this site counts, not the first one the manager finds: the console's own run of
    another site, or a second CLI run, never hides a CLI run of this one; nor does a run.json that is not (yet)
    `running` over a live engine; nor a CLI run still before its engine.pid (it holds the site lock shared)."""
    app, launcher, client, d = build_free(tmp_path, monkeypatch)
    before = scope_bytes(d)
    held = busy(app, monkeypatch)
    try:
        resp = post_list(client, app)
    finally:
        if held is not None:
            held.release()
        for proc in launcher.procs:
            proc.finish()
    assert resp.status_code == 409, resp.text
    assert RUNNING_WORDS in unescape(resp.text)
    assert scope_bytes(d) == before


def _hand_edit_after_the_replace(monkeypatch, d):
    from scanengine import onboarding
    real = onboarding._replace_text

    def replace_then_hand_edit(f, text):
        real(f, text)
        with open(f, "a", encoding="utf-8") as out:
            out.write("203.0.113.9/32\n")                 # the operator's own line, written that instant

    monkeypatch.setattr(onboarding, "_replace_text", replace_then_hand_edit)


def _hand_edit_then_audit_fails(monkeypatch, d):
    from scanengine import auditlog

    def broken(path, record):
        with open(d / "scope.deny", "a", encoding="utf-8") as out:
            out.write("203.0.113.9/32\n")
        raise OSError(28, "No space left on device (test)", str(path))

    monkeypatch.setattr(auditlog, "append", broken)


def _link_after_the_replace(monkeypatch, d):
    from scanengine import onboarding
    real = onboarding._replace_text

    def replace_then_link(f, text):
        real(f, text)
        f.rename(f.with_name("scope.deny.moved"))
        f.with_name("scope.deny.moved").write_bytes(f.with_name("scope.deny.moved").read_bytes() + b"203.0.113.9/32\n")
        f.symlink_to(f.with_name("scope.deny.moved"))      # what is there now cannot be read back as a plain file

    monkeypatch.setattr(onboarding, "_replace_text", replace_then_link)


@pytest.mark.parametrize("race", [_hand_edit_after_the_replace, _hand_edit_then_audit_fails, _link_after_the_replace])
def test_a_hand_edit_during_the_append_is_never_undone(tmp_path, monkeypatch, race):
    """r1 minor 3: the old bytes go back only over exactly what this edit wrote; a file someone else changed
    meanwhile is left as it is, and the page says so (never "nothing was changed")."""
    app, _, client, d = build_free(tmp_path, monkeypatch)
    race(monkeypatch, d)
    resp = post_list(client, app)
    assert resp.status_code == 500
    page = unescape(resp.text)
    assert "changed while it was being written" in page and NOT_WRITTEN_WORDS not in page
    assert b"203.0.113.9/32\n" in (d / "scope.deny").read_bytes()
    assert str(tmp_path) not in resp.text


def test_a_long_list_costs_a_bounded_number_of_network_comparisons(tmp_path, monkeypatch):
    """r1 minor 4: the checks under the manager's lock are not quadratic in the list (3000 entries: no more than a
    few thousand subnet comparisons, where the pairwise check made millions)."""
    import ipaddress
    many = "".join(f"10.{i // 250}.{i % 250}.0/24\n" for i in range(3000))
    app, _, client, d = build_free(tmp_path, monkeypatch, {**FREE_FILES, "scope.deny": many})
    calls = [0]
    real = ipaddress.IPv4Network.subnet_of

    def counted(self, other):
        calls[0] += 1
        return real(self, other)

    monkeypatch.setattr(ipaddress.IPv4Network, "subnet_of", counted)
    entries = ",".join(f"198.51.100.{i}" for i in range(100, 164))
    assert post_list(client, app, entries=entries).status_code == 303
    assert calls[0] < 20_000, calls[0]
    assert (d / "scope.deny").read_bytes().startswith(many.encode())


def test_a_refusal_page_names_the_page_its_link_opens(tmp_path, monkeypatch):
    """r1 nit 5: a named refusal links back to the scope lists page and says so; an unnamed one to the new scan page."""
    app, _, client, d = build_free(tmp_path, monkeypatch)
    named = post_list(client, app, entries="2001:db8::1").text
    assert f'href="/scans/scope-lists?site={FREE}"' in named and "scope lists page" in named
    assert "new scan page" not in named
    unnamed = post_list(client, app, name="Free_Site").text
    assert 'href="/scans/new"' in unnamed and "new scan page" in unnamed


def test_the_audit_line_says_who_where_and_the_scope_hash_after_the_write(tmp_path, monkeypatch):
    """r1 nit 8: by_user and on_host as the acknowledgement's audit line has them, and the scope hash after the
    write, so a later scope_sha256 change can be traced to this line."""
    import socket
    from scanengine import authorisation
    from scanengine.site import scope_sha256
    monkeypatch.setattr(authorisation, "_this_user", lambda: "operator")
    monkeypatch.setattr(socket, "gethostname", lambda: "scanner-1.example.com")
    app, _, client, d = build_free(tmp_path, monkeypatch)
    assert post_list(client, app).status_code == 303
    (record,) = [r for r in audit_records(tmp_path) if r.get("event") == "scope_list_added"]
    assert record["by_user"] == "operator" and record["on_host"] == "scanner-1.example.com"
    assert record["scope_sha256"] == scope_sha256(d)


def _marker(app, run_id: str, body: bytes | None):
    qdir = app.state.manager.runs_root / ".quickstart"
    qdir.mkdir(parents=True, exist_ok=True)
    if body is None:
        (qdir / f"{run_id}.pid").mkdir()               # there, but not a file a pid can be read from
    else:
        (qdir / f"{run_id}.pid").write_bytes(body)


def _identity(monkeypatch, answer):
    from app.manager import ScanManager
    monkeypatch.setattr(ScanManager, "_engine_identity", staticmethod(lambda pid, *, record: answer if pid == FAKE_ENGINE else False))


def _marker_live_engine_no_site_yet(app, monkeypatch):
    _identity(monkeypatch, True)
    _marker(app, "20261209_210000", f"{FAKE_ENGINE}\n".encode())     # another console's call, no run folder yet


def _marker_live_engine_this_site(app, monkeypatch):
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "running")
    _marker(app, "20261209_210000", f"{FAKE_ENGINE}\n".encode())


def _marker_engine_cannot_be_told(app, monkeypatch):
    _identity(monkeypatch, None)
    _marker(app, "20261209_210000", f"{FAKE_ENGINE}\n".encode())


def _marker_unreadable(app, monkeypatch):
    _marker(app, "20261209_210000", None)


def _marker_names_no_pid(app, monkeypatch):
    _marker(app, "20261209_210000", b"")


def _quickstart_folder_unlistable(app, monkeypatch):
    import os
    real = os.scandir
    qdir = str(app.state.manager.runs_root / ".quickstart")

    def scandir(path="."):
        if str(path) == qdir:
            raise PermissionError(13, "Permission denied (test)", qdir)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


def _engine_pid_cannot_be_told(app, monkeypatch):
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "running")
    _identity(monkeypatch, None)


def _engine_pid_unreadable(app, monkeypatch):
    run_dir = app.state.manager.runs_root / FREE / "20261209_210000"
    (run_dir / "engine.pid").mkdir(parents=True)


def _site_runs_folder_is_a_link(app, monkeypatch):
    elsewhere = app.state.manager.runs_root.parent / "elsewhere"
    elsewhere.mkdir()
    (app.state.manager.runs_root / FREE).symlink_to(elsewhere, target_is_directory=True)


def _site_runs_folder_unlistable(app, monkeypatch):
    import os
    (app.state.manager.runs_root / FREE).mkdir(parents=True, exist_ok=True)
    real = os.scandir
    base = str(app.state.manager.runs_root / FREE)

    def scandir(path="."):
        if str(path) == base:
            raise PermissionError(13, "Permission denied (test)", base)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


@pytest.mark.parametrize("busy", [_marker_live_engine_no_site_yet, _marker_live_engine_this_site,
                                  _marker_engine_cannot_be_told, _marker_unreadable, _marker_names_no_pid,
                                  _quickstart_folder_unlistable, _engine_pid_cannot_be_told, _engine_pid_unreadable,
                                  _site_runs_folder_is_a_link, _site_runs_folder_unlistable])
def test_a_scan_that_cannot_be_ruled_out_refuses_the_edit(tmp_path, monkeypatch, busy):
    """r1 MF1, fail closed: each source the busy check reads refuses on its own when it names this site, no site yet,
    or cannot be read or told."""
    app, _, client, d = build_free(tmp_path, monkeypatch)
    before = scope_bytes(d)
    busy(app, monkeypatch)
    resp = post_list(client, app)
    assert resp.status_code == 409, resp.text
    assert RUNNING_WORDS in unescape(resp.text)
    assert scope_bytes(d) == before


def _marker_of_another_site(app, monkeypatch):
    fake_engine(app, monkeypatch, SITE, "20261209_210000", "running")
    _marker(app, "20261209_210000", f"{FAKE_ENGINE}\n".encode())


def _marker_of_a_dead_engine(app, monkeypatch):
    _identity(monkeypatch, False)
    _marker(app, "20261209_210000", f"{FAKE_ENGINE}\n".encode())


def _run_folder_of_a_dead_engine(app, monkeypatch):
    fake_engine(app, monkeypatch, FREE, "20261209_210000", "running")
    _identity(monkeypatch, False)                          # a run.json still `running`, its engine gone


@pytest.mark.parametrize("idle", [_marker_of_another_site, _marker_of_a_dead_engine, _run_folder_of_a_dead_engine])
def test_what_is_proved_not_a_live_scan_of_this_site_lets_the_edit_through(tmp_path, monkeypatch, idle):
    app, _, client, d = build_free(tmp_path, monkeypatch)
    idle(app, monkeypatch)
    assert post_list(client, app).status_code == 303
    assert added("198.51.100.7/32") in (d / "scope.deny").read_bytes()


def test_a_site_lock_that_cannot_be_taken_for_another_reason_writes_nothing(tmp_path, monkeypatch):
    """The site lock's own open failing (not a holder: a disk error) refuses as an error, nothing written."""
    from scanengine import sitelock
    app, _, client, d = build_free(tmp_path, monkeypatch)
    before = scope_bytes(d)

    def broken(site_dir, *, shared, block=False):
        raise OSError(5, "Input/output error (test)", str(site_dir))

    monkeypatch.setattr(sitelock, "acquire", broken)
    resp = post_list(client, app)
    assert resp.status_code == 500
    assert NOT_WRITTEN_WORDS in unescape(resp.text) and str(tmp_path) not in resp.text
    assert scope_bytes(d) == before


def test_a_hand_edit_between_the_read_and_the_write_refuses_and_is_kept(tmp_path, monkeypatch):
    """r1 minor 3 (optional part): the file is read again just before the replace; bytes other than the ones the new
    text was built on refuse (409, try again) and nothing is written over them."""
    from scanengine import scopelists
    app, _, client, d = build_free(tmp_path, monkeypatch)
    real = scopelists._holds

    def edit_then_hold(*args):
        if not (d / "scope.deny.edited").exists():
            (d / "scope.deny.edited").touch()
            with open(d / "scope.deny", "a", encoding="utf-8") as out:
                out.write("203.0.113.9/32\n")
        return real(*args)

    monkeypatch.setattr(scopelists, "_holds", edit_then_hold)
    before = (d / "scope.deny").read_bytes()
    resp = post_list(client, app)
    assert resp.status_code == 409
    assert "the list changed while this edit was being prepared" in unescape(resp.text)
    assert (d / "scope.deny").read_bytes() == before + b"203.0.113.9/32\n"
    assert not [r for r in audit_records(tmp_path) if r.get("event") == "scope_list_added"]


def test_a_quickstart_marker_reaches_the_real_identity_check(tmp_path, monkeypatch):
    """G3 r3 (merge with main 2e68c515): `_engine_identity` takes a required `record` since csec F8. The scope-list
    busy check must pass the marker's start record; no fake identity here, so a wrong call is a TypeError (a 500)."""
    from app.manager import ScanManager
    from app.quickstart_launch import QUICKSTART_DIR
    app, launcher, client, d = build_free(tmp_path, monkeypatch)
    seen = []
    real = ScanManager._engine_identity
    monkeypatch.setattr(ScanManager, "_engine_identity",
                        staticmethod(lambda pid, *, record: seen.append(record) or real(pid, record=record)))
    qdir = app.state.manager.runs_root / QUICKSTART_DIR
    qdir.mkdir(parents=True, exist_ok=True)
    (qdir / "20261211_210000.pid").write_text("4194303\n")      # a pid no process holds: not alive
    try:
        resp = post_list(client, app)
    finally:
        for proc in launcher.procs:
            proc.finish()
    assert resp.status_code != 500, resp.text
    assert seen == [qdir / "20261211_210000.start"]
