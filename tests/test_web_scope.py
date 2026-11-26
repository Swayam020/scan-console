"""The M3 scope page and the dashboard's KPI strip (Task 5): what a site is, what it approved,
which tools this machine has, what the guard last refused, and what the newest finished run found.

Sites and runs are planted under tmp_path — a `site.yml`, the three scope files, engagement files
written by `new_engagement`, run folders as analyse leaves them, and a `runs/<site>/audit.jsonl` of
synthetic guard records, all on RFC 5737 addresses — so these tests cover what the two pages promise
and nothing else: which facts about a site the page states, that the SIEM's credential *file* is
named while its contents never appear, that the engagement table says valid or not and why, that
the audit tail is the newest 50 records of the live log and its rotations and no more, that a site
which will not load is a panel and not a crash, what the dashboard's KPI strip says about the newest finished run, and which missing tool
is a warning. No scanner runs, no socket is opened, and the Wazuh password is a word we wrote in a
tmp file. Nothing is frozen on the clock: the windows these tests approve are wide enough that
"valid now" cannot go stale for a decade.

Hooks the templates have to expose, because a test can only check what it can point at (the same
kind of hook `id="kpis"` is on the findings page):

* the scope page is a GET on `/sites/SITE/scope` and holds no `<form>` at all — this milestone is
  read-only — and no inline event handler;
* `id="site-summary"` is the site.yml summary: display name, timezone, SIEM type and host, and the
  credential file's *path* as text. `id="site-error"` is the panel a site that will not load gets
  instead, holding the engine's own reason;
* `id="scope-files"` holds one block per scope file carrying `data-file="<name>"`, naming that file
  and showing its text; `id="scope-sha256"` carries the current hash in `data-sha256` and shows it
  as text;
* `id="engagements"` is a table with one row per engagement file: the row element carries
  `data-engagement="<id>"`, `data-valid="yes"|"no"`, and `data-window-start`/`data-window-end`
  holding that engagement's own window, so that `datetime.fromisoformat` of the attribute equals the
  loaded engagement's `start`/`end` (the page may render the window in the site's timezone, but the
  instants have to be these ones); the row's text names the approver, both window dates, the
  ranges, the profiles, and — when it is not valid — the engine's own reason, in its own words;
* `id="tools"` is a table with one row per tool carrying `data-tool="<name>"`,
  `data-found="yes"|"no"` and `data-privileged="yes"|"no"`, a found tool's path shown as text;
* `id="audit"` is the tail: one row per audit line, each row element carrying `data-ts` (the
  record's own ISO stamp), `data-result` (`ALLOWED`, `REFUSED`), the tool in its text, the time in
  its text, `data-targets="<n>"` plus that count as text for an allowed call, and the refusal's
  reason as text for a refused one. Rows are in file order, oldest first, newest last, and there
  are at most 50 of them however long the file is. A line that is not a JSON object is not a row.
* the dashboard gives each site's strip as `id="kpis-<site>"` carrying `data-devices` and
  `data-addresses`, with one cell per severity carrying `data-severity` and `data-value` and
  showing that number as text — all five, always, zero-filled; agent coverage as
  `id="coverage-<site>"` carrying `data-agents` and `data-devices` when this run checked every
  device and saying `not checked`, with neither attribute, when it did not; Wazuh alerts from the
  scan as `id="alerts-<site>"` carrying `data-alerts` and the number as text, or `not checked` with
  no attribute when the run wrote no `wazuh.json`;
* the missing-tool warning is one page-level element `id="tool-warnings"` naming each tool the
  inventory did not find, and it is not on the page at all when every tool was found;
* the dashboard links to each site's scope page at `/sites/SITE/scope`.

The tool inventory is reached through `scanengine.tools` as an attribute (`tools.inventory()`), not
imported by name, because these tests patch it there — one patch has to cover both pages.
"""
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from scanengine import tools
from scanengine.engagement import new_engagement
from scanengine.rules import SEVERITIES
from scanengine.run import RunState, StageState
from scanengine.site import load_site, scope_sha256
from scanengine.tools import BINARIES, RAW_TOOLS, STAGE_TOOLS, ToolInfo

SITE = "lab"
GHOST = "ghost"                         # a site with runs and audit, but no site folder at all
RANGE = "192.0.2.0/29"
PROFILE = "standard"
RUN_ID = "20261112_140000"              # the site's newest finished run, and every KPI from it
LIVE_ID = "20261112_150000"             # newer, still going: its inventory must not be shown
SCOPE_URL = f"/sites/{SITE}/scope"
STARTED = "2026-11-12T13:58:00+05:30"
FINISHED = "2026-11-12T14:05:00+05:30"
SIEM_HOST = "siem.lab.example"
SECRET = "hunter2-wazuh-password"       # the credential file's contents, never on a page
SCOPE_FILES = {"scope.allow": "192.0.2.0/24\n", "scope.deny": "192.0.2.250/32\n",
               "scope.fragile": "192.0.2.50/32\n"}
UTC = timezone.utc
WIDE = (datetime(2020, 1, 1, tzinfo=UTC), datetime(2037, 1, 1, tzinfo=UTC))
PAST = (datetime(2020, 1, 1, tzinfo=UTC), datetime(2020, 2, 1, tzinfo=UTC))
APPROVED = date(2020, 1, 1)
APPROVER = ("Ada Ray", "CISO", "ada@example.com")
EID_OK, EID_OLD, EID_BROKEN = "2026-12-lab", "2020-01-lab", "broken"
AUDIT_LINES = 60                        # more than the tail shows
HANDOVER = "2026-11-12T10:00:00+05:30"  # the newest stamp of all: a rotation's own handover line
HOSTILE = 'Canon <script>alert(1)</script>" onmouseover="alert(2)'

# The run the dashboard's KPI strip is read from: three devices on four addresses, two of them
# with an agent, one finding at three severities, and seven alerts from the scan.
DEV_A = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "macs": [], "ports": [], "role": "printer",
         "wazuh": {"id": "3", "name": "PRINTER01", "os": "Linux"}, "wazuh_checked": True}
DEV_B = {"id": "192.0.2.11", "ips": ["192.0.2.11", "192.0.2.12"], "macs": [], "ports": [],
         "role": "laptop", "wazuh": None, "wazuh_checked": True}
DEV_C = {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [], "ports": [], "role": "server",
         "wazuh": {"id": "9", "name": "SRV01", "os": "Linux"}, "wazuh_checked": True}
KPI_DEVICES = [DEV_A, DEV_B, DEV_C]
KPI_FINDINGS = [{"rule": "web-panel", "severity": "high", "title": "Web panel exposed",
                 "action": "confirm it", "evidence": [], "devices": [{"id": "192.0.2.10"}]},
                {"rule": "http-mgmt", "severity": "medium", "title": "Management over HTTP",
                 "action": "enable TLS", "evidence": [], "devices": [{"id": "192.0.2.11"}]},
                {"rule": "smb-v1", "severity": "info", "title": "SMB v1 on",
                 "action": "disable it", "evidence": [], "devices": [{"id": "192.0.2.20"}]}]
KPI_WAZUH = {"alerts_from_scan": 7, "alerts": [{"count": 7, "rule": "sudo-shell"}]}


def no_launch(argv, log_path, env):
    """The manager's launcher: these pages launch nothing, so nothing may call it."""
    raise AssertionError(f"the scope page started something: {argv}")


def make_site(sites_root: Path, name: str = SITE, siem: str = "none", cred: Path | None = None,
              scopes: dict | None = None, drop: str | None = None) -> Path:
    """A loadable site folder under sites_root: site.yml (siem type none, or wazuh with a
    credential file outside the repo), the three scope files, nothing else. `drop` names a key to
    leave out of site.yml, so a test can plant a site that will not load."""
    d = sites_root / name
    d.mkdir(parents=True)
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "Asia/Kolkata",
           "siem": {"type": "none"}, "nuclei_templates": "~/nuclei-templates",
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if siem == "wazuh":
        cred = cred or sites_root.parent / "secrets" / f"{name}-ssh-pass"
        cred.parent.mkdir(parents=True, exist_ok=True)
        cred.write_text(SECRET, encoding="utf-8")
        cred.chmod(0o600)              # owner-only, as a site load requires of it (SAFE3)
        cfg["siem"] = {"type": "wazuh", "host": SIEM_HOST, "credential_file": str(cred)}
    cfg.pop(drop, None)
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in (SCOPE_FILES if scopes is None else scopes).items():
        (d / fname).write_text(text, encoding="utf-8")
    return d


def build(tmp_path, *, site: str = SITE, siem: str = "none", cred: Path | None = None,
          make: bool = True, drop: str | None = None):
    """Four values, always, in the same order: a runs root to plant into, the sites root, the site
    folder made under it (None when `make=False` leaves it unmade, so a site that has only runs is
    the case under test), and a client over an app with nothing planted yet. `drop` names a site.yml
    key to leave out, so a test can plant a site that will not load."""
    runs_root, sites_root = tmp_path / "runs", tmp_path / "sites"
    (runs_root / site).mkdir(parents=True)
    sites_root.mkdir(parents=True)
    cred = make_site(sites_root, name=site, siem=siem, cred=cred, drop=drop) if make else None
    app = create_app(runs_root, sites_root, launcher=no_launch)
    return runs_root, sites_root, cred, TestClient(app, base_url="http://127.0.0.1:8765")


def plant(runs_root, run_id, *, devices=(), findings=(), wazuh=None, site=SITE, rng=RANGE,
          profile=PROFILE, state="done"):
    """One run as analyse leaves it: run.json, the inventory, findings.json, and `wazuh.json` when
    this run wrote one. `devices=()` writes an empty inventory: a run that saw nothing."""
    run_dir = runs_root / site / run_id
    run_dir.mkdir(parents=True)
    RunState(id=run_id, range=rng, profile=profile, started=STARTED, scanner_ip="192.0.2.6",
             privileged=False,
             stages={"analyse": StageState(state="done",
                                           counts={"devices": len(devices),
                                                   "findings": len(findings),
                                                   "rule_errors": 0})},
             state=state, finished=None if state != "done" else FINISHED,
             site=site).save(run_dir)
    (run_dir / "inventory.json").write_text(json.dumps(list(devices)), encoding="utf-8")
    (run_dir / "findings.json").write_text(
        json.dumps({"findings": list(findings), "rule_errors": []}), encoding="utf-8")
    if wazuh is not None:
        (run_dir / "wazuh.json").write_text(json.dumps(wazuh), encoding="utf-8")
    return run_dir


def engage(sites_root, eid, *, site=SITE, window=WIDE, ranges=("192.0.2.0/25",),
           profiles=("quick", "standard"), hosts=()):
    """Write engagements/<eid>.yml with the engine's own writer, so it carries the scope hash the
    site has right now."""
    site_obj = load_site(site, sites_root)
    return new_engagement(site_obj, eid, APPROVER[0], APPROVER[1], APPROVER[2], list(ranges),
                          list(profiles), window[0], window[1], APPROVED, hosts=list(hosts))


def ts(n: int) -> str:
    """The n-th synthetic audit stamp: 09:00, 09:01 … 09:59, so a minute number orders the file."""
    return f"2026-11-12T09:{n:02d}:00+05:30"


def allowed(n, *, tool="nmap", targets=("192.0.2.5",)):
    return json.dumps({"ts": ts(n), "run": RUN_ID, "site": SITE, "engagement": EID_OK,
                       "result": "ALLOWED", "tool": tool, "args": ["-oX", "-"],
                       "targets": list(targets)})


def allowed_at(n, hour):
    """An allowed call stamped in another hour, so rows from two rotated logs cannot be mistaken for
    one another: the hour says which file the walk read."""
    return json.dumps({"ts": f"2026-11-12T{hour}:{n:02d}:00+05:30", "run": RUN_ID, "site": SITE,
                       "engagement": EID_OK, "result": "ALLOWED", "tool": "nmap",
                       "args": ["-oX", "-"], "targets": ["192.0.2.5"]})


def refused(n, *, tool="nuclei", reason="tool 'nuclei' is not installed"):
    return json.dumps({"ts": ts(n), "run": RUN_ID, "site": SITE, "result": "REFUSED",
                       "tool": tool, "args": [], "reason": reason})


def write_audit(runs_root, lines, site=SITE) -> Path:
    """runs/<site>/audit.jsonl holding exactly these lines."""
    d = runs_root / site
    d.mkdir(parents=True, exist_ok=True)
    f = d / "audit.jsonl"
    f.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return f


def write_rotated(runs_root, name, lines, site=SITE) -> Path:
    """One rotated log, `runs/<site>/<name>`, as `scanengine.auditlog.rotate` leaves it: written once,
    never opened for writing again, and older than the live log by whoever rotated it."""
    d = runs_root / site
    d.mkdir(parents=True, exist_ok=True)
    f = d / name
    f.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return f


def handover(prev: str, stamp: str) -> str:
    """The one line a rotation leaves in the new log, as `auditlog.rotate` writes it."""
    return json.dumps({"ts": stamp, "action": "audit_rotate", "site": SITE, "prev": prev,
                       "prev_bytes": 1234, "prev_sha256": "0" * 64})


def fake_inventory(monkeypatch, found, raw=()):
    """A tool inventory of our own, patched in where the pages look for one: every tool named in
    `found` has a path, the rest have none, and a raw tool counts as privileged only when `raw`
    names it. Every name in BINARIES is present either way, as the real inventory leaves it."""
    infos = {}
    for name in BINARIES:
        path = f"/usr/bin/{name}" if name in found else None
        infos[name] = ToolInfo(name, path, bool(path) and name in RAW_TOOLS and name in raw)
    monkeypatch.setattr(tools, "inventory", lambda search=None: dict(infos))
    return infos


# --- reading a page ------------------------------------------------------------------------------

def visible(html: str) -> str:
    """Markup with its tags gone: what the page actually says, so a test cannot pass on an
    attribute alone."""
    return re.sub(r"<[^>]+>", " ", html)


def data_attr(html: str, name: str) -> str | None:
    """One attribute's value, or None when this markup does not carry it."""
    match = re.search(rf'\b{re.escape(name)}="([^"]*)"', html)
    return match.group(1) if match else None


def element_html(html: str, **attrs) -> str:
    """One element's own markup, from its opening tag to its matching close, found by an attribute
    it carries: `element_html(body, id="tools")`, `element_html(body, **{"data-file": ...})`. What
    is outside that element cannot satisfy the test, which is the point."""
    spec = "".join(f'(?=[^>]*\\b{k}="{re.escape(v)}")' for k, v in attrs.items())
    head = re.search(rf"<([a-z]+)\b{spec}[^>]*>", html)
    assert head, f"no element with {' '.join(attrs)} on the page"
    tag, at = head.group(1), head.start()
    depth = 0
    for step in re.finditer(rf"<(/?){tag}\b[^>]*>", html[at:]):
        depth += -1 if step.group(1) else 1
        if depth == 0:
            return html[at:at + step.end()]
    raise AssertionError(f"the element with {' '.join(attrs)} is never closed")


def has_element(html: str, **attrs) -> bool:
    """Whether the page holds an element carrying these attributes at all."""
    spec = "".join(f'(?=[^>]*\\b{k}="{re.escape(v)}")' for k, v in attrs.items())
    return re.search(rf"<[a-z]+\b{spec}[^>]*>", html) is not None


def rows_marked(html: str, attr: str) -> list[str]:
    """Every table row carrying this attribute, in page order."""
    return [row for row in re.findall(r"<tr\b.*?</tr>", html, re.S) if f"{attr}=" in row]


def row_marked(html: str, attr: str, value: str) -> str:
    """The one row carrying this attribute with this value."""
    for row in rows_marked(html, attr):
        if f'{attr}="{value}"' in row:
            return row
    raise AssertionError(f'no row carrying {attr}="{value}" on the page')


def audit_rows(html: str) -> list[str]:
    """The audit tail's rows, in page order: `data-ts` is an audit row's own attribute, so the
    engagement and tool tables cannot be mistaken for it."""
    return rows_marked(html, "data-ts")


def scope_body(client, url: str = SCOPE_URL) -> str:
    """One site's scope page, asserted to be a page: 200 and HTML, whatever else it says."""
    resp = client.get(url)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    return resp.text


# --- the site: its files, its hash, its SIEM ------------------------------------------------------

def test_the_page_shows_the_three_scope_files_and_the_current_hash(tmp_path):
    """What the site allows, denies and protects, as those files actually read right now, plus the
    hash an engagement is bound to — the two facts a stale approval turns on."""
    _runs, sites_root, _cred, made = build(tmp_path)
    body = scope_body(made)
    block = element_html(body, id="scope-files")
    for fname, text in SCOPE_FILES.items():
        one = element_html(block, **{"data-file": fname})
        words = visible(one)
        assert fname in words, fname                       # the block says which file it is
        assert text.strip() in words, fname                # and shows what the file says
    assert "192.0.2.250/32" not in visible(element_html(block, **{"data-file": "scope.allow"}))
    sha = element_html(body, id="scope-sha256")
    assert data_attr(sha, "data-sha256") == scope_sha256(sites_root / SITE)
    assert scope_sha256(sites_root / SITE) in visible(sha)  # shown, not merely carried


def test_the_summary_names_the_site_its_timezone_and_its_siem_but_never_the_password(tmp_path):
    """A wazuh site: its host and the *path* of its credential file belong on the page; the bytes
    inside that file are the Wazuh password, and a console that showed them would put the secret in
    every screenshot of the tool status page."""
    cred = tmp_path / "secrets" / "ssh-pass"
    _runs, _sites, _cred, made = build(tmp_path, siem="wazuh", cred=cred)
    body = scope_body(made)
    summary = element_html(body, id="site-summary")
    words = visible(summary)
    assert "Lab Org" in words and "Asia/Kolkata" in words
    assert "wazuh" in words.lower() and SIEM_HOST in words
    assert SECRET not in body                              # the file's contents, nowhere on it
    assert str(cred) in summary                            # the path, shown as text


def test_a_site_with_no_siem_says_so(tmp_path):
    """`siem.type: none` is a fact about the site, not a hole in the page."""
    _runs, _sites, _cred, made = build(tmp_path)
    words = visible(element_html(scope_body(made), id="site-summary"))
    assert "none" in words.lower()


# --- engagements ---------------------------------------------------------------------------------

def test_each_engagement_is_listed_with_its_approval_and_whether_it_is_valid_now(tmp_path):
    """The approvals, the way the CLI's own `engagement check` reads them: who signed, what window,
    which ranges and profiles, and — for the one whose window closed — the engine's own reason,
    rather than a bare no."""
    _runs, sites_root, _cred, made = build(tmp_path)
    engage(sites_root, EID_OK, window=WIDE)
    engage(sites_root, EID_OLD, window=PAST)
    table = element_html(scope_body(made), id="engagements")
    ok = row_marked(table, "data-engagement", EID_OK)
    assert data_attr(ok, "data-valid") == "yes"
    assert datetime.fromisoformat(data_attr(ok, "data-window-start")) == WIDE[0]
    assert datetime.fromisoformat(data_attr(ok, "data-window-end")) == WIDE[1]
    words = visible(ok)
    assert APPROVER[0] in words                            # who approved it
    assert "192.0.2.0/25" in words                         # what it covers
    assert "quick" in words and "standard" in words        # under which profiles
    assert "2020" in words and "2037" in words             # the window, however it is written
    old = row_marked(table, "data-engagement", EID_OLD)
    assert data_attr(old, "data-valid") == "no"
    assert "window" in visible(old).lower()                # why not, in the engine's own line


def test_an_engagement_a_scope_edit_has_gone_stale_is_marked_invalid_with_the_reason(tmp_path):
    """The hash is a checksum, not a signature: widening scope.allow after the approval makes the
    engagement stale, and the page has to say that rather than show a stale approval as good. The
    hash shown is the new one, which is the whole reason it is stale."""
    _runs, sites_root, _cred, made = build(tmp_path)
    before = scope_sha256(sites_root / SITE)
    engage(sites_root, EID_OK, window=WIDE)
    (sites_root / SITE / "scope.allow").write_text("192.0.2.0/24\n198.51.100.0/24\n",
                                                   encoding="utf-8")
    body = scope_body(made)
    row = row_marked(element_html(body, id="engagements"), "data-engagement", EID_OK)
    assert data_attr(row, "data-valid") == "no"
    words = visible(row).lower()
    assert "scope" in words and "changed" in words
    assert data_attr(element_html(body, id="scope-sha256"), "data-sha256") != before


def test_an_engagement_file_that_will_not_load_is_a_row_with_the_reason(tmp_path):
    """A half-edited engagement file is one bad row, not a lost page: everything else about the
    site is still worth seeing."""
    _runs, sites_root, _cred, made = build(tmp_path)
    d = sites_root / SITE / "engagements"
    d.mkdir()
    (d / f"{EID_BROKEN}.yml").write_text(yaml.safe_dump({"id": EID_BROKEN, "site": SITE}),
                                         encoding="utf-8")
    row = row_marked(element_html(scope_body(made), id="engagements"), "data-engagement",
                     EID_BROKEN)
    assert data_attr(row, "data-valid") == "no"
    assert "approver" in visible(row)                      # the engine names the missing key


def test_a_hosts_only_engagement_shows_on_the_scope_page(tmp_path):
    """An approval of names and no range at all: the row used to be judged through `eng.ranges[0]`,
    which is an IndexError on a hosts-only engagement and took the whole page down with it."""
    _runs, sites_root, _cred, made = build(tmp_path)
    (sites_root / SITE / "scope.hosts").write_text("app.example.com\n", encoding="utf-8")
    engage(sites_root, EID_OK, ranges=[], hosts=("app.example.com",))
    body = scope_body(made)
    row = row_marked(element_html(body, id="engagements"), "data-engagement", EID_OK)
    assert data_attr(row, "data-valid") == "yes"        # a name-only approval is still an approval
    assert datetime.fromisoformat(data_attr(row, "data-window-start")) == WIDE[0]
    assert "app.example.com" in visible(element_html(body, id="scope-files"))


# --- tools ---------------------------------------------------------------------------------------

def test_the_tools_table_shows_every_tool_its_path_and_whether_it_can_open_raw_sockets(
        tmp_path, monkeypatch):
    """The inventory a run would have started with, tool by tool: a scanner that is not installed
    is a row saying so, an installed one shows where it lives, and only a raw tool can be
    privileged."""
    _runs, _sites, _cred, made = build(tmp_path)
    fake_inventory(monkeypatch, ("nmap", "nuclei"), raw=("nmap",))
    table = element_html(scope_body(made), id="tools")
    rows = {data_attr(row, "data-tool"): row for row in rows_marked(table, "data-tool")}
    assert set(rows) == set(BINARIES)                      # every tool the engine knows about
    assert data_attr(rows["nmap"], "data-found") == "yes"
    assert data_attr(rows["nmap"], "data-privileged") == "yes"
    assert "/usr/bin/nmap" in visible(rows["nmap"])
    assert data_attr(rows["nuclei"], "data-found") == "yes"
    assert data_attr(rows["nuclei"], "data-privileged") == "no"     # not a raw tool at all
    assert data_attr(rows["arp-scan"], "data-found") == "no"
    assert data_attr(rows["arp-scan"], "data-privileged") == "no"   # nothing to be privileged


# --- the audit tail ------------------------------------------------------------------------------

def test_the_audit_tail_shows_the_last_fifty_lines_with_the_newest_last(tmp_path):
    """Sixty guard calls, fifty rows: the tail is what happened most recently, oldest of them
    first, so the newest call is the last row a reader reaches."""
    runs_root, _sites, _cred, made = build(tmp_path)
    write_audit(runs_root, [allowed(n, targets=(f"192.0.2.{n + 5}",)) for n in range(AUDIT_LINES)])
    body = scope_body(made)
    element_html(body, id="audit")
    rows = audit_rows(body)
    assert len(rows) == 50
    assert [data_attr(row, "data-ts") for row in rows] == [ts(n) for n in range(10, AUDIT_LINES)]
    for row in rows:                                       # the stamp is shown, not only carried
        assert data_attr(row, "data-ts")[11:16] in visible(row)


def test_the_audit_tail_reaches_into_the_rotated_log_and_shows_the_newest_fifty_of_every_log(
        tmp_path):
    """A rotation is this site's own history, not somebody else's file: the tail reads the live log
    and every rotation of it, so a site whose `audit.jsonl` holds only the handover line still shows
    what happened before the rotation — the fifty newest records across all of them, and the handover
    line itself, the newest record of the lot and the last row of the table."""
    runs_root, _sites, _cred, made = build(tmp_path)
    prev = "audit-20261112T095900Z-1.jsonl"
    write_rotated(runs_root, prev, [allowed(n, targets=(f"192.0.2.{n + 5}",))
                                    for n in range(AUDIT_LINES)])
    write_audit(runs_root, [handover(prev, HANDOVER)])
    rows = audit_rows(scope_body(made))
    assert len(rows) == 50                                              # the cap, over two logs
    assert [data_attr(row, "data-ts") for row in rows] == [ts(n) for n in range(11, AUDIT_LINES)] \
        + [HANDOVER]                       # the 11 oldest of the rotation are past the cap, and gone
    assert HANDOVER in visible(rows[-1])                                 # newest last, as ever
    assert "audit_rotate" not in visible(rows[-1])     # a rotate line has no result: no fake ALLOWED


def test_the_audit_tail_stops_reading_once_it_has_fifty_and_never_opens_an_old_rotation(tmp_path):
    """The cap is what the walk is for: a rotated log is up to `audit_max_bytes` of the site's
    history, and a page that shows fifty rows reads no more than the newest file that fills them. An
    older rotation is a third file here, whose rows are stamped at another hour, so the page says
    which files the walk reached."""
    runs_root, _sites, _cred, made = build(tmp_path)
    old, new = "audit-20261112T080000Z-1.jsonl", "audit-20261112T090000Z-1.jsonl"
    write_rotated(runs_root, old, [allowed_at(n, "08") for n in range(AUDIT_LINES)])
    write_rotated(runs_root, new, [allowed_at(n, "09") for n in range(AUDIT_LINES)])
    write_audit(runs_root, [handover(new, HANDOVER)])
    stamps = [data_attr(row, "data-ts") for row in audit_rows(scope_body(made))]
    assert len(stamps) == 50
    assert stamps == [f"2026-11-12T09:{n:02d}:00+05:30" for n in range(11, AUDIT_LINES)] + [HANDOVER]
    assert not [s for s in stamps if "T08:" in s]              # the older rotation was never read


def test_an_allowed_row_counts_its_targets_and_a_refused_row_gives_the_reason(tmp_path):
    """The two kinds of record, read each in its own way: an allowed call says how many addresses
    it let through, a refusal says why — which is the line an operator comes to this page for."""
    runs_root, _sites, _cred, made = build(tmp_path)
    write_audit(runs_root, [allowed(0, targets=("192.0.2.5", "192.0.2.6", "192.0.2.7")),
                            refused(1, reason="target 192.0.2.99 is outside scope.allow")])
    rows = audit_rows(scope_body(made))
    assert len(rows) == 2
    first, second = rows
    assert data_attr(first, "data-result") == "ALLOWED"
    assert data_attr(first, "data-targets") == "3"
    assert "3" in visible(first)
    assert "nmap" in visible(first)
    assert data_attr(second, "data-result") == "REFUSED"
    assert data_attr(second, "data-targets") is None
    assert "outside scope.allow" in visible(second)
    assert "nuclei" in visible(second)


def test_a_junk_line_in_the_audit_log_costs_a_row_and_not_the_page(tmp_path):
    """The log is appended to by a process this one does not control: a torn or hand-edited line is
    not a row, and it is not a 500 with the rest of the tail still readable around it."""
    runs_root, _sites, _cred, made = build(tmp_path)
    write_audit(runs_root, [allowed(0), allowed(1), "not json at all", ""] + [refused(2)])
    body = scope_body(made)
    rows = audit_rows(body)
    assert len(rows) == 3
    assert [data_attr(row, "data-ts") for row in rows] == [ts(0), ts(1), ts(2)]


def test_a_refusal_reason_is_shown_as_text_and_not_as_markup(tmp_path):
    """A reason is a string the grammar made out of arguments a stage assembled, and the arguments
    came from run files. It is escaped like everything else on the page."""
    runs_root, _sites, _cred, made = build(tmp_path)
    write_audit(runs_root, [refused(0, reason=HOSTILE)])
    body = scope_body(made)
    assert "lab" in body                                   # the page is still a page
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body                        # shown, as text
    assert 'onmouseover="' not in body                     # not rejoined into an attribute


# --- a site that will not load, and a name that cannot be one ------------------------------------

def test_a_site_that_will_not_load_renders_an_error_panel_instead_of_crashing(tmp_path):
    """A site.yml a human broke is not a reason to lose the tool status and the audit tail, which
    are the two blocks that say why the last run of any site went wrong. HTTP 200, and the
    engine's own reason, not a traceback."""
    runs_root, sites_root, _cred, made = build(tmp_path, drop="display_name")
    write_audit(runs_root, [allowed(0)])
    body = scope_body(made)
    assert "display_name" in visible(element_html(body, id="site-error"))
    assert element_html(body, id="tools")
    assert len(audit_rows(body)) == 1
    assert (sites_root / SITE).is_dir()


def test_a_site_with_only_runs_and_no_site_folder_still_shows_its_audit_tail(tmp_path):
    """A site's runs outlive its site folder — a folder moved away, a run imported by hand. The
    audit log is under runs/, so it is still worth reading, and the page says what is missing."""
    runs_root, _sites, _cred, made = build(tmp_path, site=GHOST, make=False)
    write_audit(runs_root, [allowed(0), refused(1)], site=GHOST)
    body = scope_body(made, f"/sites/{GHOST}/scope")
    assert element_html(body, id="site-error")
    assert len(audit_rows(body)) == 2


def test_a_site_name_the_url_cannot_carry_is_a_404(tmp_path):
    """The name is checked before the disk is touched, so a URL can name neither a folder above the
    sites root nor a name the engine would never have accepted."""
    _runs, _sites, _cred, made = build(tmp_path)
    resp = made.get("/sites/LAB!/scope", headers={"accept": "text/html"})
    assert resp.status_code == 404
    assert "text/html" in resp.headers["content-type"]


def test_the_scope_page_is_read_only(tmp_path):
    """This milestone has no POST routes at all: the page cannot change a site, so it holds no
    form, and it holds no script of its own to attach a handler to."""
    body = scope_body(build(tmp_path)[-1])
    assert "<form" not in body.lower()
    assert "onclick=" not in body.lower()


# --- the dashboard's KPI strip -------------------------------------------------------------------

def test_the_dashboard_shows_the_newest_finished_runs_kpis(tmp_path):
    """Every number the spec's dashboard asks for, recounted from this run's files at request time:
    the devices and addresses the inventory holds, how many of them an agent was confirmed on, the
    findings counted by severity — all five, zero-filled, so a clean severity reads as looked-for
    and not found — and the alerts wazuh.json counted for this scan."""
    runs_root, _sites, _cred, made = build(tmp_path)
    plant(runs_root, RUN_ID, devices=KPI_DEVICES, findings=KPI_FINDINGS, wazuh=KPI_WAZUH)
    body = made.get("/classic").text
    strip = element_html(body, id=f"kpis-{SITE}")
    assert data_attr(strip, "data-devices") == "3"
    assert data_attr(strip, "data-addresses") == "4"       # DEV_B was merged under two addresses
    for severity, count in (("critical", 0), ("high", 1), ("medium", 1), ("low", 0), ("info", 1)):
        assert severity in SEVERITIES
        cell = element_html(strip, **{"data-severity": severity})
        assert data_attr(cell, "data-value") == str(count)
        assert str(count) in visible(cell)
    coverage = element_html(body, id=f"coverage-{SITE}")
    assert (data_attr(coverage, "data-agents"), data_attr(coverage, "data-devices")) == ("2", "3")
    assert "agent" in visible(coverage).lower()
    alerts = element_html(body, id=f"alerts-{SITE}")
    assert data_attr(alerts, "data-alerts") == "7"
    assert "7" in visible(alerts)


def test_the_dashboard_says_not_checked_when_the_run_never_looked(tmp_path):
    """An M1 run wrote no wazuh.json, and an inventory written before agent coverage was checked
    says nothing about it. Either way the honest answer is "not checked": no agents and no register
    are different facts, and the console may not trade one for the other."""
    runs_root, _sites, _cred, made = build(tmp_path)
    legacy = [dict(d, wazuh=None, wazuh_checked=False) for d in KPI_DEVICES]
    plant(runs_root, RUN_ID, devices=legacy, findings=KPI_FINDINGS)
    body = made.get("/classic").text
    coverage = element_html(body, id=f"coverage-{SITE}")
    assert data_attr(coverage, "data-agents") is None
    assert "not checked" in visible(coverage)
    alerts = element_html(body, id=f"alerts-{SITE}")
    assert data_attr(alerts, "data-alerts") is None
    assert "not checked" in visible(alerts)
    assert data_attr(element_html(body, id=f"kpis-{SITE}"), "data-devices") == "3"


def test_the_dashboard_uses_the_newest_finished_run_not_the_newest_run(tmp_path):
    """A run still going has an inventory that grows while you watch, so its numbers are not yet
    the site's numbers: the strip is the newest run that finished, and a newer one still scanning
    does not replace it."""
    runs_root, _sites, _cred, made = build(tmp_path)
    plant(runs_root, "20261111_100000", devices=[DEV_A])
    plant(runs_root, RUN_ID, devices=KPI_DEVICES, findings=KPI_FINDINGS, wazuh=KPI_WAZUH)
    plant(runs_root, LIVE_ID, devices=[DEV_A, DEV_B, DEV_C, dict(DEV_A, id="192.0.2.30")],
          state="running")
    strip = element_html(made.get("/classic").text, id=f"kpis-{SITE}")
    assert data_attr(strip, "data-devices") == "3"
    assert data_attr(strip, "data-addresses") == "4"


def test_the_dashboard_links_to_each_sites_scope_page(tmp_path):
    """The scope page is the only way to a site's approvals, tool status and audit log, and the
    dashboard is the only page that lists the sites."""
    _runs, _sites, _cred, made = build(tmp_path)
    assert f'href="{SCOPE_URL}"' in made.get("/classic").text


def test_a_tool_that_is_not_installed_is_a_warning_on_the_dashboard(tmp_path, monkeypatch):
    """A missing scanner is not a run failure, it is a run that quietly skipped a stage — so the
    page says which tools are missing before a scan of any kind is started, and says nothing about
    the ones that were found."""
    _runs, _sites, _cred, made = build(tmp_path)
    found = ("nmap", "naabu", "httpx")
    fake_inventory(monkeypatch, found, raw=("nmap", "naabu"))
    body = made.get("/classic").text
    warnings = element_html(body, id="tool-warnings")
    assert body.count('id="tool-warnings"') == 1           # one page-level line, not one per site
    words = visible(warnings).lower()
    for name in BINARIES:                                  # only a tool some stage calls is a gap
        assert (name in words) is (name not in found and name in STAGE_TOOLS), name


def test_a_tool_no_stage_calls_yet_is_not_a_warning(tmp_path, monkeypatch):
    """Tools the engine knows but no stage runs yet (M5's) would be a warning nobody can act on."""
    _runs, _sites, _cred, made = build(tmp_path)
    fake_inventory(monkeypatch, tuple(STAGE_TOOLS), raw=("nmap",))
    assert not has_element(made.get("/classic").text, id="tool-warnings")


def test_no_tool_warning_when_every_tool_is_found(tmp_path, monkeypatch):
    """A console that warned about nothing would train nobody to read the warning."""
    _runs, _sites, _cred, made = build(tmp_path)
    fake_inventory(monkeypatch, tuple(BINARIES), raw=tuple(RAW_TOOLS))
    assert not has_element(made.get("/classic").text, id="tool-warnings")


def test_an_engagement_file_with_bad_bytes_is_an_invalid_row_not_a_crash(tmp_path):
    """A half-written or binary approval file must not take the scope page down."""
    _runs, sites_root, _cred, made = build(tmp_path)
    eng_dir = sites_root / SITE / "engagements"
    eng_dir.mkdir(exist_ok=True)
    (eng_dir / "broken.yml").write_bytes(b"\xff\xfe\x00not utf-8")
    assert "broken" in scope_body(made)
