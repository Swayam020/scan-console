"""`scanengine/doctor.py`: the tool, raw-socket, knowledge-age, probe and site-folder checks behind
`scan doctor` (M7 Tasks 4-7; spec §8d step 2 `:464-467`, "Knowledge freshness" `:491-492`, spec §12
"Deployment variance" `:572-576`, the hand-run setcap step of spec §5 `:132-136`, and spec §8b
`:337-339` for the honest "not checked").

The doctor is the one place that says what this host cannot do before a run costs twenty minutes of
it, so every check is a name, a reason and the one command that fixes it — and nothing is invented
where the product already says it: an identity failure repeats `ToolInfo.rejected` verbatim
(`scanengine/tools.py:155`), which is the string `tests/helpers.py` builds; the raw-socket fix is
the setcap line the spec tells the operator to run by hand, since the app never calls sudo; a
missing vendor table is `analyse.NO_VENDOR_TABLE` (`scanengine/analyse.py:13-14`), the sentence
the analyse step itself writes into `findings.json`'s warnings (`scanengine/analyse.py:59`); and no
KB at all is `GET_A_KB` (`scanengine/vulns.py:38`), the vulns step's own words — never the module
invocation a draft named, which needs a confirm flag no run page mentions.

What the host has is injected: `tools_infos` is the inventory dict `cmd_run` already builds
(`scanengine/cli.py:175`), so a doctor run costs no extra execution — one test below proves the
module does not go looking for tools itself. Only `tools.STAGE_TOOLS` are checked (a tool no stage
calls is not a gap), and a tool only an *unselected* stage needs never blocks, which is why every
call passes the stage list the run would run; the doctor's own default is the `standard` profile,
read from the product's `config/profiles.yml` here rather than repeated. The knowledge checks read
what is handed in — the vendor table at `oui_path`, the feed rows in `kb_meta` (`None`: no store) —
plus the templates tree the site's own `nuclei_templates` points at, which the fixture plants under
`tmp_path`: no test here depends on what happens to be in the host's home folder, and none opens
sqlite. A check with nothing injected to read makes no check at all, which is what the Task 6
probes are pinned by as firmly as their answers: a call that injects neither asks a SIEM nor an
analyst endpoint anything and names neither afterwards, and a call that injects no `exceptions`
says nothing about a site's exceptions file. The four checks of Task 7 are of the site folder
rather than of the host: the descriptor, the approvals, the scope files and a loaded exceptions
file's problems. The approvals are read as the scan form reads them (`app/web_scans.py:96-127`) —
the loader, then `check`, at this instant, with the approval's own first range and first profile
standing in for the run — and the descriptor from this site's own `env.json`
(`scanengine/environment.py:404-414`), which a caller may equally hand in the one it has read.
`make_site` therefore plants a **complete**
site — a descriptor detected now with every kind confirmed, and one in-window approval over the
scope as written — so the gap a test sees is the one that test planted, and the fixture's silence
is not a check that never ran. Sites and their planted trees are under `tmp_path`: no client
names, RFC 5737 addresses only, no network and no tools.
"""
import dataclasses
import os
import urllib.error
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from helpers import tool_infos
from scanengine import analyse, engagement, environment, tools
from scanengine import exceptions as site_exceptions
from scanengine.analyst_prompt import REDIRECT_REFUSED, Redirected
from scanengine.analyst_validate import AnalystError
from scanengine.doctor import Check, blocking, check_site, gap_lines, render
from scanengine.engagement import EngagementError
from scanengine.site import Site, load_site
from scanengine.vulnkb.update import ALL_FEEDS
from scanengine.vulns import GET_A_KB
from scanengine.wazuh import WazuhError

SITE = "lab"
NOW = datetime(2026, 11, 15, 9, 0, tzinfo=timezone(timedelta(hours=1)))
PROFILES = yaml.safe_load((Path(__file__).resolve().parents[1] / "config" / "profiles.yml")
                          .read_text(encoding="utf-8"))
STANDARD = PROFILES["standard"]["stages"]     # what `scan doctor` checks against
DISCOVER = ["discover"]                       # a stage list nmap is in
WEB = ["web"]                                 # ...and one it is not
NOT_FOUND = "not found on PATH (~/.local/bin first)"
INSTALL = "install it (see README: Tool installation)"
REJECTED = "not nmap: identity check failed"  # tools.py:155 for a rejected nmap
REPLACED = "replace it: the binary at /opt/nmap is not nmap"
NO_RAW = "no raw sockets: SYN and UDP fall back"
SETCAP_NMAP = "sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)"
TOOL_IDS = {f"tool:{n}" for n in tools.STAGE_TOOLS}
CAPS_IDS = {f"caps:{n}" for n in tools.RAW_TOOLS}
# The two fix lines the knowledge checks can give: the command `cmd_update_oui` implements
# (`scanengine/cli.py:507-517`), and the one move at the site file itself, since the web stage reads
# whichever tree the site points at.
OUI_FIX = "scan update-oui (online) or scan import-oui FILE (offline)"
TEMPLATES_FIX = "point site.yml nuclei_templates at a nuclei-templates tree"
# The two probes of Task 6, each behind `--probe`, neither ever stopping a run: the honest "not
# checked" of a site that declares no SIEM (spec §8b `:337-339`), and the sense the pipeline
# already uses for an endpoint that did not answer (`scanengine/pipeline.py:148-151`; the reason the
# report prints is built at `scanengine/report.py:289-295`).
NO_SIEM = "site declares no SIEM: agent coverage is not checked"
ANALYST_ADVISORY = "advisory only: this run will carry no analyst notes"
# A SIEM manager and a model endpoint, both TEST-NET-2, so no real host or service is named.
SIEM_HOST = "siem-reader@198.51.100.9"
ANALYST_URL = "http://198.51.100.20:8888/v1"
# One meta row per feed the updater knows (`scanengine/vulnkb/update.py:39`), under the name a real
# store carries it under: NVD one row per year, OVAL one per release-kind, KEV and EPSS plain.
# `kb_as_of` dates each family from these rows (`scanengine/vulns.py:113-125`), and so must the
# check: matching a feed name exactly would call this store missing NVD and OVAL, which it has.
SUFFIX = {"nvd": "-2019", "oval": "-jammy-cve", "kev": "", "epss": ""}
STORED = tuple(n + SUFFIX.get(n, "") for n in ALL_FEEDS)
ALL_NOW = {name: 0 for name in STORED}          # every feed, fetched today
# The site folder of Task 7: the descriptor every fixture site carries, and the one approval it
# carries too. The id and the approver are the ones `tests/test_engagement.py` signs its own
# documents with, and the window spans `NOW` — the instant every call here checks against — so the
# fixture's approval is a valid one and the fixture has no site-level gap to read.
EID = "2026-11-lab"
APPROVER = ("Ada Ray", "CISO", "ada@example.com")
APPROVED_ON = date(2026, 11, 10)
WINDOW = (datetime(2026, 11, 10, tzinfo=timezone.utc),
          datetime(2026, 12, 1, tzinfo=timezone.utc))
EXPIRED = (datetime(2026, 10, 1, tzinfo=timezone.utc),
           datetime(2026, 10, 31, tzinfo=timezone.utc))
RANGES = ("192.0.2.0/25",)                  # inside the fixture's `scope.allow` of 192.0.2.0/24
ENG_PROFILES = ("quick", "standard")        # `check` is asked about the first of these
# The site-level details the plan gives word for word. The engagement's other lines are never
# copied here: they are the loader's and the checker's own (`scanengine/engagement.py:190-192`,
# `:300`, `:313-318`), quoted out of the exception and out of the problem list below.
NO_ENV = "no environment descriptor: run scan doctor --detect"
NO_ENGAGEMENT = "no engagement: scan run will refuse"
# ONE-LIST #13. A `scope.deny` that exists and holds no entry is a site that excludes nothing: worth
# one line before a run, worth nothing a refusal. The sentence is the one `scan run` prints at its
# start too, so it is pinned word for word here and nowhere else in these tests.
DENIED = "192.0.2.250/32\n"                    # the fixture's one excluded address
NO_DENY = ("scope.deny has no entries: nothing is excluded from scope.allow "
           "(declare it with no_deny_list in site.yml)")
NO_ALLOW = "scope.allow allows no address: a run over this site would scan nothing"


def plant_env(site_dir: Path, *, age_hours: int = 0, unconfirmed=()) -> environment.Descriptor:
    """This site's `env.json`, written through the module's own writer: one fact per kind in
    `KINDS` (`scanengine/environment.py:41-42`) and a detection `age_hours` before `NOW`, every kind
    confirmed but the ones this test names. All twelve kinds, so a check about this descriptor's age
    or its confirmations is never also a check about a kind this host said nothing of, and an
    operator to name the detection by."""
    facts = {kind: environment.Fact(kind=kind, value={"planted": kind}, source=f"planted:{kind}",
                                    confirmed=kind not in unconfirmed)
             for kind in environment.KINDS}
    d = environment.Descriptor(version=environment.DESCRIPTOR_VERSION, site=Path(site_dir).name,
                               detected_at=(NOW - timedelta(hours=age_hours)).isoformat(
                                   timespec="seconds"),
                               operator="ada", facts=facts)
    environment.write(Path(site_dir), d)
    return d


def plant_engagement(site: Site, *, eid: str = EID, window: tuple = WINDOW, ranges=RANGES,
                     profiles=ENG_PROFILES) -> Path:
    """`engagements/<eid>.yml` through the product's own writer, so it carries the checksum
    `load_engagement` recomputes on every read and the scope hash the site's files really hold at
    this moment (`scanengine/engagement.py:245-284`) — the two things that make it a valid approval
    rather than a fixture's imitation of one."""
    return engagement.new_engagement(site, eid, APPROVER[0], APPROVER[1], APPROVER[2],
                                     list(ranges), list(profiles), window[0], window[1],
                                     APPROVED_ON)


def break_checksum(path: Path) -> Path:
    """The file rewritten so that it reads as an approval edited after it was signed: the
    `checksum:` line `new_engagement` wrote is replaced by another 64 hex characters, which is what
    an edit of any other line amounts to for the loader (`scanengine/engagement.py:186-193`)."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    assert any(line.startswith("checksum:") for line in lines)     # the writer signs every file
    path.write_text("".join("checksum: " + "0" * 64 + "\n" if line.startswith("checksum:")
                            else line for line in lines), encoding="utf-8")
    return path


def make_site(root: Path, name: str = SITE, *, templates: Path | None = None,
              with_template: bool = True, siem: dict | None = None,
              analyst: dict | None = None, with_env: bool = True,
              with_engagement: bool = True, deny: str | None = None,
              no_deny_list: str | None = None) -> Site:
    """A real site folder, read back through the loader: a later check's fix line names the site,
    and the knowledge checks read the templates tree it points at. That tree is planted here, under
    `templates` — a folder of the site holding one template by default — because a check that reads
    the site reads the host beside it, and the example site's own value, `~/nuclei-templates`
    (`sites/example/site.yml:7`), may or may not be there. `with_template=False` leaves the folder
    as the caller left it: there, without a template in it, or not there at all. `siem` and
    `analyst` replace the no-SIEM, no-analyst defaults for a test about one of the probes; a site
    with no `analyst` block carries no analyst at all (`scanengine/site.py:318`), and that silence
    is a state of its own. A site is otherwise **complete**: a descriptor detected now with every
    kind confirmed, and one in-window approval over the scope as written, so a check of Task 7
    reads a clean site unless this call says otherwise — `with_env=False` leaves it with no
    `env.json`, `with_engagement=False` with no `engagements/` folder at all.

    `deny` is this site's `scope.deny` as written: the default holds one address, because a site that
    excludes nothing is a gap the doctor names (ONE-LIST #13) and a fixture has to be clean to be a
    baseline. A test about the deny list passes its own text (and `no_deny_list` for the declared
    case), before the approval is written, so the approval still hashes the files it covers."""
    d = root / name
    d.mkdir(parents=True)
    tree = Path(templates) if templates is not None else d / "templates"
    if with_template:
        tree.mkdir(parents=True, exist_ok=True)
        (tree / "tech-detect.yaml").write_text("id: tech-detect\nseverities:\n- info\n",
                                               encoding="utf-8")
        # NEXT 355: the install date `nuclei -ut` leaves, as of NOW (the doctor's age is this file's time)
        stamp = tree / "templates-checksum.txt"
        stamp.write_text("tech-detect.yaml:0123abcd\n", encoding="utf-8")
        then = int(NOW.timestamp() * 1_000_000_000)
        os.utime(stamp, ns=(then, then))
    cfg = {"name": name, "display_name": "Lab Org", "timezone": "UTC",
           "siem": siem or {"type": "none"}, "nuclei_templates": str(tree),
           "report": {"org": "Lab Org", "footer": "Lab Org · SOC"}}
    if analyst is not None:
        cfg["analyst"] = analyst
    if no_deny_list is not None:
        cfg["no_deny_list"] = no_deny_list
    (d / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for fname, text in {"scope.allow": "192.0.2.0/24\n",
                        "scope.deny": DENIED if deny is None else deny,
                        "scope.fragile": ""}.items():
        (d / fname).write_text(text, encoding="utf-8")
    loaded = load_site(name, root=root)
    if with_env:
        plant_env(d)
    if with_engagement:
        plant_engagement(loaded)
    return loaded


@pytest.fixture
def site(tmp_path) -> Site:
    """The one site most of these tests need, under tmp_path: the doctor never writes to a site, the
    templates tree it reads is this site's own and planted fresh, and the site is otherwise complete
    — a descriptor detected now and one approval in its window — so it is a host with nothing wrong
    with it, which is what most of these tests read as their baseline."""
    return make_site(tmp_path / "sites")


def plant_oui(root: Path, *, age_days: int = 0) -> Path:
    """A vendor table at `root` whose mtime is `age_days` back. A downloaded file's own time is the
    only thing about it that says when it was fetched: `cmd_update_oui` writes the table and
    records nothing else (`scanengine/cli.py:507-517`)."""
    path = Path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('RegId,Assigned,Name\n00-11-22,"MA-L",Lab Org\n', encoding="utf-8")
    then = int((NOW - timedelta(days=age_days)).timestamp() * 1_000_000_000)
    os.utime(path, ns=(then, then))
    return path


def feeds(ages: dict[str, int]) -> list:
    """`kb_meta` as the check takes it: `(feed_name, retrieved_at)` pairs, the two fields of a
    `VulnStore.iter_meta()` row an age needs — feed, and `retrieved_at`, the ISO-8601 column
    (`scanengine/vulnkb/store.py:121`). Each feed retrieved the given number of days back, so no
    test opens sqlite to date one; `None` for the rows means the host has no store at all."""
    return [(name, (NOW - timedelta(days=day)).isoformat()) for name, day in ages.items()]


def provisioned(root: Path) -> dict:
    """The two knowledge keywords for a test about something else: a vendor table fetched now, and
    every feed loaded today. With the fixture site's fresh tree a host built like this has no
    knowledge gap at all, so the test keeps seeing exactly the gaps that test names."""
    return {"oui_path": plant_oui(root / "oui.csv"), "kb_meta": feeds(ALL_NOW)}


def inventory(*, missing=(), privileged=tools.RAW_TOOLS, rejected=()) -> dict:
    """Every tool a stage calls, as a probing inventory reports it: each found at `/opt/<name>`, the
    `missing` ones with no path, the `rejected` ones found and identity-rejected, and `privileged`
    naming which of the raw ones carry cap_net_raw. Built through the stage tests' helper, so the
    rejected wording is the product's own and not a copy of it."""
    infos = tool_infos(*[n for n in tools.STAGE_TOOLS if n not in missing],
                       privileged=privileged, rejected=rejected)
    for name in missing:
        infos[name] = tools.ToolInfo(name, None, False)
    return infos


def failing(checks) -> list[Check]:
    return [c for c in checks if not c.ok]


def one(checks, cid: str) -> Check:
    """The one check a test is about; a duplicate id is as wrong as a missing one."""
    found = [c for c in checks if c.id == cid]
    assert len(found) == 1, f"{cid}: {found}"
    return found[0]


def named(checks, family: str) -> list[Check]:
    """Every check of one family, whether the module gives the family one bare id or one id per
    item (`engagement` and `engagement:2026-11-lab`, `exceptions` and `exceptions:0`), the way
    `kb_gaps` reads the KB checks."""
    return [c for c in checks if c.id.split(":")[0] == family]


def kb_gaps(checks) -> list[Check]:
    """The failing KB checks, whatever id shape they carry: one check named `kb`, or one per feed
    (`kb:kev`) — the same claim about the same rows, told per feed or told at once."""
    return [c for c in checks if not c.ok and c.id.split(":")[0] == "kb"]


def kb_words(checks) -> str:
    """Everything the KB checks said, details and fixes, one per line: the ok lines too, so a test
    can say a claim is absent and not merely moved somewhere else."""
    return "\n".join(f"{c.detail} {c.fix}" for c in checks if c.id.split(":")[0] == "kb")


def kb_only(root: Path, kb_meta) -> list[Check]:
    """Every check for a host whose only knowledge problem is its KB: the tools, the caps, a
    vendor table fetched today and this site's own fresh template, `kb_meta` as given."""
    return check_site(make_site(root / "sites", "kblab"), now=NOW, selected=STANDARD,
                      tools_infos=inventory(), oui_path=plant_oui(root / "kb-oui.csv"),
                      kb_meta=kb_meta)


# --- a check ----------------------------------------------------------------------

def test_a_check_is_an_id_a_verdict_a_reason_a_fix_and_whether_it_blocks():
    c = Check(id="tool:nmap", ok=True, detail="", fix="", blocking=False)
    assert [f.name for f in dataclasses.fields(c)] == ["id", "ok", "detail", "fix", "blocking"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        c.ok = False                        # a verdict of one moment, not a mutable status


# --- the tools a stage calls ------------------------------------------------------

def test_a_host_with_every_tool_and_raw_caps_reports_no_gap(site, tmp_path):
    """The fully-provisioned fake host: every tool, the caps, a vendor table and a KB fetched today,
    and this site's own template in its tree — nothing to name, so the doctor says nothing."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    assert failing(checks) == []
    ids = {c.id for c in checks}
    assert ids >= TOOL_IDS | CAPS_IDS       # one per tool, one per raw tool; Tasks 5-7 add the rest
    assert {"oui", "nuclei-templates"} <= ids            # the knowledge sources, read and clean
    assert any(c.id.split(":")[0] == "kb" for c in checks)   # the KB too, once or once per feed
    assert blocking(checks) == []


def test_a_missing_tool_a_selected_stage_needs_blocks(site, tmp_path):
    checks = check_site(site, now=NOW, selected=DISCOVER, tools_infos=inventory(missing=("nmap",)),
                        **provisioned(tmp_path))
    got = failing(checks)
    assert len(got) == 1                    # a binary that is not there has one gap, not two
    assert got[0].id == "tool:nmap"
    assert got[0].detail == NOT_FOUND
    assert got[0].fix == INSTALL
    assert got[0].blocking is True
    assert blocking(checks) == got


def test_a_missing_reader_is_a_non_blocking_gap_even_when_winreg_is_selected(site, tmp_path):
    """Task 6 (review F1): `winreg` asks for no tool of its own — the stage skips with a reason when
    the reader is unusable, so a standard run is never refused for it (the `wazuh` shape)."""
    checks = check_site(site, now=NOW, selected=["winreg"],
                        tools_infos=inventory(missing=("winreg-inv",)), **provisioned(tmp_path))
    got = one(checks, "tool:winreg-inv")
    assert got.ok is False and got.blocking is False
    assert (got.detail, got.fix) == (NOT_FOUND, INSTALL)
    assert blocking(checks) == []


def test_the_same_missing_tool_only_annotates_when_no_selected_stage_needs_it(site, tmp_path):
    """A run of the web stages never starts nmap, so a missing nmap cannot stop it (E1)."""
    checks = check_site(site, now=NOW, oui_path=plant_oui(tmp_path / "oui.csv"), selected=WEB, tools_infos=inventory(missing=("nmap",)))
    got = one(checks, "tool:nmap")
    assert got.ok is False and got.blocking is False
    assert (got.detail, got.fix) == (NOT_FOUND, INSTALL)
    assert blocking(checks) == []


def test_a_binary_that_failed_its_identity_check_is_quoted_and_blocks(site, tmp_path):
    """Found on PATH is not enough: the guard runs whatever PATH order found, and a name proves
    nothing about what the binary is (tools.py:133-141), so a rejected one stops the run."""
    infos = inventory(rejected=("nmap",))
    checks = check_site(site, now=NOW, oui_path=plant_oui(tmp_path / "oui.csv"), selected=DISCOVER, tools_infos=infos)
    got = one(checks, "tool:nmap")
    assert got.ok is False and got.blocking is True
    assert got.detail == REJECTED           # tools.py:155's own words, unchanged
    assert got.fix == REPLACED              # the line names the binary, so the fix is findable
    # the lines `cmd_run` prints and exits 2 on, read off the checks: this one, and nothing else
    assert [c.fix for c in blocking(checks)] == [REPLACED]


def test_a_tool_no_stage_calls_is_not_a_gap(site):
    """The doctor's list is `tools.STAGE_TOOLS`, not the inventory's keys: `testssl-mass` is a guard
    alias for a stage tool, and the console reads the inventory on every page view
    (app/main.py:78-82), so a name no stage calls is nobody's gap."""
    infos = inventory() | {"testssl-mass": tools.ToolInfo("testssl-mass", None, False)}
    ids = {c.id for c in check_site(site, now=NOW, selected=STANDARD, tools_infos=infos)}
    assert "tool:testssl-mass" not in ids


def test_the_doctor_checks_the_inventory_it_was_handed_and_runs_nothing_itself(site, monkeypatch):
    def no_inventory(*_, **__):
        raise AssertionError("the doctor went looking for tools")
    monkeypatch.setattr(tools, "inventory", no_inventory)
    ids = {c.id for c in check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory())}
    assert ids >= TOOL_IDS


# --- raw sockets ------------------------------------------------------------------

def test_a_raw_tool_without_raw_sockets_warns_and_names_the_setcap_step(site, tmp_path):
    """Found, capped nowhere: SYN and UDP fall back, and the fix is the step the operator runs by
    hand (spec §5) — the app never calls sudo, so this can only ever annotate."""
    checks = check_site(site, now=NOW, oui_path=plant_oui(tmp_path / "oui.csv"), selected=STANDARD, tools_infos=inventory(privileged=()))
    got = one(checks, "caps:nmap")
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == NO_RAW
    assert got.fix == SETCAP_NMAP
    for cid in ("caps:naabu", "caps:arp-scan"):       # the other two the spec's step covers
        other = one(checks, cid)
        assert other.ok is False and other.blocking is False
        assert other.detail == NO_RAW
        assert other.fix.startswith("sudo setcap cap_net_raw,cap_net_admin+eip $(which ")
    assert blocking(checks) == []


# --- what stops a run, and what a run records -------------------------------------

def test_only_a_blocking_check_gives_a_fix_line_a_run_refuses_on(site, tmp_path):
    """The lines a run refuses on are the blocking checks' own fixes and nothing else — read off the
    checks here, since `cmd_run` builds them from `blocking()` directly and the module no longer keeps
    a second gate function beside it. An nxc gap (no smb stage selected) and the uncapped raw tools
    annotate, so nmap's fix is the one line, which is what `cmd_run` prints one per element of and
    exits 2 on (`tests/test_cli.py`: the refusal test names the line count)."""
    checks = check_site(site, now=NOW, selected=DISCOVER,
                        tools_infos=inventory(missing=("nmap", "nxc"), privileged=()),
                        **provisioned(tmp_path))
    assert [c.fix for c in blocking(checks)] == [INSTALL]


def test_a_clean_site_records_no_gap_lines(site, tmp_path):
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    assert gap_lines(checks) == []


def test_gap_lines_hold_one_detail_per_failing_check_with_the_blocking_one_first(site, tmp_path):
    """What run.json stores as `pre_run_gaps`: every reason, the one that stopped a run at its head.
    Here: a rejected nmap (blocking, discover runs it), a missing nxc (smb is not selected) and the
    two raw tools found without caps."""
    infos = inventory(missing=("nxc",), privileged=("nmap",), rejected=("nmap",))
    checks = check_site(site, now=NOW, selected=DISCOVER, tools_infos=infos,
                        **provisioned(tmp_path))
    lines = gap_lines(checks)
    assert len(lines) == len(failing(checks)) == 4
    assert lines[0] == REJECTED                       # the one blocking check, named first
    assert set(lines[1:]) == {NOT_FOUND, NO_RAW}      # the rest annotate, any order among them


def test_gap_lines_of_a_run_that_started_anyway_mark_the_blocking_ones_once(site, tmp_path):
    """`--allow-gaps`, the console's ticked box: the gap a person overrode is recorded **marked** and
    **once**, because the same detail stored plain as well reads as two things wrong with the host, one
    of them never overridden (`scanengine/cli.py`: `cmd_run` records the gaps it started despite). The
    annotating gaps keep their duplicates: a host with two uncapped tools has two uncapped tools."""
    infos = inventory(missing=("nxc",), privileged=("nmap",), rejected=("nmap",))
    checks = check_site(site, now=NOW, selected=DISCOVER, tools_infos=infos,
                        **provisioned(tmp_path))
    lines = gap_lines(checks, overridden=True)
    assert lines[0] == f"started despite: {REJECTED}"    # marked, and not also plain below it
    assert len(lines) == len(failing(checks)) == 4       # nothing added, and nothing doubled
    assert set(lines[1:]) == {NOT_FOUND, NO_RAW}         # the rest annotate, unmarked


# --- the doctor's own output ------------------------------------------------------

def test_render_prints_one_ok_line_per_check_and_nothing_else_for_a_clean_host(site, tmp_path):
    """A clean host says nothing but its ok lines: no fix line, no header, nothing to read past."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    lines = render(checks, site).splitlines()
    assert len(lines) == len(checks)
    assert all(line.startswith("[ok ] ") for line in lines)
    assert "fix:" not in "\n".join(lines)


def test_render_indents_the_fix_on_the_line_under_the_failure_it_fixes(site, tmp_path):
    checks = check_site(site, now=NOW, selected=DISCOVER, tools_infos=inventory(missing=("nmap",)),
                        **provisioned(tmp_path))
    lines = render(checks, site).splitlines()
    assert len(lines) == len(checks) + 1              # the one failure is two lines
    at = next(i for i, line in enumerate(lines) if line.startswith("[MISS] tool:nmap"))
    assert lines[at] == f"[MISS] tool:nmap {NOT_FOUND}"
    assert lines[at + 1] == f"       fix: {INSTALL}"  # lined up under the id, as the plan shows


def test_a_check_that_only_annotates_renders_as_a_warning(site, tmp_path):
    """A gap that stops nothing renders as a WARN: the two kinds are tellable apart."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(privileged=()),
                        **provisioned(tmp_path))
    lines = render(checks, site).splitlines()
    assert f"[WARN] caps:nmap {NO_RAW}" in lines
    assert f"       fix: {SETCAP_NMAP}" in lines
    assert [line for line in lines if line.startswith("[MISS]")] == []


# --- the knowledge a run leans on ---------------------------------------------------

def test_an_absent_vendor_table_says_what_the_run_would_say(site, tmp_path):
    """Absent, not wrong. The detail is the analyse step's own sentence, the one it puts into
    `findings.json`'s warnings (`scanengine/analyse.py:59`), because a host with no table loses the
    roles given by vendor, not the run (spec §5) — and the fix is the command the product already has
    for it (`cmd_update_oui`, `scanengine/cli.py:507-517`)."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        oui_path=tmp_path / "no-oui" / "oui.csv", kb_meta=feeds(ALL_NOW))
    got = failing(checks)
    assert len(got) == 1                    # a table that is not there is one gap, not two
    assert got[0].id == "oui"
    assert got[0].detail == analyse.NO_VENDOR_TABLE_RUN   # says what it costs the scan (Z0 S3)
    assert "treated as fragile" in got[0].detail
    assert got[0].fix == OUI_FIX
    # PEN-RECS-24N-2 (DQ3): blocking, because with any on-link host the whole run would lose its
    # deep probes; `scan run --allow-gaps` still starts past it and records it
    assert got[0].blocking is True
    assert blocking(checks) == got


def test_a_vendor_table_planted_91_days_old_names_its_age(site, tmp_path):
    """Past `OUI_MAX_AGE_DAYS` (`scanengine/doctor.py:38`): the table still answers, from last
    quarter. An age line, counted in days, so a reader can say how long ago they last ran it."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        oui_path=plant_oui(tmp_path / "old-oui.csv", age_days=91),
                        kb_meta=feeds(ALL_NOW))
    got = one(checks, "oui")
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == "IEEE vendor table is 91 days old"
    assert got.fix == OUI_FIX                       # the one command, whatever the table's age
    assert [c.id for c in failing(checks)] == ["oui"]
    assert blocking(checks) == []


def test_a_site_pointing_at_a_templates_tree_that_is_not_there_says_so(tmp_path):
    """`site.nuclei_templates` names a folder this host has never fetched — the example site points at
    `~/nuclei-templates`, which no client host is promised to have — so the web stage will confirm
    services and test none of them: a hole in the report's web section, not a reason to refuse."""
    site = make_site(tmp_path / "sites", "gone", templates=tmp_path / "gone",
                     with_template=False)
    assert not site.nuclei_templates.exists()
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "nuclei-templates")
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == f"no templates at {site.nuclei_templates}: no web finding from a template"
    assert got.fix == TEMPLATES_FIX                 # the fix is the site file, so it names it
    assert blocking(checks) == []


def test_a_templates_tree_of_notes_only_says_the_same(tmp_path):
    """A tree that is there and holds no template reads the same way: there is nothing for a
    template-driven finding to come from, either way."""
    tree = tmp_path / "no-yaml"
    tree.mkdir()
    (tree / "README.md").write_text("a folder of notes, no template in it\n", encoding="utf-8")
    site = make_site(tmp_path / "sites", "noyaml", templates=tree, with_template=False)
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "nuclei-templates")
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == f"no templates at {site.nuclei_templates}: no web finding from a template"
    assert got.fix == TEMPLATES_FIX


def test_a_stale_templates_tree_names_its_age(tmp_path):
    """`TEMPLATES_MAX_AGE_DAYS` past: a templates tree says when `nuclei -ut` installed it by the time on
    its templates-checksum.txt (NEXT 355; it was the newest template's time). Worth a line; a two-month-old detection still tests
    something, so it stops nothing."""
    site = make_site(tmp_path / "sites", "stale")
    then = int((NOW - timedelta(days=45)).timestamp() * 1_000_000_000)
    os.utime(site.nuclei_templates / "templates-checksum.txt", ns=(then, then))     # NEXT 355: the install date
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "nuclei-templates")
    assert (got.ok, got.blocking) == (False, False)
    assert "45 day" in got.detail                   # the age, as the vendor table's line gives it
    assert blocking(checks) == []


def test_no_knowledge_base_at_all_is_the_vulns_steps_own_line(tmp_path):
    """`kb_meta=None`: the caller found no store to read, `vulns.kb_path()` and `SCAN_VULNKB` and all.
    The fix is the sentence the vulns step prints for that same state, `GET_A_KB`
    (`scanengine/vulns.py:38`) — the two commands the product ships, online and offline, and never the
    updater's raw module invocation, which needs a flag no run page tells anyone about."""
    checks = kb_only(tmp_path, None)
    gaps = kb_gaps(checks)
    assert len(gaps) == 1                           # one line for no store, whatever it is called
    assert gaps[0].blocking is False                # no KB is a lookup that will not happen at all
    words = kb_words(checks)
    assert gaps[0].fix == GET_A_KB                  # verbatim, not a paraphrase of it
    assert "scan update-kb" in words and "scan import-kb" in words
    assert "python -m" not in words
    assert blocking(checks) == []


def test_every_feed_40_days_old_stops_the_run(tmp_path):
    """Past `KB_HARD_MAX_AGE_DAYS`: unlike the other three sources, a KB this old answers a lookup
    wrongly rather than not at all — CVEs added since the last fetch simply are not there — so this is
    the one knowledge gap a run is refused for, and `cmd_run` says so with the check's own fix."""
    rows = {n: 40 for n in STORED}
    lab = make_site(tmp_path / "sites")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        oui_path=plant_oui(tmp_path / "kb-oui.csv"), kb_meta=feeds(rows))
    gaps = kb_gaps(checks)
    assert gaps                                     # 40 days is stale, on any reading
    assert all(c.blocking for c in gaps)
    assert {c.id for c in blocking(checks)} == {c.id for c in gaps}   # nothing else stops it either
    assert "40 day" in kb_words(checks)             # said as an age, as the table's line says it
    # the lines `cmd_run` refuses on, read off these checks: one per stale feed, and nothing else
    assert [c.fix for c in blocking(checks)] == [g.fix for g in gaps]


def test_every_feed_10_days_old_annotates_rather_than_stops(tmp_path):
    """Between `FEED_MAX_AGE_DAYS` and the hard maximum: the lookup is near enough to current to
    answer, and worth a line telling the reader how near."""
    checks = kb_only(tmp_path, feeds({n: 10 for n in STORED}))
    gaps = kb_gaps(checks)
    assert gaps and not any(c.blocking for c in gaps)
    assert "10 day" in kb_words(checks)
    assert blocking(checks) == []


def test_a_store_with_a_row_per_feed_says_nothing_about_missing_feeds(tmp_path):
    """The rows carry the names a store really writes them under — NVD one row per year, OVAL one per
    release-kind — and every feed in `update.ALL_FEEDS` is one of those families, as `kb_as_of` folds
    the same rows (`scanengine/vulns.py:116-123`). A check that matched a feed name exactly would
    report this store missing NVD and OVAL, which it has."""
    checks = kb_only(tmp_path, feeds(ALL_NOW))
    words = kb_words(checks)
    for name in ALL_FEEDS:
        assert f"no {name} data loaded" not in words, name
    assert kb_gaps(checks) == []


def test_a_store_with_no_kev_row_says_exactly_that(tmp_path):
    """One feed short: the words are the ones the plan gives, `no {feed} data loaded`, and one line
    only — the feeds this store has are not missing. Missing KEV costs the CVE table its exploitation
    and priority columns, so it annotates."""
    rows = {n: 0 for n in STORED if n != "kev"}
    checks = kb_only(tmp_path, feeds(rows))
    gaps = kb_gaps(checks)
    assert len(gaps) == 1
    assert "no kev data loaded" in gaps[0].detail
    assert gaps[0].blocking is False
    for name in ("nvd", "oval", "epss"):
        assert f"no {name} data loaded" not in kb_words(checks), name
    assert blocking(checks) == []


# --- the SIEM and the analyst, both behind `--probe` -----------------------------------

def siem_block(cred: Path) -> dict:
    """A site's `siem:` block for the connector the product has (`scanengine/siem.py:42-46`), with a
    credential file outside the repo as the loader insists (`scanengine/site.py:294-300`). Whether
    that file is on this host is each test's own business: absent, it is the state the check quotes
    verbatim."""
    return {"type": "wazuh", "host": SIEM_HOST, "credential_file": str(cred)}


def analyst_block() -> dict:
    """The site's own model endpoint (`scanengine/site.py:403-413`): the product has no default
    host, so a site without this block has no analyst to have probed."""
    return {"url": ANALYST_URL, "model": "lab/model"}


def raiser(exc: Exception):
    """A probe that raises exactly `exc`: what this host's SIEM or endpoint does is fixed by the
    test, never by the host, and the connector's own sentence is what the check has to carry."""
    def probe(*_a, **_k):
        raise exc
    return probe


def answering(value):
    """A probe that answers `value` and takes whatever it is handed, since a connector built for a
    site needs no argument of its own (`scanengine/siem.py:42-46`)."""
    def probe(*_a, **_k):
        return value
    return probe


def not_owed(*_a, **_k):
    """A probe the doctor was not owed, raising a `TypeError` no check's wording could account for.
    The SIEM check swallows a connector's raise by design, so these tests read the verdict rather
    than a call log: a probe that was asked would have made the check a failing one."""
    raise TypeError("the doctor asked a probe it was not owed")


def test_a_site_declaring_no_siem_is_ok_and_its_probe_is_never_asked(site, tmp_path):
    """`siem.type: none` is a statement about the site, not a gap: spec §8b `:337-339` makes "agent
    coverage is not checked" the honest state a run carries, so this is an ok — and it costs no
    call to a connector this site says nothing of, which the `TypeError`-raising probe proves: a
    swallowed one would have made the check a failing one."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=not_owed, **provisioned(tmp_path))
    got = one(checks, "siem")
    assert (got.ok, got.blocking) == (True, False)
    assert got.detail == NO_SIEM
    assert failing(checks) == []
    assert blocking(checks) == []


def test_a_siem_that_cannot_be_reached_quotes_its_own_words_and_stops_nothing(tmp_path):
    """The connector's sentence, unchanged: this is what `SshRunner` raises when the credential file
    is not where the site says it is (`scanengine/wazuh.py:126-127`), and a SIEM that will not
    answer costs a run its agent findings, never the run (spec §5 `:129-130`)."""
    cred = tmp_path / "secrets" / "ssh-pass"
    lab = make_site(tmp_path / "sites", "waz", siem=siem_block(cred))
    assert lab.siem_type == "wazuh" and not cred.exists()
    probe = raiser(WazuhError(f"credential file {cred} is missing"))
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=probe, **provisioned(tmp_path))
    got = one(checks, "siem")
    assert (got.ok, got.blocking) == (False, False)
    assert f"credential file {cred} is missing" in got.detail      # quoted, not paraphrased
    assert blocking(checks) == []
    assert gap_lines(checks) == [got.detail]          # the run records it, and starts anyway


def test_a_siem_that_answers_is_ok_and_sits_after_the_knowledge(tmp_path):
    """The connector answered with its rows (`Siem.agents()` returns plain rows,
    `scanengine/siem.py:19`), so agent coverage was looked at, which is an ok whatever the rows say:
    a disconnected agent is the fleet-coverage finding's business, not the doctor's. A probe's line
    comes where `check_site` says the probes come, after the knowledge a reader dates first."""
    rows = [{"id": "01", "name": "lab-host", "ip": "192.0.2.10", "status": "active", "os": "Linux"},
            {"id": "02", "name": "lab-relay", "ip": "192.0.2.11", "status": "disconnected",
             "os": "Linux"}]
    lab = make_site(tmp_path / "sites", "answered", siem=siem_block(tmp_path / "ssh-pass"))
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=answering(rows), **provisioned(tmp_path))
    got = one(checks, "siem")
    assert (got.ok, got.blocking) == (True, False)
    assert failing(checks) == [] and blocking(checks) == []
    ids = [c.id for c in checks]
    assert ids.index("siem") > ids.index("kb")        # the order a reader works through


def test_the_doctor_stats_the_credential_file_and_never_reads_it(tmp_path, monkeypatch):
    """The credential file holds the SSH password, and the only reader of it in the product is the
    askpass helper the connector starts (`scanengine/wazuh.py:120-127`). The doctor may ask whether
    that file is there; it never needs what is inside it, so nothing it does may read it."""
    cred = tmp_path / "secrets" / "ssh-pass"
    cred.parent.mkdir(parents=True)
    cred.write_text("a secret that stays on this disk\n", encoding="utf-8")
    cred.chmod(0o600)                  # owner-only, as a site load requires of it (SAFE3)
    lab = make_site(tmp_path / "sites", "sealed", siem=siem_block(cred))
    rows = [{"id": "01", "name": "lab-host", "ip": "192.0.2.10", "status": "active", "os": "Linux"}]
    kwargs = provisioned(tmp_path)
    real = Path.read_text

    def no_secret(self, *a, **k):
        if self == cred:
            raise AssertionError("the doctor read the site's credential file")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", no_secret)
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=answering(rows), **kwargs)
    assert one(checks, "siem").ok is True


def test_without_a_probe_the_doctor_builds_no_connector_and_names_no_siem(tmp_path, monkeypatch):
    """No `--probe`, no question asked of anything outside this host: the doctor builds no connector
    and says nothing about the site's SIEM either. A check with nothing injected to read makes no
    check at all, gap or ok, which is the rule `check_site`'s own docstring gives
    (`scanengine/doctor.py`)."""
    def built(*_a, **_k):
        raise AssertionError("the doctor built a SIEM connector it was not asked to build")
    monkeypatch.setattr("scanengine.siem.for_site", built)
    # the same name, in case the doctor imports it instead of importing the module
    monkeypatch.setattr("scanengine.doctor.for_site", built, raising=False)
    lab = make_site(tmp_path / "sites", "unprobed", siem=siem_block(tmp_path / "ssh-pass"),
                    analyst=analyst_block())
    kwargs = provisioned(tmp_path)
    # asked, this site has both to say, so the silence below means the probe and not the site
    asked = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                       siem_agents=answering([]), analyst_probe=answering([]), **kwargs)
    assert one(asked, "siem") and one(asked, "analyst")
    quiet = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(), **kwargs)
    assert [c.id for c in quiet if c.id.split(":")[0] in ("siem", "analyst")] == []


def test_an_analyst_that_does_not_answer_is_advisory_only(tmp_path):
    """A model endpoint that will not answer costs the run its notes and nothing else. The detail is
    the sense the pipeline already uses for the same site, a skipped analyst stage with a reason
    (`scanengine/pipeline.py:148-151`; the reason the report prints is built at
    `scanengine/report.py:289-295`), and never a reason to refuse: `/models` is called nowhere else
    in the product, the one call being `POST <url>/chat/completions`
    (`scanengine/analyst_prompt.py:75`)."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    assert lab.analyst is not None
    probe = raiser(AnalystError(f"the model did not answer at {ANALYST_URL}: refused"))
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=probe, **provisioned(tmp_path))
    got = one(checks, "analyst")
    assert (got.ok, got.blocking) == (False, False)
    assert ANALYST_ADVISORY in got.detail        # the endpoint's own words may ride along with it
    assert blocking(checks) == []
    assert gap_lines(checks) == [got.detail]


def test_a_site_with_no_analyst_block_gets_no_analyst_check_at_all(site, tmp_path):
    """Silence, not an ok: a site with no `analyst:` block has no endpoint to have asked about, and
    an ok would read as a probe that happened. The pipeline's answer to the same site is a skipped
    stage with a reason (`scanengine/pipeline.py:149-151`); the doctor's is to say nothing, and to
    ask the probe nothing. The same call does speak of this site's declared SIEM, so the silence is
    the analyst's own and not a doctor that said nothing at all."""
    assert site.analyst is None
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=not_owed, analyst_probe=not_owed,
                        **provisioned(tmp_path))
    assert one(checks, "siem").ok is True                 # the site's SIEM is spoken of ...
    assert [c.id for c in checks if c.id.split(":")[0] == "analyst"] == []        # ... the analyst
    assert failing(checks) == []


# --- the endpoint's answer to response_format, when the doctor was already allowed to probe -----

def test_an_endpoint_that_accepts_response_format_says_so_on_the_analyst_line(tmp_path):
    """ANALYST-400: one line on the analyst check, from the probe the CLI builds only under
    `--probe`. Bought by the same permission as `/models`, never a call of its own."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=answering([{"id": "lab/model"}]),
                        analyst_format_probe=answering(True), **provisioned(tmp_path))
    got = one(checks, "analyst")
    assert got.ok is True and got.blocking is False
    assert "accepts response_format" in got.detail


def test_a_400_to_response_format_is_a_pass_with_a_note_not_a_gap(tmp_path):
    """The Spark model's 400 (grammar library missing) costs the analyst its strict JSON and
    nothing else: the client falls back to plain JSON in text, so the doctor says so and carries
    on. Not a failure, not a blocking row, not a pre-run gap."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=answering([]),
                        analyst_format_probe=answering(False), **provisioned(tmp_path))
    got = one(checks, "analyst")
    assert (got.ok, got.blocking) == (True, False)
    assert "refuses response_format: the analyst will fall back to plain JSON" in got.detail
    assert blocking(checks) == [] and gap_lines(checks) == []


def test_without_the_format_probe_the_analyst_line_does_not_mention_response_format(tmp_path):
    """No `--probe` means no call and no word: the check is the `/models` one it was before."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=answering([{"id": "lab/model"}]),
                        **provisioned(tmp_path))
    assert "response_format" not in one(checks, "analyst").detail


def test_an_unsupported_models_route_is_not_followed_by_the_format_probe(tmp_path):
    """The format probe rides on an endpoint that answered `/models`; one that refused the route
    has answered already, and the check keeps that sentence alone. The probe records its calls,
    since the check swallows whatever a probe raises (r1 m2)."""
    calls = []
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=raiser(ValueError("the model endpoint answered HTTP 404")),
                        analyst_format_probe=lambda: calls.append("format") or True,
                        **provisioned(tmp_path))
    got = one(checks, "analyst")
    assert got.ok is True and "response_format" not in got.detail
    assert calls == []


FORMAT_URL = f"{ANALYST_URL}/chat/completions"


def _format_failure(tmp_path, exc):
    """The analyst row when `/models` answered and the format probe, the run's own POST, raised."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=answering([{"id": "lab/model"}]),
                        analyst_format_probe=raiser(exc), **provisioned(tmp_path))
    got = one(checks, "analyst")
    # the POST the run makes failed, so the run loses its notes: a gap, never an ok, never a stop
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail.startswith(ANALYST_ADVISORY) and got.fix
    assert blocking(checks) == [] and gap_lines(checks) == [got.detail]
    return got


@pytest.mark.parametrize("code", [401, 403, 404, 500])
def test_a_format_probe_answered_with_another_http_code_is_a_gap_naming_the_code(tmp_path, code):
    """ANALYST-400 r1 MF1: `/models` answered but the POST the run makes did not. The row says the
    code in the client's words and never the server's own reason phrase."""
    got = _format_failure(tmp_path, urllib.error.HTTPError(
        FORMAT_URL, code, "SERVER-CHOSEN-PHRASE", None, None))
    assert f"the model endpoint answered HTTP {code}" in got.detail
    assert "SERVER-CHOSEN-PHRASE" not in got.detail


def test_a_format_probe_refused_as_a_redirect_is_a_gap(tmp_path):
    """The http->https case: `/models` answered, the POST was redirected and refused, so the run's
    own call will be refused the same way."""
    got = _format_failure(tmp_path, Redirected(REDIRECT_REFUSED))
    assert "the model endpoint redirected; refused" in got.detail


def test_a_format_probe_that_timed_out_is_a_gap_naming_the_kind(tmp_path):
    got = _format_failure(tmp_path, urllib.error.URLError(TimeoutError("timed out")))
    assert "TimeoutError" in got.detail


def test_a_format_probe_that_raised_an_analyst_error_keeps_the_client_sentence(tmp_path):
    got = _format_failure(tmp_path, AnalystError("cannot read the analyst key file (No such file)"))
    assert "cannot read the analyst key file (No such file)" in got.detail


def test_a_format_probe_answer_that_is_not_a_verdict_is_a_gap(tmp_path):
    """Only True or False is a verdict; anything else the doctor cannot read fails closed."""
    lab = make_site(tmp_path / "sites", "analyst", analyst=analyst_block())
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        analyst_probe=answering([{"id": "lab/model"}]),
                        analyst_format_probe=answering("yes"), **provisioned(tmp_path))
    got = one(checks, "analyst")
    assert (got.ok, got.blocking) == (False, False)
    assert "gave no verdict" in got.detail and gap_lines(checks) == [got.detail]


def test_a_format_probe_that_raised_something_unknown_is_a_gap_naming_only_its_kind(tmp_path):
    """Fail closed on what the doctor cannot read: a gap, worded by the exception's kind alone, so
    no text it did not write reaches the doctor's output."""
    got = _format_failure(tmp_path, ValueError("raw text the doctor never wrote"))
    assert "ValueError" in got.detail and "raw text" not in got.detail


# --- the site's own folder: the descriptor, the approval, the scope, the exceptions -------------

def test_a_complete_site_reports_no_site_level_gap(site, tmp_path):
    """The fixture site: a descriptor detected now, one approval in its window over the scope as
    written, three scope files that parse and allow, and no exceptions file. Nothing to name, so
    nothing is said — and no site-level check is silently missing, which the ids below would not
    show if one of them had been skipped rather than passed."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        exceptions=[], **provisioned(tmp_path))
    assert failing(checks) == []
    ids = {c.id for c in checks}
    assert {"env", "scope", f"engagement:{EID}"} <= ids
    assert blocking(checks) == []


def test_the_site_checks_come_after_the_knowledge_and_the_probes(site, tmp_path):
    """The order a reader works the list in: what the host has, what it knows, what the probes
    answered, then what this site's own folder says — the descriptor before the approval it will be
    re-detected beside, the approval before the scope its hash binds (`scanengine/doctor.py`,
    `check_site`'s own ordering)."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        siem_agents=answering([]), exceptions=[], **provisioned(tmp_path))
    ids = [c.id for c in checks]
    assert ids.index("kb") < ids.index("siem") < ids.index("env")
    assert ids.index("env") < ids.index(f"engagement:{EID}") < ids.index("scope")


def test_a_site_with_no_descriptor_names_the_detect_step_and_stops_nothing(tmp_path):
    """No `env.json` is a fact about the site folder, the same way a missing vendor table is one
    about the host. The fix is `--detect` named for this site, and it stops nothing: the console
    cannot reach `--detect` today (`app/manager.py:246-248` builds the engine's argv with no doctor
    step) and a run detects one anyway, so a blocking `env` would lock a console-only operator out
    of every run."""
    lab = make_site(tmp_path / "sites", "noenv", with_env=False)
    assert environment.load(lab.dir) is None
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "env")
    assert (got.ok, got.blocking) == (False, False)
    assert got.detail == NO_ENV
    assert got.fix == f"scan doctor --site {lab.name} --detect"
    assert [c.id for c in blocking(checks)] == []


def test_a_descriptor_40_hours_old_names_its_age(tmp_path):
    """Past `ENV_MAX_AGE_HOURS` (`scanengine/doctor.py:53`): a descriptor that stale describes a
    host that may no longer be there, so it is named as an age, counted in hours between the two
    instants (`scanengine/environment.py:417-421`). The descriptor is handed in as the CLI will hand
    in the one it just read; a doctor that reads the site folder itself reads this one."""
    lab = make_site(tmp_path / "sites", "aged", with_env=False)
    plant_env(lab.dir, age_hours=40)
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        descriptor=environment.load(lab.dir), **provisioned(tmp_path))
    got = one(checks, "env")
    assert (got.ok, got.blocking) == (False, False)
    assert "environment descriptor is 40 h old" in got.detail
    assert got.fix == f"scan doctor --site {lab.name} --detect"
    assert gap_lines(checks) == [got.detail]
    assert blocking(checks) == []                   # a run is never refused for an old descriptor


def test_an_unconfirmed_kind_names_the_confirm_step_for_that_kind(tmp_path):
    """A probed fact nobody has vouched for (`Descriptor.unconfirmed()`,
    `scanengine/environment.py:100-103`) is a gap the operator closes with one word, so the fix
    names the kind it wants confirmed. One kind is unconfirmed here and the descriptor is fresh, so
    the confirm line is the only thing this check has to say."""
    lab = make_site(tmp_path / "sites", "unconfirmed", with_env=False)
    plant_env(lab.dir, unconfirmed=("os",))
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        descriptor=environment.load(lab.dir), **provisioned(tmp_path))
    got = one(checks, "env")
    assert (got.ok, got.blocking) == (False, False)
    assert "unconfirmed: os" in got.detail
    assert got.fix == f"scan doctor --site {lab.name} --confirm os"
    assert blocking(checks) == []                   # nothing here would stop a run from starting


def test_an_approval_edited_after_it_was_signed_is_a_failing_check_not_a_traceback(tmp_path):
    """`load_engagement` **raises** for a file whose checksum no longer matches
    (`scanengine/engagement.py:186-193`), and the scan form turns that into a row saying invalid
    with the reason (`app/web_scans.py:107-112`); the doctor owes the reader the same. The loader's
    sentence, unchanged, and blocking — an approval nobody can trust is the very problem `cmd_run`
    refuses on (`scanengine/cli.py:148-165`)."""
    lab = make_site(tmp_path / "sites", "edited")
    break_checksum(lab.engagements_dir() / f"{EID}.yml")
    with pytest.raises(EngagementError):            # the refusal the check has to swallow
        engagement.load_engagement(lab, EID)
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = failing(checks)
    assert len(got) == 1                            # an unreadable approval is one gap, not two
    assert got[0].id == f"engagement:{EID}"
    assert "was edited after approval" in got[0].detail
    assert got[0].blocking is True
    assert [c.id for c in blocking(checks)] == [f"engagement:{EID}"]


def test_an_approval_of_names_and_no_range_is_read_not_crashed_on(tmp_path):
    """An approval may name hostnames and no range at all (`scanengine/engagement.py`: hosts-only).
    It has no first range to stand in for a run, so it is judged without the range test, the way
    the scan form judges it (`app/web_scans.py`), and its line names what it approves."""
    lab = make_site(tmp_path / "sites", "names", with_engagement=False)
    (lab.dir / "scope.hosts").write_text("*.example.com\n", encoding="utf-8")
    lab = load_site("names", root=tmp_path / "sites")
    engagement.new_engagement(lab, EID, APPROVER[0], APPROVER[1], APPROVER[2], [],
                              list(ENG_PROFILES), WINDOW[0], WINDOW[1], APPROVED_ON,
                              hosts=("app.example.com",))
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    [got] = [c for c in checks if c.id == f"engagement:{EID}"]
    assert got.ok is True, got.detail
    assert "app.example.com" in got.detail


def test_an_approval_the_scope_moved_under_is_refused_in_the_pages_own_words(tmp_path):
    """An in-window approval, and one of the three scope files rewritten after it was signed. The
    words are `engagement.check`'s (`scanengine/engagement.py:316-318`) — the same pair of calls the
    scope page makes, and no other check has anything to add: the scope files still parse and still
    allow an address, and the descriptor is this site's own, planted fresh."""
    lab = make_site(tmp_path / "sites", "moved")
    (lab.dir / "scope.allow").write_text("198.51.100.0/24\n", encoding="utf-8")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = failing(checks)
    assert len(got) == 1
    assert got[0].id == f"engagement:{EID}"
    assert "write a new engagement" in got[0].detail
    assert one(checks, "scope").ok is True
    assert blocking(checks) == got


def test_a_scope_file_that_has_gone_is_named_twice_and_by_name(tmp_path):
    """The doctor passes `check` no `current_sha256` (`scanengine/engagement.py:287-295`) and lets it
    read the files, so a scope file that has gone is named rather than only missed: `scope_sha256`
    refuses it (`scanengine/site.py:416-426`), the checker turns that into a stale-scope line
    (`scanengine/engagement.py:310-315`), and the scope check fails on the missing file in its own
    right."""
    lab = make_site(tmp_path / "sites", "gonescope")
    (lab.dir / "scope.fragile").unlink()
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    scope = one(checks, "scope")
    assert (scope.ok, scope.blocking) == (False, True)
    eng = one(checks, f"engagement:{EID}")
    assert eng.ok is False and eng.blocking is True
    assert "scope.fragile" in eng.detail            # the loader named the file, twice over
    assert "write a new engagement" in eng.detail


def test_an_approval_outside_its_window_gives_the_windows_own_detail(tmp_path):
    """The window, said as `check` says it (`scanengine/engagement.py:299-301`): the two ends of
    it, and the instant it was read at, so a reader can tell an expired approval from one whose
    scope moved."""
    lab = make_site(tmp_path / "sites", "expired", with_engagement=False)
    plant_engagement(lab, window=EXPIRED)
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, f"engagement:{EID}")
    assert (got.ok, got.blocking) == (False, True)
    assert "engagement window is" in got.detail
    assert EXPIRED[0].isoformat() in got.detail and EXPIRED[1].isoformat() in got.detail


def test_a_site_with_no_approval_at_all_says_the_run_will_refuse(tmp_path):
    """No `engagements/` folder is not an empty table: `cmd_run` refuses a site with no approval
    (`scanengine/cli.py:148-165`), so this is the one gap every operator meets on a new site, and
    the fix is the command that writes one — after the scope, which the approval hashes."""
    lab = make_site(tmp_path / "sites", "unapproved", with_engagement=False)
    assert not lab.engagements_dir().exists()
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = named(checks, "engagement")
    assert len(got) == 1 and got[0].ok is False
    assert got[0].detail == NO_ENGAGEMENT
    assert got[0].fix == (f"scan quickstart --site {lab.name} (free/internal), or "
                          f"scan engagement new --site {lab.name} … (after editing scope.*)")
    assert got[0].blocking is True
    assert [c.detail for c in blocking(checks)] == [NO_ENGAGEMENT]


def test_a_scope_of_one_address_passes_and_one_of_only_comments_blocks(tmp_path):
    """An allow list of one range is a scope; an allow file holding one comment is not, and a run
    over it would scan nothing. The parse case is the loader's, the empty case the doctor's own
    (`scanengine/scope.py:33-44`), and both stop the run."""
    one_address = make_site(tmp_path / "sites", "oned")
    checks = check_site(one_address, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    assert one(checks, "scope").ok is True
    assert blocking(checks) == []

    comments = make_site(tmp_path / "sites", "empty")
    (comments.dir / "scope.allow").write_text("# nothing decided yet\n", encoding="utf-8")
    checks = check_site(comments, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (False, True)
    assert got in blocking(checks)
    # moving a scope file moves the approval's hash with it, so that gap is named too
    assert f"engagement:{EID}" in {c.id for c in failing(checks)}


def test_a_scope_file_that_will_not_parse_carries_the_loaders_message(tmp_path):
    """`load_cidrs` refuses a bad line with the file, the line number and `ipaddress`'s own reason
    (`scanengine/scope.py:37-43`) — the words the operator sees from `scan engagement new` too, so
    the doctor repeats them rather than writing a second version of a parse error."""
    lab = make_site(tmp_path / "sites", "unparsed")
    (lab.dir / "scope.deny").write_text("nothing-that-parses\n", encoding="utf-8")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (False, True)
    assert "scope.deny:1:" in got.detail            # the loader's line, path and number and all
    assert got.id in [c.id for c in blocking(checks)]


# --- a deny list with nothing in it (ONE-LIST #13) ----------------------------------------------


def test_a_deny_list_of_only_comments_warns_and_stops_nothing(tmp_path):
    """A `scope.deny` someone emptied is not a file that will not parse and not a site with no
    scope: `scope.allow` still answers for every address it holds, so the run starts and scans
    everything the site allows — including the printer, the camera and the host this run would have
    been blamed for waking. `[WARN]`, one fix naming both ways out, recorded as the run's own
    annotation, and no refusal."""
    lab = make_site(tmp_path / "sites", "nody", deny="# nothing is excluded\n   \n")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (False, False)      # a warning, never a refusal
    assert got.detail == NO_DENY
    assert got.fix == (f"write the addresses never scanned into {lab.dir / 'scope.deny'}, "
                       f"or declare it with no_deny_list in {lab.dir / 'site.yml'}")
    assert blocking(checks) == []                        # a run is never refused for an empty deny
    assert gap_lines(checks) == [NO_DENY]               # ... and the run that starts says so
    lines = render(checks, lab).splitlines()
    assert [ln for ln in lines if ln.startswith("[WARN] scope ")] == [f"[WARN] scope {NO_DENY}"]


def test_a_declared_no_deny_list_is_ok_and_says_the_reason(tmp_path):
    """The same site, with `no_deny_list: "<reason>"` in its own site.yml: the operator has said
    this site excludes nothing on purpose, so the check is an ok and the reason is the sentence —
    in the counts line the ok already gives, where a reader sees how big the scope is."""
    lab = make_site(tmp_path / "sites", "declared", deny="",
                    no_deny_list="a flat lab network, nothing to exclude")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (True, False)
    assert "no deny list (declared: a flat lab network, nothing to exclude)" in got.detail
    assert "1 allow" in got.detail and "0 fragile" in got.detail
    assert failing(checks) == [] and gap_lines(checks) == []


def test_a_deny_list_with_entries_is_ok_and_counts_them(site, tmp_path):
    """The other two states are the ones every other test in this file reads as its baseline: one
    address excluded is an ok that counts it, and the empty-deny sentence appears nowhere."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        exceptions=[], **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (True, False)
    assert "1 allow, 1 deny, 0 fragile" in got.detail
    assert NO_DENY not in render(checks, site)


def test_an_allow_list_of_nothing_is_still_the_refusal_a_deny_list_of_nothing_is_not(tmp_path):
    """A site with nothing to scan and nothing excluded has one problem, not two: `scope.allow` of
    only comments means a run scans nothing at all, which stops it, and that is what is said. The
    deny warning is what a site with a real scope and no exclusions earns."""
    lab = make_site(tmp_path / "sites", "both", deny="")
    (lab.dir / "scope.allow").write_text("# nothing decided yet\n", encoding="utf-8")
    checks = check_site(lab, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        **provisioned(tmp_path))
    got = one(checks, "scope")
    assert (got.ok, got.blocking) == (False, True)
    assert got.detail == NO_ALLOW                         # the blocking sentence, not the warning
    assert NO_DENY not in "\n".join(f"{c.detail} {c.fix}" for c in checks)


def test_one_malformed_exception_is_one_non_blocking_check_and_nothing_else(site, tmp_path):
    """Task 11's loader hands over its problems as lines and keeps every item it could read; the
    doctor's part is to say each one, once, and to stop nothing — a file with a broken item still
    excepts what it can (`scanengine/exceptions.py`, plan Task 11: problems, never a raise).

    The lines are the loader's own, read out of a planted file through `problem_lines` rather than
    written out here: a paraphrase pinned to this file only proves the doctor repeats what it is
    handed, and the review's finding was a test doing exactly that."""
    (site.dir / "exceptions.yml").write_text(
        "exceptions:\n"
        "  - rule: smbv1-enabled\n"
        "    device: 192.0.2.10\n"
        "    decision: accepted-risk\n"
        "    approver: Ada Ray\n"
        "    expires: 2026-12-31\n", encoding="utf-8")            # no `reason`, the commonest typo
    lines = site_exceptions.problem_lines(site.dir)
    assert lines == ["exceptions.yml: exceptions[0] (smbv1-enabled): missing reason"]
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        exceptions=lines, **provisioned(tmp_path))
    got = named(checks, "exceptions")
    assert len(got) == 1
    assert (got[0].ok, got[0].blocking) == (False, False)
    assert lines[0] in got[0].detail
    assert blocking(checks) == []
    assert gap_lines(checks) == [got[0].detail]
    # and nothing else about this site moved: the same call with nothing injected
    quiet = check_site(site, now=NOW, selected=STANDARD,
                       tools_infos=inventory(), **provisioned(tmp_path))
    assert [c for c in checks if c.id.split(":")[0] != "exceptions"] == quiet


def test_two_malformed_exceptions_are_two_checks(site, tmp_path):
    """One line per problem, whatever the count: two broken items are two gaps a reader can work
    through, each carrying its own line, and neither stops a run. Read out of the file this time, so
    the two lines are the loader's (`missing decision`-free: a wrong decision, a date that is not a
    date) and not this file's invention."""
    (site.dir / "exceptions.yml").write_text(
        "exceptions:\n"
        "  - rule: smbv1-enabled\n"
        "    device: 192.0.2.10\n"
        "    decision: maybe\n"
        "    reason: legacy client\n"
        "    approver: Ada Ray\n"
        "    expires: 2026-12-31\n"
        "  - rule: rdp-exposed\n"
        "    device: 192.0.2.11\n"
        "    decision: false-positive\n"
        "    reason: a scanner artefact\n"
        "    approver: Ada Ray\n"
        "    expires: 31 December 2026\n", encoding="utf-8")
    lines = site_exceptions.problem_lines(site.dir)
    assert lines == ["exceptions.yml: exceptions[0] (smbv1-enabled): decision must be one of "
                     "accepted-risk, false-positive",
                     "exceptions.yml: exceptions[1] (rdp-exposed): "
                     + site_exceptions.EXPIRES_WANTED]
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        exceptions=lines, **provisioned(tmp_path))
    got = named(checks, "exceptions")
    assert len(got) == 2
    assert len({c.id for c in got}) == 2                        # one id each, so each is findable
    assert all((c.ok, c.blocking) == (False, False) for c in got)
    assert [line for line in lines if any(line in c.detail for c in got)] == lines


def test_a_site_with_no_exceptions_file_is_not_a_gap(site, tmp_path):
    """An absent file is the loader's own `([], [])` (`scanengine/exceptions.py`, plan Task 11):
    every site starts without one, so this is not a gap and stops nothing — an ok or silence,
    whichever the check gives, never a line a reader has to explain."""
    checks = check_site(site, now=NOW, selected=STANDARD, tools_infos=inventory(),
                        exceptions=[], **provisioned(tmp_path))
    assert [c for c in named(checks, "exceptions") if not c.ok] == []
    assert failing(checks) == []
    assert gap_lines(checks) == []



def test_a_missing_vendor_table_blocks_only_a_run_that_lists_ports(tmp_path):
    """DQ3: the fragile hand-off runs only after `ports`, so a discover-only run loses nothing to a
    missing table and is not stopped by it (it still says so); a selection nobody knows blocks."""
    from scanengine.doctor import _oui_check
    missing = tmp_path / "no-oui" / "oui.csv"
    assert _oui_check(missing, NOW, DISCOVER).blocking is False
    assert _oui_check(missing, NOW, DISCOVER).ok is False
    assert _oui_check(missing, NOW, STANDARD).blocking is True
    assert _oui_check(missing, NOW, None).blocking is True
