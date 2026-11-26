"""M7b Task 14 (D9): the dashboard says out loud when a site's raw is past its keep.

`scan purge` is a command a person runs — never a scan side effect (spec §6a) — so retention depends
on somebody remembering. The dashboard already reads every site's files, so it is the place to say
that raw tool output is overdue, with one line naming the count, the site's own day number, the bytes
and the command. `scanengine.purge.retention_gap` is that line's whole computation, built on the same
enumeration, classification, age and protection functions as `build_plan`, so the page and the CLI's
dry-run `totals:` cannot disagree (the last test here is exactly that comparison over one planted tree).
The notice says no addresses, no client display name and no run ids: it is a nudge to run a command,
not a second listing of the site.

The plant is the synthetic `lab` under `tmp_path` (`retention: {raw_days: 90, derived_days: null,
record_days: null, keep_last: 1, trash: false}` — a site whose raw alone can ever be overdue, so the
notice's numbers and the dry run's totals are the same set by construction), aged run ids against a
frozen console clock, RFC 5737 ranges, one `inventory.json` per run so the dashboard's own board has
something to read. No scanner runs, no network. The unreadable half of the promise is covered by a
second site whose `scope.allow` is not a CIDR: a site that will not load has no policy to be overdue
under, and that is a missing notice and a row, never a 500.
"""
import hashlib
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from helpers import plant_run
from scanengine import cli, purge
from scanengine.site import SiteError, load_site
from test_site import make_site, site_config

SITE = "lab"
BROKEN = "broken"                      # a site whose scope file will not parse
LOCAL = datetime.now().astimezone().tzinfo
CLOCK = datetime(2026, 11, 15, 12, 0, tzinfo=LOCAL)     # the console's frozen clock
RETENTION = {"raw_days": 90, "derived_days": None, "record_days": None, "keep_last": 1,
             "trash": False}
BIG = "x" * (1024 * 1024)              # 1 MiB of a stage's own raw output
SMALL = "host 192.0.2.10 is up\n" * 20                  # 440 bytes more of it
RAW_FILES = {"ports.xml": BIG, "discover.log": SMALL}
RAW_BYTES = sum(len(b) for b in RAW_FILES.values())      # per run, and it is the same every run
PLANTED = {**RAW_FILES, "inventory.json": "[]\n", "notes.txt": "a note no class covers\n"}
AGED = [CLOCK - timedelta(days=d) for d in (400, 300, 200)]
RECENT = CLOCK - timedelta(days=1)                       # the newest complete run: keep_last's own
DASH = "/classic"                                        # the page under test (P2b: / opens /ui)


def stamps(when):
    """`started` and `finished` at one instant, so a planted run's age is exactly that instant's."""
    return when.isoformat(), when.isoformat()


def ago(days):
    """A run id `days` before the real clock, for the test that lets the CLI read its own now()."""
    return (datetime.now().astimezone() - timedelta(days=days)).strftime("%Y%m%d_%H%M%S")


def run_id(when):
    return when.strftime("%Y%m%d_%H%M%S")


def mib(n):
    """The byte count as the notice words it: one decimal, MiB."""
    return f"{n / (1024 * 1024):.1f} MiB"


def build(tmp_path, monkeypatch, *, sites=(SITE,), aged=AGED, recent=RECENT, clock=CLOCK):
    """Two roots under tmp_path, one per test: `sites` sites, each with `aged` overdue runs and one
    run the site's own `keep_last` holds. The console is given a frozen clock, so a planted age is the
    age the page measures."""
    sites_root, runs_root = tmp_path / "sites", tmp_path / "runs"
    for name in sites:
        make_site(sites_root, name, config=site_config(name, retention=dict(RETENTION)))
        (runs_root / name).mkdir(parents=True)
        for when in (*aged, recent):
            began, ended = stamps(when)
            plant_run(runs_root / name, run_id(when), profile="quick", files=dict(PLANTED),
                      started=began, finished=ended)
    if BROKEN in sites:                    # the site.yml loads; the scope file under it does not
        (sites_root / BROKEN / "scope.allow").write_text("not-a-cidr\n", encoding="utf-8")
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.delenv("SCAN_RUNS_DIR", raising=False)
    app = create(runs_root, sites_root, clock)
    return TestClient(app, base_url="http://127.0.0.1:8765"), sites_root, runs_root


def create(runs_root, sites_root, clock):
    from app.main import create_app                      # the module under test, imported here so
    return create_app(runs_root, sites_root,              # the patched clock is the one it uses
                      launcher=lambda *a, **k: None, clock=lambda: clock)


def gap(sites_root, runs_root, name=SITE, now=CLOCK):
    """The notice's own computation, called directly, under this site's own loaded policy."""
    loaded = load_site(name, root=sites_root)
    return purge.retention_gap(loaded, runs_root / name, policy=loaded.retention, now=now)


def notice_on(page, name=SITE):
    """The site's retention notice as the page holds it, or None when it rendered none. Whitespace is
    folded because the line is one sentence the template is allowed to wrap."""
    found = re.search(rf'<p class="notice notice-warn" id="retention-{name}">([\s\S]*?)</p>', page)
    return None if found is None else re.sub(r"\s+", " ", found.group(1)).strip()


def expected(runs, days=90, size=None):
    """The plan's sentence, with this site's numbers in it."""
    return (f"raw tool output from {runs} run(s) is past its {days}-day keep "
            f"({mib(size if size is not None else 0)}); nothing deletes itself "
            f"— run scan purge --site {SITE}")


def totals(out):
    """The dry run's own totals line as (files, bytes)."""
    line = [l for l in out.splitlines() if l.startswith("totals:")][0]
    got = re.match(r"totals: (\d+) files, (\d+) bytes", line)
    return int(got.group(1)), int(got.group(2))


# --- the notice, and the numbers in it --------------------------------------------------------------

def test_three_aged_runs_render_one_notice_naming_their_count_and_the_sites_day_number(tmp_path,
                                                                                      monkeypatch):
    client, sites_root, runs_root = build(tmp_path, monkeypatch)
    page = client.get(DASH).text
    size = len(AGED) * RAW_BYTES
    assert notice_on(page) == expected(len(AGED), 90, size)
    assert gap(sites_root, runs_root) == {"runs": len(AGED), "files": len(AGED) * len(RAW_FILES),
                                         "bytes": size, "raw_days": 90}
    line = notice_on(page)
    for absent in ("Lab Org", "192.0.2", run_id(AGED[0]), run_id(RECENT)):   # no display name, no
        assert absent not in line, absent                                    # addresses, no run ids
    assert "scan purge --site lab" in line


def test_a_site_whose_only_aged_run_is_the_one_keep_last_holds_renders_no_notice(tmp_path,
                                                                               monkeypatch):
    """Rule 3 is shared, not re-implemented: the newest complete run of the profile is protected whole
    by `keep_last 1`, so a site whose only run is one 400 days old has nothing to say — its raw is
    overdue by the day number and kept by the rule, and the page has to know which of the two it is."""
    client, sites_root, runs_root = build(tmp_path, monkeypatch, aged=[], recent=AGED[0])
    page = client.get(DASH).text
    assert notice_on(page) is None
    assert f'id="retention-{SITE}"' not in page
    assert gap(sites_root, runs_root) is None
    assert client.get(DASH).status_code == 200                  # and the page is still a page


@pytest.mark.parametrize("block", [
    {"raw_days": None, "derived_days": 365, "record_days": None},        # raw never purged
    {"raw_days": None, "derived_days": None, "record_days": None},       # a site that never purges
], ids=["raw-null", "all-null"])
def test_a_class_this_site_never_purges_is_never_overdue(tmp_path, monkeypatch, block):
    """`retention: {raw_days: null}` — the policy our own sites carry — says this class has no age to
    be past, so there is no gap to report and no walk to take for one."""
    client, sites_root, runs_root = build(tmp_path, monkeypatch)
    cfg = site_config(SITE, retention={**RETENTION, **block})
    (sites_root / SITE / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    page = client.get(DASH).text
    assert notice_on(page) is None and f'id="retention-{SITE}"' not in page
    assert gap(sites_root, runs_root) is None


def test_a_site_that_will_not_load_shows_no_notice_and_no_500_next_to_one_that_does(tmp_path,
                                                                                   monkeypatch):
    """Two rows on one page: the site whose scope file will not parse keeps its own error panel and
    renders no notice, and the site beside it keeps its notice. A retention walk is a per-site fact, so
    one bad site cannot take the page down or hush the other — and the walk cannot even start for that
    site, because its policy lives in the load that just failed: `retention_gap` is never reached, and
    what `app/main.py` catches is the load."""
    client, sites_root, runs_root = build(tmp_path, monkeypatch, sites=(SITE, BROKEN))
    resp = client.get(DASH)
    assert resp.status_code == 200, resp.status_code
    page = resp.text
    assert "will not load" in page                                   # the row's own reason
    assert f'id="retention-{BROKEN}"' not in page                     # and no notice for it
    assert notice_on(page, BROKEN) is None
    assert notice_on(page, SITE) == expected(len(AGED), 90, len(AGED) * RAW_BYTES)
    with pytest.raises(SiteError):                        # no policy to be overdue under, at all
        gap(sites_root, runs_root, BROKEN)


def test_the_gap_stats_a_site_and_never_opens_a_file_or_hashes_one(tmp_path, monkeypatch):
    """Two hundred raw files, every one of them unreadable, with `Path.read_bytes` and `hashlib.sha256`
    patched to fail the test that calls them: the notice is one `stat` per file and the arithmetic on
    the sizes, which is what makes it cheap enough for a page load (open issue 5)."""
    client, sites_root, runs_root = build(tmp_path, monkeypatch, aged=AGED[:2])
    site_dir = runs_root / SITE
    big = {f"r{n:03d}.log": "x" * 4096 for n in range(100)}
    for run in (run_id(AGED[0]), run_id(AGED[1])):                    # two aged runs, 100 files each
        for name, body in big.items():
            f = site_dir / run / name
            f.write_text(body, encoding="utf-8")
            f.chmod(0o000)                                            # open() of any of these is a bug
    def boom(*a, **k):
        raise AssertionError("a retention walk opened a file it only had to stat")
    monkeypatch.setattr(Path, "read_bytes", boom)
    monkeypatch.setattr(hashlib, "sha256", boom)
    got = gap(sites_root, runs_root)                                  # 102 raw per run, 2 runs overdue
    assert got == {"runs": 2, "files": 2 * (len(big) + len(RAW_FILES)),
                   "bytes": 2 * (sum(len(b) for b in big.values()) + RAW_BYTES), "raw_days": 90}
    monkeypatch.undo()                                               # now let the page render it
    page = client.get(DASH).text                                  # the 0o000 files are still there
    assert notice_on(page) == expected(2, 90, got["bytes"])             # unreadable raw still reported


# --- the page and the command cannot disagree --------------------------------------------------------

def test_the_notices_numbers_are_the_very_ones_the_command_prints(tmp_path, monkeypatch, capsys):
    """The same tree, the same policy, two readers: `scan purge --site lab`'s `totals:` line and the
    dashboard's notice come from `retention_gap`, so they are compared here and cannot drift."""
    sites_root, runs_root = tmp_path / "sites", tmp_path / "runs"
    make_site(sites_root, SITE, config=site_config(SITE, retention=dict(RETENTION)))
    (runs_root / SITE).mkdir(parents=True)
    aged = [ago(d) for d in (400, 300, 200)]
    for rid in (*aged, ago(1)):                                       # ids off the real clock: the
        began, ended = stamps(purge.run_id_time(rid))                 # CLI reads its own now(), and
        plant_run(runs_root / SITE, rid, profile="quick", files=dict(PLANTED),   # the page reads its
                   started=began, finished=ended)                                # own stamp
    monkeypatch.setenv("SCAN_SITES_DIR", str(sites_root))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(runs_root))
    client = TestClient(create(runs_root, sites_root, datetime.now().astimezone()),
                        base_url="http://127.0.0.1:8765")
    page = client.get(DASH).text
    assert cli.main(["purge", "--site", SITE]) == 0                   # a dry run, nothing deleted
    files, size = totals(capsys.readouterr().out)
    loaded = load_site(SITE, root=sites_root)
    assert (files, size) == (3 * len(RAW_FILES), 3 * RAW_BYTES)       # three aged runs of raw only
    got = purge.retention_gap(loaded, runs_root / SITE, policy=loaded.retention,
                              now=datetime.now().astimezone())
    assert (got["files"], got["bytes"], got["runs"]) == (files, size, 3)
    assert notice_on(page) == expected(3, 90, size)
    assert mib(size) in notice_on(page)                                # the same bytes, both ways
