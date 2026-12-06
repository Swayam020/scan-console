"""M7b Task 13: every page and listing survives a purge — the proof, not a product change.

A purge deletes files, and every console route is a reader of those files, so each is asked the same
question over a real `purge.build_plan` + `purge_delete.apply` of a planted site: what do you answer now
that a file you used to read is gone? The routes are the ones the console serves since NEXT 458a removed
the old pages (3 Dec): /ui and its two JSON reads (/api/sites, the run's feed), the report, the run's raw
files, the analyst page. A run whose `run.json` is gone is no longer a run at all (/api/sites lists only a
run-id folder that holds a run.json, `app/web_ui.py` sites) and its feed 404s. A corrupt `run.json` is NOT a
disappearance and is listed as `unreadable`, so a purge that leaves a half-written record's folder behind
shows a row and not a gap. A run whose derived files are gone is a run with nothing in it, not a broken run
(`app/rundata.py`). Every route reads the tree it is handed and answers 200 or an honest 404 — never a 500.

Not a regression, and said here because it is the one thing a raw purge does cost: with a run 91 days
old the next run's web carry loses both of its inputs (`prev/nuclei.jsonl`,
`scanengine/webcarry.py:265-266`, falling back to `prev/httpx.json`, `:281-285`), so every service is
re-scanned. `webcarry.MAX_AGE` is 7 days (`:38`), so the chain was never going to be reused; the
reason surfaces as the stage's `carry_note` count (`scanengine/stages/web.py:223`), not as an error.

The plant is the synthetic `lab` under `tmp_path`: four runs of one profile, at four different answers
to a purge — `OLD` (210 d, past every age this site has), `HELD` (5 d, the newest complete run of its
profile, so `keep_last 1` holds it whole, which is also why the dashboard's own board never loses its
files to a purge), `STOP` (100 d, `stopped`, which ages out exactly like a finished run per D1) and
`CORRUPT` (200 d, whose `run.json` will not parse, so the keep rules hold it and every listing says
"unreadable"). No engagement is recorded on any of them: an approval this site cannot read would hold
every run (`scanengine/purge.py::_legal_hold`) and there would be no purge to look at. Sites and runs
both live under `tmp_path`, ages come off the run ids against a pinned `now`, RFC 5737 addresses only,
no network, no tools, nothing deleted outside `tmp_path`.
"""
import json
import re
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from app import rundata, web_analyst
from app.main import create_app
from app.web_runs import RUN_FILES
from helpers import plant_run
from scanengine import purge, purge_delete
from scanengine.auditlog import AUDIT, rotated_name
from scanengine.site import load_site
from scanengine.sitelock import LOCK_FILE, acquire
from test_site import make_site, site_config

SITE = "lab"
OPERATOR = "soc-analyst"
LOCAL = datetime.now().astimezone().tzinfo           # run_id_time reads an id as local wall time
NOW = datetime(2026, 11, 15, 12, 0, tzinfo=LOCAL)    # every planted age is measured against this
RETENTION = {"raw_days": 90, "derived_days": 30, "record_days": 30, "keep_last": 1, "trash": False}
OLD = (NOW - timedelta(days=210)).strftime("%Y%m%d_%H%M%S")      # past every age this site has
HELD = (NOW - timedelta(days=5)).strftime("%Y%m%d_%H%M%S")       # the newest complete run
STOP = (NOW - timedelta(days=100)).strftime("%Y%m%d_%H%M%S")     # stopped: ages out like a done run
CORRUPT = (NOW - timedelta(days=200)).strftime("%Y%m%d_%H%M%S")  # run.json that will not parse
RUNS = (OLD, HELD, STOP, CORRUPT)
DAY = NOW.strftime(purge_delete.TRASH_DATE)          # the day a purge of this plant names its trash

# One device and one finding, so the hosts and findings pages have a row to show before a purge takes
# the files they are read from. `diff.json` records no `previous` on purpose: a baseline reference is
# a keep rule (`purge.py::_references`), and this plant is here to be purged.
DEVICE = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "macs": [], "names": {"netbios": "gw"},
          "ports": [{"port": 445, "proto": "tcp", "product": "Samba"}], "role": "server",
          "vendor": "", "fragile": False, "wazuh": None, "wazuh_checked": True}
FINDING = {"rule": "smb-unsigned", "severity": "high", "title": "SMB signing is off",
           "action": "Turn it on", "evidence": [], "agents": [],
           "devices": [{"id": "192.0.2.10", "name": "gw"}]}
RAW_FILES = {"ports.xml": "<nmaprun/>\n", "tls/192.0.2.5_443.log": "tls 192.0.2.5:443\n",
             "discover.log": "host 192.0.2.10 is up\n", "httpx.json": '{"url":"http://x/"}\n'}
DERIVED_FILES = {"inventory.json": json.dumps([DEVICE]) + "\n",
                 "findings.json": json.dumps({"findings": [FINDING], "rule_errors": []}) + "\n",
                 "diff.json": json.dumps({"new": [], "gone": [], "changed": []}) + "\n",
                 "wazuh.json": json.dumps({"alerts_from_scan": 3}) + "\n",
                 "login.json": json.dumps({"table_sha256": "0" * 64, "entries": []}) + "\n",   # NEXT 409: derived, listed
                 "vulns.json": json.dumps({"matches": []}) + "\n",
                 "rule-stats.json": json.dumps({"version": 1, "rules": {}}) + "\n",   # M7 E9: derived, listed
                 "analyst.json": json.dumps({"summary": [], "chains": [], "priorities": [],
                                             "gaps": [], "rule_proposals": []}) + "\n",
                 "analyst.md": "## Notes\n", "analyst.status": "done\n"}
RECORD_FILES = {"report.html": "<html><body>the report</body></html>\n",
                "report.pdf": b"%PDF-1.4 fake\n"}
STRAY_FILES = {"notes.txt": "an operator note no class covers\n"}   # unclassified, so always kept
PLANTED = {**RAW_FILES, **DERIVED_FILES, **RECORD_FILES, **STRAY_FILES}
EVERY = set(PLANTED) | {"run.json"}             # a whole planted run folder, record included
ENGINE_LOG = f".{OLD}.engine.log"                    # site-level raw, aged by its own id
# A raw purge of this plant takes the two unprotected runs' own output and the engine log of the aged
# one. HELD is held whole by `keep_last`, CORRUPT by rule 5, and a held run's engine log goes with it.
RAW_PLANNED = {f"{run}/{name}" for run in (OLD, STOP) for name in RAW_FILES} | {ENGINE_LOG}
DERIVED_PLANNED = {f"{run}/{name}" for run in (OLD, STOP) for name in DERIVED_FILES}
RECORD_PLANNED = {f"{run}/{name}" for run in (OLD, STOP)
                  for name in set(RECORD_FILES) | {"run.json"}}
SEED = {"ts": "2026-11-14T00:00:00+00:00", "result": "ALLOWED", "tool": "nmap",
        "targets": ["192.0.2.10"], "args": ["nmap", "192.0.2.10"]}      # the guard record's shape


def stamps(run_id):
    """`started` and `finished` as the id's own instant, so a planted run's age is exactly its id's."""
    iso = purge.run_id_time(run_id).isoformat()
    return iso, iso


def build(tmp_path, monkeypatch):
    """The console over tmp roots, with the loaded site and its run-data folder, so a test purges the
    very tree the pages are reading. No `SCAN_*` env is needed: the app is handed its roots, and the
    purge here is the module call, not the command."""
    sites_root, runs_root = tmp_path / "sites", tmp_path / "runs"
    make_site(sites_root, SITE, config=site_config(
        SITE, retention=dict(RETENTION),
        analyst={"url": "http://198.51.100.20:8888/v1", "model": "test/model"}))
    (runs_root / SITE).mkdir(parents=True)
    monkeypatch.delenv("SCAN_SITES_DIR", raising=False)
    monkeypatch.delenv("SCAN_RUNS_DIR", raising=False)
    app = create_app(runs_root, sites_root)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return app, client, load_site(SITE, root=sites_root), runs_root / SITE


def plant(site_dir):
    """The four runs as they stand one purge before the purge, each with a file of every class, plus
    the aged run's engine log and one guard line in the audit log."""
    for run_id, state in ((OLD, "done"), (HELD, "done"), (STOP, "stopped")):
        began, ended = stamps(run_id)
        plant_run(site_dir, run_id, profile="quick", state=state, files=dict(PLANTED),
                  started=began, finished=ended)
    plant_run(site_dir, CORRUPT, profile="quick", files=dict(PLANTED))
    (site_dir / CORRUPT / "run.json").write_text('{"id": "2026', encoding="utf-8")    # half written
    (site_dir / ENGINE_LOG).write_text("engine: starting discover\n", encoding="utf-8")
    (site_dir / AUDIT).write_text(json.dumps(SEED) + "\n", encoding="utf-8")
    return site_dir


def do_purge(site, site_dir, *, cls=None, policy=None, trash=False):
    """One real purge: the plan this site's policy and this instant build, applied as Task 11 calls it.
    Both sides come back, so a test can read the plan and what the delete says it did."""
    at = policy or site.retention
    plan = purge.build_plan(site, site_dir, policy=at, now=NOW,
                            filters={"older_than_days": None, "class": cls, "run": None})
    return plan, purge_delete.apply(site_dir, plan, policy=at, now=NOW, operator=OPERATOR,
                                    trash=trash)


def tree(site_dir):
    """Every file under the site's run-data folder, the purge's own three artefacts excepted: the log
    it appends to, the lock it may be holding, the plan file a dry run leaves."""
    skip = {AUDIT, LOCK_FILE, purge.PLAN_FILE}
    return {p.relative_to(site_dir).as_posix() for p in sorted(site_dir.rglob("*"))
            if p.is_file() and p.name not in skip}


def feed(client, run_id):
    return client.get(f"/api/runs/{SITE}/{run_id}/feed")


def shown(client, run_id):
    """The feed as text, its stage log tails left out (raw output the device and finding lists are not read from)."""
    body = feed(client, run_id).json()
    return json.dumps({k: v for k, v in body.items() if k != "logs"})


def run_files_on(client, run_id):
    """The artefact list /ui Reports offers (its download links), as the feed's `files` hands it over."""
    return feed(client, run_id).json()["files"]


def listed_runs(client):
    """/api/sites' rows for this site, as (run id, state)."""
    (site,) = [s for s in client.get("/api/sites").json()["sites"] if s["site"] == SITE]
    return [(r["id"], r["state"]) for r in site["runs"]]


def pages(run_id):
    """Every read-only path a purge can touch that names one run, plus the console and its site list."""
    base = f"/runs/{SITE}/{run_id}"
    return ["/ui", "/api/sites", f"/api/runs/{SITE}/{run_id}/feed", f"{base}/report", f"{base}/report.pdf"]


# --- raw: the run's own output and the engine log go; what the pages read stays ---------------------

def test_a_raw_purge_takes_the_aged_runs_own_output_and_nothing_the_pages_read(tmp_path, monkeypatch):
    _app, _client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    before = tree(site_dir)
    plan, got = do_purge(site, site_dir, cls="raw")
    assert {e.site_rel for e in plan.entries} == RAW_PLANNED     # the two unprotected runs, and the
    assert {e.cls for e in plan.entries} == {"raw"}              # engine log that belongs to the aged one
    assert (got.files, got.kept, got.failed) == (len(RAW_PLANNED), 0, 0)
    for rel in RAW_PLANNED:
        assert not (site_dir / rel).exists()
    after = tree(site_dir)
    assert before - after == RAW_PLANNED and after == before - RAW_PLANNED
    for run in (OLD, STOP):                                      # every other class survives
        assert {f"{run}/{n}" for n in (*DERIVED_FILES, *RECORD_FILES, "run.json", *STRAY_FILES)} \
            <= after
    for run in (HELD, CORRUPT):                                  # the two protected runs, byte for byte
        assert {p for p in after if p.startswith(run)} == {f"{run}/{n}" for n in EVERY}
    held = {k.site_rel: k.reason for k in plan.kept if k.cls == purge.RUN_CLASS}
    assert held == {HELD: "keep_last 1 of profile quick", CORRUPT: "unreadable run.json"}
    assert plan.unclassified == sorted(f"{run}/notes.txt" for run in RUNS)


def test_every_page_answers_after_a_raw_purge_and_the_artefact_list_is_unchanged(tmp_path,
                                                                                monkeypatch):
    """Raw is not on the run files' allow-list (`app/web_runs.py` RUN_FILES), so a raw purge must cost a
    route nothing at all: the same artefact list, the same downloads, the same report, the same devices and
    findings in the feed — over a tree whose files really shrank."""
    _app, client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    listed = sorted(run_files_on(client, OLD))
    assert listed == sorted(RUN_FILES)                           # every artefact this run wrote
    assert client.get(f"/runs/{SITE}/{OLD}/files/inventory.json").status_code == 200
    plan, got = do_purge(site, site_dir, cls="raw")
    assert got.files == len(RAW_PLANNED)                         # and it did delete nine of them
    assert sorted(run_files_on(client, OLD)) == listed
    for path in pages(OLD) + pages(HELD) + [f"/runs/{SITE}/{OLD}/files/{name}" for name in RUN_FILES]:
        resp = client.get(path)
        assert resp.status_code == 200, (path, resp.status_code, resp.text[:200])
        assert "Internal Server Error" not in resp.text
    # the device and the finding, read through the inventory and the findings the purge did not touch
    assert "192.0.2.10" in shown(client, OLD) and "smb-unsigned" in shown(client, OLD)




# --- derived: a run with nothing in it is still a run -----------------------------------------------

def test_a_derived_purge_leaves_the_run_a_run_and_every_page_still_renders(tmp_path, monkeypatch):
    """`rundata.load_run` keeps its promise (`app/rundata.py`): missing artefacts come back empty, and
    only a missing `run.json` makes a folder not a run. So every route of the run still answers, on
    nothing — a downloads list of one, a 404 for the artefact that went, a feed with no device in it."""
    _app, client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    plan, got = do_purge(site, site_dir, cls="derived")
    assert {e.site_rel for e in plan.entries} == DERIVED_PLANNED
    assert (got.files, got.kept, got.failed) == (len(DERIVED_PLANNED), 0, 0)
    for run in (OLD, STOP):
        assert (site_dir / run / "run.json").is_file()            # the record this class cannot take
        assert not (site_dir / run / "inventory.json").exists()
    assert {p for p in tree(site_dir) if p.startswith(HELD)} == {f"{HELD}/{n}" for n in EVERY}
    assert run_files_on(client, OLD) == ["run.json"]
    assert client.get(f"/runs/{SITE}/{OLD}/files/inventory.json").status_code == 404
    assert "192.0.2.10" not in shown(client, OLD)                # this run can no longer show a device at all
    assert "192.0.2.10" in shown(client, HELD)
    for path in pages(OLD) + pages(HELD):
        resp = client.get(path)
        assert resp.status_code == 200, (path, resp.status_code, resp.text[:200])
    rd = rundata.load_run(site_dir.parent, SITE, OLD)
    assert rd is not None and rd.devices == [] and rd.findings == []   # empty, and not a guess
    assert rd.diff is None and rd.wazuh is None and rd.unreadable == []


def test_a_derived_purge_takes_the_analyst_status_and_the_panel_still_offers_the_run(
        tmp_path, monkeypatch):
    """`analyst.status` and `analyst.json` are derived, so an aged run's analysis ages out with the
    rest. The analyst page then has nothing to show but its Start form (`app/web_analyst.py` _analyst_info;
    the run page that had it went with NEXT 458a). The start-up recovery glob (`app/web_analyst.py`) walks past
    everything the purge left beside the runs — the plan file, the lock, the trash, the rotation —
    because a status file that is gone is a run nobody has asked about, and it still fixes the one run
    the keep rules held."""
    _app, client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    (site_dir / HELD / "analyst.status").write_text("running", encoding="utf-8")
    page = client.get(f"/runs/{SITE}/{OLD}/analyst").text
    assert "Ask again" in page and "## Notes" not in page          # the notes render; the start form re-offers
    do_purge(site, site_dir, cls="derived")
    assert client.get(f"/runs/{SITE}/{OLD}/analyst/status").json() == {"status": None}
    page = client.get(f"/runs/{SITE}/{OLD}/analyst")
    assert page.status_code == 200 and "Ask the analyst" in page.text and "Ask again" not in page.text
    purge.write_plan(site_dir, purge.build_plan(          # the dry run's own file, beside the runs
        site, site_dir, policy=site.retention, now=NOW,
        filters={"older_than_days": None, "class": None, "run": None}))
    (site_dir / rotated_name(NOW, 1)).write_text(json.dumps(SEED) + "\n", encoding="utf-8")
    acquire(site_dir, shared=False).release()                     # the lock file, left behind
    assert web_analyst.recover_analyst(site_dir.parent) == [f"{SITE}/{HELD}"]
    assert (site_dir / HELD / "analyst.status").read_text() == web_analyst.RESTARTED


# --- record: the run is gone, and every listing says so in its own words -----------------------------

def test_a_record_purge_takes_the_run_off_every_listing_and_404s_every_page_of_it(
        tmp_path, monkeypatch):
    """No `run.json`, no run: /api/sites drops the folder, its feed, its downloads and its report 404,
    and the run that is still there is listed as before. A `run.json` that exists but will not parse is
    still a row (`unreadable`), while a folder this purge left as a husk is no row at all (the site list
    needs a run.json) — and it is the next purge's `unreadable run.json` keep, because rule 5 reads a
    missing record as an unreadable one."""
    _app, client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    plan, got = do_purge(site, site_dir, cls="record")
    assert {e.site_rel for e in plan.entries} == RECORD_PLANNED
    assert (got.files, got.kept, got.failed) == (len(RECORD_PLANNED), 0, 0)
    listed = listed_runs(client)
    for run in (OLD, STOP):
        assert not (site_dir / run / "run.json").exists()
        assert (site_dir / run / "notes.txt").is_file()           # a husk, and a husk stays
        assert run not in dict(listed), run                       # absent, not "unreadable"
        assert feed(client, run).status_code == 404
        for suffix in ("/files/run.json", "/report", "/report.pdf"):   # the report went with its run
            assert client.get(f"/runs/{SITE}/{run}{suffix}").status_code == 404, suffix
        assert client.get(f"/runs/{SITE}/{run}/files/inventory.json").status_code == 200
    assert (HELD, "done") in listed and feed(client, HELD).status_code == 200    # the run that stayed
    assert (CORRUPT, "unreadable") in listed                      # a row, not a gap


# --- the purge's own artefacts are never runs, to any listing ----------------------------------------

def test_a_plan_file_a_lock_a_trash_folder_and_a_rotation_are_never_listed_as_runs(tmp_path,
                                                                                   monkeypatch):
    """Everything a purge leaves beside the run folders is a dot-name, a date or a rotation, and no
    listing may read it as a run: /api/sites looks only inside a folder whose name is a run id
    (`app/web_ui.py` sites), and so does `manager._run_dirs`."""
    _app, client, site, site_dir = build(tmp_path, monkeypatch)
    plant(site_dir)
    plan, _got = do_purge(site, site_dir, cls="raw", trash=True)
    purge.write_plan(site_dir, plan)                              # the dry run's own file
    (site_dir / rotated_name(NOW, 1)).write_text(json.dumps(SEED) + "\n", encoding="utf-8")
    acquire(site_dir, shared=False).release()                     # writes .purge.lock, and leaves it
    parked = [p for p in tree(site_dir) if p.startswith(f"{purge.TRASH}/{DAY}/")]
    assert len(parked) == len(RAW_PLANNED)                        # the bytes really were moved, not ended
    listed = listed_runs(client)
    assert [run for run, _state in listed] == sorted(RUNS, reverse=True)
    assert dict(listed)[CORRUPT] == "unreadable"
    page = client.get("/api/sites").text
    for junk in (purge.PLAN_FILE, LOCK_FILE, purge.TRASH, rotated_name(NOW, 1), DAY):
        assert junk not in page, junk
