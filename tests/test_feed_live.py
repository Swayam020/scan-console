"""P2b item 1: the live feed (design §5.3 P2, §5.4; the UI session's contract, P2B-SPLIT-26N).

While a run is live, `feedview.snapshot` builds its devices from the per-stage files as they land,
through the engine's own `scanengine/inventory.py`; the loopback feed carries an opaque `cursor`
(a hash of the state: no path, no address) and, while live, `progress`. `?since=<cursor>` answers
exactly `{"cursor", "unchanged": true}` when nothing changed, else the full snapshot with a new
cursor; a malformed cursor is a 400. The LAN instance takes the same rules through its allow-list
(LAN-LIVE-26N, at the end): its cursor the hash of the allow-listed body, its progress plain words. Run folders are planted (tests/live_fixture.py, tests/ui_fixture.py) or written by
tests/fake_engine.py; documentation addresses only, no network, no real scan.
"""
import gc
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import live_fixture
import ui_fixture
from app import feedview, web_ui
from app import manager as manager_module
from app.feedview import BEING, CHECKED, NOT_CHECKED, WAITING, FileMemo, snapshot
from app.main import create_app
from app.manager import ScanManager
from helpers import plant_run
from test_manager import request, runs_root, wait_until  # noqa: F401
from test_p2_stop_end_to_end import WAIT, Rig

RUN = "20261126_163000"
STARTED = "2026-11-26T16:30:00+05:30"
LOOPBACK = "http://127.0.0.1:8765"
LAN_BASE = "http://192.0.2.50:8765"
CURSOR = re.compile(r"[0-9a-f]{64}")
AREA_OF = {"discover": "devices", "ports": "ports", "versions": "services", "vulns": "vulns",
           "analyse": "findings"}


@pytest.fixture(autouse=True)
def no_vendor_table(monkeypatch, tmp_path):
    """The live build reads the vendor table the console would; here there is none, as in the
    fixture's own inventory (inventory.build with {}), so a live record and the analysed one agree."""
    monkeypatch.setattr(feedview, "OUI_PATH", tmp_path / "no-oui.csv")


def _stamp(seconds: int) -> str:
    return f"2026-11-26T16:{30 + seconds // 60:02d}:{seconds % 60:02d}+05:30"


def _stages(upto: int, *, last: str = "running", reason=None) -> dict:
    """Stages of ORDER: those before `upto` done, the one at `upto` in state `last`, the rest queued."""
    out = {}
    for i, name in enumerate(live_fixture.ORDER):
        entry = {"state": "queued", "reason": None, "started": None, "finished": None,
                 "progress": None, "counts": {}}
        if i < upto:
            entry.update(state="done", started=_stamp(10 * i), finished=_stamp(10 * i + 10))
        elif i == upto:
            entry.update(state=last, started=_stamp(10 * i), reason=reason)
            if last not in ("running", "queued"):
                entry["finished"] = _stamp(10 * i + 5)
        out[name] = entry
    return out


def plant_live(root: Path, upto: int, n: int = 6, *, state: str = "running", stages=None,
               files_upto: int | None = None) -> Path:
    """A run of `state` whose stages before `upto` are done, with their files (or those before
    `files_upto`), and the one at `upto` running."""
    scope = live_fixture.site_scope(root)
    files = live_fixture.stage_files(n, scope)
    have = upto if files_upto is None else files_upto
    bodies = {name: json.dumps(body) for stage in live_fixture.ORDER[:have]
              for name, body in files[stage].items()}
    site_dir = Path(root) / "runs" / ui_fixture.SITE
    run_dir = site_dir / RUN
    if run_dir.exists():
        for p in run_dir.iterdir():
            p.unlink()
        run_dir.rmdir()
    return plant_run(site_dir, RUN, files=bodies, state=state, profile="standard", started=STARTED,
                     finished=None if state == "running" else _stamp(60), engagement=ui_fixture.EID,
                     extra={"stages": stages if stages is not None else _stages(upto)})


def live_status(run_dir: Path, *, state: str | None = "running") -> dict:
    """manager.status of the planted run, its state set as a live engine's would read (the fake
    engine end to end below has the real one)."""
    status = ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name)
    return {**status, "state": state} if state is not None else status


def snap(root, run_dir, *, memo=None, state="running") -> dict:
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, live_status(run_dir, state=state),
                    memo=memo or FileMemo(), sites_root=Path(root) / "sites")


def of(s: dict, kind: str, **match) -> list[dict]:
    return [e for e in s["events"] if e["type"] == kind and all(e.get(k) == v for k, v in match.items())]


def tree(root: Path) -> dict:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path(root).rglob("*")) if p.is_file()}


# -- the live snapshot (feedview) ----------------------------------------------------------------------

def test_a_live_run_grows_stage_by_stage(tmp_path):
    seen = []
    for k, stage in enumerate(live_fixture.ORDER):
        s = snap(tmp_path, plant_live(tmp_path, k))
        assert s["coverage"][AREA_OF[stage]]["word"] == BEING, (stage, s["coverage"])
        later = [AREA_OF[n] for n in live_fixture.ORDER[k + 1:]]
        assert all(s["coverage"][a]["word"] == WAITING for a in later), s["coverage"]
        assert not of(s, "done")                                  # a live run has no end yet
        seen.append((len(of(s, "device")), len(of(s, "update", what="ports")),
                     len(of(s, "update", what="services"))))
    # discover running: no device yet; then every device, its ports, then (versions done) its services
    assert seen == [(0, 0, 0), (6, 0, 0), (6, 6, 0), (6, 6, 6), (6, 6, 6)]


def test_a_live_device_is_the_analysed_one(tmp_path):
    """Before analyse, the live devices are what analyse will write (the engine's builder, both)."""
    live = snap(tmp_path, plant_live(tmp_path, 4))                      # analyse running
    final = snap(tmp_path, plant_live(tmp_path, 5, state="done", stages=_stages(5)), state=None)
    assert final["run"]["state"] == "done"
    pick = ("device", "update")
    assert [e for e in live["events"] if e["type"] in pick] == \
           [e for e in final["events"] if e["type"] in pick and e.get("what") != "role"]


def test_the_live_build_keeps_the_fragile_list(tmp_path):
    s = snap(tmp_path, plant_live(tmp_path, 3, n=254))
    record = next(e["record"] for e in of(s, "device", id=ui_fixture.FRAGILE_ID))
    assert record["fragile"] is True and len(of(s, "device")) == 254
    assert not of(s, "update", id=ui_fixture.FRAGILE_ID, what="services")


def test_a_run_folder_with_auto_fragile_hosts_marks_them(tmp_path):
    run_dir = plant_live(tmp_path, 3)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["auto_fragile"] = {"192.0.2.2": {"signature": "printer", "why": "synthetic"}}
    (run_dir / "run.json").write_text(json.dumps(raw))
    record = next(e["record"] for e in of(snap(tmp_path, run_dir), "device", id="192.0.2.2"))
    assert record["fragile"] is True


def test_an_unusable_auto_fragile_record_shows_no_device_fail_closed(tmp_path):
    """The fragile flag cannot be judged: no live device is drawn (never one drawn as probed)."""
    run_dir = plant_live(tmp_path, 3)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["auto_fragile"] = ["192.0.2.2"]
    (run_dir / "run.json").write_text(json.dumps(raw))
    s = snap(tmp_path, run_dir)
    assert not of(s, "device") and s["totals"]["devices_found"] is None
    assert s["coverage"]["devices"]["word"] == NOT_CHECKED


@pytest.mark.parametrize("torn", ["hosts.json", "ports.json"])
def test_a_half_written_stage_file_reads_not_yet(tmp_path, torn):
    run_dir = plant_live(tmp_path, 2)                                  # versions running
    memo = FileMemo()
    good = snap(tmp_path, run_dir, memo=memo)
    (run_dir / torn).write_text('{"192.0.2.1": [{"po')
    kept = snap(tmp_path, run_dir, memo=memo)
    assert of(kept, "device") == of(good, "device") and of(kept, "update") == of(good, "update")
    fresh = snap(tmp_path, run_dir)                                    # no earlier good read
    assert not of(fresh, "device") and fresh["totals"]["devices_found"] is None    # never 0
    assert fresh["coverage"]["devices"] == {"word": NOT_CHECKED, "state": "unreadable",
                                            "reason": fresh["coverage"]["devices"]["reason"]}


# -- the live memo follows the fragile record, and a stage file's NaN never 500s (the xhigh review, S1/S2) --
_PRINTER = {"192.0.2.2": {"signature": "printer", "why": "synthetic"}}


def snap_auto(root, run_dir, memo, auto) -> dict:
    """A poll whose status carries `auto` as its auto-fragile record (read before or after a save)."""
    status = {**live_status(run_dir), "auto_fragile": auto}
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=memo,
                    sites_root=Path(root) / "sites")


def _fragile(s: dict, ip: str):
    return next(e["record"]["fragile"] for e in of(s, "device", id=ip))


def test_a_fragile_record_read_before_its_save_is_not_kept(tmp_path):
    """The engine's hand-off save lands between the route's status read and the memo's stat of run.json:
    the next poll, with the new record, rebuilds (the record is in the key), never the stale flag."""
    run_dir = plant_live(tmp_path, 3)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["auto_fragile"] = _PRINTER
    (run_dir / "run.json").write_text(json.dumps(raw))
    memo = FileMemo()
    assert _fragile(snap_auto(tmp_path, run_dir, memo, None), "192.0.2.2") is False    # status read before
    after = snap_auto(tmp_path, run_dir, memo, _PRINTER)
    assert _fragile(after, "192.0.2.2") is True
    assert "192.0.2.2/32" in after["scope"]["fragile"]


def test_a_half_written_fallback_is_never_served_across_a_fragile_change(tmp_path):
    """The last good build was made with another fragile list: a torn stage file reads not yet, never
    that build (a host judged fragile drawn as an ordinary one)."""
    run_dir = plant_live(tmp_path, 3)
    memo = FileMemo()
    assert _fragile(snap_auto(tmp_path, run_dir, memo, None), "192.0.2.2") is False
    raw = json.loads((run_dir / "run.json").read_text())
    raw["auto_fragile"] = _PRINTER
    (run_dir / "run.json").write_text(json.dumps(raw))
    (run_dir / "versions.json").write_text('{"192.0.2.1": {"po')
    kept = snap_auto(tmp_path, run_dir, memo, _PRINTER)
    assert not of(kept, "device") and kept["totals"]["devices_found"] is None
    # the same record, the scope files as they were: the last good build is still the answer
    run_dir = plant_live(tmp_path, 3)
    memo = FileMemo()
    good = snap_auto(tmp_path, run_dir, memo, _PRINTER)
    (run_dir / "versions.json").write_text('{"192.0.2.1": {"po')
    kept = snap_auto(tmp_path, run_dir, memo, _PRINTER)
    assert of(kept, "device") == of(good, "device") and _fragile(kept, "192.0.2.2") is True
    # a scope file changed since that build: not yet
    scope_fragile = tmp_path / "sites" / ui_fixture.SITE / "scope.fragile"
    scope_fragile.write_text(scope_fragile.read_text() + "\n192.0.2.3\n")
    kept = snap_auto(tmp_path, run_dir, memo, _PRINTER)
    assert not of(kept, "device") and kept["totals"]["devices_found"] is None


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity", "1e999"])
@pytest.mark.parametrize("lan", [False, True])
def test_a_non_finite_number_in_a_stage_file_is_never_a_500(tmp_path, make_app, live_route, constant, lan):
    """inventory.build reads stage files with plain json.loads: a NaN reads None, as P1 reads every file."""
    run_dir = plant_live(tmp_path, 4)                                  # analyse running, versions done
    versions = run_dir / "versions.json"
    versions.write_text(versions.read_text().replace('"9.6"', constant, 1))
    s = snap(tmp_path, run_dir)
    web_ui._json(s, sort=True)                                         # no ValueError
    assert len(of(s, "device")) == 6
    r = feed(make_app(lan=lan))
    assert r.status_code == 200 and len(of(r.json(), "device")) == 6
    assert not any(word in r.text for word in ("NaN", "Infinity"))


def test_a_stopped_run_reads_not_checked(tmp_path):
    # stopped during versions; the engine's post-scan steps did not run: nothing past ports is claimed
    stages = _stages(2, last="stopped", reason="interrupted")
    s = snap(tmp_path, plant_live(tmp_path, 2, state="stopped", stages=stages), state=None)
    assert s["run"]["state"] == "stopped"
    for area in ("services", "vulns", "findings"):
        assert s["coverage"][area]["word"] == NOT_CHECKED, (area, s["coverage"][area])
    assert s["totals"]["matches"] is None and of(s, "done")
    # the engine's own stop: vulns and analyse still ran, so the devices are there; services are not
    stages = {**_stages(5), "versions": {**_stages(2, last="stopped", reason="interrupted")["versions"]}}
    s = snap(tmp_path, plant_live(tmp_path, 5, state="stopped", stages=stages), state=None)
    assert s["coverage"]["devices"]["word"] == CHECKED and s["coverage"]["services"]["word"] == NOT_CHECKED
    assert len(of(s, "device")) == 6


def test_a_live_snapshot_writes_nothing(tmp_path):
    run_dir = plant_live(tmp_path, 3)
    before = tree(tmp_path)
    snap(tmp_path, run_dir)
    snap(tmp_path, run_dir)
    assert tree(tmp_path) == before


# -- the route: cursor, since, progress ------------------------------------------------------------------

@pytest.fixture
def make_app(tmp_path):
    def make(lan: bool = False):
        if lan:
            app = create_app(tmp_path / "runs", tmp_path / "sites", lan_addr="192.0.2.50", lan_password="pw",
                             port=8765)
            client = TestClient(app, base_url=LAN_BASE)
            client.auth = ("x", "pw")
            return client
        return TestClient(create_app(tmp_path / "runs", tmp_path / "sites", port=8765), base_url=LOOPBACK)
    return make


@pytest.fixture
def live_route(monkeypatch):
    """The route's run state as a live engine's would read: manager.status, its state `running`."""
    real = web_ui._status

    def running(c, site, run_id):
        status = real(c, site, run_id)
        return {**status, "state": "running"} if status else status
    monkeypatch.setattr(web_ui, "_status", running)


def feed(client, query: str = ""):
    return client.get(f"/api/runs/{ui_fixture.SITE}/{RUN}/feed{query}")


def test_the_feed_carries_an_opaque_cursor(tmp_path, make_app):
    plant_live(tmp_path, 5, state="done", stages=_stages(5))
    client = make_app()
    first, again = feed(client), feed(client)
    assert first.status_code == 200 and first.headers["cache-control"] == "no-store"
    cursor = first.json()["cursor"]
    assert CURSOR.fullmatch(cursor) and again.json()["cursor"] == cursor          # same state, same cursor
    for word in (ui_fixture.SITE, RUN, "192.0.2", str(tmp_path), "runs"):
        assert word not in cursor
    assert {k: v for k, v in first.json().items() if k != "cursor"} == json.loads(web_ui._json(snapshot(
        tmp_path / "runs", ui_fixture.SITE, RUN, web_ui._status(client.app.state.console, ui_fixture.SITE, RUN),
        memo=FileMemo(), sites_root=tmp_path / "sites")))


def test_since_the_current_cursor_is_unchanged_and_carries_only_the_cursor(tmp_path, make_app):
    plant_live(tmp_path, 5, state="done", stages=_stages(5))
    client = make_app()
    cursor = feed(client).json()["cursor"]
    r = feed(client, f"?since={cursor}")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.json() == {"cursor": cursor, "unchanged": True}


def test_since_an_old_cursor_is_the_full_snapshot_with_a_new_cursor(tmp_path, make_app, live_route):
    run_dir = plant_live(tmp_path, 1)                                   # ports running
    client = make_app()
    old = feed(client).json()
    run_dir = plant_live(tmp_path, 2)                                   # ports done, its file landed
    r = feed(client, f"?since={old['cursor']}")
    body = r.json()
    assert r.status_code == 200 and "unchanged" not in body
    assert body["cursor"] != old["cursor"] and CURSOR.fullmatch(body["cursor"])
    assert set(body) == set(old) and body == feed(client).json()
    assert len(of(body, "update", what="ports")) == 6 > len(of(old, "update", what="ports"))
    # a well-formed cursor of no state at all: the same full snapshot (a reset)
    assert feed(client, "?since=" + "0" * 64).json() == body
    assert run_dir.is_dir()


@pytest.mark.parametrize("query", ["?since=abc", "?since=", "?since", "?since=" + "a" * 63, "?since=" + "a" * 65,
                                   "?since=" + "A" * 64, "?since=..%2F" + "a" * 61, "?since=%20" + "a" * 64,
                                   "?since=" + "a" * 64 + "&since=" + "b" * 64])
def test_a_malformed_cursor_is_400(tmp_path, make_app, query):
    plant_live(tmp_path, 5, state="done", stages=_stages(5))
    r = feed(make_app(), query)
    assert (r.status_code, r.json()) == (400, {"detail": web_ui.BAD_CURSOR})
    assert r.headers["cache-control"] == "no-store"


def test_a_malformed_cursor_is_400_before_any_path_check(make_app):
    r = make_app().get("/api/runs/lab/20261124_999999/feed?since=abc")
    assert (r.status_code, r.json()) == (400, {"detail": web_ui.BAD_CURSOR})


def test_a_live_run_carries_progress_and_a_finished_one_does_not(tmp_path, make_app, live_route):
    from app.scanprogress import progress_fields
    run_dir = plant_live(tmp_path, 1)
    client = make_app()
    body = feed(client).json()
    assert body["run"]["state"] == "running"
    status = web_ui._status(client.app.state.console, ui_fixture.SITE, RUN)
    assert body["progress"] == progress_fields(status, run_dir)
    assert body["progress"]["step_name"] == feedview.STAGE_CATALOG["ports"]["plain"]


def test_a_finished_run_has_no_progress(tmp_path, make_app):
    plant_live(tmp_path, 5, state="done", stages=_stages(5))
    assert "progress" not in feed(make_app()).json()


def test_an_engineless_running_folder_reads_interrupted_never_live(tmp_path, make_app):
    """The run state is manager.status (I2): run.json says running, no engine lives, so the run is
    interrupted, its running step "not checked", and no progress is shown."""
    plant_live(tmp_path, 2)
    body = feed(make_app()).json()
    assert body["run"]["state"] == "interrupted" and "progress" not in body
    assert body["coverage"]["services"]["word"] == NOT_CHECKED


# -- CPU per poll on 254 devices (I4) ----------------------------------------------------------------------

POLL_CPU_S = 0.5                    # one poll of an unchanged live run, every file memoised


def _cpu(call):
    """process_time of one poll. NEXT 246 (pen 30 Nov): a full garbage collection first, so a generation-2 pass over the
    test worker's own heap (thousands of earlier tests: 0.1-0.25 s alone, about twice that under a loaded -n 8 suite)
    never lands inside the window; the poll's own work and its own collections still count, the bound is unchanged."""
    gc.collect()
    began = time.process_time()
    out = call()
    return out, time.process_time() - began


def test_a_poll_on_254_devices_is_cpu_bound(tmp_path, make_app, live_route, monkeypatch):
    plant_live(tmp_path, 3, n=254)                                     # vulns running: 254 devices, all files
    client = make_app()
    cursor = feed(client).json()["cursor"]                              # the cold build
    builds = []                                                         # NEXT 375: the work, counted: load cannot move it
    real = feedview.inventory.build
    monkeypatch.setattr(feedview.inventory, "build", lambda *a, **k: builds.append(1) or real(*a, **k))
    costs = []
    for _ in range(5):
        r, cost = _cpu(lambda: feed(client, f"?since={cursor}"))
        costs.append(cost)
        assert r.json() == {"cursor": cursor, "unchanged": True}
    assert builds == [], "an unchanged poll rebuilt the devices"
    # the cheapest poll: a load spike (another thread, a collection) adds to some polls, never to all five; a poll
    # that really did the 254 devices' work would cost every one of them (a memo that never hits: seconds each)
    assert min(costs) < POLL_CPU_S, costs


def test_a_lan_poll_on_254_devices_is_cpu_bound(tmp_path, make_app, live_route, monkeypatch):
    """The LAN path's dearer polls: a hit (the LanBodies memo), and a miss, a progress figure that
    changed (lan_view of the 254 devices again), both under the same bound."""
    plant_live(tmp_path, 3, n=254)
    tick = iter(range(1, 90))
    monkeypatch.setattr(web_ui, "progress_fields", lambda *_a: {
        "step_name": feedview.STAGE_CATALOG["vulns"]["plain"], "step_pct": next(tick), "step_over": False})
    lan = make_app(lan=True)
    cursor = feed(lan).json()["cursor"]                                 # the cold build
    monkeypatch.setattr(web_ui, "progress_fields", lambda *_a: {
        "step_name": feedview.STAGE_CATALOG["vulns"]["plain"], "step_pct": 1, "step_over": False})
    builds = []                                                         # NEXT 375: the work, counted (see the analyst test)
    real = feedview.inventory.build
    monkeypatch.setattr(feedview.inventory, "build", lambda *a, **k: builds.append(1) or real(*a, **k))
    hits, misses = [], []
    for _ in range(3):
        r, cost = _cpu(lambda: feed(lan, f"?since={cursor}"))
        hits.append(cost)
        assert r.json() == {"cursor": cursor, "unchanged": True}
    for pct in (2, 3, 4):
        monkeypatch.setattr(web_ui, "progress_fields", lambda *_a, p=pct: {
            "step_name": feedview.STAGE_CATALOG["vulns"]["plain"], "step_pct": p, "step_over": False})
        body, cost = _cpu(lambda: feed(lan, f"?since={cursor}").json())
        misses.append(cost)
        assert body["progress"]["step_pct"] == pct and len(of(body, "device")) == 254
    assert builds == [], "a poll rebuilt the devices"
    assert min(hits) < POLL_CPU_S and min(misses) < POLL_CPU_S, (hits, misses)    # NEXT 375: the cheapest of each (see above)


def test_the_live_build_is_memoised_until_a_stage_file_changes(tmp_path, monkeypatch):
    run_dir = plant_live(tmp_path, 3, n=254)
    calls = []
    real = feedview.inventory.build
    monkeypatch.setattr(feedview.inventory, "build", lambda *a, **k: calls.append(1) or real(*a, **k))
    memo = FileMemo()
    snap(tmp_path, run_dir, memo=memo)
    snap(tmp_path, run_dir, memo=memo)
    assert len(calls) == 1
    hosts = run_dir / "hosts.json"
    hosts.write_text(hosts.read_text().replace("tcp+arp", "arp", 1))   # a stage file changed
    snap(tmp_path, run_dir, memo=memo)
    assert len(calls) == 2


def test_the_live_tables_keep_a_few_runs_only(tmp_path):
    """One run is live at a time; a past live run's build is never read again: the live tables hold
    LIVE_ENTRIES runs, not the file tables' 512."""
    run_dir = plant_live(tmp_path, 3)
    memo = FileMemo()
    for k in range(feedview.LIVE_ENTRIES + 3):
        copy = run_dir.parent / f"{RUN}{k}"
        copy.mkdir()
        for p in run_dir.iterdir():
            (copy / p.name).write_bytes(p.read_bytes())
        assert memo.live_devices(copy, tmp_path / "sites", ui_fixture.SITE, None)
    assert feedview.LIVE_ENTRIES == 4 and memo.max_entries == 512
    assert len(memo._live) == len(memo._live_good) == feedview.LIVE_ENTRIES


def test_the_vendor_table_is_read_once_per_file_state(tmp_path, monkeypatch):
    table = tmp_path / "oui.csv"
    table.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                     "MA-L,00005E,Synthetic Vendor,Nowhere\n")
    monkeypatch.setattr(feedview, "OUI_PATH", table)
    reads = []
    real = feedview.oui.load_oui
    monkeypatch.setattr(feedview.oui, "load_oui", lambda *a: reads.append(1) or real(*a))
    run_dir = plant_live(tmp_path, 3)
    for _ in range(2):
        hosts = run_dir / "hosts.json"
        hosts.write_text(hosts.read_text() + " ")                       # a new build each time
        record = next(e["record"] for e in of(snap(tmp_path, run_dir), "device", id="192.0.2.1"))
    assert record["vendor"] == "Synthetic Vendor" and len(reads) == 1


# -- the live fragile flag and the CLI's run_scope cannot drift (the pen, LAN-LIVE-26N) ------------------
# The app builds a live run's fragile list itself (it does not import the CLI, which pulls in the guard);
# this runs both on the same run folders and asserts they agree: both refuse the same records, and where
# both build a scope, every address reads fragile in one exactly when it does in the other.
_VALID = {"signature": "printer", "why": "synthetic"}
AUTO_RECORDS = {
    "absent": None, "empty": {}, "one": {"192.0.2.2": _VALID},
    "two": {"192.0.2.2": _VALID, "192.0.2.3": {"signature": "camera", "why": "synthetic"}},
    "a list": ["192.0.2.2"], "a string": "192.0.2.2", "entry not a mapping": {"192.0.2.2": "printer"},
    "blank signature": {"192.0.2.2": {"signature": " ", "why": "w"}},
    "no why": {"192.0.2.2": {"signature": "s"}}, "signature not text": {"192.0.2.2": {"signature": 5, "why": "w"}},
    "not an address": {"not-an-ip": _VALID}, "ipv6": {"2001:db8::1": _VALID},
    "a network": {"192.0.2.0/30": _VALID},
}
ACCEPTED = {"absent", "empty", "one", "two"}
PROBES = [*live_fixture.addresses(20), ui_fixture.FRAGILE_ID, live_fixture.DENIED, "198.51.100.5", "203.0.113.9"]


@pytest.mark.parametrize("ranges", [None, ["192.0.2.0/28"]])
@pytest.mark.parametrize("record", list(AUTO_RECORDS))
def test_the_live_fragile_list_agrees_with_cli_run_scope(tmp_path, record, ranges):
    from scanengine.cli import run_scope
    from scanengine.run import RunState
    from scanengine.site import load_site
    run_dir = plant_live(tmp_path, 3)
    raw = json.loads((run_dir / "run.json").read_text())
    raw.pop("auto_fragile", None)
    if AUTO_RECORDS[record] is not None:
        raw["auto_fragile"] = AUTO_RECORDS[record]
    if ranges is not None:
        raw["ranges"] = ranges
    (run_dir / "run.json").write_text(json.dumps(raw))
    cli_scope, why = run_scope(load_site(ui_fixture.SITE, tmp_path / "sites"), RunState.load(run_dir))
    try:
        app_scope = feedview._live_scope(tmp_path / "sites", ui_fixture.SITE,
                                         live_status(run_dir).get("auto_fragile"))
    except feedview._Unjudged:
        app_scope = None
    assert (app_scope is None) == (cli_scope is None), (record, why)
    assert (cli_scope is not None) == (record in ACCEPTED), (record, why)       # never vacuous
    if cli_scope is not None:
        assert {ip: app_scope.is_fragile(ip) for ip in PROBES} == {ip: cli_scope.is_fragile(ip) for ip in PROBES}
    # and the feed draws what that scope says: a refused record draws no device at all
    devices = {e["id"]: e["record"]["fragile"] for e in of(snap(tmp_path, run_dir), "device")}
    if cli_scope is None:
        assert devices == {}
    else:
        assert devices == {ip: cli_scope.is_fragile(ip) for ip in devices} and len(devices) == 6


# -- end to end on the fake engine -----------------------------------------------------------------------

def wait_on(proc: subprocess.Popen, predicate, timeout: float = WAIT) -> bool:
    """A condition, or the engine gone (L78: a wait bound on the pid, never a bare sleep)."""
    assert wait_until(lambda: predicate() or proc.poll() is not None, timeout)
    return bool(predicate())


def test_the_live_feed_on_the_fake_engine_ends_equal_to_the_finished_snapshot(tmp_path, runs_root):  # noqa: F811
    rig = Rig(tmp_path, runs_root, "classic")
    try:
        scope = live_fixture.site_scope(tmp_path)
        files = live_fixture.write_stage_dirs(tmp_path / "stage-files", 6, scope)
        gate = tmp_path / "gate"
        rig.classic.env = {"FAKE_RUNS": str(runs_root), "FAKE_STAGE_FILES": str(files), "FAKE_GATE": str(gate)}
        site, run_id = rig.manager.start(request(stages=list(live_fixture.ORDER)))
        proc = rig.manager._active["proc"]
        run_dir = runs_root / site / run_id

        def stage_state(name):
            try:
                return json.loads((run_dir / "run.json").read_text())["stages"][name]["state"]
            except (OSError, ValueError, KeyError):
                return None

        url = f"/api/runs/{site}/{run_id}/feed"
        cursor, seen = None, []
        for k, stage in enumerate(live_fixture.ORDER):
            assert wait_on(proc, lambda stage=stage: stage_state(stage) == "running"), stage
            r = rig.client.get(url + (f"?since={cursor}" if cursor else ""))
            assert r.status_code == 200, r.text
            body = r.json()
            assert "unchanged" not in body                              # a new step: a new state
            cursor = body["cursor"]
            assert body["run"]["state"] == "running" and body["coverage"][AREA_OF[stage]]["word"] == BEING
            assert body["progress"]["step_name"] == feedview.STAGE_CATALOG[stage]["plain"]
            again = rig.client.get(url + f"?since={cursor}").json()      # nothing landed in between
            assert again == {"cursor": cursor, "unchanged": True}
            seen.append((len(of(body, "device")), len(of(body, "update", what="ports")),
                         len(of(body, "update", what="services"))))
            gate.write_text(str(k + 1))
            assert wait_on(proc, lambda stage=stage: stage_state(stage) == "done"), stage
        assert seen == [(0, 0, 0), (6, 0, 0), (6, 6, 0), (6, 6, 6), (6, 6, 6)]
        assert wait_until(lambda: proc.poll() is not None, WAIT) and proc.returncode == 0
        assert wait_until(lambda: rig.manager._active is None, WAIT)
        final = rig.client.get(url + f"?since={cursor}").json()
        assert "unchanged" not in final and final["run"]["state"] == "done" and "progress" not in final
        status = web_ui._status(rig.app.state.console, site, run_id)
        fresh = snapshot(runs_root, site, run_id, status, memo=FileMemo(), sites_root=tmp_path / "sites")
        assert {k: v for k, v in final.items() if k != "cursor"} == json.loads(web_ui._json(fresh))
        assert len(of(final, "device")) == 6 and of(final, "done")
    finally:
        rig.close()


# -- LAN live (LAN-LIVE-26N): the same rules, through the LAN allow-list only ----------------------------
LAN_LIVE_TOP_EXTRA = {"progress", "cursor", "stop_unconfirmed", "not_exact_recorded"}   # SAFETY NEXT 162: the stop flag; NEXT 278: a bool
LAN_PROGRESS_KEYS = {"step_name", "step_pct", "step_over"}


def lan_walk(body: dict) -> None:
    """test_feedview_lan's recursive key walk on a live LAN body: `progress` holds only its three keys,
    `cursor` is the hash, and everything else is the finished-run allow-list."""
    from test_feedview_lan import LAN_TOP as LITERAL_TOP, _walk_keys
    assert set(body) <= LITERAL_TOP | LAN_LIVE_TOP_EXTRA, set(body) - LITERAL_TOP
    assert body.get("stop_unconfirmed") in (True, False)                      # NEXT 162: always there on LAN, a bool only
    assert body.get("not_exact_recorded") in (True, False)                    # NEXT 278: always there on LAN, a bool only
    if "progress" in body:
        assert set(body["progress"]) == LAN_PROGRESS_KEYS
        assert body["progress"]["step_name"] in feedview.STEP_WORDS | {None}
        assert body["progress"]["step_pct"] is None or 0 <= body["progress"]["step_pct"] <= 95
        assert body["progress"]["step_over"] in (True, False)
    _walk_keys({k: v for k, v in body.items() if k not in LAN_LIVE_TOP_EXTRA})


def test_a_live_lan_body_is_the_allow_list_with_the_hash_of_itself(tmp_path, make_app, live_route):
    plant_live(tmp_path, 3)                                            # vulns running, devices live
    body = feed(make_app(lan=True)).json()
    lan_walk(body)
    assert body["shape"] == "lan" and body["run"]["state"] == "running" and len(of(body, "device")) == 6
    assert body["progress"] == {"step_name": feedview.STAGE_CATALOG["vulns"]["plain"], "step_pct": None,
                                "step_over": False}
    view = {k: v for k, v in body.items() if k != "cursor"}
    assert body["cursor"] == hashlib.sha256(web_ui._json(view, sort=True)).hexdigest()
    assert body["coverage"]["vulns"] == {"word": BEING, "reason": None}


def test_since_on_lan(tmp_path, make_app, live_route):
    plant_live(tmp_path, 1)
    lan = make_app(lan=True)
    old = feed(lan).json()["cursor"]
    assert feed(lan, f"?since={old}").json() == {"cursor": old, "unchanged": True}
    plant_live(tmp_path, 2)                                            # ports landed
    body = feed(lan, f"?since={old}").json()
    assert "unchanged" not in body and body["cursor"] != old and len(of(body, "update", what="ports")) == 6
    lan_walk(body)
    for q in ("?since=abc", "?since", "?since=" + "A" * 64, f"?since={old}&since={old}"):
        r = feed(lan, q)
        assert (r.status_code, r.json()) == (400, {"detail": web_ui.BAD_CURSOR}), q
    r = lan.get("/api/runs/lab/20261124_999999/feed?since=abc")          # before any path check
    assert (r.status_code, r.json()) == (400, {"detail": web_ui.BAD_CURSOR})
    assert lan.post(f"/api/runs/{ui_fixture.SITE}/{RUN}/feed?since={old}").status_code == 403


def test_the_lan_and_loopback_cursors_never_match(tmp_path, make_app, live_route):
    plant_live(tmp_path, 2)
    loop, lan = make_app(), make_app(lan=True)
    a, b = feed(loop).json()["cursor"], feed(lan).json()["cursor"]
    assert a != b
    assert "unchanged" not in feed(lan, f"?since={a}").json()          # an analyst cursor is no LAN state


def test_an_analyst_only_change_leaves_the_lan_cursor_where_it_was(tmp_path, make_app, live_route):
    run_dir = plant_live(tmp_path, 2)
    loop, lan = make_app(), make_app(lan=True)
    analyst, client = feed(loop).json()["cursor"], feed(lan).json()["cursor"]
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"]["discover"]["reason"] = "zz-planted-tool exited 0 on /zz-planted-root/x"   # a raw reason
    raw["tools"] = {"zz-planted-tool": {"path": "/zz-planted-root/bin/x", "version": "9", "privileged": False}}
    (run_dir / "run.json").write_text(json.dumps(raw))
    (run_dir / "versions.log").write_text("zz-planted-log line\n")                            # a stage log
    with open(ui_fixture.make_site(tmp_path) and tmp_path / "runs" / ui_fixture.SITE / "audit.jsonl", "a") as f:
        f.write(json.dumps({"ts": _stamp(25), "run": RUN, "result": "REFUSED", "tool": "zz-planted-tool",
                            "args": ["zz-planted-refused"]}) + "\n")                        # a guard line
    assert feed(loop, f"?since={analyst}").json().get("unchanged") is None                   # the analyst saw it
    assert feed(lan, f"?since={client}").json() == {"cursor": client, "unchanged": True}     # the client did not


def test_lan_progress_is_plain_words_only(monkeypatch, tmp_path, make_app, live_route):
    junk = [({"step_name": "nmap -sV", "step_pct": 100, "step_over": "yes", "estimate_s": 40},
             {"step_name": None, "step_pct": None, "step_over": False}),
            ({"step_name": "versions", "step_pct": 50.5, "step_over": 1},
             {"step_name": None, "step_pct": None, "step_over": False}),
            ({"step_name": feedview.STAGE_CATALOG["ports"]["plain"], "step_pct": True, "step_over": True},
             {"step_name": feedview.STAGE_CATALOG["ports"]["plain"], "step_pct": None, "step_over": True}),
            ({"step_name": feedview.STAGE_CATALOG["ports"]["plain"] + " ", "step_pct": -1, "step_over": False},
             {"step_name": None, "step_pct": None, "step_over": False}),
            ({"step_name": feedview.STAGE_CATALOG["tls"]["plain"], "step_pct": 95, "step_over": False},
             {"step_name": feedview.STAGE_CATALOG["tls"]["plain"], "step_pct": 95, "step_over": False}),
            ("not a mapping", None)]
    plant_live(tmp_path, 2)
    lan = make_app(lan=True)
    for given, want in junk:
        monkeypatch.setattr(web_ui, "progress_fields", lambda *_a, g=given: g)
        body = feed(lan).json()
        assert body["progress"] == want, given
        lan_walk(body) if isinstance(body["progress"], dict) else None


def test_every_step_word_is_client_text():
    for word in feedview.STEP_WORDS:
        assert feedview.client_text(word) == word and feedview._lan_text(word) == word


def test_no_planted_string_reaches_a_live_lan_body(tmp_path, make_app, live_route):
    """Planted tool names, paths, args, a scanner address, a log line and a guard line, in every file
    a live run has: none reaches any LAN answer (plain, since an old cursor, since the current one)."""
    run_dir = plant_live(tmp_path, 3)
    raw = json.loads((run_dir / "run.json").read_text())
    raw.update(scanner_ip=ui_fixture.SCANNER_IP, tools={"zz-planted-tool": {"path": "/zz-planted-root/x",
                                                                            "version": "zz-planted-ver"}})
    raw["stages"]["discover"]["reason"] = "zz-planted-gap via zz-planted-tool"
    raw["stages"]["vulns"]["counts"] = {"estimate_s": 30, "zz-planted-tool": 1}
    (run_dir / "run.json").write_text(json.dumps(raw))
    ports = json.loads((run_dir / "ports.json").read_text())
    ports["192.0.2.1"][0].update(cpes=["cpe:/a:zz-planted-gap"], scripts={"zz-planted-tool": "x"})
    (run_dir / "ports.json").write_text(json.dumps(ports))
    (run_dir / "naabu.log").write_text("zz-planted-log\n")
    with open(tmp_path / "runs" / ui_fixture.SITE / "audit.jsonl", "a") as f:
        f.write(json.dumps({"ts": _stamp(25), "run": RUN, "result": "REFUSED", "tool": "zz-planted-tool",
                            "args": ["zz-planted-refused", ui_fixture.SCANNER_IP]}) + "\n")
    lan = make_app(lan=True)
    first = feed(lan)
    bodies = [first.text, feed(lan, "?since=" + "0" * 64).text, feed(lan, f"?since={first.json()['cursor']}").text]
    loop_text = feed(make_app()).text
    assert "zz-planted-tool" in loop_text and ui_fixture.SCANNER_IP in loop_text     # the analyst shape has them
    for text in bodies:
        for word in ("zz-planted", ui_fixture.SCANNER_IP, "naabu", "estimate_s", "versions.json", str(tmp_path)):
            assert word not in text, word
    lan_walk(first.json())


# -- SAFETY NEXT 162: the LAN feed's one stop flag ---------------------------------------------------------------------------

def test_next162_187_both_feeds_say_whether_the_stop_was_confirmed(tmp_path, make_app):
    """The loopback console marks a failed stop in the run folder (manager.STOP_MARKER); the LAN feed carries only whether that
    file is there, as `stop_unconfirmed`, a bool (no content, no path). SAFETY NEXT 187: the loopback feed carries it too (after a
    restart that marker is all that is left of the stop, so its pages hold that run by it). Each body's cursor changes with it, so
    a since= poll sees the flag land."""
    run_dir = plant_live(tmp_path, 5, state="stopped", stages=_stages(5))
    lan, local = make_app(lan=True), make_app()
    before, lbefore = feed(lan).json(), feed(local).json()
    assert before["stop_unconfirmed"] is False and lbefore["stop_unconfirmed"] is False
    (run_dir / manager_module.STOP_MARKER).write_bytes(b"")
    after = feed(lan, f"?since={before['cursor']}").json()
    assert after["stop_unconfirmed"] is True and after["cursor"] != before["cursor"] and after.get("unchanged") is not True
    lan_walk(after)
    lafter = feed(local, f"?since={lbefore['cursor']}").json()
    assert lafter["stop_unconfirmed"] is True and lafter.get("unchanged") is not True     # loopback: the flag lands on a poll too
    (run_dir / manager_module.STOP_MARKER).unlink()
    assert feed(local).json()["stop_unconfirmed"] is False
    assert feed(lan).json()["stop_unconfirmed"] is False


# -- feat/ui-live3 (Swayam 29 Nov): the running stage's live count (app/livestep.py; tests/test_livestep.py has the sources) ------

def test_the_live_snapshot_carries_the_running_stages_live_count_and_an_ended_or_lan_one_does_not(tmp_path):
    run_dir = plant_live(tmp_path, 1)                                         # ports running, hosts.json landed
    first = live_fixture.addresses(6)[0]
    (run_dir / "naabu.log").write_text(json.dumps({"ip": first, "port": 80}) + "\n" + json.dumps({"ip": first, "port": 443}) + "\n")
    s = snap(tmp_path, run_dir)
    assert s["live_step"] == {"stage": "ports", "done": 1, "of": 6, "unit": "devices", "now": [], "pct": None, "ports": 2}
    assert snap(tmp_path, run_dir, state="stopped")["live_step"] is None       # not live: no live count
    lan = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, live_status(run_dir), memo=FileMemo(),
                   sites_root=Path(tmp_path) / "sites", lan=True)
    assert lan["live_step"] is None                                           # never even read for the LAN
    assert "live_step" not in feedview.LAN_TOP


# -- Swayam 29 Nov 19:05 (build 5): Live's "Happening now" from the run's files (app/livestep.py events; tests/test_livestep_events.py) --

def test_the_live_snapshot_carries_happening_now_events_and_an_ended_or_lan_one_does_not(tmp_path, make_app):
    run_dir = plant_live(tmp_path, 1)                                         # ports running, hosts.json landed
    first = live_fixture.addresses(6)[0]
    (run_dir / "naabu.log").write_text(json.dumps({"ip": first, "port": 443, "timestamp": STARTED}) + "\n"
                                       + json.dumps({"ip": "198.51.100.9", "port": 80, "timestamp": STARTED}) + "\n")
    s = snap(tmp_path, run_dir)
    assert [(e["kind"], e["device"], e["ports"]) for e in s["live_events"]] == [("ports", first, [443])]   # a drawn device only
    assert snap(tmp_path, run_dir, state="stopped")["live_events"] is None   # not live: no live events
    lan = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, live_status(run_dir), memo=FileMemo(),
                   sites_root=Path(tmp_path) / "sites", lan=True)
    assert lan["live_events"] is None                                         # never even read for the LAN
    assert "live_events" not in feedview.LAN_TOP
    before = feed(make_app()).json()                                          # a new event moves the loopback cursor
    with open(run_dir / "naabu.log", "a") as f:
        f.write(json.dumps({"ip": first, "port": 22, "timestamp": STARTED}) + "\n")
    after = feed(make_app(), f"?since={before['cursor']}").json()
    assert after.get("unchanged") is not True and after["cursor"] != before["cursor"]
    assert "live_events" not in feed(make_app(lan=True)).json()
