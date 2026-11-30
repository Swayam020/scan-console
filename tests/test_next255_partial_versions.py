"""NEXT 255 (pen rulings 30 Nov: option A; held while a Stop is out or unconfirmed; the rebuild check): a Stop during the per-host
versions stage keeps what the hosts that finished read, and nothing else.
- Engine: a host is finished when its future is done, not cancelled, raised nothing and returned None (rc 0 and its XML clean),
  judged once the pool has shut down. Every other host's XML is deleted before versions.json is derived from the finished ones.
  Stopped is still raised, carrying counts {probed, finished, not_finished}. The stage stays "stopped" with the Stop's own reason,
  and the run is stopped by the guard's flag. The single-call path is unchanged (its one XML is cut mid-write).
- feedview: a stopped versions stage sends the services patch for its finished devices only, and only once the run ended stopped
  with the Stop confirmed (no stop-not-confirmed marker). Coverage words and the Stop's words are unchanged (NEXT 162's swap too),
  and nothing new reaches LAN.
- Rebuild: re-derives the same finished set (the unfinished hosts' files are gone).
Synthetic RFC 5737 addresses only; a fake guard, no tool runs."""
import json
import subprocess
import threading
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, lan_view, snapshot
from app.manager import STOP_MARKER
from helpers import FakeGuard, make_ctx, nmap_xml, xhost, xport
from scanengine.guard import Stopped
from scanengine.intensity import SCALE, TODAY
from scanengine.pipeline import run_pipeline
from scanengine.stages import StageResult, versions
from test_feedview_lan import _status
from test_l98_js_modules_parse import needs_node
from test_pipeline import new_state, ok, setup

A, B, C, D = "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"
NOT_FINISHED = "stopped before this host's read finished"


def write_ports(run_dir, table):
    (run_dir / "ports.json").write_text(json.dumps({ip: [{"port": p} for p in ps] for ip, ps in table.items()}))


def whole(ip, port, product="WidgetD", version="1.0"):
    return nmap_xml(xhost(ip, ports=xport(port, "http", product, version=version)))


def scripted(run_dir, guard, plan, gate=None):
    """One fake nmap call per host, by plan[ip]:
    ok            writes a whole XML, returns 0
    fail          returns 1 (a host failure before the Stop)
    stop-torn     writes half an XML, then the guard stops and the call raises Stopped (a kill mid-write)
    stop-whole    writes a whole XML, then raises Stopped (nmap done, its call stopped before it returned)
    late-ok       waits until a Stop was raised, then writes a whole XML and returns 0 (finishes during the shutdown)"""
    raised = gate or threading.Event()
    # deterministic order (16 slots: every host's call is in flight at once): a Stop fires only once every ok and fail host
    # returned, as a Stop pressed after those reads finished
    before = [ip for ip, w in plan.items() if w in ("ok", "fail")]
    returned, cond = set(), threading.Condition()

    def done(ip, rc):
        with cond:
            returned.add(ip)
            cond.notify_all()
        return rc

    def handler(tool, args, log):
        ip = next(a for a in args if a.startswith("192.0.2."))
        out = run_dir / args[args.index("-oX") + 1]
        port = int(args[args.index("-p") + 1].split(",")[0])
        what = plan[ip]
        if what == "late-ok":
            assert raised.wait(10)
            out.write_text(whole(ip, port))
            return 0
        if guard.stopped and what != "late-ok":         # the real guard refuses any call once stopped
            raise Stopped("run was stopped")
        if what == "ok":
            out.write_text(whole(ip, port))
            return done(ip, 0)
        if what == "fail":
            return done(ip, 1)
        with cond:
            assert cond.wait_for(lambda: returned >= set(before), timeout=10)
        text = whole(ip, port, product="TornD", version="6.6")
        out.write_text(text[:text.index('version="6.6"')] if what == "stop-torn" else text)
        guard.stopped = True
        raised.set()
        raise Stopped("run was stopped")
    return handler


def _stop_run(tmp_path, plan, intensity=SCALE):
    write_ports(tmp_path, {ip: [80 + i] for i, ip in enumerate(plan)})
    guard = FakeGuard(tmp_path)
    guard.handler = scripted(tmp_path, guard, plan)
    with pytest.raises(Stopped) as caught:
        versions.run(make_ctx(tmp_path, guard, intensity=intensity))
    vj = tmp_path / "versions.json"
    return caught.value, (json.loads(vj.read_text()) if vj.exists() else None)


# -- engine -----------------------------------------------------------------------------------------------------------------------
def test_red1_the_finished_hosts_are_kept_and_the_stop_is_still_raised(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "ok", B: "ok", C: "stop-torn", D: "ok"})
    assert set(got) == {A, B, D}
    assert C not in got
    counts = exc.counts
    assert counts["finished"] == sorted(got, key=lambda ip: tuple(map(int, ip.split("."))))
    assert counts["probed"] == len(got)
    assert {f["ip"] for f in counts["not_finished"]} == {A, B, C, D} - set(got)
    assert all(f["reason"] == NOT_FINISHED for f in counts["not_finished"])
    assert counts["fragile_skipped"] == 0                         # run()'s own counts ride along


@pytest.mark.parametrize("where", ["parse", "write"])
def test_red1b_a_derive_that_raises_never_replaces_the_stop(tmp_path, monkeypatch, where):
    """Pen line-read eb2f2ec7: derive() failing (a file that will not parse, a disk that will not write) must not turn the
    stopped stage into a failed one. The same Stop goes up; no versions.json is left (a half-written one is removed); every
    host reads not finished, with the reason in the counts."""
    real = versions.derive

    def broken(run_dir):
        if where == "write":
            (run_dir / "versions.json").write_text('{"192.0.2.')            # half a file, then the disk fails
            raise OSError("No space left on device")
        raise ValueError("not an nmap file")
    monkeypatch.setattr(versions, "derive", broken)
    exc, got = _stop_run(tmp_path, {A: "ok", B: "ok", C: "stop-torn"})
    assert type(exc) is Stopped and got is None
    assert exc.counts["finished"] == [] and exc.counts["probed"] == 0
    assert {f["ip"] for f in exc.counts["not_finished"]} == {A, B, C}
    assert exc.counts["derive_failed"].startswith("versions.json not written")
    assert ("OSError" if where == "write" else "ValueError") in exc.counts["derive_failed"]
    monkeypatch.setattr(versions, "derive", real)


def test_red2_the_stopped_hosts_files_are_gone_torn_or_whole(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "ok", B: "stop-whole", C: "stop-torn"})
    assert set(got) == {A}                                        # B's file was whole, but its call never returned: not finished
    left = sorted(p.name for p in (tmp_path / "versions").glob("*.xml"))
    assert left == [f"{A}.xml"], left
    assert "TornD" not in (tmp_path / "versions.json").read_text()


def test_red3_a_host_that_failed_before_the_stop_is_failed_not_finished(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "ok", B: "fail", C: "stop-torn"})
    assert set(got) == {A}
    assert exc.counts["failed"] == [{"ip": B, "reason": "nmap exited 1"}]
    assert B not in {f["ip"] for f in exc.counts["not_finished"]}
    assert not (tmp_path / "versions" / f"{B}.xml").exists()


def test_red4_a_host_that_finishes_during_the_shutdown_counts_by_its_own_result(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "stop-torn", B: "late-ok"})
    assert set(got) == {B} and exc.counts["finished"] == [B]


def test_red5_a_stop_before_any_host_finished_writes_no_versions_json(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "stop-torn", B: "stop-torn"})
    assert got is None and exc.counts["finished"] == [] and exc.counts["probed"] == 0
    assert not list((tmp_path / "versions").glob("*.xml"))


def test_red6_pin_the_single_call_path_is_unchanged_on_a_stop(tmp_path):
    write_ports(tmp_path, {A: [80], B: [81]})
    guard = FakeGuard(tmp_path)

    def handler(tool, args, log):
        (tmp_path / "versions.xml").write_text(whole(A, 80)[:60])
        guard.stopped = True
        raise Stopped("run was stopped")
    guard.handler = handler
    with pytest.raises(Stopped) as caught:
        versions.run(make_ctx(tmp_path, guard, intensity=TODAY))
    assert not (tmp_path / "versions.json").exists()
    assert getattr(caught.value, "counts", None) is None


# -- pipeline ---------------------------------------------------------------------------------------------------------------------
def test_red7_the_stage_is_stopped_with_the_stops_reason_and_its_counts_and_the_run_stops(tmp_path):
    run = setup(tmp_path)
    guard = FakeGuard(run)

    def stopped_versions(ctx):
        guard.stopped = True
        exc = Stopped("run was stopped")
        exc.counts = {"probed": 1, "finished": [A], "not_finished": [{"ip": B, "reason": NOT_FINISHED}], "failed": []}
        raise exc
    later = []
    state = run_pipeline(new_state(["discover", "ports", "versions", "smb", "web"]), make_ctx(run, guard), {},
                         {"discover": ok(), "ports": ok(), "versions": stopped_versions,
                          "smb": lambda ctx: later.append("smb") or StageResult("done"),
                          "web": lambda ctx: later.append("web") or StageResult("done")})
    v = state.stages["versions"]
    assert v.state == "stopped" and v.reason == Stopped.stage_reason
    assert v.counts["finished"] == [A] and v.counts["not_finished"] == [{"ip": B, "reason": NOT_FINISHED}]
    assert later == [] and state.state == "stopped"
    assert [state.stages[s].reason for s in ("smb", "web")] == ["run stopped before this stage"] * 2


def test_red8_pin_a_stage_that_returned_under_a_stop_still_stops_the_run(tmp_path):
    run = setup(tmp_path)
    guard = FakeGuard(run)

    def returned(ctx):
        guard.stopped = True
        return StageResult("partial", counts={"probed": 1})     # a bug that swallowed the Stop
    later = []
    state = run_pipeline(new_state(["discover", "ports", "versions", "smb"]), make_ctx(run, guard), {},
                         {"discover": ok(), "ports": ok(), "versions": returned,
                          "smb": lambda ctx: later.append("smb") or StageResult("done")})
    assert later == [] and state.state == "stopped" and state.stages["smb"].state == "stopped"


# -- feedview, analyst and LAN ----------------------------------------------------------------------------------------------------
FINISHED = ["192.0.2.10", "192.0.2.20"]                      # .1, .21 (+.22) and .110 were probed and did not finish; .200 fragile


def _stopped_in_versions(tmp_path, *, live=False, marker=False):
    """The full fixture as a Stop during versions leaves it: versions stopped with its finished hosts; the later scan stages
    stopped before they ran; vulns and analyse still ran, over the finished hosts' products only. The inventory keeps every
    device's products (more than a real run would hold) so the feedview gate is what is tested."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    raw = json.loads((run_dir / "run.json").read_text())
    st = raw["stages"]
    st["versions"].update(state="stopped", reason="stopped by user", counts={
        "probed": 2, "finished": FINISHED, "fragile_skipped": 1,
        "not_finished": [{"ip": ip, "reason": NOT_FINISHED} for ip in ("192.0.2.1", "192.0.2.21", "192.0.2.110")]})
    for n in ("smb", "web", "tls", "ssh", "wazuh"):
        if n in st:
            st[n].update(state="stopped", reason="run stopped before this stage", started=None, finished=None)
    raw["state"] = "running" if live else "stopped"
    (run_dir / "run.json").write_text(json.dumps(raw))
    vj = json.loads((run_dir / "vulns.json").read_text())
    vj["vulns"] = [r for r in vj["vulns"] if r["device"] in FINISHED]
    (run_dir / "vulns.json").write_text(json.dumps(vj))
    if marker:
        (run_dir / STOP_MARKER).write_text("")
    status = _status(run_dir)
    if live:
        status = {**(status or {}), "state": "running", "running": True}
    return run_dir, snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                             sites_root=run_dir.parents[2] / "sites")


def _services(snap):
    return {e["id"]: [p.get("product") for p in e["patch"]["ports"]] for e in snap["events"]
            if e.get("type") == "update" and e.get("what") == "services"}


def test_red9_analyst_services_only_for_the_finished_devices_and_the_stop_words_stay(tmp_path):
    _, snap = _stopped_in_versions(tmp_path)
    assert snap["run"]["state"] == "stopped"
    assert sorted(_services(snap)) == FINISHED
    assert snap["coverage"]["services"]["word"] == feedview.NOT_CHECKED
    assert snap["coverage"]["services"]["state"] == "stopped"


@pytest.mark.parametrize("live, marker", [(True, False), (False, True)], ids=["stop-out", "stop-unconfirmed"])
def test_red11_held_while_the_stop_is_out_or_unconfirmed(tmp_path, live, marker):
    _, snap = _stopped_in_versions(tmp_path, live=live, marker=marker)
    assert _services(snap) == {}                              # no finished host's products while the Stop is not done and confirmed
    lan = lan_view(snap)
    assert _services(lan) == {}
    if marker:
        assert lan["coverage"]["services"]["reason"] == feedview.UNCONFIRMED_REASON     # NEXT 162's swap kept


def test_red11b_lan_after_a_confirmed_stop_shows_the_finished_ones_with_the_stop_words(tmp_path):
    _, snap = _stopped_in_versions(tmp_path)
    lan = lan_view(snap)
    assert sorted(_services(lan)) == FINISHED
    assert lan["coverage"]["services"] == {"word": feedview.client_text(feedview.NOT_CHECKED),
                                           "reason": feedview.PLAIN_REASON["stopped"]}


def test_red12_pin_nothing_new_reaches_lan(tmp_path):
    _, snap = _stopped_in_versions(tmp_path)
    out = json.dumps(lan_view(snap))
    assert "not_finished" not in out and "finished\": [" not in out
    assert feedview.LAN_TOP == ("id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
                                "duration", "events", "totals", "coverage", "shape", "progress", "stop_unconfirmed")
    assert feedview.LAN_PATCH == ("role", "role_provisional", "ports", "names", "smb", "smb_signing", "http", "web", "tls_issues",
                                  "ssh", "wazuh", "wazuh_checked")
    assert feedview.LAN_PORT == ("port", "proto", "service", "product", "version")


def test_red12b_pin_a_stopped_versions_stage_without_a_finished_list_shows_nothing(tmp_path):
    run_dir, _ = _stopped_in_versions(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    for bad in (None, "192.0.2.10", [7, None], {}):                  # an old run, or a torn record: fails closed
        raw["stages"]["versions"]["counts"]["finished"] = bad
        (run_dir / "run.json").write_text(json.dumps(raw))
        snap = snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, _status(run_dir), memo=FileMemo(),
                        sites_root=run_dir.parents[2] / "sites")
        assert _services(snap) == {}, bad


# -- diff and rebuild -------------------------------------------------------------------------------------------------------------
def test_red13_pin_a_stopped_run_is_never_a_baseline():
    from scanengine.diff import _comparable
    from scanengine.run import RunState, StageState
    s = RunState(id="20261112_145000", range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                 scanner_ip="192.0.2.6", privileged=False,
                 stages={"versions": StageState(state="stopped", reason="stopped by user"), "analyse": StageState(state="done")})
    s.state = "stopped"
    assert _comparable(s) is False


def test_red14_derive_after_the_stop_gives_the_same_finished_set(tmp_path):
    """What a rebuild re-derives (cli.py: versions.derive when any versions/*.xml is there): the folder holds only the finished
    hosts' files, so the record is the Stop's own."""
    exc, got = _stop_run(tmp_path, {A: "ok", B: "stop-whole", C: "stop-torn"})
    before = (tmp_path / "versions.json").read_text()
    versions.derive(tmp_path)
    assert (tmp_path / "versions.json").read_text() == before and set(got) == {A}


# -- the pages (real feed.js and model.js) ----------------------------------------------------------------------------------------
FEED = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const M = await import(root + '/model.js');
const s = createFeed({ snapshot: JSON.parse(readFileSync(snapPath, 'utf8')) }).state;
console.log(JSON.stringify(Object.fromEntries([...s.devices.values()].map((v) =>
  [v.id, [M.deviceStatus(v, s), M.notCheckedWord(v, s), (v.ports || []).some((p) => p.product)]]))));
"""


def _pages(tmp_path, snap):
    from test_l98_js_modules_parse import NODE, NODE_BROKEN
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    (tmp_path / "h.mjs").write_text(FEED)
    path, env = NODE
    ui = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui").as_uri()
    r = subprocess.run([path, str(tmp_path / "h.mjs"), ui, str(tmp_path / "snap.json")], env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


UNF = "Not checked: the version check did not finish"


@needs_node
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_red10_a_finished_device_reads_checked_and_an_unfinished_one_did_not_finish(tmp_path, lan):
    _, snap = _stopped_in_versions(tmp_path)
    out = _pages(tmp_path, lan_view(snap) if lan else snap)
    for ip in FINISHED:
        assert out[ip][0] == "done" and out[ip][2] is True, (ip, out[ip])
    for ip in ("192.0.2.1", "192.0.2.21", "192.0.2.110"):
        assert out[ip] == ["not-checked", UNF, False], (ip, out[ip])
    assert out["192.0.2.200"][0] == "fragile"


@needs_node
@pytest.mark.parametrize("live, marker", [(True, False), (False, True)], ids=["stop-out", "stop-unconfirmed"])
def test_red10b_while_held_no_device_reads_checked_from_the_stopped_step(tmp_path, live, marker):
    _, snap = _stopped_in_versions(tmp_path, live=live, marker=marker)
    out = _pages(tmp_path, snap)
    assert not any(v[2] for v in out.values()), out              # no product on any page
