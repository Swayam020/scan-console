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
from node_timeout import NODE_TIMEOUT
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
    late-ok       writes a whole XML and returns 0 before the Stop (S4, review ac9e0d6a: the real guard raises once stopped);
                  its result check (nmap_problem) then blocks until the Stop's Future.cancel runs: it finishes during the shutdown
    mkdir-xml / mkdir-vj   as stop-torn, after making a directory versions/x.xml / versions.json (S5: a cleanup that raises)"""
    raised = gate or threading.Event()
    # deterministic order (16 slots: every host's call is in flight at once): a Stop fires only once every ok and fail host
    # returned, as a Stop pressed after those reads finished
    before = [ip for ip, w in plan.items() if w in ("ok", "fail", "late-ok")]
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
        if guard.stopped:                                # the real guard refuses any call once stopped (guard.py _run)
            raise Stopped("run was stopped")
        if what in ("ok", "late-ok"):
            out.write_text(whole(ip, port))
            return done(ip, 0)
        if what == "fail":
            return done(ip, 1)
        with cond:
            assert cond.wait_for(lambda: returned >= set(before), timeout=10)
        if what == "mkdir-xml":
            (out.parent / "x.xml").mkdir()
        if what == "mkdir-vj":
            (run_dir / "versions.json").mkdir()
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
    return caught.value, (json.loads(vj.read_text()) if vj.is_file() else None)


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


def test_red4_a_host_that_finishes_during_the_shutdown_counts_by_its_own_result(tmp_path, monkeypatch):
    """S4 (review ac9e0d6a): B's call returned 0 before the Stop; its result check is still running when the Stop lands and
    ends only after the Stop's Future.cancel, so B finishes during the pool's shutdown. Judged after the shutdown, B is
    finished; judged inside the `with` (the mutation M6), B's future is not done yet, every time (the check holds 0.5 s)."""
    import concurrent.futures
    import time
    cancelled = threading.Event()
    real_cancel, real_problem = concurrent.futures.Future.cancel, versions.nmap_problem

    def cancel(self):
        cancelled.set()
        return real_cancel(self)

    def problem(path, expected):
        if B in expected:
            assert cancelled.wait(10)
            time.sleep(0.5)
        return real_problem(path, expected=expected)
    monkeypatch.setattr(concurrent.futures.Future, "cancel", cancel)
    monkeypatch.setattr(versions, "nmap_problem", problem)
    exc, got = _stop_run(tmp_path, {A: "stop-torn", B: "late-ok"})
    assert cancelled.is_set()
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


def _stopped_in_versions(tmp_path, *, live=False, marker=False, window=False, all_rows=False, stop_held=False):
    """The full fixture as a Stop during versions leaves it: versions stopped with its finished hosts; the later scan stages
    stopped before they ran; vulns and analyse still ran, over the finished hosts' products only. The inventory keeps every
    device's products (more than a real run would hold) so the feedview gate is what is tested."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    raw = json.loads((run_dir / "run.json").read_text())
    st = raw["stages"]
    st["versions"].update(state="stopped", reason="authorised window ended" if window else "stopped by user", counts={
        "probed": 2, "finished": FINISHED, "fragile_skipped": 1,
        "not_finished": [{"ip": ip, "reason": NOT_FINISHED} for ip in ("192.0.2.1", "192.0.2.21", "192.0.2.110")]})
    for n in ("smb", "web", "tls", "ssh", "wazuh"):
        if n in st:
            st[n].update(state="stopped", reason="run stopped before this stage", started=None, finished=None)
    raw["state"] = "running" if live else "done" if window else "stopped"     # a window end leaves the run "done" (NEXT 281)
    (run_dir / "run.json").write_text(json.dumps(raw))
    vj = json.loads((run_dir / "vulns.json").read_text())
    if not all_rows:                                           # all_rows: rows for unfinished devices too (MUST-1's gate)
        vj["vulns"] = [r for r in vj["vulns"] if r["device"] in FINISHED]
    (run_dir / "vulns.json").write_text(json.dumps(vj))
    if marker:
        (run_dir / STOP_MARKER).write_text("")
    status = _status(run_dir)
    if live:
        status = {**(status or {}), "state": "running", "running": True}
    kw = {"stop_held": True} if stop_held else {}
    return run_dir, snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                             sites_root=run_dir.parents[2] / "sites", **kw)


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
                                "duration", "events", "totals", "coverage", "shape", "progress", "stop_unconfirmed",
                                "not_exact_recorded")   # NEXT 278's one bool (a4a0ccc5), on feat/ui-tonight before 255 landed
    assert feedview.LAN_PATCH == ("role", "role_provisional", "unknown_why", "ports", "names", "smb", "smb_signing", "http", "web",
                                  "tls_issues", "ssh", "wazuh", "wazuh_checked", "seen")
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
                       timeout=NODE_TIMEOUT)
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


# -- review ac9e0d6a round ------------------------------------------------------------------------------------------------------
HELD = [dict(live=True), dict(marker=True), dict(window=True), dict(stop_held=True)]
HELD_IDS = ["stop-out", "stop-unconfirmed", "window-end", "manager-stopping"]


def _vuln_devices(snap):
    return [e["row"]["device"] for e in snap["events"] if e.get("type") == "vuln"]


@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must1_no_vuln_row_and_no_count_while_held(tmp_path, held, lan):
    """MUST-1 (P5): a stopped versions stage sends no CVE row, and counts none, for a device that got no services patch."""
    _, snap = _stopped_in_versions(tmp_path, all_rows=True, **held)
    out = lan_view(snap) if lan else snap
    assert _services(out) == {}
    assert _vuln_devices(out) == []
    assert not out["totals"]["matches"], out["totals"]


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must1_after_a_confirmed_stop_rows_only_for_the_finished_devices(tmp_path, lan):
    _, mixed = _stopped_in_versions(tmp_path / "a", all_rows=True)
    _, clean = _stopped_in_versions(tmp_path / "b")
    assert set(_vuln_devices(mixed)) - set(FINISHED) == set()
    assert _vuln_devices(mixed) and sorted(_vuln_devices(mixed)) == sorted(_vuln_devices(clean))
    if lan:
        mixed, clean = lan_view(mixed), lan_view(clean)
    assert mixed["totals"] == clean["totals"]


@needs_node
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must1_p5b_no_device_reads_done_while_held(tmp_path, held, lan):
    _, snap = _stopped_in_versions(tmp_path, all_rows=True, **held)
    out = _pages(tmp_path, lan_view(snap) if lan else snap)
    for ip in FINISHED + ["192.0.2.1", "192.0.2.21", "192.0.2.110"]:
        assert out[ip][0] != "done" and out[ip][2] is False, (ip, out[ip])


# MUST-2: Appendix B says the list is partial when the versions step stopped
def _appendix_b(rows, step):
    """NEXT 168 R1 (v1 retired): v2's Annex B, rendered whole from a synthetic context with these rows and this step."""
    import re
    import tempfile
    import test_report_context as trc
    from scanengine.report import render_annex
    from scanengine.site import load_site
    tmp = Path(tempfile.mkdtemp())
    trc.make_site(tmp)
    ctx = trc.build_ctx(tmp, load_site(trc.SITE, root=tmp))
    ctx["appendix_versions"], ctx["versions_step"] = rows, step
    sec = re.search(r'<section[^>]*id="annex-b".*?(?=<section|</body>)', render_annex(ctx), re.S).group(0)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", sec)).strip()


ROW = {"id": "192.0.2.10", "port": 80, "proto": "tcp", "service": "http", "product": "WidgetD 1.0"}
# review cc5b300f (d): N counts every finished host, and one with no product is not in the table
PARTIAL_B = "2 hosts finished before the scan stopped (those with a product or a CPE are listed); 3 were not checked."


@pytest.mark.parametrize("reason", ["stopped by user", "authorised window ended"])
def test_must2_appendix_b_says_only_the_finished_hosts_are_listed(reason):
    text = _appendix_b([ROW], {"state": "stopped", "reason": reason, "finished": 2, "not_finished": 3})
    assert PARTIAL_B in text and "WidgetD 1.0" in text


def test_must2_pin_a_done_step_has_no_partial_line_and_no_rows_keeps_its_words():
    assert "finished before the scan stopped" not in _appendix_b([ROW], {"state": "done", "reason": None, "finished": None,
                                                                    "not_finished": None})
    empty = _appendix_b([], {"state": "stopped", "reason": "stopped by user", "finished": 0, "not_finished": 3})
    assert "finished before the scan stopped" not in empty and "did not finish" in empty


def test_must2_versions_step_carries_the_stop_counts():
    from scanengine import report
    from scanengine.run import RunState, StageState
    s = RunState(id="20261112_145000", range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                 scanner_ip="192.0.2.6", privileged=False, stages={"versions": StageState(
                     state="stopped", reason="stopped by user",
                     counts={"finished": FINISHED, "not_finished": [{"ip": "192.0.2.1", "reason": NOT_FINISHED}]})})
    assert report._versions_step(s) == {"state": "stopped", "reason": "stopped by user", "finished": 2, "not_finished": 1}
    s.stages["versions"].counts = {"finished": "192.0.2.10", "not_finished": None}        # a torn record: no number
    assert report._versions_step(s)["finished"] is None and report._versions_step(s)["not_finished"] is None
    s.stages.pop("versions")
    assert report._versions_step(s) == {"state": "absent", "reason": None, "finished": None, "not_finished": None}


def test_must2_without_a_count_the_listed_hosts_are_counted():
    text = _appendix_b([ROW, {**ROW, "port": 443}, {**ROW, "id": "192.0.2.20"}],
                       {"state": "stopped", "reason": "stopped by user", "finished": None, "not_finished": None})
    assert "2 hosts finished before the scan stopped (those with a product or a CPE are listed)." in text
    one = _appendix_b([ROW], {"state": "stopped", "reason": "stopped by user", "finished": 1, "not_finished": 1})
    assert "1 host finished before the scan stopped (those with a product or a CPE are listed); 1 was not checked." in one


# S3: the finished lists are address lists: no reader prints them
def test_s3_finished_lists_are_never_printed():
    import ipaddress
    from jinja2 import Environment
    from app import views
    from scanengine.run import COUNTS_NOT_SHOWN
    hosts = [str(ipaddress.IPv4Address("198.51.100.0") + i) for i in range(1, 255)] + \
            [str(ipaddress.IPv4Address("203.0.113.0") + i) for i in range(1, 255)] + \
            [str(ipaddress.IPv4Address("192.0.2.0") + i) for i in range(1, 9)]            # 516 RFC 5737 hosts
    counts = {"probed": 258, "finished": hosts[:258], "not_finished": [{"ip": ip, "reason": NOT_FINISHED} for ip in hosts[258:]],
              "failed_hosts": 0, "failed": [], "fragile_skipped": 0}
    assert {"finished", "not_finished"} <= set(COUNTS_NOT_SHOWN)
    src = (Path(__file__).resolve().parents[1] / "scanengine" / "templates" / "report-main.html").read_text()   # 168 R1: v2 p8
    start = src.index("{% macro counts_cell")
    end = src.index("{%- endmacro %}", start) + len("{%- endmacro %}")
    from scanengine.report import count_cell
    env = Environment()
    env.filters["count_cell"] = lambda kv: count_cell(*kv)          # NEXT 507: the cell prints client words through report.count_cell
    cell = env.from_string(src[start:end] + "{{ counts_cell(c) }}").render(c=counts, counts_not_shown=COUNTS_NOT_SHOWN)
    shown = json.dumps({k: v for k, v in counts.items() if k not in COUNTS_NOT_SHOWN})       # analyst.py's S: fact filter
    for text in (views.counts_text(counts), cell, shown):
        assert not any(h in text for h in hosts), text[:200]
        assert len(text) < 400


# S5: a cleanup that raises never replaces the Stop
def test_s5_p3a_a_directory_named_x_xml_never_replaces_the_stop(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "ok", C: "mkdir-xml"})
    assert type(exc) is Stopped and got is None
    assert not (tmp_path / "versions" / f"{C}.xml").exists()                # the torn file is still deleted
    assert exc.counts["finished"] == [] and {f["ip"] for f in exc.counts["not_finished"]} == {A, C}
    assert exc.counts["cleanup_failed"].startswith("not every unfinished host's file could be deleted")


def test_s5_p3b_a_directory_named_versions_json_never_replaces_the_stop(tmp_path):
    exc, got = _stop_run(tmp_path, {A: "ok", C: "mkdir-vj"})
    assert type(exc) is Stopped
    assert exc.counts["finished"] == [] and exc.counts["derive_failed"].startswith("versions.json not written")


def test_s5_any_failure_in_the_classification_still_raises_the_stop(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("anything at all")
    monkeypatch.setattr(versions, "_keep_finished", boom)
    exc, got = _stop_run(tmp_path, {A: "ok", C: "stop-torn"})
    assert type(exc) is Stopped and got is None
    assert exc.counts["finished"] == [] and {f["ip"] for f in exc.counts["not_finished"]} == {A, C}
    assert exc.counts["cleanup_failed"] == "the Stop's results could not be sorted: RuntimeError"
    # review cc5b300f (c): a host that never started is not "its read finished": one label true of every host
    assert {f["reason"] for f in exc.counts["not_finished"]} == {versions.NOT_SORTED}
    assert "finished" not in versions.NOT_SORTED.replace("whether its read finished", "")


def test_s5_a_whole_xml_of_an_unfinished_host_that_will_not_delete_derives_nothing(tmp_path, monkeypatch):
    """Review cc5b300f (c), mutation R7: C's call wrote a whole, parseable XML and was stopped before it returned; deleting it
    raises OSError. derive reads every file in the folder, so nothing is derived: A's finished read is not recorded either."""
    real = Path.unlink

    def unlink(self, *a, **k):
        if self.name == f"{C}.xml":
            raise OSError("Operation not permitted")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "unlink", unlink)
    exc, got = _stop_run(tmp_path, {A: "ok", C: "stop-whole"})
    assert type(exc) is Stopped and got is None                       # C's TornD product never reaches versions.json
    assert (tmp_path / "versions" / f"{C}.xml").is_file()
    assert exc.counts["finished"] == [] and exc.counts["probed"] == 0
    assert {(f["ip"], f["reason"]) for f in exc.counts["not_finished"]} == {(A, versions.NOT_RECORDED), (C, NOT_FINISHED)}
    assert exc.counts["cleanup_failed"] == "not every unfinished host's file could be deleted: versions.json not written"


# S6 (review cc5b300f: the run-exact facts web_runs._held reads): on loopback, this run's stop still out
# (manager.stop_out), a failed stop of this run (manager.failed_stop), or this console's own live run whose stop said
# not_stopped (the own slot's stop_failed) holds too, before run.json or the marker say so; another run's does not
OTHER = ("other", "20261130_000000")


def _s6_body(tmp_path, *, out=(), failed=(), own_failed=False, broken=False):
    from fastapi.testclient import TestClient
    from app.main import create_app
    run_dir, _ = _stopped_in_versions(tmp_path, all_rows=True)
    site, run_id = run_dir.parent.name, run_dir.name
    here = {"this": (site, run_id), "other": OTHER}
    app = create_app(run_dir.parents[1], run_dir.parents[2] / "sites", port=8765)
    m = app.state.manager
    if broken:
        def boom(*a, **k):
            raise RuntimeError("lock trouble")
        m.stop_out = boom
    else:
        m.stop_out = lambda s, r: (s, r) in {here[w] for w in out}
    m.failed_stop = lambda s, r: "tool left running" if (s, r) in {here[w] for w in failed} else None
    if own_failed:
        m.active = lambda: (site, run_id)
        m.quickstart_phase = lambda: {"phase": "running", "here": True, "kind": "scan", "site": site, "run_id": run_id,
                                      "stopping": False, "stop_failed": True}
    body = TestClient(app, base_url="http://127.0.0.1:8765").get(f"/api/runs/{site}/{run_id}/feed").json()
    return body.get("snapshot", body)


@pytest.mark.parametrize("kw, held", [
    (dict(out=["this"]), True),
    (dict(failed=["this"]), True),
    (dict(own_failed=True), True),
    (dict(out=["other"]), False),
    (dict(failed=["other"]), False),
    (dict(), False),
], ids=["stop-out", "failed-stop", "own-stop-failed", "other-run-out", "other-run-failed", "no-stop"])
def test_s6_the_feed_holds_while_the_manager_reports_this_runs_stop(tmp_path, kw, held):
    snap = _s6_body(tmp_path, **kw)
    if held:
        assert _services(snap) == {} and _vuln_devices(snap) == []
    else:
        assert sorted(_services(snap)) == FINISHED and set(_vuln_devices(snap)) <= set(FINISHED)


def test_s6_a_manager_that_cannot_be_read_holds(tmp_path):
    assert _services(_s6_body(tmp_path, broken=True)) == {}


def test_s6_reads_the_run_exact_facts_not_the_phase():
    src = (Path(__file__).resolve().parents[1] / "app" / "web_ui.py").read_text()
    body = src[src.index("def _stop_held"):]
    body = body[:body.index("\ndef ")]
    assert "stop_out(site, run_id)" in body and "_stop_failed(c, site, run_id)" in body and "quickstart_phase" not in body


# pen 30 Nov (after round 1): while the hold is active the vulns coverage word follows it, never "checked"
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_vulns_coverage_follows_the_hold(tmp_path, held, lan):
    _, snap = _stopped_in_versions(tmp_path, all_rows=True, **held)
    out = lan_view(snap) if lan else snap
    assert out["coverage"]["vulns"] == out["coverage"]["services"], out["coverage"]
    assert out["coverage"]["vulns"]["word"] != (feedview.client_text(feedview.CHECKED) if lan else feedview.CHECKED)


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_vulns_coverage_after_a_confirmed_stop_reads_checked(tmp_path, lan):
    _, snap = _stopped_in_versions(tmp_path, all_rows=True)
    out = lan_view(snap) if lan else snap
    assert out["coverage"]["vulns"]["word"] == (feedview.client_text(feedview.CHECKED) if lan else feedview.CHECKED)


# -- review cc5b300f MUST-A (pen ruling: the hold covers findings) ------------------------------------------------------------
# While the Stop is held, for a device not in v_patched (every device, while held), no finding hit whose rule uses a vuln_* or
# product_regex condition is sent or counted, and no role patch from a product_regex role. Once the Stop is confirmed, as today.
def _findings(snap):
    return {e["finding"]["rule"]: [h["id"] for h in e["finding"]["devices"]] for e in snap["events"] if e.get("type") == "finding"}


def _roles(snap):
    return {e["id"]: e["patch"]["role"] for e in snap["events"] if e.get("type") == "update" and e.get("what") == "role"}


def _windows_role(run_dir, device="192.0.2.20"):
    inv = json.loads((run_dir / "inventory.json").read_text())
    for d in inv:
        if d["id"] == device:
            d["role"] = "windows"                     # rules.yml's product_regex role
    (run_dir / "inventory.json").write_text(json.dumps(inv))


def _resnap(run_dir, *, live=False, stop_held=False):
    status = _status(run_dir)
    if live:
        status = {**(status or {}), "state": "running", "running": True}
    return snapshot(run_dir.parents[1], run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                    sites_root=run_dir.parents[2] / "sites", stop_held=stop_held)


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_must_a_no_vuln_or_product_finding_while_held(tmp_path, held, lan):
    run_dir, snap = _stopped_in_versions(tmp_path, **held)
    out = lan_view(snap) if lan else snap
    got = _findings(out)
    assert "vuln-kev-banner" not in got, got                   # the finding said "see the CVE section", which is empty
    # review 2cd2bf2c..2f6613f0 r4 MUST: smb_signing is versions data on a Stop in versions (smb2-security-mode; smb stopped)
    assert "smb-signing-not-required" not in got, got
    assert set(got) == {"tls-legacy-protocol"}                 # a rule on data no stopped step wrote: unchanged
    assert out["totals"]["findings"] == len(got) == 1


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_must_a_no_product_role_while_held(tmp_path, held, lan):
    run_dir, _ = _stopped_in_versions(tmp_path, **held)
    _windows_role(run_dir)
    snap = _resnap(run_dir, live=held.get("live", False), stop_held=held.get("stop_held", False))
    out = lan_view(snap) if lan else snap
    roles = _roles(out)
    assert "192.0.2.20" not in roles, roles                     # a product-based role, held
    assert roles.get("192.0.2.21") == "linux"                    # a ports-based role still goes out


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must_a_a_confirmed_stop_sends_them_as_today(tmp_path, lan):
    run_dir, _ = _stopped_in_versions(tmp_path)
    _windows_role(run_dir)
    snap = _resnap(run_dir)
    out = lan_view(snap) if lan else snap
    assert _findings(out)["vuln-kev-banner"] == ["192.0.2.20"] and out["totals"]["findings"] == 3
    assert _roles(out)["192.0.2.20"] == "windows"


def test_must_a_a_rule_it_cannot_judge_is_held(tmp_path):
    """Fail closed: a finding whose rule is not in today's rules (an edited site file), or rules that will not load, is held."""
    run_dir, _ = _stopped_in_versions(tmp_path, marker=True)
    fj = json.loads((run_dir / "findings.json").read_text())
    rows = fj["findings"] if isinstance(fj, dict) else fj
    rows.append({"rule": "gone-from-the-rules", "severity": "low", "title": "t", "action": "a",
                 "devices": [{"id": "192.0.2.10", "name": ""}]})
    (run_dir / "findings.json").write_text(json.dumps(fj))
    got = _findings(_resnap(run_dir))
    assert "gone-from-the-rules" not in got and "vuln-kev-banner" not in got
    site_dir = run_dir.parents[2] / "sites" / run_dir.parent.name
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "rules.yml").write_text("rules: [ {id: x\n")                # not YAML
    snap = _resnap(run_dir)
    assert _findings(snap) == {} and snap["totals"]["findings"] == 0      # nothing can be judged: every hit held


# -- review cc5b300f SHOULD: the loopback host page follows the same hold -------------------------------------------------------
def _host_page(tmp_path, *, lan=False, out=False, page="hosts/192.0.2.20", raw=False, **held):
    import re
    from fastapi.testclient import TestClient
    from app.main import create_app
    run_dir, _ = _stopped_in_versions(tmp_path, **held)
    inv = json.loads((run_dir / "inventory.json").read_text())
    for d in inv:                       # web, tls and ssh were stopped before they ran: a real run holds none of their data
        for k in ("http", "web", "tls_issues", "ssh"):
            d.pop(k, None)
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    site, run_id = run_dir.parent.name, run_dir.name
    app = create_app(run_dir.parents[1], run_dir.parents[2] / "sites",
                     **({"lan_addr": "192.0.2.50", "lan_password": "pw", "port": 8765} if lan else {"port": 8765}))
    if out:
        app.state.manager.stop_out = lambda s, r: (s, r) == (site, run_id)
    c = TestClient(app, base_url="http://192.0.2.50:8765" if lan else "http://127.0.0.1:8765")
    if lan:
        c.auth = ("x", "pw")
    r = c.get(f"/runs/{site}/{run_id}/{page}")
    if raw:
        return r.status_code, r.text
    return r.status_code, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r.text))


@pytest.mark.parametrize("held", [dict(live=True), dict(marker=True), dict(window=True), dict(out=True)],
                         ids=["stop-out-run", "stop-unconfirmed", "window-end", "manager-stop-out"])
def test_host_page_holds_cves_and_products_while_held(tmp_path, held):
    import re
    status, text = _host_page(tmp_path, **held)
    assert status == 200
    assert not re.search(r"CVE-\d{4}-\d+", text), text[:400]
    assert not any(p in text for p in ("nginx", "OpenSSH")), text[:400]
    assert "wait until the stop is confirmed" in text
    assert "vuln-kev-banner" not in text and "Known-exploited" not in text


def test_host_page_shows_them_once_the_stop_is_confirmed(tmp_path):
    import re
    status, text = _host_page(tmp_path)
    assert status == 200 and re.search(r"CVE-\d{4}-\d+", text) and ("nginx" in text or "OpenSSH" in text)


def test_host_page_pin_lan_has_no_host_page(tmp_path):
    assert _host_page(tmp_path, lan=True, marker=True)[0] == 404


# -- review fb8f15f0 round 4 (critical-reviewer CHANGES; pen 30 Nov) ---------------------------------------------------------------
# MUST-A2: a role a held condition gives (product_regex, vuln_*, and now name_regex: names come from versions.json's nbstat,
# rdp-ntlm-info and ssl-cert) is held, and so is every rule whose role_in names a held role (windows-no-agent, tier0-no-agent,
# agent-not-reporting, rdp-on-vault) and every name_regex rule (anydesk).
def _add_findings(run_dir, rows):
    fj = json.loads((run_dir / "findings.json").read_text())
    (fj["findings"] if isinstance(fj, dict) else fj).extend(rows)
    (run_dir / "findings.json").write_text(json.dumps(fj))


def _set_device(run_dir, device, **fields):
    inv = json.loads((run_dir / "inventory.json").read_text())
    for d in inv:
        if d["id"] == device:
            d.update(fields)
    (run_dir / "inventory.json").write_text(json.dumps(inv))


ROLE_RULE_ROWS = [
    {"rule": "windows-no-agent", "severity": "info", "title": "t", "action": "a", "devices": [{"id": "192.0.2.20", "name": ""}]},
    {"rule": "tier0-no-agent", "severity": "high", "title": "t", "action": "a", "devices": [{"id": "192.0.2.21", "name": ""}]},
]


def _role_rule_run(tmp_path, held):
    run_dir, _ = _stopped_in_versions(tmp_path, **held)
    _set_device(run_dir, "192.0.2.20", role="windows")                       # product_regex role
    _set_device(run_dir, "192.0.2.21", role="pam-vault", names={"netbios": "VAULT-PSM01", "rdp": None, "tls": []})
    _add_findings(run_dir, ROLE_RULE_ROWS)
    return run_dir, _resnap(run_dir, live=held.get("live", False), stop_held=held.get("stop_held", False))


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_must_a2_rules_on_a_held_role_and_name_roles_are_held(tmp_path, held, lan):
    _, snap = _role_rule_run(tmp_path, held)
    out = lan_view(snap) if lan else snap
    got = _findings(out)
    assert "windows-no-agent" not in got and "tier0-no-agent" not in got, got
    assert out["totals"]["findings"] == len(got) == 1                         # tls-legacy only (smb-signing held, r4)
    roles = _roles(out)
    assert "192.0.2.20" not in roles and "192.0.2.21" not in roles, roles    # windows (product) and pam-vault (name) held


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must_a2_a_confirmed_stop_sends_the_finished_devices_ones(tmp_path, lan):
    _, snap = _role_rule_run(tmp_path, {})
    out = lan_view(snap) if lan else snap
    got = _findings(out)
    assert got["windows-no-agent"] == ["192.0.2.20"] and got["tier0-no-agent"] == ["192.0.2.21"]
    assert _roles(out)["192.0.2.20"] == "windows"


def test_must_a2_the_sets_follow_role_dependencies_and_name_rules(tmp_path):
    from app.feedview import _rules_without_products
    safe, safe_roles = _rules_without_products(tmp_path / "sites", "lab")
    for rule in ("windows-no-agent", "tier0-no-agent", "agent-not-reporting", "rdp-on-vault", "anydesk", "vuln-kev-banner",
                 "smb-signing-not-required"):
        assert rule not in safe, rule
    for rule in ("tls-legacy-protocol", "printer-on-lan", "camera-on-lan", "rdp-exposed", "vnc-exposed"):
        assert rule in safe, rule
    for role in ("windows", "pam-vault", "jump-server"):
        assert role not in safe_roles, role
    assert {"linux", "printer", "camera", "domain-controller", "apple-mobile", "unknown"} <= safe_roles   # 332: not held


def test_must_a2_a_site_role_rule_on_a_held_role_holds_its_role_too(tmp_path):
    """A role rule whose role_in names a held role gives a held role (followed until nothing changes)."""
    from app.feedview import _rules_without_products
    site = tmp_path / "sites" / "lab"
    site.mkdir(parents=True)
    (site / "rules.yml").write_text("roles:\n  - role: win-server\n    when: { role_in: [windows], ports_any: [3389] }\n"
                                    "rules:\n  - id: win-server-rule\n    severity: low\n    title: t\n    action: a\n"
                                    "    when: { role_in: [win-server] }\n")
    safe, safe_roles = _rules_without_products(tmp_path / "sites", "lab")
    if not safe and not safe_roles:
        pytest.skip("this rules layer does not accept role_in on a role rule")
    assert "win-server" not in safe_roles and "win-server-rule" not in safe


# MUST-B: while held (and for any device not in v_patched once versions stopped), a diff entry names no product or service.
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_must_b_no_product_in_a_diff_entry_while_held(tmp_path, held, lan):
    run_dir, _ = _stopped_in_versions(tmp_path, **held)
    (run_dir / "diff.json").write_text(json.dumps({"previous": "20261129_100000", "new": [], "gone": [], "agents": None,
                                                   "changes": [{"device": "192.0.2.20", "opened": [22], "closed": [80]},
                                                               {"device": "192.0.2.21", "opened": [8080], "closed": []}]}))
    snap = _resnap(run_dir, live=held.get("live", False), stop_held=held.get("stop_held", False))
    out = lan_view(snap) if lan else snap
    (diff,) = [e["diff"] for e in out["events"] if e.get("type") == "diff"]
    entries = [p for c in diff["changes"] for p in c["opened"] + c["closed"]]
    assert [p["port"] for p in entries] == [22, 80, 8080]
    assert all(p.get("product") is None for p in entries), entries
    assert not any(w in json.dumps(diff) for w in ("OpenSSH", "nginx", "Tomcat"))


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_must_b_a_confirmed_stop_names_products_only_for_the_finished_devices(tmp_path, lan):
    run_dir, _ = _stopped_in_versions(tmp_path)
    (run_dir / "diff.json").write_text(json.dumps({"previous": "20261129_100000", "new": [], "gone": [], "agents": None,
                                                   "changes": [{"device": "192.0.2.20", "opened": [22], "closed": []},
                                                               {"device": "192.0.2.21", "opened": [8080], "closed": []}]}))
    out = lan_view(_resnap(run_dir)) if lan else _resnap(run_dir)
    (diff,) = [e["diff"] for e in out["events"] if e.get("type") == "diff"]
    by = {c["id"]: c["opened"][0].get("product") for c in diff["changes"]}
    assert by == {"192.0.2.20": "OpenSSH", "192.0.2.21": None}


# SHOULD-1: while held, a finding hit names no device (the name comes from versions' nbstat, rdp and cert reads).
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_should1_hit_names_are_blank_while_held(tmp_path, held, lan):
    run_dir, snap = _stopped_in_versions(tmp_path, **held)
    out = lan_view(snap) if lan else snap
    hits = [h for e in out["events"] if e.get("type") == "finding" for h in e["finding"]["devices"]]
    assert hits and all(not h.get("name") for h in hits), hits
    assert "DC01" not in json.dumps([e for e in out["events"] if e.get("type") == "finding"])


def test_should1_a_confirmed_stop_keeps_the_hit_names(tmp_path):
    _, snap = _stopped_in_versions(tmp_path)
    hits = {h["id"]: h["name"] for e in snap["events"] if e.get("type") == "finding" for h in e["finding"]["devices"]}
    assert hits["192.0.2.10"] == "DC01"


# SHOULD-2: the loopback host page holds names, the port's service name, a held role and the identity evidence too.
@pytest.mark.parametrize("held", [dict(live=True), dict(marker=True), dict(window=True), dict(out=True)],
                         ids=["stop-out-run", "stop-unconfirmed", "window-end", "manager-stop-out"])
def test_should2_host_page_holds_names_service_role_and_evidence(tmp_path, held, monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        _set_device(run_dir, "192.0.2.20", role="pam-vault",
                    names={"netbios": "VAULT-PSM01", "rdp": "VAULT-PSM01", "tls": ["intranet.example.org"]},
                    evidence=["192.0.2.20 / 192.0.2.23: same certificate intranet.example.org"])
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)
    status, text = _host_page(tmp_path, **held)
    assert status == 200
    for word in ("VAULT-PSM01", "intranet.example.org", "pam-vault", "ssl/http", "192.0.2.23"):
        assert word not in text, word


def test_should2_host_page_shows_them_once_the_stop_is_confirmed(tmp_path, monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        _set_device(run_dir, "192.0.2.20", role="pam-vault",
                    names={"netbios": "VAULT-PSM01", "rdp": "VAULT-PSM01", "tls": ["intranet.example.org"]})
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)
    status, text = _host_page(tmp_path)
    assert status == 200 and "VAULT-PSM01" in text and "ssl/http" in text



# -- review 2f6613f0 r4 (critical-reviewer CHANGES) ----------------------------------------------------------------------------------
def test_r4_the_hold_is_an_allow_list_and_every_condition_is_in_exactly_one_set():
    """A condition is safe only when named in SAFE_CONDITIONS (data no stopped step after ports wrote, or the smb/tls/ssh/wazuh
    stages' own); every other one, and any condition added later, is held (fails closed). role_in is judged by the roles."""
    from app import feedview
    from scanengine import rules
    assert feedview.SAFE_CONDITIONS == {"ports_all", "ports_any", "ports_none", "ports_only", "mac_private", "vendor_regex",
                                        "vendor_not_regex", "wazuh", "wazuh_status", "smbv1", "smb_dc", "tls_ids_any",
                                        "tls_severity_at_least", "ssh_fail"}
    # ports_none: NEXT 315; ports_only, mac_private: NEXT 332; vendor_not_regex: NEXT 494 r1 (same OUI data as vendor_regex)
    assert "smb_signing" in feedview.HELD_CONDITIONS and "name_regex" in feedview.HELD_CONDITIONS
    for key in rules.ROLE_CONDITIONS - {"role_in"}:            # every condition a role or finding rule may carry
        assert (key in feedview.SAFE_CONDITIONS) != (key in feedview.HELD_CONDITIONS), key
    assert feedview._held_by({"a_condition_added_later": 1}, set()) is True


@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("held", HELD, ids=HELD_IDS)
def test_r4_a_finished_hosts_smb_signing_finding_is_held(tmp_path, held, lan):
    run_dir, _ = _stopped_in_versions(tmp_path, **held)
    _set_device(run_dir, "192.0.2.20", smb_signing="not-required", smb=None)
    _add_findings(run_dir, [{"rule": "smb-signing-not-required", "severity": "medium", "title": "t", "action": "a",
                             "devices": [{"id": "192.0.2.20", "name": ""}]},
                            {"rule": "rdp-exposed", "severity": "medium", "title": "t", "action": "a",
                             "devices": [{"id": "192.0.2.20", "name": ""}]}])
    snap = _resnap(run_dir, live=held.get("live", False), stop_held=held.get("stop_held", False))
    out = lan_view(snap) if lan else snap
    got = _findings(out)
    assert "smb-signing-not-required" not in got and got.get("rdp-exposed") == ["192.0.2.20"], got   # ports-only control
    assert out["totals"]["findings"] == len(got)


@pytest.mark.parametrize("held", [dict(live=True), dict(marker=True), dict(window=True), dict(out=True)],
                         ids=["stop-out-run", "stop-unconfirmed", "window-end", "manager-stop-out"])
def test_r4_host_page_holds_smb_signing(tmp_path, held, monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        _set_device(run_dir, "192.0.2.20", smb_signing="not-required", smb=None)
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)
    status, text = _host_page(tmp_path, **held)
    assert status == 200 and "not-required" not in text


def test_r4_host_page_shows_smb_signing_once_the_stop_is_confirmed(tmp_path, monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        _set_device(run_dir, "192.0.2.20", smb_signing="not-required", smb=None)
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)
    status, text = _host_page(tmp_path)
    assert status == 200 and "not-required" in text



# r4 SHOULD-2 (pen ruling b): the pages one click from the host page show only the notice while held, through one shared check
HELD_PAGE = [dict(live=True), dict(marker=True), dict(window=True), dict(out=True)]
HELD_PAGE_IDS = ["stop-out-run", "stop-unconfirmed", "window-end", "manager-stop-out"]
NOTICE = "Held until the stop is confirmed"


@pytest.mark.parametrize("page", ["hosts", "findings", "unclassified"])
@pytest.mark.parametrize("held", HELD_PAGE, ids=HELD_PAGE_IDS)
def test_r4_hosts_table_and_findings_page_show_only_the_notice_while_held(tmp_path, held, page):
    import re
    status, text = _host_page(tmp_path, page=page, **held)
    assert status == 200 and NOTICE in text, text[:400]
    for leak in ("VAULT-PSM01", "nginx", "OpenSSH", "pam-vault", "Known-exploited", "SMB signing", "192.0.2.20"):
        assert leak not in text, (leak, text[:400])
    assert not re.search(r"CVE-\d{4}-\d+", text)


@pytest.mark.parametrize("page", ["hosts", "findings", "unclassified"])
def test_r4_hosts_table_and_findings_page_once_the_stop_is_confirmed(tmp_path, page):
    status, text = _host_page(tmp_path, page=page)
    assert status == 200 and NOTICE not in text
    if page != "unclassified":
        assert ("192.0.2.20" in text) if page == "hosts" else ("Legacy TLS offered" in text), text[:400]


@pytest.mark.parametrize("name", ["inventory.json", "findings.json", "diff.json"])
@pytest.mark.parametrize("held", HELD_PAGE, ids=HELD_PAGE_IDS)
def test_r4_the_raw_files_are_held_while_held(tmp_path, held, name):
    status, text = _host_page(tmp_path, page=f"files/{name}", raw=True, **held)
    assert status == 409 and NOTICE in text, (status, text[:300])
    assert "VAULT-PSM01" not in text and "nginx" not in text


@pytest.mark.parametrize("held", HELD_PAGE, ids=HELD_PAGE_IDS)
def test_r4_run_json_is_still_served_while_held(tmp_path, held):
    status, _ = _host_page(tmp_path, page="files/run.json", raw=True, **held)
    assert status == 200


def test_r4_the_raw_files_once_the_stop_is_confirmed(tmp_path):
    status, text = _host_page(tmp_path, page="files/inventory.json", raw=True)
    assert status == 200 and "192.0.2.20" in text


def test_r4_an_unreadable_run_json_holds_the_raw_files(tmp_path, monkeypatch):
    real = _stopped_in_versions

    def broken(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        (run_dir / "run.json").write_text("{not json")
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", broken)
    status, _ = _host_page(tmp_path, page="files/inventory.json", raw=True)
    assert status == 409


def test_r4_the_shared_check_fails_closed(tmp_path, monkeypatch):
    from app import web_runs, web_ui
    run_dir, _ = _stopped_in_versions(tmp_path)
    state = json.loads((run_dir / "run.json").read_text())
    assert state["stages"]["versions"]["state"] == "stopped" and state["state"] == "stopped"

    class C:
        readonly = False
        manager = object()

    def boom(*a, **k):
        raise RuntimeError("cannot read")

    monkeypatch.setattr(web_ui, "_stop_held", boom)
    assert web_runs.versions_held(C(), run_dir.parent.name, run_dir.name, state, run_dir) is True
    monkeypatch.setattr(web_ui, "_stop_held", lambda *a: False)
    assert web_runs.versions_held(C(), run_dir.parent.name, run_dir.name, state, run_dir) is False


def test_r4_one_shared_check_for_every_held_page():
    import inspect
    from app import web_hosts
    src = inspect.getsource(web_hosts._versions_held)
    assert "versions_held(" in src and "stop_unconfirmed" not in src



# -- review c7291fb3 r5 (critical-reviewer CHANGES) ----------------------------------------------------------------------------------
def _no_role_planted(monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        _set_device(run_dir, "192.0.2.20", role=None)       # a finished host no role rule names: listed on Unknowns
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)


@pytest.mark.parametrize("held", HELD_PAGE, ids=HELD_PAGE_IDS)
def test_r5_unknowns_page_holds_a_finished_hosts_names_and_products(tmp_path, held, monkeypatch):
    _no_role_planted(monkeypatch)
    status, text = _host_page(tmp_path, page="unclassified", **held)
    assert status == 200 and NOTICE in text
    for leak in ("nginx", "OpenSSH", "192.0.2.20"):
        assert leak not in text, (leak, text[:400])


def test_r5_unknowns_page_lists_it_once_the_stop_is_confirmed(tmp_path, monkeypatch):
    _no_role_planted(monkeypatch)
    status, text = _host_page(tmp_path, page="unclassified")
    assert status == 200 and NOTICE not in text and "192.0.2.20" in text and ("nginx" in text or "OpenSSH" in text)


def test_r5_a_run_json_that_cannot_be_read_holds_the_raw_files(tmp_path, monkeypatch):
    """Only a missing run.json means nothing to hold; any other read error holds (fails closed)."""
    real = _stopped_in_versions

    def as_dir(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        (run_dir / "run.json").unlink()
        (run_dir / "run.json").mkdir()                        # IsADirectoryError, an OSError that is not "missing"
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", as_dir)
    status, _ = _host_page(tmp_path, page="files/inventory.json", raw=True)
    assert status == 409


def test_r5_no_dead_product_conditions_constant():
    from app import feedview
    assert not hasattr(feedview, "PRODUCT_CONDITIONS")


@pytest.mark.parametrize("held", HELD_PAGE, ids=HELD_PAGE_IDS)
def test_r5_rule_stats_file_planted_is_held(tmp_path, held, monkeypatch):
    real = _stopped_in_versions

    def planted(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        (run_dir / "rule-stats.json").write_text(json.dumps({"rules": {"vuln-kev-banner": {"fired": 1, "devices": 1}}}))
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", planted)
    status, text = _host_page(tmp_path, page="files/rule-stats.json", raw=True, **held)
    assert status == 409 and NOTICE in text and "vuln-kev-banner" not in text


@pytest.mark.parametrize("held", [dict(marker=True), dict(window=True), dict(out=True)],
                         ids=["stop-unconfirmed", "window-end", "manager-stop-out"])
def test_r5_run_page_holds_the_cve_tiles(tmp_path, held):
    status, text = _host_page(tmp_path, page="", **held)
    assert status == 200 and "CVE results wait until the stop is confirmed" in text, text[:300]
    _, raw = _host_page(tmp_path / "raw", page="", raw=True, **held)
    assert 'id="vuln-held"' in raw and "not looked up" not in text          # r6 NIT 2: the held branch itself
    assert "Confirmed" not in text.split("CVEs", 1)[-1][:400]
    assert "unreadable" not in text.split("CVEs", 1)[-1][:400]


def test_r5_run_page_shows_the_cve_tiles_once_the_stop_is_confirmed(tmp_path):
    status, text = _host_page(tmp_path, page="")
    assert status == 200 and "CVE results wait until the stop is confirmed" not in text and "Confirmed" in text



# -- review 950ff657 r6 (critical-reviewer APPROVE-WITH-NITS; pen: r7 before the merge) ------------------------------------------
def test_r6_a_missing_run_json_is_not_held(tmp_path, monkeypatch):
    """r6 NIT 4: only a missing run.json means there is nothing to hold (no versions stage on record): the file is served."""
    real = _stopped_in_versions

    def no_record(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        (run_dir / "run.json").unlink()
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", no_record)
    import json as _json
    from fastapi.testclient import TestClient
    from app.main import create_app
    run_dir, _ = no_record(tmp_path, marker=True)
    app = create_app(run_dir.parents[1], run_dir.parents[2] / "sites", port=8765)
    r = TestClient(app, base_url="http://127.0.0.1:8765").get(f"/runs/{run_dir.parent.name}/{run_dir.name}/files/inventory.json")
    assert r.status_code == 200 and _json.loads(r.text)


def test_r6_a_held_run_with_no_vulns_stage_gets_no_cve_panel(tmp_path, monkeypatch):
    """r6 NIT 3b: the held CVE note only where the run had a vulns stage; a run without one keeps having no CVE panel."""
    real = _stopped_in_versions

    def no_vulns(tmp, **kw):
        run_dir, snap = real(tmp, **kw)
        state = json.loads((run_dir / "run.json").read_text())
        state["stages"].pop("vulns", None)
        (run_dir / "run.json").write_text(json.dumps(state))
        return run_dir, snap

    monkeypatch.setitem(globals(), "_stopped_in_versions", no_vulns)
    status, raw = _host_page(tmp_path, page="", raw=True, marker=True)
    assert status == 200 and 'id="vuln-held"' not in raw
