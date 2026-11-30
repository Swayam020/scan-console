"""NEXT 312 (pen 1 Dec, report R5 NIT-3 / R8 MINOR-2): `scan rebuild` of a run whose versions step was stopped must give the
report no CVE row the console filters out. The console (feedview, NEXT 255) keeps a stopped versions stage's rows only for the
hosts in its `counts.finished` list, and only once the run ended stopped with the Stop confirmed (no stop-not-confirmed marker);
otherwise none. Rebuild used to re-derive versions.json from every XML file left in the folder (an older run, or a Stop whose
clean-up failed, leaves unfinished hosts' files) and run the CVE lookup over the whole inventory.

The fix applies the same rule at the source: with versions stopped, the lookup runs over the finished hosts only (none when the
list is missing, empty, odd, or the Stop is not settled), and versions.json is re-derived only when every file left is a
finished host's (today's engine leaves just those), else the engine's own versions.json is kept. A run whose versions step is
done, partial, skipped or absent rebuilds exactly as before. Synthetic RFC 5737 addresses; the CVE lookup is recorded, not run."""
import json
from pathlib import Path

import pytest

from helpers import nmap_xml, xhost, xport
from scanengine import cli, inventory
from scanengine.stages import versions
from scanengine.vulns import VulnsResult
from test_cli import SITE, site  # noqa: F401  (the fixture)

A, B = "192.0.2.10", "192.0.2.20"
A2 = "192.0.2.11"                         # a second address of A's card (same MAC): inventory merges it into A


def _harness(tmp_path) -> Path:
    h = tmp_path / "harness"
    h.mkdir()
    (h / "hosts.json").write_text(json.dumps([
        {"ip": A, "mac": "00:00:5e:00:53:0a", "name": "", "seen_by": "tcp+arp"},
        {"ip": A2, "mac": "00:00:5e:00:53:0a", "name": "", "seen_by": "arp"},
        {"ip": B, "mac": "00:00:5e:00:53:14", "name": "", "seen_by": "tcp+arp"}]))
    (h / "ports.xml").write_text(nmap_xml(xhost(A, ports=xport(22, "ssh")) + xhost(B, ports=xport(22, "ssh"))))
    (h / "versions.xml").write_text(nmap_xml(xhost(A, ports=xport(22, "ssh", "OpenSSH", version="8.9p1"))
                                             + xhost(B, ports=xport(22, "ssh", "OpenSSH", version="7.4"))))
    (h / "wazuh_agents.txt").write_text("")
    return h


def _host_xml(ip, version):
    return nmap_xml(xhost(ip, ports=xport(22, "ssh", "OpenSSH", version=version)))


class _Calls(list):
    """The device ids of each lookup call, in order; `given`: each call's devices, whole, as JSON."""
    given: list

    def clear(self):
        super().clear()
        self.given.clear()


@pytest.fixture
def lookup(monkeypatch):
    """The CVE lookup, recorded, not run."""
    calls = _Calls()
    calls.given = []

    def fake(run_dir, devices, store_path=None):
        calls.append(sorted(d["id"] for d in devices))
        calls.given.append(json.dumps(devices, sort_keys=True))
        return VulnsResult("done", None, {"devices": len(devices)})
    monkeypatch.setattr(cli.vulns, "run_vulns", fake)
    return calls


@pytest.fixture
def derives(monkeypatch):
    calls = []
    real = versions.derive
    monkeypatch.setattr(cli.versions, "derive", lambda run_dir: calls.append(1) or real(run_dir))
    return calls


def _run(site, tmp_path):  # noqa: F811
    assert cli.main(["import-harness", str(_harness(tmp_path)), "--site", SITE, "--range", "192.0.2.0/24",
                     "--scanner-ip", "192.0.2.83", "--started", "2026-11-12T14:50:00+05:30"]) == 0
    run_dir, = [p for p in (tmp_path / "runs" / SITE).iterdir() if p.is_dir()]
    return run_dir


def _stopped(run_dir, files, finished=None, state="stopped", versions_json=None, counts_extra=None):
    """Make the imported run look like one stopped in its per-host versions step: run.json's versions stage and run state,
    the versions/ files left behind, and the versions.json the engine wrote (None: none)."""
    (run_dir / "versions.xml").unlink(missing_ok=True)
    (run_dir / "versions.json").unlink(missing_ok=True)
    folder = run_dir / "versions"
    folder.mkdir(exist_ok=True)
    for ip, version in files.items():
        (folder / f"{ip}.xml").write_text(_host_xml(ip, version))
    if versions_json is not None:
        (run_dir / "versions.json").write_text(json.dumps(versions_json))
    raw = json.loads((run_dir / "run.json").read_text())
    counts = {} if finished is None else {"finished": finished}
    counts.update(counts_extra or {})
    raw["stages"]["versions"] = {"state": "stopped", "reason": "stopped by the user", "started": raw["started"],
                                 "finished": raw["started"], "counts": counts}
    raw["state"] = state
    (run_dir / "run.json").write_text(json.dumps(raw))


def _engine_versions(run_dir, ips):
    """versions.json as the engine derives it from these hosts' files alone."""
    tmp = run_dir / "_tmp_derive"
    (tmp / "versions").mkdir(parents=True)
    for ip in ips:
        (tmp / "versions" / f"{ip}.xml").write_text((run_dir / "versions" / f"{ip}.xml").read_text())
    versions.derive(tmp)
    body = json.loads((tmp / "versions.json").read_text())
    for p in sorted(tmp.rglob("*"), reverse=True):
        p.unlink() if p.is_file() else p.rmdir()
    tmp.rmdir()
    return body


def test_red1_a_current_stopped_run_looks_up_the_finished_host_only(site, tmp_path, lookup, derives, capsys):  # noqa: F811
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1"}, finished=[A])
    (run_dir / "versions.json").write_text(json.dumps(_engine_versions(run_dir, [A])))
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[A]]
    assert derives == [1]                                       # every file left is a finished host's: same set, current parser
    assert set(json.loads((run_dir / "versions.json").read_text())) == {A}
    assert ("scan: versions was stopped: the CVE lookup covers the 1 device(s) whose versions finished, as the console "
            "shows them") in capsys.readouterr().out


def test_red2_leftover_files_of_unfinished_hosts_are_never_derived_or_looked_up(site, tmp_path, lookup, derives):  # noqa: F811
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1", B: "7.4"}, finished=[A])
    engine = _engine_versions(run_dir, [A])
    (run_dir / "versions.json").write_text(json.dumps(engine))
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[A]]
    assert derives == []                                        # B's file is no finished host's: the engine's file stands
    assert json.loads((run_dir / "versions.json").read_text()) == engine


@pytest.mark.parametrize("finished", [None, [], "192.0.2.10", [A, 7], [None]],
                         ids=["no-list", "empty", "not-a-list", "odd-item", "none-item"])
def test_red3_no_usable_finished_list_looks_up_nobody(site, tmp_path, lookup, derives, finished):  # noqa: F811
    """An older run (no list), a Stop before any host finished or whose clean-up failed (empty), a torn record: the console
    shows no row for any device, so the rebuilt report has none either."""
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1", B: "7.4"}, finished=finished)
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[]]
    assert derives == []
    assert not (run_dir / "versions.json").exists()             # nothing re-derived from leftover files


def test_red4_a_stop_not_confirmed_looks_up_nobody(site, tmp_path, lookup, derives, capsys):  # noqa: F811
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1"}, finished=[A])
    (run_dir / cli.STOP_MARKER).write_text("")
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[]]
    assert ("scan: versions was stopped and its Stop is not confirmed: no CVE lookup for any device, as the console shows "
            "none") in capsys.readouterr().out


@pytest.mark.parametrize("state", ["partial", "done", "interrupted", "running"])
def test_red5_versions_stopped_in_a_run_that_did_not_end_stopped_looks_up_nobody(site, tmp_path, lookup, derives, state):  # noqa: F811
    """feedview's v_settled: the run itself ended stopped. Anything else holds every row."""
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1"}, finished=[A], state=state)
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[]]


def test_red6_a_finished_host_merged_under_another_address_still_counts(site, tmp_path, lookup, derives):  # noqa: F811
    """As feedview matches the finished list against a device's id and every one of its addresses."""
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1"}, finished=[A])
    raw = json.loads((run_dir / "run.json").read_text())
    raw["stages"]["versions"]["counts"]["finished"] = ["192.0.2.99", A2]       # not the device's id: one of its addresses
    (run_dir / "run.json").write_text(json.dumps(raw))
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[A]]


def test_red7_a_finished_host_now_on_the_sites_fragile_list_is_not_looked_up(site, tmp_path, lookup, derives, capsys):  # noqa: F811
    """Review c8957305 S1: the console patches only devices that are not fragile, by the site's list as it reads now
    (feedview v_patched), so a host added to that list after the run gets no rebuilt CVE row either."""
    run_dir = _run(site, tmp_path)
    _stopped(run_dir, {A: "8.9p1", B: "7.4"}, finished=[A, B])
    (tmp_path / "sites" / SITE / "scope.fragile").write_text(f"192.0.2.50/32\n{B}/32\n")
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert lookup == [[A]]
    assert "covers the 1 device(s)" in capsys.readouterr().out


@pytest.mark.parametrize("vstate", ["done", "partial", "skipped", None], ids=["done", "partial", "skipped", "no-stage"])
def test_pin_any_other_versions_step_rebuilds_as_before(site, tmp_path, lookup, derives, monkeypatch, vstate):  # noqa: F811
    """The normal path is untouched: versions.json re-derived from the XML, and the lookup given exactly the inventory
    inventory.build makes (the same list, the same order, every key)."""
    run_dir = _run(site, tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    if vstate is None:
        raw["stages"].pop("versions", None)
    else:
        raw["stages"]["versions"] = {"state": vstate, "reason": None, "started": raw["started"], "finished": raw["started"],
                                     "counts": {}}
    (run_dir / "run.json").write_text(json.dumps(raw))
    built = []
    real_build = inventory.build
    monkeypatch.setattr(cli.inventory, "build", lambda *a, **k: built.append(real_build(*a, **k)) or built[-1])
    lookup.clear()
    derives.clear()
    assert cli.main(["rebuild", str(run_dir)]) == 0
    assert derives == [1]
    assert lookup == [[A, B]]
    assert lookup.given[0] == json.dumps(built[0], sort_keys=True)     # the whole inventory, exactly as built

