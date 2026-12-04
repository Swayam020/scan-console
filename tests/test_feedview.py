"""app/feedview.py: a finished run folder as the approved UI's recording (P1 Task 2).

Every run is planted by tests/ui_fixture.py from the drafts' `sample` records (documentation
addresses only). The report's own context is the oracle for `totals`.
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import ui_fixture
from app.feedview import (NOT_YET, FileMemo, audit_lines, coverage_words, kb_titles, snapshot)
from app.manager import ScanManager
from scanengine.report import build_context
from scanengine.report_vulns import SEVERITY_BANDS, vuln_totals
from scanengine.vulnkb.store import VulnStore

NOW = datetime(2026, 11, 18, 9, 0, tzinfo=timezone.utc)
TOTALS_KEYS = {*vuln_totals([], [], None), "findings"}


def _snap(root, run_dir, *, memo=None, lan=False):
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    return snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=memo or FileMemo(),
                    lan=lan, sites_root=Path(root) / "sites")


def _device(snap, device_id):
    return next(e["record"] for e in snap["events"] if e["type"] == "device" and e["id"] == device_id)


def _tree_bytes(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path(root).rglob("*")) if p.is_file()}


@pytest.mark.parametrize("kind", ["full", "partial", "stopped", "novulns", "prevulns", "imported"])
def test_totals_equal_the_reports(tmp_path, kind):
    run_dir, site = ui_fixture.plant(tmp_path, kind)
    snap = _snap(tmp_path, run_dir)
    assert set(snap["totals"]) == TOTALS_KEYS
    if (run_dir / "findings.json").exists() and (run_dir / "inventory.json").exists():
        ctx = build_context(run_dir, site, NOW)
        want = (ctx["vulns"] or {}).get("totals")
        if want:
            assert {k: snap["totals"][k] for k in want} == want
        else:
            assert snap["totals"]["matches"] is None
        assert snap["totals"]["findings"] == len(ctx["findings"])
    else:
        assert snap["totals"]["findings"] is None


def test_full_run_counts_the_four_tiers(tmp_path):
    t = _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])["totals"]
    # VULN-ACCURACY-29N: the fixture's banner KEV row is possible (version banner only), apart
    assert (t["devices_found"], t["devices_matched"], t["matches"], t["cves"], t["kev"]) == (6, 2, 2, 2, 0)
    assert (t["possible"], t["possible_kev"], t["ruled_out"], t["findings"]) == (2, 2, 1, 3)
    assert list(t["by_severity"]) == list(SEVERITY_BANDS)


@pytest.mark.parametrize("kind", ["prevulns", "stopped_unanalysed"])
def test_no_lookup_reads_not_checked(tmp_path, kind):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, kind)[0])
    assert snap["coverage"]["vulns"]["word"] == "not checked in this scan" and snap["totals"]["matches"] is None


@pytest.mark.parametrize("kind,state", [("unreadable", "unreadable"), ("failed", "failed"), ("interrupted", "interrupted")])
def test_broken_runs_are_snapshots_that_check_nothing(tmp_path, kind, state):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, kind)[0])
    assert snap is not None and snap["run"]["state"] == state
    words = {a: c["word"] for a, c in snap["coverage"].items()}
    assert set(words.values()) <= {"checked", "not checked in this scan"}
    assert words["vulns"] == "not checked in this scan"
    if kind != "interrupted":
        assert set(words.values()) == {"not checked in this scan"}
        assert snap["totals"]["matches"] is None and snap["totals"]["findings"] is None
        assert not [e for e in snap["events"] if e["type"] in ("device", "vuln", "finding")]


@pytest.mark.parametrize("run_state,stage_state,word", [
    ("starting", "queued", "waiting"), ("running", "running", "being checked"), ("running", "queued", "waiting"),
    ("interrupted", "running", "not checked in this scan"), ("stopped", "queued", "not checked in this scan"),
    ("done", "done", "checked"), ("partial", "partial", "partly checked"),
    ("done", "failed", "not checked in this scan"), ("done", "skipped", "not checked in this scan"),
    ("failed", "done", "not checked in this scan"), ("unreadable", "done", "not checked in this scan"),
    ("done", "who-knows", "not checked in this scan"), ("who-knows", "done", "not checked in this scan")])
def test_coverage_table(run_state, stage_state, word):
    assert coverage_words(run_state, {"vulns": {"state": stage_state, "reason": None}})["vulns"]["word"] == word


def test_coverage_areas_and_reasons():
    cov = coverage_words("done", {"tls": {"state": "partial", "reason": "2 hosts did not answer"},
                                  "wazuh": {"state": "skipped", "reason": "no SIEM"}})
    assert list(cov) == ["devices", "ports", "services", "smb", "web", "tls", "ssh", "agent", "vulns", "findings"]
    assert cov["tls"] == {"word": "partly checked", "reason": "2 hosts did not answer", "state": "partial"}
    assert cov["agent"] == {"word": "not checked in this scan", "reason": "no SIEM", "state": "skipped"}
    assert cov["devices"] == {"word": "not checked in this scan", "reason": None, "state": None}   # no such stage
    assert coverage_words("failed", {"ports": {"state": "done"}})["ports"]["state"] == "failed"


def test_fragile_device_is_marked_and_never_probed(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])
    assert _device(snap, ui_fixture.FRAGILE_ID)["fragile"] is True
    assert not [e for e in snap["events"] if e["type"] == "update" and e["id"] == ui_fixture.FRAGILE_ID
                and e["what"] in ("services", "web", "tls")]
    assert ui_fixture.FRAGILE_ID + "/32" in snap["scope"]["fragile"]


def test_half_written_vulns_reads_not_yet(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full"); memo = FileMemo()
    good = _snap(tmp_path, run_dir, memo=memo)
    (run_dir / "vulns.json").write_text('{"vulns": [{"dev')
    assert _snap(tmp_path, run_dir, memo=memo)["totals"] == good["totals"]          # last good state kept
    fresh = _snap(tmp_path, run_dir, memo=FileMemo())
    assert fresh["coverage"]["vulns"]["word"] == "not checked in this scan" and fresh["totals"]["matches"] is None
    assert fresh["coverage"]["devices"]["word"] == "checked"                        # the other areas still show
    assert fresh["totals"]["findings"] == 3 and not [e for e in fresh["events"] if e["type"] == "vuln"]
    assert FileMemo().read_json(run_dir / "vulns.json") is NOT_YET


@pytest.mark.parametrize("kind", ["prevulns", "stopped_unanalysed", "novulns"])
def test_devices_found_counts_the_inventory_without_vuln_totals(tmp_path, kind):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, kind)[0])
    assert snap["totals"]["devices_found"] == 6 and snap["totals"]["matches"] is None
    assert snap["totals"]["devices_matched"] is None and snap["totals"]["by_severity"] is None


def test_missing_inventory_is_none_never_zero(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "inventory.json").unlink()
    snap = _snap(tmp_path, run_dir)
    assert snap["totals"]["devices_found"] is None and snap["totals"]["matches"] == 2
    assert snap["coverage"]["ports"]["word"] == "not checked in this scan"
    assert snap["coverage"]["findings"]["word"] == "checked"


def test_junk_inventory_entries_are_not_devices(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    devices = json.loads((run_dir / "inventory.json").read_text())
    (run_dir / "inventory.json").write_text(json.dumps([*devices, "junk", {"ips": ["192.0.2.99"]}]))
    snap = _snap(tmp_path, run_dir)
    assert snap["totals"]["devices_found"] == 6
    assert len([e for e in snap["events"] if e["type"] == "device"]) == 6


def test_events_follow_the_run_clock(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])
    ts = [e["t"] for e in snap["events"]]
    assert ts == sorted(ts) and snap["events"][0]["type"] == "run" and snap["events"][-1]["type"] == "done"
    assert snap["duration"] == 100 and snap["events"][-1]["t"] == 100
    ids = [e["id"] for e in snap["events"] if e["type"] == "device"]
    assert ids == sorted(ids, key=lambda i: tuple(int(x) for x in i.split(".")))
    at = {e["what"]: e["t"] for e in snap["events"] if e["type"] == "update" and e["id"] == "192.0.2.10"}
    assert at["ports"] == 30 and at["smb"] == 52 and at["agent"] == 82 and at["role"] == 100
    assert {e["t"] for e in snap["events"] if e["type"] == "vuln"} == {86}
    diff = next(e["diff"] for e in snap["events"] if e["type"] == "diff")
    assert diff["changes"] == [{"id": "192.0.2.21", "closed": [], "filtered": [], "opened": [
        {"port": 8080, "proto": "tcp", "product": "Apache Tomcat"}]}]


def test_audit_lines_sit_in_their_stage(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])
    lines = [e for e in snap["events"] if e["type"] == "audit"]
    assert [e["line"]["result"] for e in lines] == ["ALLOWED", "REFUSED", "ALLOWED"]
    assert [e["t"] for e in lines] == [2, 8, 11] and {e["stage"] for e in lines} == {"discover"}
    assert snap["audit_note"] is None


def test_no_audit_file(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "full", audit=False)[0])
    assert not [e for e in snap["events"] if e["type"] == "audit"] and snap["audit_note"] == "No guard record for this run."


def test_audit_lines_across_rotation(tmp_path):
    site_dir = ui_fixture.plant_audit(tmp_path, rotated=["this", "other"], live=["this", "other", "other"])
    assert [r["run"] for r in audit_lines(site_dir, ui_fixture.THIS_RUN, FileMemo())] == [ui_fixture.THIS_RUN] * 2


def test_audit_tail_reads_only_new_bytes_and_skips_a_torn_line(tmp_path):
    site_dir = ui_fixture.plant_audit(tmp_path, rotated=[], live=["this"]); memo = FileMemo()
    assert len(audit_lines(site_dir, ui_fixture.THIS_RUN, memo)) == 1
    live = site_dir / "audit.jsonl"
    line = json.dumps(ui_fixture.audit_record("this", 5))
    with open(live, "a") as f:
        f.write(line[:20])                                                        # a line being written
    assert len(audit_lines(site_dir, ui_fixture.THIS_RUN, memo)) == 1
    with open(live, "a") as f:
        f.write(line[20:] + "\n")
    assert len(audit_lines(site_dir, ui_fixture.THIS_RUN, memo)) == 2


def test_lan_reads_no_audit_and_no_logs(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "discover.log").write_text("nmap discover line\n")
    analyst, lan = _snap(tmp_path, run_dir), _snap(tmp_path, run_dir, lan=True)
    assert analyst["logs"]["discover"] == ["nmap discover line"]
    assert lan["logs"] == {} and not [e for e in lan["events"] if e["type"] == "audit"]
    assert {k for k in analyst["files"]} >= {"run.json", "inventory.json", "findings.json", "diff.json"}
    assert analyst["shape"] == "analyst" and "discover" in analyst["meta"]["stages"]
    assert set(analyst["meta"]["stages"]["discover"]) == {"plain", "tool", "does"}


def test_titles_present_absent_and_no_kb(tmp_path, monkeypatch):
    kb = ui_fixture.make_kb(tmp_path / "kb.sqlite", {"CVE-2026-2001": "Example flaw in Example HTTPd"})   # through VulnStore, as tests/vuln_fixture.py builds one
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    rows = {r["row"]["cve"]: r["row"] for r in _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])["events"] if r["type"] == "vuln"}
    assert rows["CVE-2026-2001"]["title"] == "Example flaw in Example HTTPd" and "title" not in rows["CVE-2026-2002"]
    monkeypatch.setenv("SCAN_VULNKB", str(tmp_path / "missing.sqlite"))
    assert all("title" not in r["row"] for r in _snap(tmp_path, ui_fixture.plant(tmp_path / "b", "full")[0])["events"] if r["type"] == "vuln")


def test_kb_titles_closes_the_store_and_survives_a_bad_file(tmp_path, monkeypatch):
    kb = ui_fixture.make_kb(tmp_path / "kb.sqlite", {"CVE-2026-2001": "Example flaw"})
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    closed, real_close = [], VulnStore.close
    monkeypatch.setattr(VulnStore, "close", lambda self: (real_close(self), closed.append(self._conn is None)))
    assert kb_titles({"CVE-2026-2001", "CVE-2026-9999"}) == {"CVE-2026-2001": "Example flaw"}
    assert closed == [True]                                            # closed before it returned
    junk = tmp_path / "junk.sqlite"
    junk.write_text("this is not a database")
    monkeypatch.setenv("SCAN_VULNKB", str(junk))
    assert kb_titles({"CVE-2026-2001"}) == {}


@pytest.mark.parametrize("site,run_id", [("lab", "nope"), ("lab", "20260101_000000"), ("../x", ui_fixture.THIS_RUN),
                                          ("lab", ui_fixture.THIS_RUN + "/"), ("nosite", ui_fixture.THIS_RUN)])
def test_bad_name_or_missing_folder_is_none(tmp_path, site, run_id):
    ui_fixture.plant(tmp_path, "full")
    assert snapshot(tmp_path / "runs", site, run_id, None, memo=FileMemo()) is None


def test_a_snapshot_writes_nothing(tmp_path):
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    before = _tree_bytes(tmp_path); _snap(tmp_path, run_dir); assert _tree_bytes(tmp_path) == before   # I5 (plant first, then hash)


def test_seen_by_comes_from_hosts_json_never_from_evidence(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    snap = _snap(tmp_path, run_dir)
    recs = [e["record"] for e in snap["events"] if e["type"] == "device"]
    assert {r["seen_by"] for r in recs} == {"tcp+arp"}
    assert ui_fixture.MERGE_EVIDENCE not in json.dumps(recs)
    (run_dir / "hosts.json").unlink()
    assert {e["record"]["seen_by"] for e in _snap(tmp_path, run_dir)["events"] if e["type"] == "device"} == {None}


def test_imported_run_as_the_engine_writes_it_keeps_its_updates(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "imported")
    assert list(json.loads((run_dir / "run.json").read_text())["stages"]) == ["vulns"]
    snap = _snap(tmp_path, run_dir)
    what = [e["what"] for e in snap["events"] if e["type"] == "update"]
    assert len(what) == 31 and {"ports", "services", "role"} <= set(what)       # pinned: the full run shows 31 too
    assert len([e for e in _snap(tmp_path / "b", ui_fixture.plant(tmp_path / "b", "full")[0])["events"]
                if e["type"] == "update"]) == 31
    assert len([e for e in snap["events"] if e["type"] == "vuln"]) == 4
    assert snap["coverage"]["vulns"]["word"] == "checked" and snap["coverage"]["ports"]["state"] == "recorded"


def test_engine_shaped_stop_has_findings_and_stopped_stages(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "stopped")
    snap = _snap(tmp_path, run_dir)
    assert snap["totals"]["findings"] == 3 and snap["coverage"]["findings"]["word"] == "checked"
    assert snap["coverage"]["agent"]["state"] == "stopped" and snap["coverage"]["vulns"]["word"] == "checked"
    assert snap["totals"]["matches"] == 2                          # the vulns step ran after the Stop
    assert not [e for e in snap["events"] if e["type"] == "stage" and e["name"] == "wazuh" and e["state"] == "running"]


def test_a_queued_stage_has_no_final_event(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "stopped_unanalysed")[0])
    assert [e["state"] for e in snap["events"] if e["type"] == "stage" and e["name"] == "analyse"] == []


def test_odd_files_are_not_yet_not_a_500(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "vulns.json").write_text("[" * 200000)                     # RecursionError in the parser
    snap = _snap(tmp_path, run_dir)
    assert snap["coverage"]["vulns"]["word"] == "not checked in this scan" and snap["totals"]["matches"] is None


def test_odd_diff_entries_are_skipped(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "diff.json").write_text(json.dumps({"previous": None, "new": [], "gone": [], "changes": [
        {"device": "192.0.2.21", "opened": [{"port": 1}, 8080], "closed": [[2]]},
        {"device": ["192.0.2.9"], "opened": [80], "closed": []}, "junk"]}))
    diff = next(e["diff"] for e in _snap(tmp_path, run_dir)["events"] if e["type"] == "diff")
    assert [(c["id"], [o["port"] for o in c["opened"]], c["closed"]) for c in diff["changes"]] == [("192.0.2.21", [8080], [])]
    inv = json.loads((run_dir / "inventory.json").read_text())
    inv[0]["id"] = ["192.0.2.1"]                                           # an id that cannot key a dict
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    assert _snap(tmp_path, run_dir) is not None


def test_kb_titles_survives_a_bad_row(tmp_path, monkeypatch):
    kb = ui_fixture.make_kb(tmp_path / "kb.sqlite", {"CVE-2026-2001": "Example flaw"})
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    monkeypatch.setattr(VulnStore, "get_cve", lambda self, c: (_ for _ in ()).throw(ValueError("bad row")))
    assert kb_titles({"CVE-2026-2001"}) == {}


def test_unloadable_site_scope_is_unknown_not_empty(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (tmp_path / "sites" / "lab" / "site.yml").write_text("{ not a site")
    snap = _snap(tmp_path, run_dir)
    assert snap["scope"] is None and snap["site"]["display_name"] == "lab" and snap["engagement"]["from"] is None


def test_odd_ips_and_empty_seen_by(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    inv[0]["ips"] = 5
    inv[1]["ips"] = True
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    hosts = json.loads((run_dir / "hosts.json").read_text())
    hosts[2]["seen_by"] = ""
    (run_dir / "hosts.json").write_text(json.dumps(hosts))
    snap = _snap(tmp_path, run_dir)
    assert snap is not None
    seen = {e["id"]: e["record"]["seen_by"] for e in snap["events"] if e["type"] == "device"}
    assert seen[hosts[2]["ip"]] is None and seen["192.0.2.1"] == "tcp+arp"


def test_imported_coverage_reads_recorded_files(tmp_path):
    cov = _snap(tmp_path, ui_fixture.plant(tmp_path, "imported")[0])["coverage"]
    words = {a: c["word"] for a, c in cov.items()}
    # an area the import recorded never reads like one this console scanned (the pen, 24 Nov)
    assert {a for a, w in words.items() if w == "recorded by an import"} == {"devices", "ports", "services", "findings"}
    assert {a for a, w in words.items() if w == "checked"} == {"vulns"}       # that step ran
    assert {a for a, w in words.items() if w == "not checked in this scan"} == {"smb", "web", "tls", "ssh", "agent"}
    assert cov["devices"]["state"] == "recorded" and cov["vulns"]["state"] == "done"


# -- ui-plain (Swayam 29 Nov note 2; pen's conditions): public NVD facts by CVE id, validated or dropped -------------------------

def _cpe(crit, vulnerable=True, **ends):
    from scanengine.vulnkb.store import CpeMatch
    return CpeMatch("CVE-2026-2001", 0, 0, "OR", False, None, crit, vulnerable, **ends)


def test_first_fixed_only_when_every_vulnerable_application_range_agrees():
    from app.feedview import _first_fixed
    A = "cpe:2.3:a:example:httpd:*:*:*:*:*:*:*:*"
    assert _first_fixed(iter([_cpe(A, version_end_excluding="2.4.55")])) == "2.4.55"            # a one-pass iterator, as the store gives
    assert _first_fixed([_cpe(A, version_start_including="2.4.0", version_end_excluding="2.4.55"),
                         _cpe("cpe:2.3:o:example:os:12:*:*:*:*:*:*:*")]) == "2.4.55"   # 'o' rows: banner hits are 'a' CPEs only
    assert _first_fixed([_cpe(A, version_end_excluding="2.4.55"), _cpe(A, False, version_end_excluding="9")]) == "2.4.55"
    assert _first_fixed([_cpe("cpe:2.3:a:example:httpd:*:-:*:*:*:*:*:*", version_end_excluding="2.4.55")]) == "2.4.55"   # update '-': a range
    for rows in ([_cpe(A, version_end_including="2.4.54")],                                        # 'up to and including': no
                 [_cpe(A, version_end_excluding="9.3"), _cpe("cpe:2.3:a:example:httpd:9.3:p1:*:*:*:*:*:*")],   # a listed version too
                 [_cpe(A, version_end_excluding="4.4"), _cpe(A, version_start_including="8.5", version_end_excluding="9.8")],
                 [_cpe(A, version_end_excluding="2.4.55"), _cpe("cpe:2.3:a:other:lib:*:*:*:*:*:*:*:*", version_end_excluding="1.2")],
                 [_cpe(A, version_end_excluding="2.4.55 <b>")], [_cpe(A, version_end_excluding="x" * 40)],
                 [_cpe("cpe:2.3:a:example:httpd:*:beta7:*:*:*:*:*:*", version_end_excluding="4.0.0")],   # an update-qualified range
                 [_cpe(A, version_end_excluding="9.3"), _cpe("cpe:2.3:a:example:httpd:9.3:-:*:*:*:*:*:*")],   # a listed 9.3:- too
                 [_cpe("cpe:2.3:a:example:httpd:-:*:*:*:*:*:*:*", version_end_excluding="2.4.55")],         # version '-' is no range
                 [_cpe("cpe:2.3:o:example:os:*:*:*:*:*:*:*:*", version_end_excluding="12")], []):
        assert _first_fixed(rows) is None, rows


def test_kb_facts_validates_the_vector_and_rides_on_the_feed_row(tmp_path, monkeypatch):
    from app.feedview import kb_facts
    from scanengine.vulnkb.store import CveRecord
    kb = tmp_path / "kb.sqlite"
    store = VulnStore(kb)
    try:
        store.initialize()
        store.upsert_cve(CveRecord("CVE-2026-2001", None, None, "Example flaw", 9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        store.replace_cpe_matches("CVE-2026-2001", [_cpe("cpe:2.3:a:example:httpd:*:*:*:*:*:*:*:*", version_end_excluding="2.4.55")])
        store.upsert_cve(CveRecord("CVE-2026-2002", None, None, "Other", 5.0, "2.0", "AV:N/AC:L/Au:N/C:P/I:N/A:N"))   # v2: dropped
        store.upsert_cve(CveRecord("CVE-2026-2003", None, None, "Odd", 5.0, "3.1", "CVSS:3.1/AV:N/<script>"))           # junk: dropped
        store.upsert_cve(CveRecord("CVE-2026-2004", None, None, "Odd", 5.0, "3.1", "CVSS:3.1/X:Y"))                       # no base metrics
        store.upsert_cve(CveRecord("CVE-2026-2005", None, None, "Odd", 5.0, "3.1", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))   # repeated
        store.upsert_cve(CveRecord("CVE-2026-2006", None, None, "Odd", 5.0, "3.1", "CVSS:3.1/AV:P/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/AV:N/PR:N"))   # repeated after A:
    finally:
        store.close()
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    assert kb_facts({"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003", "CVE-2026-2004", "CVE-2026-2005", "CVE-2026-2006", "CVE-2026-9999"}) == {
        "CVE-2026-2001": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed": "2.4.55"}}
    rows = {r["row"]["cve"]: r["row"] for r in _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])["events"] if r["type"] == "vuln"}
    assert rows["CVE-2026-2001"]["fixed"] == "2.4.55" and rows["CVE-2026-2001"]["vector"].startswith("CVSS:3.1/")
    assert "vector" not in rows["CVE-2026-2002"] and "fixed" not in rows["CVE-2026-2002"]


def test_vector_pattern_is_strict_and_linear():
    """review 0456ef20 MUST 3: the old pattern backtracked exponentially on a long failing vector (n=24: 5 s under the KB lock)."""
    import time
    from app.feedview import CVSS3_VECTOR
    t = time.thread_time()                          # NEXT 326: thread CPU, not the wall clock
    assert not CVSS3_VECTOR.fullmatch("CVSS:3.1" + "/AV:N" * 40 + "/")
    assert time.thread_time() - t < 0.5
    assert CVSS3_VECTOR.fullmatch("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O")


def test_a_rows_own_vector_and_fixed_never_reach_the_feed(tmp_path, monkeypatch):
    """review 0456ef20 MUST 2: an imported or edited vulns.json row carrying its own 'vector'/'fixed', with a KB that lacks the
    CVE: neither key reaches the analyst feed or the LAN feed."""
    kb = ui_fixture.make_kb(tmp_path / "kb.sqlite", {})
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    data = json.loads((run_dir / "vulns.json").read_text())
    rows = data["vulns"] if isinstance(data, dict) else data
    for r in rows:
        r.update({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed": "x"})
    (run_dir / "vulns.json").write_text(json.dumps(data))
    for lan in (False, True):
        got = [e["row"] for e in _snap(tmp_path, run_dir, lan=lan)["events"] if e["type"] == "vuln"]
        assert got and all("vector" not in r and "fixed" not in r for r in got), lan
