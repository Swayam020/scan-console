"""app/feedview.py `lan_view`: the client's copy of a run (P1 Task 3; I6, N2, B4, B5).

The allow-list and the plain sentences below are this file's own literal lists (LAN_TOP, LAN_NESTED; the
originals were copied from global-constraints.md), never the product's constants: a key the product adds to its list fails
here. `MUST_GO` comes from the fixture, which plants every carrier into the run's own files.
"""
import copy
import json
import math
import re
import time
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, client_text, lan_view, snapshot
from app.manager import ScanManager
from scanengine.report_vulns import SEVERITY_BANDS, vuln_totals
from ui_fixture import MUST_GO

LAN_TOP = {"id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
           "duration", "events", "totals", "coverage", "shape",
           "stop_unconfirmed",   # SAFETY NEXT 162 (a bool); NEXT 187: every snapshot carries it, loopback too
           "not_exact_recorded"}  # NEXT 278: the version-not-exact note's one source (a bool)
LAN_TOTALS = {"devices_found", "devices_matched", "matches", "cves", "kev", "likely", "by_severity",
              "possible", "possible_kev", "ruled_out", "findings"}
LAN_BANDS = {"critical", "high", "medium", "low", "unknown"}
LAN_AREAS = {"devices", "ports", "services", "smb", "web", "tls", "ssh", "agent", "vulns", "findings"}
LAN_EVENTS = {"run": {"t", "type", "state", "finished"}, "sweep": {"t", "type", "probed", "total"},
              "device": {"t", "type", "id", "record"}, "update": {"t", "type", "id", "what", "port", "patch"},
              "vuln": {"t", "type", "row"}, "finding": {"t", "type", "finding"}, "diff": {"t", "type", "diff"},
              "done": {"t", "type"}}
_P = "events[update].patch"
LAN_NESTED = {
    "site": {"id", "display_name", "timezone"},
    "engagement": {"id", "from", "to"},
    "scope": {"allow", "fragile"},
    "run": {"id", "profile", "started", "finished", "steps", "state", "report"},         # steps, never stage_order
    "run.report": {"html", "pdf"},                                              # two booleans (T6 sweep S1)
    "knowledge_base": {"line", "kev"},
    "totals": LAN_TOTALS,
    "totals.by_severity": LAN_BANDS,
    "coverage": LAN_AREAS,
    "coverage.*": {"word", "reason"},
    **{f"events[{t}]": keys for t, keys in LAN_EVENTS.items()},
    "events[device].record": {"id", "ips", "macs", "vendor", "seen_by", "fragile", "service", "unknown_why"},
    _P: {"role", "role_provisional", "unknown_why", "ports", "names", "smb", "smb_signing", "http", "web", "tls_issues", "ssh",
         "wazuh", "wazuh_checked"},
    f"{_P}.ports[]": {"port", "proto", "service", "product", "version"},
    f"{_P}.names": {"netbios", "rdp", "tls"},
    f"{_P}.smb": {"name", "domain", "os", "dc", "signing", "smbv1", "null_auth"},
    f"{_P}.http[]": {"port", "url", "status_code", "title", "webserver"},
    f"{_P}.tls_issues[]": {"port", "id", "kind", "severity", "finding", "cve"},
    f"{_P}.ssh[]": {"port", "fail"},
    f"{_P}.wazuh": {"name", "os", "status", "last_keepalive"},
    "events[vuln].row": {"device", "port", "cve", "cvss", "kev", "epss", "confidence", "status", "source", "title"},
    "events[finding].finding": {"rule", "severity", "title", "action", "devices", "agents", "cve"},
    "events[finding].finding.devices[]": {"id", "name"},
    "events[finding].finding.agents[]": {"id", "name", "ip", "status", "age_days", "scope"},
    "events[diff].diff": {"previous", "new", "gone", "agents", "changes"},
    "events[diff].diff.agents": {"before", "after"},
    "events[diff].diff.changes[]": {"id", "opened", "closed", "filtered"},
    "events[diff].diff.changes[].opened[]": {"port", "proto", "product"},
    "events[diff].diff.changes[].closed[]": {"port", "proto", "product"},
    "events[diff].diff.changes[].filtered[]": {"port", "proto", "product"},
}
PLAIN_REASON_LITERAL = {
    "partial": "Part of the network could not be checked in this step.",
    "failed": "This step could not finish.",
    "stopped": "The scan was stopped before this step finished.",
    "skipped": "This step did not run in this scan.",
    "not checked": "This step did not run in this scan.",
    "missing": "This step's results could not be read.",
    "unreadable": "This step's results could not be read.",
    "recorded": "From an imported scan file, not a scan this console ran.",
    "fragile": "Not probed, on purpose: this device is marked fragile.",
    # NEXT 277: the two new LAN reason texts (the budget's, and the window's when it ends first); the figures stay analyst-only
    "time budget": "Left out to keep to this site's time budget.",
    "authorised time ends first": "Left out: it would not finish before the authorised scan time ends.",
}
RECORDED_WORD = "recorded by an import"
STAGE_NAMES = {"discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse"}
# where a value may still equal a stage's name: the update's area word (the coverage area names
# ports, smb, web, tls, ssh) and the device's own service name (port 22 is "ssh")
AREA_OR_DEVICE_WORD = {"events[update].what", "events[update].patch.ports[].service"}
SEEN_BY = {"tcp", "arp", "tcp+arp", "name"}
# UI-P1-B5-REV (the pen, 24 Nov): text a device or the client reported goes to LAN as written
RAW_PATHS = {f"{_P}.ports[].service", f"{_P}.ports[].product", f"{_P}.ports[].version",
             f"{_P}.names.netbios", f"{_P}.names.rdp", f"{_P}.names.tls[]",
             *(f"{_P}.smb.{k}" for k in ("name", "domain", "os", "dc", "signing", "smbv1", "null_auth")),
             f"{_P}.http[].url", f"{_P}.http[].title", f"{_P}.http[].webserver",
             f"{_P}.wazuh.name", f"{_P}.wazuh.os", "events[device].record.vendor", "events[vuln].row.title",
             "events[finding].finding.devices[].name", "events[finding].finding.agents[].name",
             "events[diff].diff.changes[].opened[].product", "events[diff].diff.changes[].closed[].product",
             "events[diff].diff.changes[].filtered[].product"}
KIND_RUNS = ["planted", *ui_fixture.KINDS]


def _status(run_dir):
    return ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name)


def _snap_of(run_dir, *, lan=False, memo=None):
    runs_root = run_dir.parents[1]
    return snapshot(runs_root, run_dir.parent.name, run_dir.name, _status(run_dir), memo=memo or FileMemo(),
                    lan=lan, sites_root=runs_root.parent / "sites")


def _planted_snapshot(tmp_path, *, lan=False, memo=None):
    run_dir, _ = ui_fixture.plant(tmp_path, "full", plants=True)
    assert run_dir.parents[1] == tmp_path / "zz-planted-root" / "runs"
    return _snap_of(run_dir, lan=lan, memo=memo)


def _snapshot_with_stage(tmp_path, stage, state, *, reason=None):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    path = run_dir / "run.json"
    raw = json.loads(path.read_text())
    raw["stages"][stage].update({"state": state, "reason": reason})
    raw["state"] = "partial" if state in ("partial", "failed") else raw["state"]
    path.write_text(json.dumps(raw))
    return _snap_of(run_dir)


def _walk_keys(node, path="", seen=None):
    """Every dict sits at a path the list names and holds only that path's keys. `seen` collects
    each path a non-empty dict was found at, so a caller can show the walk was not vacuous."""
    seen = set() if seen is None else seen
    if isinstance(node, dict):
        allowed = LAN_TOP if path == "" else LAN_NESTED.get(path)
        assert allowed is not None, f"a dict at {path!r}, which the list does not name"
        assert set(node) <= allowed, (path, set(node) - allowed)
        if node and path:
            seen.add(path)
        for k, v in node.items():
            if path == "" and k == "events":
                for e in v:
                    assert isinstance(e, dict) and e.get("type") in LAN_EVENTS, e
                    _walk_keys(e, f"events[{e['type']}]", seen)
            elif path == "coverage":
                _walk_keys(v, "coverage.*", seen)
            else:
                _walk_keys(v, f"{path}.{k}" if path else k, seen)
    elif isinstance(node, list):
        for item in node:
            _walk_keys(item, f"{path}[]", seen)
    else:
        assert node is None or isinstance(node, (str, int, float, bool)), (path, node)
    return seen


def _kind_snapshot(tmp_path, kind):
    if kind == "planted":
        return _planted_snapshot(tmp_path)
    return _snap_of(ui_fixture.plant(tmp_path, kind)[0])


def _containers(node, out=None):
    out = [] if out is None else out
    if isinstance(node, dict):
        out.append(node)
        for v in node.values():
            _containers(v, out)
    elif isinstance(node, list):
        out.append(node)
        for v in node:
            _containers(v, out)
    return out


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


# -- the allow-list -------------------------------------------------------------------------------
def test_the_literal_totals_are_p0s_keys():
    assert LAN_TOTALS == {*vuln_totals([], [], None), "findings"} and LAN_BANDS == set(SEVERITY_BANDS)


@pytest.mark.parametrize("kind", KIND_RUNS)
def test_lan_keys_are_only_the_allow_list(tmp_path, kind):
    lan = lan_view(_kind_snapshot(tmp_path, kind))
    seen = _walk_keys(lan)
    assert set(lan) == LAN_TOP
    if kind != "planted":
        assert lan["shape"] == "lan" and set(lan["coverage"]) == LAN_AREAS
        return
    # the planted run reaches every listed path but a sweep (a finished run records none)
    assert set(LAN_NESTED) - {"events[sweep]"} - seen == set()
    types = {e["type"] for e in lan["events"]}
    assert types <= set(LAN_EVENTS) and "stages" not in lan
    assert types == {"run", "device", "update", "vuln", "finding", "diff", "done"}      # the walk saw them all
    assert set(lan) == LAN_TOP and lan["shape"] == "lan" and lan["external"] is None
    assert set(lan["totals"]) == LAN_TOTALS and set(lan["totals"]["by_severity"]) == LAN_BANDS
    assert set(lan["coverage"]) == LAN_AREAS
    assert next(e for e in lan["events"] if e["type"] == "diff")["diff"]["agents"] == {"before": 3, "after": 2}


def test_planted_values_never_reach_lan(tmp_path):
    body = json.dumps(lan_view(_planted_snapshot(tmp_path)))
    assert [s for s in MUST_GO if s in body] == []
    assert "the TLS check" in body and "the SSH check" in body      # the finding action was rewritten, not dropped
    assert "zz-planted-smb" in body and "zz-planted-web" in body    # the device's own words stay


def test_the_analyst_shape_carries_the_plants(tmp_path):
    """The carriers are really there: the analyst shape holds every one the snapshot reads."""
    body = json.dumps(_planted_snapshot(tmp_path))
    read = ["zz-planted-root", "zz-planted-tool", "zz-planted-ver", "198.51.100.77", "zz-planted-fragile",
            "zz-planted-arg", "zz-planted-target", "zz-planted-log", "testssl", "ssh-audit"]
    assert [s for s in read if s not in body] == []
    raw = json.loads((tmp_path / "zz-planted-root" / "runs" / "lab" / ui_fixture.THIS_RUN / "run.json").read_text())
    assert raw["targets_refused"][0]["reason"] == "zz-planted-refused" and raw["pre_run_gaps"] == ["zz-planted-gap"]
    assert raw["profile_definition"] == {"zz-planted-profile": 1}


def test_finding_actions_read_in_client_words(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    actions = {e["finding"]["rule"]: e["finding"]["action"] for e in lan["events"] if e["type"] == "finding"}
    assert actions["tls-known-weakness"] == ("Patch or reconfigure the TLS service (the TLS check finding and CVE "
                                             "are in the appendix); then retest.")
    assert actions["ssh-weak-algorithms"] == ("Remove the failing key-exchange, host-key, cipher and MAC algorithms from "
                                              "the SSH server configuration (the full list is in the report).")
    assert actions["site-ssh-recheck"] == "Run the SSH check again once the server is changed."


@pytest.mark.parametrize("kind", KIND_RUNS)
def test_an_unknown_key_at_any_depth_is_dropped(tmp_path, kind):
    snap = copy.deepcopy(_kind_snapshot(tmp_path, kind))
    for d in _containers(snap):
        if isinstance(d, dict):
            d["zz-extra-key"] = "zz-extra-value"
    snap["events"].append({"t": 1.0, "type": "zz-event", "id": "192.0.2.1"})
    lan = lan_view(snap)
    body = json.dumps(lan)
    assert "zz-extra" not in body and "zz-event" not in body
    _walk_keys(lan)


def test_never_on_lan(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    assert not {"stages", "logs", "files", "audit_note", "meta"} & set(lan)
    assert not {e["type"] for e in lan["events"]} & {"stage", "log", "audit", "file"}
    assert not {"range", "scanner_ip", "privileged", "tools"} & set(lan["run"])
    assert "deny" not in lan["scope"] and set(lan["knowledge_base"]) <= {"line", "kev"}


def test_every_engine_string_is_client_text(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    engine = [(p, v) for p, v in _valued(lan) if p not in RAW_PATHS]
    assert engine and all(client_text(v) == v for _, v in engine)


def _raw_planted_run(tmp_path, monkeypatch):
    """A full run with a tool word in every device- or client-reported field (RAW_PATHS)."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    dc = next(d for d in inv if d["id"] == "192.0.2.10")
    dc["vendor"] = "Wazuh Inc"
    dc["ports"][0].update({"service": "nmap-svc", "product": "Wazuh manager", "version": "nmap 7.94"})
    dc["names"] = {"netbios": "nmap-box.example.org", "rdp": "WAZUH-RDP", "tls": ["wazuh.example.org"]}
    dc["smb"].update({"name": "nmap-smb", "domain": "WAZUH", "os": "Windows (testssl lab)"})
    dc["wazuh"].update({"name": "wazuh-dc01", "os": "nmap OS"})
    web = next(d for d in inv if d["id"] == "192.0.2.20")
    web["http"][0].update({"url": "http://wazuh.example.org:80", "title": "Wazuh", "webserver": "nginx httpx-front"})
    erp = next(d for d in inv if d["id"] == "192.0.2.21")
    for port in erp["ports"]:
        if port["port"] == 8080:
            port["product"] = "nuclei Tomcat"
        if port["port"] == 8009:
            port["product"] = "naabu Jserv"
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    fin = json.loads((run_dir / "findings.json").read_text())
    fin["findings"][0]["devices"][0]["name"] = "nmap-dc"
    fin["findings"].append({"rule": "agents-not-reporting", "severity": "medium", "title": "Agents not reporting",
                            "action": "Bring them back.", "devices": [],
                            "agents": [{"id": "007", "name": "wazuh-laptop", "ip": "192.0.2.77",
                                        "status": "disconnected", "age_days": 3, "scope": "in scope"}]})
    (run_dir / "findings.json").write_text(json.dumps(fin))
    diff = json.loads((run_dir / "diff.json").read_text())
    diff["changes"] = [{"device": "192.0.2.21", "opened": [8080], "closed": [8009], "filtered": [8009],
                        "versions": []}]
    (run_dir / "diff.json").write_text(json.dumps(diff))
    kb = ui_fixture.make_kb(tmp_path / "kb.sqlite", {"CVE-2026-2001": "nmap flaw in wazuh"})
    monkeypatch.setenv("SCAN_VULNKB", str(kb))
    return run_dir


RAW_PLANTED = {
    f"{_P}.ports[].service": "nmap-svc", f"{_P}.ports[].product": "Wazuh manager",
    f"{_P}.ports[].version": "nmap 7.94", f"{_P}.names.netbios": "nmap-box.example.org",
    f"{_P}.names.rdp": "WAZUH-RDP", f"{_P}.names.tls[]": "wazuh.example.org", f"{_P}.smb.name": "nmap-smb",
    f"{_P}.smb.domain": "WAZUH", f"{_P}.smb.os": "Windows (testssl lab)",
    f"{_P}.http[].url": "http://wazuh.example.org:80", f"{_P}.http[].title": "Wazuh",
    f"{_P}.http[].webserver": "nginx httpx-front", f"{_P}.wazuh.name": "wazuh-dc01", f"{_P}.wazuh.os": "nmap OS",
    "events[device].record.vendor": "Wazuh Inc", "events[vuln].row.title": "nmap flaw in wazuh",
    "events[finding].finding.devices[].name": "nmap-dc", "events[finding].finding.agents[].name": "wazuh-laptop",
    "events[diff].diff.changes[].opened[].product": "nuclei Tomcat",
    "events[diff].diff.changes[].closed[].product": "naabu Jserv",
    "events[diff].diff.changes[].filtered[].product": "naabu Jserv",
}


def test_every_device_reported_field_reaches_lan_as_written(tmp_path, monkeypatch):
    """UI-P1-B5-REV: a tool word in a field a device or the client reported is sent as written."""
    flags = {f"{_P}.smb.{k}" for k in ("dc", "signing", "smbv1", "null_auth")}       # booleans, no text
    assert set(RAW_PLANTED) == RAW_PATHS - flags
    lan = lan_view(_snap_of(_raw_planted_run(tmp_path, monkeypatch)))
    valued = set(_valued(lan))
    assert [(p, v) for p, v in RAW_PLANTED.items() if (p, v) not in valued] == []


def test_engine_written_fields_are_rewritten(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    fin = json.loads((run_dir / "findings.json").read_text())
    fin["findings"][0]["title"] = "Wazuh agent missing"
    (run_dir / "findings.json").write_text(json.dumps(fin))
    vul = json.loads((run_dir / "vulns.json").read_text())
    vul["knowledge_base"]["line"] = "Knowledge base (nmap feed)"
    (run_dir / "vulns.json").write_text(json.dumps(vul))
    inv = json.loads((run_dir / "inventory.json").read_text())
    next(d for d in inv if d["id"] == "192.0.2.110")["tls_issues"][0]["id"] = "nmap-TLS1"
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    lan = lan_view(_snap_of(run_dir))
    assert "the SIEM agent missing" in {e["finding"]["title"] for e in lan["events"] if e["type"] == "finding"}
    assert lan["knowledge_base"]["line"] == "Knowledge base (the scan feed)"
    ids = {i["id"] for e in lan["events"] if e["type"] == "update" for i in e["patch"].get("tls_issues") or []}
    assert "the scan-TLS1" in ids and "nmap-TLS1" not in ids


def test_engine_words_on_a_device_are_rewritten(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    patches = [e["patch"] for e in lan["events"] if e["type"] == "update"]
    issues = {i["id"]: i["finding"] for p in patches for i in p.get("tls_issues") or []}
    assert issues["BREACH"] == "the TLS check: potentially VULNERABLE"
    fails = {f for p in patches for a in p.get("ssh") or [] for f in a["fail"]}
    assert "the SSH check: kex curve weak" in fails
    webs = {w for p in patches for w in p.get("web") or []}
    assert webs == {"zz-planted-web", "the SIEM-panel"}


# -- client words ---------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,want", [
    ("Remove them (see the ssh-audit list in the appendix).", "Remove them (the full list is in the report)."),
    ("SSH-AUDIT said so", "the SSH check said so"),
    ("ran Nmap -sV", "ran the scan -sV"),
    ("NUCLEI found it", "the web check found it"),
    ("testssl.sh and TestSSL", "the TLS check and the TLS check"),
    ("the Wazuh agent", "the SIEM agent"),
    ("the testssl.sh finding", "the TLS check finding"),
    ("THE nmap scan", "THE scan scan"),
    ("The nmap scan", "The scan scan"),
    ("The (see the ssh-audit list in the appendix)", "The (the full list is in the report)"),
    ("nmap", "the scan"),
    ("bathe nmap", "bathe the scan"),
    ("nxc and netexec", "the Windows check and the Windows check"),
    ("HTTPX probe", "the web check probe"),
    ("Naabu ports", "the port scan ports"),
    ("ARP-SCAN found 3", "the network check found 3"),
    ("sslscan says", "the TLS check says"),
    ("nmapper and xnuclei stay", "nmapper and xnuclei stay"),
    # a determiner takes the replacement's "the" (the pen, 29 Nov); "a"/"an" are left as they were (see _DETERMINER)
    ("No Wazuh agent", "No SIEM agent"),
    ("no wazuh agent; any nmap run; each nuclei template", "no SIEM agent; any scan run; each web check template"),
    ("Casino nmap", "Casino the scan"),
])
def test_client_text(raw, want):
    assert client_text(raw) == want


def test_client_text_runs_the_pairs_in_order():
    # the appendix line goes first: with ssh-audit first it would read "(see the the SSH check list ...)"
    assert client_text("x (see the ssh-audit list in the appendix)") == "x (the full list is in the report)"


# -- plain reasons --------------------------------------------------------------------------------
@pytest.mark.parametrize("state,sentence", [("partial", "Part of the network could not be checked in this step."),
    ("failed", "This step could not finish."), ("stopped", "The scan was stopped before this step finished."),
    ("skipped", "This step did not run in this scan.")])
def test_lan_reasons_are_the_plain_sentence(tmp_path, state, sentence):
    snap = _snapshot_with_stage(tmp_path, "tls", state, reason="zz-planted-tool: boom")
    assert snap["coverage"]["tls"]["reason"] == "zz-planted-tool: boom"          # the analyst keeps the raw one
    lan = lan_view(snap)
    assert lan["coverage"]["tls"]["reason"] == sentence
    assert lan["coverage"]["tls"]["word"] == snap["coverage"]["tls"]["word"]
    assert lan["coverage"]["devices"] == {"word": "checked", "reason": None}


def test_the_fragile_sentence(tmp_path):
    assert PLAIN_REASON_LITERAL["fragile"] == "Not probed, on purpose: this device is marked fragile."
    assert feedview.PLAIN_REASON["fragile"] == PLAIN_REASON_LITERAL["fragile"]


def test_plain_reason_is_the_literal_list():
    assert feedview.PLAIN_REASON == PLAIN_REASON_LITERAL


def test_any_other_not_checked_state_reads_did_not_run(tmp_path):
    lan = lan_view(_snap_of(ui_fixture.plant(tmp_path, "stopped_unanalysed")[0]))   # analyse queued, never ran
    assert lan["coverage"]["findings"] == {"word": "not checked in this scan",
                                           "reason": "This step did not run in this scan."}
    assert lan["coverage"]["vulns"]["reason"] == PLAIN_REASON_LITERAL["stopped"]


def test_a_done_step_with_a_missing_file_could_not_be_read(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "findings.json").unlink()
    lan = lan_view(_snap_of(run_dir))
    assert lan["coverage"]["findings"] == {"word": "not checked in this scan",
                                           "reason": "This step's results could not be read."}


def test_a_done_step_with_an_unreadable_file_could_not_be_read(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "vulns.json").write_text('{"vulns": [', encoding="utf-8")       # cut mid-write, no earlier read
    lan = lan_view(_snap_of(run_dir))
    assert lan["coverage"]["vulns"] == {"word": "not checked in this scan",
                                        "reason": "This step's results could not be read."}


def test_an_interrupted_runs_running_step_was_stopped(tmp_path):
    snap = _snap_of(ui_fixture.plant(tmp_path, "interrupted")[0])
    assert snap["run"]["state"] == "interrupted" and snap["coverage"]["ports"]["state"] == "running"
    assert lan_view(snap)["coverage"]["ports"] == {"word": "not checked in this scan",
                                                   "reason": "The scan was stopped before this step finished."}


@pytest.mark.parametrize("kind", ["failed", "unreadable"])
def test_a_broken_run_reads_plain_reasons(tmp_path, kind):
    lan = lan_view(_snap_of(ui_fixture.plant(tmp_path, kind)[0]))
    want = PLAIN_REASON_LITERAL["failed" if kind == "failed" else "not checked"]
    assert {a: c["reason"] for a, c in lan["coverage"].items()} == dict.fromkeys(LAN_AREAS, want)


def test_imported_areas_say_recorded_by_an_import(tmp_path):
    snap = _snap_of(ui_fixture.plant(tmp_path, "imported")[0])
    lan = lan_view(snap)
    for area in ("devices", "ports", "services", "findings"):
        assert snap["coverage"][area]["word"] == RECORDED_WORD
        assert lan["coverage"][area] == {"word": RECORDED_WORD, "reason": PLAIN_REASON_LITERAL["recorded"]}
    assert lan["coverage"]["vulns"] == {"word": "checked", "reason": None}       # that step ran


def test_an_unknown_coverage_word_fails_closed():
    snap = {"coverage": {"tls": {"word": "zz-odd", "reason": "zz-planted-tool", "state": "done"}}, "events": []}
    lan = lan_view(snap)
    assert lan["coverage"]["tls"] == {"word": "not checked in this scan",
                                      "reason": PLAIN_REASON_LITERAL["not checked"]}
    assert lan["coverage"]["devices"] == {"word": "not checked in this scan",
                                          "reason": PLAIN_REASON_LITERAL["not checked"]}


# -- carried from Task 2's reviews ----------------------------------------------------------------
def test_seen_by_keeps_only_the_engines_words(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    hosts = json.loads((run_dir / "hosts.json").read_text())
    words = ["tcp", "arp", "name", "nmap -sn zz", "TCP"]
    for h, w in zip(hosts, words):
        h["seen_by"] = w
    (run_dir / "hosts.json").write_text(json.dumps(hosts))
    lan = lan_view(_snap_of(run_dir))
    seen = {e["id"]: e["record"]["seen_by"] for e in lan["events"] if e["type"] == "device"}
    assert [seen[h["ip"]] for h in hosts] == ["tcp", "arp", "name", None, None, "tcp+arp"]
    assert set(seen.values()) <= SEEN_BY | {None}


def test_fragile_is_a_boolean_and_cidrs_only(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    records = [e["record"] for e in lan["events"] if e["type"] == "device"]
    assert {r["fragile"] for r in records} == {True, False}
    assert all(re.fullmatch(r"[0-9.]+/\d+", c) for c in lan["scope"]["fragile"] + lan["scope"]["allow"])
    assert "192.0.2.250/32" in lan["scope"]["fragile"]


def test_scope_none_stays_none(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (tmp_path / "sites" / "lab" / "site.yml").write_text("{oops", encoding="utf-8")
    snap = _snap_of(run_dir)
    assert snap["scope"] is None and lan_view(snap)["scope"] is None


@pytest.mark.parametrize("kind", KIND_RUNS)
def test_lan_view_is_a_copy(tmp_path, kind):
    snap = _kind_snapshot(tmp_path, kind); before = json.dumps(snap, sort_keys=True)
    lan = lan_view(snap)
    assert json.dumps(snap, sort_keys=True) == before
    mine = {id(c) for c in _containers(snap)}
    assert [c for c in _containers(lan) if id(c) in mine] == []       # new dicts and lists at every depth


def test_two_reads_on_one_memo(tmp_path):
    """The analyst read and the LAN copy share one memo; neither changes what the other sees."""
    memo = FileMemo()
    run_dir, _ = ui_fixture.plant(tmp_path, "full", plants=True)
    first = json.dumps(_snap_of(run_dir, memo=memo), sort_keys=True)
    lan = lan_view(_snap_of(run_dir, memo=memo, lan=True))
    for c in _containers(lan):
        if isinstance(c, dict):
            c["zz-mutated"] = True
    again = _snap_of(run_dir, memo=memo)
    assert json.dumps(again, sort_keys=True) == first


def test_lan_snapshot_reads_no_audit_and_no_logs(tmp_path, monkeypatch):
    calls = []; monkeypatch.setattr(feedview, "audit_lines", lambda *a, **k: calls.append(1) or [])
    snap = _planted_snapshot(tmp_path, lan=True)
    assert calls == [] and snap["logs"] == {}
    body = json.dumps(snap)
    assert "zz-planted-arg" not in body and "zz-planted-log" not in body


# -- the pen's rulings on the first round (24 Nov) ------------------------------------------------
def _valued(node, path=""):
    """(path, value) for every string value, the path as _walk_keys spells it."""
    if isinstance(node, dict):
        for k, v in node.items():
            if path == "" and k == "events":
                for e in v:
                    yield from _valued(e, f"events[{e['type']}]")
            else:
                yield from _valued(v, "coverage.*" if path == "coverage" else (f"{path}.{k}" if path else k))
    elif isinstance(node, list):
        for v in node:
            yield from _valued(v, f"{path}[]")
    elif isinstance(node, str):
        yield path, node


def test_no_stage_name_on_lan_and_steps_is_the_count(tmp_path):
    snap = _planted_snapshot(tmp_path)
    lan = lan_view(snap)
    named = {(p, v) for p, v in _valued(lan) if v.lower() in STAGE_NAMES}
    assert {p for p, _ in named} <= AREA_OR_DEVICE_WORD, named
    assert not {v for _, v in named} & {"discover", "versions", "wazuh", "analyse", "vulns"}
    assert "stage_order" not in lan["run"] and lan["run"]["steps"] == len(snap["run"]["stage_order"]) == 10
    assert snap["run"]["stage_order"][0] == "discover"                  # the analyst shape keeps it


def test_steps_is_none_without_a_stage_list():
    lan = lan_view({"run": {"id": "r", "stage_order": "zz"}, "events": []})
    assert lan["run"] == {"id": "r", "steps": None}


@pytest.mark.parametrize("agents,want", [
    ({"before": 3, "after": 2}, {"before": 3, "after": 2}),
    ({"before": "zz-planted-x", "after": [1]}, {"before": None, "after": None}),
    ({"before": True, "after": 1.5}, {"before": None, "after": None}),
    ({"before": 1, "after": 0, "zz-extra": 9}, {"before": 1, "after": 0}),
    (None, None),
    ("zz-planted-x", None),
])
def test_diff_agents_are_two_counts(tmp_path, agents, want):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    diff = json.loads((run_dir / "diff.json").read_text())
    (run_dir / "diff.json").write_text(json.dumps({**diff, "agents": agents}))
    lan = lan_view(_snap_of(run_dir))
    assert next(e for e in lan["events"] if e["type"] == "diff")["diff"]["agents"] == want


# -- fix round 1 (24 Nov) -------------------------------------------------------------------------
def test_client_text_is_linear_in_a_long_run_of_spaces():
    text = " " * 100_000
    began = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
    assert client_text(text) == text
    assert time.thread_time() - began < 0.1


def test_a_long_string_is_fast_and_capped_on_lan(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    dev = next(d for d in inv if d["id"] == "192.0.2.20")
    dev["names"]["tls"] = [" " * 100_000]
    dev["web"] = [" " * 100_000]                                 # an engine-words field too
    dev["http"][0]["title"] = "x" * 5000
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    snap = _snap_of(run_dir)
    began = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
    lan = lan_view(snap)
    assert time.thread_time() - began < 0.1
    patches = [e["patch"] for e in lan["events"] if e["type"] == "update" and e["id"] == "192.0.2.20"]
    title = next(h["title"] for p in patches for h in p.get("http") or [] if h["title"].startswith("x"))
    assert len(title) == 1000 and title == "x" * 999 + "…"
    tls = next(p["names"]["tls"][0] for p in patches if p.get("names"))
    assert len(tls) == 1000 and tls.endswith("…")
    assert all(len(v) <= 1000 for v in _strings(lan))


def test_http_status_reaches_lan_as_status_code(tmp_path):
    snap = _snap_of(ui_fixture.plant(tmp_path, "full")[0])
    lan = lan_view(snap)
    rows = [h for e in lan["events"] if e["type"] == "update" for h in e["patch"].get("http") or []]
    assert rows and {h["status_code"] for h in rows} == {200, 301}
    raw = json.loads((tmp_path / "runs" / "lab" / ui_fixture.THIS_RUN / "inventory.json").read_text())
    assert all("status_code" not in h for d in raw for h in d["http"])        # the engine's own shape


def test_lan_fragile_keeps_only_networks(tmp_path):
    snap = copy.deepcopy(_snap_of(ui_fixture.plant(tmp_path, "full")[0]))
    snap["scope"]["fragile"] = ["192.0.2.200/32", "192.0.2.9", "zz-planted-x", "300.1.1.1/32", 5, None,
                                "2001:db8::/32", "fe80::1%OSError: zz-planted-tool failed/128"]
    assert lan_view(snap)["scope"]["fragile"] == ["192.0.2.200/32", "192.0.2.9"]        # IPv4 only, as the engine


def test_lan_allow_keeps_only_networks(tmp_path):
    snap = copy.deepcopy(_snap_of(ui_fixture.plant(tmp_path, "full")[0]))
    snap["scope"]["allow"] = ["192.0.2.0/24", "fe80::1%zz-planted-x/128", "not a cidr"]
    assert lan_view(snap)["scope"]["allow"] == ["192.0.2.0/24"]        # the same check as scope.fragile


def test_nan_and_infinity_read_as_none(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    body = (run_dir / "vulns.json").read_text().replace('"cvss": 9.8', '"cvss": NaN').replace(
        '"epss": 0.31', '"epss": Infinity')
    (run_dir / "vulns.json").write_text(body)
    inv = (run_dir / "inventory.json").read_text().replace('"last_keepalive": 1794889894', '"last_keepalive": -Infinity', 1)
    (run_dir / "inventory.json").write_text(inv)
    snap = _snap_of(run_dir)
    json.dumps(snap, allow_nan=False); json.dumps(lan_view(snap), allow_nan=False)
    row = next(e["row"] for e in snap["events"] if e["type"] == "vuln" and e["row"]["cve"] == "CVE-2026-2001")
    assert row["cvss"] is None and row["epss"] is None


def test_a_non_finite_float_never_reaches_lan():
    lan = lan_view({"duration": math.nan, "events": [{"t": math.inf, "type": "done"}]})
    assert lan["duration"] is None and lan["events"] == [{"t": None, "type": "done"}]


# -- fix round 2 (24 Nov) -------------------------------------------------------------------------
# the drafts' table, this file's own copy, run with no guard: client_text must give the same text
_TABLE = [(r"\s*\(see the ssh-audit list in the appendix\)", " (the full list is in the report)"),
          (r"ssh-audit", "the SSH check"), (r"\bnmap\b", "the scan"), (r"\bnuclei\b", "the web check"),
          (r"\btestssl(\.sh)?\b", "the TLS check"), (r"\bwazuh\b", "the SIEM"),
          (r"\bnxc\b|NetExec", "the Windows check"), (r"\bhttpx\b", "the web check"),
          (r"\bnaabu\b", "the port scan"), (r"\barp-scan\b", "the network check"),
          (r"\bsslscan\b", "the TLS check")]


def _unguarded(text):
    for i, (pattern, words) in enumerate(_TABLE):
        if i == 0:
            text = re.sub(pattern, words, text, flags=re.I | re.A)
        else:
            text = re.sub(rf"(?:\b(the) )?(?:{pattern})",
                          lambda m, w=words: (m.group(1) + w[3:]) if m.group(1) else
                          w[4:] if re.search(r"(?:^|\W)(?:no|any|each|every|this|that|its|their|your|our) $",
                                             m.string[:m.start()], re.I | re.A) else w,
                          text, flags=re.I | re.A)
    return text


CORPUS = ["netexec", "nxc", "testssl", "testssl.sh", "NETEXEC ran", "an nxc call", "TESTSSL.SH", "ssh-audit",
          "nmap", "nuclei", "wazuh", "httpx", "naabu", "arp-scan", "sslscan", "The nmap scan", "the testssl.sh finding",
          "x  (see the ssh-audit list in the appendix)", "(see the ssh-audit list in the appendix)" + " " * 50 + "x",
          "  \t (SEE THE SSH-AUDIT LIST IN THE APPENDIX) and nmap", "nmapper xnuclei testssl_x arp-scanner",
          "the  nmap", "bathe nmap", "Kelvin \u212a nmap", "", "no tools here", "No Wazuh agent", "Casino nmap",
          "every  nmap", "its nuclei and THEIR testssl.sh", "x_no nmap"]


@pytest.mark.parametrize("text", CORPUS)
def test_client_text_is_the_unguarded_table(text):
    assert client_text(text) == _unguarded(text)


@pytest.mark.parametrize("raw,want", [("netexec", "the Windows check"), ("nxc", "the Windows check"),
                                      ("testssl", "the TLS check"), ("testssl.sh", "the TLS check")])
def test_each_guard_key_alone(raw, want):
    assert client_text(raw) == want


def test_pattern_one_is_linear_when_its_words_are_there():
    text = "(see the ssh-audit list in the appendix)" + " " * 40000 + "x"
    began = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
    out = client_text(text)
    assert time.thread_time() - began < 0.1
    assert out == " (the full list is in the report)" + " " * 40000 + "x"


def test_the_cap_never_cuts_a_word_to_a_tool_name():
    capped = feedview._lan_text("x" * 994 + " nmapper and more")
    assert len(capped) <= 1000 and client_text(capped) == capped and capped == "x" * 994 + " …"
    assert feedview._lan_text("x" * 5000) == "x" * 999 + "…"                 # one word from the start: cut there


def test_the_cap_comes_after_the_rewrite(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    fin = json.loads((run_dir / "findings.json").read_text())
    fin["findings"][0]["action"] = "nmap " * 300
    (run_dir / "findings.json").write_text(json.dumps(fin))
    lan = lan_view(_snap_of(run_dir))
    action = next(e["finding"]["action"] for e in lan["events"] if e["type"] == "finding")
    assert len(action) <= 1000 and action.endswith("…") and "nmap" not in action
    assert action.startswith("the scan the scan") and client_text(action) == action
    assert len(action) > 900          # cut after the rewrite: capping first would leave 999 characters of "nmap "


def test_overlong_numbers_read_as_none_on_both_shapes(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "vulns.json").write_text((run_dir / "vulns.json").read_text().replace('"cvss": 9.8', '"cvss": 1e999'))
    snap = _snap_of(run_dir)
    lan = lan_view(snap)
    for shape in (snap, lan):
        json.dumps(shape, allow_nan=False)
        row = next(e["row"] for e in shape["events"] if e["type"] == "vuln" and e["row"]["cve"] == "CVE-2026-2001")
        assert row["cvss"] is None


def test_http_rows_never_change_the_memo(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    memo = FileMemo()
    _snap_of(run_dir, memo=memo)
    cached = memo.read_json(run_dir / "inventory.json")
    assert all("status_code" not in h for d in cached for h in d["http"])
    assert cached == json.loads((run_dir / "inventory.json").read_text())


@pytest.mark.parametrize("row,want", [({"status": True}, None), ({"status": "200"}, None),
                                      ({"status": 200, "status_code": "200"}, None),
                                      ({"status_code": False}, None), ({"status": 404}, 404)])
def test_status_code_is_an_int_or_none(tmp_path, row, want):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    dev = next(d for d in inv if d["id"] == "192.0.2.20")
    dev["http"] = [{"port": 80, "url": "http://192.0.2.20:80", "title": "t", "webserver": "w", **row}]
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    lan = lan_view(_snap_of(run_dir))
    rows = [h for e in lan["events"] if e["type"] == "update" and e["id"] == "192.0.2.20"
            for h in e["patch"].get("http") or []]
    assert [h.get("status_code") for h in rows] == [want]


# -- fix round 3 (24 Nov) -------------------------------------------------------------------------
SLOW_CAP = "x" * 998 + "-x" + "y" * 100          # a word character at index 999: the back-off runs


def test_the_cap_back_off_is_linear(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    dev = next(d for d in inv if d["id"] == "192.0.2.20")
    dev["names"]["tls"] = [SLOW_CAP] * 200
    dev["http"] = [{"port": 80, "url": SLOW_CAP, "title": SLOW_CAP, "webserver": SLOW_CAP, "status": 200}] * 50
    dev["web"] = [SLOW_CAP] * 50
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    snap = _snap_of(run_dir)
    began = time.thread_time()                      # NEXT 326: thread CPU, not the wall clock
    lan = lan_view(snap)
    assert time.thread_time() - began < 0.1
    want = "x" * 998 + "-…"                       # the cut already ends on a boundary: nothing backed off
    patches = [e["patch"] for e in lan["events"] if e["type"] == "update" and e["id"] == "192.0.2.20"]
    assert next(p["names"]["tls"] for p in patches if p.get("names")) == [want] * 200
    rows = next(p["http"] for p in patches if p.get("http"))
    assert {(h["url"], h["title"], h["webserver"]) for h in rows} == {(want, want, want)} and len(rows) == 50


def test_the_cap_keeps_a_whole_word_before_the_cut():
    assert feedview._cap("x" * 995 + " abc" + " more" * 5) == "x" * 995 + " abc…"      # index 999 is a space


def test_an_overlong_number_in_an_audit_line_reads_none(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full", audit=False)
    line = {**ui_fixture.audit_record("this"), "elapsed": "ZZ"}
    (tmp_path / "runs" / "lab" / "audit.jsonl").write_text(json.dumps(line).replace('"ZZ"', "1e999") + "\n")
    snap = _snap_of(run_dir)
    lines = [e["line"] for e in snap["events"] if e["type"] == "audit"]
    assert len(lines) == 1 and "elapsed" in lines[0] and lines[0]["elapsed"] is None
    json.dumps(snap, allow_nan=False)


def test_a_bool_status_gives_no_status_code_on_the_analyst_shape(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = json.loads((run_dir / "inventory.json").read_text())
    dev = next(d for d in inv if d["id"] == "192.0.2.20")
    dev["http"] = [{"port": 80, "url": "http://192.0.2.20:80", "title": "t", "webserver": "w", "status": True}]
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    rows = [h for e in _snap_of(run_dir)["events"] if e["type"] == "update" and e["id"] == "192.0.2.20"
            for h in e["patch"].get("http") or []]
    assert len(rows) == 1 and rows[0]["status_code"] is None and rows[0]["status"] is True


def test_the_report_flag_is_two_booleans_in_both_shapes(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    assert _snap_of(run_dir)["run"]["report"] == {"html": False, "pdf": False}
    (run_dir / "report.html").write_text("<p>x</p>")
    assert _snap_of(run_dir)["run"]["report"] == {"html": True, "pdf": False}
    (run_dir / "report.pdf").write_bytes(b"%PDF")
    snap = _snap_of(run_dir)
    assert snap["run"]["report"] == {"html": True, "pdf": True}
    assert lan_view(snap)["run"]["report"] == {"html": True, "pdf": True}
    snap["run"]["report"] = {"html": "yes", "pdf": 1, "extra": True}              # the LAN type is BOOL: a string or int is False
    assert lan_view(snap)["run"]["report"] == {"html": False, "pdf": False}


@pytest.mark.parametrize("port", ["443", True, 443.0, None, ["443"]])
def test_a_tls_issue_port_that_is_not_an_int_is_dropped_on_the_lan(tmp_path, port):
    """NEXT 80: the server types every LAN port field; a string port in a run file never reaches the client as one."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full", plants=True)
    inv = json.loads((run_dir / "inventory.json").read_text())
    next(d for d in inv if d["id"] == "192.0.2.110")["tls_issues"][0]["port"] = port
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    lan = lan_view(_snap_of(run_dir))
    ports = [i["port"] for e in lan["events"] if e["type"] == "update" and e["id"] == "192.0.2.110"
             for i in e["patch"].get("tls_issues") or []]
    assert ports and ports[0] is None            # the planted issue's own port, whatever the other devices hold


def _update(patch=None, **kw):
    return {"t": 1, "type": "update", "id": "192.0.2.5", "what": "ports", "patch": patch or {}, **kw}


PORT_PLACES = {                       # NEXT 80 (review MUST-1): every LAN port field, event by event
    "the update event's own port": (lambda p: _update(port=p), lambda o: o["port"]),
    "a port record": (lambda p: _update({"ports": [{"port": p}]}), lambda o: o["patch"]["ports"][0]["port"]),
    "an http record": (lambda p: _update({"http": [{"port": p}]}), lambda o: o["patch"]["http"][0]["port"]),
    "an ssh record": (lambda p: _update({"ssh": [{"port": p}]}), lambda o: o["patch"]["ssh"][0]["port"]),
    "a vuln row": (lambda p: {"t": 1, "type": "vuln", "row": {"port": p}}, lambda o: o["row"]["port"]),
    "a diff change": (lambda p: {"t": 1, "type": "diff",
                                 "diff": {"changes": [{"opened": [{"port": p}], "closed": [{"port": p}]}]}},
                      lambda o: o["diff"]["changes"][0]["opened"][0]["port"]),
}


@pytest.mark.parametrize("place", sorted(PORT_PLACES))
@pytest.mark.parametrize("bad", ["443", True, 443.0])
def test_a_port_that_is_not_an_int_is_dropped_wherever_the_lan_feed_has_one(place, bad):
    build, read = PORT_PLACES[place]
    event = build(bad)
    out = feedview._copy(event, feedview._LAN_EVENT_SHAPES[event["type"]])
    assert read(out) is None, place
    good = feedview._copy(build(443), feedview._LAN_EVENT_SHAPES[event["type"]])
    assert read(good) == 443


# -- SAFETY NEXT 162: one more top-level key, a bool --------------------------------------------------------------------------

def test_next162_lan_top_grows_by_exactly_the_stop_flag():
    import app.feedview as fv
    assert fv.LAN_TOP == ("id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
                          "duration", "events", "totals", "coverage", "shape", "progress", "stop_unconfirmed",
                          "not_exact_recorded")                                  # NEXT 278: one more bool, nothing else
    assert fv._LAN_PARTS["stop_unconfirmed"] == fv.BOOL


def test_next162_the_flag_is_a_plain_file_seen_by_lstat_only(tmp_path):
    import app.feedview as fv
    from app.manager import STOP_MARKER
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    assert fv.stop_unconfirmed(run_dir) is False                              # missing: today's output
    (tmp_path / "file").write_text("x")
    (run_dir / STOP_MARKER).symlink_to(tmp_path / "file")
    assert fv.stop_unconfirmed(run_dir) is False                              # a link is no marker
    (run_dir / STOP_MARKER).unlink()
    (run_dir / STOP_MARKER).mkdir()
    assert fv.stop_unconfirmed(run_dir) is False                              # nor a folder
    (run_dir / STOP_MARKER).rmdir()
    (run_dir / STOP_MARKER).write_bytes(b"")
    assert fv.stop_unconfirmed(run_dir) is True
    assert fv.stop_unconfirmed(tmp_path / "no-such") is False                 # unreadable: False, never raised
    src = Path(fv.__file__).read_text()
    body = src[src.index("def stop_unconfirmed("):src.index("\n\n\n", src.index("def stop_unconfirmed("))]
    assert "os.lstat(run_dir / STOP_MARKER)" in body and "open(" not in body and "read" not in body.split('"""')[2]


def test_next162_187_both_snapshots_carry_it_and_the_lan_copy_is_a_bool(tmp_path):
    from app.manager import STOP_MARKER
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    assert _snap_of(run_dir)["stop_unconfirmed"] is False                     # NEXT 187: the loopback shape carries it too
    assert _snap_of(run_dir, lan=True)["stop_unconfirmed"] is False
    (run_dir / STOP_MARKER).write_bytes(b"")
    assert _snap_of(run_dir)["stop_unconfirmed"] is True                      # a restarted loopback console's pages read it
    snap = _snap_of(run_dir, lan=True)
    assert snap["stop_unconfirmed"] is True and lan_view(snap)["stop_unconfirmed"] is True
    assert lan_view({**snap, "stop_unconfirmed": "yes"})["stop_unconfirmed"] is False     # anything but True is False
    assert set(lan_view(snap)) == LAN_TOP


def test_next162_while_the_stop_is_not_confirmed_no_lan_reason_says_stopped(tmp_path):
    """The client's view never says a step "was stopped" while the loopback console marks the stop as not confirmed; without the
    marker, today's sentence. Every other reason is unchanged."""
    from app.manager import STOP_MARKER
    run_dir = ui_fixture.plant(tmp_path, "stopped_unanalysed")[0]
    plain = lan_view(_snap_of(run_dir, lan=True))
    assert plain["coverage"]["vulns"]["reason"] == PLAIN_REASON_LITERAL["stopped"]
    (run_dir / STOP_MARKER).write_bytes(b"")
    marked = lan_view(_snap_of(run_dir, lan=True))
    assert marked["coverage"]["vulns"]["reason"] == (
        "This step was still running when the stop was asked, and the scan did not confirm it stopped.")
    assert marked["coverage"]["findings"] == plain["coverage"]["findings"] == {
        "word": "not checked in this scan", "reason": "This step did not run in this scan."}
    for area, c in marked["coverage"].items():
        assert c["reason"] != PLAIN_REASON_LITERAL["stopped"], area
        if c != plain["coverage"][area]:
            assert plain["coverage"][area]["reason"] == PLAIN_REASON_LITERAL["stopped"], area
    assert feedview.PLAIN_REASON == PLAIN_REASON_LITERAL                       # the table itself unchanged


# -- NEXT 354 MF1/MF2: the KB's KEV date and a finding's CVE id reach the LAN feed only as what they are --------------

@pytest.mark.parametrize("value, kept", [("2026-11-10", "2026-11-10"), ("2026-11-10<script>", None), ("x" * 300, None),
                                         ("2026-1-1", None), ("\u0662026-11-10", None), (20261110, None), (None, None),
                                         ("<b>2026-11-10</b>", None)])
def test_next354_the_kb_kev_value_is_a_date_or_nothing(value, kept):
    import app.feedview as fv
    got = fv._copy({"line": "Knowledge base as of", "kev": value, "nvd": "2026-11-12", "oval": {"x": 1}}, fv._LAN_PARTS["knowledge_base"])
    assert set(got) <= {"line", "kev"} and got["kev"] == kept


@pytest.mark.parametrize("value, kept", [("CVE-2099-0001", "CVE-2099-0001"), ("cve-2099-0001", None), ("CVE-2099-0001 <b>x</b>", None),
                                         ("CVE-2099-" + "1" * 300, None), ("CVE-2099-12", None), ("CVE-2099-1234567890", None), ("CVE-2099-123456789", "CVE-2099-123456789"), ("CVE-\u0662099-0001", None),
                                         (["CVE-2099-0001"], None), (5, None)])
def test_next354_a_finding_cve_is_a_cve_id_or_nothing(value, kept):
    import app.feedview as fv
    shape = fv._LAN_EVENT_SHAPES["finding"]
    got = fv._copy({"t": 0, "type": "finding", "finding": {"rule": "web-template-kev", "severity": "high", "title": "t", "action": "a",
                                                           "devices": [], "cve": value}}, shape)
    assert got["finding"]["cve"] == kept
