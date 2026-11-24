"""app/feedview.py `lan_view`: the client's copy of a run (P1 Task 3; I6, N2, B4, B5).

The allow-list and the plain sentences below are this file's own literal copies of
global-constraints.md, never the product's constants: a key the product adds to its list fails
here. `MUST_GO` comes from the fixture, which plants every carrier into the run's own files.
"""
import copy
import json
import re
from pathlib import Path

import pytest

import ui_fixture
from app import feedview
from app.feedview import FileMemo, client_text, lan_view, snapshot
from app.manager import ScanManager
from scanengine.report_vulns import SEVERITY_BANDS, vuln_totals
from ui_fixture import MUST_GO

LAN_TOP = {"id", "label", "sample", "site", "engagement", "scope", "run", "knowledge_base", "external",
           "duration", "events", "totals", "coverage", "shape"}
LAN_TOTALS = {"devices_found", "devices_matched", "matches", "cves", "kev", "not_confirmed", "by_severity",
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
    "run": {"id", "profile", "started", "finished", "steps", "state"},         # steps, never stage_order
    "knowledge_base": {"line"},
    "totals": LAN_TOTALS,
    "totals.by_severity": LAN_BANDS,
    "coverage": LAN_AREAS,
    "coverage.*": {"word", "reason"},
    **{f"events[{t}]": keys for t, keys in LAN_EVENTS.items()},
    "events[device].record": {"id", "ips", "macs", "vendor", "seen_by", "fragile", "service"},
    _P: {"role", "role_provisional", "ports", "names", "smb", "smb_signing", "http", "web", "tls_issues", "ssh",
         "wazuh", "wazuh_checked"},
    f"{_P}.ports[]": {"port", "proto", "service", "product", "version"},
    f"{_P}.names": {"netbios", "rdp", "tls"},
    f"{_P}.smb": {"name", "domain", "os", "dc", "signing", "smbv1", "null_auth"},
    f"{_P}.http[]": {"port", "url", "status_code", "title", "webserver"},
    f"{_P}.tls_issues[]": {"port", "id", "kind", "severity", "finding", "cve"},
    f"{_P}.ssh[]": {"port", "fail"},
    f"{_P}.wazuh": {"name", "os", "status", "last_keepalive"},
    "events[vuln].row": {"device", "port", "cve", "cvss", "kev", "epss", "confidence", "status", "source", "title"},
    "events[finding].finding": {"rule", "severity", "title", "action", "devices", "agents"},
    "events[finding].finding.devices[]": {"id", "name"},
    "events[finding].finding.agents[]": {"id", "name", "ip", "status", "age_days", "scope"},
    "events[diff].diff": {"previous", "new", "gone", "agents", "changes"},
    "events[diff].diff.agents": {"before", "after"},
    "events[diff].diff.changes[]": {"id", "opened", "closed"},
    "events[diff].diff.changes[].opened[]": {"port", "proto", "product"},
    "events[diff].diff.changes[].closed[]": {"port", "proto", "product"},
}
PLAIN_REASON_LITERAL = {
    "partial": "Part of the network could not be checked in this step.",
    "failed": "This step could not finish.",
    "stopped": "The scan was stopped before this step finished.",
    "skipped": "This step did not run in this scan.",
    "not checked": "This step did not run in this scan.",
    "recorded": "From an imported scan file, not a scan this console ran.",
    "fragile": "Not probed, on purpose: this device is marked fragile.",
}
RECORDED_WORD = "recorded by an import"
STAGE_NAMES = {"discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse"}
# where a value may still equal a stage's name: the update's area word (the coverage area names
# ports, smb, web, tls, ssh) and the device's own service name (port 22 is "ssh")
AREA_OR_DEVICE_WORD = {"events[update].what", "events[update].patch.ports[].service"}
SEEN_BY = {"tcp", "arp", "tcp+arp", "name"}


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


def _walk_keys(node, path=""):
    """Every dict sits at a path the list names and holds only that path's keys; at least one of
    each kind of event was seen so the walk is not vacuous."""
    if isinstance(node, dict):
        allowed = LAN_TOP if path == "" else LAN_NESTED.get(path)
        assert allowed is not None, f"a dict at {path!r}, which the list does not name"
        assert set(node) <= allowed, (path, set(node) - allowed)
        for k, v in node.items():
            if path == "" and k == "events":
                for e in v:
                    assert isinstance(e, dict) and e.get("type") in LAN_EVENTS, e
                    _walk_keys(e, f"events[{e['type']}]")
            elif path == "coverage":
                _walk_keys(v, "coverage.*")
            else:
                _walk_keys(v, f"{path}.{k}" if path else k)
    elif isinstance(node, list):
        for item in node:
            _walk_keys(item, f"{path}[]")
    else:
        assert node is None or isinstance(node, (str, int, float, bool)), (path, node)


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


def test_lan_keys_are_only_the_allow_list(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    _walk_keys(lan)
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


def test_an_unknown_key_at_any_depth_is_dropped(tmp_path):
    snap = copy.deepcopy(_planted_snapshot(tmp_path))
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
    assert "deny" not in lan["scope"] and set(lan["knowledge_base"]) == {"line"}


def test_every_string_is_client_text(tmp_path):
    lan = lan_view(_planted_snapshot(tmp_path))
    assert all(client_text(s) == s for s in _strings(lan))


# -- client words ---------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,want", [
    ("Remove them (see the ssh-audit list in the appendix).", "Remove them (the full list is in the report)."),
    ("SSH-AUDIT said so", "the SSH check said so"),
    ("ran Nmap -sV", "ran the scan -sV"),
    ("NUCLEI found it", "the web check found it"),
    ("testssl.sh and TestSSL", "the TLS check and the TLS check"),
    ("the Wazuh agent", "the SIEM agent"),
    ("the testssl.sh finding", "the TLS check finding"),
    ("THE nmap scan", "the scan scan"),
    ("nmap", "the scan"),
    ("bathe nmap", "bathe the scan"),
    ("nxc and netexec", "the Windows check and the Windows check"),
    ("HTTPX probe", "the web check probe"),
    ("Naabu ports", "the port scan ports"),
    ("ARP-SCAN found 3", "the network check found 3"),
    ("sslscan says", "the TLS check says"),
    ("nmapper and xnuclei stay", "nmapper and xnuclei stay"),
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
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    (run_dir / "findings.json").unlink()
    lan = lan_view(_snap_of(run_dir))
    assert lan["coverage"]["findings"] == {"word": "not checked in this scan",
                                           "reason": "This step did not run in this scan."}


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


def test_lan_view_is_a_copy(tmp_path):
    snap = _planted_snapshot(tmp_path); before = json.dumps(snap, sort_keys=True)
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
