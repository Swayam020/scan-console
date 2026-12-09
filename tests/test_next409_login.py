"""NEXT 409 (CAM-DEFLOGIN-1N): the vendor default-login read, wired end to end.

The check itself (table, request, verdict, wire) is scanengine/loginread.py + loginwire.py; the
door is `Guard.loginread`, the sibling of `Guard.hvread`; the stage is scanengine/stages/login.py.
This file pins the WIRING (what a worktree without the feature must fail on, RED) and the door's
refusal rules, offline: the wire is a fake (loginwire.exchange_plain monkeypatched), no socket is
opened, documentation addresses only.
"""
import hashlib
import json

import pytest

from helpers import make_ctx, make_scope
from scanengine import loginread, loginwire, pipeline
from scanengine import site as site_mod
from scanengine.grammar import Ctx, Refused
from scanengine.hvread import Answer

IP = "192.0.2.10"
CFG = __import__("pathlib").Path(__file__).resolve().parents[1] / "config"


def _row(maker="testcam", user="testuser", password="testpass123", ports=(80,)):   # pragma: allowlist secret
    sha = hashlib.sha256(json.dumps({"maker": maker, "user": user, "password": password},
                                    sort_keys=True).encode()).hexdigest()[:12]
    return {"maker": maker, "user": user, "password": password, "ports": list(ports),
            "source": "vendor doc", "sha": sha}


def _table(rows):
    return {"rows": rows, "errors": [], "table_sha256": "0" * 64}


# --- the wiring a scan needs --------------------------------------------------------------------

def test_pipeline_wires_login_after_web():
    assert "login" in pipeline.STAGE_ORDER
    assert pipeline.STAGE_ORDER.index("login") == pipeline.STAGE_ORDER.index("web") + 1
    assert pipeline.DEPENDS["login"] == "web"
    # the spec: login seconds count in the run's time budget like every other probe stage
    assert "login" in pipeline.BUDGET_STAGES
    assert "login" in pipeline.BUDGET_COUNTED
    # a probe stage: while the auto-fragile set is not in place it is blocked, not exempt
    assert "login" not in pipeline.NO_PROBE_STAGES
    assert "login" in pipeline.default_registry()


def test_stage_context_carries_login_read():
    from scanengine.stages import StageContext
    import dataclasses
    names = {f.name for f in dataclasses.fields(StageContext)}
    assert "login_read" in names
    ctx = make_ctx(None)
    assert ctx.login_read is False


def test_site_reads_default_login_read(tmp_path):
    assert site_mod._default_login_read(None, "f", "site:") is False
    assert site_mod._default_login_read(True, "f", "default_login_read: true") is True
    assert site_mod._default_login_read(False, "f", "default_login_read: false") is False
    with pytest.raises(site_mod.SiteError):
        site_mod._default_login_read(True, "f", "default_login_read: yes\ndefault_login_read: true")


def test_site_class_defaults_off():
    import dataclasses
    fields = {f.name: f for f in dataclasses.fields(site_mod.Site)}
    assert fields["default_login_read"].default is False


def test_profiles_standard_and_full_run_login():
    from scanengine.engagement import load_profiles
    profiles = load_profiles(CFG / "profiles.yml")
    assert "login" in profiles["standard"]["stages"]
    assert "login" in profiles["full"]["stages"]
    assert "login" not in profiles["quick"]["stages"]      # a fast sweep stays fast


def test_console_stage_order_matches_engine():
    from app.web_scans import STAGE_ORDER as WEB_ORDER
    assert WEB_ORDER == pipeline.STAGE_ORDER


def test_run_files_and_purge_know_login_json():
    from app.web_runs import RUN_FILES
    from scanengine import purge
    assert "login.json" in RUN_FILES
    assert "login.json" in purge.DERIVED_NAMES             # rebuildable, never "unclassified"


def test_analyse_hook_makes_the_finding(tmp_path):
    """loginread.apply is what analyse calls: a works entry is one high finding citing the row."""
    (tmp_path / "login.json").write_text(json.dumps({"table_sha256": "a" * 64, "entries": [
        {"id": IP, "maker": "testcam", "url": f"http://{IP}/", "port": 80,
         "table_sha": "a" * 12, "row_sha": "b" * 12, "verdict": "works"},
        {"id": "192.0.2.11", "maker": "testcam", "url": "http://192.0.2.11/", "port": 80,
         "table_sha": "a" * 12, "row_sha": "b" * 12, "verdict": "unknown"},
    ]}))
    devices = [{"id": IP, "display_name": "cam-a", "ips": [IP], "names": {"netbios": "cam-a"}},
               {"id": "192.0.2.11", "display_name": "cam-b", "ips": ["192.0.2.11"], "names": {"netbios": "cam-b"}}]
    findings, notes = loginread.apply([], devices, tmp_path)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rule"] == "default-login:testcam"
    assert findings[0]["title"] == "Vendor default login works on cam-a"
    assert len(notes) == 1 and "not verified" in notes[0]


# --- the guard's door -----------------------------------------------------------------------------

def _guard(tmp_path, table):
    from scanengine.guard import Guard, HANDOFF_REFUSAL  # noqa: F401
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.99/32"])
    g = Guard(Ctx(scope, run, tmp_path / "tpl", {}), tmp_path / "audit.jsonl", {})
    g.login_table = table
    return g


def _ok_answer():
    return Answer(error=None, version=11, status=200, reason="OK",
                  headers=(("Content-Length", "5"),), body=b"<html>", cert_der=None,
                  bytes_read=60, writes=1)


def test_guard_door_refuses_a_row_it_does_not_hold(tmp_path, monkeypatch):
    from scanengine.guard import Guard  # noqa: F401
    monkeypatch.setattr(loginwire, "exchange_plain", lambda *a, **k: _ok_answer())
    g = _guard(tmp_path, _table([]))
    with pytest.raises(Refused):
        g.loginread(IP, 80, "http", _row())               # an empty table copy reads nothing
    g2 = _guard(tmp_path, _table([_row()]))
    with pytest.raises(Refused):                          # a row the guard never pinned
        g2.loginread(IP, 80, "http", {**_row(), "sha": "f" * 12})
    with pytest.raises(Refused):                          # a port the row does not name
        g2.loginread(IP, 8080, "http", _row())
    with pytest.raises(Refused):                          # outside the run's scope
        g2.loginread("198.51.100.7", 80, "http", _row())


def test_guard_door_reads_once_and_audits_no_pair(tmp_path, monkeypatch):
    g = _guard(tmp_path, _table([_row()]))
    calls = []
    monkeypatch.setattr(loginwire, "exchange_plain",
                        lambda ip, port, req, **k: calls.append(req) or _ok_answer())
    answer, verdict = g.loginread(IP, 80, "http", _row())
    assert verdict == loginread.WORKS and answer.status == 200
    assert len(calls) == 1                                # exactly one request went out
    with pytest.raises(Refused):                          # one try per (address, port)
        g.loginread(IP, 80, "http", _row())
    audit = (g.ctx.run_dir.parent / "audit.jsonl").read_text()
    assert _row()["sha"] in audit                         # the row's sha256 prefix is citable
    assert "testuser" not in audit and "testpass123" not in audit   # the pair never is


def test_guard_door_refuses_while_handoff_held(tmp_path, monkeypatch):
    monkeypatch.setattr(loginwire, "exchange_plain", lambda *a, **k: _ok_answer())
    g = _guard(tmp_path, _table([_row()]))
    g.hold_handoff()
    from scanengine.guard import HANDOFF_REFUSAL
    with pytest.raises(Refused) as exc:
        g.loginread(IP, 80, "http", _row())
    assert str(exc.value) == HANDOFF_REFUSAL


# --- the stage ------------------------------------------------------------------------------------

def _httpx_row(url=IP, port=80, scheme="http", webserver="testcam ipc 1.0"):
    return json.dumps({"url": f"{scheme}://{url}:{port}/", "host": url, "port": port,
                       "scheme": scheme, "status_code": 200, "title": "cam",
                       "webserver": webserver, "tech": []})


def _plant(ctx_run, lines):
    (ctx_run / "httpx.json").write_text("\n".join(lines) + "\n")
    (ctx_run / "hosts.json").write_text("[]")


def test_stage_skips_when_the_site_did_not_turn_it_on(tmp_path):
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    ctx = make_ctx(run)
    res = login_stage.run(ctx)                            # ctx.login_read defaults False
    assert res.state == "skipped" and "default-login check is off" in res.reason


def test_stage_records_a_works_entry(tmp_path, monkeypatch):
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    _plant(run, [_httpx_row()])
    ctx = make_ctx(run)
    ctx.login_read = True
    row = _row()
    ctx.guard.login_table = _table([row])
    ctx.guard.loginread = lambda ip, port, scheme, r: (_ok_answer(), loginread.WORKS)
    res = login_stage.run(ctx)
    assert res.state == "done"
    body = json.loads((run / "login.json").read_text())
    assert body["entries"] == [{"id": IP, "maker": "testcam", "url": f"http://{IP}:80/",
                                "port": 80, "table_sha": "0" * 12, "row_sha": row["sha"],
                                "verdict": "works"}]
    assert body["table_sha256"] == "0" * 64               # citable table version
    assert res.counts["works"] == 1


def test_stage_unknown_maker_reads_nothing(tmp_path):
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    _plant(run, [_httpx_row(webserver="mysterybox")])     # no table maker in the hint
    ctx = make_ctx(run)
    ctx.login_read = True
    calls = []
    ctx.guard.login_table = _table([_row()])
    ctx.guard.loginread = lambda *a: (calls.append(a) or (_ok_answer(), loginread.WORKS))
    res = login_stage.run(ctx)
    assert res.state == "done" and calls == []
    assert json.loads((run / "login.json").read_text())["entries"] == []


def test_stage_https_only_is_a_named_skip(tmp_path):
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    _plant(run, [_httpx_row(scheme="https", port=443)])
    ctx = make_ctx(run)
    ctx.login_read = True
    ctx.guard.login_table = _table([_row(ports=(443,))])
    ctx.guard.loginread = lambda *a: pytest.fail("https must never be asked")
    res = login_stage.run(ctx)
    entries = json.loads((run / "login.json").read_text())["entries"]
    assert entries[0]["verdict"] == "skipped" and entries[0]["why"] == "no-web"
    assert res.state == "done"


# --- SFH-9D ST3, ST4: an input the stage cannot read is said, never read as "nothing there" -------

def _login_ctx(run, calls):
    ctx = make_ctx(run)
    ctx.login_read = True
    ctx.guard.login_table = _table([_row()])
    ctx.guard.loginread = lambda *a: (calls.append(a) or (_ok_answer(), loginread.WORKS))
    return ctx


def test_stage_an_unreadable_httpx_json_is_a_skip_not_zero_candidates(tmp_path):
    """SFH-9D ST3 (login.py _candidates): httpx.json exists but cannot be read (OSError; here a directory in its place).
    Contract: StageResult("skipped") whose reason contains "no web results", and no door call; today it is "done" with
    candidates=0, which reads as "no default login works" for a check that never ran.
    A MISSING httpx.json is not this case: parsers.jsonl reads a missing file as no rows (httpx writes no -o file when
    it finds nothing), so it never reaches the OSError clause; it is left as it is and not pinned here."""
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    (run / "hosts.json").write_text("[]")
    (run / "httpx.json").mkdir()                          # exists, but read_text raises IsADirectoryError
    calls = []
    res = login_stage.run(_login_ctx(run, calls))
    assert calls == []
    assert res.state == "skipped" and "no web results" in (res.reason or ""), res


def test_stage_an_empty_readable_httpx_json_is_still_done_with_no_candidates(tmp_path):
    """SFH-9D ST3 guard: an empty but readable httpx.json (the web stage ran and answered nothing) stays "done" with
    0 candidates; only an unreadable file becomes the skip."""
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    (run / "hosts.json").write_text("[]")
    (run / "httpx.json").write_text("")
    calls = []
    res = login_stage.run(_login_ctx(run, calls))
    assert calls == []
    assert res.state == "done" and res.counts["candidates"] == 0


@pytest.mark.parametrize("hosts, unreadable", [
    ("{not json", True),                                  # corrupt
    ('{"ip": "192.0.2.10"}', True),                       # JSON, but not the list discover writes
    (None, True),                                         # missing
    ("[]", False),                                        # readable, no hosts: nothing to say
], ids=["corrupt", "not-a-list", "missing", "readable"])
def test_stage_unreadable_hosts_json_is_noted_in_the_counts(tmp_path, hosts, unreadable):
    """SFH-9D ST4 (login.py _hints): hosts.json gives the MAC maker hints. When it cannot be read the stage may still run
    on the web answers' own hints, but the counts must say the MAC hints were missing: contract,
    `counts["hints_unreadable"] is True` for a corrupt file, a file that is not a JSON list, and a missing file; absent
    or false for a readable one. Missing counts as unreadable by choice: discover always writes hosts.json (an empty list
    when nothing is live, discover.py:206) and ports.py:134 cannot run without it, so a missing file in a run that
    reached `login` is lost data, not "no hosts"."""
    from scanengine.stages import login as login_stage
    run = tmp_path / "run"
    run.mkdir()
    (run / "httpx.json").write_text(_httpx_row() + "\n")
    if hosts is not None:
        (run / "hosts.json").write_text(hosts)
    res = login_stage.run(_login_ctx(run, []))
    assert res.counts.get("hints_unreadable", False) is unreadable, res.counts
