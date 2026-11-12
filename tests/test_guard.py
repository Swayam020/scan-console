import json
import os
import threading
import time

import pytest

from helpers import make_scope
from scanengine.grammar import Ctx, Grammar, Refused, int_between, target_ip
from scanengine.guard import Guard, Stopped


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")


def make_guard(ctx, tmp_path, tool_paths, grammars):
    return Guard(ctx, tmp_path / "audit.jsonl", tool_paths, grammars)


def audit_lines(tmp_path):
    return [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]


def test_unknown_tool_refused_and_audited(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {}, {})
    with pytest.raises(Refused):
        g.vet("masscan", ["192.0.2.5"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def test_missing_binary_refused(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {}, {"echoer": Grammar(positional=target_ip)})
    with pytest.raises(Refused, match="not installed"):
        g.vet("echoer", ["192.0.2.5"])


def test_call_runs_tool_and_logs_output(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"},
                   {"echoer": Grammar(positional=target_ip)})
    assert g.call("echoer", ["192.0.2.5"], "echo.log") == 0
    assert "192.0.2.5" in (ctx.run_dir / "echo.log").read_text()
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "ALLOWED", "tool": "echoer",
        "args": ["192.0.2.5"], "targets": ["192.0.2.5"]}


def test_audit_extra_keys_are_on_every_record(ctx, tmp_path):
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": "/usr/bin/echo"},
              {"echoer": Grammar(positional=target_ip)},
              audit_extra={"site": "example", "engagement": "2026-11-office-lan"})
    g.vet("echoer", ["192.0.2.5"])
    with pytest.raises(Refused):
        g.vet("masscan", ["192.0.2.5"])
    lines = audit_lines(tmp_path)
    assert len(lines) == 2
    for rec in lines:
        assert rec["site"] == "example" and rec["engagement"] == "2026-11-office-lan"
        assert list(rec)[:4] == ["ts", "run", "site", "engagement"]   # site data sits first
    assert {r["result"] for r in lines} == {"ALLOWED", "REFUSED"}


def test_no_audit_extra_adds_no_keys(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"},
                   {"echoer": Grammar(positional=target_ip)})
    g.vet("echoer", ["192.0.2.5"])
    assert set(audit_lines(tmp_path)[-1]) == {"ts", "run", "result", "tool", "args", "targets"}


def test_stop_kills_tool_and_its_children(ctx, tmp_path):
    script = tmp_path / "sleeper.sh"
    script.write_text('#!/bin/sh\nsleep "$1" &\nwait\n')
    script.chmod(0o755)
    g = make_guard(ctx, tmp_path, {"sleeper": str(script)},
                   {"sleeper": Grammar(positional=int_between(1, 60))})
    outcome = {}

    def worker():
        try:
            g.call("sleeper", ["30"], "sleep.log")
        except Stopped:
            outcome["stopped"] = True

    t = threading.Thread(target=worker)
    t.start()
    for _ in range(50):
        if g._procs:
            break
        time.sleep(0.05)
    pgid = next(iter(g._procs)).pid
    g.stop()
    t.join(timeout=10)
    assert not t.is_alive() and outcome == {"stopped": True}
    deadline = time.time() + 3          # an orphaned child may linger briefly as a zombie
    while time.time() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("process group still alive after stop()")


def test_call_after_stop_is_refused(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"},
                   {"echoer": Grammar(positional=target_ip)})
    g.stop()
    with pytest.raises(Stopped):
        g.call("echoer", ["192.0.2.5"], "echo.log")
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "REFUSED", "tool": "echoer",
        "args": ["192.0.2.5"], "reason": "run was stopped"}
