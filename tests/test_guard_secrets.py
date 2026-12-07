"""NEXT 637: the secret-in-argv backstop reads the vetted argv, not only the caller's args.

`Guard.call` checks the arguments a stage passes, where `--out` is still relative. What the guard
then runs is `[tool_path, *final]`: the grammar resolves `--out` to an absolute path inside the run
folder, `forced_before` adds the reader's script, and the tool path is the interpreter. A password
that is a substring of any of those reaches the process argv and the audit's ALLOWED line, so the
same check runs on exactly the list that is logged and run, before the ALLOWED line and any start.

Real Guard over fake tool paths (never FakeGuard), a planted password, RFC 5737 hosts.
"""
import json

import pytest

import scanengine.guard as _guard
from helpers import ECHO, make_scope
from scanengine.grammar import GRAMMARS, Ctx, Grammar, Refused, out_path, target_ip
from scanengine.guard import FAMILY, REDACTED, SECRET_IN_ARGV, Guard

PW_ENV = "SCAN_WINREG_PASSWORD"
SECRET = "p3-S3cret-planted-pw"      # pragma: allowlist secret
NEUTRAL = "Neutral-pw-7Q"
IP = "192.0.2.20"


class _FakeProc:
    """A process that never runs, so a test can show exactly what the guard would have started
    (on head nothing is started, so this is reached only on the base's gap)."""
    pid = 4242

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0


def spy_popen(monkeypatch):
    """Record every argv the guard would start and return a process that just ends."""
    started = []

    def popen(argv, **kwargs):
        started.append(list(argv))
        return _FakeProc()

    monkeypatch.setattr(_guard.subprocess, "Popen", popen)
    return started


def cred_ctx(tmp_path, run_parent="run"):
    """The winreg-inv shape: a run folder, its `winreg/` object dir and one approved credentialed
    host. `run_parent` is a folder above the run, so a password can be a component of the run
    folder's own path without becoming the run's audit name."""
    run = tmp_path / run_parent / "run"
    (run / "winreg").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl",
               cred_hosts=frozenset({IP}))


def cred_args():
    return ["--target", IP, "--user", "scan-svc", "--password-env", PW_ENV,
            "--timeout", "60", "--out", f"winreg/{IP}.json"]


def cred_guard(ctx, tmp_path, tool_path=ECHO):
    return Guard(ctx, tmp_path / "audit.jsonl", {"winreg-inv": str(tool_path)},
                 {"winreg-inv": GRAMMARS["winreg-inv"]})


def audit(tmp_path):
    text = (tmp_path / "audit.jsonl").read_text()
    return text, [json.loads(line) for line in text.splitlines()]


def assert_refused_redacted(tmp_path, ctx):
    raw, lines = audit(tmp_path)
    rec = lines[-1]
    assert rec["result"] == "REFUSED" and rec["reason"] == SECRET_IN_ARGV
    assert rec["args"] == [REDACTED] and SECRET not in json.dumps(rec)
    assert SECRET not in raw                      # nowhere in the audit trail
    assert not (ctx.run_dir / "winreg.log").exists()   # refused before the log or any start


def test_a_secret_in_the_resolved_out_path_is_refused_before_exec(tmp_path, monkeypatch):
    """The probe's password: a component of the run folder's path. The caller's `--out` is relative,
    so only the resolved `final` holds it."""
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
    assert started == []
    assert_refused_redacted(tmp_path, ctx)


def test_a_secret_in_the_script_path_is_refused_before_exec(tmp_path, monkeypatch):
    """`forced_before` puts the reader's script first; a script under a folder named after the
    password is in `final`, and so on the command line."""
    script = tmp_path / SECRET / "reader.py"
    script.parent.mkdir()
    script.write_text("", encoding="utf-8")
    run = tmp_path / "run"
    run.mkdir()
    ctx = Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")
    grammar = Grammar(positional=target_ip, valued={"--out": out_path},
                      forced_before=(str(script),))
    started = spy_popen(monkeypatch)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO}, {"echoer": grammar})
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("echoer", [IP, "--out", "out.json"], "echo.log",
               env_extra={PW_ENV: SECRET})
    assert started == []
    assert_refused_redacted(tmp_path, ctx)


def test_a_secret_in_the_tool_path_is_refused_before_exec(tmp_path, monkeypatch):
    """The tool path is the interpreter that runs the reader; a secret in it is argv[0]."""
    tool = tmp_path / SECRET / "bin" / "python"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o755)
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, tool_path=tool)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["args"] == [REDACTED]
    assert not any(line["result"] == "ALLOWED" for line in lines)
    assert SECRET not in raw
    assert not (ctx.run_dir / "winreg.log").exists()


def test_a_neutral_password_still_runs_and_is_allowed(tmp_path, monkeypatch):
    """Control: a password that is no part of any path changes nothing about the call."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: NEUTRAL}) == 0
    assert len(started) == 1 and started[0][0] == ECHO
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "ALLOWED" and NEUTRAL not in raw
    assert (ctx.run_dir / "winreg.log").exists()


def test_the_slot_is_released_after_the_refusal(tmp_path, monkeypatch):
    """The refusal happens with the call's slot held; the finally releases it, so a following call
    of the same family gets one."""
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", cred_args(), "winreg.log", timeout=5, exclusive=True,
               env_extra={PW_ENV: SECRET})
    assert g.budget.running(FAMILY.get("winreg-inv", "winreg-inv")) == 0
    assert g.call("winreg-inv", cred_args(), "winreg.log", timeout=5,
                  env_extra={PW_ENV: NEUTRAL}) == 0
    assert len(started) == 1                      # only the allowed call started


def test_two_secret_elements_redact_the_whole_argv(tmp_path, monkeypatch):
    """NIT-1/NIT-3: the tool path and the run folder's parent both carry the password; the line
    redacts the whole argv, so it never says which element held it."""
    tool = tmp_path / SECRET / "bin" / "python"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o755)
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, tool_path=tool)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["args"] == [REDACTED]
    assert SECRET not in raw


def test_a_refusal_reason_naming_the_run_path_audits_no_secret(tmp_path, monkeypatch):
    """MINOR-1 (probe P4): a grammar refusal names the resolved run path; the reason is checked
    against this call's env_extra and replaced by the fixed SECRET_IN_ARGV text."""
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    started = spy_popen(monkeypatch)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": ECHO},
              {"testssl-mass": GRAMMARS["testssl-mass"]})
    with pytest.raises(Refused, match="--file must be exactly"):
        g.call("testssl-mass", ["--quiet", "--file", "tls/targets.txt", "--mode", "parallel"],
               "tls.log", env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == SECRET_IN_ARGV
    assert SECRET not in raw


def test_a_re_vet_reason_naming_the_run_path_audits_no_secret(tmp_path, monkeypatch):
    """MINOR-1: `_vet_again` reads the reason too — a grammar that fails only after the slot wait
    with a secret-bearing reason puts no raw text in the log."""
    ctx = Ctx(make_scope(["192.0.2.0/24"]), tmp_path / "run", tmp_path / "tpl")
    ctx.run_dir.mkdir()
    seen = []

    def only_on_re_vet(value, ctx_):
        seen.append(value)
        if len(seen) == 1:
            return "clean-value"
        raise Refused(f"--tag must be /x/{SECRET}/y")

    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO},
              {"echoer": Grammar(positional=target_ip, valued={"--tag": only_on_re_vet})})
    started = spy_popen(monkeypatch)
    with pytest.raises(Refused, match="--tag must be"):
        g.call("echoer", [IP, "--tag", "placeholder"], "e.log", env_extra={PW_ENV: SECRET})
    assert len(seen) == 2 and started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == SECRET_IN_ARGV
    assert SECRET not in raw


def test_the_check_reads_the_re_vetted_argv_not_the_first_vet(tmp_path, monkeypatch):
    """NIT-3, mutant J: a grammar input that changes during the slot wait puts the secret only in
    the re-vetted argv; checking the first vet's list would let the call run and log it."""
    flip = tmp_path / "tag.txt"
    flip.write_text("clean-value", encoding="utf-8")
    ctx = Ctx(make_scope(["192.0.2.0/24"]), tmp_path / "run", tmp_path / "tpl")
    ctx.run_dir.mkdir()

    def read_tag(value, ctx_):
        return flip.read_text(encoding="utf-8").strip()

    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO},
              {"echoer": Grammar(positional=target_ip, valued={"--tag": read_tag})})
    started = spy_popen(monkeypatch)
    real = g.budget.acquire

    def acquire(*args, **kwargs):
        flip.write_text(f"/x/{SECRET}/y", encoding="utf-8")   # planted while the call waits
        return real(*args, **kwargs)

    monkeypatch.setattr(g.budget, "acquire", acquire)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("echoer", [IP, "--tag", "placeholder"], "e.log", env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["args"] == [REDACTED]
    assert not any(line["result"] == "ALLOWED" for line in lines)
    assert SECRET not in raw
