"""NEXT 637: the secret-in-argv backstop reads the vetted argv, not only the caller's args.

`Guard.call` checks the arguments a stage passes, where `--out` is still relative. What the guard
then runs is `[tool_path, *final]`: the grammar resolves `--out` to an absolute path inside the run
folder, `forced_before` adds the reader's script, and the tool path is the interpreter. A password
that is a substring of any of those reaches the process argv and the audit's ALLOWED line, so the
same check runs on exactly the list that is logged and run, before the ALLOWED line and any start.

Real Guard over fake tool paths (never FakeGuard), a planted password, RFC 5737 hosts.
"""
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

import scanengine.guard as _guard
from helpers import ECHO, make_scope
from scanengine import pipeline
from scanengine.grammar import GRAMMARS, CredGrammar, Ctx, Refused
from scanengine.guard import FAMILY, REDACTED, SECRET_IN_ARGV, Guard, QuietRefused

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


def cred_guard(ctx, tmp_path, tool_path=ECHO, grammar=None):
    """A guard over winreg-inv. `grammar`: a CredGrammar built from the real one (`dataclasses.replace`
    keeps its type), for a test that needs one more flag or script; only a CredGrammar's call may
    pass env_extra (NEXT 637-carry)."""
    return Guard(ctx, tmp_path / "audit.jsonl", {"winreg-inv": str(tool_path)},
                 {"winreg-inv": GRAMMARS["winreg-inv"] if grammar is None else grammar})


def with_tag(validator):
    """The real winreg-inv grammar plus a `--tag` flag read by `validator`: still a CredGrammar."""
    real = GRAMMARS["winreg-inv"]
    return replace(real, valued={**real.valued, "--tag": validator})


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
    ctx = cred_ctx(tmp_path)
    grammar = replace(GRAMMARS["winreg-inv"], forced_before=(str(script),))
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, grammar=grammar)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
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


def withheld():
    """NIT-2: the fixed text of a replaced reason (looked up at run time, so a missing one fails
    the test, not the module)."""
    return _guard.SECRET_IN_REASON


def cred_only():
    """MINOR-1 (a): the fixed refusal of an env_extra on a tool whose grammar is no CredGrammar."""
    return _guard.ENV_EXTRA_CRED_ONLY


MASS_ARGS = ["--quiet", "--file", "tls/targets.txt", "--mode", "parallel"]


def mass_guard(ctx, tmp_path):
    return Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": ECHO},
                 {"testssl-mass": GRAMMARS["testssl-mass"]})


@pytest.mark.parametrize("extra", [{PW_ENV: SECRET}, {PW_ENV: ""}, {PW_ENV: None}],
                         ids=["value", "empty", "unset"])
def test_env_extra_on_a_tool_that_is_no_credential_reader_is_refused(tmp_path, monkeypatch, extra):
    """MINOR-1 fix (a), probe P4's shape: testssl-mass with a wrong --file and the password a
    component of the run path. Any non-empty env_extra (a value, an empty value, an unset) on a
    tool whose grammar is no CredGrammar is refused with one fixed reason before the vet, so no
    grammar text naming the run path is ever built, audited or raised."""
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    started = spy_popen(monkeypatch)
    g = mass_guard(ctx, tmp_path)
    with pytest.raises(Refused) as caught:
        g.call("testssl-mass", MASS_ARGS, "tls.log", env_extra=extra)
    assert type(caught.value) is Refused and str(caught.value) == cred_only()
    assert SECRET not in str(caught.value)
    assert started == []
    raw, lines = audit(tmp_path)
    assert len(lines) == 1 and lines[0]["result"] == "REFUSED"
    assert lines[0]["reason"] == cred_only() and lines[0]["args"] == MASS_ARGS
    assert SECRET not in raw


def test_no_env_extra_keeps_a_non_credential_tool_unchanged(tmp_path, monkeypatch):
    """Control for (a): None and {} are no extra, so the same call gets the grammar's own refusal."""
    ctx = cred_ctx(tmp_path)
    spy_popen(monkeypatch)
    g = mass_guard(ctx, tmp_path)
    for extra in (None, {}):
        with pytest.raises(Refused, match="--file must be exactly"):
            g.call("testssl-mass", MASS_ARGS, "tls.log", env_extra=extra)


def test_env_extra_on_a_tool_off_the_allow_list_is_refused_by_the_extra_gate(tmp_path, monkeypatch):
    """(a) fails closed: a tool with no grammar at all has no CredGrammar either."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused) as caught:
        g.call("nmap", [IP], "n.log", env_extra={PW_ENV: NEUTRAL})
    assert str(caught.value) == cred_only() and started == []


def test_env_extra_on_a_credgrammar_subclass_is_refused(tmp_path, monkeypatch):
    """(a) is allow-only on the exact type: a subclass may drop CredGrammar's own checks."""
    class Looser(CredGrammar):
        pass

    real = GRAMMARS["winreg-inv"]
    looser = Looser(forced_before=real.forced_before, valued=real.valued,
                    target_flags=real.target_flags, required_any=real.required_any)
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, grammar=looser)
    with pytest.raises(Refused) as caught:
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: NEUTRAL})
    assert str(caught.value) == cred_only() and started == []


def test_a_refusal_never_puts_the_secret_in_the_stage_reason(tmp_path, monkeypatch):
    """MINOR-1, the re-raise path: pipeline._attempt writes `guard refused: <exc>` to stage.reason,
    which run.json and the report's notes carry. P4's call through a stage leaves no secret there."""
    ctx = cred_ctx(tmp_path, run_parent=SECRET)
    spy_popen(monkeypatch)
    g = mass_guard(ctx, tmp_path)
    stage = SimpleNamespace(state="pending", reason=None, counts=None)
    pipeline._attempt(stage, lambda: g.call("testssl-mass", MASS_ARGS, "tls.log",
                                            env_extra={PW_ENV: SECRET}))
    assert stage.state == "failed" and stage.reason == f"guard refused: {cred_only()}"
    assert SECRET not in stage.reason


def test_a_first_vet_reason_holding_the_secret_is_audited_as_withheld(tmp_path, monkeypatch):
    """MINOR-1 (S1, `_call`'s first-vet site) and NIT-2: a CredGrammar refusal whose text holds the
    password is audited with its own fixed text, not the argv one."""
    def always(value, ctx_):
        raise Refused(f"--tag must be /x/{SECRET}/y")

    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, grammar=with_tag(always))
    with pytest.raises(Refused):
        g.call("winreg-inv", [*cred_args(), "--tag", "placeholder"], "winreg.log",
               env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == withheld()
    assert withheld() != SECRET_IN_ARGV
    assert SECRET not in raw


def test_a_re_vet_reason_holding_the_secret_is_audited_as_withheld(tmp_path, monkeypatch):
    """MINOR-1 (S3, `_vet_again`) and NIT-2: a grammar that fails only after the slot wait with a
    secret-bearing reason puts no raw text in the log."""
    seen = []

    def only_on_re_vet(value, ctx_):
        seen.append(value)
        if len(seen) == 1:
            return "clean-value"
        raise Refused(f"--tag must be /x/{SECRET}/y")

    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path, grammar=with_tag(only_on_re_vet))
    with pytest.raises(Refused):
        g.call("winreg-inv", [*cred_args(), "--tag", "placeholder"], "winreg.log",
               env_extra={PW_ENV: SECRET})
    assert len(seen) == 2 and started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == withheld()
    assert SECRET not in raw


def test_the_quiet_gate_after_the_re_vet_withholds_a_secret_bearing_reason(tmp_path, monkeypatch):
    """NIT-1 (S2): the address goes quiet while the call waits for its slot, so the second gate
    refuses. The password here is a piece of the gate's own text, which no argument holds: only the
    check at that site keeps it out of the line. The refusal keeps its QuietRefused type."""
    secret = "the device is quiet"
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    real = g.budget.acquire

    def acquire(*args, **kwargs):
        with g._self_fix_lock:                    # the mark lands during the wait (the classifier's
            g._quiet.add(IP)                      # door needs a named address; this is that set)
        return real(*args, **kwargs)

    monkeypatch.setattr(g.budget, "acquire", acquire)
    with pytest.raises(QuietRefused):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: secret})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == withheld()
    assert secret not in raw


def test_the_log_path_refusal_in_run_withholds_a_secret_bearing_reason(tmp_path, monkeypatch):
    """NIT-1 (S4): `_run`'s log-path refusal (a symlinked log folder) after the ALLOWED line. The
    password is a piece of log_path's own text, which neither the args nor the log name hold."""
    secret = "must not be a symlink"
    ctx = cred_ctx(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    (ctx.run_dir / "logs").symlink_to(tmp_path / "elsewhere")
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused):
        g.call("winreg-inv", cred_args(), "logs/winreg.log", env_extra={PW_ENV: secret})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-2]["result"] == "ALLOWED"
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == withheld()
    assert secret not in raw


def test_the_check_reads_the_re_vetted_argv_not_the_first_vet(tmp_path, monkeypatch):
    """NIT-3, mutant J: a grammar input that changes during the slot wait puts the secret only in
    the re-vetted argv; checking the first vet's list would let the call run and log it."""
    flip = tmp_path / "tag.txt"
    flip.write_text("clean-value", encoding="utf-8")

    def read_tag(value, ctx_):
        return flip.read_text(encoding="utf-8").strip()

    ctx = cred_ctx(tmp_path)
    g = cred_guard(ctx, tmp_path, grammar=with_tag(read_tag))
    started = spy_popen(monkeypatch)
    real = g.budget.acquire

    def acquire(*args, **kwargs):
        flip.write_text(f"/x/{SECRET}/y", encoding="utf-8")   # planted while the call waits
        return real(*args, **kwargs)

    monkeypatch.setattr(g.budget, "acquire", acquire)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("winreg-inv", [*cred_args(), "--tag", "placeholder"], "winreg.log",
               env_extra={PW_ENV: SECRET})
    assert started == []
    raw, lines = audit(tmp_path)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["args"] == [REDACTED]
    assert not any(line["result"] == "ALLOWED" for line in lines)
    assert SECRET not in raw
