"""NEXT 637: the secret-in-argv backstop reads the vetted argv, not only the caller's args.

`Guard.call` checks the arguments a stage passes, where `--out` is still relative. What the guard
then runs is `[tool_path, *final]`: the grammar resolves `--out` to an absolute path inside the run
folder, `forced_before` adds the reader's script, and the tool path is the interpreter. A password
that is a substring of any of those reaches the process argv and the audit's ALLOWED line, so the
same check runs on exactly the list that is logged and run, before the ALLOWED line and any start.

Real Guard over fake tool paths (never FakeGuard), a planted password, RFC 5737 hosts.
"""
import ast
import json
from dataclasses import replace
from pathlib import Path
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


# --- NIT-4 (Swayam's ruling (b)): the audit writer redacts env values in every field ---------------
# Looked up at run time, so a missing name fails its own test, not the module.

def too_short():
    return _guard.ENV_EXTRA_TOO_SHORT


def secret_min():
    return _guard.AUDIT_SECRET_MIN


def run_ctx(tmp_path, run_dir):
    """A Ctx over `run_dir` (made, with its `winreg/` folder) and one approved credentialed host."""
    (run_dir / "winreg").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"]), run_dir, tmp_path / "tpl", cred_hosts=frozenset({IP}))


def assert_nowhere(tmp_path, secret):
    """The value is in no field of any line: parsed (every field) and raw (every byte)."""
    raw, lines = audit(tmp_path)
    assert lines, "the call wrote no audit line"
    assert secret not in raw
    for line in lines:
        assert secret not in json.dumps(line)
    return lines


def test_a_password_equal_to_the_run_id_is_redacted_in_the_run_field(tmp_path, monkeypatch):
    """NIT-4 P2: the run folder's name is the password. The argv check refuses (the resolved --out
    holds it), and the REFUSED line's own `run` field must not hold it either."""
    ctx = run_ctx(tmp_path, tmp_path / SECRET)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
    assert started == []
    lines = assert_nowhere(tmp_path, SECRET)
    assert all(line["run"] == REDACTED for line in lines)


def test_a_password_equal_to_the_site_name_is_redacted_in_the_site_field(tmp_path, monkeypatch):
    """NIT-4: `site` comes from audit_extra (cli.py) and rides every line; the call itself is clean
    and runs. Fields that do not hold the value are written unchanged."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"winreg-inv": ECHO},
              {"winreg-inv": GRAMMARS["winreg-inv"]},
              audit_extra={"site": SECRET, "engagement": "eng-7"})
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET}) == 0
    assert len(started) == 1
    lines = assert_nowhere(tmp_path, SECRET)
    assert lines[-1]["result"] == "ALLOWED" and lines[-1]["site"] == REDACTED
    assert lines[-1]["engagement"] == "eng-7" and lines[-1]["run"] == "run"
    assert lines[-1]["args"][1:3] == ["--target", IP]     # [0] is the reader script forced_before adds


def test_a_symlinked_run_folder_named_after_the_password_is_redacted(tmp_path, monkeypatch):
    """NIT-4 P3: the run folder is a link named after the password. --out resolves through it, so
    the argv is clean and the call runs; the `run` field (the link's name) must not hold it."""
    real = tmp_path / "real-run"
    (real / "winreg").mkdir(parents=True)
    (tmp_path / SECRET).symlink_to(real)
    ctx = Ctx(make_scope(["192.0.2.0/24"]), tmp_path / SECRET, tmp_path / "tpl",
              cred_hosts=frozenset({IP}))
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET}) == 0
    assert len(started) == 1 and not any(SECRET in a for a in started[0])
    lines = assert_nowhere(tmp_path, SECRET)
    assert lines[-1]["result"] == "ALLOWED" and lines[-1]["run"] == REDACTED


def test_a_password_inside_the_run_name_redacts_that_field(tmp_path, monkeypatch):
    """NIT-4: a substring is enough: the run id `scan-<password>-1` holds it."""
    ctx = run_ctx(tmp_path, tmp_path / f"scan-{SECRET}-1")
    spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET})
    lines = assert_nowhere(tmp_path, SECRET)
    assert lines[-1]["run"] == REDACTED


def test_a_fixed_refusal_text_holding_the_password_is_redacted(tmp_path, monkeypatch):
    """NIT-4, review P5b: the window has ended and the password is "authorised window". The
    `_still_running` line's reason is the fixed WINDOW_ENDED text, written raw before."""
    from datetime import datetime, timedelta, timezone
    secret = "authorised window"
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"winreg-inv": ECHO},
              {"winreg-inv": GRAMMARS["winreg-inv"]},
              not_after=datetime.now(timezone.utc) - timedelta(minutes=1))
    with pytest.raises(Exception):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: secret})
    assert started == []
    lines = assert_nowhere(tmp_path, secret)
    assert lines[-1]["result"] == "REFUSED" and lines[-1]["reason"] == REDACTED


def test_every_field_of_a_later_line_is_redacted_nested_and_numeric(tmp_path, monkeypatch):
    """NIT-4: once a call has passed the value, every later line of this guard is redacted in every
    field: a reason, a list item, a nested key and value, a number whose digits hold it. Keys and
    values that do not hold it are written unchanged."""
    digits = "48151623"
    ctx = cred_ctx(tmp_path)
    spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET}) == 0
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: digits}) == 0
    g._audit({"result": "NOTED", "tool": "probe", "reason": f"x {SECRET} y",
              "args": ["keep", f"a{SECRET}b"], "devices": {SECRET: [1, 2], "kept": {"in": SECRET}},
              "bytes_read": int(f"9{digits}0"), "port": 445, "ok": True, "none": None})
    lines = assert_nowhere(tmp_path, SECRET)
    assert digits not in (tmp_path / "audit.jsonl").read_text()
    rec = lines[-1]
    assert rec["reason"] == REDACTED and rec["args"] == ["keep", REDACTED]
    assert rec["devices"] == {REDACTED: [1, 2], "kept": {"in": REDACTED}}
    assert rec["bytes_read"] == REDACTED
    assert rec["port"] == 445 and rec["ok"] is True and rec["none"] is None
    assert rec["result"] == "NOTED" and rec["tool"] == "probe" and rec["run"] == "run"


def test_a_line_without_the_value_is_written_byte_for_byte_as_before(tmp_path, monkeypatch):
    """No mangling: with a value registered, a line holding none of it is unchanged."""
    ctx = cred_ctx(tmp_path)
    spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: SECRET}) == 0
    record = {"result": "NOTED", "tool": "probe", "reason": "plain", "args": ["a", "b"],
              "n": 3, "nested": {"k": ["v"]}}
    g._audit(dict(record))
    rec = audit(tmp_path)[1][-1]
    rec.pop("ts")
    assert rec == {"run": "run", **record}


@pytest.mark.parametrize("value", ["Q", "Qz", "five5"])   # in no argument: the argv check stays quiet
def test_a_value_too_short_to_redact_is_refused_before_anything(tmp_path, monkeypatch, value):
    """The minimum-length rule (MASK-MIN-6-11D): a non-empty value shorter than 6 characters cannot
    be redacted without mangling every line, so the call carrying it is refused (fixed reason, args
    as given, nothing started) and the value is never registered for redaction."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert len(value) < secret_min()
    with pytest.raises(Refused) as caught:
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: value})
    assert str(caught.value) == too_short() and started == []
    raw, lines = audit(tmp_path)
    assert len(lines) == 1 and lines[0]["reason"] == too_short()
    assert lines[0]["run"] == "run" and lines[0]["tool"] == "winreg-inv"   # nothing mangled


def test_a_value_of_the_minimum_length_runs(tmp_path, monkeypatch):
    """The boundary: exactly AUDIT_SECRET_MIN characters is long enough. "" (no value) and None
    (an unset) are no secret and pass, as before."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    for value in ("x" * secret_min(), "", None):
        assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: value}) == 0
    assert len(started) == 3


@pytest.mark.parametrize("value", ["ALLOWED", "LLOWED"])
def test_a_value_matching_a_fixed_result_is_refused_before_anything(tmp_path, monkeypatch, value):
    """R2: a value that is a substring of a fixed audit result (ALLOWED, REFUSED, etc) would leave
    that line without a verdict (<redacted> instead of ALLOWED), so refuse before any call."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    assert len(value) >= secret_min()  # these are long enough for the length check
    with pytest.raises(Refused) as caught:
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: value})
    assert "must not match any guard audit result" in str(caught.value)
    assert started == []
    raw, lines = audit(tmp_path)
    assert len(lines) == 1 and lines[0]["result"] == "REFUSED"
    assert value not in raw


@pytest.mark.parametrize("tool", sorted(GRAMMARS))
def test_fake_guard_and_the_real_guard_agree_on_the_env_gates_for_every_tool(tmp_path, monkeypatch,
                                                                             tool):
    """nit2: FakeGuard and Guard share `takes_env_extra`, the length rule and the fixed-result rule
    (X4); this pins their parity over every tool in GRAMMARS (a stage test on the fake never passes a call the real
    guard's env gates refuse)."""
    from helpers import FakeGuard
    assert _guard.takes_env_extra(GRAMMARS[tool]) == (type(GRAMMARS[tool]) is CredGrammar)
    for extra in ({PW_ENV: NEUTRAL}, {PW_ENV: "short"}, {PW_ENV: "ALLOWED"}):
        ctx = cred_ctx(tmp_path / tool / extra[PW_ENV])
        spy_popen(monkeypatch)
        real = Guard(ctx, tmp_path / "audit.jsonl", {tool: ECHO}, GRAMMARS)
        fake = FakeGuard(tmp_path, vet=False)
        outcomes = []
        for guard in (real, fake):
            try:
                guard.call(tool, [IP], "x.log", env_extra=extra)
                outcomes.append(None)
            except Refused as exc:
                outcomes.append(str(exc) if str(exc) in (cred_only(), too_short(), fixed_word())
                                else "other")
        if _guard.takes_env_extra(GRAMMARS[tool]):
            expected = {"short": too_short(), "ALLOWED": fixed_word()}.get(extra[PW_ENV])
            assert outcomes[1] == expected
            if expected is None:
                assert outcomes[0] in (None, "other")  # the real one may refuse later, in its vet
            else:                                      # both refuse at the same gate, before any vet
                assert outcomes[0] == expected
        else:                                        # the CredGrammar gate comes before the length rule
            assert outcomes == [cred_only(), cred_only()]


def fixed_word():
    """R2: the fixed refusal of a value inside a fixed audit result word (looked up at run time)."""
    return _guard.ENV_EXTRA_MATCHES_FIXED_RESULT


# X3 (r5 M1): every value long enough is kept before any line of the call is written, except a value
# inside a fixed result word: that one is refused, never kept, and withheld from its own line's fields
# other than `result`. One case per early gate of Guard.call, so each refusal path has its own line.
FIXED_PIECE = "EFUSED"                     # inside REFUSED, the result word of every line below
EARLY_GATES = {   # gate: (tool, args, extra values beside the password and FIXED_PIECE, reason)
    "bad-name": ("winreg-inv", cred_args, {"bad_name": "Other-val-9"}, lambda: _guard.ENV_EXTRA_REFUSAL),
    "argv": ("winreg-inv", lambda: [*cred_args()[:2], "--user", SECRET, *cred_args()[4:]], {},
             lambda: SECRET_IN_ARGV),
    "cred-only": ("testssl-mass", lambda: list(MASS_ARGS), {}, cred_only),
    "too-short": ("winreg-inv", cred_args, {"SCAN_SHORT": "ab"}, too_short),
    "fixed-result": ("winreg-inv", cred_args, {}, fixed_word),
}


@pytest.mark.parametrize("gate", sorted(EARLY_GATES))
def test_an_early_refusal_line_masks_the_recorded_secret_and_withholds_the_fixed_piece(
        tmp_path, monkeypatch, gate):
    """r5 M1, the NIT-4 P2 setup on every early gate: the run folder is named after the password and
    the site holds a value refused as a piece of a result word. The REFUSED line masks the run (the
    password is kept first) and the site (the refused value is withheld from its own line), and
    its own result word stays whole."""
    tool, args, more, reason = EARLY_GATES[gate]
    ctx = run_ctx(tmp_path, tmp_path / SECRET)
    started = spy_popen(monkeypatch)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"winreg-inv": ECHO, "testssl-mass": ECHO},
              {name: GRAMMARS[name] for name in ("winreg-inv", "testssl-mass")},
              audit_extra={"site": f"site-{FIXED_PIECE}"})
    with pytest.raises(Refused) as caught:
        g.call(tool, args(), "x.log", env_extra={PW_ENV: SECRET, "SCAN_WORD": FIXED_PIECE, **more})
    assert str(caught.value) == reason() and started == []
    raw, lines = audit(tmp_path)
    assert len(lines) == 1
    line = lines[0]
    assert line["result"] == "REFUSED" and line["reason"] == reason() and line["tool"] == tool
    assert line["run"] == REDACTED and SECRET not in raw                # kept before the line
    assert line["site"] == REDACTED and raw.count(FIXED_PIECE) == 1     # only inside REFUSED


@pytest.mark.parametrize("extra", [{PW_ENV: "ALLOWED"}, {PW_ENV: "ALLOWED", "SCAN_SHORT": "ab"},
                                   {"bad_name": "ALLOWED"}],
                         ids=["fixed-result-gate", "too-short-gate", "bad-name-gate"])
def test_a_refused_fixed_result_word_is_not_redacted_from_later_audit_lines(tmp_path, monkeypatch,
                                                                            extra):
    """X3: a value refused as a piece of a result word is never kept, whichever gate refuses its
    call, so the later ALLOWED line of a good call reads ALLOWED, not <redacted>."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused):
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra=extra)
    assert started == []
    assert g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: NEUTRAL}) == 0
    assert len(started) == 1
    _, lines = audit(tmp_path)
    assert [line["result"] for line in lines] == ["REFUSED", "ALLOWED"]
    assert lines[-1]["run"] == "run" and lines[-1]["tool"] == "winreg-inv"


def test_an_efused_refusal_line_keeps_its_own_result_word(tmp_path, monkeypatch):
    """X3: "EFUSED" is a piece of REFUSED. Its call is refused with the fixed reason, and that
    refusal's own line still reads REFUSED (the value is not kept before the line is written)."""
    ctx = cred_ctx(tmp_path)
    started = spy_popen(monkeypatch)
    g = cred_guard(ctx, tmp_path)
    with pytest.raises(Refused) as caught:
        g.call("winreg-inv", cred_args(), "winreg.log", env_extra={PW_ENV: FIXED_PIECE})
    assert str(caught.value) == fixed_word() and started == []
    _, lines = audit(tmp_path)
    assert len(lines) == 1
    assert lines[0]["result"] == "REFUSED" and lines[0]["reason"] == fixed_word()


# X4 (r5 M2): every result word the engine's code writes, read from the code itself. A "result" whose
# value is no literal word must be named here with why it is no guard audit result; any other one
# fails the test (it cannot be read, so it cannot be shown to be refused).
NOT_GUARD_RESULTS = {
    ("guard.py", "None"): "the listener's outcome dict, returned, never audited",
    ("guard.py", "result"): "the listener's outcome dict, returned, never audited",
    ("report.py", "REMADE_RESULT"): "report.py's own line, written by auditlog, never redacted by a guard",
    ("stages/fragile.py", "result"): "the fragile stage's step list, not an audit line",
    ("selffix.py", "result"): "a self-fix action row, not an audit line",
    ("pipeline.py", "work()"): "a worker thread's return box",
}


def result_words_in_code():
    """(words, unread): every string literal written under a "result" key anywhere in scanengine/,
    as a dict literal key or a subscript assignment, and each other "result" value not named in
    NOT_GUARD_RESULTS, as "file:line: value"."""
    root = Path(_guard.__file__).parent
    words, unread = set(), []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            pairs = []
            if isinstance(node, ast.Dict):
                pairs = list(zip(node.keys, node.values))
            elif isinstance(node, ast.Assign):
                pairs = [(t.slice, node.value) for t in node.targets if isinstance(t, ast.Subscript)]
            for key, value in pairs:
                if not (isinstance(key, ast.Constant) and key.value == "result"):
                    continue
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    words.add(value.value)
                elif (rel, ast.unparse(value)) not in NOT_GUARD_RESULTS:
                    unread.append(f"{rel}:{node.lineno}: {ast.unparse(value)}")
    return words, unread


def test_every_result_word_in_the_code_is_refused_as_an_env_value():
    """X4: SETTINGS (cli.py) was missing from FIXED_AUDIT_RESULTS. Every result word the code writes
    is in the set, and a value equal to it is refused by the fixed-result gate."""
    words, unread = result_words_in_code()
    assert unread == []
    assert {"ALLOWED", "REFUSED", "SETTINGS"} <= words           # the reader found the code's words
    assert sorted(words - _guard.FIXED_AUDIT_RESULTS) == []
    assert [w for w in sorted(words) if not _guard.env_extra_matches_fixed({PW_ENV: w})] == []
