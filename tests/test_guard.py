import json
from pathlib import Path
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from helpers import ECHO, FakeGuard, budget_waiters, make_scope
from scanengine.grammar import (Ctx, CredGrammar, Grammar, Refused, int_between, one_of, out_path,
                                target_ip)
from scanengine.guard import Guard, Stopped
from scanengine.intensity import DEFAULT_INTENSITY, SCALE, TODAY, Intensity
from scanengine.nuclei_pass_a import OUTSIDE_FETCH_TEMPLATES
from scanengine.parsers import nuclei_lines
from scanengine.scope import NameMap


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")


def make_guard(ctx, tmp_path, tool_paths, grammars):
    return Guard(ctx, tmp_path / "audit.jsonl", tool_paths, grammars)


def audit_lines(tmp_path):
    return [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]


def pgid_tool(tmp_path):
    """A harmless tool that appends its own process group to a file: run in its own session
    (start_new_session=True) its pgid is its pid, so the file says what tool-pgids must hold.
    Returns (where it wrote its pgids, the tool path)."""
    seen = tmp_path / "own-pgids"
    script = tmp_path / "pgidder.py"
    script.write_text("#!" + sys.executable + "\n"
                      "import os\n"
                      f"with open({str(seen)!r}, 'a') as f:\n"
                      "    f.write(str(os.getpgid(0)) + '\\n')\n", encoding="utf-8")
    script.chmod(0o755)
    return seen, script


def pgid_lines(ctx):
    return (ctx.run_dir / "tool-pgids").read_text().splitlines()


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
    g = make_guard(ctx, tmp_path, {"echoer": ECHO},
                   {"echoer": Grammar(positional=target_ip)})
    assert g.call("echoer", ["192.0.2.5"], "echo.log") == 0
    assert "192.0.2.5" in (ctx.run_dir / "echo.log").read_text()
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "ALLOWED", "tool": "echoer",
        "args": ["192.0.2.5"], "targets": ["192.0.2.5"], "slot": 0, "concurrent": 1}


# --- tool-pgids: what Stop kills when the engine itself will not die (spec §7) ----

def test_call_appends_one_tool_pgid_line_per_started_tool(ctx, tmp_path):
    seen, script = pgid_tool(tmp_path)
    g = make_guard(ctx, tmp_path, {"pgidder": str(script)},
                   {"pgidder": Grammar(positional=target_ip)})
    assert g.call("pgidder", ["192.0.2.5"], "p1.log") == 0
    assert g.call("pgidder", ["192.0.2.6"], "p2.log") == 0
    lines = pgid_lines(ctx)
    assert len(lines) == 2 and all(l.isdigit() for l in lines)
    assert lines == seen.read_text().splitlines()   # each line is that tool's own process group


def test_a_refused_call_starts_no_tool_and_adds_no_pgid_line(ctx, tmp_path):
    seen, script = pgid_tool(tmp_path)
    g = make_guard(ctx, tmp_path, {"pgidder": str(script)},
                   {"pgidder": Grammar(positional=target_ip)})
    g.call("pgidder", ["192.0.2.5"], "p1.log")
    with pytest.raises(Refused):
        g.call("pgidder", ["192.0.2.999"], "p2.log")    # refused by the scope before Popen
    assert pgid_lines(ctx) == [seen.read_text().strip()]


def test_a_stopped_run_keeps_the_pgid_lines_it_already_wrote(ctx, tmp_path):
    """Stop kills the groups but never rewrites the file: the console re-reads it later."""
    _, script = pgid_tool(tmp_path)
    g = make_guard(ctx, tmp_path, {"pgidder": str(script)},
                   {"pgidder": Grammar(positional=target_ip)})
    g.call("pgidder", ["192.0.2.5"], "p1.log")
    written = (ctx.run_dir / "tool-pgids").read_text()
    g.stop()
    with pytest.raises(Stopped):
        g.call("pgidder", ["192.0.2.6"], "p2.log")
    assert (ctx.run_dir / "tool-pgids").read_text() == written


def test_audit_extra_keys_are_on_every_record(ctx, tmp_path):
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO},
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
    g = make_guard(ctx, tmp_path, {"echoer": ECHO},
                   {"echoer": Grammar(positional=target_ip)})
    g.vet("echoer", ["192.0.2.5"])
    assert set(audit_lines(tmp_path)[-1]) == {"ts", "run", "result", "tool", "args", "targets"}


def test_an_allowed_name_call_audits_the_name(tmp_path):
    """A call that names a host the run resolved, pinned to the address it resolved to, is audited
    with that name next to the target: the line says which host was probed and where it went."""
    run = tmp_path / "run"
    run.mkdir()
    ctx = Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl",
              names=NameMap((("app.example.com", ("192.0.2.3",)),)))
    Guard(ctx, tmp_path / "audit.jsonl", {"httpx": "/bin/true"}).vet(
        "httpx", ["-u", "http://192.0.2.3:443", "-H", "Host: app.example.com", "-sni",
                  "app.example.com", "-json", "-o", "httpx.jsonl"])
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "ALLOWED"
    assert rec["names"] == ["app.example.com"]
    assert rec["targets"] == ["http://192.0.2.3:443"]


def test_stop_kills_tool_and_its_children(ctx, tmp_path):
    script = tmp_path / "sleeper.sh"
    script.write_text('#!/bin/sh\nsleep "$2" &\nwait\n')
    script.chmod(0o755)
    # `-s SECONDS IP`: a call's target is an address (an unknown tool is a deep probe, and a deep
    # probe whose target gives no IPv4 is refused: ONE-LIST #10, R10-5)
    g = make_guard(ctx, tmp_path, {"sleeper": str(script)}, {"sleeper": SLEEPER_GRAMMAR})
    outcome = {}

    def worker():
        try:
            g.call("sleeper", ["-s", "30", "192.0.2.5"], "sleep.log")
        except Stopped:
            outcome["stopped"] = True

    t = threading.Thread(target=worker)
    t.start()
    end = time.monotonic() + WAIT_S                     # a deadline for the tool to start, was 2.5 s (NEXT 551)
    while not g._procs and t.is_alive() and time.monotonic() < end:
        time.sleep(0.05)
    assert g._procs, "the tool never started"
    pgid = next(iter(g._procs)).pid
    g.stop()
    t.join(timeout=10)      # stays under the 30 s sleeper: a Stop that kills nothing must fail here (r1)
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
    g = make_guard(ctx, tmp_path, {"echoer": ECHO},
                   {"echoer": Grammar(positional=target_ip)})
    g.stop()
    with pytest.raises(Stopped):
        g.call("echoer", ["192.0.2.5"], "echo.log")
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "REFUSED", "tool": "echoer",
        "args": ["192.0.2.5"], "reason": "run was stopped"}


def test_sigint_in_the_main_thread_stops_the_tool_without_deadlock(ctx, tmp_path):
    """A real SIGINT lands in the main thread while it waits on the tool (Popen.wait holds the
    Popen's wait lock). The handler must not wait on that Popen itself, or the engine hangs:
    found 13 Nov when the console's Stop needed its forced kill."""
    import signal
    from scanengine.cli import install_stop_handler

    class Hung(Exception):
        pass

    def alarm(*_):
        raise Hung("SIGINT did not stop the call within 20 s (deadlock)")

    script = tmp_path / "sleeper.sh"
    script.write_text('#!/bin/sh\nsleep "$2" &\nwait\n')
    script.chmod(0o755)
    # `-s SECONDS IP`: a call's target is an address (an unknown tool is a deep probe, and a deep
    # probe whose target gives no IPv4 is refused: ONE-LIST #10, R10-5)
    g = make_guard(ctx, tmp_path, {"sleeper": str(script)}, {"sleeper": SLEEPER_GRAMMAR})
    old_int, old_alrm = signal.getsignal(signal.SIGINT), signal.signal(signal.SIGALRM, alarm)
    try:
        install_stop_handler(g)
        threading.Timer(0.5, os.kill, (os.getpid(), signal.SIGINT)).start()
        signal.alarm(20)
        started = time.time()
        with pytest.raises(Stopped):
            g.call("sleeper", ["-s", "30", "192.0.2.5"], "sleep.log")
        assert time.time() - started < 15
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGALRM, old_alrm)


# --- per-tool environment (M5 Task 1): nxc's host database stays in the run folder ---------

def env_tool(tmp_path):
    """A harmless tool that prints the NXC_PATH it was started with."""
    script = tmp_path / "envtool.sh"
    script.write_text('#!/bin/sh\necho "NXC_PATH=${NXC_PATH-unset}"\n')
    script.chmod(0o755)
    return str(script)


def test_nxc_gets_nxc_path_inside_the_run_folder(ctx, tmp_path, monkeypatch):
    monkeypatch.setenv("NXC_PATH", "/home/someone/.nxc")     # an inherited value is overridden
    g = make_guard(ctx, tmp_path, {"nxc": env_tool(tmp_path)},
                   {"nxc": Grammar(positional=target_ip)})
    assert g.call("nxc", ["192.0.2.5"], "smb.log") == 0
    where = ctx.run_dir / ".nxc"
    assert (ctx.run_dir / "smb.log").read_text().strip() == f"NXC_PATH={where}"
    assert where.is_dir()


def test_other_tools_keep_the_inherited_environment(ctx, tmp_path, monkeypatch):
    monkeypatch.delenv("NXC_PATH", raising=False)
    g = make_guard(ctx, tmp_path, {"nmap": env_tool(tmp_path)},
                   {"nmap": Grammar(positional=target_ip)})
    g.call("nmap", ["192.0.2.5"], "nmap.log")
    assert (ctx.run_dir / "nmap.log").read_text().strip() == "NXC_PATH=unset"
    assert not (ctx.run_dir / ".nxc").exists()


# --- env_extra: one secret a stage may pass by environment only (M6b-win) ------------------------

SECRET = "S3cret-planted-pw"       # the planted secret, the same token everywhere in the plan  # pragma: allowlist secret
PW_ENV = "SCAN_WINREG_PASSWORD"     # the variable's NAME; the only credential a call may carry


def env_dump_tool(tmp_path):
    """A harmless tool that prints its whole environment, so an env_extra test can read exactly what
    the call started the tool with. The two tests above keep their one-variable `env_tool`."""
    script = tmp_path / "envdump.sh"
    script.write_text("#!/bin/sh\nenv\n")
    script.chmod(0o755)
    return str(script)


def env_lines(ctx, log_name):
    return (ctx.run_dir / log_name).read_text().splitlines()


def cred_grammar(**valued):
    """A CredGrammar, the one grammar type whose call may pass env_extra (NEXT 637-carry (a)), over
    a plain in-scope target: `--target <ip> --out winreg/<ip>.json`, plus any flags a test adds."""
    return CredGrammar(valued={"--target": target_ip, "--out": out_path, **valued},
                       target_flags=frozenset({"--target"}), required_any=frozenset({"--target"}),
                       required=("--out",))


def cred_args(ip="192.0.2.5"):
    return ["--target", ip, "--out", f"winreg/{ip}.json"]


def secret_guard(ctx, tmp_path, tool="echoer"):
    """A guard over a tool whose only credential route is the variable's name:
    `--password-env SCAN_WINREG_PASSWORD`, never `--password <the secret>`."""
    (ctx.run_dir / "winreg").mkdir(exist_ok=True)
    return make_guard(ctx, tmp_path, {tool: "/usr/bin/echo"},
                      {tool: cred_grammar(**{"--password-env": one_of(PW_ENV)})})


def test_env_extra_adds_a_variable_and_keeps_nxc_path_inside_the_run_folder(ctx, tmp_path):
    (ctx.run_dir / "winreg").mkdir()
    g = make_guard(ctx, tmp_path, {"nxc": env_dump_tool(tmp_path)}, {"nxc": cred_grammar()})
    assert g.call("nxc", cred_args(), "smb.log", env_extra={"SCAN_FOO": "bar-value-8"}) == 0
    lines = env_lines(ctx, "smb.log")
    assert "SCAN_FOO=bar-value-8" in lines                                 # what the stage handed over
    assert f"NXC_PATH={ctx.run_dir / '.nxc'}" in lines             # the run-folder override too


def test_env_extra_can_unset_an_inherited_variable_without_losing_the_rest(ctx, tmp_path,
                                                                          monkeypatch):
    monkeypatch.setenv("SCAN_HOME_X", "1")
    monkeypatch.setenv("SURVIVOR_X", "kept")
    (ctx.run_dir / "winreg").mkdir()
    g = make_guard(ctx, tmp_path, {"nmap": env_dump_tool(tmp_path)}, {"nmap": cred_grammar()})
    assert g.call("nmap", cred_args(), "nmap.log", env_extra={"SCAN_HOME_X": None}) == 0
    lines = env_lines(ctx, "nmap.log")
    assert not [line for line in lines if line.startswith("SCAN_HOME_X=")]   # unset, as the call asked
    assert "SURVIVOR_X=kept" in lines                             # the rest of it is untouched


def test_env_extra_never_reaches_the_audit_log(ctx, tmp_path):
    (ctx.run_dir / "winreg").mkdir()
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"}, {"echoer": cred_grammar()})
    g.call("echoer", cred_args(), "echo.log", env_extra={"SCAN_FOO": "bar-value-8"})
    rec = audit_lines(tmp_path)[-1]
    # main records the slot a call ran in; what it must never carry is the extra, or its value
    assert rec["result"] == "ALLOWED" and rec["args"] == [
        "--target", "192.0.2.5", "--out", str((ctx.run_dir / "winreg" / "192.0.2.5.json").resolve())]
    assert "env_extra" not in rec and "bar-value-8" not in json.dumps(rec)
    assert "bar-value-8" not in (tmp_path / "audit.jsonl").read_text()


def test_env_builds_the_scrubbed_environment_unchanged_and_merges_only_extras(ctx, tmp_path):
    """Main's contract, kept: env() always returns the tool's own environment (the engine's, scrubbed
    of upload/fetch switches and proxy variables) — an extra merges into that same base and
    nothing else changes."""
    from scanengine.tools import scrubbed_environ
    g = make_guard(ctx, tmp_path, {"nmap": "/bin/true"}, {"nmap": Grammar(positional=target_ip)})
    base = g.env("nmap")
    assert base == scrubbed_environ() and g.env("nmap", {}) == base
    merged = g.env("nmap", {"SCAN_FOO": "bar-value-8"})
    assert merged["SCAN_FOO"] == "bar-value-8" and merged["PATH"] == base["PATH"]
    # a tool that does get its own environment keeps it, extra or not
    assert g.env("nxc", {PW_ENV: None})["NXC_PATH"] == str(ctx.run_dir / ".nxc")


def test_a_grammar_refusal_is_recorded_the_same_with_or_without_env_extra(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"}, {"echoer": cred_grammar()})
    lines = []
    for env_extra in (None, {"SCAN_FOO": "bar-value-8"}):
        with pytest.raises(Refused):
            g.call("echoer", cred_args("192.0.2.999"), "echo.log", env_extra=env_extra)
        line = audit_lines(tmp_path)[-1]
        line.pop("ts")
        lines.append(line)
    assert lines[0] == lines[1] == {
        "run": "run", "result": "REFUSED", "tool": "echoer", "args": cred_args("192.0.2.999"),
        "reason": "target '192.0.2.999' is not an in-scope literal IPv4"}
    assert "bar-value-8" not in json.dumps(lines)       # no env_extra key on a line, no value


def test_the_password_env_name_is_audited_and_its_value_is_not(ctx, tmp_path):
    g = secret_guard(ctx, tmp_path)
    assert g.call("echoer", [*cred_args(), "--password-env", PW_ENV], "echo.log",
                  env_extra={PW_ENV: SECRET}) == 0
    raw = (tmp_path / "audit.jsonl").read_text()
    assert json.loads(raw.splitlines()[-1])["args"][-2:] == ["--password-env", PW_ENV]
    assert PW_ENV in raw and SECRET not in raw      # the name is the env-only route; the pw is not


def test_an_empty_env_extra_value_refuses_nothing(ctx, tmp_path):
    """Only a non-empty value is a secret to look for in argv: an unset one would match anything."""
    g = secret_guard(ctx, tmp_path)
    assert g.call("echoer", [*cred_args(), "--password-env", PW_ENV], "echo.log",
                  env_extra={PW_ENV: ""}) == 0
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


def test_env_extra_refuses_a_name_outside_the_product_namespace(ctx, tmp_path):
    """A key like LD_PRELOAD, HTTPS_PROXY or MAX_PARALLEL could undo the scrub, the cloud block or the
    guard's own cap; only `SCAN_[A-Z0-9_]+` is the product's namespace. Refused before exec, and the
    audit line carries the key's name and never its value."""
    seen, script = pgid_tool(tmp_path)
    g = make_guard(ctx, tmp_path, {"pgidder": str(script)},
                   {"pgidder": Grammar(positional=target_ip)})
    with pytest.raises(Refused, match="environment variable the guard did not allow"):
        g.call("pgidder", ["192.0.2.5"], "p.log", env_extra={"LD_PRELOAD": "/tmp/planted.so"})
    assert not seen.exists() and not (ctx.run_dir / "p.log").exists()
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and rec["keys"] == ["LD_PRELOAD"]
    assert "/tmp/planted.so" not in (tmp_path / "audit.jsonl").read_text()


def test_env_refuses_a_bad_extra_name_itself_without_a_call(ctx, tmp_path):
    """Pen, from the 495a r3 review: `call` refuses a bad env_extra name before it starts anything,
    and `env()` checks the same names itself — a direct caller cannot build a tool's environment
    from a planted name, and removing either check still leaves the other pinned."""
    g = make_guard(ctx, tmp_path, {"nmap": "/bin/true"}, {"nmap": Grammar(positional=target_ip)})
    with pytest.raises(Refused, match="environment variable the guard did not allow"):
        g.env("nmap", {"LD_PRELOAD": "/tmp/planted.so"})


def test_env_extra_can_never_override_a_guard_setting_or_a_cap(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": "/usr/bin/echo"},
                   {"echoer": Grammar(positional=target_ip)})
    for key in ("MAX_PARALLEL", "HTTPS_PROXY", "XDG_CONFIG_HOME", "NXC_PATH", "ENABLE_CLOUD_UPLOAD"):
        # a value no argument holds, so only the key's name can be what refuses it
        with pytest.raises(Refused):
            g.call("echoer", ["192.0.2.5"], "echo.log", env_extra={key: "planted-value"})


def test_a_secret_in_the_log_name_is_refused_too(ctx, tmp_path):
    """The log name becomes a file name in the run folder, so the backstop reads it like an argument
    (NEXT 623a nit 2)."""
    g = secret_guard(ctx, tmp_path)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("echoer", ["192.0.2.5", "--password-env", PW_ENV], f"{SECRET}.log",
               env_extra={PW_ENV: SECRET})
    assert SECRET not in (tmp_path / "audit.jsonl").read_text()
    assert not (ctx.run_dir / f"{SECRET}.log").exists()


def test_fake_guard_refuses_a_secret_in_the_arguments_like_the_real_one(tmp_path):
    """NEXT 623a minor 4: a stage test on FakeGuard must not pass a call the real guard refuses on
    every host."""
    g = FakeGuard(tmp_path)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("nmap", [SECRET], "a.log", env_extra={PW_ENV: SECRET})
    assert g.calls == [] and g.logs == []


def test_fake_guard_refuses_env_extra_on_a_tool_that_is_no_credential_reader(tmp_path):
    """NEXT 637-carry (a), mirrored: the real guard refuses any non-empty env_extra unless the tool's
    grammar is a CredGrammar, so a stage test on FakeGuard must not pass such a call either."""
    import scanengine.guard as guard_mod
    g = FakeGuard(tmp_path, vet=False)        # only the env gate is under test, not winreg's grammar
    for extra in ({PW_ENV: "x-value-8"}, {PW_ENV: ""}, {PW_ENV: None}):
        with pytest.raises(Refused) as caught:
            g.call("nmap", ["192.0.2.5"], "a.log", env_extra=extra)
        assert str(caught.value) == guard_mod.ENV_EXTRA_CRED_ONLY
    assert g.calls == [] and g.logs == []
    g.call("winreg-inv", ["--target", "192.0.2.5"], "w.log", env_extra={PW_ENV: "x-value-8"})
    assert [tool for tool, _ in g.calls] == ["winreg-inv"]


def test_fake_guard_refuses_an_env_name_outside_the_product_namespace(tmp_path):
    g = FakeGuard(tmp_path)
    with pytest.raises(Refused, match="environment variable the guard did not allow"):
        g.call("nmap", ["192.0.2.5"], "a.log", env_extra={"FOO": "bar"})
    assert g.calls == []


def test_a_secret_in_the_arguments_is_refused_before_exec(ctx, tmp_path):
    seen, script = pgid_tool(tmp_path)          # a tool that proves it ran by writing its own pgid
    g = make_guard(ctx, tmp_path, {"pgidder": str(script)},
                   {"pgidder": Grammar(positional=target_ip)})
    with pytest.raises(Refused, match="a value passed by environment appears in the arguments"):
        g.call("pgidder", [SECRET], "p.log", env_extra={PW_ENV: SECRET})
    assert not seen.exists() and not (ctx.run_dir / "tool-pgids").exists()   # never reached exec
    assert not (ctx.run_dir / "p.log").exists()
    assert audit_lines(tmp_path)[-1]["args"] == ["<redacted>"]
    assert SECRET not in (tmp_path / "audit.jsonl").read_text()   # neither the argv nor the reason


def test_a_secret_inside_an_argument_is_refused_and_redacted_too(ctx, tmp_path):
    g = secret_guard(ctx, tmp_path)
    with pytest.raises(Refused, match="appears in the arguments"):
        g.call("echoer", ["192.0.2.5", f"--x={SECRET}"], "echo.log", env_extra={PW_ENV: SECRET})
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and rec["args"][0] == "192.0.2.5"   # the innocent token stays
    assert "<redacted>" in json.dumps(rec)
    assert SECRET not in (tmp_path / "audit.jsonl").read_text()
    assert not (ctx.run_dir / "echo.log").exists()


def test_a_refused_call_after_stop_holds_redacted_args_never_the_secret(ctx, tmp_path):
    g = secret_guard(ctx, tmp_path)
    g.stop()
    with pytest.raises((Refused, Stopped)):
        # either the secret check or the stop refuses it, and in both cases the line is redacted
        g.call("echoer", [SECRET], "echo.log", env_extra={PW_ENV: SECRET})
    assert_no_secret_in_the_last_refusal(ctx, tmp_path)


def test_a_refused_call_past_the_window_holds_redacted_args_never_the_secret(ctx, tmp_path):
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": "/usr/bin/echo"},
              {"echoer": Grammar(positional=target_ip, valued={"--password-env": one_of(PW_ENV)})},
              not_after=datetime.now(timezone.utc) - timedelta(minutes=1))
    with pytest.raises((Refused, Stopped)):
        g.call("echoer", [SECRET], "echo.log", env_extra={PW_ENV: SECRET})
    assert_no_secret_in_the_last_refusal(ctx, tmp_path)


def assert_no_secret_in_the_last_refusal(ctx, tmp_path):
    """A refused call records <redacted> where a secret was, and its value is nowhere in the log."""
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and "<redacted>" in rec["args"]
    assert SECRET not in (tmp_path / "audit.jsonl").read_text()
    assert not (ctx.run_dir / "echo.log").exists()


def test_fake_guard_records_the_env_extra_of_each_call_in_order(tmp_path):
    g = FakeGuard(tmp_path, vet=False)         # the record, not winreg's grammar, is under test
    planted = {PW_ENV: SECRET}
    g.call("winreg-inv", ["192.0.2.5"], "a.log", env_extra=planted)
    planted["SCAN_FOO"] = "bar"                        # what went in was a copy, not this dict
    g.call("httpx", ["-u", "http://192.0.2.6"], "b.log")
    g.call("winreg-inv", ["192.0.2.7"], "c.log", 5, env_extra={PW_ENV: SECRET})
    assert [tool for tool, _ in g.calls] == ["winreg-inv", "httpx", "winreg-inv"]
    assert g.logs == ["a.log", "b.log", "c.log"] and g.timeouts == [None, None, 5]
    assert g.env_extras == [{PW_ENV: SECRET}, None, {PW_ENV: SECRET}]


# --- nuclei rate limits injected by the guard --------------------------------

def nuclei_guard(ctx, tmp_path, intensity=TODAY):    # the `today` preset pins today's calls
    return Guard(ctx, tmp_path / "audit.jsonl", {"nuclei": "/bin/true"},
                 intensity=intensity)


def test_guard_injects_default_nuclei_limits(ctx, tmp_path):
    g = nuclei_guard(ctx, tmp_path)
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv[-4:] == ["-rl", "50", "-c", "10"]
    assert argv.count("-rl") == 1 and argv.count("-c") == 1
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "ALLOWED" and rec["args"][-4:] == ["-rl", "50", "-c", "10"]


def test_guard_injects_site_limits(ctx, tmp_path):
    g = nuclei_guard(ctx, tmp_path, intensity=Intensity(30, 5))
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv[-4:] == ["-rl", "30", "-c", "5"]   # a site can only lower today's 50


def test_guard_clamps_and_logs_when_above_the_ceiling(ctx, tmp_path, capsys):
    g = nuclei_guard(ctx, tmp_path, intensity=Intensity(2000, 40))
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv[-4:] == ["-rl", "50", "-c", "25"]   # today's per-device 50 binds (ceiling: below)
    err = capsys.readouterr().err
    assert "web_rps 2000 exceeds product ceiling 1600" in err
    assert "web_concurrency 40 exceeds product ceiling 25" in err


def test_guard_refuses_caller_rate_flags_for_nuclei(ctx, tmp_path):
    g = nuclei_guard(ctx, tmp_path)
    with pytest.raises(Refused):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-rl", "9999"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def test_guard_default_intensity_is_the_scale_default(ctx, tmp_path):
    g = Guard(ctx, tmp_path / "audit.jsonl", {"nuclei": "/bin/true"})
    assert g.intensity == DEFAULT_INTENSITY and g.intensity.preset == "scale"


# --- httpx and naabu take the run's caps as nuclei does (audit 5) ------------------------------
from scanengine.intensity import Intensity as _I    # noqa: E402


def rate_guard(ctx, tmp_path, tool, intensity=None):
    return Guard(ctx, tmp_path / "audit.jsonl", {tool: "/bin/true"}, intensity=intensity)


@pytest.mark.parametrize("intensity,want", [
    (None, ["-rl", "50", "-t", "10"]),                 # exactly what the grammar used to force
    (_I(80, 20), ["-rl", "50", "-t", "10"]),           # never louder than httpx's own 50/10
    (_I(20, 4), ["-rl", "20", "-t", "4"]),             # a fragile network: a quieter httpx
    (_I(200, 40), ["-rl", "50", "-t", "10"])])         # the product ceiling applies first
def test_guard_injects_httpx_limits_from_the_run_caps(ctx, tmp_path, intensity, want):
    argv = rate_guard(ctx, tmp_path, "httpx", intensity).vet(
        "httpx", ["-u", "http://192.0.2.5:80", "-json"])
    assert argv[-4:] == want
    assert argv.count("-rl") == 1 and argv.count("-t") == 1
    assert audit_lines(tmp_path)[-1]["args"][-4:] == want      # the audited line carries them


@pytest.mark.parametrize("extra", [["-rl", "50"], ["-t", "10"], ["-t", "1"]])
def test_guard_refuses_a_caller_httpx_rate_flag(ctx, tmp_path, extra):
    g = rate_guard(ctx, tmp_path, "httpx")
    with pytest.raises(Refused):
        g.vet("httpx", ["-u", "http://192.0.2.5:80", *extra])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("intensity,want", [
    (TODAY, "300"),                    # what naabu has always been forced with (`today` preset)
    (_I(50, 10, None, 100), "100"),    # a site or an approval can only lower it
    (_I(50, 10, None, 2400), "300")])  # today's per-device 300 x 1 host binds (ceiling: below)
def test_guard_injects_naabu_rate_from_the_run_caps(ctx, tmp_path, intensity, want):
    argv = rate_guard(ctx, tmp_path, "naabu", intensity).vet("naabu", ["-host", "192.0.2.5"])
    assert argv[-2:] == ["-rate", want] and argv.count("-rate") == 1
    # the binary, the vetted call, the grammar's own forced flags, then the guard's rate
    assert argv[1:] == ["-host", "192.0.2.5", "-c", "25", "-retries", "1", "-duc", "-rate", want]
    assert audit_lines(tmp_path)[-1]["args"][-2:] == ["-rate", want]


def test_guard_refuses_a_caller_naabu_rate(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "naabu")
    with pytest.raises(Refused):
        g.vet("naabu", ["-host", "192.0.2.5", "-rate", "9999"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"



# --- SAFE2: nmap takes the run's port_rate as naabu does, and a bounded host group --------------
@pytest.mark.parametrize("intensity,rate", [
    (TODAY, "300"),                    # the same 300 pps naabu has always been forced with
    (_I(50, 10, None, 100), "100"),    # a site or an approval can only lower it
    (_I(50, 10, None, 2400), "300")])  # today's per-device 300 x 1 host binds (ceiling: below)
def test_guard_injects_nmap_rate_and_hostgroup_from_the_run_caps(ctx, tmp_path, intensity, rate):
    argv = rate_guard(ctx, tmp_path, "nmap", intensity).vet(
        "nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5", "-oX", "ports.xml"])
    want = ["--max-rate", rate, "--max-hostgroup", "64"]
    # the binary, the vetted call, the grammar's -T3 (kept), then the guard's two limits
    assert argv[1:] == ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5",
                        "-oX", str((ctx.run_dir / "ports.xml").resolve()), "-T3", *want]
    assert argv.count("--max-rate") == 1 and argv.count("--max-hostgroup") == 1
    assert audit_lines(tmp_path)[-1]["args"][-4:] == want      # the audited line carries them


@pytest.mark.parametrize("extra", [
    ["--max-rate", "300"], ["--max-rate", "9999"], ["--max-rate=1"],
    ["--max-hostgroup", "64"], ["--max-hostgroup", "4096"], ["--min-hostgroup", "256"]])
def test_guard_refuses_a_caller_nmap_rate_or_hostgroup(ctx, tmp_path, extra):
    """Refused whatever the value, as naabu's -rate is: one at or under the cap is refused too, so
    the audit log shows only the guard's own copy and never two that nmap would pick between."""
    g = rate_guard(ctx, tmp_path, "nmap")
    with pytest.raises(Refused):
        g.vet("nmap", ["-sT", "-n", *extra, "192.0.2.5"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("flag", ["--max-rate", "--max-hostgroup"])
def test_guard_refuses_to_stack_a_second_nmap_limit_if_a_grammar_ever_allowed_one(ctx, tmp_path,
                                                                                  flag):
    """The belt: a grammar change that put either flag back must not mean two copies on the line."""
    loose = {"nmap": Grammar(bare=frozenset({"-sT"}), valued={flag: int_between(1, 100000)},
                             positional=target_ip, forced=("-T3",))}
    g = make_guard(ctx, tmp_path, {"nmap": "/bin/true"}, loose)
    with pytest.raises(Refused, match=f"nmap's {flag} is injected by the guard"):
        g.vet("nmap", ["-sT", flag, "50", "192.0.2.5"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def with_product_rules(config_dir):
    """make_ctx's config_dir is the run folder: the ports stage reads rules.yml there and, without
    it, takes the fail-closed path (Z3), which is not what these tests are about."""
    import shutil
    from pathlib import Path
    shutil.copy(Path(__file__).resolve().parents[1] / "config" / "rules.yml", config_dir / "rules.yml")


def test_every_stage_nmap_call_comes_out_of_the_real_guard_with_the_run_limits(ctx, tmp_path):
    """The three stages that call nmap (discover, ports without naabu, versions), as a FakeGuard
    records them: none of them passes a rate or a host group, and each, vetted by a real Guard,
    leaves with exactly the run's --max-rate and the bounded --max-hostgroup after -T3. Ports makes
    two: the top-ports scan and the signature-port extra call (Z3)."""
    from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
    from scanengine.stages import discover, ports, versions
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    (stage_dir / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.2", "mac": "",
                                                       "seen_by": "tcp"}]))
    (stage_dir / "ports.json").write_text(json.dumps({"192.0.2.2": [{"port": 22}]}))
    with_product_rules(stage_dir)
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))
    fake = FakeGuard(stage_dir, {"discover.xml": xml, "ports.xml": xml, "versions.xml": xml})
    discover.run(make_ctx(stage_dir, fake))
    ports.run(make_ctx(stage_dir, fake, profile={"top_ports": 100}, tools=tool_infos("nmap")))
    versions.run(make_ctx(stage_dir, fake))
    calls = [args for tool, args in fake.calls if tool == "nmap"]
    assert len(calls) == 4 and sum("ports-extra.xml" in a for a in calls) == 1
    g = rate_guard(ctx, tmp_path, "nmap", _I(50, 10, None, 120))
    for args in calls:
        assert not any(t.startswith(("--max-rate", "--max-hostgroup")) for t in args), args
        argv = g.vet("nmap", args)
        assert argv[-5:] == ["-T3", "--max-rate", "120", "--max-hostgroup", "64"], argv


# --- testssl-mass: MAX_PARALLEL / MAX_WAIT_TEST from the run's intensity (plan E) ---------------
from scanengine.grammar import mass_line, mass_targets_path    # noqa: E402
from scanengine.intensity import Intensity as _Intensity       # noqa: E402


def mass_env_tool(tmp_path):
    script = tmp_path / "massenv.sh"
    script.write_text('#!/bin/sh\necho "MAX_PARALLEL=${MAX_PARALLEL-unset} '
                      'MAX_WAIT_TEST=${MAX_WAIT_TEST-unset}"\n')
    script.chmod(0o755)
    return str(script)


def write_targets(ctx, *targets):
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    path = mass_targets_path(ctx)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, "".join(mass_line(t, None, ctx) + "\n" for t in targets).encode())
    os.close(fd)
    return str(path)


@pytest.mark.parametrize("intensity,want", [(TODAY, "4"), (_Intensity(50, 10, 6), "6"),
                                            (_Intensity(50, 10, 20), "16"),
                                            (_Intensity(50, 10, 1), "1")])
def test_testssl_mass_gets_capped_max_parallel_and_max_wait(ctx, tmp_path, monkeypatch,
                                                            intensity, want):
    monkeypatch.setenv("MAX_PARALLEL", "64")        # an inherited value never survives
    monkeypatch.setenv("MAX_WAIT_TEST", "99999")
    path = write_targets(ctx, "192.0.2.5:443", "192.0.2.6:443")
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": mass_env_tool(tmp_path)},
              intensity=intensity)
    assert g.call("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"],
                  "tls/testssl-mass.log") == 0
    out = (ctx.run_dir / "tls" / "testssl-mass.log").read_text().strip()
    assert out == f"MAX_PARALLEL={want} MAX_WAIT_TEST=300"
    record = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()][-1]
    assert record["result"] == "ALLOWED" and record["tool"] == "testssl-mass"
    assert record["targets"] == ["192.0.2.5:443", "192.0.2.6:443"]


def test_other_tools_do_not_get_testssl_caps(ctx, tmp_path, monkeypatch):
    monkeypatch.delenv("MAX_PARALLEL", raising=False)
    g = make_guard(ctx, tmp_path, {"testssl": mass_env_tool(tmp_path)},
                   {"testssl": Grammar(positional=target_ip)})
    g.call("testssl", ["192.0.2.5"], "t.log")
    assert (ctx.run_dir / "t.log").read_text().strip() == "MAX_PARALLEL=unset MAX_WAIT_TEST=unset"


def test_stop_kills_a_mass_process_and_its_backgrounded_children(ctx, tmp_path):
    # testssl --mode parallel starts its children with `&` from the parent shell: same pgid
    path = write_targets(ctx, "192.0.2.5:443")
    pids = tmp_path / "pids"
    script = tmp_path / "fakemass.sh"
    script.write_text(f"#!/bin/sh\nsleep 60 &\necho $! >> {pids}\nsleep 60 &\n"
                      f"echo $! >> {pids}\nwait\n")
    script.chmod(0o755)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": str(script)})
    import threading as _t
    done = []
    th = _t.Thread(target=lambda: done.append(_call_quiet(g, path)))
    th.start()
    deadline = time.time() + 10
    while (not pids.exists() or len(pids.read_text().split()) < 2) and time.time() < deadline:
        time.sleep(0.05)
    g.stop()
    th.join(15)
    assert not th.is_alive() and done == ["stopped"]
    left = [int(p) for p in pids.read_text().split()]
    deadline = time.time() + 3          # an orphaned child may linger briefly as a zombie
    while left and time.time() < deadline:
        for pid in list(left):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                left.remove(pid)                        # gone: whoever had to reap it did
        if left:
            time.sleep(0.05)
    assert not left, left                               # none of them may still be running


def _call_quiet(g, path):
    try:
        g.call("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"],
               "tls/testssl-mass.log")
    except Stopped:
        return "stopped"
    return "returned"


@pytest.mark.parametrize("intensity,want", [(TODAY, 4), (_Intensity(50, 10, 6), 6),
                                            (_Intensity(50, 10, 20), 16), (_Intensity(50, 10, 1), 1)])
def test_item6_the_guard_reports_the_max_parallel_it_applies(ctx, tmp_path, intensity, want):
    """Spark item 6: ONE value. The stage sizes its budget from what the guard injects."""
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": "/bin/true"}, intensity=intensity)
    assert g.mass_parallel() == want == int(g.env("testssl-mass")["MAX_PARALLEL"])


# --- the concurrency budget inside call (scan-speed spec 6.1, Task 3) ---------------------------
import subprocess as _subprocess    # noqa: E402
from dataclasses import replace    # noqa: E402
from datetime import datetime, timedelta, timezone    # noqa: E402

from scanengine import guard as _guard    # noqa: E402
from scanengine.guard import WINDOW_ENDED, WindowEnded    # noqa: E402

SLEEPER_GRAMMAR = Grammar(valued={"-s": int_between(0, 60)}, positional=target_ip)


def sleeper_guard(ctx, tmp_path, tool="sleeper", intensity=TODAY, not_after=None):
    """A guard whose one tool is `<tool> -s SECONDS IP`: a shell that sleeps in a child, so a
    group kill is what ends it. Under `today` every family has one slot."""
    script = tmp_path / "sleeper.sh"
    script.write_text('#!/bin/sh\nsleep "$2" &\nwait\n')
    script.chmod(0o755)
    return Guard(ctx, tmp_path / "audit.jsonl", {tool: str(script)}, {tool: SLEEPER_GRAMMAR},
                 intensity=intensity, not_after=not_after)


def count_popens(monkeypatch):
    """Every Popen the guard makes, with the moment it was made."""
    started = []
    real = _subprocess.Popen

    def popen(*args, **kwargs):
        started.append(time.monotonic())
        return real(*args, **kwargs)

    monkeypatch.setattr(_guard.subprocess, "Popen", popen)
    return started


# A finish-join is generous (60 s): join returns as soon as the thread ends, so a green run
# costs nothing extra, while 2-5 s flaked under suite load (lessons-log 1 Dec, ui-3; NEXT 543).
WAIT_S = 60


def queued_call(g, args, timeout=None, tool="sleeper", log_name="q.log", must_wait=True):
    """Run g.call in a thread and return once it is waiting in the budget: (thread, outcome). NEXT 551: "waiting"
    is the thread inside the budget's cond.wait (budget_waiters), a gate where a 0.1 s settle sleep was a guess.
    must_wait=False: the call may also end before it waits (a deadline that has already passed), once it reached acquire."""
    entered, outcome = threading.Event(), {}
    waiting = budget_waiters(g.budget)
    real = g.budget.acquire

    def acquire(*a, **kw):
        entered.set()
        return real(*a, **kw)

    g.budget.acquire = acquire

    def run():
        try:
            outcome["rc"] = g.call(tool, args, log_name, timeout=timeout)
        except BaseException as exc:
            outcome["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    end = time.monotonic() + WAIT_S
    while t.ident not in waiting and t.is_alive() and time.monotonic() < end:
        time.sleep(0.01)                # fail fast if the call died before it waited (NIT 1)
    assert entered.is_set() and (t.ident in waiting or not must_wait)
    return t, outcome


def test_queued_call_refused_after_window_end(ctx, tmp_path, monkeypatch):
    """NEXT 551: the window's 1 s is counted from the call's own first window check, not from the test's setup (a
    slow setup once ended the window before the call reached the budget); the budget deadline is that check + 1 s."""
    g = sleeper_guard(ctx, tmp_path, not_after=datetime.now(timezone.utc) + timedelta(hours=1))
    assert 3590 < g.window_left() <= 3600                 # the real not_after reading, before it is replaced (r1)
    lefts = iter([1.0])                                   # the call's first check; any later one: ended
    monkeypatch.setattr(g, "window_left", lambda: next(lefts, -1.0))
    started = count_popens(monkeypatch)
    held = g.budget.acquire("sleeper", frozenset({"192.0.2.5"}), None)   # a running call's slot
    t, outcome = queued_call(g, ["-s", "30", "192.0.2.6"], must_wait=False)
    t.join(WAIT_S)
    assert not t.is_alive() and isinstance(outcome["error"], WindowEnded)
    assert started == []                                  # never started
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "REFUSED", "tool": "sleeper",
        "args": ["-s", "30", "192.0.2.6"], "reason": WINDOW_ENDED}
    g.budget.release(held)


def test_window_is_checked_again_once_the_slot_is_granted(ctx, tmp_path, monkeypatch):
    """The window closed while the call waited, but its slot came free before the budget's
    deadline did: the re-check after acquire refuses it, so it never starts on a stale timeout."""
    g = sleeper_guard(ctx, tmp_path, not_after=datetime.now(timezone.utc) + timedelta(hours=1))
    started = count_popens(monkeypatch)
    lefts = iter([3600.0, -1.0])                          # before the wait, after it
    monkeypatch.setattr(g, "window_left", lambda: next(lefts))
    with pytest.raises(WindowEnded):
        g.call("sleeper", ["-s", "30", "192.0.2.6"], "w.log")
    assert started == [] and g.budget.running("sleeper") == 0
    assert audit_lines(tmp_path)[-1]["reason"] == WINDOW_ENDED
    assert [r["result"] for r in audit_lines(tmp_path)] == ["REFUSED"]


def test_queued_call_refused_after_stop(ctx, tmp_path, monkeypatch):
    g = sleeper_guard(ctx, tmp_path)
    started = count_popens(monkeypatch)
    held = g.budget.acquire("sleeper", frozenset({"192.0.2.5"}), None)
    t, outcome = queued_call(g, ["-s", "30", "192.0.2.6"])
    g.stop()
    t.join(WAIT_S)
    assert not t.is_alive() and isinstance(outcome["error"], Stopped)
    assert started == []
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "REFUSED", "tool": "sleeper",
        "args": ["-s", "30", "192.0.2.6"], "reason": "run was stopped"}
    g.budget.release(held)


MOVED = "the call's addresses changed while it waited for its slot"


@pytest.mark.parametrize("rewrite,reason", [
    ("198.51.100.5:443", "198.51.100.5"),          # out of scope: the grammar refuses the line
    ("192.0.2.200:443", "fragile (scope.fragile)"),  # fragile: the guard's own check (ONE-LIST #10)
    ("192.0.2.6:443", MOVED),                      # in scope, but another device
    ("--protocols 192.0.2.5:443", "not the canonical"),   # the same IP, a line testssl must not get
])
def test_a_queued_call_is_vetted_again_once_it_has_its_slot(tmp_path, monkeypatch, rewrite,
                                                            reason):
    """testssl reads tls/targets.txt again when it starts, so a file rewritten while the call
    waited for its slot is vetted again before the ALLOWED line: a line the guard would refuse,
    or one for an address the slot does not hold, never reaches Popen."""
    run = tmp_path / "run"
    run.mkdir()
    ctx = Ctx(make_scope(["192.0.2.0/24"], fragile=["192.0.2.192/26"]), run, tmp_path / "tpl")
    path = write_targets(ctx, "192.0.2.5:443")
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": "/bin/true"}, intensity=TODAY)
    started = count_popens(monkeypatch)
    held = g.budget.acquire("testssl", frozenset({"192.0.2.5"}), None)  # holds the call's IP
    t, outcome = queued_call(g, ["--quiet", "--file", path, "--mode", "parallel"],
                             tool="testssl-mass", log_name="tls/testssl-mass.log")
    os.unlink(path)                                       # rewritten while the call waits
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    line = rewrite if " " in rewrite else mass_line(rewrite, None, ctx)
    os.write(fd, (line + "\n").encode())
    os.close(fd)
    g.budget.release(held)
    t.join(WAIT_S)
    assert not t.is_alive() and isinstance(outcome["error"], Refused)
    assert started == [] and g.budget.running("testssl") == 0
    assert [r["result"] for r in audit_lines(tmp_path)] == ["REFUSED"]
    assert reason in audit_lines(tmp_path)[-1]["reason"]


def test_slot_released_on_timeout(ctx, tmp_path):
    g = sleeper_guard(ctx, tmp_path)
    with pytest.raises(_subprocess.TimeoutExpired):
        g.call("sleeper", ["-s", "30", "192.0.2.5"], "t1.log", timeout=0.3)
    assert g.budget.running("sleeper") == 0
    done = []
    t = threading.Thread(target=lambda: done.append(
        g.call("sleeper", ["-s", "0", "192.0.2.6"], "t2.log")), daemon=True)
    t.start()
    t.join(WAIT_S)
    assert done == [0]                                    # the same family's one slot was free


def test_timeout_starts_at_acquire(ctx, tmp_path, monkeypatch):
    g = sleeper_guard(ctx, tmp_path)
    started = count_popens(monkeypatch)
    held = g.budget.acquire("sleeper", frozenset({"192.0.2.5"}), None)
    threading.Timer(1.0, g.budget.release, args=(held,)).start()       # queued about 1 s
    begin = time.monotonic()
    with pytest.raises(_subprocess.TimeoutExpired):
        g.call("sleeper", ["-s", "30", "192.0.2.6"], "t.log", timeout=1.5)
    ended = time.monotonic()
    assert len(started) == 1 and started[0] - begin >= 0.9               # it waited for the slot
    assert ended - started[0] >= 1.4                                     # then got its whole 1.5 s


def test_stop_kills_32_inflight(ctx, tmp_path):
    wide = replace(TODAY, preset="scale", web_devices_parallel=32)
    g = sleeper_guard(ctx, tmp_path, tool="nuclei", intensity=wide)
    assert g.budget.running("nuclei") == 0
    outcomes = []

    def run(i):
        try:
            g.call("nuclei", ["-s", "30", f"192.0.2.{i + 1}"], f"n{i}.log")
        except Stopped:
            outcomes.append("stopped")

    threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(32)]
    for t in threads:
        t.start()
    deadline = time.time() + 15
    while len(g._procs) < 32 and time.time() < deadline:
        time.sleep(0.05)
    assert len(g._procs) == 32 and g.budget.running("nuclei") == 32
    pgids = [p.pid for p in g._procs]
    start = time.monotonic()
    g.stop()
    for t in threads:
        t.join(10)
    assert outcomes == ["stopped"] * 32
    alive = list(pgids)
    while alive and time.monotonic() - start <= 6.0:     # _kill_group's 5 s grace, plus 1 s
        for pgid in list(alive):
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                alive.remove(pgid)
        if alive:
            time.sleep(0.05)
    assert alive == []
    assert g.budget.running("nuclei") == 0


def test_audit_has_slot_and_concurrent(ctx, tmp_path):
    g = make_guard(ctx, tmp_path, {"echoer": ECHO}, {"echoer": Grammar(positional=target_ip)})
    g.call("echoer", ["192.0.2.5"], "echo.log")
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "ALLOWED" and rec["slot"] == 0 and rec["concurrent"] == 1
    assert list(rec)[-2:] == ["slot", "concurrent"]


def test_a_calls_ips_are_the_hosts_its_targets_send_to(tmp_path):
    """The per-IP ledger keys on addresses: two ports of one device are one IP, a naabu list is
    each of its IPs, and a testssl name target is the address its --ip pins it to."""
    run = tmp_path / "run"
    run.mkdir()
    ctx = Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl",
              names=NameMap((("app.example.com", ("192.0.2.3",)),)))
    g = Guard(ctx, tmp_path / "audit.jsonl",
              {t: "/bin/true" for t in ("nuclei", "naabu", "testssl", "nmap")}, intensity=TODAY)

    def ips(tool, args):
        final, targets, _ = g._vet_args(tool, args)
        return _guard._call_ips(final, targets)

    assert ips("nuclei", ["-u", "http://192.0.2.5:80", "-u", "https://192.0.2.5:8443",
                          "-as"]) == {"192.0.2.5"}
    assert ips("naabu", ["-host", "192.0.2.5,192.0.2.6"]) == {"192.0.2.5", "192.0.2.6"}
    assert ips("testssl", ["192.0.2.7:443"]) == {"192.0.2.7"}           # a range call: --ip one
    assert ips("testssl", ["--ip", "192.0.2.3", "app.example.com:443"]) == {"192.0.2.3"}
    assert ips("nmap", ["-sT", "-n", "192.0.2.8"]) == {"192.0.2.8"}


# --- per-call rates and one device per call (scan-speed task 4) -------------------------------
def vet_args(g, tool, args):
    return g.vet(tool, args)[1:]


def test_multi_device_nuclei_refused_under_scale(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nuclei", SCALE)
    with pytest.raises(Refused, match="one device per nuclei call"):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.6:80", "-as"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"
    # one device on two ports is one call
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-u", "https://192.0.2.5:8443", "-as"])
    assert argv[-4:] == ["-rl", "50", "-c", "10"]


def test_multi_host_sV_refused_under_scale(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nmap", SCALE)
    with pytest.raises(Refused, match="one device per version call"):
        g.vet("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5", "192.0.2.6"])
    argv = g.vet("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5"])
    assert argv[-4:] == ["--max-rate", "20", "--max-hostgroup", "64"]
    # a multi-host connect scan (no -sV) stays legal, at 20 pps per host
    argv = g.vet("nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5", "192.0.2.6"])
    assert argv[-4:] == ["--max-rate", "40", "--max-hostgroup", "64"]


def test_m1_guard_slots_and_injected_rates_follow_a_low_web_rps(ctx, tmp_path):
    low = Intensity(web_rps=10, port_rate=6, preset="scale")
    g = rate_guard(ctx, tmp_path, "nuclei", low)
    assert g.budget._slots["nuclei"] == 10 and g.budget._slots["nmap"] == 6
    assert g.budget._slots["testssl"] == 1                       # S1
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv[-4:] == ["-rl", "1", "-c", "10"]
    g = rate_guard(ctx, tmp_path, "nmap", low)
    argv = g.vet("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5"])
    assert argv[-4:] == ["--max-rate", "1", "--max-hostgroup", "64"]


def test_t4_per_device_ceilings_reach_the_argv(ctx, tmp_path):
    """A site asking for more than the per-device ceilings gets the ceilings on the wire: nuclei
    -rl 150 (web_device_rps), naabu -rate 300 for one host (port_device_rate)."""
    loud = Intensity(web_rps=9999, web_device_rps=9999, web_devices_parallel=1,
                     port_rate=2000, port_device_rate=9999, preset="scale")
    g = rate_guard(ctx, tmp_path, "nuclei", loud)
    assert g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])[-4:-2] == ["-rl", "150"]
    g = rate_guard(ctx, tmp_path, "naabu", loud)
    assert g.vet("naabu", ["-host", "192.0.2.5"])[-2:] == ["-rate", "300"]


def test_t9_a_second_testssl_call_waits_for_the_first(ctx, tmp_path):
    """S1: the guard's testssl family has one slot, so a second testssl or testssl-mass call on
    another address cannot start while one runs (it waits, here until its deadline)."""
    from scanengine.budget import FAMILY, Budget

    assert FAMILY["testssl-mass"] == FAMILY["testssl"] == "testssl"   # mass calls share the slot
    g = rate_guard(ctx, tmp_path, "testssl", SCALE)
    first = g.budget.acquire("testssl", frozenset({"192.0.2.5"}), None)
    try:
        with pytest.raises(Budget.Expired):
            g.budget.acquire("testssl", frozenset({"192.0.2.6"}), time.monotonic() + 0.2)
    finally:
        g.budget.release(first)
    g.budget.release(g.budget.acquire("testssl", frozenset({"192.0.2.6"}), time.monotonic() + 1))


def test_naabu_rate_counts_the_call_hosts_under_scale(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "naabu", SCALE)
    assert g.vet("naabu", ["-host", "192.0.2.5"])[-2:] == ["-rate", "20"]
    assert g.vet("naabu", ["-host", "192.0.2.5,192.0.2.6"])[-2:] == ["-rate", "40"]


def test_today_allows_multi_device_calls(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nuclei", TODAY)
    argv = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.6:80", "-as"])
    assert argv[-4:] == ["-rl", "50", "-c", "10"]
    g = rate_guard(ctx, tmp_path, "nmap", TODAY)
    argv = g.vet("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5", "192.0.2.6"])
    assert argv[-4:] == ["--max-rate", "300", "--max-hostgroup", "64"]


def test_today_per_device_caps_still_lower_the_call(ctx, tmp_path):
    """Lower value anywhere wins: a per-device cap set under `today` binds the lone call."""
    from scanengine.intensity import parse_intensity, resolve_intensity
    low, _ = resolve_intensity(parse_intensity(
        {"preset": "today", "port_device_rate": 5, "web_device_rps": 10}, "s", required=True))
    assert rate_guard(ctx, tmp_path, "naabu", low).vet(
        "naabu", ["-host", "192.0.2.5"])[-2:] == ["-rate", "5"]
    assert rate_guard(ctx, tmp_path, "nmap", low).vet(
        "nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5"])[-4:-2] == ["--max-rate", "5"]
    assert rate_guard(ctx, tmp_path, "nuclei", low).vet(
        "nuclei", ["-u", "http://192.0.2.5:80", "-as"])[-4:] == ["-rl", "10", "-c", "10"]


# --- the product ceiling is what binds the injected rate (review round 2) ----------------------
# Hand-built scale intensities whose own values sit far above the ceiling: only the guard's
# clamp_to_ceiling keeps each call's rate down, so an unclamped fill would fail every case.
TEN = [f"192.0.2.{i}" for i in range(10, 20)]


def test_guard_ceiling_binds_the_naabu_rate(ctx, tmp_path):
    loud = _I(port_rate=9999, port_device_rate=300, preset="scale")
    argv = rate_guard(ctx, tmp_path, "naabu", loud).vet("naabu", ["-host", ",".join(TEN)])
    assert argv[-2:] == ["-rate", "2000"]       # min(ceiling 2000, 300 x 10); unclamped: 3000
    assert argv.count("-rate") == 1


def test_guard_ceiling_binds_the_nmap_rate(ctx, tmp_path):
    loud = _I(port_rate=9999, port_device_rate=300, preset="scale")
    argv = rate_guard(ctx, tmp_path, "nmap", loud).vet("nmap", ["-sT", "-Pn", "-n", "-p", "22", *TEN])
    # min(ceiling 2000 // 16 slots, 300 x 10) = 125; unclamped: 9999 // 16 = 624
    assert argv[-4:] == ["--max-rate", "125", "--max-hostgroup", "64"]


def test_guard_ceiling_binds_the_nuclei_rl(ctx, tmp_path):
    loud = _I(web_rps=9999, web_device_rps=9999, preset="scale")
    argv = rate_guard(ctx, tmp_path, "nuclei", loud).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    # min(device ceiling 150, ceiling 1600 // 16 slots) = 100; unclamped: min(9999, 9999 // 16) = 624
    assert argv[-4:-2] == ["-rl", "100"]


# --- NMAP-1 / ruling R17: a call the stage declares lone holds every slot of its family ---------
SWEEP = ["-sn", "-n", *(f"192.0.2.{i}" for i in range(256)), "-oX", "discover.xml"]


def test_lone_sweep_gets_the_capped_lone_rate_under_scale(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nmap", SCALE)
    assert g.call("nmap", SWEEP, "discover.log", exclusive=True) == 0
    rec = audit_lines(tmp_path)[-1]
    # min(port_rate 1000, port_device_rate 20 x 64-host group, ceiling 300 (M2)), not the share 62
    assert rec["args"][-4:] == ["--max-rate", "300", "--max-hostgroup", "64"]
    assert (rec["slot"], rec["concurrent"]) == (0, 1)
    assert g.call("nmap", SWEEP, "discover2.log") == 0          # not declared lone: the share
    assert audit_lines(tmp_path)[-1]["args"][-4:-2] == ["--max-rate", "62"]


def test_lone_sweep_rate_counts_the_hostgroup(ctx, tmp_path):
    """R19: nmap shares --max-rate across one hostgroup of 64 hosts, so a site that lowers
    port_device_rate to 4 gets 4 x 64 = 256 on a 256-host sweep, not min(1000, 4 x 256); at 5 the
    group's 320 is capped at the 300 per-device ceiling (final review M2)."""
    low = Intensity(port_device_rate=4, preset="scale")
    g = rate_guard(ctx, tmp_path, "nmap", low)
    assert g.call("nmap", SWEEP, "discover.log", exclusive=True) == 0
    assert audit_lines(tmp_path)[-1]["args"][-4:] == ["--max-rate", "256", "--max-hostgroup", "64"]
    g = rate_guard(ctx, tmp_path, "nmap", Intensity(port_device_rate=5, preset="scale"))
    assert g.call("nmap", SWEEP, "discover2.log", exclusive=True) == 0
    assert audit_lines(tmp_path)[-1]["args"][-4:] == ["--max-rate", "300", "--max-hostgroup", "64"]


def test_exclusive_flag_in_audit(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nmap", SCALE)
    g.call("nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5"], "a.log", exclusive=True)
    lone = audit_lines(tmp_path)[-1]
    assert lone["result"] == "ALLOWED" and lone["exclusive"] is True
    assert list(lone)[-3:] == ["slot", "concurrent", "exclusive"]
    g.call("nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5"], "b.log")
    assert "exclusive" not in audit_lines(tmp_path)[-1]         # a shared call's line as before


def test_exclusive_released_on_exception(ctx, tmp_path, monkeypatch):
    """While the lone call runs no other call of its family gets a slot, and the guard's finally
    gives every slot back when the call ends in an exception (here its timeout)."""
    g = sleeper_guard(ctx, tmp_path, tool="nmap", intensity=SCALE)
    outcome, checked = {}, threading.Event()
    real = _subprocess.Popen

    def popen(*args, **kwargs):     # NEXT 551: the tool's 1.0 s timeout starts once the checks below are done
        proc = real(*args, **kwargs)
        wait = proc.wait

        def gated(timeout=None):
            checked.wait(WAIT_S)
            return wait(timeout=timeout)

        proc.wait = gated
        return proc

    monkeypatch.setattr(_guard.subprocess, "Popen", popen)

    def run():
        try:
            g.call("nmap", ["-s", "30", "192.0.2.5"], "lone.log", timeout=1.0, exclusive=True)
        except BaseException as exc:
            outcome["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    deadline = time.monotonic() + WAIT_S                         # was 5 s, inside the tool's 1 s life
    while not g._procs and t.is_alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        assert g._procs and g.budget.running("nmap") == 1
        with pytest.raises(_guard.Budget.Expired):              # 15 slots "free", none to give
            g.budget.acquire("nmap", frozenset({"192.0.2.6"}), time.monotonic() + 0.1)
    finally:                    # r1: a failed check still lets the 1.0 s timeout run and kill the tool
        checked.set()                                           # now the 1.0 s timeout runs
        t.join(WAIT_S)                                          # finish-join: see WAIT_S
    assert isinstance(outcome["error"], _subprocess.TimeoutExpired)
    assert g.budget.running("nmap") == 0
    g.budget.release(g.budget.acquire("nmap", frozenset({"192.0.2.6"}), time.monotonic() + 0.5,
                                      exclusive=True))         # every slot was given back


def test_sV_call_unchanged(ctx, tmp_path):
    g = rate_guard(ctx, tmp_path, "nmap", SCALE)
    g.call("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5", "-oX", "v.xml"], "v.log")
    rec = audit_lines(tmp_path)[-1]
    assert rec["args"][-4:] == ["--max-rate", "20", "--max-hostgroup", "64"]   # nmap_max_rate
    assert "exclusive" not in rec
    with pytest.raises(Refused, match="one device per version call"):
        g.call("nmap", ["-sV", "-Pn", "-n", "-p", "22", "192.0.2.5", "192.0.2.6"], "v2.log")


def test_confirm_group_call_unchanged(ctx, tmp_path):
    from scanengine.stages.ports import _confirm_argv
    g = rate_guard(ctx, tmp_path, "nmap", SCALE)
    g.call("nmap", _confirm_argv([22, 80], ["192.0.2.5", "192.0.2.6"], "ports/0.xml"), "p0.log")
    assert audit_lines(tmp_path)[-1]["args"][-4:-2] == ["--max-rate", "40"]    # 20 x 2 hosts
    g.call("nmap", _confirm_argv([443], TEN, "ports/1.xml"), "p1.log")
    assert audit_lines(tmp_path)[-1]["args"][-4:-2] == ["--max-rate", "62"]    # 1000 // 16
    assert all("exclusive" not in r for r in audit_lines(tmp_path))


def test_today_argv_unchanged_for_every_nmap_call(ctx, tmp_path):
    """Under `today` (one nmap slot) a lone call is the one slot it always had: the same argv,
    300 pps, whether or not the stage declares it."""
    from scanengine.stages.ports import _confirm_argv
    shapes = [SWEEP,
              ["-sT", "-Pn", "-n", "--top-ports", "100", "--max-retries", "1", "--stats-every",
               "30s", *TEN, "-oX", "ports.xml"],
              ["-sT", "-Pn", "-n", "-p", "8080", "--max-retries", "1", "--stats-every", "30s",
               *TEN, "-oX", "ports-extra.xml"],
              _confirm_argv([22, 80], TEN, "ports.xml"),
              ["-sV", "-Pn", "-n", "-p", "22", *TEN, "-oX", "versions.xml"]]
    g = rate_guard(ctx, tmp_path, "nmap", TODAY)
    for n, args in enumerate(shapes):
        g.call("nmap", args, f"s{n}.log")
        g.call("nmap", args, f"x{n}.log", exclusive=True)
        shared, lone = audit_lines(tmp_path)[-2:]
        assert shared["args"] == lone["args"] == g.vet("nmap", args)[1:]
        assert shared["args"][-4:] == ["--max-rate", "300", "--max-hostgroup", "64"]
        assert (lone["slot"], lone["concurrent"]) == (0, 1)
        assert (shared["slot"], shared["concurrent"]) == (0, 1)


def test_stage_call_sites_pass_exclusive(tmp_path):
    """The lone nmap calls (the discovery sweep, the no-naabu port scan, its extra-ports call)
    declare themselves; the confirm groups and the -sV calls never do (scale, so they split)."""
    from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
    from scanengine.scope import parse_ipv4
    from scanengine.stages import discover, ports, versions

    def fake(run_dir):
        def handler(tool, args, log):
            if tool == "naabu":
                (run_dir / args[args.index("-o") + 1]).write_text(
                    "".join(json.dumps({"ip": ip, "port": p, "protocol": "tcp"}) + "\n"
                            for ip, p in (("192.0.2.2", 22), ("192.0.2.3", 80))))
            elif tool == "nmap":
                ips = [a for a in args if parse_ipv4(a) is not None]
                (run_dir / args[args.index("-oX") + 1]).parent.mkdir(exist_ok=True)
                (run_dir / args[args.index("-oX") + 1]).write_text(
                    nmap_xml(*(xhost(ip, ports=xport(22, "ssh")) for ip in ips)))
            return 0
        return FakeGuard(run_dir, handler=handler)

    hosts = json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                        for ip in ("192.0.2.2", "192.0.2.3")])
    seen = []
    for name, tools in (("sweep", None), ("nmap-only", ("nmap",)), ("naabu", ("nmap", "naabu"))):
        run_dir = tmp_path / name
        run_dir.mkdir()
        g = fake(run_dir)
        if tools is None:
            discover.run(make_ctx(run_dir, g, intensity=SCALE))
        else:
            (run_dir / "hosts.json").write_text(hosts)
            with_product_rules(run_dir)
            ports.run(make_ctx(run_dir, g, profile={"top_ports": 100, "extra_ports": [8080]},
                               intensity=SCALE, tools=tool_infos(*tools)))
            versions.run(make_ctx(run_dir, g, intensity=SCALE))
        seen += [(args, lone) for (tool, args), lone in zip(g.calls, g.exclusive) if tool == "nmap"]

    def kind(args):
        if "-sn" in args:
            return "sweep"
        if "--top-ports" in args:
            return "top-ports"
        if "-sV" in args:
            return "-sV"
        return "extra" if "ports-extra.xml" in args else "confirm"

    assert sorted((kind(a), lone) for a, lone in seen) == sorted(
        [("sweep", True), ("top-ports", True), ("extra", True), ("confirm", False),
         ("confirm", False)] + [("-sV", False)] * 4)


# No tool may upload results or fetch from outside because of something in the engine's environment
# (NEXT 91 N1, -duc review 25 Nov): ProjectDiscovery's tools read PDCP_* and ENABLE_CLOUD_UPLOAD(S)
# (results to its cloud), testssl reads PHONE_OUT (CRL/OCSP fetches). Every tool starts without them.
PHONE_HOME = {"PDCP_API_KEY": "k", "PDCP_API_SERVER": "https://example.com", "PDCP_TEAM_ID": "t",
              "PDCP_DASHBOARD_URL": "https://example.com", "ENABLE_CLOUD_UPLOAD": "true",
              "ENABLE_CLOUD_UPLOADS": "true", "PHONE_OUT": "true"}


@pytest.fixture
def dump_env_tool(tmp_path):
    """A harmless tool that prints its whole environment, one NAME=value per line."""
    script = tmp_path / "dumpenv.sh"
    script.write_text("#!/bin/sh\nenv\n")
    script.chmod(0o755)
    return str(script)


@pytest.mark.parametrize("tool", ["nmap", "nxc", "testssl-mass"])
def test_no_tool_inherits_a_phone_home_variable(ctx, tmp_path, monkeypatch, tool):
    for name, value in PHONE_HOME.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PDCP_SOMETHING_NEW", "x")             # the whole PDCP_ family, not a list
    monkeypatch.setenv("KEEP_ME", "yes")                      # anything else is still inherited
    env = Guard.env(make_guard(ctx, tmp_path, {}, {}), tool)
    assert env is not None
    assert not any(name in env for name in [*PHONE_HOME, "PDCP_SOMETHING_NEW"]), sorted(env)
    assert env["KEEP_ME"] == "yes"


def test_a_started_tool_sees_no_phone_home_variable(ctx, tmp_path, monkeypatch, dump_env_tool):
    for name, value in PHONE_HOME.items():
        monkeypatch.setenv(name, value)
    g = make_guard(ctx, tmp_path, {"nmap": dump_env_tool}, {"nmap": Grammar(positional=target_ip)})
    assert g.call("nmap", ["192.0.2.5"], "env.log") == 0
    seen = {line.split("=", 1)[0] for line in (ctx.run_dir / "env.log").read_text().splitlines() if "=" in line}
    assert not seen & set(PHONE_HOME), sorted(seen & set(PHONE_HOME))


# NEXT 96: a scan tool never routes through, or leaks target traffic to, a proxy from the operator's shell.
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY")


@pytest.mark.parametrize("tool", ["nmap", "nxc", "testssl-mass"])
def test_no_tool_inherits_a_proxy_variable_in_either_case(ctx, tmp_path, monkeypatch, tool):
    for name in PROXY_VARS:
        monkeypatch.setenv(name, "http://proxy.example.com:3128")
        monkeypatch.setenv(name.lower(), "http://proxy.example.com:3128")
    monkeypatch.setenv("Http_Proxy", "http://proxy.example.com:3128")       # any spelling of the name
    monkeypatch.setenv("KEEP_ME", "yes")
    env = Guard.env(make_guard(ctx, tmp_path, {}, {}), tool)
    assert not [n for n in env if n.upper() in PROXY_VARS], sorted(env)
    assert env["KEEP_ME"] == "yes"


def test_a_started_tool_sees_no_proxy_variable(ctx, tmp_path, monkeypatch, dump_env_tool):
    for name in PROXY_VARS:
        monkeypatch.setenv(name, "http://proxy.example.com:3128")
        monkeypatch.setenv(name.lower(), "http://proxy.example.com:3128")
    g = make_guard(ctx, tmp_path, {"nmap": dump_env_tool}, {"nmap": Grammar(positional=target_ip)})
    assert g.call("nmap", ["192.0.2.5"], "env.log") == 0
    seen = {line.split("=", 1)[0] for line in (ctx.run_dir / "env.log").read_text().splitlines() if "=" in line}
    assert not [n for n in seen if n.upper() in PROXY_VARS], sorted(seen)


def test_the_guard_refuses_to_stack_a_second_exclusion_if_a_grammar_ever_allowed_one(ctx, tmp_path):
    """The belt (the real grammar already refuses -et as an unknown flag): a grammar change that let a caller's -et through
    must not mean a second exclusion list beside the guard's own."""
    import dataclasses
    from scanengine.grammar import GRAMMARS
    real = GRAMMARS["nuclei"]
    loose = {"nuclei": dataclasses.replace(real, valued={**real.valued, "-et": lambda value, c: value},
                                           repeatable=real.repeatable | {"-et"})}
    g = make_guard(ctx, tmp_path, {"nuclei": "/bin/true"}, loose)
    with pytest.raises(Refused, match="exclusions are injected by the guard"):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-et", "http/x.yaml"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"



@pytest.mark.parametrize("flag,extra", [("-fr", []), ("-dr", []), ("-mr", ["3"]), ("-fhr", []), ("-follow-redirects", []),
                                        ("-follow-host-redirects", []), ("-disable-redirects", []),
                                        ("-max-redirects", ["3"])])
def test_the_guard_refuses_a_final_list_that_already_holds_a_redirect_flag(ctx, tmp_path, flag, extra):
    """The belt (the real grammar already refuses these): a grammar change that let a caller's redirect flag through must not
    mean a second or conflicting redirect policy beside the guard's own (-fr with -fhr makes nuclei exit)."""
    import dataclasses
    from scanengine.grammar import GRAMMARS
    real = GRAMMARS["nuclei"]
    loose = {"nuclei": dataclasses.replace(real, bare=real.bare | {flag}) if not extra else
             dataclasses.replace(real, valued={**real.valued, flag: lambda value, c: value})}
    g = make_guard(ctx, tmp_path, {"nuclei": "/bin/true"}, loose)
    with pytest.raises(Refused, match="redirect"):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", flag, *extra])


# NEXT 110: one engine-owned exclusion FILE on every nuclei call, never ~1500 argv pairs; refused when it cannot be built.
@pytest.mark.parametrize("args", [["-u", "http://192.0.2.5:80", "-as"],
                                  ["-u", "http://192.0.2.5:80", "-t", "http/exposures/files"]])
def test_every_nuclei_call_carries_the_exclusion_file_before_its_limits(ctx, tmp_path, args):
    from scanengine import outside_fetch
    argv = nuclei_guard(ctx, tmp_path).vet("nuclei", args)
    assert argv.count("-et") == 1
    f = Path(argv[argv.index("-et") + 1])
    assert f.is_file() and set(OUTSIDE_FETCH_TEMPLATES) <= set(f.read_text().splitlines())
    assert argv[-4:] == ["-rl", "50", "-c", "10"] and argv.index("-et") < argv.index("-rl")


def test_nuclei_is_refused_not_run_unexcluded_when_the_list_cannot_be_built(ctx, tmp_path, monkeypatch):
    from scanengine import outside_fetch

    def cannot(*a, **k):
        raise outside_fetch.OutsideFetchError("the templates tree cannot be read")
    monkeypatch.setattr(outside_fetch, "exclusion_file", cannot)
    g = nuclei_guard(ctx, tmp_path)
    with pytest.raises(Refused, match="cannot be read"):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"
    g.vet("httpx", ["-u", "http://192.0.2.5:80"]) if "httpx" in g.tool_paths else None   # other tools are not affected


# NEXT 105: nuclei, httpx and naabu read $XDG_CONFIG_HOME/<tool>/config.yaml (else ~/.config/...) IN ADDITION to any
# -config flag, so a `proxy:` or `dashboard:` key there would route target traffic or upload results with no variable
# set. The guard moves the default's place to an engine-owned folder holding an empty config.yaml.
CONFIG_TOOLS = ["nuclei", "httpx", "naabu"]


@pytest.mark.parametrize("tool", CONFIG_TOOLS)
def test_a_config_reading_tool_starts_with_an_engine_owned_empty_config_home(ctx, tmp_path, monkeypatch, tool):
    operator = tmp_path / "operator-config"
    (operator / tool).mkdir(parents=True)
    (operator / tool / "config.yaml").write_text("proxy: http://proxy.example.com:3128\ndashboard: true\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator))
    env = Guard.env(make_guard(ctx, tmp_path, {}, {}), tool)
    home = ctx.run_dir / ".tool-config"
    assert env["XDG_CONFIG_HOME"] == str(home) != str(operator)
    config = (home / tool / "config.yaml").read_text()
    assert config.startswith("#") and not [l for l in config.splitlines() if l and not l.startswith("#")]   # no key at all
    assert (operator / tool / "config.yaml").read_text().startswith("proxy:")          # the operator's file is not touched


@pytest.mark.parametrize("tool", ["nmap", "nxc", "testssl-mass", "ssh-audit"])
def test_other_tools_keep_the_operators_config_home(ctx, tmp_path, monkeypatch, tool):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "operator-config"))
    env = Guard.env(make_guard(ctx, tmp_path, {}, {}), tool)
    assert env["XDG_CONFIG_HOME"] == str(tmp_path / "operator-config")
    assert not (ctx.run_dir / ".tool-config").exists()


def test_nuclei_keeps_its_templates_path_and_skip_list_but_not_its_config(ctx, tmp_path, monkeypatch):
    operator = tmp_path / "operator-config"
    (operator / "nuclei").mkdir(parents=True)
    (operator / "nuclei" / ".templates-config.json").write_text('{"nuclei-templates-directory": "/t"}')
    (operator / "nuclei" / ".nuclei-ignore").write_text("# skip\n")
    (operator / "nuclei" / "config.yaml").write_text("dashboard: true\n")
    (operator / "nuclei" / "reporting-config.yaml").write_text("jira: {}\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator))
    Guard.env(make_guard(ctx, tmp_path, {}, {}), "nuclei")
    pinned = ctx.run_dir / ".tool-config" / "nuclei"
    import json
    cfg = json.loads((pinned / ".templates-config.json").read_text())
    assert cfg == {"nuclei-templates-directory": str(ctx.templates_dir.resolve())}      # F5: this guard's own tree
    assert (pinned / ".nuclei-ignore").read_text() == "# skip\n"
    assert "dashboard" not in (pinned / "config.yaml").read_text()
    assert not (pinned / "reporting-config.yaml").exists()


def test_a_started_config_tool_sees_the_pinned_home(ctx, tmp_path, monkeypatch, dump_env_tool):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "operator-config"))
    g = make_guard(ctx, tmp_path, {"httpx": dump_env_tool}, {"httpx": Grammar(positional=target_ip)})
    assert g.call("httpx", ["192.0.2.5"], "env.log") == 0
    seen = dict(line.split("=", 1) for line in (ctx.run_dir / "env.log").read_text().splitlines() if "=" in line)
    assert seen["XDG_CONFIG_HOME"] == str(ctx.run_dir / ".tool-config")


def test_the_pinned_config_home_is_absolute_even_for_a_relative_run_dir(tmp_path, monkeypatch):
    """NEXT 105 MAJOR-1: a tool runs in its own working directory, so a relative XDG_CONFIG_HOME would point
    somewhere else (or nowhere) there and the operator's config could be read again."""
    from pathlib import Path
    monkeypatch.chdir(tmp_path)
    rel = Path("runs/lab/20261125_100000")
    rel.mkdir(parents=True)
    from dataclasses import replace
    c = Ctx(run_dir=rel, scope=make_scope(allow=["192.0.2.0/24"]), names=NameMap(), templates_dir=tmp_path)
    env = Guard.env(make_guard(c, tmp_path, {}, {}), "httpx")
    assert Path(env["XDG_CONFIG_HOME"]).is_absolute()
    assert env["XDG_CONFIG_HOME"] == str((tmp_path / rel / ".tool-config").resolve())


def test_the_pinned_config_folders_are_private_and_a_stale_config_is_rewritten(ctx, tmp_path, monkeypatch):
    """NEXT 105 MINOR-2: 0700 at every level the engine makes, copied data files 0600, a changed config.yaml replaced."""
    import stat
    operator = tmp_path / "operator-config"
    (operator / "nuclei").mkdir(parents=True)
    (operator / "nuclei" / ".templates-config.json").write_text("{}")
    (operator / "nuclei" / ".nuclei-ignore").write_text("# x\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator))
    old = os.umask(0)                                   # a shell with umask 000 must not make these world-readable
    try:
        g = make_guard(ctx, tmp_path, {}, {})
        Guard.env(g, "nuclei")
    finally:
        os.umask(old)
    home = ctx.run_dir / ".tool-config"
    for d in (home, home / "nuclei"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, d
    for name in (".templates-config.json", ".nuclei-ignore", "config.yaml"):
        assert stat.S_IMODE((home / "nuclei" / name).stat().st_mode) == 0o600, name
    (home / "nuclei" / "config.yaml").write_text("proxy: http://x:1\n")        # tampered between two calls
    Guard.env(g, "nuclei")
    assert "proxy" not in (home / "nuclei" / "config.yaml").read_text()


# NEXT 110 xhigh verdict: F1 (once per guard), F5 (pinned templates dir), F6 (dns/whois), G4 (the right tree)
def test_the_guard_asks_for_the_list_of_its_own_templates_dir_once_not_on_every_vet(ctx, tmp_path):
    """G4 + F1: the stub sees its argument; two vets of one call, and a second call, ask once."""
    from scanengine import outside_fetch
    g = nuclei_guard(ctx, tmp_path)
    for _ in range(3):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert outside_fetch.exclusion_file.calls == [ctx.templates_dir]


def test_the_pinned_templates_config_points_at_the_guards_own_templates_dir(ctx, tmp_path, monkeypatch):
    """F5: nuclei resolves -t, -et and -as against that file's directory; the list is built from ctx.templates_dir."""
    import json
    operator = tmp_path / "operator-config"
    (operator / "nuclei").mkdir(parents=True)
    (operator / "nuclei" / ".templates-config.json").write_text(json.dumps(
        {"nuclei-templates-directory": "/somewhere/else", "nuclei-templates-version": "v1"}))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator))
    ctx.templates_dir.mkdir(exist_ok=True)
    Guard.env(make_guard(ctx, tmp_path, {}, {}), "nuclei")
    pinned = json.loads((ctx.run_dir / ".tool-config" / "nuclei" / ".templates-config.json").read_text())
    assert pinned["nuclei-templates-directory"] == str(ctx.templates_dir.resolve())
    assert pinned["nuclei-templates-version"] == "v1"                              # the rest is kept as data


@pytest.mark.parametrize("call", [["-u", "http://192.0.2.5:80", "-as"],
                                  ["-u", "http://192.0.2.5:80", "-t", "http/technologies", "-jle", "nuclei.jsonl"],
                                  ["-u", "https://192.0.2.5:443", "-u", "http://192.0.2.6:8080", "-as", "-silent",
                                   "-jle", "nuclei-pass-b.jsonl", "-stats", "-sj", "-si", "30"]])
def test_next361_every_nuclei_call_omits_the_raw_request_and_response(ctx, tmp_path, call):
    """NEXT 361: without -omit-raw nuclei writes each hit's full request and response into its JSONL, so a template
    whose proof is a file or session data the device returned would keep the client's secret in the run folder. The
    guard's argv carries -omit-raw once, and none of nuclei's switches that would put the raw pairs back."""
    argv = nuclei_guard(ctx, tmp_path).vet("nuclei", call)
    assert argv.count("-omit-raw") == 1
    assert not {"-irr", "-include-rr", "-or", "-sresp", "-store-resp", "-srd", "-store-resp-dir"} & set(argv)


@pytest.mark.parametrize("extra", [["-irr"], ["-include-rr"], ["-irr=true"], ["-omit-raw=false"], ["-or=false"],
                                   ["-sresp"], ["-store-resp"], ["-srd", "out"], ["-store-resp-dir", "out"]])
def test_next361_a_caller_cannot_put_the_raw_pairs_back(ctx, tmp_path, extra):
    with pytest.raises(Refused):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", *extra])


# NEXT 361: what nuclei 3.11.1 still writes under -omit-raw (loopback test in a no-network namespace,
# /data/agentic/briefs/next361-omitraw/summary.txt): `curl-command` repeats the request, and a template that reuses a
# value the device returned (an internal extractor in a later request's header) puts that value in it unmasked.
RAW_HIT = {"template-id": "t", "info": {"name": "n", "severity": "high"}, "matcher-name": "pw-line",
           "matcher-status": True, "extracted-results": ["v2.1"], "matched-at": "http://192.0.2.5:80/next",
           "request": "GET /next HTTP/1.1\r\nX-Auth: SECRET-PASSWORD\r\n\r\n",
           "response": "HTTP/1.1 200 OK\r\n\r\nadmin_password=SECRET-PASSWORD",
           "curl-command": "curl -X 'GET' -H 'X-Auth: SECRET-PASSWORD' 'http://192.0.2.5:80/next'"}
RAW_HIT_KEPT = {k: v for k, v in RAW_HIT.items() if k not in ("request", "response", "curl-command")}
NUCLEI_JLE = ["-u", "http://192.0.2.5:80", "-as", "-jle", "nuclei.jsonl"]


def fake_nuclei(ctx, tmp_path, lines: list[str], sleep: float = 0.0, torn: str = "", hold: Path | None = None):
    """A guard whose nuclei writes `lines` (then an unterminated `torn` tail) to its -jle file, then sleeps.
    `hold` replaces that sleep with waiting for that path, so only the test can let the fake end (NEXT 490:
    a stop is never racing a wall clock; the default path is byte-identical)."""
    script = tmp_path / "fake-nuclei.py"
    tail = (f"give_up = time.monotonic() + 120      # a Stop that never lands must not hang a suite\n"
            f"while not os.path.exists({str(hold)!r}) and time.monotonic() < give_up:\n"
            "    time.sleep(0.05)\n"
            f"if not os.path.exists({str(hold)!r}):\n"
            f"    open({str(hold)!r} + '.gave-up', 'w').close()   # NEXT 490n N1: a give-up is visible, so a stop that never kills cannot pass\n"
            if hold is not None
            else f"time.sleep({sleep!r})\n")
    script.write_text("#!" + sys.executable + "\n"
                      f"import {'os, ' if hold is not None else ''}sys, time\n"
                      "out = sys.argv[sys.argv.index('-jle') + 1]\n"
                      "with open(out, 'w') as f:\n"
                      f"    f.write(''.join(l + '\\n' for l in {lines!r}) + {torn!r})\n"
                      + tail, encoding="utf-8")
    script.chmod(0o755)
    return Guard(ctx, tmp_path / "audit.jsonl", {"nuclei": str(script)}, intensity=TODAY)


def test_next361_the_guard_drops_the_raw_keys_from_every_nuclei_line(ctx, tmp_path):
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT), "", json.dumps(RAW_HIT_KEPT)])
    assert g.call("nuclei", NUCLEI_JLE, "n.log") == 0
    text = (ctx.run_dir / "nuclei.jsonl").read_text()
    assert "SECRET" not in text
    assert [json.loads(l) for l in text.splitlines() if l.strip()] == [RAW_HIT_KEPT, RAW_HIT_KEPT]  # proof, in order


def test_next361_the_curl_command_omit_raw_leaves_is_dropped(ctx, tmp_path):
    """The line nuclei 3.11.1 writes under -omit-raw: no request or response, but the curl command with the device's
    value reused in a header (summary.txt, leak3)."""
    omit_raw_hit = RAW_HIT_KEPT | {"curl-command": RAW_HIT["curl-command"]}
    g = fake_nuclei(ctx, tmp_path, [json.dumps(omit_raw_hit)])
    g.call("nuclei", NUCLEI_JLE, "n.log")
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT


def test_next361_a_nuclei_call_killed_at_its_timeout_is_scrubbed_too(ctx, tmp_path):
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)], sleep=60)
    with pytest.raises(_subprocess.TimeoutExpired):
        g.call("nuclei", NUCLEI_JLE, "n.log", timeout=6)          # room for a late start under load
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT


def test_next361_a_nuclei_call_ended_by_stop_is_scrubbed_too(ctx, tmp_path):
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)], sleep=30)
    out = ctx.run_dir / "nuclei.jsonl"

    def stop_once_written():                    # not a fixed delay: under load the tool may start late
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not (out.exists() and out.read_text().endswith("\n")):
            time.sleep(0.05)
        g.stop()
    threading.Thread(target=stop_once_written, daemon=True).start()
    with pytest.raises(Stopped):
        g.call("nuclei", NUCLEI_JLE, "n.log")
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT


def test_next361_a_torn_last_line_loses_its_raw_tail_and_stays_torn(ctx, tmp_path):
    """A kill mid-write leaves an unparseable last line: it is cut before its first raw key, so the reader still
    counts it as one dropped line (parsers.nuclei_lines) and it holds none of the raw text."""
    whole = json.dumps(RAW_HIT)
    g = fake_nuclei(ctx, tmp_path, [whole], torn=whole[:whole.index('"curl-command"') + 30])
    g.call("nuclei", NUCLEI_JLE, "n.log")
    text = (ctx.run_dir / "nuclei.jsonl").read_text()
    assert "SECRET" not in text and not [k for k in ('"request"', '"response"', '"curl-command"') if k in text]
    found, dropped = nuclei_lines(ctx.run_dir / "nuclei.jsonl")
    assert len(found) == 1 and dropped == 1



def test_nuclei_always_excludes_the_dns_and_whois_protocols(ctx, tmp_path):
    """F6: nuclei's built-in resolvers would carry the scanned IPs (PTR lookups of internal addresses) off the network."""
    argv = nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv[argv.index("-ept") + 1] == "dns,whois,javascript"


# NEXT 123 (NEXT 110 opus-high follow-up, NEW-1..NEW-3): the run holds its own copy of the list; the pinned nuclei
# config is written once, whole; a pre-warm refusal is audited.
def _et_file(argv):
    return Path(argv[argv.index("-et") + 1])


def test_the_run_keeps_its_own_copy_of_the_list_so_a_deleted_cache_file_cannot_fail_open(ctx, tmp_path):
    """NEW-2: nuclei given a missing -et file excludes nothing, silently. The list a run uses lives in the run folder."""
    from scanengine import outside_fetch
    g = nuclei_guard(ctx, tmp_path)
    first = g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    shared = Path(outside_fetch.exclusion_file(ctx.templates_dir))            # the (stubbed) shared cache file
    copy = _et_file(first)
    assert copy != shared and ctx.run_dir.resolve() in copy.resolve().parents
    shared.unlink()                                                           # an operator clears ~/.cache mid-run
    again = _et_file(g.vet("nuclei", ["-u", "http://192.0.2.6:80", "-as"]))
    assert again == copy and set(OUTSIDE_FETCH_TEMPLATES) <= set(again.read_text().splitlines())


@pytest.mark.parametrize("damage", ["delete", "truncate", "edit", "dir", "symlink"])
def test_a_missing_or_changed_run_copy_of_the_list_is_a_refusal_not_a_nuclei_that_excludes_nothing(ctx, tmp_path, damage):
    g = nuclei_guard(ctx, tmp_path)
    copy = _et_file(g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"]))
    if damage == "delete":
        copy.unlink()
    elif damage == "truncate":
        copy.write_text("")
    elif damage == "edit":
        copy.write_text(copy.read_text().replace(OUTSIDE_FETCH_TEMPLATES[0], "x/y.yaml"))
    elif damage == "symlink":
        twin = copy.with_name("twin.list")                       # the same bytes, behind a link
        twin.write_bytes(copy.read_bytes())
        copy.unlink()
        copy.symlink_to(twin)
    else:
        copy.unlink()
        copy.mkdir()
    with pytest.raises(Refused, match="nuclei not run"):
        g.vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def test_the_pinned_templates_config_is_never_seen_torn_with_sixteen_threads(ctx, tmp_path, monkeypatch):
    """NEW-1 (the reviewer's envrace.py as a test): 16 threads call env() on a fresh run while a reader spins on the file:
    it is whole every time it exists, and the operator's other keys survive."""
    operator = tmp_path / "operator-config"
    (operator / "nuclei").mkdir(parents=True)
    keep = {"nuclei-templates-directory": "/old", "nuclei-templates-version": "v9", "pad": "x" * 4000}
    (operator / "nuclei" / ".templates-config.json").write_text(json.dumps(keep))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(operator))
    ctx.templates_dir.mkdir(exist_ok=True)
    for trial in range(25):
        run = tmp_path / f"run{trial}"
        run.mkdir()
        c = Ctx(run_dir=run, scope=ctx.scope, names=ctx.names, templates_dir=ctx.templates_dir)
        g = nuclei_guard(c, tmp_path)
        cfg = run / ".tool-config" / "nuclei" / ".templates-config.json"
        bar, stop, torn = threading.Barrier(17), threading.Event(), []

        def caller():
            bar.wait()
            g.env("nuclei")

        def reader():
            bar.wait()
            while not stop.is_set():
                try:
                    json.loads(cfg.read_text())
                except ValueError:
                    torn.append(1)
                except OSError:
                    pass
        threads = [threading.Thread(target=caller) for _ in range(16)]
        r = threading.Thread(target=reader)
        r.start()
        [t.start() for t in threads]
        [t.join() for t in threads]
        stop.set()
        r.join()
        final = json.loads(cfg.read_text())
        assert not torn, f"trial {trial}: a reader saw an unparseable config"
        assert final["nuclei-templates-version"] == "v9" and final["pad"] == "x" * 4000
        assert final["nuclei-templates-directory"] == str(ctx.templates_dir.resolve())


def test_the_pinned_templates_config_is_written_once_per_guard_not_on_every_call(ctx, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "operator-config"))
    ctx.templates_dir.mkdir(exist_ok=True)
    g = nuclei_guard(ctx, tmp_path)
    g.env("nuclei")
    cfg = ctx.run_dir / ".tool-config" / "nuclei" / ".templates-config.json"
    first = cfg.stat().st_ino
    for _ in range(3):
        g.env("nuclei")
    assert cfg.stat().st_ino == first                                         # not replaced again


def test_prewarm_pins_the_nuclei_config_before_any_nuclei_process_exists(ctx, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "operator-config"))
    ctx.templates_dir.mkdir(exist_ok=True)
    nuclei_guard(ctx, tmp_path).prewarm_outside_fetch()
    assert (ctx.run_dir / ".tool-config" / "nuclei" / ".templates-config.json").is_file()


def test_a_prewarm_refusal_is_audited_like_every_other_refusal(ctx, tmp_path, monkeypatch):
    """NEW-3."""
    from scanengine import outside_fetch

    def boom(templates_dir, cache_dir=None):
        raise outside_fetch.OutsideFetchError("no list today")
    monkeypatch.setattr(outside_fetch, "exclusion_file", boom)
    with pytest.raises(Refused, match="nuclei not run"):
        nuclei_guard(ctx, tmp_path).prewarm_outside_fetch()
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and rec["tool"] == "nuclei" and "no list today" in rec["reason"]


# NEXT 118 (NEXT118-FIX-26N M2/M3): redirects are the guard's, one setting per call, never both flags
def test_a_nuclei_call_without_a_host_header_follows_redirects_on_the_target_host_only_and_at_most_three(ctx, tmp_path):
    argv = nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert argv.count("-fhr") == 1 and "-dr" not in argv and "-fr" not in argv
    assert argv[argv.index("-mr") + 1] == "3" and argv.count("-mr") == 1


def test_a_nuclei_call_that_carries_a_host_header_follows_no_redirect_at_all(tmp_path):
    """-fhr compares a redirect with the request's own Host (loopback test, 26 Nov): with -H the call gets -dr instead."""
    from scanengine.scope import NameMap
    c = Ctx(run_dir=tmp_path / "run", scope=make_scope(allow=["192.0.2.0/24"]),
            names=NameMap((("app.example.com", ("192.0.2.5",)),)), templates_dir=tmp_path / "tpl")
    c.run_dir.mkdir(exist_ok=True)
    argv = nuclei_guard(c, tmp_path).vet("nuclei", ["-u", "https://192.0.2.5:443", "-H", "Host: app.example.com",
                                                    "-sni", "app.example.com", "-as"])
    assert "-dr" in argv and "-fhr" not in argv and "-mr" not in argv and argv.count("-dr") == 1


@pytest.mark.parametrize("flag", ["-fr", "-follow-redirects", "-dr", "-mr", "-fhr", "-disable-redirects"])
def test_a_caller_cannot_pass_any_redirect_flag(ctx, tmp_path, flag):
    args = ["-u", "http://192.0.2.5:80", "-as", flag] + (["3"] if flag == "-mr" else [])
    with pytest.raises(Refused):
        nuclei_guard(ctx, tmp_path).vet("nuclei", args)


# NEXT 130 (the NEXT 123 review)
def test_the_guard_reports_the_lists_size_and_unreadable_count_for_the_stage_counts(ctx, tmp_path):
    g = nuclei_guard(ctx, tmp_path)
    g.prewarm_outside_fetch()
    counts = g.outside_fetch_counts()
    assert counts["outside_fetch_entries"] >= len(OUTSIDE_FETCH_TEMPLATES)
    assert counts["outside_fetch_unreadable"] == 0 and counts["outside_fetch_walked"] >= 0


def test_the_copy_is_validated_not_trusted_a_list_that_is_not_whole_is_refused(ctx, tmp_path, monkeypatch):
    """Review nit 2: the bytes the guard copies are checked, not just the file the builder checked."""
    from scanengine import outside_fetch

    def not_whole(templates_dir, cache_dir=None):
        f = tmp_path / "not-whole.list"
        f.write_text("".join(f"{rel}\n" for rel in OUTSIDE_FETCH_TEMPLATES))     # no header, no trailer
        return f
    monkeypatch.setattr(outside_fetch, "exclusion_file", not_whole)
    with pytest.raises(Refused, match="nuclei not run"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])


def test_a_prewarm_that_cannot_pin_the_config_is_an_audited_refusal(ctx, tmp_path, monkeypatch):
    """Review nit 4: an OSError while pinning is a Refused with an audit line, not a bare OSError out of the stage."""
    g = nuclei_guard(ctx, tmp_path)

    def boom(tool):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(g, "_pinned_config_home", boom)
    with pytest.raises(Refused, match="nuclei not run"):
        g.prewarm_outside_fetch()
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and "No space left" in rec["reason"]


# NEXT 352: the guard's -t belt. nuclei 3.11.1's -et already beats an explicit -t (notes, Step 0); the belt refuses a -t
# that names a listed FILE anyway, so a nuclei that changes that precedence still never runs one. A directory stays allowed.
DENIED = "http/cves/2020/CVE-2020-6287.yaml"          # on the pinned denylist (config/nuclei-template-deny.yml)


@pytest.mark.parametrize("value", [DENIED, f"./{DENIED}", "http/cves/2020/../2020/CVE-2020-6287.yaml",
                                   "http/cves//2020/CVE-2020-6287.yaml", OUTSIDE_FETCH_TEMPLATES[0]])
def test_a_t_that_names_a_listed_file_is_refused_and_audited(ctx, tmp_path, value):
    with pytest.raises(Refused, match="exclusion list"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", value])
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "REFUSED" and "exclusion list" in rec["reason"]


def test_an_absolute_t_or_a_symlink_to_a_listed_file_is_refused(ctx, tmp_path):
    target = ctx.templates_dir / DENIED
    target.parent.mkdir(parents=True)
    target.write_text("id: x\n")
    (ctx.templates_dir / "http" / "innocent.yaml").symlink_to(target)
    for value in (str(target), "http/innocent.yaml"):
        with pytest.raises(Refused, match="exclusion list"):
            nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", value])


@pytest.mark.parametrize("value", ["http/cves/2020/CVE-2020-62*.yaml", "http/cves/2020/*", "http/cves/*/CVE-2020-6287.yaml"])
def test_a_t_glob_that_could_reach_a_listed_file_is_refused_and_audited(ctx, tmp_path, value):
    """Safety final MIN-2: nuclei expands `*` in -t (findGlobPathMatches); the guard never hands it a pattern."""
    target = ctx.templates_dir / DENIED
    target.parent.mkdir(parents=True)
    target.write_text("id: x\n")
    with pytest.raises(Refused, match="glob"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", value])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def test_a_malformed_denylist_means_no_nuclei_call_at_all(ctx, tmp_path, monkeypatch):
    """Safety final MIN-6, through the guard: a deny file that reads but is malformed refuses the call (fail closed)."""
    from scanengine import outside_fetch
    bad = tmp_path / "deny.yml"
    bad.write_text("templates:\n  - path: a.txt\n    reason: r\n")
    monkeypatch.setattr(outside_fetch.template_safety, "DENY_FILE", bad)
    monkeypatch.setattr(outside_fetch, "exclusion_file",
                        lambda d, cache_dir=None: outside_fetch.real_exclusion_file(d, tmp_path / "cache"))
    (ctx.templates_dir / "http").mkdir(parents=True, exist_ok=True)
    (ctx.templates_dir / "http" / "g.yaml").write_text("id: g\ninfo: {name: g, severity: info}\nhttp:\n  - method: GET\n"
                                                      "    path: ['{{BaseURL}}']\n")
    with pytest.raises(Refused, match="nuclei not run.*safety lists"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("value", ["http/cves/", "http/cves/2020", "http/technologies/tech-detect.yaml"])
def test_a_t_directory_or_an_unlisted_file_is_allowed(ctx, tmp_path, value):
    argv = nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", value])
    assert argv[argv.index("-t") + 1] == value and "-et" in argv


def test_one_listed_t_among_many_refuses_the_whole_call(ctx, tmp_path):
    with pytest.raises(Refused, match="exclusion list"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", "http/technologies/a.yaml",
                                                   "-t", DENIED, "-t", "http/technologies/b.yaml"])


def test_the_guard_names_the_excluded_templates_once_the_list_is_made(ctx, tmp_path):
    g = nuclei_guard(ctx, tmp_path)
    assert g.excluded_templates() == frozenset()                                  # no list yet
    g.prewarm_outside_fetch()
    assert DENIED in g.excluded_templates() and set(OUTSIDE_FETCH_TEMPLATES) <= g.excluded_templates()


def test_the_stage_counts_carry_the_filter_and_every_safety_rule(ctx, tmp_path):
    """Pen ruling (c): which filter made the list, and how many templates each rule removed, are in run.json."""
    from scanengine import outside_fetch, template_safety
    g = nuclei_guard(ctx, tmp_path)
    g.prewarm_outside_fetch()
    counts = g.outside_fetch_counts()
    assert counts["template_filter"] == outside_fetch.filter_id()
    assert set(counts["template_safety"]) == {*template_safety.REASONS, "denied", "lifted", "flagged"}
    assert counts["template_safety"]["denied"] >= 3 and counts["template_safety_entries"] >= 3


def test_the_per_rule_map_stays_in_run_json_and_the_reports_print_one_number():
    """`template_safety=10` would be the number of rules, not of templates: the map is run.json evidence only (as
    cache_checked), and `template_safety_entries` is the one number the console and the reports print."""
    from scanengine.report import count_word
    from scanengine.run import COUNTS_NOT_SHOWN
    assert "template_safety" in COUNTS_NOT_SHOWN and "template_safety_entries" not in COUNTS_NOT_SHOWN
    assert count_word("template_safety_entries", 2746) == 2746


def test_a_list_over_the_ceiling_means_no_nuclei_call_at_all(ctx, tmp_path, monkeypatch):
    """Pen ruling (a), through the guard: the real build over a tree where half and more is unsafe refuses the call."""
    from scanengine import outside_fetch
    monkeypatch.setattr(outside_fetch, "MIN_TREE_FOR_CEILING", 4)
    monkeypatch.setattr(outside_fetch, "exclusion_file",
                        lambda d, cache_dir=None: outside_fetch.real_exclusion_file(d, tmp_path / "cache"))
    post = "id: p\ninfo: {name: p, severity: info}\nhttp:\n  - method: POST\n    path: ['{{BaseURL}}']\n"
    (ctx.templates_dir / "http").mkdir(parents=True)
    for i in range(5):
        (ctx.templates_dir / "http" / f"p{i}.yaml").write_text(post)
    (ctx.templates_dir / "http" / "g.yaml").write_text(post.replace("POST", "GET"))
    with pytest.raises(Refused, match="nuclei not run.*would be excluded"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-as"])
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


# NEXT 361 r1 (critical r0 690d60cb NIT-3/4/5): the window path, the bytes of a clean line, the file mode, no file,
# a -t value spelled -jle, and a scrub failure that must not hide the call's own error
def test_next361_a_nuclei_call_cut_at_the_window_is_scrubbed_too(ctx, tmp_path, monkeypatch):
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)], sleep=60)
    monkeypatch.setattr(g, "window_left", lambda: 6.0)
    with pytest.raises(WindowEnded):
        g.call("nuclei", NUCLEI_JLE, "n.log")
    assert json.loads((ctx.run_dir / "nuclei.jsonl").read_text()) == RAW_HIT_KEPT


def test_next361_a_clean_line_beside_a_raw_one_keeps_its_bytes_and_the_file_its_mode(ctx, tmp_path):
    clean = '{"template-id":"c","info":{"name":"n"},"matched-at":"http://192.0.2.5:80/"}'     # nuclei's compact form
    path = ctx.run_dir / "nuclei.jsonl"
    path.write_text("")
    path.chmod(0o640)
    g = fake_nuclei(ctx, tmp_path, [clean, json.dumps(RAW_HIT)])
    g.call("nuclei", NUCLEI_JLE, "n.log")
    assert path.read_text().splitlines()[0] == clean and "SECRET" not in path.read_text()
    assert path.stat().st_mode & 0o777 == 0o640


def test_next361_no_output_file_is_no_scrub(tmp_path):
    _guard.scrub_nuclei_jsonl(tmp_path / "absent.jsonl")
    assert not (tmp_path / "absent.jsonl").exists()


def test_next361_no_flag_value_can_be_spelled_jle(ctx, tmp_path):
    """critical r0 NIT-4: guard._jle_path reads the value after the first `-jle`; a `-t -jle` would make that a template
    path. The grammar refuses any value that starts with '-', so the first `-jle` is always the flag."""
    with pytest.raises(Refused, match="must not start with '-'"):
        nuclei_guard(ctx, tmp_path).vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", "-jle", "-jle", "nuclei.jsonl"])


def test_next361_a_failed_scrub_is_audited_and_never_hides_the_calls_own_error(ctx, tmp_path, monkeypatch):
    def broken(path):
        raise OSError("disk full")
    monkeypatch.setattr(_guard, "scrub_raw_output", broken)
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)], sleep=30)
    with pytest.raises(_subprocess.TimeoutExpired):                # the timeout, not the OSError
        g.call("nuclei", NUCLEI_JLE, "n.log", timeout=1.5)
    assert audit_lines(tmp_path)[-1]["result"] == "SCRUB-FAILED" and "disk full" in audit_lines(tmp_path)[-1]["reason"]
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    with pytest.raises(OSError, match="disk full"):                # alone, the failure is the call's error
        g.call("nuclei", NUCLEI_JLE, "n.log")


# NEXT 361 r1 (pen SHOULD-2 + Swayam RUNS-KEEP-1N): the sweep scrubs only the files this run's own nuclei calls listed
def listed_raw(ctx, rel: str) -> Path:
    """A file a call of this run wrote and whose own scrub did not clean it, listed as the guard lists it."""
    path = ctx.run_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(RAW_HIT) + "\n")
    with open(ctx.run_dir / _guard.NUCLEI_OUTPUTS, "a") as f:
        f.write(rel + "\n")
    return path


def test_next361_a_call_start_never_sweeps_the_listed_files(ctx, tmp_path, monkeypatch):
    """Final MIN-1 (scan time): a nuclei call scrubs its own file and the files whose own scrub failed, never every
    listed file (O(calls^2): the 1,000-device harness's web stage went 58 -> 119 s). Counted work, not time."""
    left = [listed_raw(ctx, f"nuclei/dev{i}-a.jsonl") for i in range(40)]
    seen = []
    real = _guard.scrub_raw_output
    monkeypatch.setattr(_guard, "scrub_raw_output", lambda path: (seen.append(path), real(path)))
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    g.call("nuclei", NUCLEI_JLE, "n.log")
    assert [p.name for p in seen] == ["nuclei.jsonl"]
    assert all(json.loads(p.read_text()) == RAW_HIT for p in left)      # the run-end sweep's work, not a call's
    assert (ctx.run_dir / _guard.NUCLEI_OUTPUTS).read_text().splitlines()[-1] == "nuclei.jsonl"
    g.sweep_nuclei_raw(running_too=True)
    assert all(json.loads(p.read_text()) == RAW_HIT_KEPT for p in left)


def test_next361_a_file_whose_own_scrub_failed_is_retried_at_the_next_call(ctx, tmp_path, monkeypatch):
    real, fail = _guard.scrub_raw_output, {"on": True}

    def flaky(path):
        if fail["on"]:
            raise OSError("disk full")
        real(path)
    monkeypatch.setattr(_guard, "scrub_raw_output", flaky)
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    with pytest.raises(OSError, match="disk full"):
        g.call("nuclei", NUCLEI_JLE, "n.log")
    first = ctx.run_dir / "nuclei.jsonl"
    assert json.loads(first.read_text()) == RAW_HIT and set(g._scrub_failed) == {first}
    fail["on"] = False
    assert g.call("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-jle", "other.jsonl"], "n2.log") == 0
    assert json.loads(first.read_text()) == RAW_HIT_KEPT and not g._scrub_failed


def test_next361_a_call_inside_an_outer_except_still_fails_on_its_own_scrub(ctx, tmp_path, monkeypatch):
    """Final MIN-2: the call's own error is recorded explicitly; an outer handler's exception is not the call's."""
    def broken(path):
        raise OSError("disk full")
    monkeypatch.setattr(_guard, "scrub_raw_output", broken)
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    try:
        raise KeyError("the caller's own handled error")
    except KeyError:
        with pytest.raises(OSError, match="disk full"):
            g.call("nuclei", NUCLEI_JLE, "n.log")


@pytest.mark.parametrize("exc", [ValueError("embedded null byte"), RecursionError("deep")])
def test_next361_any_scrub_failure_is_audited(ctx, tmp_path, monkeypatch, exc):
    """Final nit 2: not only an OSError; alone the failure is still the call's error."""
    def broken(path):
        raise exc
    monkeypatch.setattr(_guard, "scrub_raw_output", broken)
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    with pytest.raises(type(exc)):
        g.call("nuclei", NUCLEI_JLE, "n.log")
    assert audit_lines(tmp_path)[-1]["result"] == "SCRUB-FAILED"


def test_next361_a_listed_line_with_a_nul_is_audited_and_the_sweep_goes_on(ctx, tmp_path):
    with open(ctx.run_dir / _guard.NUCLEI_OUTPUTS, "w") as f:
        f.write("bad\x00name.jsonl\n")
    ok = listed_raw(ctx, "nuclei/dev1-a.jsonl")
    nuclei_guard(ctx, tmp_path).sweep_nuclei_raw(running_too=True)
    assert json.loads(ok.read_text()) == RAW_HIT_KEPT
    assert any(r["result"] == "SCRUB-FAILED" for r in audit_lines(tmp_path))


def test_next361_a_failed_write_leaves_the_original_whole(tmp_path, monkeypatch):
    """Final nit 7 (mutant G11, a non-atomic write): the rename fails, the original keeps every byte, no temp is left."""
    path = tmp_path / "n.jsonl"
    path.write_text(json.dumps(RAW_HIT) + "\n")
    before = path.read_bytes()

    def refused(a, b):
        raise OSError("rename refused")
    monkeypatch.setattr(_guard.os, "replace", refused)
    with pytest.raises(OSError, match="rename refused"):
        _guard.scrub_nuclei_jsonl(path)
    assert path.read_bytes() == before and [p.name for p in tmp_path.iterdir()] == ["n.jsonl"]


def test_next361_the_sweep_does_not_follow_a_directory_symlink_to_a_sibling_run(ctx, tmp_path):
    """Final MIN-4 (RUNS-KEEP-1N; mutant G8, normpath for resolve): a directory symlink inside this run's folder that
    points at another run folder: the listed file behind it is that run's and stays exactly as it is."""
    sibling = tmp_path / "20261130_100000"
    sibling.mkdir()
    old = sibling / "nuclei.jsonl"
    old.write_text(json.dumps(RAW_HIT) + "\n")
    before = old.read_bytes(), old.stat().st_mtime_ns, old.stat().st_ino
    (ctx.run_dir / "link").symlink_to(sibling, target_is_directory=True)
    with open(ctx.run_dir / _guard.NUCLEI_OUTPUTS, "w") as f:
        f.write("link/nuclei.jsonl\n")
    nuclei_guard(ctx, tmp_path).sweep_nuclei_raw(running_too=True)
    assert (old.read_bytes(), old.stat().st_mtime_ns, old.stat().st_ino) == before
    assert sorted(p.name for p in sibling.iterdir()) == ["nuclei.jsonl"]




def test_next361_the_sweep_skips_a_file_a_running_call_still_writes(ctx, tmp_path):
    live = listed_raw(ctx, "nuclei-pass-a.jsonl")
    g = nuclei_guard(ctx, tmp_path)
    g._jle_running.add(live.resolve())
    g.sweep_nuclei_raw()
    assert json.loads(live.read_text()) == RAW_HIT                  # untouched while its call runs
    g.sweep_nuclei_raw(running_too=True)                             # the run's end
    assert json.loads(live.read_text()) == RAW_HIT_KEPT


def test_next361_the_sweep_never_touches_another_run_folder(ctx, tmp_path):
    """RUNS-KEEP-1N: run folders from before 361 stay exactly as they are; a listed path that leaves this run's folder
    (relative or absolute) is skipped."""
    sibling = tmp_path / "20261130_100000"
    sibling.mkdir()
    old = sibling / "nuclei.jsonl"
    old.write_text(json.dumps(RAW_HIT) + "\n")
    before = old.read_bytes(), old.stat().st_mtime_ns
    with open(ctx.run_dir / _guard.NUCLEI_OUTPUTS, "w") as f:
        f.write(f"../{sibling.name}/nuclei.jsonl\n{old}\n")
    nuclei_guard(ctx, tmp_path).sweep_nuclei_raw(running_too=True)
    assert (old.read_bytes(), old.stat().st_mtime_ns) == before


def test_next361_a_failed_sweep_is_audited_and_goes_on(ctx, tmp_path, monkeypatch):
    bad, good = listed_raw(ctx, "nuclei/dev1-a.jsonl"), listed_raw(ctx, "nuclei/dev2-a.jsonl")
    real = _guard.scrub_raw_output

    def broken_for_the_old_file(path):
        if path.name == "dev1-a.jsonl":
            raise OSError("read-only")
        real(path)
    monkeypatch.setattr(_guard, "scrub_raw_output", broken_for_the_old_file)
    nuclei_guard(ctx, tmp_path).sweep_nuclei_raw(running_too=True)     # never raises
    assert json.loads(good.read_text()) == RAW_HIT_KEPT and json.loads(bad.read_text()) == RAW_HIT
    assert any(r["result"] == "SCRUB-FAILED" and "read-only" in r["reason"] for r in audit_lines(tmp_path))


# NEXT 392 (361 r2 critical MINOR-1/2, N-a): the retry's two promises and a Stop's own word
def test_next392_the_retry_skips_a_file_a_running_call_still_writes(ctx, tmp_path):
    """MINOR-1 (mutant MX1: the retry ignores _jle_running): a failed file a call writes again is not renamed under it."""
    g = nuclei_guard(ctx, tmp_path)
    live = ctx.run_dir / "nuclei.jsonl"
    live.write_text(json.dumps(RAW_HIT) + "\n" + json.dumps(RAW_HIT) + "\n")
    before = live.stat().st_ino, live.read_bytes()
    g._scrub_failed[live] = "nuclei"
    g._jle_running.add(live)
    g.retry_failed_scrubs()
    assert (live.stat().st_ino, live.read_bytes()) == before and set(g._scrub_failed) == {live}
    g._jle_running.discard(live)                       # its call ended: the next retry scrubs it
    g.retry_failed_scrubs()
    assert [json.loads(x) for x in live.read_text().splitlines()] == [RAW_HIT_KEPT, RAW_HIT_KEPT] and not g._scrub_failed


def test_next392_a_retry_failure_is_audited_and_never_raised(ctx, tmp_path, monkeypatch):
    """MINOR-2 (mutant MX2: the retry passes in_flight=None): the first call's file keeps failing; the next call still
    runs, returns 0 and has its own file scrubbed; the retry's failure is one more SCRUB-FAILED line."""
    real = _guard.scrub_raw_output

    def first_file_fails(path):
        if path.name == "nuclei.jsonl":
            raise OSError("disk full")
        real(path)
    monkeypatch.setattr(_guard, "scrub_raw_output", first_file_fails)
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)])
    with pytest.raises(OSError, match="disk full"):
        g.call("nuclei", NUCLEI_JLE, "n.log")
    failed = sum(r["result"] == "SCRUB-FAILED" for r in audit_lines(tmp_path))
    assert g.call("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-jle", "other.jsonl"], "n2.log") == 0
    assert json.loads((ctx.run_dir / "other.jsonl").read_text()) == RAW_HIT_KEPT
    assert sum(r["result"] == "SCRUB-FAILED" for r in audit_lines(tmp_path)) == failed + 1
    assert set(g._scrub_failed) == {ctx.run_dir / "nuclei.jsonl"}


def test_next392_a_stop_with_a_failed_scrub_ends_the_call_stopped(ctx, tmp_path, monkeypatch):
    """N-a: a Stop from another thread ends wait() normally; a scrub failure then is audited and the call says Stopped
    (the stage reads 'stopped', not 'failed: OSError').

    NEXT 490: the stop is gated on the tool's own start, and the fake is held until this test lets it go, never on a
    poll window against the fake's sleep. A starved stopper fails by name or waits; that holds only under the fake's
    120 s give-up — past it the wait ends unnamed (OSError), which the absent-marker assert below now catches."""
    def broken(path):
        raise OSError("disk full")
    monkeypatch.setattr(_guard, "scrub_raw_output", broken)
    hold = tmp_path / "hold-the-fake"
    g = fake_nuclei(ctx, tmp_path, [json.dumps(RAW_HIT)], hold=hold)

    started = threading.Event()
    real_popen = _subprocess.Popen

    def popen(*args, **kwargs):             # the guard's own Popen (NEXT 551 precedent): the tool starts here
        proc = real_popen(*args, **kwargs)
        started.set()
        return proc

    monkeypatch.setattr(_guard.subprocess, "Popen", popen)

    def stop_when_running():
        result.append("stopped" if started.wait(WAIT_S) else "the tool was never started")
        g.stop()                            # always: a failed wait must still end the call, never hang the suite
    result = []
    t = threading.Thread(target=stop_when_running)
    t.start()
    try:
        with pytest.raises(_guard.Stopped):
            g.call("nuclei", NUCLEI_JLE, "n.log")
    finally:
        hold.touch()                        # after g.call has returned, when the guard has reaped or killed the fake: this
                                            # can only free an orphan a broken guard left (NEXT 490n N2)
        t.join(WAIT_S)
    assert not t.is_alive(), "the stop did not finish"
    assert not Path(str(hold) + ".gave-up").exists(), "the fake gave up: the Stop never ended it (NEXT 490n N1)"
    assert result == ["stopped"], result
    assert audit_lines(tmp_path)[-1]["result"] == "SCRUB-FAILED"
    assert set(g._scrub_failed) == {ctx.run_dir / "nuclei.jsonl"}       # 392 review NIT-1: in flight, it is still retried


def test_next392_the_real_guards_scrub_lock_is_the_one_its_scrubs_take(ctx, tmp_path, monkeypatch):
    """392 review MINOR-1 (mutants MG1/MG2: the property renamed, or a fresh lock): the web rename holds the very lock the
    guard's own scrub takes."""
    from scanengine.stages import web
    g = nuclei_guard(ctx, tmp_path)
    assert g.scrub_lock is g._scrub_lock and g.scrub_lock is g.scrub_lock
    held = []
    monkeypatch.setattr(web, "_rename_lines", lambda path, probes: held.append(g._scrub_lock.locked()))
    web._rename_held(g, ctx.run_dir / "nuclei.jsonl", [])
    assert held == [True]


# --- NEXT 624a: self-fixing scans, part a: the guard's slow-down doors and its start/current split ---------------
# Spec docs/superpowers/specs/2026-12-06-self-fixing-scans-design.md §5, tests 9.1 and 9.2a. The doors are built for
# the classifier (624c2) and nothing calls them in production yet: these tests are their only caller.
import inspect                                                                     # noqa: E402

from hypothesis import HealthCheck, given, settings                                # noqa: E402
from hypothesis import strategies as st                                            # noqa: E402

from scanengine.grammar import NMAP_SCRIPTS, TESTSSL_MASS_MAX_LINES                 # noqa: E402
from scanengine.intensity import (CEILINGS, KEYS, HTTPX_RPS_MAX, HTTPX_THREADS_MAX,   # noqa: E402
                                  PRESETS, httpx_limits, naabu_rate, nmap_lone_rate, nmap_max_rate,
                                  nuclei_rl, slots_of)

SIGNALS = ("no_answer", "lossy", "slow", "limited")
# FUZZ1 settings (tests/test_fuzz_safety.py), kept modest: each example builds a Guard and vets real calls. The
# tmp_path/ctx fixtures are safe to share across examples: every example builds its own Guard and reads no prior file.
FUZZ = settings(max_examples=30, deadline=None, database=None,
                suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much,
                                       HealthCheck.function_scoped_fixture])


class AlwaysEqual(str):
    """A str subclass whose __eq__ always says yes: the vocabulary checks must read its exact type, not its answer."""
    __hash__ = str.__hash__

    def __eq__(self, other):
        return True

    __ne__ = str.__ne__


def self_fix_lines(tmp_path):
    return [x for x in audit_lines(tmp_path) if x.get("result") == "SELF-FIX"]


def one_device_nuclei(ip="192.0.2.5"):
    return ["-u", f"http://{ip}:80", "-as"]


def two_device_nuclei():
    return ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.6:80", "-as"]


def one_host_sv(ip="192.0.2.5"):
    return ["-sT", "-Pn", "-n", "-sV", "--script", NMAP_SCRIPTS, "--stats-every", "30s",
            "-p", "443", ip, "-oX", "versions.xml"]


def flag_value(argv, flag):
    return int(argv[argv.index(flag) + 1])


def rate_guard_all(ctx, tmp_path, intensity=TODAY, name="audit.jsonl"):
    return Guard(ctx, tmp_path / name,
                 {"nuclei": "/bin/true", "httpx": "/bin/true", "nmap": "/bin/true", "naabu": "/bin/true"},
                 intensity=intensity)


def test_624a_the_cut_doors_take_no_number():
    """§5 door inputs: the classifier passes a family or an address and a signal name, never a value."""
    assert list(inspect.signature(Guard.slow_family).parameters) == ["self", "family", "signal"]
    assert list(inspect.signature(Guard.slow_host).parameters) == ["self", "ip", "signal"]


def test_624a_slow_family_halves_twice_never_above_start_and_is_audited_each_call(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path, SCALE)
    assert g.current_intensity() == SCALE                     # the start values, kept at build
    assert g.slow_family("web", "no_answer") == {"web_rps": [800, 400], "web_device_rps": [50, 25]}
    assert g.slow_family("web", "lossy") == {"web_rps": [400, 200], "web_device_rps": [25, 12]}
    held = g.current_intensity()
    assert (held.web_rps, held.web_device_rps) == (200, 12)
    assert g.slow_family("web", "slow") == {}                 # past the two cuts: nothing changes
    assert g.current_intensity() == held
    lines = self_fix_lines(tmp_path)
    assert len(lines) == 3 and all(x["action"] == "slowed" and x["family"] == "web" for x in lines)
    assert [x["signal"] for x in lines] == ["no_answer", "lossy", "slow"]
    assert lines[0]["from"] == {"web_rps": 800, "web_device_rps": 50}
    assert lines[0]["to"] == {"web_rps": 400, "web_device_rps": 25}
    assert lines[2]["from"] == {"web_rps": 200, "web_device_rps": 12}
    assert lines[2]["to"] == lines[2]["from"]                 # audited, and honest about no change


def test_624a_slow_family_port_floor_is_the_quarter_or_the_slots(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path, TODAY)
    assert g.slow_family("port", "no_answer") == {"port_rate": [300, 150], "port_device_rate": [300, 150]}
    assert g.slow_family("port", "limited") == {"port_rate": [150, 75], "port_device_rate": [150, 75]}
    assert g.slow_family("port", "slow") == {}
    assert (g.current_intensity().port_rate, g.current_intensity().port_device_rate) == (75, 75)


def test_624a_a_web_cut_moves_no_port_key_and_a_port_cut_no_web_key(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path, SCALE)
    g.slow_family("web", "no_answer")
    assert (g.current_intensity().port_rate, g.current_intensity().port_device_rate) == (1000, 20)
    g.slow_family("port", "no_answer")
    cur = g.current_intensity()
    assert (cur.port_rate, cur.port_device_rate) == (500, 10)
    assert (cur.web_rps, cur.web_device_rps) == (400, 25)
    for line in self_fix_lines(tmp_path):
        assert set(line["from"]) == {"web_rps", "web_device_rps"} if line["family"] == "web" else \
            set(line["from"]) == {"port_rate", "port_device_rate"}


@pytest.mark.parametrize("call", [
    lambda g: g.slow_family("tls", "no_answer"),        # not a family with a cut
    lambda g: g.slow_family("web", "exit"),             # not a network signal
    lambda g: g.slow_family("web", "quiet_refused"),
    lambda g: g.slow_family(["web"], "no_answer"),      # not even a word
    lambda g: g.slow_host("192.0.2.05", "no_answer"),   # not canonical
    lambda g: g.slow_host("192.0.2.5/32", "no_answer"),
    lambda g: g.slow_host("host.example", "no_answer"),
    lambda g: g.slow_host("198.51.100.5", "no_answer"),  # an address this scope does not allow
    lambda g: g.slow_host("192.0.2.5", "clean"),          # not a network signal
    lambda g: g.slow_host("192.0.2.5", "no_answer"),      # allowed, but no call of this run named it
])
def test_624a_the_doors_refuse_bad_inputs_and_audit_each_refusal(ctx, tmp_path, call):
    g = rate_guard_all(ctx, tmp_path)
    with pytest.raises(Refused):
        call(g)
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def test_624a_a_host_cut_slows_only_the_calls_naming_that_one_address(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path)
    assert g.vet("nuclei", one_device_nuclei())[-4:] == ["-rl", "50", "-c", "10"]
    assert g.vet("nuclei", two_device_nuclei())[-4:] == ["-rl", "50", "-c", "10"]
    assert g.slow_host("192.0.2.5", "no_answer") == {"cuts": [0, 1]}
    assert g.vet("nuclei", one_device_nuclei())[-4:] == ["-rl", "25", "-c", "5"]
    assert g.vet("nuclei", two_device_nuclei())[-4:] == ["-rl", "50", "-c", "10"]   # never slowed for one device
    h1 = g.vet("httpx", ["-u", "http://192.0.2.5:80", "-json"])
    h2 = g.vet("httpx", ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.6:80", "-json"])
    assert h1[-4:] == ["-rl", "25", "-t", "5"] and h2[-4:] == ["-rl", "50", "-t", "10"]
    n1 = g.vet("nmap", one_host_sv())
    assert n1[-4:] == ["--max-rate", "150", "--max-hostgroup", "64"]
    assert g.vet("naabu", ["-host", "192.0.2.5"])[-2:] == ["-rate", "300"]   # naabu is never host-cut (§4.5)
    assert g.slow_host("192.0.2.5", "no_answer") == {"cuts": [1, 2]}
    assert g.vet("nuclei", one_device_nuclei())[-4:] == ["-rl", "12", "-c", "2"]
    assert g.slow_host("192.0.2.5", "no_answer") == {}      # at most two halvings per address
    assert g.vet("nuclei", one_device_nuclei())[-4:] == ["-rl", "12", "-c", "2"]
    lines = self_fix_lines(tmp_path)
    assert [x["action"] for x in lines] == ["host_slowed"] * 3
    assert lines[0]["ip"] == "192.0.2.5" and lines[0]["from"] == {"cuts": 0} and lines[0]["to"] == {"cuts": 1}
    assert lines[2]["from"] == {"cuts": 2} and lines[2]["to"] == {"cuts": 2}


def test_624a_a_host_cut_does_not_slow_another_devices_calls(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path)
    g.vet("nuclei", one_device_nuclei("192.0.2.5"))
    g.vet("nuclei", one_device_nuclei("192.0.2.6"))
    g.slow_host("192.0.2.5", "no_answer")
    assert g.vet("nuclei", one_device_nuclei("192.0.2.6"))[-4:] == ["-rl", "50", "-c", "10"]


def test_624a_audit_self_fix_writes_a_fixed_line(ctx, tmp_path):
    g = Guard(ctx, tmp_path / "audit.jsonl", {})
    g.audit_self_fix({"action": "cleaned", "stage": "tls", "count": 1,
                      "from": {"targets": 2}, "to": {"targets": 1}})
    rec = audit_lines(tmp_path)[-1]
    assert rec["result"] == "SELF-FIX" and rec["tool"] == "selffix"
    assert rec["action"] == "cleaned" and rec["stage"] == "tls" and rec["count"] == 1
    assert rec["from"] == {"targets": 2} and rec["to"] == {"targets": 1}
    g.audit_self_fix({"action": "host_slowed", "signal": "slow", "ip": "192.0.2.5",
                      "from": {"cuts": 1}, "to": {"cuts": 2}})
    assert audit_lines(tmp_path)[-1]["ip"] == "192.0.2.5"


@pytest.mark.parametrize("record", [
    {"action": "cleaned", "item": "192.0.2.5:443"},           # an unknown key can carry a scanned socket
    {"result": "ALLOWED", "action": "cleaned"},               # and the line's own keys cannot be set either
    {"action": "cleane"},                                     # not a vocabulary word
    {"action": "cleaned", "stage": "tls; 192.0.2.5"},         # not a stage word
    {"action": "cleaned", "count": True},                     # a bool is no count
    {"action": "cleaned", "count": "3"},
    {"action": "host_slowed", "ip": "192.0.2.05"},            # not canonical
    {"action": "host_slowed", "ip": "host.example"},
    {"action": "host_slowed", "signal": "clean"},             # not a network signal
    {"action": "cleaned", "from": {"targets": "5000"}},       # a string value
    {"action": "cleaned", "from": {"hosts": 3}},              # an unknown change key
    {"action": "cleaned", "from": 3},                          # not a mapping
    "not a dict",
    {"action": AlwaysEqual("cleaned")},                        # a str subclass whose __eq__ always says yes (nit 5)
    {"action": "cleaned", "stage": AlwaysEqual("tls")},
    {"action": "cleaned", "signal": AlwaysEqual("slow")},
    {"action": "cleaned", "why": AlwaysEqual("quiet")},
    {"action": "host_slowed", "ip": "192.0.2.5", "signal": AlwaysEqual("slow")},
    {AlwaysEqual("action"): "cleaned"},                        # a subclass key lies to the key check too
    {"action": "cleaned", "from": {AlwaysEqual("targets"): 1}},
    {"action": "cleaned", "count": 10 ** 4000},                # past the cap: a 4000-digit line is refused
    {"action": "cleaned", "from": {"targets": 10 ** 4000}},
    {"action": "cleaned", "count": 10 ** 9 + 1},
])
def test_624a_audit_self_fix_refuses_anything_but_fixed_keys_and_values(ctx, tmp_path, record):
    g = Guard(ctx, tmp_path / "audit.jsonl", {})
    with pytest.raises(ValueError):
        g.audit_self_fix(record)
    assert not (tmp_path / "audit.jsonl").exists()            # nothing written


def test_624a_an_over_cap_targets_file_raises_input_refused_and_starts_nothing(ctx, tmp_path, monkeypatch):
    """§4.3: the two caps raise InputRefused; a Guard.call re-raises the same object after its REFUSED line, and no
    process starts (r1 P3: every Refused is raised before Popen)."""
    from scanengine.grammar import InputRefused
    (ctx.run_dir / "tls").mkdir()
    path = mass_targets_path(ctx)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, b"x\n" * (TESTSSL_MASS_MAX_LINES + 1))
    os.close(fd)
    started = []
    monkeypatch.setattr(_guard.subprocess, "Popen", lambda *a, **k: started.append(a))
    g = Guard(ctx, tmp_path / "audit.jsonl", {"testssl-mass": "/bin/true"})
    with pytest.raises(InputRefused, match="too many lines"):
        g.call("testssl-mass", ["--quiet", "--file", str(path), "--mode", "parallel"], "tls/mass.log")
    assert started == []
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


def injected_values(g, ip="192.0.2.5"):
    """The flags a real call leaves with, by shape: the one-address and multi-address calls the cuts reach. Element by
    element (a dict, never a tuple), so `<=` can never pass on tuple order alone (finding 2's httpx -t case)."""
    nuc = g.vet("nuclei", one_device_nuclei(ip))
    h1 = g.vet("httpx", ["-u", f"http://{ip}:80", "-json"])
    h2 = g.vet("httpx", ["-u", f"http://{ip}:80", "-u", "http://192.0.2.6:80", "-json"])
    nmap_argv = g.vet("nmap", one_host_sv(ip))
    return {"nuclei_rl": flag_value(nuc, "-rl"), "nuclei_c": flag_value(nuc, "-c"),
            "httpx_one_rl": flag_value(h1, "-rl"), "httpx_one_t": flag_value(h1, "-t"),
            "httpx_two_rl": flag_value(h2, "-rl"), "httpx_two_t": flag_value(h2, "-t"),
            "nmap_rate": flag_value(nmap_argv, "--max-rate"),
            "naabu_rate": int(g.vet("naabu", ["-host", ip])[-1])}


def _cut_step(g, ip, action):
    """One door call of the property's sequence; a refused call stays in the sequence (it must change nothing)."""
    try:
        if action == 0:
            g.slow_host(ip, "no_answer")
        elif action == 1:
            g.slow_host(ip, "lossy")
        elif action == 2:
            g.slow_family("web", "slow")
        elif action == 3:
            g.slow_family("port", "no_answer")
        elif action == 4:
            g.slow_host("198.51.100.5", "slow")       # refused: out of this scope
        else:
            g.slow_family("tls", "slow")              # refused: no such family
    except Refused:
        pass


def test_624a_a_sequence_of_cuts_and_refusals_only_lowers_every_injected_value(ctx, tmp_path):
    """Finding 2's mutants, by a fixed sequence: two host cuts then a family cut (a recovery on the cut), then a
    refused door (a recovery on the refusal), and an httpx -t that must not rise above its start after two cuts."""
    g = rate_guard_all(ctx, tmp_path, SCALE)
    ip = "192.0.2.5"
    g.vet("nuclei", one_device_nuclei(ip))
    base = injected_values(g, ip)
    prev = dict(base)
    steps = [lambda: g.slow_host(ip, "no_answer"), lambda: g.slow_host(ip, "lossy"),
             lambda: g.slow_family("web", "slow"), lambda: g.slow_host("198.51.100.5", "slow"),
             lambda: g.slow_family("tls", "slow"), lambda: g.slow_family("web", "limited"),
             lambda: g.slow_family("port", "no_answer")]
    for step in steps:
        try:
            step()
        except Refused:
            pass
        now = injected_values(g, ip)
        for name in base:
            assert now[name] <= prev[name], (name, prev[name], now[name])
            assert now[name] <= base[name], (name, now[name], base[name])
        prev = now
    assert now["nuclei_rl"] < base["nuclei_rl"]


def test_624a_the_slot_floor_keeps_the_slots_times_per_call_within_the_lowered_rate(ctx, tmp_path):
    """Finding 2 (c), probe P8: start // 4 below the slot count, so the floor binds. web_rps 40 with 16 nuclei slots
    and port_rate 40 with 16 nmap slots, two cuts each: slots_of never changes and slots x per-call stays within the
    lowered scan-wide value. Mutant no_floors (every floor 1) fails here."""
    tight = Intensity(40, 10, 8, 40, 50, 16, 20, 16, preset="scale")     # web_rps 40 / 16 nuclei slots,
    g = rate_guard_all(ctx, tmp_path, tight)                             # port_rate 40 / 16 nmap slots
    start = g.current_intensity()
    assert slots_of(start, "nuclei") == 16 and slots_of(start, "nmap") == 16
    for _ in range(2):
        g.slow_family("web", "no_answer")
        cur = g.current_intensity()
        rl = flag_value(g.vet("nuclei", one_device_nuclei()), "-rl")
        assert slots_of(cur, "nuclei") == slots_of(start, "nuclei") == 16
        assert rl == nuclei_rl(cur)
        assert 16 * rl <= cur.web_rps, (cur.web_rps, rl)
    for _ in range(2):
        g.slow_family("port", "no_answer")
        cur = g.current_intensity()
        rate = flag_value(g.vet("nmap", one_host_sv()), "--max-rate")
        assert slots_of(cur, "nmap") == slots_of(start, "nmap") == 16
        assert rate == nmap_max_rate(cur, 1)
        assert 16 * rate <= cur.port_rate, (cur.port_rate, rate)


def test_624a_each_family_cut_reaches_every_injected_rate(ctx, tmp_path):
    """Minor 3 / review finding 3: after each family cut the injected nuclei -rl/-c, httpx -rl/-t and nmap
    --max-rate are current_intensity()'s values, for one-address and multi-address calls (mutant inject_from_start
    must fail)."""
    g = rate_guard_all(ctx, tmp_path, SCALE, name="scale-eq.jsonl")
    for family in ("web", "port", "web", "port"):        # each family's two cuts
        g.slow_family(family, "no_answer")
        cur = g.current_intensity()
        nuc = g.vet("nuclei", one_device_nuclei())
        assert (flag_value(nuc, "-rl"), flag_value(nuc, "-c")) == (nuclei_rl(cur), cur.web_concurrency)
        h1 = g.vet("httpx", ["-u", "http://192.0.2.5:80", "-json"])
        h2 = g.vet("httpx", ["-u", "http://192.0.2.5:80", "-u", "http://192.0.2.6:80", "-json"])
        assert (flag_value(h1, "-rl"), flag_value(h1, "-t")) == httpx_limits(cur)
        assert (flag_value(h2, "-rl"), flag_value(h2, "-t")) == httpx_limits(cur)
        assert flag_value(g.vet("nmap", one_host_sv()), "--max-rate") == nmap_max_rate(cur, 1)
        multi = ["-sT", "-Pn", "-n", "-p", "443", "192.0.2.5", "192.0.2.6", "-oX", "versions.xml"]
        assert flag_value(g.vet("nmap", multi), "--max-rate") == nmap_max_rate(cur, 2)
        assert int(g.vet("naabu", ["-host", "192.0.2.5"])[-1]) == naabu_rate(cur, 1)
        assert int(g.vet("naabu", ["-host", "192.0.2.5,192.0.2.6"])[-1]) == naabu_rate(cur, 2)
    # a two-address nuclei call is one slot under `today`: its -rl is the current one there too
    today = rate_guard_all(ctx, tmp_path, TODAY, name="today-eq.jsonl")
    today.slow_family("web", "no_answer")
    assert flag_value(today.vet("nuclei", two_device_nuclei()), "-rl") == nuclei_rl(today.current_intensity())


def test_624a_a_self_fix_line_is_bounded_and_a_capped_int_is_refused(ctx, tmp_path):
    """Nit 5: the ints are capped, so a line stays short; a value past the cap is refused before anything is written."""
    g = Guard(ctx, tmp_path / "audit.jsonl", {})
    g.audit_self_fix({"action": "cleaned", "count": 10 ** 9, "from": {"targets": 10 ** 9}})
    line = (tmp_path / "audit.jsonl").read_text().splitlines()[-1]
    assert len(line) < 256
    with pytest.raises(ValueError):
        g.audit_self_fix({"action": "cleaned", "count": 10 ** 9 + 1})
    with pytest.raises(ValueError):
        g.audit_self_fix({"action": "cleaned", "to": {"targets": 10 ** 9 + 1}})


def test_624a_a_floor_never_raises_a_start_value_under_one(ctx, tmp_path):
    """Nit 4: a start value under 1 (only hand-built code can make one; a site or an engagement refuses it) never
    rises to the floor's 1: the min(before, ...) belt holds whatever the input."""
    low = Intensity(0, 10, 8, 0, -4, 16, -4, 16, preset="scale")   # web_rps 0, port_rate 0, per-device keys -4
    g = rate_guard_all(ctx, tmp_path, low)
    keys = {"web": ("web_rps", "web_device_rps"), "port": ("port_rate", "port_device_rate")}
    for family in ("web", "port"):
        before = g.current_intensity()
        g.slow_family(family, "no_answer")
        after = g.current_intensity()
        for key in keys[family]:
            assert getattr(after, key) <= getattr(before, key), (family, key)


def test_624a_self_fix_stages_are_the_pipeline_stages_plus_hv():
    """Nit 6: SELF_FIX_STAGES is pipeline.STAGE_ORDER plus "hv"; a stage added there (623b) is caught here, not by a
    ValueError at the first audit_self_fix(stage=...). Exception: fragile (NEXT 343 T8) is a gated tier-reading stage
    that does not participate in the self-fix system."""
    from scanengine import guard as guard_mod
    from scanengine import pipeline
    stages_minus_fragile = tuple(s for s in pipeline.STAGE_ORDER if s != "fragile")
    assert guard_mod.SELF_FIX_STAGES == (*stages_minus_fragile, "hv")
    # Explicit pins that fragile never reaches the self-fix system
    assert "fragile" not in guard_mod.SELF_FIX_STAGES


def test_624a_tier_phase_overhead_includes_kill_grace():
    """NEXT 343 T8 r2: the phase bound includes the SIGTERM grace period (up to 5 s) before SIGKILL, so it covers the
    worst case even when the process is politely stopped. KILL_GRACE_S must be in the sum by name."""
    from scanengine import guard as guard_mod
    import scanengine.healthjudge as healthjudge
    import scanengine.lightwire as lightwire
    assert guard_mod.TIER_PHASE_OVERHEAD_S == (
        guard_mod.LIGHT_GAP_S + lightwire.WALL_S + guard_mod.TIER_CALL_S
        + healthjudge.FINAL_DELAY_S + healthjudge.FINAL_WALL_S + guard_mod.KILL_GRACE_S
    )


def test_624a_kill_group_default_grace_is_kill_grace_s():
    """NEXT 343 T8 r2 n-b: `_kill_group`'s default grace IS KILL_GRACE_S, so a later `grace: float = 5.0` (or 10.0)
    cannot silently drift from the phase bound that names it."""
    import inspect
    from scanengine import guard as guard_mod
    param = inspect.signature(guard_mod._kill_group).parameters["grace"]
    assert param.default is guard_mod.KILL_GRACE_S


def test_624a_fragile_stage_and_tier_modules_do_not_call_audit_self_fix():
    """The fragile stage and its tier-reading helpers never call audit_self_fix; a later self-fix call from
    fragile is caught here (by AST walk), not by a ValueError at run time. Matches bare calls and attribute
    calls: audit_self_fix(...), x.audit_self_fix(...), ph.guard.audit_self_fix(...)."""
    import ast
    from pathlib import Path
    repo = Path(__file__).parent.parent  # anchor on repo root
    fragile_modules = [
        repo / "scanengine/stages/fragile.py",
        repo / "scanengine/healthjudge.py",
        repo / "scanengine/lightwire.py",
        repo / "scanengine/tierfilter.py",
        repo / "scanengine/tierfind.py",
        repo / "scanengine/tierselect.py",
        repo / "scanengine/tiers.py",
        repo / "scanengine/tierwords.py",
    ]
    for p in fragile_modules:
        assert p.exists(), f"Missing fragile module: {p}"
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                # Match bare call: audit_self_fix(...)
                if isinstance(node.func, ast.Name) and node.func.id == "audit_self_fix":
                    raise AssertionError(f"{p.relative_to(repo)} calls audit_self_fix (fragile must not use self-fix)")
                # Match attribute call: x.audit_self_fix(...), ph.guard.audit_self_fix(...)
                if isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    if attr == "audit_self_fix":
                        raise AssertionError(f"{p.relative_to(repo)} calls .audit_self_fix (fragile must not use self-fix)")
                # Match getattr(obj, "audit_self_fix")(...): the literal name as getattr's second argument (n-c)
                if isinstance(node.func, ast.Call) and isinstance(node.func.func, ast.Name) \
                        and node.func.func.id == "getattr" and len(node.func.args) >= 2 \
                        and isinstance(node.func.args[1], ast.Constant) \
                        and node.func.args[1].value == "audit_self_fix":
                    raise AssertionError(f"{p.relative_to(repo)} calls getattr(..., \"audit_self_fix\") "
                                         f"(fragile must not use self-fix)")


@FUZZ
@given(data=st.data())
def test_624a_property_any_cut_order_never_raises_a_rate(ctx, tmp_path, data):
    """Test 9.1, FUZZ1 style (finding 2): random intensities, then a mixed sequence of host cuts, family cuts and
    refused door calls. Every injected value is compared element by element with the PREVIOUS step's (never by tuple
    order, so a rising -t is seen whatever -rl does); slots_of never changes; slots x per-call stays within the
    lowered scan-wide rate."""
    vals = {key: data.draw(st.integers(1, CEILINGS[key] * 2)) for key in KEYS}
    g = rate_guard_all(ctx, tmp_path, Intensity(preset=data.draw(st.sampled_from(PRESETS)), **vals))
    start = g.current_intensity()
    ips = ("192.0.2.5", "192.0.2.6", "192.0.2.7")
    for ip in ips:
        g.vet("nuclei", one_device_nuclei(ip))            # names them for the host door
    base = injected_values(g)
    prev = dict(base)
    for _ in range(data.draw(st.integers(1, 8))):
        _cut_step(g, ips[data.draw(st.integers(0, len(ips) - 1))], data.draw(st.integers(0, 5)))
        cur = g.current_intensity()
        now = injected_values(g)
        for name in base:
            assert now[name] <= prev[name], (name, prev[name], now[name])
            assert now[name] <= base[name], (name, now[name], base[name])
        for key in KEYS:
            assert getattr(cur, key) <= getattr(start, key), key
        for fam in ("nuclei", "nmap"):
            assert slots_of(cur, fam) == slots_of(start, fam), fam
        assert slots_of(start, "nuclei") * nuclei_rl(cur) <= cur.web_rps
        for hosts in (1, 2, 10):
            assert slots_of(start, "nmap") * nmap_max_rate(cur, hosts) <= cur.port_rate
            assert nmap_lone_rate(cur, hosts) <= nmap_lone_rate(start, hosts)
        assert httpx_limits(cur) <= (HTTPX_RPS_MAX, HTTPX_THREADS_MAX)
        assert naabu_rate(cur, 10) <= CEILINGS["port_rate"]
        assert nmap_max_rate(cur, 10) <= CEILINGS["port_device_rate"]
        assert g.mass_parallel() == start.tls_parallel
        prev = now


# --- NEXT 624b: self-fixing scans, part b: the quiet set (spec §4.5, test 9.2b) -------------------------------------
# The quiet door only grows a set and is audited; nothing calls it in production yet (that is the classifier, 624c2)
# and no gate reads it yet (624c1). These tests are its only caller.

def test_624b_the_quiet_door_takes_an_address_and_a_signal():
    """§5 door inputs: the classifier passes an address and a signal name, never a value."""
    assert list(inspect.signature(Guard.quiet).parameters) == ["self", "ip", "signal"]
    assert list(inspect.signature(Guard.quiet_set).parameters) == ["self"]


def test_624b_quiet_is_a_grow_only_audited_set(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path)
    assert g.quiet_set() == frozenset()                       # nothing marked yet
    g.vet("httpx", ["-u", "http://192.0.2.5:80", "-json"])   # the run names it
    g.vet("httpx", ["-u", "http://192.0.2.7:80", "-json"])   # and a second address (r1 must-fix 2)
    assert g.quiet("192.0.2.5", "no_answer") is True          # newly added
    first = g.quiet_set()
    assert first == frozenset({"192.0.2.5"})
    assert type(first) is frozenset                           # a snapshot, not the live set
    assert g.quiet("192.0.2.7", "slow") is True               # a second address: the set only grows
    second = g.quiet_set()
    assert second == frozenset({"192.0.2.5", "192.0.2.7"})
    assert first < second                                     # every snapshot is a superset of the last
    assert g.quiet("192.0.2.5", "slow") is False              # already quiet: still audited, still one address
    third = g.quiet_set()
    assert third == second and second <= third
    lines = self_fix_lines(tmp_path)
    assert [x["action"] for x in lines] == ["quiet", "quiet", "quiet"]
    assert {k: lines[0][k] for k in ("result", "tool", "action", "signal", "ip")} == {
        "result": "SELF-FIX", "tool": "selffix", "action": "quiet",
        "signal": "no_answer", "ip": "192.0.2.5"}
    assert lines[1]["signal"] == "slow" and lines[1]["ip"] == "192.0.2.7"
    with pytest.raises(AttributeError):
        third.add("192.0.2.6")                                # the snapshot cannot change the guard


def test_624b_quiet_survives_widen_scope(ctx, tmp_path):
    """§9.2b: the set is the guard's, outside the Ctx scope a widen replaces."""
    g = rate_guard_all(ctx, tmp_path)
    g.vet("httpx", ["-u", "http://192.0.2.5:80", "-json"])
    g.quiet("192.0.2.5", "no_answer")
    g.widen_scope(g.ctx.scope.with_auto_fragile({"192.0.2.7"}))   # the Z0.2 hand-off's superset
    assert g.quiet_set() == frozenset({"192.0.2.5"})


@pytest.mark.parametrize("ip, signal", [
    ("192.0.2.05", "no_answer"),          # not canonical
    ("192.0.2.5/32", "no_answer"),
    ("host.example", "no_answer"),
    ("198.51.100.5", "no_answer"),        # an address this scope does not allow
    ("192.0.2.5", "clean"),               # not a network signal
    ("192.0.2.5", "quiet_refused"),
    ("192.0.2.5", "lossy"),               # §4.5: neither alone ever quiets a device (r1 nit 10)
    ("192.0.2.5", "limited"),             # (the classifier owns the rule; the door refuses the word)
    (["192.0.2.5"], "no_answer"),         # not even an address
    (AlwaysEqual("192.0.2.5"), "no_answer"),   # a str subclass whose __eq__ always says yes
    ("192.0.2.5", AlwaysEqual("no_answer")),   # a str-subclass signal
])
def test_624b_quiet_refuses_bad_inputs_and_audits_each_refusal(ctx, tmp_path, ip, signal):
    g = rate_guard_all(ctx, tmp_path)
    # r1 nit 11: name the address first, so only the check under test can refuse
    g.vet("httpx", ["-u", "http://192.0.2.5:80", "-json"])
    with pytest.raises(Refused):
        g.quiet(ip, signal)
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"
    assert g.quiet_set() == frozenset()


def test_624b_quiet_refuses_an_address_no_call_of_this_run_named(ctx, tmp_path):
    g = rate_guard_all(ctx, tmp_path)
    with pytest.raises(Refused):
        g.quiet("192.0.2.5", "no_answer")                     # in scope, never named
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"
    assert g.quiet_set() == frozenset()
