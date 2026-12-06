"""NEXT 442: ssh-audit's DHEat rate test (3 sockets at once, up to 38 connections in 1.5 s) never runs: the guard forces
--skip-rate-test on every ssh-audit call, and no call is built without it. Synthetic data only (RFC 5737)."""
import itertools

import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, SSH_AUDIT_FORCED, Ctx, Refused

GRAMMAR = GRAMMARS["ssh-audit"]


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")


def test_the_forced_flag_is_the_rate_test_skip():
    assert SSH_AUDIT_FORCED == ("--skip-rate-test",) and GRAMMAR.forced_before == SSH_AUDIT_FORCED


@pytest.mark.parametrize("args", [
    ["192.0.2.5"], ["-j", "192.0.2.5"], ["-p", "2222", "192.0.2.5"], ["-j", "-p", "22", "192.0.2.5"],
    ["192.0.2.5", "-j"], ["-p", "22", "-j", "192.0.2.5"],
])
def test_every_call_the_grammar_builds_carries_the_skip_once_before_the_target(ctx, args):
    final, targets = GRAMMAR.vet(args, ctx)
    assert final.count("--skip-rate-test") == 1
    assert final.index("--skip-rate-test") < final.index(targets[0])


def test_every_allowed_shape_carries_it(ctx):
    """Every combination of the grammar's own flags, in every order: no allowed call lacks the skip."""
    parts = [["-j"], ["-p", "22"]]
    built = 0
    for n in range(len(parts) + 1):
        for chosen in itertools.permutations(parts, n):
            args = [tok for part in chosen for tok in part]
            for at in range(len(args) + 1):          # the target anywhere a token boundary allows
                if at and args[at - 1] == "-p":
                    continue
                call = args[:at] + ["192.0.2.5"] + args[at:]
                try:
                    final, _ = GRAMMAR.vet(call, ctx)
                except Refused:
                    continue
                built += 1
                assert "--skip-rate-test" in final, call
    assert built >= 8


@pytest.mark.parametrize("args", [
    ["--skip-rate-test", "192.0.2.5"],          # the caller can neither give it (a second copy) ...
    ["--socks5", "192.0.2.9:1080", "192.0.2.5"],
    ["-g", "2048", "192.0.2.5"],                # ... nor ask for the GEX modulus tests by size
    ["--threads", "32", "192.0.2.5"],
    ["-T", "targets.txt"],                      # nor a targets file
    ["--conn-rate-test", "3", "192.0.2.5"],     # nor the DHEat paths the skip does not stop (ssh_audit.py:1215-1219)
    ["--dheat", "3", "192.0.2.5"],
    ["-c", "192.0.2.5"],                        # nor client mode
    ["-P", "x", "192.0.2.5"],                   # nor a policy run
])
def test_a_caller_cannot_change_the_audit_shape(ctx, args):
    with pytest.raises(Refused):
        GRAMMAR.vet(args, ctx)


def test_the_grammar_allows_only_the_stage_s_own_flags():
    """Review r0 MINOR-1: the shape is pinned, so a later edit that opens any other flag (one that runs DHEat code
    --skip-rate-test does not stop, such as --conn-rate-test or --dheat) fails here first."""
    assert GRAMMAR.bare == frozenset({"-j"})
    assert set(GRAMMAR.valued) == {"-p"}


def test_the_ssh_stage_call_reaches_the_tool_with_the_skip(ctx, tmp_path):
    """The stage's argv shape (a hand copy of stages/ssh.py's; test_stages.py pins the stage's exact argv), vetted as
    the guard vets it."""
    final, _ = GRAMMAR.vet(["-j", "-p", "22", "192.0.2.5"], ctx)
    assert final == ["--skip-rate-test", "-j", "-p", "22", "192.0.2.5"]


def test_the_real_guard_starts_ssh_audit_with_the_skip(tmp_path):
    """Through Guard.call with the real grammars: the argv the tool receives holds --skip-rate-test before the target,
    and the audit line records the call as it was made. The 'tool' only prints its own argv."""
    import json
    import sys
    from scanengine.guard import Guard
    run = tmp_path / "run"
    run.mkdir()
    ctx = Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl")
    tool = tmp_path / "fake-ssh-audit"
    tool.write_text("#!" + sys.executable + "\nimport sys\nprint(' '.join(sys.argv[1:]))\n", encoding="utf-8")
    tool.chmod(0o755)
    (run / "ssh").mkdir()                             # the stage makes its folder, as stages/ssh.py does
    g = Guard(ctx, tmp_path / "audit.jsonl", {"ssh-audit": str(tool)})
    g.call("ssh-audit", ["-j", "-p", "22", "192.0.2.5"], "ssh/192.0.2.5_22.log")
    assert (run / "ssh" / "192.0.2.5_22.log").read_text().split() == ["--skip-rate-test", "-j", "-p", "22", "192.0.2.5"]
    record = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()][-1]
    assert record["result"] == "ALLOWED" and record["tool"] == "ssh-audit"
    assert "--skip-rate-test" in json.dumps(record)


# --- safety r0 MINOR-2 (pen 2 Dec): a build that does not know the forced flag is refused at the start, by name -------

OLD_HELP = "# ssh-audit v2.0.0, https://github.com/jtesta/ssh-audit\nusage: ssh-audit [-h] [-1] [-2] [-4] [-6] [-b] [-c]\n"
NEW_HELP = ("# ssh-audit v3.9.0, https://github.com/jtesta/ssh-audit\n"
            "  --skip-rate-test      skip the connection rate test during standard audits\n")


def _help(text):
    import subprocess

    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout=text, stderr="")
    return run


def test_the_needed_flag_is_the_forced_one():
    from scanengine import tools
    assert tools.NEEDED_FLAGS == {"ssh-audit": SSH_AUDIT_FORCED[0]}


def test_an_ssh_audit_without_the_flag_is_too_old_not_confirmed():
    from scanengine import tools
    assert tools.identity_check("ssh-audit", "/opt/ssh-audit", run=_help(OLD_HELP)) is tools.Identity.TOO_OLD
    assert tools.identity_check("ssh-audit", "/opt/ssh-audit", run=_help(NEW_HELP)) is tools.Identity.CONFIRMED


def test_a_too_old_ssh_audit_is_kept_out_of_the_guard_with_a_clear_reason(monkeypatch):
    from scanengine import tools
    monkeypatch.setattr(tools, "find", lambda name, search=None: f"/opt/{name}")
    row = tools._tool_info("ssh-audit", None, True, _help(OLD_HELP))
    assert row.rejected == ("ssh-audit is too old: its help lists no --skip-rate-test, which every call needs; "
                            "install a newer ssh-audit")
    assert "/opt" not in row.rejected                   # path-free: it reaches run.json and the report
    assert "ssh-audit" not in tools.paths({"ssh-audit": row})
    ok = tools._tool_info("ssh-audit", None, True, _help(NEW_HELP))
    assert ok.rejected is None and tools.paths({"ssh-audit": ok}) == {"ssh-audit": "/opt/ssh-audit"}


def test_the_flag_check_does_not_rescue_a_wrong_binary():
    from scanengine import tools
    text = "usage: something-else --skip-rate-test\n"
    assert tools.identity_check("ssh-audit", "/opt/ssh-audit", run=_help(text)) is tools.Identity.WRONG


# --- NEXT 444 (442 critical r1 NIT-A, NIT-C): the Boolean wrapper and the doctor's fix line --------------------------

def test_identify_refuses_a_too_old_build():
    """NIT-C: identify() is allow-only on CONFIRMED, so a genuine but old build is never reported as the tool."""
    from scanengine import tools
    assert tools.identify("ssh-audit", "/opt/ssh-audit", run=_help(OLD_HELP)) is False
    assert tools.identify("ssh-audit", "/opt/ssh-audit", run=_help(NEW_HELP)) is True


def test_a_too_old_tool_info_must_carry_a_rejection():
    """NIT-A: a too_old row without rejection words would be a usable row (paths() keeps it, and the
    doctor's `elif info.rejected` never sees it), so the flag must refuse that shape at construction."""
    from scanengine import tools
    with pytest.raises(ValueError):
        tools.ToolInfo("ssh-audit", "/opt/ssh-audit", False, None, None, too_old=True)


def test_the_doctor_fix_for_a_too_old_build_does_not_call_it_a_wrong_binary(monkeypatch):
    """NIT-A: at exit 2 the operator read "the binary at ... is not ssh-audit" for a genuine, old
    build, contradicting the detail on the line above. The detail already says what is wrong; the
    fix says the one move that changes it and never calls the binary a wrong one."""
    from scanengine import doctor, tools
    monkeypatch.setattr(tools, "find", lambda name, search=None: f"/opt/{name}")
    row = tools._tool_info("ssh-audit", None, True, _help(OLD_HELP))
    got = next(c for c in doctor._tool_checks({"ssh-audit": row}, ["ssh"]) if c.id == "tool:ssh-audit")
    assert got.ok is False and got.blocking is True
    assert got.detail == row.rejected
    assert "not ssh-audit" not in got.fix
    assert got.fix == "install a newer ssh-audit (see README: Tool installation)"
