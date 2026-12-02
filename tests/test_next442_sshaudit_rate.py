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
