"""`winreg-inv` as a guarded tool: the allow-only grammar of the reader's one call.

The reader is started with exactly one approved credentialed host, the site's account (and its
domain, when it has one), the NAME of the environment variable the password travels in — never a
value — a timeout inside the clause's bounds and an out path inside the run folder. The guard's
`forced_before` puts the reader's script first, so the guard can exec it under the interpreter it
found (tools.find_impacket_python) without every caller repeating the path. Synthetic host, RFC
5737 addresses, invented account and domain.
"""
import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, WINREG_INV_SCRIPT, Ctx, Refused

IP = "192.0.2.20"
SCRIPT = str(WINREG_INV_SCRIPT)


@pytest.fixture
def ctx(tmp_path):
    """A run folder, and the scope of a run that approved three credentialed hosts: one ordinary,
    one denied by the operator's deny list, one fragile."""
    run = tmp_path / "run"
    (run / "winreg").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.250/32"],
                          fragile=["192.0.2.50/32"]),
               run, tmp_path / "tpl",
               cred_hosts=frozenset({"192.0.2.20", "192.0.2.250", "192.0.2.50"}))


def call(*, target=IP, user="scan-svc", domain=None, pw_env="SCAN_WINREG_PASSWORD",
         timeout="60", out="winreg/host.json"):
    """One complete call, as the stage builds it."""
    args = ["--target", target, "--user", user]
    if domain is not None:
        args += ["--domain", domain]
    return args + ["--password-env", pw_env, "--timeout", timeout, "--out", out]


def without(args, flag):
    i = args.index(flag)
    return args[:i] + args[i + 2:]


def test_the_full_call_vets_and_starts_with_the_readers_script(ctx):
    final, targets = GRAMMARS["winreg-inv"].vet(call(), ctx)
    assert targets == [IP]
    assert final[0] == SCRIPT                       # exec is [interpreter, script, *rest]
    assert final[1:] == ["--target", IP, "--user", "scan-svc", "--password-env",
                         "SCAN_WINREG_PASSWORD", "--timeout", "60",
                         "--out", str(ctx.run_dir / "winreg" / "host.json")]


def test_a_domain_is_carried_when_the_site_has_one(ctx):
    final, _ = GRAMMARS["winreg-inv"].vet(call(domain="CORP"), ctx)
    assert final[final.index("--domain") + 1] == "CORP"


@pytest.mark.parametrize("name,args,needle", [
    ("a host the clause does not approve", call(target="192.0.2.21"),
     "not an approved credentialed host"),
    ("a denied host, even when the clause names it", call(target="192.0.2.250"),
     "not an in-scope"),                    # deny wins over the clause, as target_ip has always said
    ("a fragile host, even when the clause names it", call(target="192.0.2.50"), "fragile"),
    ("an out-of-scope host", call(target="198.51.100.7"), "not an in-scope"),
    ("a hostname: the tool would resolve it itself", call(target="win01.example.com"),
     "not an in-scope"),
    ("two targets", call() + ["--target", "192.0.2.21"], "once"),
    ("another environment variable name", call(pw_env="OTHER"), "SCAN_WINREG_PASSWORD"),
    ("the password on argv is an unknown flag", call() + ["--password", "x"],
     "not in the allow-only grammar"),
    ("a timeout below the clause's floor", call(timeout="5"), "10 to 300"),
    ("a timeout above the clause's ceiling", call(timeout="301"), "10 to 300"),
    ("an out path that escapes the run folder", call(out="../x.json"), "inside the run folder"),
    ("no user", without(call(), "--user"), "--user is required"),
    ("a user with a space", call(user="a b"), "user"),
])
def test_every_other_call_is_refused(ctx, name, args, needle):
    with pytest.raises(Refused) as refused:
        GRAMMARS["winreg-inv"].vet(args, ctx)
    assert needle in str(refused.value)
