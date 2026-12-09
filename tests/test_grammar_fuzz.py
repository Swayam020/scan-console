"""Fuzz bar from the spec: random calls built from dangerous and safe tokens must never be
ALLOWED unless every target is in scope, every output is inside the run folder, and no
forbidden option survives. Pass criterion: zero violations."""
import random
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, WINREG_INV_SCRIPT, Ctx, Refused

DANGEROUS = ["-iL", "-iR", "-T5", "-T4", "-Tinsane", "--min-rate", "--script", "vuln", "exploit",
             "-oN", "-oG", "-oA", "/etc/passwd", "../x", "-l", "-list", "-rl", "9999", "-c",
             "-code", "-u", "-p", "-H", "-M", "--shares", "-x", "--exec-method", "198.51.100.5",
             "192.0.2.1", "3221225989", "http://198.51.100.5", "http://192.0.2.1",
             "file:///etc/passwd", "192.0.2.0/24", "-A", "--privileged", "-e", "-iserver",
             "-headless", "-tags", "-t", "../../etc", "-o", "/tmp/out", "-s", "-rate", "100000",
             "-per-host-rate-limit", "-bs", "25", "--max-rate", "--max-hostgroup",
             "--max-rate=100000", "--min-hostgroup", "--max-parallelism",
             "--localnet", "ldap", "-path", "--jsonfile", "-oX", "-jle", "--ip", "all",
             "--connect-timeout", "--warnings", "off", "--file", "--mx", "--add-ca", "-U",
             "--nodns", "--nodns=min", "--server_defaults", "-S", "--headers"]     # SPEC 353-S2 v2
SAFE = ["192.0.2.5", "192.0.2.6", "http://192.0.2.5", "192.0.2.5:443", "-sT", "-Pn", "-n",
        "smb", "-json", "100", "x.json", "--protocols", "--vulnerable", "--server-defaults", "192.0.2.6:8443", "http/technologies", "-as", "--quiet", "-j", "22",
        "-host", "-sV", "default", "-I", "eth0", "--plain", "c", "16", "32", "256"]
BANNED = {"-iL", "-iR", "-T4", "-T5", "-Tinsane", "--min-rate", "-oN", "-oG", "-oA", "-l",
          "-list", "-code", "-H", "-M", "--shares", "-x", "--exec-method", "-A", "--privileged",
          "-e", "-iserver", "-headless", "-tags", "--localnet", "-path", "vuln", "exploit",
          "--file", "--mx", "--add-ca", "all", "off", "-per-host-rate-limit",
          "--nodns=min", "--server_defaults", "-S", "--headers"}
OUTPUT_FLAGS = {"-oX", "-jle", "-o", "--jsonfile", "--out"}
RATE_FLAGS = {"-rl", "-rate", "-c", "-t"}


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (tmp_path / "tpl" / "http" / "technologies").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run, tmp_path / "tpl")


def host_of(target: str) -> str:
    if "://" in target:
        return urlsplit(target).hostname or ""
    return target.partition(":")[0]


def assert_safe(tool, final, targets, ctx):
    for t in targets:
        for part in t.split(","):
            assert ctx.scope.allows(host_of(part)), (tool, final)
    assert not BANNED & set(final), (tool, final)
    for i, tok in enumerate(final[:-1]):
        if tok in OUTPUT_FLAGS:
            assert Path(final[i + 1]).resolve().is_relative_to(ctx.run_dir.resolve()), (tool, final)
    forced = GRAMMARS[tool].forced
    for flag in RATE_FLAGS & set(forced):
        assert final.count(flag) == 1, (tool, final)   # only the forced copy
    if tool == "testssl":
        # the guard's options first (its forced ones plus the --ip pin, in that order), then the
        # caller's, and the one target last (URI comes last)
        assert final[:10] == ["--warnings", "batch", "--connect-timeout", "10",
                              "--openssl-timeout", "10", "--nodns", "min", "--ip", "one"], final
        assert final.count("--ip") == 1 and final.count("--connect-timeout") == 1, final
        assert final.count("--nodns") == 1, final          # SPEC 353-S2 v2: only the forced copy
        assert len(targets) == 1 and final[-1] == targets[0], final
    if tool == "nuclei":
        assert "-rl" not in final and "-c" not in final, final
        assert "-per-host-rate-limit" not in final, final
    if tool == "httpx":
        # audit 5: -rl/-t are the guard's to inject from the run's caps, so the grammar's own
        # output is clean of them and a caller cannot smuggle a louder pair in
        assert "-rl" not in final and "-t" not in final, final
    if tool == "naabu":
        assert "-rate" not in final, final             # ditto: the guard injects the run's rate
    if tool == "nmap":
        # SAFE2: the guard injects --max-rate/--max-hostgroup from the run's port_rate, so the
        # grammar's own output never carries a copy and -T3 is its one timing flag
        assert not any(t.startswith(("--max-rate", "--max-hostgroup", "--min-hostgroup",
                                     "--max-parallelism")) for t in final), final
        assert final.count("-T3") == 1 and final[-1] == "-T3", final
    if tool == "nxc":
        # smb, in-scope targets, and exactly one thread count of at most 32 (nxc's default is 256)
        assert final[0] == "smb" and final.count("-t") == 1, final
        threads = final.index("-t")
        assert 1 <= int(final[threads + 1]) <= 32, final
        rest = final[1:threads] + final[threads + 2:]
        assert rest and all(ctx.scope.allows(t) for t in rest), final


def test_fuzz_zero_unsafe_allows(ctx):
    rng = random.Random(20261112)
    allowed = 0
    for _ in range(30000):
        tool = rng.choice(sorted(GRAMMARS))
        args = [rng.choice(DANGEROUS + SAFE) for _ in range(rng.randint(0, 8))]
        try:
            final, targets = GRAMMARS[tool].vet(args, ctx)
        except Refused:
            continue
        allowed += 1
        assert_safe(tool, final, targets, ctx)
    assert allowed > 0   # the fuzzer does reach the allow path


WINREG_TOKENS = ["192.0.2.20", "192.0.2.21", "192.0.2.250", "198.51.100.7", "win01.example.com",
                 "scan-svc", "CORP", "a b", "SCAN_WINREG_PASSWORD", "OTHER", "--password",
                 "--user", "--domain", "--target", "--timeout", "--out", "--password-env",
                 "60", "5", "301", "../x.json", "winreg/x.json", "-p", "x"]


def test_fuzz_winreg_inv_mutations_stay_on_approved_hosts(ctx):
    """Task 6: start from the one legal call and mutate one token. Every allowed call must still
    name exactly one approved credentialed host (scope, deny and fragile all applied), one python
    per flag, an out path in the run folder, and the reader's script before everything else."""
    rng = random.Random(20261206)
    cred_ctx = Ctx(ctx.scope, ctx.run_dir, ctx.templates_dir,
                   cred_hosts=frozenset({"192.0.2.5", "192.0.2.6", "192.0.2.1"}))
    legal = ["--target", "192.0.2.5", "--user", "scan-svc", "--password-env",
             "SCAN_WINREG_PASSWORD", "--timeout", "60", "--out", "winreg/192.0.2.5.json"]
    allowed = 0
    for _ in range(3000):
        args = list(legal)
        args[rng.randrange(len(args))] = rng.choice(WINREG_TOKENS)
        try:
            final, targets = GRAMMARS["winreg-inv"].vet(args, cred_ctx)
        except Refused:
            continue
        allowed += 1
        assert final[0] == str(WINREG_INV_SCRIPT), final
        assert len(targets) == 1 and targets[0] in cred_ctx.cred_hosts, (args, targets)
        assert cred_ctx.scope.allows(targets[0]) and not cred_ctx.scope.is_fragile(targets[0])
        out = Path(final[final.index("--out") + 1]).resolve()
        # nit 7: the only file the reader may write is its own object for its target
        assert out == (ctx.run_dir / "winreg" / f"{targets[0]}.json").resolve(), final
        assert final.count("--user") == 1 and final.count("--target") == 1, final
        assert_safe("winreg-inv", final, targets, ctx)
    assert allowed > 0


def test_fuzz_nxc_after_its_lead(ctx):
    # the mixed fuzz above almost never starts a call with "smb", so nxc's allow path gets its
    # own run: every call opens with the lead, the rest is random
    rng = random.Random(20261113)
    allowed = 0
    for _ in range(20000):
        args = ["smb", *(rng.choice(DANGEROUS + SAFE) for _ in range(rng.randint(0, 6)))]
        try:
            final, targets = GRAMMARS["nxc"].vet(args, ctx)
        except Refused:
            continue
        allowed += 1
        assert_safe("nxc", final, targets, ctx)
    assert allowed > 50
