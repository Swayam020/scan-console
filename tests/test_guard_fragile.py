"""ONE-LIST #10: the guard itself refuses a deep probe (versions, NSE, web, TLS, SSH, SMB) that
would touch a fragile host, so a stage that loses its own `is_fragile` filter, or a new stage that
never had one, cannot send one. Rulings R10-1 … R10-7
(docs/plans/2026-11-20-onelist-10-fragile-guard-design.md): the check sits in `Guard._vet_args`
right after the grammar (R10-1); names keep the grammar's pin rule (R10-2); shallow is a positive
per-tool flag allowlist, anything else deep (R10-3); a refusal names every fragile address of the
call (R10-4); the addresses are `_call_ips`'s, a deep target with no IPv4 is refused and a range
overlapping a fragile network is refused (R10-5); a refusal fails that call only (R10-6); no new
rate rule, but a lone fragile host's port listing already runs at port_device_rate (R10-7).
Synthetic RFC 5737 addresses only; no network: every tool that runs here is echo or a fake script in
tmp_path."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from helpers import ECHO, make_scope, pass_tree
from scanengine import grammar
from scanengine import guard as _guard
from scanengine.grammar import Ctx, Grammar, Refused, mass_line, mass_targets_path, target_ip, \
    target_ip_list
from scanengine.guard import Guard
from scanengine.intensity import SCALE, TODAY
from scanengine.scope import NameMap

GOOD, GOOD2 = "192.0.2.5", "192.0.2.6"
FRAG, FRAG2 = "192.0.2.200", "192.0.2.201"
FRAGILE_NETS = [f"{FRAG}/32", f"{FRAG2}/32"]
TRUE = "/bin/true"


def fragile_reason(*addrs: str) -> str:
    return "fragile (scope.fragile): only discovery and port listing may touch " + ", ".join(addrs)


def make_ctx(tmp_path, names=()):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    nmap = NameMap(tuple(names))
    scope = make_scope(["192.0.2.0/24"], fragile=FRAGILE_NETS)
    if nmap.pairs:
        scope = scope.with_names(nmap)
    return Ctx(scope, run, tmp_path / "tpl", names=nmap)


def audit_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def count_popens(monkeypatch):
    started = []
    real = subprocess.Popen

    def popen(*args, **kwargs):
        started.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(_guard.subprocess, "Popen", popen)
    return started


def write_targets(ctx, *targets):
    (ctx.run_dir / "tls").mkdir(exist_ok=True)
    path = mass_targets_path(ctx)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, "".join(mass_line(t, None, ctx) + "\n" for t in targets).encode())
    os.close(fd)
    return str(path)


def out(ctx, name):
    return str(ctx.run_dir / name)


# --- 1. probe_depth: a positive allowlist per tool (R10-3) ----------------------------------------

@pytest.mark.parametrize("tool,args", [
    ("nmap", ["-sn", "-n", FRAG, "-T3"]),
    ("nmap", ["-sn", "-n", "-oX", "d.xml", FRAG, "-T3", "--max-rate", "20",
              "--max-hostgroup", "64"]),
    ("nmap", ["-sT", "-Pn", "-n", "-p", "1-1024", "-oX", "p.xml", FRAG, "-T3"]),
    ("nmap", ["-sT", "-Pn", "-n", "--top-ports", "100", "--stats-every", "30s",
              "--max-retries", "1", "-oX", "p.xml", FRAG, "-T3"]),
    ("naabu", ["-host", f"{GOOD},{FRAG}", "-top-ports", "1000", "-json", "-silent", "-nc",
               "-s", "c", "-o", "n.json", "-c", "25", "-retries", "1", "-rate", "20"]),
    ("naabu", ["-host", FRAG, "-p", "22,80", "-o", "n.json"]),
    ("arp-scan", ["--plain", "--quiet", "-I", "eth0", FRAG]),
    ("ping", ["-c", "1", "-W", "2", "-n", FRAG]),
])
def test_discovery_and_port_listing_are_shallow(tool, args):
    assert grammar.probe_depth(tool, args) == "shallow"


@pytest.mark.parametrize("tool,args", [
    ("nmap", ["-sV", "-Pn", "-n", "-p", "22", FRAG, "-T3"]),
    ("nmap", ["-sT", "-Pn", "-n", "-p", "22", "--script", "default and not external and not ftp-bounce", FRAG, "-T3"]),
    ("nmap", ["-sT", "-sV", "-p", "22", FRAG]),
    ("nmap", ["-sU", "-p", "161", FRAG]),                 # a flag the grammar may grow (spec §5)
    ("nmap", ["-O", FRAG]),
    ("nmap", ["-sT", "-p", "22", FRAG, "--max-rate=20"]),  # a spelling the table does not know
    ("nmap", ["-sT", "-p"]),                              # a valued flag with no value
    ("naabu", ["-host", FRAG, "-p", "22", "-nmap-cli", "x"]),
    ("arp-scan", ["--localnet"]),
    ("ping", ["-s", "1400", FRAG]),
    ("httpx", ["-u", f"http://{FRAG}:80", "-o", "h.json"]),
    ("nuclei", ["-u", f"http://{FRAG}:80", "-as"]),
    ("testssl", ["--quiet", f"{FRAG}:443"]),
    ("testssl-mass", ["--quiet", "--file", "tls/targets.txt", "--mode", "parallel"]),
    ("ssh-audit", ["-j", "-p", "22", FRAG]),
    ("nxc", ["smb", FRAG]),
    ("masscan", ["-p", "22", FRAG]),                     # a tool missing from the table
    ("echoer", [FRAG]),
])
def test_everything_else_is_deep(tool, args):
    assert grammar.probe_depth(tool, args) == "deep"


# --- 2. every deep tool refused on one fragile target, audited, through Guard.call (R10-1) --------

def deep_calls(ctx):
    """(tool, args) for every deep tool, each with exactly one fragile address among its targets."""
    return {
        "nmap -sV": ("nmap", ["-sV", "-Pn", "-n", "-p", "22", "-oX", out(ctx, "v.xml"), FRAG]),
        "nmap --script": ("nmap", ["-sT", "-Pn", "-n", "-p", "22", "--script", "default and not external and not ftp-bounce",
                                   "-oX", out(ctx, "s.xml"), FRAG]),
        "httpx": ("httpx", ["-json", "-silent", "-u", f"https://{FRAG}:443",
                            "-o", out(ctx, "h.json")]),
        "nuclei": ("nuclei", ["-u", f"https://{FRAG}:443", "-as", "-jle", out(ctx, "n.jsonl")]),
        "testssl": ("testssl", ["--quiet", "--protocols", "--jsonfile", out(ctx, "t.json"),
                                f"{FRAG}:443"]),
        "ssh-audit": ("ssh-audit", ["-j", "-p", "22", FRAG]),
        "nxc": ("nxc", ["smb", FRAG]),
    }


DEEP = ["nmap -sV", "nmap --script", "httpx", "nuclei", "testssl", "ssh-audit", "nxc"]


def deep_guard(ctx, tmp_path, intensity=TODAY, path=TRUE):
    tools = {t: path for t in ("nmap", "httpx", "nuclei", "testssl", "testssl-mass", "ssh-audit",
                               "nxc", "naabu", "arp-scan", "ping")}
    return Guard(ctx, tmp_path / "audit.jsonl", tools, intensity=intensity)


@pytest.mark.parametrize("exclusive", [False, True])
@pytest.mark.parametrize("which", DEEP)
def test_each_deep_tool_is_refused_on_a_fragile_target_and_audited(tmp_path, monkeypatch, which,
                                                                   exclusive):
    ctx = make_ctx(tmp_path)
    tool, args = deep_calls(ctx)[which]
    g = deep_guard(ctx, tmp_path)
    started = count_popens(monkeypatch)
    with pytest.raises(Refused) as exc:
        g.call(tool, args, "x.log", exclusive=exclusive)
    assert str(exc.value) == fragile_reason(FRAG)
    assert started == []
    assert [r["result"] for r in audit_lines(tmp_path)] == ["REFUSED"]
    assert audit_lines(tmp_path)[-1] | {"ts": None} == {
        "ts": None, "run": "run", "result": "REFUSED", "tool": tool, "args": args,
        "reason": fragile_reason(FRAG)}
    assert g.budget.running("nmap") == 0 and not g.stopped


@pytest.mark.parametrize("which", DEEP)
def test_vet_refuses_the_same_calls(tmp_path, which):
    ctx = make_ctx(tmp_path)
    tool, args = deep_calls(ctx)[which]
    with pytest.raises(Refused, match=r"fragile \(scope\.fragile\)"):
        deep_guard(ctx, tmp_path).vet(tool, args)
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("which", DEEP)
def test_the_same_deep_calls_on_a_plain_host_are_allowed(tmp_path, which):
    """The check is about fragility, not the tool: each call above runs on a plain host."""
    ctx = make_ctx(tmp_path)
    tool, args = deep_calls(ctx)[which]
    args = [a.replace(FRAG, GOOD) for a in args]
    assert deep_guard(ctx, tmp_path, path=ECHO).call(tool, args, "x.log") == 0
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


def test_testssl_mass_with_one_fragile_line_is_refused(tmp_path, monkeypatch):
    ctx = make_ctx(tmp_path)
    path = write_targets(ctx, f"{GOOD}:443", f"{GOOD2}:443", f"{FRAG}:636", f"{GOOD}:636")
    g = deep_guard(ctx, tmp_path)
    started = count_popens(monkeypatch)
    with pytest.raises(Refused) as exc:
        g.call("testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"],
               "tls/testssl-mass.log")
    assert str(exc.value) == fragile_reason(FRAG)
    assert started == []
    assert audit_lines(tmp_path)[-1]["reason"] == fragile_reason(FRAG)


def test_testssl_mass_with_good_lines_only_is_allowed(tmp_path):
    ctx = make_ctx(tmp_path)
    path = write_targets(ctx, f"{GOOD}:443", f"{GOOD2}:443")
    deep_guard(ctx, tmp_path, path=ECHO).call(
        "testssl-mass", ["--quiet", "--file", path, "--mode", "parallel"], "tls/testssl-mass.log")
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


CERTREAD = ["--server-defaults"]                # SPEC 353-S2 v2 (--nodns min is the guard's, forced on every call)


def certread_line(ctx, target):
    """Today's mass line with the 353-S2 cert read after the checks (built from today's line, so this test reads
    only the guard's answer, not the new builder)."""
    return mass_line(target, None, ctx).replace(" --vulnerable ", " --vulnerable " + " ".join(CERTREAD) + " ")


@pytest.mark.parametrize("mode", ["single", "mass"])
def test_353s2_a_cert_read_on_a_fragile_target_is_refused_by_the_fragile_check(tmp_path, monkeypatch, mode):
    """SPEC 353-S2: testssl with --server-defaults passes the grammar and is still deep, so the guard refuses it
    on a fragile host with the fragile reason (not a grammar refusal), starts nothing, and audits it; on a plain host the
    same call runs."""
    ctx = make_ctx(tmp_path)
    if mode == "single":
        call = ("testssl", ["--quiet", "--jsonfile", out(ctx, "t.json"), "--protocols", "--vulnerable", *CERTREAD,
                            f"{FRAG}:443"])
        plain = ("testssl", [a.replace(FRAG, GOOD) for a in call[1]])
    else:
        (ctx.run_dir / "tls").mkdir(exist_ok=True)
        path = mass_targets_path(ctx)

        def put(*targets):
            if path.exists():
                path.unlink()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, "".join(certread_line(ctx, t) + "\n" for t in targets).encode())
            os.close(fd)
        put(f"{GOOD}:443", f"{FRAG}:443")
        call = plain = ("testssl-mass", ["--quiet", "--file", str(path), "--mode", "parallel"])
    assert grammar.probe_depth(*call) == "deep"
    started = count_popens(monkeypatch)
    with pytest.raises(Refused) as exc:
        deep_guard(ctx, tmp_path).call(*call, "x.log")
    assert str(exc.value) == fragile_reason(FRAG)
    assert started == [] and audit_lines(tmp_path)[-1]["result"] == "REFUSED"
    if mode == "mass":
        put(f"{GOOD}:443", f"{GOOD2}:443")
    assert deep_guard(ctx, tmp_path, path=ECHO).call(*plain, "x.log") == 0
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


# --- 3. shallow calls are unchanged on a fragile host -------------------------------------------

def shallow_calls(ctx):
    return {
        "nmap -sn": ("nmap", ["-sn", "-n", "-oX", out(ctx, "d.xml"), FRAG]),
        "nmap -sT -p": ("nmap", ["-sT", "-Pn", "-n", "-p", "1-1024", "-oX", out(ctx, "p.xml"),
                                 FRAG]),
        "nmap --top-ports": ("nmap", ["-sT", "-Pn", "-n", "--top-ports", "100",
                                      "--max-retries", "1", "--stats-every", "30s",
                                      "-oX", out(ctx, "p.xml"), FRAG]),
        "naabu": ("naabu", ["-host", FRAG, "-top-ports", "1000", "-json", "-silent", "-o",
                            out(ctx, "n.json")]),
        "arp-scan": ("arp-scan", ["--plain", "-I", "eth0", FRAG]),
        "ping": ("ping", ["-c", "1", "-W", "2", "-n", FRAG]),
    }


@pytest.mark.parametrize("which", ["nmap -sn", "nmap -sT -p", "nmap --top-ports", "naabu",
                                   "arp-scan", "ping"])
def test_discovery_and_port_listing_still_reach_a_fragile_host(tmp_path, which):
    ctx = make_ctx(tmp_path)
    tool, args = shallow_calls(ctx)[which]
    assert deep_guard(ctx, tmp_path, path=ECHO).call(tool, args, "x.log") == 0
    line = audit_lines(tmp_path)[-1]
    assert line["result"] == "ALLOWED" and FRAG in "".join(line["targets"])


# --- 4. comma lists and several targets: every fragile address named (R10-4) ----------------------

LISTER = {"lister": Grammar(positional=target_ip_list)}     # an unknown tool, so deep


def test_a_deep_comma_list_with_one_fragile_address_is_refused(tmp_path):
    ctx = make_ctx(tmp_path)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"lister": ECHO}, LISTER, intensity=TODAY)
    with pytest.raises(Refused) as exc:
        g.call("lister", [f"{GOOD},{FRAG},{GOOD2}"], "l.log")
    assert str(exc.value) == fragile_reason(FRAG)


def test_a_shallow_comma_list_with_one_fragile_address_is_allowed(tmp_path):
    ctx = make_ctx(tmp_path)
    g = deep_guard(ctx, tmp_path, path=ECHO)
    g.call("naabu", ["-host", f"{GOOD},{FRAG},{GOOD2}", "-p", "22", "-o", out(ctx, "n.json")],
           "n.log")
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


def test_the_refusal_names_every_fragile_address_of_the_call(tmp_path):
    ctx = make_ctx(tmp_path)
    g = deep_guard(ctx, tmp_path)
    with pytest.raises(Refused) as exc:
        g.call("nxc", ["smb", FRAG2, GOOD, FRAG], "smb.log")
    assert str(exc.value) == fragile_reason(FRAG, FRAG2)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"lister": ECHO}, LISTER, intensity=TODAY)
    with pytest.raises(Refused) as exc:
        g.call("lister", [f"{FRAG2},{GOOD},{FRAG}"], "l.log")
    assert str(exc.value) == fragile_reason(FRAG, FRAG2)


# --- 5. names: the pin is the rule (R10-2) --------------------------------------------------------

BOTH = (("app.example.com", (GOOD, FRAG)),)       # one name, a plain address and a fragile one


@pytest.mark.parametrize("tool", ["nuclei", "httpx"])
def test_a_name_pinned_to_its_fragile_address_is_refused(tmp_path, tool):
    ctx = make_ctx(tmp_path, BOTH)
    args = ["-u", f"https://{FRAG}:443", "-H", "Host: app.example.com",
            *(["-as", "-jle", out(ctx, "n.jsonl")] if tool == "nuclei"
              else ["-o", out(ctx, "h.json")])]
    with pytest.raises(Refused, match="fragile"):
        deep_guard(ctx, tmp_path).call(tool, args, "x.log")
    assert audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("tool", ["nuclei", "httpx"])
def test_a_name_pinned_to_its_plain_address_is_allowed_though_it_also_resolves_fragile(tmp_path,
                                                                                       tool):
    ctx = make_ctx(tmp_path, BOTH)
    args = ["-u", f"https://{GOOD}:443", "-H", "Host: app.example.com",
            *(["-as", "-jle", out(ctx, "n.jsonl")] if tool == "nuclei"
              else ["-o", out(ctx, "h.json")])]
    assert deep_guard(ctx, tmp_path, path=ECHO).call(tool, args, "x.log") == 0
    assert audit_lines(tmp_path)[-1]["result"] == "ALLOWED"


@pytest.mark.parametrize("pin,allowed", [(GOOD, True), (FRAG, False)])
def test_a_testssl_name_call_follows_its_pin(tmp_path, pin, allowed):
    ctx = make_ctx(tmp_path, BOTH)
    args = ["--ip", pin, "--quiet", "--protocols", "--jsonfile", out(ctx, "t.json"),
            "app.example.com:443"]
    g = deep_guard(ctx, tmp_path, path=ECHO)
    if allowed:
        assert g.call("testssl", args, "t.log") == 0
    else:
        with pytest.raises(Refused, match="fragile"):
            g.call("testssl", args, "t.log")
    assert audit_lines(tmp_path)[-1]["result"] == ("ALLOWED" if allowed else "REFUSED")


# --- 6. fail closed: an unparseable target, a range, an unknown tool (R10-5, R10-3) ---------------

ANY = {"anything": Grammar(positional=lambda value, ctx: value)}     # a grammar that checks nothing


@pytest.mark.parametrize("target", ["host.example.com", "no-host", "192.0.2.1-20", "192.0.2.*",
                                    "0xc0000205", "3232236037", "192.0.2.300", "192.0.2.0/33",
                                    "192.0.2.5/27", "192.0.2.0/16", "192.0.2.0/24x"])
def test_a_deep_target_with_no_ipv4_address_is_refused(tmp_path, monkeypatch, target):
    ctx = make_ctx(tmp_path)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, ANY, intensity=TODAY)
    started = count_popens(monkeypatch)
    with pytest.raises(Refused, match="no IPv4 address"):
        g.call("anything", [target], "a.log")
    assert started == [] and audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("target,refused", [
    ("192.0.2.192/26", True),        # holds both fragile hosts
    ("192.0.2.200/32", True),
    ("192.0.2.0/24", True),
    ("192.0.2.0/27", False),         # no fragile address in it
])
def test_a_deep_range_target_is_refused_when_it_overlaps_a_fragile_network(tmp_path, target,
                                                                           refused):
    ctx = make_ctx(tmp_path)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"anything": ECHO}, ANY, intensity=TODAY)
    if refused:
        with pytest.raises(Refused) as exc:
            g.call("anything", [target], "a.log")
        assert str(exc.value) == fragile_reason(target)
    else:
        assert g.call("anything", [target], "a.log") == 0


def test_an_unknown_tool_on_a_fragile_target_is_refused(tmp_path):
    ctx = make_ctx(tmp_path)
    g = Guard(ctx, tmp_path / "audit.jsonl", {"echoer": ECHO},
              {"echoer": Grammar(positional=target_ip)}, intensity=TODAY)
    with pytest.raises(Refused) as exc:
        g.call("echoer", [FRAG], "e.log")
    assert str(exc.value) == fragile_reason(FRAG)
    assert g.call("echoer", [GOOD], "e.log") == 0


# --- 7. a refusal fails the call only (R10-6) -----------------------------------------------------

def test_a_refusal_fails_that_call_only(tmp_path):
    ctx = make_ctx(tmp_path)
    g = deep_guard(ctx, tmp_path, path=ECHO)
    with pytest.raises(Refused):
        g.call("ssh-audit", ["-j", "-p", "22", FRAG], "s1.log")
    assert not g.stopped
    assert g.call("ssh-audit", ["-j", "-p", "22", GOOD], "s2.log") == 0
    assert [r["result"] for r in audit_lines(tmp_path)] == ["REFUSED", "ALLOWED"]


# --- 8. R10-7: a lone fragile host's port listing runs at port_device_rate ------------------------

def injected(line, flag):
    return int(line["args"][line["args"].index(flag) + 1])


@pytest.mark.parametrize("preset", [TODAY, SCALE], ids=["today", "scale"])
def test_a_lone_fragile_hosts_port_listing_is_at_most_port_device_rate(tmp_path, preset):
    ctx = make_ctx(tmp_path)
    g = deep_guard(ctx, tmp_path, intensity=preset, path=ECHO)
    g.call("naabu", ["-host", FRAG, "-top-ports", "1000", "-o", out(ctx, "n.json")], "n.log")
    assert injected(audit_lines(tmp_path)[-1], "-rate") <= preset.port_device_rate
    nmap = ["-sT", "-Pn", "-n", "-p", "1-1024", "-oX", out(ctx, "p.xml"), FRAG]
    for exclusive in (False, True):
        g.call("nmap", nmap, "p.log", exclusive=exclusive)
        line = audit_lines(tmp_path)[-1]
        assert line.get("exclusive", False) is exclusive
        assert injected(line, "--max-rate") <= preset.port_device_rate


# --- 9. regression: a whole fake run with fragile hosts, the stages still filter first ------------

FAKE_SMALL = '''#!{python} -I
import json, sys
args = sys.argv[1:]
{body}
'''
PING_BODY = 'print("64 bytes from %s: icmp_seq=1 ttl=64 time=0.1 ms" % args[-1])'
NXC_BODY = '''ips = [a for a in args[1:] if a.count(".") == 3]
for ip in ips:
    print("SMB %s 445 HOST [*] Windows 10 (name:HOST) (domain:example.com) (signing:True) "
          "(SMBv1:False)" % ip)'''
SSH_AUDIT_BODY = 'print(json.dumps({"banner": {"software": "OpenSSH_9.6"}, "kex": []}))'


def fake_tools():
    """tests/scale/fake_tools.py: the fake scanners the scale schedule test runs the engine on."""
    scale = str(Path(__file__).parent / "scale")
    if scale not in sys.path:
        sys.path.insert(0, scale)
    import fake_tools as module
    return module


def small_network():
    """Eight live hosts on 192.0.2.0/28, two of them (the fragile /30) network gear with ssh, web,
    TLS and SMB open, and a name on one of them, as the scale network has (its invariant 3)."""
    FakeNetwork = fake_tools().FakeNetwork
    net = FakeNetwork(range="192.0.2.0/28", fragile_range="192.0.2.8/30", scanner="192.0.2.1")
    net.live = [f"192.0.2.{i}" for i in range(2, 10)]
    net.fragile_live = ["192.0.2.8", "192.0.2.9"]
    for ip in net.fragile_live:
        net.naabu[ip] = net.confirmed[ip] = [22, 80, 443, 445]
    for ip, ports in {"192.0.2.2": [22, 443, 445], "192.0.2.3": [8080], "192.0.2.4": [443, 636],
                      "192.0.2.7": [22]}.items():
        net.naabu[ip] = net.confirmed[ip] = ports
    net.naabu["192.0.2.6"] = [3389]                  # naabu sees it, nmap's confirmation does not
    net.names = {"app.example.com": ("192.0.2.2",), "gw.example.com": ("192.0.2.8",)}
    return net


def run_small(tmp_path, monkeypatch, net=None, profile_name="standard", seen=None, recorded=None, hv_sources=None,
              tier_sources=None):
    """The whole fake run. `net` (default small_network()) and `profile_name` change what it scans;
    `seen`, a dict, gets the run's guard and stage context, so a test can call the guard after it;
    `recorded` is a run.json `auto_fragile` set the run starts with (a resume, Z0.2 RZ-1); `hv_sources` goes to the
    Guard (HYPERVISOR-CHECK-30N: where its hypervisor plan loads the ruleset and vendor table); `tier_sources` too
    (NEXT 343 T7a-1: the guard's own tier plan sources), only when given."""
    fake_env, write_tools = fake_tools().fake_env, fake_tools().write_tools
    from scanengine.auditlog import AUDIT
    from scanengine.engagement import load_profiles
    from scanengine.pipeline import STAGE_ORDER, run_pipeline
    from scanengine.resolve import Target
    from scanengine.run import RunState, StageState
    from scanengine.stages import StageContext
    from scanengine.tools import ToolInfo

    config = Path(__file__).resolve().parents[1] / "config"
    net = net or small_network()
    run_dir = tmp_path / "runs" / "site" / "20261123_000000"
    run_dir.mkdir(parents=True)
    audit = tmp_path / "runs" / "site" / AUDIT
    bin_dir = tmp_path / "fake-bin"
    tool_paths = write_tools(bin_dir, net)
    for name, body in (("ping", PING_BODY), ("nxc", NXC_BODY), ("ssh-audit", SSH_AUDIT_BODY)):
        path = bin_dir / name
        path.write_text(FAKE_SMALL.format(python=sys.executable, body=body))
        path.chmod(0o755)
        tool_paths[name] = str(path)
    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    fake_env(monkeypatch, tmp_path / "fake.log", bin_dir / "net.json", 0.0)
    templates = pass_tree(tmp_path / "templates")
    names = NameMap(tuple(net.names.items()))
    scope = make_scope([net.range], fragile=[net.fragile_range]).with_names(names)
    g = Guard(Ctx(scope, run_dir, templates, names), audit, tool_paths, intensity=SCALE, hv_sources=hv_sources,
              **({} if tier_sources is None else {"tier_sources": tier_sources}))
    profile = load_profiles(config / "profiles.yml")[profile_name]
    tools = {n: ToolInfo(n, p, False, "0", None) for n, p in tool_paths.items()}
    ctx = StageContext(
        run_dir=run_dir, target_range=net.range, scope=scope, guard=g, profile=profile,
        local_ips={net.scanner}, read_neigh=lambda: "", started="2026-11-23T00:00:00+05:30",
        scanner_ip=net.scanner, config_dir=config, tools=tools, intensity=SCALE,
        templates_dir=templates, profile_name=profile_name, run_label=net.range,
        targets=tuple(Target(n, a, (), "2026-11-23T00:00:00+05:30") for n, a in net.names.items()))
    state = RunState(id=run_dir.name, range=net.range, profile=profile_name, started=ctx.started,
                     scanner_ip=net.scanner, privileged=False,
                     stages={s: StageState() for s in STAGE_ORDER if s in profile["stages"]}
                     | {"analyse": StageState()})
    if recorded is not None:
        state.auto_fragile = recorded
    if seen is not None:
        seen.update(guard=g, ctx=ctx, run_dir=run_dir)
    state = run_pipeline(state, ctx, {})
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    return net, state, lines


# what this run gave before the guard check existed (feat/scan-speed ec4a289, measured with this
# test on that tree, twice): every stage's state and the counts that say which hosts each stage
# picked. The check must change none of them. (actual_s and the tls targets file hash vary by run.)
BEFORE_STATES = {"discover": "done", "ports": "done", "versions": "done", "smb": "done",
                 "winreg": "skipped",      # M6b-win Task 8: the site has no cred: block, so it skips itself
                 "web": "done", "login": "skipped", "tls": "done", "ssh": "done", "wazuh": "skipped", "analyse": "done"}
# NEXT 343 T8 review r0 MF-2: `fragile` is not among them while the tiers are off — no StageState at all (shadow mode)
# NEXT 409: login is skipped here because this fake run's site never set default_login_read; the
# stage's own tests (test_next409_login.py) pin what it does when the site turns it on
BEFORE_COUNTS = {
    "discover": {"live": 8, "targets": 13, "tcp": 8, "ping": "used", "via_names": 0},
    "ports": {"hosts": 8, "open_ports": 15, "with_open": 6, "scanner": "naabu+nmap"},
    "versions": {"probed": 4, "fragile_skipped": 2, "failed_hosts": 0},
    "smb": {"hosts": 1, "fingerprinted": 1, "fragile_skipped": 2},
    "web": {"confirmed": 4, "scanned": 4, "urls": 4, "name_targets": 1, "name_services": 1},
    "tls": {"targets": 4, "checked": 4, "failed": 0, "skipped": 0},
    "ssh": {"targets": 2, "checked": 2, "failed": 0},
    "analyse": {"addresses": 8, "devices": 8},
}


def test_a_fake_run_with_fragile_hosts_is_unchanged_and_never_refused(tmp_path, monkeypatch):
    """The stages still filter first: a whole `standard` run under `scale` on fake tools, two of its
    eight live hosts fragile (one with a name on it), ends as it did before the check, and the guard
    refuses nothing in it. T11: with the tiers on the standard run plans the `fragile` stage too; this site names no
    fragile mode, so the guard has no tier sources and the stage does nothing: skipped with NO_SOURCES, no tier door
    line (lightread, health, tiernuclei, tierplan) in the audit log."""
    from scanengine.stages import fragile as fragile_stage
    net, state, lines = run_small(tmp_path, monkeypatch)
    assert {n: s.state for n, s in state.stages.items() if n != "fragile"} == BEFORE_STATES
    assert (state.stages["fragile"].state, state.stages["fragile"].reason) == ("skipped", fragile_stage.NO_SOURCES)
    assert state.fragile_tiers is None or "devices" not in state.fragile_tiers
    assert not [x for x in lines if x.get("tool") in ("lightread", "health", "baseline", "final_check", "tiernuclei",
                                                      "tierlist", "tierplan")]
    for stage, want in BEFORE_COUNTS.items():
        got = state.stages[stage].counts
        assert {k: got.get(k) for k in want} == want, stage
    assert not [line for line in lines if line["result"] == "REFUSED"]
    fragile = set(net.fragile_live)
    deep = [line for line in lines if line["result"] == "ALLOWED"
            and grammar.probe_depth(line["tool"], line["args"]) == "deep"]
    assert {line["tool"] for line in deep} >= {"nmap", "nxc", "httpx", "nuclei", "testssl-mass",
                                               "ssh-audit"}
    assert all(not fragile & _guard._call_ips(line["args"], line["targets"]) for line in deep)
    reached = [line for line in lines if line["result"] == "ALLOWED"
               and fragile & _guard._call_ips(line["args"], line["targets"])]
    assert {line["tool"] for line in reached} == {"nmap", "naabu", "ping"}   # discovery, ports


# --- fix round 1 (critical review of afbbed0) ----------------------------------------------------
# I-1: testssl sends to its --ip pin, so a call pinning a literal-IP target to another address is
# refused by the grammar (--ip pins a name call only), and _call_ips counts an address pin anyway,
# so the fragile check and the budget's ledger see it (belt and braces).

@pytest.mark.parametrize("target", [f"{GOOD}:443", f"https://{GOOD}:443"])
@pytest.mark.parametrize("pin", [FRAG, GOOD2])
def test_testssl_grammar_refuses_an_ip_pin_on_an_address_target(tmp_path, target, pin):
    ctx = make_ctx(tmp_path)
    with pytest.raises(Refused, match="--ip pins a name call only"):
        grammar.GRAMMARS["testssl"].vet(["--ip", pin, "--quiet", "--protocols", target], ctx)


@pytest.mark.parametrize("target", [f"{GOOD}:443", f"https://{GOOD}:443"])
def test_testssl_with_a_fragile_pin_on_an_address_target_is_refused_through_call(tmp_path,
                                                                               monkeypatch,
                                                                               target):
    ctx = make_ctx(tmp_path)
    args = ["--ip", FRAG, "--quiet", "--protocols", "--jsonfile", out(ctx, "t.json"), target]
    g = deep_guard(ctx, tmp_path, path=ECHO)
    started = count_popens(monkeypatch)
    with pytest.raises(Refused):
        g.call("testssl", args, "t.log")
    assert started == [] and audit_lines(tmp_path)[-1]["result"] == "REFUSED"


@pytest.mark.parametrize("target", [f"{GOOD}:443", f"https://{GOOD}:443"])
def test_call_ips_counts_an_address_pin(target):
    final = ["--warnings", "batch", "--ip", FRAG, "--quiet", target]
    assert _guard._call_ips(final, [target]) == {GOOD, FRAG}
    assert _guard._call_ips(["--ip", "one", "--quiet", target], [target]) == {GOOD}
    assert _guard._call_ips(["--ip", GOOD2, "app.example.com:443"],
                            ["app.example.com:443"]) == {GOOD2}


@pytest.mark.parametrize("target", [f"{GOOD}:443", f"https://{GOOD}:443"])
def test_the_budget_ledger_sees_the_pin(target):
    import time

    from scanengine.budget import Budget
    budget = Budget({"testssl": 8})
    held = budget.acquire("testssl", frozenset({FRAG}), None)       # a call holding the pin
    with pytest.raises(Budget.Expired):
        budget.acquire("testssl", _guard._call_ips(["--ip", FRAG, target], [target]),
                       time.monotonic() + 0.05)
    budget.release(held)


@pytest.mark.parametrize("name", [None, "app.example.com"])
def test_todays_tls_stage_single_calls_still_pass(tmp_path, name):
    from scanengine.stages.tls import _single_argv
    ctx = make_ctx(tmp_path, (("app.example.com", (GOOD,)),))
    args = _single_argv("tls/x", GOOD, 443, None, name)
    assert deep_guard(ctx, tmp_path, path=ECHO).call("testssl", args, "t.log") == 0
    line = audit_lines(tmp_path)[-1]
    assert line["result"] == "ALLOWED"
    assert _guard._call_ips(line["args"], line["targets"]) == {GOOD}


# m-1: the shallow table stays in step with the grammars, so a flag turning bare in a grammar can
# never make probe_depth read the token after it as that flag's value (and skip it).
GUARD_INJECTED = {"--max-rate", "--max-hostgroup", "-rate", "-c", "-retries"}


@pytest.mark.parametrize("tool", sorted(grammar.SHALLOW_FLAGS))
def test_shallow_flags_stay_in_step_with_the_grammar(tool):
    bare, valued = grammar.SHALLOW_FLAGS[tool]
    g = grammar.GRAMMARS[tool]
    assert bare <= g.bare | set(g.forced), tool
    assert valued <= set(g.valued) | GUARD_INJECTED, tool
    assert not valued & g.bare and not bare & set(g.valued), tool
