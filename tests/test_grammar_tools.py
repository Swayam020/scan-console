import os
from dataclasses import replace

import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, Ctx, Refused, mass_line, mass_targets_path
from scanengine.scope import NameMap


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run, tmp_path / "tpl")


ALLOWED = [
    ("arp-scan", ["-I", "eth0", "--plain", "192.0.2.5", "192.0.2.6"]),
    ("naabu", ["-host", "192.0.2.5,192.0.2.6", "-top-ports", "1000", "-s", "c", "-json",
               "-o", "naabu.jsonl"]),
    ("httpx", ["-u", "http://192.0.2.5:8080", "-json", "-title", "-tech-detect", "-o", "httpx.jsonl"]),
    ("httpx", ["-u", "http://192.0.2.5:8080", "-json", "-hash", "sha256", "-o", "httpx.jsonl"]),
    ("nxc", ["smb", "192.0.2.5", "192.0.2.6"]),
    ("nxc", ["smb", "192.0.2.5", "192.0.2.6", "-t", "16"]),
    ("nxc", ["smb", "192.0.2.5", "-t", "1"]),
    ("nxc", ["smb", "-t", "32", "192.0.2.5"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "192.0.2.5:443"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "--protocols", "--vulnerable",
                 "192.0.2.5:443"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_389.json", "--starttls", "ldap",
                 "--protocols", "--vulnerable", "192.0.2.5:389"]),
    # SPEC 353-S2 v2: the cert read is one more bare flag; --nodns min is the guard's own (forced_before), never the caller's
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "--protocols", "--vulnerable",
                 "--server-defaults", "192.0.2.5:443"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "--server-defaults", "192.0.2.5:443"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_389.json", "--starttls", "ldap",
                 "--protocols", "--vulnerable", "--server-defaults", "192.0.2.5:389"]),
    ("ssh-audit", ["-j", "-p", "2222", "192.0.2.5"]),
]


@pytest.mark.parametrize("tool,args", ALLOWED)
def test_allowed(tool, args, ctx):
    final, targets = GRAMMARS[tool].vet(args, ctx)
    assert targets


def test_naabu_and_httpx_rates_are_the_guards_to_give(ctx):
    """Audit 5: the rate flags left the grammars, so the run's caps can reach both tools. The guard
    injects naabu's -rate and httpx's -rl/-t (tests/test_guard.py); a caller can pass none of them."""
    final, _ = GRAMMARS["naabu"].vet(["-host", "192.0.2.5"], ctx)
    assert final == ["-host", "192.0.2.5", "-c", "25", "-retries", "1", "-duc"]
    final, _ = GRAMMARS["httpx"].vet(["-u", "http://192.0.2.5"], ctx)
    assert final == ["-u", "http://192.0.2.5", "-duc"]
    for tool, args in (("naabu", ["-host", "192.0.2.5", "-rate", "300"]),
                       ("httpx", ["-u", "http://192.0.2.5", "-rl", "50"]),
                       ("httpx", ["-u", "http://192.0.2.5", "-t", "10"])):
        with pytest.raises(Refused):
            GRAMMARS[tool].vet(args, ctx)


REFUSED = [
    ("arp-scan", ["--localnet"]),                       # whole subnet incl. denied hosts
    ("arp-scan", ["192.0.2.1"]),
    ("naabu", ["-host", "192.0.2.5,198.51.100.5"]),
    ("naabu", ["-l", "hosts.txt"]),
    ("naabu", ["-host", "192.0.2.5", "-rate", "100000"]),
    ("httpx", ["-l", "urls.txt"]),
    ("httpx", ["-u", "http://192.0.2.5", "-path", "/admin"]),
    ("httpx", ["-u", "http://192.0.2.5", "-hash", "md5"]),             # sha256 only
    ("httpx", ["-u", "http://192.0.2.5", "-hash", "sha256,md5"]),      # no comma list
    ("httpx", ["-u", "http://192.0.2.5", "-hash", "simhash"]),
    ("httpx", ["-u", "http://192.0.2.5", "-hash"]),                    # needs its value
    ("httpx", ["-u", "http://192.0.2.5", "-hash", "-json"]),
    ("httpx", ["-u", "http://192.0.2.5", "-hash", "SHA256"]),
    ("nxc", ["smb", "192.0.2.5", "-u", "admin", "-p", "x"]),   # no credentials, ever
    ("nxc", ["smb", "192.0.2.5", "-M", "lsassy"]),             # no modules
    ("nxc", ["smb", "192.0.2.5", "--shares"]),
    ("nxc", ["ldap", "192.0.2.5"]),                            # only smb
    ("nxc", ["192.0.2.5"]),
    ("nxc", ["smb", "192.0.2.5", "-t", "0"]),
    ("nxc", ["smb", "192.0.2.5", "-t", "33"]),
    ("nxc", ["smb", "192.0.2.5", "-t", "256"]),                # nxc's own default
    ("nxc", ["smb", "192.0.2.5", "-t"]),
    ("nxc", ["smb", "192.0.2.5", "--threads", "16"]),          # the long form is not allowed
    ("nxc", ["smb", "192.0.2.5", "-t", "16", "-t", "32"]),     # one thread count, given once
    ("testssl", ["192.0.2.5:99999"]),
    ("testssl", ["--jsonfile", "/tmp/x.json", "192.0.2.5:443"]),
    ("testssl", ["192.0.2.5:443", "--protocols"]),             # testssl: "URI comes last"
    ("testssl", ["192.0.2.5:443", "192.0.2.6:443"]),           # one target per call
    ("testssl", ["--ip", "all", "192.0.2.5:443"]),             # forced by the guard only
    ("testssl", ["--connect-timeout", "600", "192.0.2.5:443"]),
    ("testssl", ["--openssl-timeout", "600", "192.0.2.5:443"]),
    ("testssl", ["--warnings", "off", "192.0.2.5:443"]),
    ("testssl", ["-U", "192.0.2.5:443"]),                       # long forms only
    ("testssl", ["-p", "192.0.2.5:443"]),
    ("testssl", ["--file", "targets.txt"]),                     # no target files
    ("testssl", ["--mx", "192.0.2.5"]),
    ("testssl", ["--add-ca", "x.pem", "192.0.2.5:443"]),
    ("testssl", ["--starttls", "telnet", "192.0.2.5:23"]),
    ("testssl", ["--starttls", "lmtp", "192.0.2.5:24"]),
    ("testssl", ["--starttls", "ldaps", "192.0.2.5:636"]),
    ("testssl", ["--starttls", "foo", "192.0.2.5:389"]),
    ("testssl", ["--starttls", "192.0.2.5:389"]),          # value must not be the target
    # SPEC 353-S2 v2: --nodns is the guard's (forced), so a caller's --nodns is refused in every spelling and with any
    # value; testssl's aliases of the cert read (-S, --server_defaults) and of --nodns (-n) are refused: long form only
    ("testssl", ["--server-defaults", "--nodns", "min", "192.0.2.5:443"]),
    ("testssl", ["--protocols", "--vulnerable", "--nodns", "min", "192.0.2.5:443"]),
    ("testssl", ["--nodns", "none", "192.0.2.5:443"]),
    ("testssl", ["--nodns", "MIN", "192.0.2.5:443"]),
    ("testssl", ["--nodns", "", "192.0.2.5:443"]),
    ("testssl", ["--nodns", "192.0.2.5:443"]),
    ("testssl", ["--nodns=min", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults", "--nodns=min", "192.0.2.5:443"]),
    ("testssl", ["-n", "min", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults", "-n", "min", "192.0.2.5:443"]),
    ("testssl", ["-S", "192.0.2.5:443"]),
    ("testssl", ["--protocols", "--vulnerable", "-S", "192.0.2.5:443"]),
    ("testssl", ["--server_defaults", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults=true", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults", "--mx", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults", "--headers", "192.0.2.5:443"]),
    ("testssl", ["--server-defaults", "192.0.2.5:443", "192.0.2.6:443"]),
    ("testssl", ["192.0.2.5:443", "--server-defaults"]),                              # URI comes last
    ("testssl", ["--server-defaults", "198.51.100.5:443"]),                           # out of scope
    ("testssl", ["--server-defaults", "192.0.2.1:443"]),                              # denied
    ("ssh-audit", ["198.51.100.5"]),
    ("ssh-audit", ["-p", "0", "192.0.2.5"]),
]


@pytest.mark.parametrize("tool,args", REFUSED)
def test_refused(tool, args, ctx):
    with pytest.raises(Refused):
        GRAMMARS[tool].vet(args, ctx)


def test_nxc_threads_default_to_16_and_a_given_count_is_kept(ctx):
    # nxc's own default is 256 threads; the guard adds -t 16 whenever the caller gives none
    final, _ = GRAMMARS["nxc"].vet(["smb", "192.0.2.5"], ctx)
    assert final == ["smb", "192.0.2.5", "-t", "16"]
    final, _ = GRAMMARS["nxc"].vet(["smb", "192.0.2.5", "-t", "8"], ctx)
    assert final == ["smb", "192.0.2.5", "-t", "8"]


def test_testssl_forced_options_come_before_the_target(ctx):
    # testssl.sh stops option parsing at the URI and exits "URI comes last" if anything follows
    # it, so the guard's own options go first and the single target is the final token
    final, targets = GRAMMARS["testssl"].vet(
        ["--quiet", "--jsonfile", "tls/a.json", "--protocols", "--vulnerable", "192.0.2.5:443"], ctx)
    assert final[:10] == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout",
                          "10", "--nodns", "min", "--ip", "one"]           # SPEC 353-S2 v2: --nodns min forced
    assert final[10:] == ["--quiet", "--jsonfile", str((ctx.run_dir / "tls/a.json").resolve()),
                         "--protocols", "--vulnerable", "192.0.2.5:443"]
    assert targets == ["192.0.2.5:443"]


def test_testssl_starttls_accepts_only_the_documented_protocols(ctx):
    # only the values testssl documents that we allow: ldap, smtp, imap, pop3, ftp, xmpp, postgres, mysql
    from scanengine.grammar import TESTSSL_STARTTLS
    assert TESTSSL_STARTTLS == ("ldap", "smtp", "imap", "pop3", "ftp", "xmpp", "postgres", "mysql")
    for proto in TESTSSL_STARTTLS:
        final, targets = GRAMMARS["testssl"].vet(
            ["--quiet", "--jsonfile", "tls/a.json", "--starttls", proto,
             "--protocols", "--vulnerable", "192.0.2.5:389"], ctx)
        assert final[:10] == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout",
                              "10", "--nodns", "min", "--ip", "one"]
        i = final.index("--starttls")
        assert final[i:i + 2] == ["--starttls", proto]
        assert final[-1] == "192.0.2.5:389" and targets == ["192.0.2.5:389"]
    for bad in ("telnet", "lmtp", "nntp", "sieve", "xmpp-server", "irc", "ldaps", "smtps", "foo"):
        with pytest.raises(Refused):
            GRAMMARS["testssl"].vet(
                ["--jsonfile", "tls/a.json", "--starttls", bad, "192.0.2.5:389"], ctx)


def test_q1_httpx_irh_is_a_bare_flag(ctx):
    """-irh (include response headers, for the incremental-web header map) takes no value, is not
    a target flag and names no path: it only adds a "header" object to httpx's own JSON row."""
    g = GRAMMARS["httpx"]
    assert "-irh" in g.bare and "-irh" not in g.valued and "-irh" not in g.target_flags
    final, targets = g.vet(["-u", "http://192.0.2.5:8080", "-json", "-irh", "-hash", "sha256",
                            "-o", "httpx.json"], ctx)
    assert "-irh" in final and final.count("-irh") == 1
    assert targets == g.vet(["-u", "http://192.0.2.5:8080", "-json", "-o", "httpx.json"], ctx)[1]
    for bad in (["-u", "http://192.0.2.5", "-irh", "http://192.0.2.6"],   # no target after it
                ["-u", "http://192.0.2.5", "-irh", "/tmp/headers.txt"],   # no path after it
                ["-u", "http://192.0.2.5", "-irh", "true"],               # no value
                ["-u", "http://192.0.2.5", "-irh=true"],
                ["-u", "http://192.0.2.5", "-include-response-header"],   # the long form: no
                ["-u", "http://192.0.2.5", "-irr"]):                      # nor the raw req/resp
        with pytest.raises(Refused):
            g.vet(bad, ctx)


# --- testssl mass mode: --ip one stays forced, and a name line is still refused -----------------

def write_mass_targets(ctx, text):
    tls = ctx.run_dir / "tls"
    tls.mkdir(exist_ok=True)
    path = mass_targets_path(ctx)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, text.encode())
    os.close(fd)
    return path


def mass_args(path):
    return ["--quiet", "--file", str(path), "--mode", "parallel"]


def test_the_mass_call_still_forces_ip_one(ctx):
    # the pin leaves testssl's forced_before with the name targets, so the mass grammar has to
    # carry it itself: a mass call still tells testssl not to resolve anything. The mass argv is
    # the one the tls stage wrote before names existed — the stage's own --quiet comes first
    # (scanengine/stages/tls.py:396), so the guard's forced globals are the run's first 10 tokens
    # and the caller's --quiet follows them (tests/test_grammar_mass.py:54 checks the same argv
    # from the other end) — so what is pinned here is the pin, not every token before --file.
    path = write_mass_targets(ctx, mass_line("192.0.2.5:443", None, ctx) + "\n")
    final, _ = GRAMMARS["testssl-mass"].vet(mass_args(path), ctx)
    assert final[:10] == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout",
                          "10", "--nodns", "min", "--ip", "one"]
    assert final.count("--ip") == 1 and final.index("--ip") < final.index("--file")


def test_a_name_line_in_the_mass_targets_file_is_refused(ctx):
    # names never enter a mass call. The guard context carries the run's name map in production
    # (scanengine/grammar.py Ctx.names), so this says what the mass path really hits: the name is
    # known — a stranger would be refused as "not a target of this run" — but a mass line carries
    # no per-line --ip, so the refusal is the missing pin
    names = NameMap((("app.example.com", ("192.0.2.3",)),))
    ctx = replace(ctx, scope=ctx.scope.with_names(names), names=names)
    path = write_mass_targets(ctx, mass_line("app.example.com:443", None, ctx) + "\n")
    with pytest.raises(Refused) as got:
        GRAMMARS["testssl-mass"].vet(mass_args(path), ctx)
    assert "app.example.com" in str(got.value) and "not pinned" in str(got.value)


def test_a_nuclei_template_value_with_a_comma_is_refused(ctx):
    """F8: nuclei splits -t on commas, so `a.yaml,/tmp/x.yaml` names a template outside the tree."""
    from scanengine.grammar import GRAMMARS, Refused
    import pytest
    with pytest.raises(Refused):
        GRAMMARS["nuclei"].vet(["-u", "http://192.0.2.5:80", "-t", "http/a.yaml,/tmp/x.yaml"], ctx)



@pytest.mark.parametrize("value", ["http/cves/2020/CVE-2020-00*.yaml", "http/cves/2020/*", "http/?.yaml", "http/[ab].yaml"])
def test_a_nuclei_template_value_with_a_glob_is_refused(ctx, value):
    """NEXT 352 safety final MIN-2: nuclei globs a -t holding `*`, so one value could name a listed file the belt never
    saw; `?` and `[` too (no template path holds any of them)."""
    from scanengine.grammar import GRAMMARS, Refused
    with pytest.raises(Refused, match="glob"):
        GRAMMARS["nuclei"].vet(["-u", "http://192.0.2.5:80", "-t", value], ctx)


# --- SPEC 353-S2 v2: --nodns min is forced on every testssl call, single and mass; the caller never gives it ------------

def test_353s2_nodns_min_is_forced_once_on_every_testssl_call_and_never_taken_from_the_caller(ctx):
    """testssl.sh 3.2.5 looks up the PTR of every target (lets_roll -> determine_rdns) and, with --server-defaults, walks DNS
    CAA records label by label; `--nodns min` stops both and is allowed with `--ip one` (only `none` is fatal there). It is the
    guard's: in forced_before, so every call, the mass parent included (its children inherit the parent's options), carries
    it once, before the caller's options; a caller's --nodns in any spelling is refused (the REFUSED table)."""
    assert GRAMMARS["testssl"].forced_before == ("--warnings", "batch", "--connect-timeout", "10",
                                                 "--openssl-timeout", "10", "--nodns", "min")
    assert "--nodns" not in GRAMMARS["testssl"].valued and "--nodns" not in GRAMMARS["testssl"].bare
    for args in (["--quiet", "--jsonfile", "tls/a.json", "192.0.2.5:443"],
                 ["--quiet", "--jsonfile", "tls/a.json", "--protocols", "--vulnerable", "--server-defaults",
                  "192.0.2.5:443"]):
        final, _ = GRAMMARS["testssl"].vet(args, ctx)
        assert final.count("--nodns") == 1 and final[final.index("--nodns") + 1] == "min"
        assert final.index("--nodns") < final.index("--quiet")
    path = write_mass_targets(ctx, mass_line("192.0.2.5:443", None, ctx) + "\n")
    final, _ = GRAMMARS["testssl-mass"].vet(mass_args(path), ctx)
    assert final.count("--nodns") == 1 and final[final.index("--nodns") + 1] == "min"
    assert final.index("--nodns") < final.index("--file")


@pytest.mark.parametrize("extra", [["--nodns", "min"], ["--nodns", "none"], ["--nodns=min"], ["-n", "min"],
                                   ["--server-defaults"], ["-S"], ["--server_defaults"]])
def test_353s2_the_mass_parent_takes_no_nodns_and_no_cert_read_from_the_caller(ctx, extra):
    """The mass parent's argv is `--quiet --file F --mode parallel` only: a --nodns (forced already) or a cert read on the
    parent (it would reach every child) is refused; the cert read rides a targets-file line, one target at a time."""
    path = write_mass_targets(ctx, mass_line("192.0.2.5:443", None, ctx) + "\n")
    with pytest.raises(Refused):
        GRAMMARS["testssl-mass"].vet([*mass_args(path), *extra], ctx)
