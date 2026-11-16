import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, Ctx, Refused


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
    assert final == ["-host", "192.0.2.5", "-c", "25", "-retries", "1"]
    final, _ = GRAMMARS["httpx"].vet(["-u", "http://192.0.2.5"], ctx)
    assert final == ["-u", "http://192.0.2.5"]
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
    assert final[:8] == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout",
                         "10", "--ip", "one"]
    assert final[8:] == ["--quiet", "--jsonfile", str((ctx.run_dir / "tls/a.json").resolve()),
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
        assert final[:8] == ["--warnings", "batch", "--connect-timeout", "10", "--openssl-timeout",
                             "10", "--ip", "one"]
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
