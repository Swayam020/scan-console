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
    ("nxc", ["smb", "192.0.2.5", "192.0.2.6"]),
    ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json", "192.0.2.5:443"]),
    ("ssh-audit", ["-j", "-p", "2222", "192.0.2.5"]),
]


@pytest.mark.parametrize("tool,args", ALLOWED)
def test_allowed(tool, args, ctx):
    final, targets = GRAMMARS[tool].vet(args, ctx)
    assert targets


def test_naabu_and_httpx_rates_forced(ctx):
    final, _ = GRAMMARS["naabu"].vet(["-host", "192.0.2.5"], ctx)
    assert final[-6:] == ["-rate", "300", "-c", "25", "-retries", "1"]
    final, _ = GRAMMARS["httpx"].vet(["-u", "http://192.0.2.5"], ctx)
    assert final[-4:] == ["-rl", "50", "-t", "10"]


REFUSED = [
    ("arp-scan", ["--localnet"]),                       # whole subnet incl. denied hosts
    ("arp-scan", ["192.0.2.1"]),
    ("naabu", ["-host", "192.0.2.5,198.51.100.5"]),
    ("naabu", ["-l", "hosts.txt"]),
    ("naabu", ["-host", "192.0.2.5", "-rate", "100000"]),
    ("httpx", ["-l", "urls.txt"]),
    ("httpx", ["-u", "http://192.0.2.5", "-path", "/admin"]),
    ("nxc", ["smb", "192.0.2.5", "-u", "admin", "-p", "x"]),   # no credentials, ever
    ("nxc", ["smb", "192.0.2.5", "-M", "lsassy"]),             # no modules
    ("nxc", ["smb", "192.0.2.5", "--shares"]),
    ("nxc", ["ldap", "192.0.2.5"]),                            # only smb
    ("nxc", ["192.0.2.5"]),
    ("testssl", ["192.0.2.5:99999"]),
    ("testssl", ["--jsonfile", "/tmp/x.json", "192.0.2.5:443"]),
    ("ssh-audit", ["198.51.100.5"]),
    ("ssh-audit", ["-p", "0", "192.0.2.5"]),
]


@pytest.mark.parametrize("tool,args", REFUSED)
def test_refused(tool, args, ctx):
    with pytest.raises(Refused):
        GRAMMARS[tool].vet(args, ctx)
