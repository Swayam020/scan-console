import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, NUCLEI_EXCLUDED_TAGS, Ctx, Refused


@pytest.fixture
def ctx(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (tmp_path / "tpl" / "http" / "technologies").mkdir(parents=True)
    return Ctx(make_scope(["192.0.2.0/24"], deny=["192.0.2.1/32"]), run, tmp_path / "tpl")


def vet(tool, args, ctx):
    return GRAMMARS[tool].vet(args, ctx)


# ---- nmap -------------------------------------------------------------------------------
def test_nmap_allowed_call_forces_t3_and_resolves_output(ctx):
    final, targets = vet("nmap", ["-sT", "-Pn", "-n", "--top-ports", "100", "-oX", "ports.xml",
                                  "192.0.2.5", "192.0.2.6"], ctx)
    assert final[-1] == "-T3"
    assert str((ctx.run_dir / "ports.xml").resolve()) in final
    assert targets == ["192.0.2.5", "192.0.2.6"]


@pytest.mark.parametrize("args", [
    ["-sT", "192.0.2.5-6"],                 # nmap range syntax
    ["-sT", "3221225989"],                  # integer form of 192.0.2.5
    ["-iL", "targets.txt"],
    ["-iR", "5"],
    ["-T5", "192.0.2.5"],
    ["-T", "5", "192.0.2.5"],
    ["-Tinsane", "192.0.2.5"],
    ["--min-rate=999", "192.0.2.5"],
    ["--min-rate", "999", "192.0.2.5"],
    ["--script", "vuln", "192.0.2.5"],
    ["--script", "safe,exploit", "192.0.2.5"],
    ["--script=default", "192.0.2.5"],
    ["-oN", "out.txt", "192.0.2.5"],
    ["-oX", "../../audit.jsonl", "192.0.2.5"],
    ["-oX", "/tmp/x.xml", "192.0.2.5"],
    ["-sT", "192.0.2.1"],                   # denied
    ["-sT", "198.51.100.5"],                # outside allow
    ["-sT", "192.0.2.0/24"],                # CIDR not accepted, only literal IPs
    ["-sT", "host.example"],
    ["-A", "192.0.2.5"],
    ["-oX", "-oN", "192.0.2.5"],            # a flag smuggled in as a value
    ["-sT"],                                # no target
])
def test_nmap_refusals(args, ctx):
    with pytest.raises(Refused):
        vet("nmap", args, ctx)


def test_nmap_script_default_and_dns_server_allowed(ctx):
    final, _ = vet("nmap", ["-sV", "--script", "default", "--dns-servers", "192.0.2.53",
                            "-p", "22,80,443", "192.0.2.5"], ctx)
    assert final[:2] == ["-sV", "--script"]


# ---- nuclei -----------------------------------------------------------------------------
def test_nuclei_forced_flags_appended(ctx):
    final, targets = vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", "http/technologies",
                                    "-jle", "nuclei.jsonl"], ctx)
    assert targets == ["http://192.0.2.5:80"]
    tail = final[-4:]
    assert tail == ["-etags", NUCLEI_EXCLUDED_TAGS, "-ni", "-duc"]
    assert "-rl" not in final and "-c" not in final


def test_nuclei_rate_and_per_host_flags_refused(ctx):
    """-rl/-c are injected by the guard, never accepted from a caller. v3.11.1's
    -per-host-rate-limit would unlimit the global cap, so it is refused too."""
    for extra in (["-rl", "50"], ["-c", "10"], ["-rl", "9999"], ["-c", "25"],
                  ["-per-host-rate-limit"], ["-bs", "25"]):
        with pytest.raises(Refused):
            vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", *extra], ctx)


def test_nuclei_automatic_scan_allowed_without_t(ctx):
    vet("nuclei", ["-u", "https://192.0.2.5:443", "-as"], ctx)


@pytest.mark.parametrize("args", [
    ["-u", "http://198.51.100.5", "-as"],
    ["-u", "http://192.0.2.1", "-as"],                 # denied host
    ["-u", "http://3221225989", "-as"],
    ["-u", "http://192.0.2.5@198.51.100.5", "-as"],
    ["-u", "http://[::1]", "-as"],
    ["-u", "http://192.0.2.05", "-as"],
    ["-u", "http://192.0.2.5/admin", "-as"],          # no paths
    ["-u", "ftp://192.0.2.5", "-as"],
    ["-u", "192.0.2.5", "-as"],
    ["-l", "targets.txt", "-as"],
    ["-u", "http://192.0.2.5", "-as", "-rl", "9999"],
    ["-u", "http://192.0.2.5", "-t", "../../../etc"],
    ["-u", "http://192.0.2.5", "-as", "-jle", "/tmp/x.jsonl"],
    ["-u", "http://192.0.2.5"],                        # neither -t nor -as
    ["-u", "http://192.0.2.5", "-as", "-tags", "cve"],
    ["-u", "http://192.0.2.5", "-as", "-code"],
    ["-u", "http://192.0.2.5", "-as", "-iserver", "oast.example"],
    ["-u", "http://192.0.2.5", "-t", "-o"],
    ["-u", "http://192.0.2.5]", "-as"],
    ["-u", "http://[192.0.2.5", "-as"],
    ["-u", "http://[::1", "-as"],
])
def test_nuclei_refusals(args, ctx):
    with pytest.raises(Refused):
        vet("nuclei", args, ctx)
