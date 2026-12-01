import pytest

from helpers import make_scope
from scanengine.grammar import GRAMMARS, NMAP_SCRIPTS, NUCLEI_EXCLUDED_TAGS, Ctx, Refused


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


@pytest.mark.parametrize("args", [
    ["--max-rate", "300", "192.0.2.5"],
    ["--max-rate", "100000", "192.0.2.5"],
    ["--max-rate=300", "192.0.2.5"],
    ["-max-rate", "300", "192.0.2.5"],          # nmap reads long options with one dash too
    ["--max-hostgroup", "64", "192.0.2.5"],
    ["--max-hostgroup=4096", "192.0.2.5"],
    ["--min-hostgroup", "256", "192.0.2.5"],
    ["--max-parallelism", "1000", "192.0.2.5"],
])
def test_nmap_rate_and_hostgroup_are_the_guards_to_give(args, ctx):
    """SAFE2: --max-rate and --max-hostgroup are injected by the guard from the run's port_rate
    (tests/test_guard.py), so the grammar has neither and a caller can pass no copy, in any
    spelling; the grammar's own output stays -T3 and nothing louder."""
    with pytest.raises(Refused):
        vet("nmap", args, ctx)
    final, _ = vet("nmap", ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5"], ctx)
    assert final == ["-sT", "-Pn", "-n", "-p", "22", "192.0.2.5", "-T3"]


def test_nmap_script_default_without_external_allowed(ctx):
    final, _ = vet("nmap", ["-sV", "--script", NMAP_SCRIPTS, "-p", "22,80,443", "192.0.2.5"], ctx)
    assert final[:3] == ["-sV", "--script", "default and not external and not ftp-bounce"]


NSE_CATEGORIES = ["auth", "broadcast", "brute", "default", "discovery", "dos", "exploit", "external",
                  "fuzzer", "info", "intrusive", "malware", "safe", "version", "vuln"]


@pytest.mark.parametrize("value", [
    *NSE_CATEGORIES, "all", "default or external", "default,external", "default and not external",
    "default and not external or external", "default and not intrusive", "ftp-bounce",
    "DEFAULT AND NOT EXTERNAL AND NOT FTP-BOUNCE", " default and not external and not ftp-bounce",
    "default and not external and not ftp-bounce ", "default  and not external and not ftp-bounce"])
def test_nmap_script_sets_with_external_refused(value, ctx):
    """NMAP-NOEXT-25N + NMAP-NOEXT-2 (Swayam 25 Nov): `default` alone includes the `external` category
    (http-open-proxy, socks-open-proxy on nmap 7.993: they make the target fetch an outside site and
    the SOCKS one resolves it from the scanner) and ftp-bounce (resolves scanme.nmap.org from the
    scanner, then bounces a PORT command at it). Only the one exact set is accepted: no category, no
    case or whitespace variant."""
    with pytest.raises(Refused):
        vet("nmap", ["-sV", "--script", value, "-p", "22", "192.0.2.5"], ctx)


@pytest.mark.parametrize("args", [
    ["-sS", "192.0.2.5"],                          # SYN: dropped 14 Nov, no stage passed it
    ["-sU", "--top-ports", "20", "192.0.2.5"],     # UDP: same, and no ceiling was ever set for it
    ["--dns-servers", "192.0.2.53", "192.0.2.5"],  # every stage passes -n: nothing to resolve
])
def test_nmap_dropped_options_refused(args, ctx):
    """-sS/-sU/--dns-servers left the grammar with audit 6: an option no stage uses is a surface no
    ceiling review has ever covered, and a stage picking SYN or UDP later must be a grammar change."""
    with pytest.raises(Refused):
        vet("nmap", args, ctx)


def test_a_valued_flag_given_twice_is_refused(ctx):
    """Audit 11: two copies of a valued flag mean two values, one silently winning, with both in
    the audit record — so only a grammar that says the flag is repeatable may carry a second one."""
    for tool, args in [
            ("nmap", ["-sT", "-oX", "a.xml", "-oX", "b.xml", "192.0.2.5"]),
            ("nmap", ["-p", "22", "-p", "80", "192.0.2.5"]),
            ("nmap", ["-sT", "--top-ports", "100", "--top-ports", "1000", "192.0.2.5"]),
            ("naabu", ["-host", "192.0.2.5", "-host", "192.0.2.6"]),
            ("httpx", ["-u", "http://192.0.2.5", "-o", "a.json", "-o", "b.json"]),
            ("nxc", ["smb", "192.0.2.5", "-t", "4", "-t", "32"]),
            ("testssl", ["--jsonfile", "tls/a.json", "--jsonfile", "tls/b.json",
                         "192.0.2.5:443"]),
            ("ssh-audit", ["-p", "22", "-p", "2222", "192.0.2.5"]),
            ("arp-scan", ["-I", "eth0", "-I", "eth1", "192.0.2.5"]),
    ]:
        with pytest.raises(Refused, match="may be given once"):
            vet(tool, args, ctx)


def test_only_a_grammar_that_says_repeatable_repeats_a_valued_flag(ctx):
    """What the web stage really sends: one -u per candidate URL, one -t per template (both are on
    its grammar's repeatable set), and nothing else twice."""
    final, targets = vet("nuclei", ["-u", "http://192.0.2.5", "-u", "https://192.0.2.6:443",
                                    "-t", "http/technologies", "-t", "http/technologies",
                                    "-jle", "nuclei.jsonl"], ctx)
    assert targets == ["http://192.0.2.5", "https://192.0.2.6:443"]
    assert final.count("-t") == 2 and final.count("-u") == 2
    final, targets = vet("httpx", ["-u", "http://192.0.2.5", "-u", "http://192.0.2.6:8080",
                                   "-json", "-o", "httpx.json"], ctx)
    assert targets == ["http://192.0.2.5", "http://192.0.2.6:8080"]
    assert final.count("-u") == 2
    with pytest.raises(Refused, match="may be given once"):
        vet("nuclei", ["-u", "http://192.0.2.5", "-as", "-jle", "a.jsonl", "-jle", "b.jsonl"], ctx)
    # a repeat is refused before its value is ever vetted, so a duplicate cannot smuggle a second
    # template path either: the first -t below is outside the templates dir and the second is fine
    with pytest.raises(Refused):
        vet("nuclei", ["-u", "http://192.0.2.5", "-t", "http/technologies", "-t", "../x",
                       "-as"], ctx)


# ---- target ports (audit 7) ---------------------------------------------------------------
@pytest.mark.parametrize("url", [
    "http://192.0.2.5:0",                 # urlsplit accepts port 0; it is not a port to connect to
    "https://192.0.2.5:0",
    "http://192.0.2.5:65536",             # above the range: urlsplit itself raises, still a Refused
    "http://192.0.2.5:99999",
])
def test_target_url_port_must_be_a_real_port(url, ctx):
    with pytest.raises(Refused):
        vet("nuclei", ["-u", url, "-as"], ctx)


@pytest.mark.parametrize("url", ["http://192.0.2.5:1", "http://192.0.2.5:65535",
                                 "https://192.0.2.5:443", "http://192.0.2.5"])
def test_target_url_accepts_the_whole_port_range(url, ctx):
    vet("nuclei", ["-u", url, "-as"], ctx)


@pytest.mark.parametrize("target", [
    "192.0.2.5:0", "192.0.2.5:65536", "192.0.2.5:", "192.0.2.5:443:80", "192.0.2.5:+443",
    "192.0.2.5:4o3",                 # not digits at all
    "192.0.2.5:٣",              # an Arabic-Indic 3: int() would read it as 3, and 3 is not 443
    "192.0.2.5:²",             # str.isdigit() is True for this one and int() raises on it
])
def test_target_hostport_refuses_anything_that_is_not_ascii_digits(target, ctx):
    """A port that is not plain ASCII digits is an audited Refused, never the ValueError int()
    raises, which the pipeline would report as a stage `failed: ValueError: …` (audit 7)."""
    with pytest.raises(Refused):
        vet("testssl", ["--quiet", "--jsonfile", "tls/a.json", target], ctx)


def test_target_hostport_still_accepts_a_real_port(ctx):
    final, targets = vet("testssl", ["--quiet", "--jsonfile", "tls/a.json", "192.0.2.5:8443"], ctx)
    assert targets == ["192.0.2.5:8443"] and final[-1] == "192.0.2.5:8443"
def test_nuclei_forced_flags_appended(ctx):
    final, targets = vet("nuclei", ["-u", "http://192.0.2.5:80", "-t", "http/technologies",
                                    "-jle", "nuclei.jsonl"], ctx)
    assert targets == ["http://192.0.2.5:80"]
    tail = final[-7:]       # NEXT 110 F6: -ept dns,whois too (nuclei's own public resolvers would carry the scanned IPs out)
    # NEXT 118 S1: javascript too (a JS template can open any socket); the redirect flags are the guard's (guard.py)
    # NEXT 361: -omit-raw (a hit's raw request + response would keep what the device returned in the run folder)
    assert tail == ["-etags", NUCLEI_EXCLUDED_TAGS, "-ni", "-duc", "-ept", "dns,whois,javascript", "-omit-raw"]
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


# No ProjectDiscovery tool may call home from a client network: each one's update-server check is
# switched off by the grammar, as nuclei's already was and as the version probes do (tools.py:28-30).
# Found 25 Nov (GIVEUP-1 Task 0, builder R): httpx printed "Current httpx version ... (latest)",
# and neither httpx nor naabu had -duc forced.
def test_naabu_forces_disable_update_check(ctx):
    final, _ = vet("naabu", ["-host", "192.0.2.5", "-top-ports", "100", "-json", "-silent", "-nc",
                             "-o", "naabu.json", "-s", "c"], ctx)
    assert "-duc" in final


def test_httpx_forces_disable_update_check(ctx):
    final, _ = vet("httpx", ["-u", "http://192.0.2.5:80", "-json", "-silent", "-nc", "-o", "httpx.json"], ctx)
    assert "-duc" in final


@pytest.mark.parametrize("tool", ["naabu", "httpx"])
def test_a_caller_cannot_pass_disable_update_check_itself(ctx, tool):
    """-duc is forced, so it is not a caller flag: a caller copy is refused like any unknown flag
    (the forced copy is the only one, appended by the guard)."""
    args = (["-host", "192.0.2.5", "-top-ports", "100", "-o", "naabu.json"] if tool == "naabu"
            else ["-u", "http://192.0.2.5:80", "-o", "httpx.json"])
    with pytest.raises(Refused):
        vet(tool, [*args, "-duc"], ctx)


def test_naabu_with_disable_update_check_is_still_a_shallow_probe():
    """-duc must not turn naabu's port listing into a deep probe, or the guard would refuse it on a
    fragile host (scope.fragile: only discovery and port listing may touch one)."""
    from scanengine.grammar import probe_depth
    assert probe_depth("naabu", ["-host", "192.0.2.5", "-top-ports", "100", "-c", "25", "-retries", "1",
                                 "-duc", "-rate", "300"]) == "shallow"


@pytest.mark.parametrize("flag", ["-fr", "-follow-redirects", "-dr", "-mr", "-fhr"])
def test_nuclei_redirect_flags_are_the_guards_and_callers_cannot_pass_them(ctx, flag):
    """NEXT 118: `-fr` follows redirects to ANY host (offline test), and `-fr -fhr` together make nuclei exit: the one
    forced `-fhr` stays the only redirect setting."""
    args = ["-u", "http://192.0.2.5:80", "-as", flag] + (["3"] if flag == "-mr" else [])
    with pytest.raises(Refused):
        vet("nuclei", args, ctx)


def test_nuclei_output_cannot_be_written_into_the_pinned_tool_config(ctx):
    """NEXT 130 (5): .tool-config holds the exclusion list and the tools' pinned config; no output path may name it."""
    with pytest.raises(Refused, match="pinned"):
        vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-jle", ".tool-config/outside-fetch.list"], ctx)
    with pytest.raises(Refused, match="pinned"):
        vet("nuclei", ["-u", "http://192.0.2.5:80", "-as", "-jle", ".tool-config/nuclei/config.yaml"], ctx)
