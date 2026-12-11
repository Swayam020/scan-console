import json
import shutil
from pathlib import Path

import pytest

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, xhost, xport, xscript
from scanengine import autofragile, rules
from scanengine.stages import discover, ports, versions, web

CONFIG = Path(__file__).resolve().parents[1] / "config"
# the auto-fragile signature ports every profile's extra call lists since Z0 Z3 (RZ-4)
SIG = autofragile.signature_ports(rules.load_layers(CONFIG / "rules.yml", None))
SIG_P = ",".join(map(str, SIG))


@pytest.fixture(autouse=True)
def product_rules(tmp_path):
    """make_ctx uses the run folder as config_dir; the ports stage reads rules.yml there (Z3), and
    without it fails closed. No other stage reads config_dir."""
    shutil.copy(CONFIG / "rules.yml", tmp_path / "rules.yml")


def read(run_dir, name):
    return json.loads((run_dir / name).read_text())


def naabu_sig_argv(hosts, listed=SIG_P, scan="c"):
    """The extra naabu call every profile but `full` makes since Z3 (AI ports first, then SIG)."""
    return ["-host", hosts, "-p", listed, "-s", scan, "-json", "-silent", "-nc",
            "-o", "naabu-extra.json"]


def nmap_sig_argv(hosts, listed=SIG_P):
    """The no-naabu extra call, `full` included since Z3."""
    return ["-sT", "-Pn", "-n", "-p", listed, "--max-retries", "1", "--stats-every", "30s",
            *hosts, "-oX", "ports-extra.xml"]


def test_discover_merges_tcp_and_arp(tmp_path):
    xml = nmap_xml(xhost("192.0.2.2"), xhost("192.0.2.3", state="down"))
    guard = FakeGuard(tmp_path, {"discover.xml": xml})
    neigh = "192.0.2.3 dev eth0 lladdr aa:bb:cc:00:00:03 STALE\n"
    result = discover.run(make_ctx(tmp_path, guard, neigh=neigh))
    tool, args = guard.calls[0]
    assert tool == "nmap" and args[:2] == ["-sn", "-n"]
    assert "192.0.2.1" not in args and "192.0.2.6" not in args   # denied, and self
    assert read(tmp_path, "hosts.json") == [
        {"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"},
        {"ip": "192.0.2.3", "mac": "aa:bb:cc:00:00:03", "seen_by": "arp"}]
    # no ping in this context's tools either, and the stage records that instead of nothing at all
    assert result.counts == {"targets": 4, "live": 2, "tcp": 1, "arp_only": 1, "cache_checked": False,
                             "cache_not_answering": 0, "arp_scan": "missing", "ping": "missing"}   # NEXT 301: no arp-scan, cache kept


def test_discover_tool_failure_is_failed(tmp_path):
    result = discover.run(make_ctx(tmp_path, FakeGuard(tmp_path, rc=1)))
    assert result.state == "failed" and "exited 1" in result.reason


def test_ports_uses_profile_top_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}]))
    # SFH-9D ST7: the signature-port call (Z3) writes its ports-extra.xml even when it finds nothing, as a real nmap does
    # (a missing file after a 0 exit is a failed call now, tests/test_ports_signature.py)
    guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))),
                                 "ports-extra.xml": nmap_xml()})
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000}))
    args = guard.calls[0][1]
    assert args[args.index("--top-ports") + 1] == "1000"
    assert read(tmp_path, "ports.json")["192.0.2.2"][0]["port"] == 22
    # the signature-port call found nothing
    assert result.counts == {"hosts": 1, "with_open": 1, "open_ports": 1, "scanner": "nmap",
                             "extra_ports": 0}


def test_versions_skips_fragile_and_portless(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps({
        "192.0.2.2": [{"port": 445}], "192.0.2.3": [{"port": 554}], "192.0.2.4": []}))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(445, "microsoft-ds"),
                         hostscripts=xscript("smb2-security-mode", "Message signing enabled but not required")))
    guard = FakeGuard(tmp_path, {"versions.xml": xml})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.3/32"])
    result = versions.run(make_ctx(tmp_path, guard, scope=scope))
    args = guard.calls[0][1]
    assert "192.0.2.3" not in args and "192.0.2.4" not in args
    assert args[args.index("-p") + 1] == "445"
    assert args[args.index("--script") + 1] == "default and not external and not ftp-bounce"   # NMAP-NOEXT-25N
    assert "smb2-security-mode" in read(tmp_path, "versions.json")["192.0.2.2"]["hostscripts"]
    assert result.counts == {"probed": 1, "fragile_skipped": 1}


def test_web_urls_choose_scheme_and_skip_non_web():
    v = {"192.0.2.2": {"ports": [
        {"port": 443, "service": "https", "scripts": {"ssl-cert": "x"}},
        {"port": 80, "service": "http", "scripts": {}},
        {"port": 5357, "service": "http", "scripts": {}},
        {"port": 3389, "service": "ms-wbt-server", "scripts": {"ssl-cert": "x"}},
        {"port": 3000, "service": "ppp", "scripts": {}}], "hostscripts": {}}}
    assert web.web_urls(v) == ["https://192.0.2.2:443", "http://192.0.2.2:80", "http://192.0.2.2:3000"]


def test_web_skipped_when_profile_has_no_nuclei(tmp_path):
    assert web.run(make_ctx(tmp_path, profile={"nuclei": False})).state == "skipped"


def test_web_does_not_probe_fragile_hosts(tmp_path):
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.2": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}},
        "192.0.2.4": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}}}))
    guard = FakeGuard(tmp_path)
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.4/32"])
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}, scope=scope))
    args = guard.calls[0][1]
    assert "http://192.0.2.2:80" in args and "http://192.0.2.4:80" not in args
    assert result.counts["urls"] == 1 and result.counts["findings"] == 0
    assert result.counts["pass_b_total_requests"] == "not available"
    assert "eta_s" not in result.counts


# --- ports via naabu, then nmap on the open ports only (M5 Task 2) ---------------------------
from helpers import tool_infos, vet_calls                          # noqa: E402

LIVE = [{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in ("192.0.2.2", "192.0.2.3", "192.0.2.4")]


def naabu_line(ip, port):
    return json.dumps({"ip": ip, "port": port, "protocol": "tcp", "tls": False,
                       "timestamp": "2026-11-13T10:01:02+05:30"}) + "\n"


def naabu_then_nmap(tmp_path, found, naabu_rc=0, xml=None):
    """Plays naabu (writes `found` as its -o file, or nothing when found is None) and then nmap."""
    def handler(tool, args, log):
        if tool == "naabu":
            if found is not None:
                (tmp_path / "naabu.json").write_text("".join(naabu_line(*f) for f in found))
            return naabu_rc
        (tmp_path / "ports.xml").write_text(xml or nmap_xml())
        return 0
    return FakeGuard(tmp_path, handler=handler)


def test_ports_naabu_then_nmap_on_the_union_of_open_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(445, "microsoft-ds")),
                   xhost("192.0.2.3", ports=xport(443, "https")))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 445), ("192.0.2.2", 22),
                                       ("192.0.2.3", 443)], xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.calls == [
        ("naabu", ["-host", "192.0.2.2,192.0.2.3,192.0.2.4", "-top-ports", "1000", "-s", "c",
                   "-json", "-silent", "-nc", "-o", "naabu.json"]),
        ("naabu", naabu_sig_argv("192.0.2.2,192.0.2.3,192.0.2.4")),     # the signature ports (Z3)
        # only hosts with an open port, only the ports naabu saw anywhere
        ("nmap", ["-sT", "-Pn", "-n", "-p", "22,443,445", "--max-retries", "1",
                  "--stats-every", "30s", "192.0.2.2", "192.0.2.3", "-oX", "ports.xml"])]
    assert guard.logs == ["naabu.log", "naabu-extra.log", "ports.log"]
    vet_calls(guard)
    saved = read(tmp_path, "ports.json")
    assert [p["port"] for p in saved["192.0.2.2"]] == [22, 445]
    assert saved["192.0.2.4"] == []                  # live, nothing open: still listed, as in M1
    assert result.state == "done"
    assert result.counts == {"hosts": 3, "with_open": 2, "open_ports": 3,
                             "scanner": "naabu+nmap", "unparsed": 0, "extra_ports": 0}


def test_ports_naabu_syn_scans_only_when_privileged(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 22)],
                            xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                       tools=tool_infos("nmap", "naabu", privileged=("naabu",))))
    args = guard.calls[0][1]
    assert args[args.index("-s") + 1] == "s" and args[args.index("-top-ports") + 1] == "100"
    assert guard.calls[1] == ("naabu", naabu_sig_argv("192.0.2.2", scan="s"))   # Z3, SYN too
    # nmap with file caps alone still needs --privileged for -sS, which the grammar never allows;
    # the confirmation touches only known-open ports, so a connect scan costs nothing there
    assert guard.calls[2][1][0] == "-sT"


def test_ports_full_profile_hands_naabu_the_full_range(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_then_nmap(tmp_path, [])
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full"},
                       tools=tool_infos("nmap", "naabu")))
    args = guard.calls[0][1]
    assert args[args.index("-top-ports") + 1] == "full"
    vet_calls(guard)


def test_ports_nothing_open_anywhere_skips_nmap_and_is_done(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:2]))
    guard = naabu_then_nmap(tmp_path, None)          # naabu writes no file when nothing is open
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "naabu"]    # top N, then the signature ports
    assert read(tmp_path, "ports.json") == {"192.0.2.2": [], "192.0.2.3": []}
    assert result.state == "done"
    assert result.counts == {"hosts": 2, "with_open": 0, "open_ports": 0,
                             "scanner": "naabu+nmap", "unparsed": 0, "extra_ports": 0}


def test_ports_naabu_failure_is_failed_and_nmap_never_runs(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 22)], naabu_rc=1)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap", "naabu")))
    assert result.state == "failed" and "naabu exited 1" in result.reason
    assert [t for t, _ in guard.calls] == ["naabu"]


def test_ports_naabu_answers_for_its_own_targets_only(tmp_path):
    # an address naabu never got (or a torn line) is never handed on to nmap
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 22), ("192.0.2.9", 80)],
                            xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                       tools=tool_infos("nmap", "naabu")))
    nmap_args = guard.calls[2][1]          # after the top-N and the signature-port naabu calls
    assert guard.calls[2][0] == "nmap"
    assert "192.0.2.9" not in nmap_args and nmap_args[nmap_args.index("-p") + 1] == "22"


def m1_ports_argv(top):
    return ["-sT", "-Pn", "-n", "--top-ports", top, "--max-retries", "1", "--stats-every", "30s",
            "192.0.2.2", "-oX", "ports.xml"]


def test_ports_without_naabu_is_the_m1_nmap_scan(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    for infos in (tool_infos("nmap"), tool_infos("nmap", rejected=("naabu",))):
        guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))})
        result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000}, tools=infos))
        assert guard.calls == [("nmap", m1_ports_argv("1000")),
                               ("nmap", nmap_sig_argv(["192.0.2.2"]))]    # the signature ports (Z3)
        assert result.counts["scanner"] == "nmap"


def test_ports_without_naabu_caps_the_full_profile_at_the_top_1000(tmp_path):
    # an unprivileged nmap connect scan of all 65535 ports on a /24 is the 12 Nov stall times 65
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2"))})
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full"},
                                tools=tool_infos("nmap")))
    # capped at the top 1000, so `full` here lists the signature ports too (Z3)
    assert guard.calls == [("nmap", m1_ports_argv("1000")), ("nmap", nmap_sig_argv(["192.0.2.2"]))]
    vet_calls(guard)
    assert result.counts["capped"] == "full range needs naabu; nmap scanned the top 1000"


def test_profiles_raise_top_ports_with_naabu():
    import yaml
    from pathlib import Path
    profiles = yaml.safe_load((Path(ports.__file__).parents[2] / "config" / "profiles.yml").read_text())
    assert [profiles[p]["top_ports"] for p in ("quick", "standard", "full")] == [100, 1000, "full"]


# --- discover with arp-scan when it can run (M5 Task 3) ------------------------------------
ON_LINK = "3: eth0    inet 192.0.2.6/24 brd 192.0.2.255 scope global eth0\n"


def sweep_then_arp(tmp_path, up=(), arp="", arp_rc=0):
    def handler(tool, args, log):
        if tool == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(*(xhost(ip) for ip in up)))
            return 0
        (tmp_path / log).write_text(arp)                  # arp-scan prints to stdout -> its log
        return arp_rc
    return FakeGuard(tmp_path, handler=handler)


def test_discover_arp_scans_every_in_scope_target_on_the_scanner_interface(tmp_path):
    guard = sweep_then_arp(tmp_path)
    result = discover.run(make_ctx(tmp_path, guard, addrs=ON_LINK,
                                   tools=tool_infos("nmap", "arp-scan", privileged=("arp-scan",))))
    assert guard.calls[1] == ("arp-scan", ["--plain", "--quiet", "-I", "eth0", "192.0.2.2",
                                           "192.0.2.3", "192.0.2.4", "192.0.2.5"])
    assert guard.logs[1] == "arp.txt"
    vet_calls(guard)                                     # explicit targets, never --localnet
    assert result.counts["arp_scan"] == "used"


def test_discover_merges_the_sweep_arp_scan_and_the_kernel_table(tmp_path):
    guard = sweep_then_arp(tmp_path, up=("192.0.2.2",),
                           arp="192.0.2.2\t00:11:22:33:44:02\n192.0.2.3\t00:11:22:33:44:03\n"
                               "192.0.2.200\t00:11:22:33:44:c8\n")      # not a target: ignored
    neigh = ("192.0.2.4 dev eth0 lladdr aa:bb:cc:00:00:04 REACHABLE\n"
             "192.0.2.3 dev eth0 lladdr aa:bb:cc:00:00:03 STALE\n")
    result = discover.run(make_ctx(tmp_path, guard, neigh=neigh, addrs=ON_LINK,
                                   tools=tool_infos("nmap", "arp-scan", privileged=("arp-scan",))))
    assert read(tmp_path, "hosts.json") == [
        {"ip": "192.0.2.2", "mac": "00:11:22:33:44:02", "seen_by": "tcp+arp"},
        {"ip": "192.0.2.3", "mac": "00:11:22:33:44:03", "seen_by": "arp"},   # the fresh reply wins
        {"ip": "192.0.2.4", "mac": "aa:bb:cc:00:00:04", "seen_by": "arp"}]
    assert result.counts == {"targets": 4, "live": 3, "tcp": 1, "arp_only": 2, "arp_scan": "used",
                             "cache_checked": True, "cache_not_answering": 0,     # NEXT 301: .4 REACHABLE, .3 answered
                             "ping": "missing"}          # no ping in this context's tools


def test_discover_without_arp_scan_says_why(tmp_path):
    cases = [(tool_infos("nmap", "arp-scan"), ON_LINK, "not privileged"),
             (tool_infos("nmap"), ON_LINK, "missing"),
             (tool_infos("nmap", rejected=("arp-scan",)), ON_LINK, "rejected"),
             # the scanner sits on another subnet: ARP cannot cross a router
             (tool_infos("nmap", "arp-scan", privileged=("arp-scan",)),
              "3: eth0    inet 198.51.100.6/24 scope global eth0\n", "off-link"),
             # the scanner address is on no interface the table lists: never guess one
             (tool_infos("nmap", "arp-scan", privileged=("arp-scan",)), "", "off-link")]
    for infos, addrs, why in cases:
        guard = sweep_then_arp(tmp_path)
        result = discover.run(make_ctx(tmp_path, guard, addrs=addrs, tools=infos))
        assert [t for t, _ in guard.calls] == ["nmap"], why
        assert result.counts["arp_scan"] == why


def test_the_arp_decision_does_not_widen_a_range_with_host_bits(tmp_path):
    """ONE-LIST #12: `run` refuses a range with host bits before a stage starts
    (`scanengine/cli.py:cmd_run`), so the ARP decision is the second line of defence rather than the
    first. A loose parse reads 192.0.2.5/28 as 192.0.2.0/28, finds it on this scanner's own /24 and
    puts arp-scan on eth0 for a range nobody named; a range that is not a network address is no
    range to sit on, and a real one still is."""
    guard = sweep_then_arp(tmp_path)
    infos = tool_infos("nmap", "arp-scan", privileged=("arp-scan",))
    ctx = make_ctx(tmp_path, guard, addrs=ON_LINK, tools=infos, target_range="192.0.2.5/28")
    assert discover._on_link_iface(ctx) is None
    assert discover._on_link_iface(make_ctx(tmp_path, guard, addrs=ON_LINK,
                                            tools=infos)) == "eth0"


def test_discover_a_failed_arp_scan_leaves_the_sweep_standing(tmp_path):
    guard = sweep_then_arp(tmp_path, up=("192.0.2.2",), arp="arp-scan: pcap error\n", arp_rc=1)
    result = discover.run(make_ctx(tmp_path, guard, addrs=ON_LINK,
                                   tools=tool_infos("nmap", "arp-scan", privileged=("arp-scan",))))
    assert result.state == "done" and result.counts["live"] == 1
    assert result.counts["arp_scan"] == "failed: arp-scan exited 1"


def test_a_sweep_that_finds_nobody_says_so(tmp_path):
    """Item 4: a sweep that found nobody is a fact for the run page, not a quiet `done` with a zero
    in a count — the reason line says how many hosts and how the ARP part of the sweep went, the
    one number a reader cannot reconstruct from an empty hosts.json."""
    guard = FakeGuard(tmp_path, {"discover.xml": nmap_xml()})     # nmap ran, nobody answered
    result = discover.run(make_ctx(tmp_path, guard, neigh=""))    # and the kernel table is empty
    assert result.state == "done"
    assert read(tmp_path, "hosts.json") == []
    # the ping count here is `missing` and not `no live hosts`: no binary is decided first, and a
    # run with no ping has no opinion about this range whatever the sweep found
    assert result.counts == {"targets": 4, "live": 0, "tcp": 0, "arp_only": 0, "cache_checked": False,
                             "cache_not_answering": 0, "arp_scan": "missing", "ping": "missing"}
    assert result.reason == f"0 hosts found ({result.counts['arp_scan']})"
    assert result.reason == "0 hosts found (missing)"
    # the same on the arp-scan path: off-link says why nothing could be seen at all
    off_link = discover.run(make_ctx(tmp_path, sweep_then_arp(tmp_path), addrs="",
                                     tools=tool_infos("nmap", "arp-scan",
                                                      privileged=("arp-scan",))))
    assert off_link.state == "done" and off_link.reason == "0 hosts found (off-link)"


# --- smb: unauthenticated NetExec fingerprint (M5 Task 4) ----------------------------------
from helpers import FIXTURES                                       # noqa: E402
from scanengine.stages import smb                                  # noqa: E402

NXC_LOG = (FIXTURES / "m5" / "nxc-smb.log").read_text()


def ports_json(tmp_path, table):
    (tmp_path / "ports.json").write_text(json.dumps(
        {ip: [{"port": p, "proto": "tcp", "service": "", "product": "", "scripts": {},
               "cert_sha1": None} for p in ps] for ip, ps in table.items()}))


def nxc_plays(tmp_path, text=NXC_LOG, rc=0):
    def handler(tool, args, log):
        with open(tmp_path / log, "a") as f:            # the guard appends to the log
            f.write(text)
        return rc
    return FakeGuard(tmp_path, handler=handler)


def test_smb_fingerprints_non_fragile_hosts_with_445_open(tmp_path):
    ports_json(tmp_path, {"192.0.2.10": [88, 445], "192.0.2.11": [445], "192.0.2.12": [445],
                          "192.0.2.13": [139], "192.0.2.40": [445]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
    guard = nxc_plays(tmp_path)
    result = smb.run(make_ctx(tmp_path, guard, scope=scope, tools=tool_infos("nxc")))
    assert guard.calls == [("nxc", ["smb", "192.0.2.10", "192.0.2.11", "192.0.2.12", "-t", "16"])]
    assert guard.logs == ["smb.log"]
    vet_calls(guard, scope=scope)
    saved = read(tmp_path, "smb.json")
    # only the addresses nxc was given: .13 (no 445 here) and the stray .200 are dropped
    assert sorted(saved) == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    assert saved["192.0.2.10"]["dc"] is True and saved["192.0.2.11"]["signing"] is False
    assert result.state == "done"
    assert result.counts == {"hosts": 3, "fingerprinted": 3, "fragile_skipped": 1}
    assert result.reason is None                       # nothing was left unanswered to say so


def test_smb_without_targets_is_done_and_calls_nothing(tmp_path):
    ports_json(tmp_path, {"192.0.2.10": [22], "192.0.2.11": []})
    guard = nxc_plays(tmp_path)
    result = smb.run(make_ctx(tmp_path, guard, tools=tool_infos("nxc")))
    assert guard.calls == [] and result.state == "done" and result.counts["hosts"] == 0
    assert read(tmp_path, "smb.json") == {}


def test_smb_skips_naming_the_tool_when_nxc_cannot_run(tmp_path):
    ports_json(tmp_path, {"192.0.2.10": [445]})
    for infos, why in ((tool_infos("nmap"), "nxc is not installed"),
                       (tool_infos(rejected=("nxc",)), "not nxc: identity check failed")):
        guard = nxc_plays(tmp_path)
        result = smb.run(make_ctx(tmp_path, guard, tools=infos))
        assert guard.calls == [] and result.state == "skipped" and result.reason == why


def test_smb_exit_code_fails_the_stage_only_when_nothing_was_read(tmp_path):
    ports_json(tmp_path, {"192.0.2.10": [445]})
    result = smb.run(make_ctx(tmp_path, nxc_plays(tmp_path, text="boom\n", rc=1),
                              tools=tool_infos("nxc")))
    assert result.state == "failed" and "nxc exited 1" in result.reason
    (tmp_path / "smb.log").unlink()
    result = smb.run(make_ctx(tmp_path, nxc_plays(tmp_path, rc=1), tools=tool_infos("nxc")))
    assert result.state == "done" and result.counts["fingerprinted"] == 1


def test_item15_a_half_answered_smb_pass_says_which_part_was_missing(tmp_path):
    """Item 15: six hosts answering 445, nxc returning lines for four (one timed out, one line was
    torn) — a `done` stage with no reason reads as all six fingerprinted, and the smbv1/signing/DC
    rules match nothing on the two that were not, which is not the same as a host without SMB."""
    ports_json(tmp_path, {"192.0.2.10": [445], "192.0.2.11": [445], "192.0.2.12": [445],
                          "192.0.2.13": [445], "192.0.2.14": [445], "192.0.2.15": [445]})
    guard = nxc_plays(tmp_path)
    result = smb.run(make_ctx(tmp_path, guard, tools=tool_infos("nxc")))
    assert result.state == "done"
    assert result.counts == {"hosts": 6, "fingerprinted": 4, "fragile_skipped": 0}
    assert result.reason == "2 of 6 targets returned nothing"


def test_item15_a_fully_answered_pass_still_has_no_reason(tmp_path):
    ports_json(tmp_path, {"192.0.2.10": [445], "192.0.2.11": [445], "192.0.2.12": [445]})
    result = smb.run(make_ctx(tmp_path, nxc_plays(tmp_path), tools=tool_infos("nxc")))
    assert result.state == "done" and result.reason is None


# --- web: httpx in front of nuclei (M5 Task 5) ---------------------------------------------
HTTPX_FLAGS = ["-json", "-silent", "-nc", "-title", "-tech-detect", "-status-code", "-tls-grab",
               "-web-server", "-irh", "-hash", "sha256", "-o", "httpx.json"]


def test_web_candidates_from_ports_json_when_versions_did_not_run():
    ports_table = {"192.0.2.3": [{"port": 8443}, {"port": 22}],
                   "192.0.2.2": [{"port": 80}, {"port": 443}, {"port": 3389}]}
    assert web.candidate_urls(None, ports_table) == [
        "http://192.0.2.2:80", "https://192.0.2.2:443", "http://192.0.2.2:443",
        "https://192.0.2.3:8443", "http://192.0.2.3:8443"]


def httpx_then_nuclei(tmp_path, httpx_text, nuclei_text=""):
    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text(httpx_text)
            return 0
        out = "nuclei.jsonl"
        if "-jle" in args:
            out = args[args.index("-jle") + 1]
        (tmp_path / out).write_text(nuclei_text)
        return 0
    return FakeGuard(tmp_path, handler=handler)


def test_web_httpx_confirms_and_nuclei_gets_only_confirmed_urls(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80, 443], "192.0.2.3": [8080, 8443], "192.0.2.40": [80]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
    guard = httpx_then_nuclei(tmp_path, (FIXTURES / "m5" / "httpx.json").read_text())
    result = web.run(make_ctx(tmp_path, guard, scope=scope, profile={"nuclei": True},
                              tools=tool_infos("nmap", "nuclei", "httpx")))
    tool, args = guard.calls[0]
    assert tool == "httpx" and guard.logs[0] == "httpx.log"
    assert args == ["-u", "http://192.0.2.2:80", "-u", "https://192.0.2.2:443",
                    "-u", "http://192.0.2.2:443", "-u", "http://192.0.2.3:8080",
                    "-u", "https://192.0.2.3:8443", "-u", "http://192.0.2.3:8443", *HTTPX_FLAGS]
    tool, args = guard.calls[1]                       # the fragile .40 was never a candidate
    assert tool == "nuclei"
    assert [args[i + 1] for i, a in enumerate(args) if a == "-u"] == [
        "http://192.0.2.2:80", "https://192.0.2.2:443", "https://192.0.2.3:8443"]
    assert [t for t, _ in guard.calls] == ["httpx", "nuclei", "nuclei"]
    vet_calls(guard, scope=scope)
    assert result.state == "done"
    assert result.counts["urls"] == 6 and result.counts["confirmed"] == 3
    assert result.counts["unparsed"] == 2 and result.counts["findings"] == 0


def test_web_quick_profile_runs_httpx_only(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    guard = httpx_then_nuclei(tmp_path, (FIXTURES / "m5" / "httpx.json").read_text())
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": False},
                              tools=tool_infos("nmap", "nuclei", "httpx")))
    assert [t for t, _ in guard.calls] == ["httpx"] and result.state == "done"
    assert result.counts == {"urls": 1, "confirmed": 1, "unparsed": 2, "httpx_rows_dropped": 4}


def test_web_publishes_the_httpx_rows_it_dropped(tmp_path):
    """Item 14: httpx answered for four rows of the file that are no web service (a failed probe, a
    port of "abc", a line that is not an object, a torn line); published, or the next run sees
    those services as ones it has never checked."""
    ports_json(tmp_path, {"192.0.2.2": [80, 443], "192.0.2.3": [8080, 8443], "192.0.2.40": [80]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
    guard = httpx_then_nuclei(tmp_path, (FIXTURES / "m5" / "httpx.json").read_text())
    result = web.run(make_ctx(tmp_path, guard, scope=scope, profile={"nuclei": False},
                              tools=tool_infos("nmap", "nuclei", "httpx")))
    assert result.counts["confirmed"] == 3                  # the three services the rows name
    assert result.counts["httpx_rows_dropped"] == 4
    assert result.counts["unparsed"] == 2                   # the unreadable lines, counted alone too


def test_web_says_nothing_about_dropped_rows_when_there_were_none(tmp_path):
    """0 dropped rows is not a fact worth the stage's counts, the way a dropped nuclei line is."""
    ports_json(tmp_path, {"192.0.2.2": [80]})
    row = json.dumps({"url": "http://192.0.2.2:80", "host": "192.0.2.2", "port": "80",
                      "scheme": "http"})
    guard = httpx_then_nuclei(tmp_path, row + "\n")
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": False},
                              tools=tool_infos("nmap", "nuclei", "httpx")))
    assert result.counts == {"urls": 1, "confirmed": 1, "unparsed": 0}


def test_web_nothing_confirmed_means_no_nuclei(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    guard = httpx_then_nuclei(tmp_path, "")
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei", "httpx")))
    assert [t for t, _ in guard.calls] == ["httpx"]
    assert result.counts == {"urls": 1, "confirmed": 0, "unparsed": 0, "findings": 0, "checks": 0}   # NEXT 335: + checks


def test_web_httpx_failure_is_failed(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    result = web.run(make_ctx(tmp_path, FakeGuard(tmp_path, rc=2), profile={"nuclei": True},
                              tools=tool_infos("nuclei", "httpx")))
    assert result.state == "failed" and "httpx exited 2" in result.reason


def test_web_without_httpx_runs_nuclei_on_the_candidates(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    for infos in (tool_infos("nuclei"), tool_infos("nuclei", rejected=("httpx",))):
        guard = FakeGuard(tmp_path)
        result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}, tools=infos))
        assert [t for t, _ in guard.calls] == ["nuclei", "nuclei"]
        assert guard.calls[0][1][:2] == ["-u", "http://192.0.2.2:80"]
        assert result.counts["urls"] == 1 and result.counts["findings"] == 0


def test_web_without_httpx_or_nuclei_skips_naming_httpx(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    result = web.run(make_ctx(tmp_path, profile={"nuclei": False},
                              tools=tool_infos(rejected=("httpx",))))
    assert result.state == "skipped"
    assert result.reason == "not httpx: identity check failed; this profile does not run nuclei"




def test_web_runs_two_nuclei_passes_and_records_per_pass_counts(tmp_path):
    """Pass A is the versioned generic set with -stats; Pass B is -as (estimate not available)."""
    from helpers import FIXTURES
    from scanengine.nuclei_pass_a import PASS_A_EXPOSURE_DIRS, pass_a_template_paths

    (tmp_path / "versions.json").write_text(json.dumps(
        {"192.0.2.2": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}}}))
    line_a = json.dumps({"template-id": "env-disclosure", "info": {"severity": "info", "name": "a"},
                         "host": "http://192.0.2.2:80", "ip": "192.0.2.2", "port": "80"}) + "\n"
    line_b = json.dumps({"template-id": "grafana-unauth", "info": {"severity": "medium", "name": "b"},
                         "host": "http://192.0.2.2:80", "ip": "192.0.2.2", "port": "80"}) + "\n"
    stats = ("[0:00:05] | Templates: 0/9 | Hosts: 0/1 | RPS: 50 | "
             "Errors: 0 | Requests: 10/230 (4%)\n")
    skip = "[INF] Skipping automatic scan since no tags were found\n"

    def handler(tool, args, log):
        assert tool == "nuclei"
        if "-as" in args:
            (tmp_path / "nuclei-pass-b.jsonl").write_text(line_b)
            (tmp_path / log).write_text(skip)
            return 0
        (tmp_path / "nuclei-pass-a.jsonl").write_text(line_a)
        (tmp_path / log).write_text(stats)
        return 0

    guard = FakeGuard(tmp_path, handler=handler)
    tree = FIXTURES / "nuclei-pass-a"
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}, templates_dir=tree))
    assert [t for t, _ in guard.calls] == ["nuclei", "nuclei"]
    assert guard.logs == ["web-pass-a.log", "web-pass-b.log"]

    args_a, args_b = guard.calls[0][1], guard.calls[1][1]
    assert args_a[:2] == ["-u", "http://192.0.2.2:80"]
    t_vals = [args_a[i + 1] for i, a in enumerate(args_a) if a == "-t"]
    # only what the tree really holds rides the call: this miniature holds five category dirs
    # and four allowlisted files, so the other 55 allowlisted paths are dropped and counted (NEXT 346/416: 50 -> 55)
    assert t_vals == [
        "http/exposures/files", "http/exposures/configs", "http/exposures/tokens",
        "http/exposures/logs", "http/exposures/backups",
        "http/exposures/apis/swagger-api.yaml",
        "http/misconfiguration/http-missing-security-headers.yaml",
        "http/misconfiguration/webdav-enabled.yaml"]
    assert t_vals[:5] == list(PASS_A_EXPOSURE_DIRS)
    assert "http/technologies" not in t_vals and "http/exposed-panels" not in t_vals
    assert "ssl" not in t_vals and "http/exposures" not in t_vals
    assert "http/misconfiguration" not in t_vals
    assert "-as" not in args_a and "-stats" in args_a and "-si" in args_a
    assert args_a[args_a.index("-si") + 1] == "30"
    assert args_a[args_a.index("-jle") + 1] == "nuclei-pass-a.jsonl"

    assert "-as" in args_b and "-t" not in args_b and "-stats" not in args_b
    assert args_b[args_b.index("-jle") + 1] == "nuclei-pass-b.jsonl"
    vet_calls(guard)
    assert result.state == "done"
    assert result.counts["urls"] == 1
    assert result.counts["findings"] == 2
    assert result.counts["pass_a_rule"] == "A-recommended/v13"   # NEXT 346/416: v9 -> v11; 564b: -> v13
    assert result.counts["pass_a_templates_selected"] == 9
    assert result.counts["pass_a_missing"] == 56        # 64 allowlisted (564b: + kubernetes-version), 8 held by this tree
    assert result.counts["pass_a_total_requests"] == 230
    assert result.counts["pass_a_requests_per_service"] == 230
    assert result.counts["pass_b_total_requests"] == "not available"
    assert result.counts["pass_b_templates_selected"] == "not available"
    assert result.counts["pass_b_services_without_tags"] == 1
    assert "eta_s" not in result.counts
    # inventory still reads the merged file
    assert (tmp_path / "nuclei.jsonl").read_text() == line_a + line_b


def build_tpl_tree(tmp_path, drop=None):
    """A templates tree holding every allowlisted path — a category dir as a directory with one
    yaml inside, a file as the file — minus `drop`, if given."""
    from scanengine.nuclei_pass_a import PASS_A_EXPOSURE_DIRS
    tree = tmp_path / "tpl"
    for path in pass_a_template_paths():
        if path == drop:
            continue
        full = tree / path
        if path in PASS_A_EXPOSURE_DIRS:
            full.mkdir(parents=True, exist_ok=True)
            (full / "keep.yaml").write_text("")
        else:
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_text("")
    return tree


def test_pass_a_hands_nuclei_only_templates_the_tree_holds(tmp_path):
    """A -t path the installed tree does not carry is skipped by nuclei in silence (measured 17 Nov
    on v10.5.2 with the x-powered-by path): the stage checks the tree first, so a path it cannot
    promise never rides the call, and the run record counts the ones it had to drop."""
    ports_json(tmp_path, {"192.0.2.2": [80]})
    tree = build_tpl_tree(tmp_path, drop="http/misconfiguration/webdav-enabled.yaml")
    guard = FakeGuard(tmp_path)
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei"), templates_dir=tree))
    args_a = guard.calls[0][1]
    t_vals = [args_a[i + 1] for i, a in enumerate(args_a) if a == "-t"]
    assert "http/misconfiguration/webdav-enabled.yaml" not in t_vals
    assert len(t_vals) == len(pass_a_template_paths()) - 1
    assert result.counts["pass_a_missing"] == 1


def test_a_complete_template_tree_drops_nothing(tmp_path):
    """The other half of the rule: with a tree that holds every allowlisted path, the call carries
    all of them and the drop count is zero — the check costs the good case nothing."""
    ports_json(tmp_path, {"192.0.2.2": [80]})
    tree = build_tpl_tree(tmp_path)
    guard = FakeGuard(tmp_path)
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei"), templates_dir=tree))
    args_a = guard.calls[0][1]
    t_vals = [args_a[i + 1] for i, a in enumerate(args_a) if a == "-t"]
    assert t_vals == list(pass_a_template_paths())
    assert result.counts["pass_a_missing"] == 0


def test_web_publishes_requests_per_service_not_minutes(tmp_path):
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.2": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}},
        "192.0.2.3": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}}}))
    seen = []

    def report(counts):
        seen.append(dict(counts))

    def handler(tool, args, log):
        if "-as" in args:
            (tmp_path / log).write_text("")
            return 0
        (tmp_path / log).write_text(
            "[0:00:05] | Requests: 100/16600 (0%)\n")
        return 0

    from helpers import FIXTURES
    guard = FakeGuard(tmp_path, handler=handler)
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              report_counts=report,
                              templates_dir=FIXTURES / "nuclei-pass-a"))
    assert result.counts["pass_a_total_requests"] == 16600
    assert result.counts["pass_a_requests_per_service"] == 8300
    assert "eta_s" not in result.counts
    assert any(c.get("pass_a_total_requests") == 16600
               and c.get("pass_a_requests_per_service") == 8300
               and "eta_s" not in c for c in seen)


def test_web_a_failed_pass_a_says_pass_b_never_ran(tmp_path):
    """Item 11: a pass A that exits 1 leaves pass B unrun, and its counts used to sit at the preset
    0 — the same word as "pass B ran and no service lacked tags". The reason names the job by its
    label: the bare-address call answers for every address, so it is `addresses`."""
    ports_json(tmp_path, {"192.0.2.2": [80]})
    row = json.dumps({"url": "http://192.0.2.2:80", "host": "192.0.2.2", "port": "80",
                      "scheme": "http"})

    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text(row + "\n")
            return 0
        assert "-as" not in args, "pass B must not run after a failed pass A"
        return 1

    result = web.run(make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler),
                              profile={"nuclei": True}, tools=tool_infos("nuclei", "httpx")))
    assert result.state == "failed"
    assert result.reason == "nuclei pass A failed: addresses exited 1"
    assert result.counts["pass_b_services_without_tags"] == web.NOT_RUN


# --- tls: testssl.sh, one target at a time (M5 Task 6) -------------------------------------
import subprocess                                                   # noqa: E402
from pathlib import Path                                            # noqa: E402

from scanengine.stages import tls                                   # noqa: E402

TESTSSL_JSON = (FIXTURES / "m5" / "testssl.json").read_text()
# these tests pin the sequential path (one call per target); plan E's parallel path, the default
# for two or more targets, is tested in test_tls_parallel.py against the same scenarios
from scanengine.intensity import Intensity                          # noqa: E402

SEQUENTIAL = Intensity(50, 10, 1)


# what parsers._cert keeps from a full ssl-cert table: a port nmap read a certificate on carries it (NEXT 353 step 2)
NMAP_CERT = {"not_before": "2024-01-01T00:00:00", "not_after": "2030-01-01T00:00:00", "key_type": "rsa", "key_bits": 2048,
             "self_signed": False}


def versions_json(tmp_path, table):
    """`cert` True: nmap's ssl-cert ran and read a full certificate (dates, key size), so the tls stage holds the certificate
    and makes no testssl cert read there (SPEC 353-S2); False: no certificate data, the port is a cert-read gap."""
    (tmp_path / "versions.json").write_text(json.dumps(
        {ip: {"ports": [{"port": n, "proto": "tcp", "service": svc, "product": "",
                         "scripts": {"ssl-cert": "x"} if cert else {}, "cert_sha1": None,
                         **({"cert": NMAP_CERT} if cert else {})}
                        for n, svc, cert in ps], "hostscripts": {}} for ip, ps in table.items()}))


def play_testssl(tmp_path, rcs=None, timeout_on=(), bodies=None):
    """Writes the recorded JSON to the --jsonfile path; rcs maps a target to its exit code.
    bodies maps a target to a JSON string (None = write no file)."""
    def handler(tool, args, log):
        target = args[-1]
        if target in timeout_on:
            raise subprocess.TimeoutExpired(["testssl"], 300)
        out = Path(args[args.index("--jsonfile") + 1])
        out = out if out.is_absolute() else tmp_path / out
        body = TESTSSL_JSON if bodies is None else bodies.get(target, TESTSSL_JSON)
        if body is not None:
            out.write_text(body)
        return (rcs or {}).get(target, 0)
    return FakeGuard(tmp_path, handler=handler)


def test_tls_targets_come_from_versions_and_httpx_and_skip_fragile(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (22, "ssh", False),
                                           (3389, "ms-wbt-server", True)],
                             "192.0.2.6": [(636, "ssl/ldap", False), (80, "http", False)],
                             "192.0.2.40": [(443, "https", True)]})
    (tmp_path / "httpx.json").write_text(
        json.dumps({"url": "https://192.0.2.7:8443", "host": "192.0.2.7", "port": "8443",
                    "scheme": "https", "status_code": 200}) + "\n" +
        json.dumps({"url": "https://192.0.2.5:443", "host": "192.0.2.5", "port": "443",
                    "scheme": "https", "status_code": 200}) + "\n")
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, scope=scope, tools=tool_infos("testssl"),
                              intensity=SEQUENTIAL))
    assert [a[-1] for _, a in guard.calls] == ["192.0.2.5:443", "192.0.2.5:3389",
                                               "192.0.2.6:636", "192.0.2.7:8443"]
    assert guard.calls[0] == ("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.5_443.json",
                                          "--protocols", "--vulnerable", "192.0.2.5:443"])
    assert guard.logs[0] == "tls/192.0.2.5_443.log" and set(guard.timeouts) == {300}
    vet_calls(guard, scope=scope)
    saved = read(tmp_path, "tls.json")
    assert sorted(saved) == ["192.0.2.5", "192.0.2.6", "192.0.2.7"]
    assert {r["port"] for r in saved["192.0.2.5"]} == {443, 3389}    # the port is the target's
    assert result.state == "done"
    # SPEC 353-S2: 636 (no ssl-cert) and 8443 (httpx only) hold no nmap certificate: those two calls carry the read
    assert [a[-1] for _, a in guard.calls if "--server-defaults" in a] == ["192.0.2.6:636", "192.0.2.7:8443"]
    assert result.counts == {"targets": 4, "checked": 4, "failed": 0, "skipped": 0, "issues": 24,
                             "certread_targets": 2, "certs_kept": 0, "certread_whole": 0, "certread_lost": 2,
                             "parallel_source": "default"}


def test_tls_one_failed_target_is_counted_and_all_failed_is_failed(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)], "192.0.2.6": [(443, "https", True)]})
    guard = play_testssl(tmp_path, rcs={"192.0.2.5:443": 254}, timeout_on=())
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "done" and result.counts["failed"] == 1 and result.counts["checked"] == 1
    assert sorted(read(tmp_path, "tls.json")) == ["192.0.2.6"]
    for f in (tmp_path / "tls").iterdir():
        f.unlink()
    guard = play_testssl(tmp_path, timeout_on=("192.0.2.5:443", "192.0.2.6:443"))
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "failed" and "all 2 TLS targets failed" in result.reason


def test_tls_never_overwrites_an_earlier_result(tmp_path):
    # testssl exits 253 rather than overwrite --jsonfile: such a target is not started at all
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)], "192.0.2.6": [(443, "https", True)]})
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "192.0.2.5_443.json").write_text("[]")
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _, a in guard.calls] == ["192.0.2.6:443"]
    assert result.counts["failed"] == 1 and result.counts["errors"] == {"ERR_FCREATE": 1}


def test_tls_skips_naming_the_tool_or_the_missing_input(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)]})
    result = tls.run(make_ctx(tmp_path, tools=tool_infos(rejected=("testssl",))))
    assert result.state == "skipped" and result.reason == "not testssl: identity check failed"
    result = tls.run(make_ctx(tmp_path, tools={}))
    assert result.state == "skipped" and result.reason == "testssl is not installed"
    (tmp_path / "versions.json").unlink()
    # no versions and no httpx output: TLS ports are unknown, which is not "no TLS ports"
    result = tls.run(make_ctx(tmp_path, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "skipped" and "versions" in result.reason and "httpx" in result.reason


def test_tls_without_tls_ports_is_done_with_zero(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(22, "ssh", False)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert guard.calls == [] and result.state == "done" and result.counts["targets"] == 0



import pytest                                                       # noqa: E402

SCANPROBLEM_ONLY = json.dumps([
    {"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to the target"}
])


def _starttls_of(args):
    return args[args.index("--starttls") + 1] if "--starttls" in args else None


@pytest.mark.parametrize("rc", [0, 1, 3, 64, 239])
def test_tls_findings_exit_is_checked_when_json_completed(tmp_path, rc):
    # testssl exits non-zero for findings too; rc < 240 with a completed JSON is success
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)]})
    guard = play_testssl(tmp_path, rcs={"192.0.2.5:443": rc})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "done"
    assert result.counts["checked"] == 1 and result.counts["failed"] == 0
    assert "192.0.2.5" in read(tmp_path, "tls.json")


@pytest.mark.parametrize("rc,name", [
    (255, "ERR_BASH"), (254, "ERR_CMDLINE"), (253, "ERR_FCREATE"),
    (252, "ERR_FNAMEPARSE"), (251, "ERR_NOSUPPORT"), (250, "ERR_OSSLBIN"),
    (249, "ERR_DNSBIN"), (248, "ERR_OTHERCLIENT"), (247, "ERR_DNSLOOKUP"),
    (246, "ERR_CONNECT"), (245, "ERR_CLUELESS"), (244, "ERR_RESOURCE"),
    (242, "ERR_CHILD"), (240, "ERR_240"),
])
def test_tls_records_err_name_for_real_testssl_errors(tmp_path, rc, name):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)]})
    guard = play_testssl(tmp_path, rcs={"192.0.2.5:443": rc})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "failed"
    assert result.counts["checked"] == 0 and result.counts["failed"] == 1
    assert result.counts["errors"] == {name: 1}


def test_tls_scanproblem_only_json_is_failed_even_on_a_zero_exit(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)]})
    guard = play_testssl(tmp_path, rcs={"192.0.2.5:443": 0},
                         bodies={"192.0.2.5:443": SCANPROBLEM_ONLY})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "failed" and result.counts["checked"] == 0 and result.counts["failed"] == 1


def test_tls_missing_or_torn_json_is_failed_on_a_findings_exit(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True)], "192.0.2.6": [(443, "https", True)]})
    guard = play_testssl(tmp_path, rcs={"192.0.2.5:443": 1, "192.0.2.6:443": 1},
                         bodies={"192.0.2.5:443": None, "192.0.2.6:443": "{"})
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert result.state == "failed" and result.counts["checked"] == 0 and result.counts["failed"] == 2


def test_tls_passes_starttls_for_ldap_plain_ports_but_not_ldaps(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(389, "ldap", True), (3268, "ldap", True),
                                           (636, "ldap", True), (3269, "ldap", True)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    by_target = {a[-1]: a for _, a in guard.calls}
    assert _starttls_of(by_target["192.0.2.5:389"]) == "ldap"
    assert _starttls_of(by_target["192.0.2.5:3268"]) == "ldap"
    assert _starttls_of(by_target["192.0.2.5:636"]) is None
    assert _starttls_of(by_target["192.0.2.5:3269"]) is None
    vet_calls(guard)
    assert result.state == "done" and result.counts["checked"] == 4 and result.counts["failed"] == 0


def test_tls_maps_nmap_services_to_documented_starttls_protocols(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [
        (25, "smtp", False), (587, "submission", False), (143, "imap", False),
        (110, "pop3", False), (21, "ftp", False), (5222, "xmpp", False),
        (5432, "postgresql", False), (3306, "mysql", False)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    got = {a[-1]: _starttls_of(a) for _, a in guard.calls}
    # 353-S2 r1 (SR 1): an xmpp ADDRESS target is skipped (testssl needs the XMPP domain, and the forced --nodns min
    # leaves it none); a name target still gets --starttls xmpp (test_tls_parallel 353s2 xmpp tests)
    assert got == {"192.0.2.5:25": "smtp", "192.0.2.5:587": "smtp", "192.0.2.5:143": "imap",
                   "192.0.2.5:110": "pop3", "192.0.2.5:21": "ftp",
                   "192.0.2.5:5432": "postgres", "192.0.2.5:3306": "mysql"}
    vet_calls(guard)
    assert result.state == "done" and result.counts["checked"] == 7 and result.counts["skipped"] == 1
    assert result.counts["skip_reasons"] == ["192.0.2.5:5222 not checked: XMPP STARTTLS needs the server's domain name"]


def test_tls_unknown_starttls_service_is_skipped_not_failed(tmp_path):
    # lmtp/nntp/sieve/telnet/irc/xmpp-server are STARTTLS-style but not in the allowed grammar
    versions_json(tmp_path, {"192.0.2.5": [(443, "https", True), (24, "lmtp", False),
                                           (119, "nntp", True)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert [a[-1] for _, a in guard.calls] == ["192.0.2.5:443"]
    assert result.state == "done"
    assert result.counts["targets"] == 3 and result.counts["checked"] == 1
    assert result.counts["skipped"] == 2 and result.counts["failed"] == 0
    assert all("unknown STARTTLS service" in r for r in result.counts["skip_reasons"])


def test_tls_only_unknown_starttls_is_done_not_failed(tmp_path):
    versions_json(tmp_path, {"192.0.2.5": [(24, "lmtp", False)]})
    guard = play_testssl(tmp_path)
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"), intensity=SEQUENTIAL))
    assert guard.calls == [] and result.state == "done"
    assert result.counts["checked"] == 0 and result.counts["failed"] == 0 and result.counts["skipped"] == 1
    assert "unknown STARTTLS service" in (result.reason or "")
    assert read(tmp_path, "tls.json") == {}


# --- ssh: algorithm audit with ssh-audit (M5 Task 7) ---------------------------------------
from scanengine.stages import ssh                                   # noqa: E402

SSH_LOG = (FIXTURES / "m5" / "ssh-audit.log").read_text()


def play_ssh_audit(tmp_path, rcs=None, texts=None):
    def handler(tool, args, log):
        target = f"{args[-1]}:{args[args.index('-p') + 1]}"
        (tmp_path / log).write_text((texts or {}).get(target, SSH_LOG))
        return (rcs or {}).get(target, 3)        # ssh-audit exits non-zero when it finds failures
    return FakeGuard(tmp_path, handler=handler)


def test_ssh_audits_ssh_services_and_port_22_but_never_fragile_hosts(tmp_path):
    ports_json(tmp_path, {"192.0.2.5": [22], "192.0.2.6": [2222, 80], "192.0.2.7": [443],
                          "192.0.2.40": [22]})
    versions_json(tmp_path, {"192.0.2.6": [(2222, "ssh", False), (80, "http", False)]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
    guard = play_ssh_audit(tmp_path)
    result = ssh.run(make_ctx(tmp_path, guard, scope=scope, tools=tool_infos("ssh-audit")))
    assert guard.calls == [("ssh-audit", ["-j", "-p", "22", "192.0.2.5"]),
                           ("ssh-audit", ["-j", "-p", "2222", "192.0.2.6"])]
    assert guard.logs == ["ssh/192.0.2.5_22.log", "ssh/192.0.2.6_2222.log"]
    vet_calls(guard, scope=scope)
    saved = read(tmp_path, "ssh.json")
    assert saved["192.0.2.6"] == [{"port": 2222, "software": "OpenSSH_8.9p1",
                                   "fail": ["diffie-hellman-group1-sha1", "ecdh-sha2-nistp256",
                                            "ssh-rsa", "3des-cbc", "hmac-sha1"],
                                   "warn": 3, "cves": ["CVE-2021-41617"], "fingerprints": []}]   # NEXT 401
    assert result.state == "done"                 # exit 3 with a report is a completed audit
    assert result.counts == {"targets": 2, "checked": 2, "failed": 0, "with_failures": 2}


def test_ssh_a_target_without_a_report_is_counted_and_all_failed_is_failed(tmp_path):
    ports_json(tmp_path, {"192.0.2.5": [22], "192.0.2.6": [22]})
    guard = play_ssh_audit(tmp_path, texts={"192.0.2.5:22": "connection refused\n"})
    result = ssh.run(make_ctx(tmp_path, guard, tools=tool_infos("ssh-audit")))
    assert result.state == "done" and result.counts["failed"] == 1
    assert sorted(read(tmp_path, "ssh.json")) == ["192.0.2.6"]
    guard = play_ssh_audit(tmp_path, texts={"192.0.2.5:22": "", "192.0.2.6:22": "timeout\n"})
    result = ssh.run(make_ctx(tmp_path, guard, tools=tool_infos("ssh-audit")))
    assert result.state == "failed" and "all 2 SSH targets failed" in result.reason


def test_ssh_skips_naming_the_tool_and_is_done_without_targets(tmp_path):
    ports_json(tmp_path, {"192.0.2.5": [443]})
    result = ssh.run(make_ctx(tmp_path, tools={}))
    assert result.state == "skipped" and result.reason == "ssh-audit is not installed"
    guard = play_ssh_audit(tmp_path)
    result = ssh.run(make_ctx(tmp_path, guard, tools=tool_infos("ssh-audit")))
    assert guard.calls == [] and result.state == "done" and result.counts["targets"] == 0


def test_versions_json_preserves_cpes(tmp_path):
    src = Path(__file__).resolve().parent / "fixtures" / "m5b" / "nmap" / "versions-synthetic.xml"
    (tmp_path / "versions.xml").write_text(src.read_text())
    versions.derive(tmp_path)
    by_port = {p["port"]: p for p in read(tmp_path, "versions.json")["192.0.2.40"]["ports"]}
    assert by_port[2222]["cpes"] == ["cpe:/a:acme:widget:9.9p9", "cpe:/o:example:os:1"]
    assert by_port[2222]["version"] == "9.9p9"
    assert (by_port[8081]["cpes"], by_port[8081]["version"]) == ([], "")


# --- AI services: the profile's extra_ports beside the top N (AI1) -------------------------------
# Ollama, Gradio/Langflow, ComfyUI, MCP Inspector and Qdrant all default to ports outside nmap's
# top 1000, so the standard profile names them itself and the ports stage makes one more guarded
# call for them. Synthetic RFC 5737 addresses only.

AI_PORTS = [11434, 7860]


def naabu_extra_handler(tmp_path, top_found, extra_found, extra_rc=0, xml=None):
    """Plays the two naabu calls (top-N -> naabu.json, extra_ports -> naabu-extra.json) and then
    the confirming nmap call, which answers with `xml`."""
    def handler(tool, args, log):
        if tool == "naabu":
            if "-p" in args:
                if extra_rc == 0:
                    (tmp_path / "naabu-extra.json").write_text(
                        "".join(naabu_line(*f) for f in extra_found))
                return extra_rc
            (tmp_path / "naabu.json").write_text("".join(naabu_line(*f) for f in top_found))
            return 0
        (tmp_path / "ports.xml").write_text(xml or nmap_xml())
        return 0
    return FakeGuard(tmp_path, handler=handler)


# --- name targets: the sweep is the resolved addresses, and a site can ask for more ports ------
from scanengine.resolve import Target                                         # noqa: E402

RESOLVED_AT = "2026-11-16T10:00:00+05:30"    # a Target's own resolved_at: run start, resolved once


def named(name, *addrs) -> Target:
    """One of this run's name targets, as the run-start resolver hands it over (Task 3)."""
    return Target(name, addrs, (), RESOLVED_AT)


def name_ctx(run_dir, guard, targets, **over):
    """A context for a run that named a host: its resolved addresses on the context, and the same
    name→address map on its scope, the way cli.py builds both."""
    return make_ctx(run_dir, guard, targets=targets,
                    names=tuple((t.name, t.addresses) for t in targets), **over)


def test_a_name_run_sweeps_its_resolved_addresses(tmp_path):
    """A name run has no range to expand: the addresses it resolved ARE the sweep list. An empty
    ctx.target_range makes no range call at all — scope.hosts("") would raise, not return []."""
    guard = sweep_then_arp(tmp_path, up=("192.0.2.3",))
    result = discover.run(name_ctx(tmp_path, guard, (named("app.example.com", "192.0.2.3"),),
                                   target_range=""))
    assert result.state == "done"
    assert guard.calls == [("nmap", ["-sn", "-n", "192.0.2.3", "-oX", "discover.xml"])]
    assert result.counts["targets"] == 1
    vet_calls(guard)


def test_a_name_and_range_run_sweeps_both_once_each(tmp_path):
    """The range's hosts plus every resolved address, deduped and address-sorted: the edge that is
    also inside the range is swept once, not twice."""
    guard = sweep_then_arp(tmp_path, up=("192.0.2.3", "192.0.2.20"))
    result = discover.run(name_ctx(tmp_path, guard,
                                   (named("app.example.com", "192.0.2.3", "192.0.2.20"),),
                                   target_range="192.0.2.0/29"))
    swept = guard.calls[0][1][2:-2]
    assert swept == ["192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.20"]
    assert len(swept) == len(set(swept))
    assert result.counts["targets"] == 5
    vet_calls(guard)


def test_a_name_run_does_not_arp_scan(tmp_path):
    """A name run has no range to sit on, so ARP is off-link and arp-scan is never called — even
    with the scanner on the very subnet the resolved address lives on."""
    guard = sweep_then_arp(tmp_path, up=("192.0.2.3",))
    result = discover.run(name_ctx(tmp_path, guard, (named("app.example.com", "192.0.2.3"),),
                                   target_range="", addrs=ON_LINK,
                                   tools=tool_infos("nmap", "arp-scan", privileged=("arp-scan",))))
    assert [t for t, _ in guard.calls] == ["nmap"]
    assert result.state == "done" and result.counts["arp_scan"] == "off-link"


def test_a_name_the_sweep_never_saw_is_still_a_live_host(tmp_path):
    """A CDN edge that drops ICMP is still a target this run resolved and vetted, so it joins
    hosts.json as seen_by "name" instead of vanishing from the run's own list of live hosts."""
    guard = sweep_then_arp(tmp_path)                    # the sweep ran and nobody answered
    result = discover.run(name_ctx(tmp_path, guard, (named("app.example.com", "192.0.2.3"),),
                                   target_range=""))
    assert read(tmp_path, "hosts.json") == [{"ip": "192.0.2.3", "mac": "", "seen_by": "name"}]
    assert result.state == "done" and result.reason is None
    assert result.counts["via_names"] == 1 and result.counts["live"] == 1


def test_a_name_run_that_finds_nobody_says_so(tmp_path):
    """Item 4's reason line is a fact about the sweep, so a run naming a host gets it too: this
    name's address is one the run's own scope denies, so it is neither swept nor a live host, and
    the range the run also aimed at answered nobody."""
    guard = sweep_then_arp(tmp_path)
    result = discover.run(name_ctx(tmp_path, guard, (named("app.example.com", "192.0.2.1"),),
                                   target_range="192.0.2.0/29"))
    assert result.state == "done"
    assert "192.0.2.1" not in guard.calls[0][1]
    assert read(tmp_path, "hosts.json") == []
    assert result.reason == f"0 hosts found ({result.counts['arp_scan']})"
    assert result.reason == "0 hosts found (missing)"


# --- a site's extra ports, scanned as a second call (Task 5) ------------------------------------
EXTRA = (2052, 8880)
NAABU_TOP = ["-host", "192.0.2.2,192.0.2.3,192.0.2.4", "-top-ports", "1000", "-s", "c",
             "-json", "-silent", "-nc", "-o", "naabu.json"]


def naabu_plays(tmp_path, found, extra=(), xml=None, naabu_rc=0):
    """Plays both naabu calls — each writes the file its own `-o` names, the extra pass its own
    findings — and then the one nmap confirmation."""
    def handler(tool, args, log):
        if tool == "naabu":
            out = args[args.index("-o") + 1]
            rows = extra if out == "naabu-extra.json" else found
            if rows is not None:
                (tmp_path / out).write_text("".join(naabu_line(*f) for f in rows))
            return naabu_rc
        (tmp_path / "ports.xml").write_text(xml or nmap_xml())
        return 0
    return FakeGuard(tmp_path, handler=handler)


def test_ports_naabu_makes_one_extra_call_for_the_profiles_ai_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:2]))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(11434, "unknown")))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)],
                                [("192.0.2.2", 11434), ("192.0.2.9", 7860)], xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    # the profile's AI ports first, then the signature ports (Z3), in the one extra call
    assert guard.calls[1] == ("naabu", naabu_sig_argv("192.0.2.2,192.0.2.3", f"11434,7860,{SIG_P}"))
    assert guard.logs[1] == "naabu-extra.log"
    # merged before the confirmation: the extra port is in the union nmap is asked to confirm
    assert guard.calls[2][1][guard.calls[2][1].index("-p") + 1] == "22,11434"
    vet_calls(guard)
    saved = read(tmp_path, "ports.json")
    assert [p["port"] for p in saved["192.0.2.2"]] == [22, 11434]
    assert saved["192.0.2.3"] == []                  # live, nothing open: still listed, as in M1
    assert result.state == "done"
    assert result.counts["extra_ports"] == 1         # one open port on an address of ours


def test_ports_naabu_extra_call_finds_ports_the_top_n_call_missed(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(6333, "unknown")))
    guard = naabu_extra_handler(tmp_path, [], [("192.0.2.2", 6333)], xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "naabu", "nmap"]
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [6333]
    assert result.counts["extra_ports"] == 1


def test_ports_quick_makes_the_signature_port_call_though_it_names_no_extra_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [])
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap", "naabu")))       # the quick profile
    assert [t for t, _ in guard.calls] == ["naabu", "naabu", "nmap"]
    assert guard.calls[1] == ("naabu", naabu_sig_argv("192.0.2.2"))     # Z3, RZ-4
    assert result.counts["extra_ports"] == 0


def test_ports_makes_no_extra_call_for_the_full_profile(tmp_path):
    """`full` already hands naabu the whole range: a second call for five ports would re-scan."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [])
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full",
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "nmap"]
    assert "extra_ports" not in result.counts


def test_ports_a_failing_extra_call_keeps_the_top_n_result_and_fails_closed(tmp_path):
    """A naabu that dies on the extra list must not lose the top-1000 result; since Z3 it is retried
    once and then fails closed: the stage is partial (here 22 is confirmed, so no host is named)."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [], extra_rc=2, xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "naabu", "naabu", "nmap"]   # one retry
    assert result.state == "partial" and result.counts["auto_fragile_fallback"] == []
    assert result.counts["extra_ports"] == "failed: naabu exited 2"
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22]


def nmap_fallback_extra(tmp_path, extra_rc=0):
    """The no-naabu path: nmap answers for the top ports, and again for the extra list."""
    def handler(tool, args, log):
        if log == "ports.log":
            (tmp_path / "ports.xml").write_text(
                nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(80, "http"))))
        else:
            # one port the first call never saw, one it did: a merge must not list it twice
            (tmp_path / "ports-extra.xml").write_text(
                nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(11434, "unknown"))))
        return extra_rc if log == "ports-extra.log" else 0
    return FakeGuard(tmp_path, handler=handler)


def test_ports_without_naabu_scans_the_ai_ports_and_merges_the_two_xmls(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert guard.calls[1] == ("nmap", nmap_sig_argv(["192.0.2.2"], f"11434,7860,{SIG_P}"))
    assert guard.logs == ["ports.log", "ports-extra.log"]
    vet_calls(guard)
    saved = read(tmp_path, "ports.json")["192.0.2.2"]
    assert [p["port"] for p in saved] == [22, 80, 11434]      # de-duplicated, lowest port first
    assert result.counts["extra_ports"] == 2                  # both ports the extra call reported
    assert result.counts["scanner"] == "nmap"


def test_ports_without_naabu_the_full_profile_makes_the_extra_call(tmp_path):
    """No naabu and `full`: the top-1000 cap is said out loud, and since Z3 the capped `full` makes
    the extra call too (it did not list the signature ports)."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full",
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log", "ports-extra.log"]
    assert guard.calls[1] == ("nmap", nmap_sig_argv(["192.0.2.2"], f"11434,7860,{SIG_P}"))
    assert result.counts["capped"] == ports.CAPPED
    assert result.counts["extra_ports"] == 2


def test_ports_without_naabu_makes_the_signature_call_without_extra_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log", "ports-extra.log"]
    assert guard.calls[1] == ("nmap", nmap_sig_argv(["192.0.2.2"]))
    assert result.state == "done" and result.counts["extra_ports"] == 2


def test_ports_without_naabu_a_failing_extra_call_keeps_the_top_result_and_fails_closed(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path, extra_rc=3)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log", "ports-extra.log", "ports-extra.log"]   # one retry
    assert result.state == "partial" and result.counts["auto_fragile_fallback"] == []
    assert result.counts["extra_ports"] == "failed: nmap exited 3"
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22, 80]


def test_ports_derive_ignores_an_absent_extra_xml(tmp_path):
    (tmp_path / "ports.xml").write_text(nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
    result = ports.derive(tmp_path)
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22]
    assert "extra_ports" not in result.counts


# --- AI2: those ports are web candidates too ------------------------------------------------------

def test_web_ports_names_the_ai_service_ports():
    assert {11434, 7860, 8188, 6274, 6333} <= web.WEB_PORTS


def test_web_takes_a_port_json_ai_port_as_a_candidate_without_versions(tmp_path):
    """An Ollama on 11434 answers with HTTP and no version pass ever named the service, so the
    quick path has to know the number: one candidate URL per AI port, none for 3389."""
    ports_json(tmp_path, {"192.0.2.2": [11434, 7860, 8188, 6274, 6333, 3389]})
    guard = FakeGuard(tmp_path)
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}, tools=tool_infos("nuclei")))
    urls = [args[i + 1] for args in [guard.calls[0][1]] for i, a in enumerate(args) if a == "-u"]
    assert urls == [f"http://192.0.2.2:{p}" for p in (11434, 7860, 8188, 6274, 6333)]
    assert "http://192.0.2.2:3389" not in urls
    assert result.counts["urls"] == 5


def test_web_takes_an_ai_port_from_versions_too(tmp_path):
    (tmp_path / "versions.json").write_text(json.dumps({
        "192.0.2.2": {"ports": [{"port": 11434, "service": "unknown", "scripts": {}}],
                      "hostscripts": {}}}))
    guard = FakeGuard(tmp_path)
    web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}, tools=tool_infos("nuclei")))
    assert guard.calls[0][1][:2] == ["-u", "http://192.0.2.2:11434"]


# --- every call has a ceiling (audit 8) ------------------------------------------------------
# The guard kills the tool's whole group past the timeout it was given and raises TimeoutExpired;
# these tests play that raise, so no real tool starts. A hung nmap or nuclei ends as a stage that
# says "timed out after N min", not a run sitting `running` until somebody presses Stop.
from scanengine.stages import timeout_reason                          # noqa: E402


def test_timeout_reason_says_the_minutes_and_nothing_else():
    assert timeout_reason(20 * 60) == "timed out after 20 min"
    assert timeout_reason(45 * 60) == "timed out after 45 min"
    assert timeout_reason(120 * 60) == "timed out after 120 min"


def test_every_stage_names_the_ceiling_the_audit_gave_it():
    assert discover.SWEEP_TIMEOUT == 20 * 60
    assert ports.NAABU_TIMEOUT == 30 * 60 and ports.NMAP_TIMEOUT == 45 * 60
    assert versions.VERSIONS_TIMEOUT == 90 * 60
    assert smb.NXC_TIMEOUT == 20 * 60
    assert web.HTTPX_TIMEOUT == 30 * 60 and web.NUCLEI_TIMEOUT == 120 * 60


def test_no_stage_call_is_left_without_a_timeout():
    """A new call must name its ceiling: read the stages' source rather than trust a run."""
    import ast

    missing = []
    for path in sorted(Path(discover.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "call" and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "guard"
                    and not any(kw.arg == "timeout" for kw in node.keywords)):
                missing.append(f"{path.name}:{node.lineno}")
    assert missing == []


# S9 (final review; review rounds 1-2: aliases, local `guard` names, same-named files, a starter or
# vet passed instead of called). Paths are relative to the repo. Only these modules may start a
# process: the guard (every scan tool), the CLI (host argv checks), hostnet (ip/arp reads), report
# (Chrome for the PDF), tools (version probes), wazuh (the SIEM ssh), and the console's manager
# (it starts the engine) and its quickstart launcher (app/quickstart_launch.py, P3: it starts the
# quickstart engine). Per-function lists inside them: a design question (NEXT 39).
PROCESS_MODULES = {"scanengine/guard.py", "scanengine/cli.py", "scanengine/hostnet.py",
                   "scanengine/report.py", "scanengine/tools.py", "scanengine/wazuh.py",
                   "app/manager.py", "app/quickstart_launch.py"}
VET_MODULES = {"scanengine/guard.py", "scanengine/grammar.py", "scanengine/wazuh.py"}
_EXEC = ("exec", "spawn", "posix_spawn")
_STARTERS = {           # per module: the attributes that start a process
    "subprocess": {"Popen", "run", "call", "check_call", "check_output", "getoutput",
                   "getstatusoutput"},
    "os": {"system", "popen", "fork", "forkpty"},            # plus exec*, spawn*, posix_spawn*
    "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
    "pty": {"fork", "spawn"},
    "multiprocessing": {"Process", "Pool", "get_context"},
}


def _starts(module: str, name: str) -> bool:
    return name == "*" or name in _STARTERS[module] or (module == "os" and name.startswith(_EXEC))


def _process_and_vet_uses(path: Path, rel: str = "") -> list[str]:
    """Each use (called, stored or passed) of a process starter or of a `.vet` in one file, unless
    `rel` (its path from the repo root) is allowed to have it."""
    import ast

    tree = ast.parse(path.read_text())
    aliases: dict[str, str] = {}                     # local name -> starter module
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in _STARTERS:
                    aliases[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            for alias in node.names:
                if module in _STARTERS and _starts(module, alias.name):
                    found.append(f"{rel}:{node.lineno} from {node.module} import {alias.name}")
                elif alias.name in _STARTERS:          # a starter module re-exported by another module
                    aliases[alias.asname or alias.name] = alias.name
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id in aliases and _starts(aliases[node.value.id], node.attr)):
            found.append(f"{rel}:{node.lineno} {node.value.id}.{node.attr}")
        # asyncio's process starters whatever they hang off (asyncio.subprocess, a re-export, an alias)
        if isinstance(node, ast.Attribute) and node.attr in _STARTERS["asyncio"]:
            found.append(f"{rel}:{node.lineno} ….{node.attr}")
        # reached through another module's attribute: hostnet.subprocess.run, x.os.system
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute)
                and node.value.attr in _STARTERS and _starts(node.value.attr, node.attr)):
            found.append(f"{rel}:{node.lineno} ….{node.value.attr}.{node.attr}")
        # a starter module imported by name at run time: __import__("subprocess"), importlib.import_module
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            func = node.func
            dynamic = ((isinstance(func, ast.Name) and func.id in ("__import__", "import_module"))
                       or (isinstance(func, ast.Attribute) and func.attr == "import_module"))
            if dynamic and str(node.args[0].value).split(".")[0] in _STARTERS:
                found.append(f"{rel}:{node.lineno} dynamic import of {node.args[0].value}")
    if rel in PROCESS_MODULES:
        found = []
    if rel not in VET_MODULES:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "vet":
                found.append(f"{rel}:{node.lineno} .vet")
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "getattr" and len(node.args) > 1
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value == "vet"):
                found.append(f"{rel}:{node.lineno} getattr(..., 'vet')")
    return found


def test_no_engine_module_runs_a_vetted_argv_itself():
    """S9 (final review): Guard.vet returns a runnable argv that holds no slot, so only the guard
    may start a scan tool. No module of the engine or the console outside PROCESS_MODULES uses a
    process starter (whatever the import spelling), and none outside VET_MODULES touches a `.vet`."""
    repo = Path(discover.__file__).parents[2]
    found = [f for top in ("scanengine", "app") for path in sorted((repo / top).rglob("*.py"))
             for f in _process_and_vet_uses(path, path.relative_to(repo).as_posix())]
    assert found == []


@pytest.mark.parametrize("code", [
    "def f(ctx, guard):\n    guard.vet('nmap', [])\n",
    "def f(ctx):\n    g = ctx.guard\n    g.vet('nmap', [])\n",
    "def f(ctx):\n    getattr(ctx.guard, 'vet')('nmap', [])\n",
    "def f(ctx):\n    vet = ctx.guard.vet\n    vet('nmap', [])\n",
    "from subprocess import Popen as P\nP(['true'])\n",
    "from subprocess import *\n",
    "import subprocess as sp\nsp.run(['true'])\n",
    "import subprocess\ndef d(cmd, run=subprocess.run):\n    return run(cmd)\n",
    "import subprocess\nstart = subprocess.Popen\nstart(['true'])\n",
    "import os\nos.posix_spawn('true', ['true'], {})\n",
    "import asyncio\nasyncio.create_subprocess_exec('true')\n",
    "from os import execv\n",
    "import multiprocessing\nmultiprocessing.Process(target=print)\n",
    "from scanengine.hostnet import subprocess\nsubprocess.run(['nmap'])\n",
    "from scanengine import hostnet\nhostnet.subprocess.run(['nmap'])\n",
    "__import__('subprocess').run(['nmap'])\n",
    "import importlib\nimportlib.import_module('subprocess').run(['nmap'])\n",
    "from importlib import import_module\nimport_module('subprocess').run(['nmap'])\n",
    "import asyncio\nasyncio.subprocess.create_subprocess_exec('nmap')\n",
    "from asyncio import subprocess as asp\nasp.create_subprocess_exec('nmap')\n",
])
def test_the_s9_check_catches_each_bypass_form(tmp_path, code):
    stage = tmp_path / "somestage.py"
    stage.write_text(code)
    assert _process_and_vet_uses(stage, "scanengine/stages/somestage.py") != []


def test_the_s9_check_keys_by_path_not_file_name(tmp_path):
    """stages/wazuh.py is a stage, not the SIEM module scanengine/wazuh.py."""
    stage = tmp_path / "wazuh.py"
    stage.write_text("import subprocess\nsubprocess.Popen(['true'])\ndef f(ctx):\n"
                     "    ctx.guard.vet('nmap', [])\n")
    assert len(_process_and_vet_uses(stage, "scanengine/stages/wazuh.py")) == 2
    assert _process_and_vet_uses(stage, "scanengine/wazuh.py") == []


def test_the_s9_check_allows_ordinary_os_subprocess_asyncio_use(tmp_path):
    ok = tmp_path / "somestage.py"
    ok.write_text("import asyncio\nimport multiprocessing\nimport os\nimport subprocess\n"
                  "from subprocess import TimeoutExpired\nos.path.join('a', 'b')\n"
                  "os.environ.get('X')\nos.cpu_count()\nmultiprocessing.cpu_count()\n"
                  "asyncio.run(None)\nexcept_on = subprocess.TimeoutExpired\n")
    assert _process_and_vet_uses(ok, "scanengine/stages/somestage.py") == []


def hangs(tool, others=None, nth=0):
    """A guard handler that raises what the guard raises once it has killed the group, on the
    `nth`th call of `tool` (0 = the first). Any other call goes to `others(tool, args, log)`."""
    seen = {"n": 0}

    def handler(tool_name, args, log_name):
        if tool_name == tool:
            if seen["n"] == nth:
                raise subprocess.TimeoutExpired(tool_name, 0)
            seen["n"] += 1
        return others(tool_name, args, log_name) if others else 0

    return handler


def live_hosts(tmp_path, ips=("192.0.2.2",)):
    (tmp_path / "hosts.json").write_text(
        json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"} for ip in ips]))


def test_discover_a_hung_ping_sweep_fails_the_stage(tmp_path):
    guard = FakeGuard(tmp_path, handler=hangs("nmap"))
    result = discover.run(make_ctx(tmp_path, guard))
    assert guard.timeouts == [discover.SWEEP_TIMEOUT]
    assert result.state == "failed" and result.reason == "timed out after 20 min"


def test_discover_a_hung_arp_scan_is_noted_and_the_sweep_stands(tmp_path):
    def others(tool_name, args, log_name):
        if tool_name == "nmap":
            (tmp_path / "discover.xml").write_text(nmap_xml(xhost("192.0.2.2")))
        return 0

    guard = FakeGuard(tmp_path, handler=hangs("arp-scan", others))
    result = discover.run(make_ctx(tmp_path, guard, addrs=ON_LINK,
                                   tools=tool_infos("nmap", "arp-scan",
                                                    privileged=("arp-scan",))))
    assert guard.timeouts == [discover.SWEEP_TIMEOUT, discover.SWEEP_TIMEOUT]
    # a lost ARP sweep is a note, never a failed stage: the sweep and the kernel table still stand
    assert result.state == "done" and result.counts["live"] == 1
    assert result.counts["arp_scan"] == "failed: arp-scan timed out after 20 min"


def test_ports_a_hung_nmap_only_scan_fails_the_stage(tmp_path):
    live_hosts(tmp_path)
    guard = FakeGuard(tmp_path, handler=hangs("nmap"))
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000}))
    assert guard.timeouts == [ports.NMAP_TIMEOUT]
    assert result.state == "failed" and result.reason == "timed out after 45 min"
    assert not (tmp_path / "ports.json").exists()        # nothing half-written for the next stage


def test_ports_a_hung_naabu_fails_the_stage_and_nmap_never_runs(tmp_path):
    live_hosts(tmp_path)
    guard = FakeGuard(tmp_path, handler=hangs("naabu"))
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.timeouts == [ports.NAABU_TIMEOUT] and [t for t, _ in guard.calls] == ["naabu"]
    assert result.state == "failed" and result.reason == "timed out after 30 min"


def test_ports_a_hung_confirming_nmap_fails_the_stage(tmp_path):
    live_hosts(tmp_path)

    def others(tool_name, args, log_name):
        if tool_name == "naabu":
            (tmp_path / "naabu.json").write_text(
                json.dumps({"ip": "192.0.2.2", "port": 22, "protocol": "tcp", "tls": False}) + "\n")
        return 0

    guard = FakeGuard(tmp_path, handler=hangs("nmap", others))
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "naabu", "nmap"]    # top N, signature ports
    assert guard.timeouts == [ports.NAABU_TIMEOUT, ports.NAABU_TIMEOUT, ports.NMAP_TIMEOUT]
    assert result.state == "failed" and result.reason == "timed out after 45 min"


def test_versions_a_hung_version_scan_fails_the_stage(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [445]})
    guard = FakeGuard(tmp_path, handler=hangs("nmap"))
    result = versions.run(make_ctx(tmp_path, guard))
    assert guard.timeouts == [versions.VERSIONS_TIMEOUT]
    assert result.state == "failed" and result.reason == "timed out after 90 min"


def test_smb_a_hung_fingerprint_fails_the_stage(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [445]})
    guard = FakeGuard(tmp_path, handler=hangs("nxc"))
    result = smb.run(make_ctx(tmp_path, guard, tools=tool_infos("nxc")))
    assert guard.timeouts == [smb.NXC_TIMEOUT]
    assert result.state == "failed" and result.reason == "timed out after 20 min"


def test_web_a_hung_httpx_fails_the_stage_before_any_nuclei(tmp_path):
    ports_json(tmp_path, {"192.0.2.2": [80]})
    guard = FakeGuard(tmp_path, handler=hangs("httpx"))
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              tools=tool_infos("httpx", "nuclei")))
    assert guard.timeouts == [web.HTTPX_TIMEOUT] and [t for t, _ in guard.calls] == ["httpx"]
    assert result.state == "failed" and result.reason == "timed out after 30 min"


def nuclei_files(tmp_path):
    """An `others` handler over one run folder: a nuclei call writes one finding to the pass's own
    `-jle` file and its `-stats` line, so a later pass has something to read."""

    def write(tool_name, args, log_name):
        out = args[args.index("-jle") + 1] if "-jle" in args else "nuclei.jsonl"
        (tmp_path / out).write_text(json.dumps(
            {"template-id": "env-disclosure", "info": {"severity": "info", "name": "a"},
             "host": "http://192.0.2.2:80", "ip": "192.0.2.2", "port": "80"}) + "\n")
        (tmp_path / log_name).write_text("[0:00:05] | Templates: 0/9 | Hosts: 0/1 | RPS: 50 | "
                                         "Errors: 0 | Requests: 10/230 (4%)\n")
        return 0

    return write


def run_two_nuclei_passes_hanging(tmp_path, nth):
    """web.run without httpx, so the only calls are nuclei pass A then pass B, and the `nth`th of
    them is the one that hangs."""
    ports_json(tmp_path, {"192.0.2.2": [80]})
    guard = FakeGuard(tmp_path, handler=hangs("nuclei", nuclei_files(tmp_path), nth=nth))
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True},
                              tools=tool_infos("nuclei")))
    return guard, result


def test_web_a_hung_pass_a_fails_the_stage_without_running_pass_b(tmp_path):
    guard, result = run_two_nuclei_passes_hanging(tmp_path, nth=0)
    assert [t for t, _ in guard.calls] == ["nuclei"]
    assert guard.timeouts == [web.NUCLEI_TIMEOUT] and guard.logs == ["web-pass-a.log"]
    assert result.state == "failed" and result.reason == "timed out after 120 min"
    assert "pass_b_timed_out" not in result.counts


def test_web_a_hung_pass_b_fails_the_stage_and_keeps_what_pass_a_found(tmp_path):
    guard, result = run_two_nuclei_passes_hanging(tmp_path, nth=1)
    assert [t for t, _ in guard.calls] == ["nuclei", "nuclei"]
    assert guard.timeouts == [web.NUCLEI_TIMEOUT, web.NUCLEI_TIMEOUT]
    assert guard.logs == ["web-pass-a.log", "web-pass-b.log"]
    assert result.state == "failed" and result.reason == "timed out after 120 min"
    assert result.counts["pass_b_timed_out"] is True
    assert result.counts["findings"] == 1                    # pass A's finding is not lost
    assert (tmp_path / "nuclei.jsonl").read_text().count("env-disclosure") == 1


# A hung extra_ports call (AI1) keeps the top-N result; since Z3 it is never retried and the stage
# fails closed (partial, the fallback list; here every host has 22 confirmed, so it is empty).

def test_ports_a_hung_naabu_extra_call_is_counted_not_retried_and_partial(tmp_path):
    live_hosts(tmp_path)

    def others(tool_name, args, log_name):
        if tool_name == "naabu":
            (tmp_path / "naabu.json").write_text(naabu_line("192.0.2.2", 22))
        else:
            (tmp_path / "ports.xml").write_text(nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
        return 0

    guard = FakeGuard(tmp_path, handler=hangs("naabu", others, nth=1))
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000, "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.timeouts[:2] == [ports.NAABU_TIMEOUT, ports.NAABU_TIMEOUT]
    assert [t for t, _ in guard.calls] == ["naabu", "naabu", "nmap"]       # no retry of a stall
    assert result.state == "partial" and result.counts["auto_fragile_fallback"] == []
    assert result.counts["extra_ports"] == "failed: timed out after 30 min"
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22]


def test_ports_a_hung_nmap_extra_call_sets_its_xml_aside(tmp_path):
    live_hosts(tmp_path)

    def others(tool_name, args, log_name):
        (tmp_path / "ports.xml").write_text(nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
        return 0

    def handler(tool_name, args, log_name):
        if log_name == "ports-extra.log":            # wrote a partial file, then hung
            (tmp_path / "ports-extra.xml").write_text(
                nmap_xml(xhost("192.0.2.2", ports=xport(11434, "unknown"))))
            raise subprocess.TimeoutExpired(tool_name, 0)
        return others(tool_name, args, log_name)

    guard = FakeGuard(tmp_path, handler=handler)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000, "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log", "ports-extra.log"]                    # no retry of a stall
    assert result.state == "partial" and result.counts["auto_fragile_fallback"] == []
    assert result.counts["extra_ports"] == "failed: timed out after 45 min"
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22]
    assert (tmp_path / "ports-extra.failed.xml").exists() and not (tmp_path / "ports-extra.xml").exists()
def test_extra_ports_get_a_second_naabu_call_with_p(tmp_path):
    """The extra ports are a SECOND call, never a merged `-top-ports` + `-p`: a naabu call carrying
    both is unverified against this checkout, so today's first call and its argv are untouched."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    guard = naabu_plays(tmp_path, [("192.0.2.2", 22)], extra=[("192.0.2.2", 2052)],
                        xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                       tools=tool_infos("nmap", "naabu"), ports_extra=EXTRA))
    assert guard.calls[:2] == [
        ("naabu", NAABU_TOP),
        ("naabu", naabu_sig_argv("192.0.2.2,192.0.2.3,192.0.2.4", f"2052,8880,{SIG_P}"))]
    assert guard.logs[0] == "naabu.log"
    vet_calls(guard)


def test_extra_ports_are_merged_into_the_nmap_confirm_list(tmp_path):
    """nmap confirms the union of the two naabu files, so a port only the extra pass found is
    confirmed on the host that has it like any other."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(2052, "http")),
                   xhost("192.0.2.3", ports=xport(8880, "http-alt")))
    guard = naabu_plays(tmp_path, [("192.0.2.2", 22)], extra=[("192.0.2.2", 2052),
                                                             ("192.0.2.3", 8880)], xml=xml)
    # top 1000, not `full`: a `full` profile scans every port already and makes no extra call
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu"), ports_extra=EXTRA))
    nmap_args = guard.calls[-1][1]
    assert nmap_args[nmap_args.index("-p") + 1] == "22,2052,8880"
    assert [a for a in nmap_args if a.startswith("192.")] == ["192.0.2.2", "192.0.2.3"]
    assert result.state == "done"
    vet_calls(guard)


def test_the_nmap_only_path_scans_extra_ports_in_a_second_xml(tmp_path):
    """No naabu: the M1 scan stands and the extra ports get their own nmap call and their own XML,
    which derive merges into ports.json with the first one's."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))

    def handler(tool, args, log):
        out = args[args.index("-oX") + 1]
        body = (xport(22, "ssh") if out == "ports.xml"
                else xport(2052, "http") + xport(8880, "http-alt"))
        (tmp_path / out).write_text(nmap_xml(xhost("192.0.2.2", ports=body)))
        return 0

    guard = FakeGuard(tmp_path, handler=handler)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap"), ports_extra=EXTRA))
    assert guard.calls == [
        ("nmap", m1_ports_argv("1000")),
        ("nmap", nmap_sig_argv(["192.0.2.2"], f"2052,8880,{SIG_P}"))]
    vet_calls(guard)
    assert sorted(p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]) == [22, 2052, 8880]
    assert result.counts["extra_ports"] == 2          # open ports the extra call found


def test_no_extra_ports_makes_exactly_todays_calls(tmp_path):
    """A site with no `ports:` block changes nothing this stage calls or records: the argv list is
    the one today's test pins, byte for byte (since Z3 that includes the signature-port call)."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(445, "microsoft-ds")),
                   xhost("192.0.2.3", ports=xport(443, "https")))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 445), ("192.0.2.2", 22),
                                       ("192.0.2.3", 443)], xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.calls == [
        ("naabu", NAABU_TOP),
        ("naabu", naabu_sig_argv("192.0.2.2,192.0.2.3,192.0.2.4")),
        ("nmap", ["-sT", "-Pn", "-n", "-p", "22,443,445", "--max-retries", "1",
                  "--stats-every", "30s", "192.0.2.2", "192.0.2.3", "-oX", "ports.xml"])]
    assert result.counts == {"hosts": 3, "with_open": 2, "open_ports": 3,
                             "scanner": "naabu+nmap", "unparsed": 0, "extra_ports": 0}


def test_the_ports_counts_say_what_the_extra_call_found(tmp_path):
    """A site's extra ports ride the profile's one extra call, so the count is that call's: the open
    ports it found (or `failed: …`). Which ports the site asked for is run.json's `ports_extra`."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_plays(tmp_path, [("192.0.2.2", 22)], extra=[("192.0.2.2", 2052)],
                        xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")
                                                 + xport(2052, "http"))))
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap", "naabu"), ports_extra=EXTRA))
    assert result.state == "done"
    assert result.counts["extra_ports"] == 1


# --- web: a name is probed as the name, pinned to the address it resolved to (Task 6) ----------
from scanengine.nuclei_pass_a import pass_a_template_paths              # noqa: E402
from scanengine.parsers import httpx_pairs, parse_httpx                  # noqa: E402

NAME = "app.example.com"                  # RFC 2606; its addresses are RFC 5737 ones
ADMIN = "admin.example.com"
NAME_PIN = ("-H", f"Host: {NAME}", "-sni", NAME)
HTTPX_JSON = HTTPX_FLAGS[:-2]             # today's httpx flags, without the -o the stage appends
NO_TAGS = "[INF] Skipping automatic scan since no tags were found\n"
# The disclosure a CDN-fronted application is judged on, by path (test_nuclei_pass_a pins it too);
# the name's own answer carries that header, so the check rides its Pass A call. TECH_DISCLOSURE
# is the path fix wave F6 dropped: no such file in an installed nuclei-templates v10.5.2 (measured
# 17 Nov), and a -t path nuclei does not have used to be skipped in silence.
MISSING_HEADER = "http/misconfiguration/http-missing-security-headers.yaml"
TECH_DISCLOSURE = "http/technologies/x-powered-by.yaml"


def stats_line(total):
    return (f"[0:00:05] | Templates: 0/9 | Hosts: 0/1 | RPS: 50 | Errors: 0 | "
            f"Requests: 10/{total} (4%)\n")


# The site's own /24, narrowed to the two ranges an engagement approved next to the run's hosts:
# .7 and .4 belong to the site outright and .50 is fragile, while a name's other address
# (192.0.2.3, 198.51.100.9) is in scope for this run through that name and nothing else.
NAME_SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.50/32"]).narrowed(
    ["192.0.2.4/32", "192.0.2.7/32"])


def name_web_ctx(run_dir, guard, pairs, **over):
    """A web context for a run that named hosts: `pairs` is its name→address map, put on the
    context's scope the way cli.py does it."""
    over.setdefault("profile", {"nuclei": True})
    over.setdefault("tools", tool_infos("nuclei", "httpx"))
    return make_ctx(run_dir, guard, scope=NAME_SCOPE, names=pairs, **over)


def hx_row(url, ip, port=443, scheme="https"):
    """One httpx -json row as the tool writes it for the IP URL it was handed: nothing here names
    anybody, because the merge is what turns such a row into a name's row."""
    row = {"url": url, "host": ip, "port": str(port), "scheme": scheme, "status_code": 200,
           "title": "Login", "webserver": "nginx", "tech": ["Nginx"],
           "hash": {"body_sha256": "a" * 64}, "header": {"content_type": "text/html"}}
    if scheme == "https":
        row["tls"] = {"fingerprint_hash": {"sha256": "c" * 64}}
    return row


def web_plays(tmp_path, outs, logs=(), rc=0):
    """Plays httpx and nuclei for a run with name groups: each call writes the file its own -o
    (httpx) or -jle (nuclei) names, so one name's answer never stands in for another's. `outs`
    maps an output file to the objects that call writes ([] = it ran and wrote none), `logs` a log
    name to the text that tool wrote there."""
    logs = dict(logs)

    def handler(tool, args, log):
        out = args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        (tmp_path / out).write_text("".join(json.dumps(o) + "\n" for o in outs.get(out, [])))
        if log in logs:
            (tmp_path / log).write_text(logs[log])
        return rc
    return FakeGuard(tmp_path, handler=handler)


def test_a_name_only_address_is_probed_as_the_name_not_the_ip(tmp_path):
    """An address in scope only through a name gets no bare-IP probe at all: an IP request reaches
    the CDN's default page, so the one URL worth asking for is the name's, Host header and SNI
    pinned to that address — and there is no second call with the bare URL and no -H."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    guard = web_plays(tmp_path,
                      {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]})
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert [a for t, a in guard.calls if t == "httpx"] == [
        ["-u", "https://192.0.2.3:443", *NAME_PIN, *HTTPX_JSON, "-o", f"httpx-{NAME}.json"]]
    assert result.counts["name_targets"] == 1
    vet_calls(guard, scope=NAME_SCOPE, names=((NAME, ("192.0.2.3",)),))


def test_an_in_scope_address_still_gets_its_bare_ip_probe(tmp_path):
    """A site address the run owns outright, with no name pointing at it: today's one plain call,
    argv byte for byte, no Host header and no SNI name anywhere in it."""
    versions_json(tmp_path, {"192.0.2.7": [(443, "https", True)]})
    guard = web_plays(tmp_path, {"httpx.json": [hx_row("https://192.0.2.7:443", "192.0.2.7")]})
    web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert [a for t, a in guard.calls if t == "httpx"] == [["-u", "https://192.0.2.7:443",
                                                           *HTTPX_FLAGS]]
    assert guard.logs[0] == "httpx.log"


def test_an_address_that_is_both_in_scope_and_a_name_gets_both_calls(tmp_path):
    """192.0.2.4 is the site's AND one of the name's addresses: today's IP probe stays and the
    name's probe is added beside it, so the service is seen both ways."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)]})
    row = hx_row("https://192.0.2.4:443", "192.0.2.4")
    guard = web_plays(tmp_path, {"httpx.json": [row], f"httpx-{NAME}.json": [row]})
    web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.4",)),)))
    calls = {a[a.index("-o") + 1]: a for t, a in guard.calls if t == "httpx"}
    assert set(calls) == {"httpx.json", f"httpx-{NAME}.json"}   # sorted() would put the "-" first
    assert calls["httpx.json"] == ["-u", "https://192.0.2.4:443", *HTTPX_FLAGS]
    assert calls[f"httpx-{NAME}.json"] == ["-u", "https://192.0.2.4:443", *NAME_PIN, *HTTPX_JSON,
                                           "-o", f"httpx-{NAME}.json"]


def test_a_fragile_name_address_gets_no_web_probe(tmp_path):
    """Fragile beats a name the way it beats a range: the address is dropped before any candidate
    is built, so the group is empty and no tool is asked for anything."""
    versions_json(tmp_path, {"192.0.2.50": [(443, "https", True)]})
    guard = web_plays(tmp_path, {})
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.50",)),)))
    assert guard.calls == [] and guard.logs == []
    assert result.state == "done" and result.counts["urls"] == 0


def test_httpx_json_rows_carry_the_name_and_the_name_url(tmp_path):
    """After the merge the one file every later stage reads shows a name service under the name
    url, with the address it was pinned to as its ip — a device is still a device — and the fields
    the fingerprint is built from exactly as httpx wrote them."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    guard = web_plays(tmp_path,
                      {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]})
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert parse_httpx(tmp_path / "httpx.json") == [
        {"ip": "192.0.2.3", "port": 443, "scheme": "https", "url": f"https://{NAME}:443",
         "name": NAME, "status": 200, "title": "Login", "webserver": "nginx", "tech": ["Nginx"]}]
    raw = httpx_pairs(tmp_path / "httpx.json")[0][0][1]
    assert raw["hash"]["body_sha256"] == "a" * 64 and raw["header"]["content_type"] == "text/html"
    assert result.counts["name_services"] == 1


def test_a_merged_name_row_keeps_its_ip_even_if_httpx_wrote_the_name_as_host(tmp_path):
    """parsers.httpx_pairs takes the ip from `host` first and drops a row with no IPv4, so once the
    merged url names the host, a `host` holding the name would lose that service in silence: the
    merge puts the call's pinned address there."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    guard = web_plays(tmp_path, {f"httpx-{NAME}.json": [hx_row(f"https://{NAME}:443", NAME)]})
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert [(r["ip"], r["url"], r["name"]) for r in parse_httpx(tmp_path / "httpx.json")] == [
        ("192.0.2.3", f"https://{NAME}:443", NAME)]
    assert result.counts.get("httpx_rows_dropped", 0) == 0


def test_two_names_on_one_address_answer_for_themselves_only(tmp_path):
    """The answered filter is one call's own business: app.example.com answered on the very address
    admin.example.com was silent on, so only app's group is a candidate for nuclei."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    row = hx_row("https://192.0.2.3:443", "192.0.2.3")
    guard = web_plays(tmp_path, {f"httpx-{NAME}.json": [row], f"httpx-{ADMIN}.json": []})
    names = ((NAME, ("192.0.2.3",)), (ADMIN, ("192.0.2.3",)))
    result = web.run(name_web_ctx(tmp_path, guard, names))
    assert [t for t, _ in guard.calls] == ["httpx", "httpx", "nuclei", "nuclei"]
    for _tool, args in guard.calls[2:]:
        assert args[:2] == ["-u", "https://192.0.2.3:443"]
        assert f"Host: {NAME}" in args and f"Host: {ADMIN}" not in args
    assert {a[a.index("-jle") + 1] for _t, a in guard.calls[2:]} == {
        f"nuclei-pass-a-{NAME}.jsonl", f"nuclei-pass-b-{NAME}.jsonl"}
    assert result.counts["name_services"] == 1
    vet_calls(guard, scope=NAME_SCOPE, names=names)


def test_each_name_gets_its_own_nuclei_pass_a_and_pass_b_call(tmp_path):
    """One Pass A and one Pass B call per name, because the guard lets a call name one host: each
    carries its own URLs, its Host header and SNI name, its own -jle file and its own log, and the
    plain group's today's two calls stand beside them."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    outs = {"httpx.json": [hx_row("https://192.0.2.7:443", "192.0.2.7")],
            f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]}
    guard = web_plays(tmp_path, outs)
    names = ((NAME, ("192.0.2.3",)),)
    result = web.run(name_web_ctx(tmp_path, guard, names))
    assert [t for t, _ in guard.calls] == ["httpx", "httpx", "nuclei", "nuclei", "nuclei", "nuclei"]
    passes = {a[a.index("-jle") + 1]: a for t, a in guard.calls if t == "nuclei"}
    assert sorted(passes) == [f"nuclei-pass-a-{NAME}.jsonl", "nuclei-pass-a.jsonl",
                              f"nuclei-pass-b-{NAME}.jsonl", "nuclei-pass-b.jsonl"]
    plain_a, name_a = passes["nuclei-pass-a.jsonl"], passes[f"nuclei-pass-a-{NAME}.jsonl"]
    assert plain_a[:2] == ["-u", "https://192.0.2.7:443"] and "-H" not in plain_a
    assert name_a[:2] == ["-u", "https://192.0.2.3:443"]
    assert name_a[name_a.index("-H") + 1] == f"Host: {NAME}"
    assert name_a[name_a.index("-sni") + 1] == NAME
    assert name_a[name_a.index("-jle") + 1] == f"nuclei-pass-a-{NAME}.jsonl"
    assert "-stats" in name_a and name_a[name_a.index("-si") + 1] == "30"
    assert [t for t in name_a if t == "-t"] == ["-t"] * len(pass_a_template_paths())
    plain_b, name_b = passes["nuclei-pass-b.jsonl"], passes[f"nuclei-pass-b-{NAME}.jsonl"]
    assert plain_b[:2] == ["-u", "https://192.0.2.7:443"] and "-as" in plain_b
    assert "-H" not in plain_b
    assert name_b[:2] == ["-u", "https://192.0.2.3:443"] and f"Host: {NAME}" in name_b
    assert name_b[name_b.index("-sni") + 1] == NAME and "-as" in name_b
    assert {"web-pass-a.log", "web-pass-b.log", f"web-pass-a-{NAME}.log",
            f"web-pass-b-{NAME}.log"} <= set(guard.logs)
    assert result.state == "done"
    vet_calls(guard, scope=NAME_SCOPE, names=names)


def test_a_name_call_hands_the_header_template_and_no_dropped_path(tmp_path):
    """The point of naming a service is the headers it answers with, so the name's own Pass A call
    carries the missing-header check in its -t set — a name run reports the same disclosures a run
    of the site's own addresses would — and no path the rule dropped as unshipped (F6): a name run
    that quietly lost a check would lose its whole point."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    outs = {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]}
    guard = web_plays(tmp_path, outs)
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    passes = {a[a.index("-jle") + 1]: a for t, a in guard.calls if t == "nuclei"}
    name_a = passes[f"nuclei-pass-a-{NAME}.jsonl"]
    assert f"Host: {NAME}" in name_a                      # the name call, not the plain group's
    t_vals = [name_a[i + 1] for i, a in enumerate(name_a) if a == "-t"]
    assert MISSING_HEADER in t_vals
    assert TECH_DISCLOSURE not in t_vals
    assert t_vals == list(pass_a_template_paths())        # the same set the plain call gets
    assert result.state == "done"


def test_the_merged_findings_carry_the_name_url(tmp_path):
    """nuclei wrote its line against the IP URL the call was pinned to; the merged file gives it
    back under the name it really served, with `ip` still the address, so the reports and the
    carry both see a name service and still know which device served it."""
    line = {"template-id": "env-disclosure", "info": {"severity": "info", "name": "a"},
            "host": "https://192.0.2.3:443", "ip": "192.0.2.3", "port": "443",
            "matched-at": "https://192.0.2.3:443/login", "extracted-results": ["x"]}
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)]})
    outs = {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")],
            f"nuclei-pass-a-{NAME}.jsonl": [line]}
    guard = web_plays(tmp_path, outs)
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    merged = json.loads((tmp_path / "nuclei.jsonl").read_text().splitlines()[0])
    assert merged["matched-at"] == f"https://{NAME}:443/login"
    assert merged["host"] == f"https://{NAME}:443"
    assert merged["ip"] == "192.0.2.3" and merged["port"] == "443"
    assert merged["extracted-results"] == ["x"]       # inside the template's own text: as written
    assert result.counts["findings"] == 1


def test_the_pass_a_requests_are_summed_over_the_calls(tmp_path):
    """One estimate for the stage, not one per call: a name call's total is read from its own log
    once it returns and adds to the plain call's, over the services of both, and Pass B's tag-less
    services are counted over every pass B log."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    outs = {"httpx.json": [hx_row("https://192.0.2.7:443", "192.0.2.7")],
            f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]}
    guard = web_plays(tmp_path, outs, logs={
        "web-pass-a.log": stats_line(230), f"web-pass-a-{NAME}.log": stats_line(100),
        "web-pass-b.log": NO_TAGS, f"web-pass-b-{NAME}.log": NO_TAGS})
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert result.counts["pass_a_total_requests"] == 330
    assert result.counts["pass_a_requests_per_service"] == 165       # 330 over 2 services
    assert result.counts["pass_b_services_without_tags"] == 2


def test_a_name_that_failed_pass_a_does_not_skip_the_names_after_it(tmp_path):
    """A Pass A that exits 1 is that one name's verdict, not a stop order for the rest of the
    run: every name's call is still made, a failed name's partial lines are still renamed to it,
    the later names' stats still count, and the failure says which name failed."""
    THIRD = "www.example.com"
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)],
                             "198.51.100.9": [(443, "https", True)],
                             "198.51.100.10": [(443, "https", True)]})
    partial = {"template-id": "env-disclosure", "info": {"severity": "info", "name": "a"},
               "host": "https://198.51.100.9:443", "ip": "198.51.100.9", "port": "443",
               "matched-at": "https://198.51.100.9:443/partial"}
    outs = {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")],
            f"httpx-{ADMIN}.json": [hx_row("https://198.51.100.9:443", "198.51.100.9")],
            f"httpx-{THIRD}.json": [hx_row("https://198.51.100.10:443", "198.51.100.10")],
            f"nuclei-pass-a-{ADMIN}.jsonl": [partial]}

    def handler(tool, args, log):
        rc = 1 if tool == "nuclei" and f"Host: {ADMIN}" in args else 0
        out = args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        (tmp_path / out).write_text("".join(json.dumps(o) + "\n" for o in outs.get(out, [])))
        if log == f"web-pass-a-{THIRD}.log":            # only the third name wrote its estimate
            (tmp_path / log).write_text(stats_line(200))
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    names = ((NAME, ("192.0.2.3",)), (ADMIN, ("198.51.100.9",)), (THIRD, ("198.51.100.10",)))
    result = web.run(name_web_ctx(tmp_path, guard, names))
    assert [t for t, _ in guard.calls] == ["httpx", "httpx", "httpx", "nuclei", "nuclei", "nuclei"]
    assert {a[a.index("-jle") + 1] for t, a in guard.calls if t == "nuclei"} == {   # no pass B
        f"nuclei-pass-a-{NAME}.jsonl", f"nuclei-pass-a-{ADMIN}.jsonl",
        f"nuclei-pass-a-{THIRD}.jsonl"}
    assert result.state == "failed"
    assert result.reason == f"nuclei pass A failed: {ADMIN} exited 1"
    assert result.counts["pass_a_total_requests"] == 200        # the third name's own log counted
    merged = json.loads((tmp_path / "nuclei.jsonl").read_text().splitlines()[0])
    assert merged["matched-at"] == f"https://{ADMIN}:443/partial"   # partial answer, still renamed


def test_a_failed_plain_pass_a_still_runs_the_name_calls_and_labels_it_addresses(tmp_path):
    """The bare-address call answers for every address, so its failure is reported under the
    label `addresses` — but it is one call's verdict only: the name calls after it are still made."""
    versions_json(tmp_path, {"192.0.2.7": [(443, "https", True)],
                             "192.0.2.3": [(443, "https", True)]})
    outs = {"httpx.json": [hx_row("https://192.0.2.7:443", "192.0.2.7")],
            f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")]}

    def handler(tool, args, log):
        rc = 2 if tool == "nuclei" and "-H" not in args else 0
        out = args[args.index("-o" if tool == "httpx" else "-jle") + 1]
        (tmp_path / out).write_text("".join(json.dumps(o) + "\n" for o in outs.get(out, [])))
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    result = web.run(name_web_ctx(tmp_path, guard, ((NAME, ("192.0.2.3",)),)))
    assert [a[a.index("-jle") + 1] for t, a in guard.calls if t == "nuclei"] == [
        "nuclei-pass-a.jsonl", f"nuclei-pass-a-{NAME}.jsonl"]   # the name ran after the failure
    assert result.state == "failed"
    assert result.reason == "nuclei pass A failed: addresses exited 2"


def test_the_counts_name_the_name_targets_and_services(tmp_path):
    """The run page says, beside the urls it asked about and the ones httpx confirmed, how many of
    this run's name targets it probed and how many name services came back."""
    versions_json(tmp_path, {"192.0.2.3": [(443, "https", True)],
                             "198.51.100.9": [(443, "https", True)]})
    names = ((NAME, ("192.0.2.3",)), (ADMIN, ("198.51.100.9",)))
    outs = {f"httpx-{NAME}.json": [hx_row("https://192.0.2.3:443", "192.0.2.3")],
            f"httpx-{ADMIN}.json": [hx_row("https://198.51.100.9:443", "198.51.100.9")]}
    guard = web_plays(tmp_path, outs)
    result = web.run(name_web_ctx(tmp_path, guard, names))
    assert result.state == "done"
    assert result.counts["name_targets"] == 2 and result.counts["name_services"] == 2
    vet_calls(guard, scope=NAME_SCOPE, names=names)


# --- tls: a name is tested as the name pinned to its address, and a mass timeout is retried ------
from scanengine.grammar import GRAMMARS, Ctx                                     # noqa: E402
from scanengine.scope import NameMap                                             # noqa: E402

CDN = "app.example.com"                 # RFC 2606; the edge it resolved to is outside the site
CDN_IP = "192.0.2.3"                    # RFC 5737: in scope for this run through CDN, nothing else
CDN_A, CDN_B = "a.example.com", "b.example.com"
# The site's own /24, narrowed to the ranges an engagement approved next to the run's hosts: .4,
# .7 and .8 are the site's outright, while the edge a name resolved to is in scope through that name
# alone — which is what makes it a name target rather than today's ip:port one.
TLS_SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.50/32"]).narrowed(
    ["192.0.2.4/32", "192.0.2.7/32", "192.0.2.8/32"])
# what a mass child killed at MAX_WAIT_TEST leaves behind: its problem, and a footer saying so
TIMEOUT_JSON = json.dumps([
    {"id": "scanProblem", "severity": "FATAL", "finding": "Connection timed out"},
    {"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])


def name_gctx(run_dir, pairs=()):
    """The grammar context for a tls run that named hosts, as cli.py builds one: the map is on the
    scope as well, which is what puts a name's address in scope for the call pinned to it."""
    names = NameMap(tuple(pairs))
    return Ctx(TLS_SCOPE.with_names(names), run_dir, run_dir / "tpl", names=names)


def name_tls_ctx(run_dir, guard, pairs, **over):
    """A tls context for a run that named hosts: `pairs` is its name→address map, put on the
    context's scope the way cli.py does it."""
    return make_ctx(run_dir, guard, scope=TLS_SCOPE, names=pairs,
                    tools=tool_infos("testssl"), **over)


def mass_and_named(tmp_path, bodies=None, timeout_all=False, retry=None, retry_rcs=None):
    """Plays the stage's one testssl-mass call over the file it wrote AND every single-target call
    that follows it (a name target's own call, a timed-out target's retry): each writes the file its
    own --jsonfile names, so one target's answer never stands in for another's. `bodies` maps a mass
    line's target to the JSON that call left there ("TIMEOUT" = a child killed at MAX_WAIT_TEST,
    None = no JSON at all), `retry` and `retry_rcs` the second call's answer and exit code."""
    seen = {}

    def handler(tool, args, log):
        if tool == "testssl-mass":
            GRAMMARS["testssl-mass"].vet(args, seen["gctx"])       # re-reads and re-validates
            path = Path(args[args.index("--file") + 1])
            lines = path.read_text().splitlines()
            seen["targets"] = [line.split(" ")[-1] for line in lines]
            for line in lines:
                toks = line.split(" ")
                body = TESTSSL_JSON if bodies is None else bodies.get(toks[-1], TESTSSL_JSON)
                Path(toks[toks.index("--logfile") + 1]).write_text(f"testssl {toks[-1]}\n")
                if body is not None:
                    Path(toks[toks.index("--jsonfile") + 1]).write_text(
                        TIMEOUT_JSON if body == "TIMEOUT" else body)
            if timeout_all:
                raise subprocess.TimeoutExpired(["testssl"], 1)
            return 0
        target = args[-1]
        body = TESTSSL_JSON if retry is None else retry.get(target, TESTSSL_JSON)
        if body is not None:
            out = Path(args[args.index("--jsonfile") + 1])
            (out if out.is_absolute() else tmp_path / out).write_text(
                TIMEOUT_JSON if body == "TIMEOUT" else body)
        return (retry_rcs or {}).get(target, 0)
    return FakeGuard(tmp_path, handler=handler), seen


def run_named_mass(tmp_path, guard, seen, pairs=(), **over):
    """Runs the tls stage as a run that named hosts would, with the mass file's vetting context."""
    seen["gctx"] = name_gctx(tmp_path, pairs)
    return tls.run(name_tls_ctx(tmp_path, guard, pairs, **over))


def test_a_name_tls_target_is_scanned_by_name_pinned_to_the_ip(tmp_path):
    """A CDN edge in scope only through an approved name is tested AS that name — it is the service
    the run asked about — with testssl's own --ip pinning the connection to the address the name
    resolved to, so the tool resolves nothing and cannot be answered by another host."""
    versions_json(tmp_path, {CDN_IP: [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    names = ((CDN, (CDN_IP,)),)
    result = tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    assert guard.calls == [("testssl", ["--quiet", "--jsonfile", f"tls/{CDN}_{CDN_IP}_443.json",
                                        "--protocols", "--vulnerable", "--ip", CDN_IP,
                                        f"{CDN}:443"])]
    assert guard.logs == [f"tls/{CDN}_{CDN_IP}_443.log"] and guard.timeouts == [tls.TARGET_TIMEOUT]
    vet_calls(guard, scope=TLS_SCOPE, names=names)
    # the file stem names the service and the edge it was pinned to: two names on one edge, or one
    # name on two edges, are two results and never one file
    assert sorted(p.name for p in (tmp_path / "tls").iterdir()) == [f"{CDN}_{CDN_IP}_443.json"]
    assert result.state == "done" and result.counts == {
        "targets": 1, "checked": 1, "failed": 0, "skipped": 0, "issues": 6,
        "parallel_source": "default"}
    assert sorted(read(tmp_path, "tls.json")) == [CDN_IP]       # a device is still a device


def test_a_range_tls_target_still_gets_ip_one_and_no_name_file(tmp_path):
    """An address the site owns outright is today's target and nothing else: a name the run also
    resolved does not follow it there. The argv is today's byte for byte, ending in the ip:port, and
    the guard's forced `--ip one` (resolve nothing) stands, since only a name call replaces it."""
    versions_json(tmp_path, {"192.0.2.7": [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    names = ((CDN, (CDN_IP,)),)
    tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    assert guard.calls == [("testssl", ["--quiet", "--jsonfile", "tls/192.0.2.7_443.json",
                                        "--protocols", "--vulnerable", "192.0.2.7:443"])]
    assert sorted(p.name for p in (tmp_path / "tls").iterdir()) == ["192.0.2.7_443.json"]
    final, _one = GRAMMARS["testssl"].vet(guard.calls[0][1], name_gctx(tmp_path, names))
    assert final[final.index("--ip") + 1] == "one"


def test_a_name_target_never_joins_the_mass_call(tmp_path):
    """The mass file carries one --ip for the whole call, not one per line, and four children
    against one CDN host is what timed out on 14 Nov: a name target is never a line in that file,
    it gets its own one-target testssl call while the site's own addresses batch as today."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)],
                             CDN_IP: [(443, "https", True)]})
    guard, seen = mass_and_named(tmp_path)
    names = ((CDN, (CDN_IP,)),)
    result = run_named_mass(tmp_path, guard, seen, names)
    assert sorted(t for t, _ in guard.calls) == ["testssl", "testssl-mass"]
    assert seen["targets"] == ["192.0.2.4:443", "192.0.2.7:443"]        # the two plain ones only
    assert CDN not in (tmp_path / "tls" / "targets.txt").read_text()
    assert [a for t, a in guard.calls if t == "testssl"] == [
        ["--quiet", "--jsonfile", f"tls/{CDN}_{CDN_IP}_443.json", "--protocols", "--vulnerable",
         "--ip", CDN_IP, f"{CDN}:443"]]
    assert result.state == "done"
    assert {k: result.counts[k] for k in ("targets", "checked", "failed", "mode", "parallel")} == {
        "targets": 3, "checked": 3, "failed": 0, "mode": "parallel", "parallel": 4}
    vet_calls(guard, scope=TLS_SCOPE, names=names)


def test_two_names_on_one_address_are_two_tls_targets(tmp_path):
    """An edge serving two approved names is checked twice, once per name: the certificate and the
    protocol set are per name, so one answer cannot speak for the other's, and each result is its
    own file."""
    versions_json(tmp_path, {CDN_IP: [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    names = ((CDN_A, (CDN_IP,)), (CDN_B, (CDN_IP,)))
    result = tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    assert sorted(a[-1] for _t, a in guard.calls) == [f"{CDN_A}:443", f"{CDN_B}:443"]
    assert sorted(p.name for p in (tmp_path / "tls").iterdir()) == [
        f"{CDN_A}_{CDN_IP}_443.json", f"{CDN_B}_{CDN_IP}_443.json"]
    assert result.state == "done"
    assert result.counts["targets"] == 2 and result.counts["checked"] == 2
    assert result.counts["failed"] == 0 and result.counts["issues"] == 12     # 6 rows, per name
    vet_calls(guard, scope=TLS_SCOPE, names=names)


def test_one_name_on_two_addresses_is_two_tls_results(tmp_path):
    """A name that resolved to two approved addresses is two targets, one per edge: each answer
    speaks only for the address it connected to, and the file stem carries the address too — a
    tls/<name>_<port> stem would drop the second answer into the first target's file."""
    A9, A10 = "198.51.100.9", "198.51.100.10"          # RFC 5737, both in the name map
    versions_json(tmp_path, {A9: [(443, "https", True)], A10: [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    names = ((CDN, (A9, A10)),)
    result = tls.run(name_tls_ctx(tmp_path, guard, names, intensity=SEQUENTIAL))
    by_pin = {a[a.index("--ip") + 1]: a for _t, a in guard.calls}
    assert len(guard.calls) == 2 and set(by_pin) == {A9, A10}   # two calls, one per address
    assert by_pin[A9][2] == f"tls/{CDN}_{A9}_443.json"
    assert by_pin[A10][2] == f"tls/{CDN}_{A10}_443.json"
    assert {p.name for p in (tmp_path / "tls").iterdir()} == {
        f"{CDN}_{A9}_443.json", f"{CDN}_{A10}_443.json"}
    assert result.state == "done"
    assert result.counts["targets"] == 2 and result.counts["checked"] == 2
    assert result.counts["failed"] == 0 and result.counts["issues"] == 12     # 6 rows per answer
    saved = read(tmp_path, "tls.json")
    assert len(saved) == 2 and set(saved) == {A9, A10}    # both read into the results
    assert all(r["name"] == CDN for rows in saved.values() for r in rows)
    vet_calls(guard, scope=TLS_SCOPE, names=names)


def test_the_tls_rows_keep_the_ip_and_carry_the_name(tmp_path):
    """Inventory, the rules and the device pages key on the address, so a name's rows sit under the
    address it was pinned to like any other's; the row says which name served it, and a plain
    target's rows carry no name key at all."""
    versions_json(tmp_path, {CDN_IP: [(443, "https", True)], "192.0.2.7": [(443, "https", True)]})
    guard = play_testssl(tmp_path)
    tls.run(name_tls_ctx(tmp_path, guard, ((CDN, (CDN_IP,)),), intensity=SEQUENTIAL))
    saved = read(tmp_path, "tls.json")
    assert sorted(saved) == [CDN_IP, "192.0.2.7"]
    assert {r["name"] for r in saved[CDN_IP]} == {CDN}
    assert all(r["port"] == 443 for r in saved[CDN_IP])
    assert all("name" not in r for r in saved["192.0.2.7"])


def test_a_mass_timeout_is_retried_once_sequentially(tmp_path):
    """A mass child killed at MAX_WAIT_TEST says nothing about the host, only about the batch it was
    in: the target gets a testssl to itself and its own file (testssl never overwrites the one the
    mass pass left), and an answer there counts as checked."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    guard, seen = mass_and_named(tmp_path, bodies={"192.0.2.7:443": "TIMEOUT"})
    result = run_named_mass(tmp_path, guard, seen)
    assert seen["targets"] == ["192.0.2.4:443", "192.0.2.7:443"]
    assert [a for t, a in guard.calls if t == "testssl"] == [
        ["--quiet", "--jsonfile", "tls/192.0.2.7_443.retry.json", "--protocols", "--vulnerable",
         "192.0.2.7:443"]]
    assert guard.logs[-1] == "tls/192.0.2.7_443.retry.log"      # its log is new too: not ERR_FCREATE
    assert guard.timeouts[-1] == tls.TARGET_TIMEOUT
    c = result.counts
    assert (c["targets"], c["checked"], c["failed"], c["retried"], c["recovered"]) == (
        2, 2, 0, 1, 1)
    assert c.get("errors", {}) == {}                            # answered: nothing left to report
    assert "192.0.2.7" in read(tmp_path, "tls.json")             # the retry's own rows
    assert (tmp_path / "tls" / "192.0.2.7_443.json").exists()    # the mass answer, untouched


def test_a_retry_that_times_out_again_stays_failed_and_says_so(tmp_path):
    """One retry, not a second chance at a slow host: when the answer is still no answer the target
    keeps the error name the mass pass gave it, and `failed` is the post-retry number."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    guard, seen = mass_and_named(tmp_path, bodies={"192.0.2.7:443": "TIMEOUT"},
                                 retry={"192.0.2.7:443": "TIMEOUT"})
    result = run_named_mass(tmp_path, guard, seen)
    assert len([t for t, _ in guard.calls if t == "testssl"]) == 1               # ONCE
    c = result.counts
    assert c["retried"] == 1 and "recovered" not in c                            # only when non-zero
    assert c["checked"] == 1 and c["failed"] == 1
    assert c["errors"] == {tls.MASS_TIMEOUT: 1}
    assert result.state == "done" and "192.0.2.7" not in read(tmp_path, "tls.json")


def test_the_retry_runs_one_testssl_at_a_time(tmp_path):
    """The retry exists to take the load off the host the batch put under, so it is one testssl per
    timed-out target: two such targets are two calls of one target each, never one call with two."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)],
                             "192.0.2.8": [(443, "https", True)]})
    guard, seen = mass_and_named(tmp_path, bodies={"192.0.2.4:443": "TIMEOUT",
                                                   "192.0.2.7:443": "TIMEOUT"})
    result = run_named_mass(tmp_path, guard, seen)
    retried = [a for t, a in guard.calls if t == "testssl"]
    assert len(retried) == 2
    for args in retried:
        assert sum(1 for a in args if a.endswith(":443")) == 1                   # never two targets
    assert sorted(a[-1] for a in retried) == ["192.0.2.4:443", "192.0.2.7:443"]
    assert {a[a.index("--jsonfile") + 1] for a in retried} == {
        "tls/192.0.2.4_443.retry.json", "tls/192.0.2.7_443.retry.json"}
    assert result.counts["retried"] == 2 and result.counts["recovered"] == 2
    assert result.counts["checked"] == 3 and result.counts["failed"] == 0


def test_a_sequential_timeout_is_not_retried(tmp_path):
    """On the sequential path a target already had a testssl to itself and still ran out of time; a
    second one would do the same, so the timeout stands as that target's answer."""
    versions_json(tmp_path, {"192.0.2.4": [(443, "https", True)],
                             "192.0.2.7": [(443, "https", True)]})
    guard = play_testssl(tmp_path, timeout_on=("192.0.2.7:443",))
    result = tls.run(make_ctx(tmp_path, guard, tools=tool_infos("testssl"),
                              intensity=SEQUENTIAL))
    assert [a[-1] for _t, a in guard.calls] == ["192.0.2.4:443", "192.0.2.7:443"]
    assert result.state == "done"
    assert result.counts["checked"] == 1 and result.counts["failed"] == 1
    assert "retried" not in result.counts and "recovered" not in result.counts
    assert not (tmp_path / "tls" / "192.0.2.7_443.retry.json").exists()


# --- ports: confirm by port-list group, naabu rate by host count (scan-speed Task 7) ----------
import re                                                           # noqa: E402

from scanengine.guard import Guard                                   # noqa: E402
from scanengine.intensity import SCALE, TODAY                        # noqa: E402

GROUPED = [("192.0.2.2", 22), ("192.0.2.2", 80), ("192.0.2.3", 80), ("192.0.2.3", 22),
           ("192.0.2.4", 443)]


def confirm_all(tmp_path, found):
    """naabu finds `found`; each nmap call answers with an XML of exactly the hosts and ports it was
    asked about (so a probe of an unfound port would show up in ports.json)."""
    def handler(tool, args, log):
        if tool == "naabu":
            (tmp_path / "naabu.json").write_text("".join(naabu_line(*f) for f in found))
            return 0
        ps = [int(p) for p in args[args.index("-p") + 1].split(",")]
        ips = [a for a in args[args.index("--stats-every") + 2:] if a != "-oX" and a[0].isdigit()]
        out = tmp_path / args[args.index("-oX") + 1]
        out.write_text(nmap_xml(*(xhost(ip, ports="".join(xport(p, "x") for p in ps)) for ip in ips)))
        return 0
    return FakeGuard(tmp_path, handler=handler)


def test_today_argv_equals_main(tmp_path):
    # one nmap slot: main's single call over the union of the ports and every host that has one
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    guard = confirm_all(tmp_path, GROUPED)
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100}, intensity=TODAY,
                       tools=tool_infos("nmap", "naabu")))
    assert guard.calls[1] == ("naabu", naabu_sig_argv("192.0.2.2,192.0.2.3,192.0.2.4"))   # Z3
    assert guard.calls[2:] == [
        ("nmap", ["-sT", "-Pn", "-n", "-p", "22,80,443", "--max-retries", "1", "--stats-every",
                  "30s", "192.0.2.2", "192.0.2.3", "192.0.2.4", "-oX", "ports.xml"])]
    assert guard.logs[2:] == ["ports.log"] and not (tmp_path / "ports").exists()


def test_confirm_groups_by_port_list(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    guard = confirm_all(tmp_path, GROUPED)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100}, intensity=SCALE,
                                tools=tool_infos("nmap", "naabu")))
    nmaps = sorted(a for t, a in guard.calls if t == "nmap")
    assert len(nmaps) == 2
    assert sorted((a[a.index("-p") + 1], a[a.index("-oX") - 1], a[a.index("-oX") + 1])
                  for a in nmaps) == [("22,80", "192.0.2.3", "ports/0.xml"),
                                      ("443", "192.0.2.4", "ports/1.xml")]
    assert sorted(guard.logs) == ["naabu-extra.log", "naabu.log", "ports/0.log", "ports/1.log"]
    vet_calls(guard)
    assert result.state == "done" and result.counts["open_ports"] == 5
    # the per-group files are what derive reads back (a re-derive of a finished run)
    assert ports.derive(tmp_path).counts == {"hosts": 3, "with_open": 3, "open_ports": 5}


def test_no_host_probed_on_port_naabu_did_not_find(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    guard = confirm_all(tmp_path, GROUPED)
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100}, intensity=SCALE,
                       tools=tool_infos("nmap", "naabu")))
    saved = {ip: [p["port"] for p in ps] for ip, ps in read(tmp_path, "ports.json").items()}
    assert saved == {"192.0.2.2": [22, 80], "192.0.2.3": [22, 80], "192.0.2.4": [443]}


def test_every_confirm_group_failing_is_partial_under_scale(tmp_path):
    """PORTS-FAIL-1 (R27) replaced "failed": naabu's data stands. `today` keeps failed (below)."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE))
    ok = confirm_all(tmp_path, GROUPED)
    guard = FakeGuard(tmp_path, handler=lambda t, a, l: ok.handler(t, a, l) if t == "naabu" else 1)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100}, intensity=SCALE,
                                tools=tool_infos("nmap", "naabu")))
    assert result.state == "partial" and "nmap exited 1" in result.reason
    assert len(result.counts["failed_groups"]) == 2          # (22, 80) on two hosts, (443,) on one


def test_naabu_rate_by_host_count(tmp_path):
    """The stage names no rate; the real guard injects it from the call's own host count."""
    def naabu_rate_for(n):
        run = tmp_path / str(n)
        run.mkdir()
        hosts = [f"192.0.2.{i}" for i in range(10, 10 + n)]
        (run / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                                    for ip in hosts]))
        shutil.copy(CONFIG / "rules.yml", run / "rules.yml")     # its own config_dir (Z3)
        guard = FakeGuard(run, handler=lambda t, a, l: 0)
        scope = make_ctx(run, guard).scope
        ports.run(make_ctx(run, guard, profile={"top_ports": 100}, intensity=SCALE,
                           tools=tool_infos("nmap", "naabu")))
        real = Guard(Ctx(scope, run, tmp_path / "tpl"), tmp_path / f"audit{n}.jsonl",
                     {"naabu": "/bin/true"}, GRAMMARS, intensity=SCALE)
        argv = real.vet(*guard.calls[0])
        return argv[argv.index("-rate") + 1]
    assert naabu_rate_for(75) == "1000" and naabu_rate_for(1) == "20"


# --- NEXT 345: httpx asks the open, confirmed ports nmap did not name http, in a call of its own ----------------
# (web.probe_only; spec /data/agentic/briefs/lanes-9d/B/spec-345.md v2). A test may import tiers; web.py may not.
from scanengine import tiers                                         # noqa: E402
from scanengine.grammar import Refused                               # noqa: E402
from scanengine.guard import QuietRefused, Stopped                   # noqa: E402

P_IP = "192.0.2.2"
PROBE_ARGS = [*HTTPX_JSON, "-o", "httpx-probe.json"]
# the protocols nmap names from a probe match that are never asked once they carry a product (spec 2g); pinned whole
NON_WEB = {"ssh", "microsoft-ds", "netbios-ssn", "msrpc", "ms-wbt-server", "mysql", "postgresql", "ms-sql-s",
           "oracle-tns", "ldap", "kerberos-sec", "domain", "smtp", "imap", "pop3", "ftp", "telnet", "vnc", "rdp",
           "redis", "mongodb", "amqp", "mqtt", "sip", "snmp", "ntp", "rpcbind", "nfs", "x11"}


def vrow(port, service="", product="", ssl=False):
    """One versions.json port row as parsers._port writes it."""
    return {"port": port, "proto": "tcp", "service": service, "product": product,
            "scripts": {"ssl-cert": "x"} if ssl else {}, "cert_sha1": None}


def prow(port, proto="tcp", service="", unconfirmed=False):
    """One ports.json row as the ports stage writes it (a None proto: the key left out)."""
    row = {"port": port, "service": service, "product": "", "scripts": {}, "cert_sha1": None}
    if proto is not None:
        row["proto"] = proto
    if unconfirmed:
        row["unconfirmed"] = True
    return row


def vtable(table):
    return {ip: {"ports": rows, "hostscripts": {}} for ip, rows in table.items()}


def plant_probe(tmp_path, vers, ports=None):
    """versions.json from `vers` ({ip: [vrow]}; None: no versions file, the quick profile) and ports.json: each
    versions row's port, confirmed tcp, unless `ports` ({ip: [prow]}) says otherwise."""
    if vers is not None:
        (tmp_path / "versions.json").write_text(json.dumps(vtable(vers)))
    if ports is None:
        ports = {ip: [prow(r["port"]) for r in rows] for ip, rows in vers.items()}
    (tmp_path / "ports.json").write_text(json.dumps(ports))


def probe_plays(tmp_path, outs, probe_rc=0, probe_raises=None):
    """web_plays, plus the probe call's own ending: it writes its file first (rows a failed call left behind must
    not be used), then exits `probe_rc` or raises `probe_raises`."""
    inner = web_plays(tmp_path, outs).handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if log == "httpx-probe.log":
            if probe_raises is not None:
                raise probe_raises
            return probe_rc
        return rc
    return FakeGuard(tmp_path, handler=handler)


def asked(args):
    return [args[i + 1] for i, a in enumerate(args) if a == "-u"]


def httpx_calls(guard):
    return [(args, log, t_out) for (tool, args), log, t_out in zip(guard.calls, guard.logs, guard.timeouts)
            if tool == "httpx"]


def first_nuclei(guard):
    return next(asked(args) for tool, args in guard.calls if tool == "nuclei")


def run_web_probe(tmp_path, guard, **over):
    over.setdefault("profile", {"nuclei": True})
    over.setdefault("tools", tool_infos("nuclei", "httpx"))
    return web.run(make_ctx(tmp_path, guard, **over))


PLAIN_80 = {"httpx.json": [hx_row(f"http://{P_IP}:80", P_IP, 80, "http")]}


@pytest.mark.parametrize("port,service", [(9000, "cslistener"), (9999, "abyss"), (5601, "esmagent"),
                                          (55000, "unknown")])
@pytest.mark.parametrize("answer", ["http", "https", None])
def test_345_t1_a_table_named_port_gets_its_own_httpx_call_and_nuclei_its_answer(tmp_path, port, service,
                                                                                  answer):
    """T1: a port -sV named from nmap's table (empty product) is asked in a call of its own, after today's, under
    its own ceiling; nuclei gets it only if httpx answered, at the scheme httpx answered on (asked http://,
    answered https:// -> https:// to nuclei), and the answered row joins httpx.json for every later reader."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(port, service)]})
    got = [hx_row(f"{answer}://{P_IP}:{port}", P_IP, port, answer)] if answer else []
    guard = probe_plays(tmp_path, PLAIN_80 | {"httpx-probe.json": got})
    result = run_web_probe(tmp_path, guard)
    assert httpx_calls(guard) == [
        (["-u", f"http://{P_IP}:80", *HTTPX_FLAGS], "httpx.log", web.HTTPX_TIMEOUT),
        (["-u", f"http://{P_IP}:{port}", *PROBE_ARGS], "httpx-probe.log", web.PROBE_TIMEOUT)]
    want = [f"http://{P_IP}:80"] + ([f"{answer}://{P_IP}:{port}"] if answer else [])
    assert first_nuclei(guard) == want
    assert result.state == "done", result
    assert result.counts["probe_only"] == 1 and "probe_only_failed" not in result.counts
    assert result.counts["probe_only_answered"] == (1 if answer else 0)
    assert result.counts["urls"] == 1 and result.counts["confirmed"] == len(want)
    rows, _dropped = httpx_pairs(tmp_path / "httpx.json")
    assert sorted((r["scheme"], r["port"]) for r, _raw in rows) == sorted(
        [("http", 80)] + ([(answer, port)] if answer else []))


def test_345_t1_only_an_asked_socket_answers_and_a_failed_row_does_not(tmp_path):
    """A row of the probe file for a socket the call never asked (another port, another address) or marked failed is
    no answer: nuclei and httpx.json never see it (fail closed)."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    stray = [hx_row(f"http://{P_IP}:9001", P_IP, 9001, "http"),
             hx_row("http://192.0.2.3:9000", "192.0.2.3", 9000, "http"),
             hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http") | {"failed": True}]
    guard = probe_plays(tmp_path, PLAIN_80 | {"httpx-probe.json": stray})
    result = run_web_probe(tmp_path, guard)
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert result.counts["probe_only"] == 1 and result.counts["probe_only_answered"] == 0
    assert result.counts["unparsed"] == 3          # r1 (hunter #1, #2): every probe row not used is counted
    rows, _dropped = httpx_pairs(tmp_path / "httpx.json")
    assert [(r["ip"], r["port"]) for r, _raw in rows] == [(P_IP, 80)]


def test_345_t1_a_host_with_no_todays_candidate_still_gets_the_probe_call(tmp_path):
    """No plain URL at all (no port named http): the probe call alone runs, and its answer reaches nuclei."""
    plant_probe(tmp_path, {P_IP: [vrow(9000, "cslistener")]})
    guard = probe_plays(tmp_path, {"httpx-probe.json": [hx_row(f"https://{P_IP}:9000", P_IP, 9000)]})
    result = run_web_probe(tmp_path, guard)
    assert [log for _a, log, _t in httpx_calls(guard)] == ["httpx-probe.log"]
    assert first_nuclei(guard) == [f"https://{P_IP}:9000"]
    assert result.counts["probe_only_answered"] == 1 and result.state == "done"


def test_345_t2_a_fragile_host_gets_no_probe_only_url(tmp_path):
    """T2: the fragile .4 has the same unnamed port as .2: only .2 is asked."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")],
                           "192.0.2.4": [vrow(80, "http"), vrow(9000, "cslistener")]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.4/32"])
    guard = probe_plays(tmp_path, PLAIN_80)
    result = run_web_probe(tmp_path, guard, scope=scope)
    assert [asked(a) for a, log, _t in httpx_calls(guard) if log == "httpx-probe.log"] == [
        [f"http://{P_IP}:9000"]]
    assert not [a for _t, args in guard.calls for a in args if "192.0.2.4" in a]
    assert result.counts["probe_only"] == 1


def test_345_t2_a_fragile_only_host_makes_no_probe_call(tmp_path):
    plant_probe(tmp_path, {"192.0.2.4": [vrow(9000, "cslistener")]})
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.4/32"])
    guard = probe_plays(tmp_path, {})
    result = run_web_probe(tmp_path, guard, scope=scope)
    assert guard.calls == [] and "probe_only" not in result.counts


def _signature_ports():
    """Every port a positive condition of the built-in printer, camera, OT/ICS and medical port signatures names."""
    found = set()
    for sig in rules.load(CONFIG / "rules.yml").fragile:
        if sig.id in ("printer-ports", "camera-ports", "medical-ports") or sig.id.startswith("ot-ics-"):
            for key in ("ports_any", "ports_all", "ports_only"):
                found |= set(sig.when.get(key, []))
    return found


def test_345_t3_the_never_asked_ports_hold_tiers_and_every_signature_port():
    """MF-1: web.py keeps a frozen copy (it may not import tiers); this pins it as a superset of tiers' never-read
    ports, 5357 and every built-in signature port, and its service copy equal to tiers'."""
    sig = _signature_ports()
    assert {9100, 515, 631, 554, 37777, 502, 104} <= sig
    assert isinstance(web.NO_HTTP_PORTS, frozenset) and isinstance(web.NEVER_SERVICES, frozenset)
    assert web.NO_HTTP_PORTS >= tiers.NEVER_PORTS | {5357} | sig
    assert web.NEVER_SERVICES == tiers.NEVER_SERVICES


@pytest.mark.parametrize("port", sorted(tiers.NEVER_PORTS | {5357, 37777}))
def test_345_t3_a_never_probe_port_is_never_asked(port):
    """T3: a never-read port with an unnamed, product-less row is never a probe-only URL; 9000 beside it is."""
    v = vtable({P_IP: [vrow(port, "unknown"), vrow(9000, "unknown")]})
    assert web.probe_only(v, {P_IP: [prow(port), prow(9000)]}) == [(P_IP, f"http://{P_IP}:9000")]


@pytest.mark.parametrize("service", sorted(tiers.NEVER_SERVICES))
@pytest.mark.parametrize("where", ["versions", "ports", "versions-odd-case"])
def test_345_t3_a_never_read_service_name_is_never_asked(service, where):
    """T3: a jetdirect / ipp / printer / pdl-datastream name, in the versions row or in ports.json, on any port."""
    vname = service if where == "versions" else service.upper() + " " if where == "versions-odd-case" else "unknown"
    v = vtable({P_IP: [vrow(7000, vname), vrow(9000, "unknown")]})
    p = {P_IP: [prow(7000, service=service if where == "ports" else ""), prow(9000)]}
    assert web.probe_only(v, p) == [(P_IP, f"http://{P_IP}:9000")]


@pytest.mark.parametrize("service", sorted(tiers.NEVER_SERVICES))
def test_345_t3_a_udp_never_service_row_keeps_the_tcp_port_of_that_number_out(service):
    """r1 (pr-test-analyzer M3b): a never-read name on a udp row (versions or ports.json) keeps that port number out on
    tcp too (the code reads the never-names on any proto: stricter than spec 2f, pinned so the choice is deliberate)."""
    udp = vrow(7000, service) | {"proto": "udp"}
    v = vtable({P_IP: [udp, vrow(7000, "unknown"), vrow(9000, "unknown")]})
    assert web.probe_only(v, {P_IP: [prow(7000), prow(9000)]}) == [(P_IP, f"http://{P_IP}:9000")]
    v = vtable({P_IP: [vrow(7000, "unknown"), vrow(9000, "unknown")]})
    p = {P_IP: [prow(7000, proto="udp", service=service), prow(7000), prow(9000)]}
    assert web.probe_only(v, p) == [(P_IP, f"http://{P_IP}:9000")]


def test_345_t3_a_udp_row_is_never_an_http_url():
    """MF-6c: only tcp rows (a missing proto is tcp, as the parsers write it)."""
    v = vtable({P_IP: [vrow(9000, "unknown"), vrow(9001, "unknown")]})
    p = {P_IP: [prow(9000, proto="udp"), prow(9001, proto=None)]}
    assert web.probe_only(v, p) == [(P_IP, f"http://{P_IP}:9001")]


@pytest.mark.parametrize("service,product,is_asked", [
    ("ssh", "OpenSSH 9.6p1", False), ("microsoft-ds", "Samba smbd 4", False),
    ("ssh", "", True), ("microsoft-ds", "", True),
    ("cslistener", "Some Server 1.0", True), ("docker", "Docker 24", True), ("unknown", "", True),
    ("", "", True)])
def test_345_t4_a_probe_matched_protocol_with_a_product_is_not_asked(service, product, is_asked):
    """T4 (MF-6): only a listed protocol nmap identified by a probe match (a product) is skipped; the same name with
    no product, or an unlisted name with one, is asked."""
    v = vtable({P_IP: [vrow(9000, service, product)]})
    assert web.probe_only(v, {P_IP: [prow(9000)]}) == ([(P_IP, f"http://{P_IP}:9000")] if is_asked else [])


@pytest.mark.parametrize("service", sorted(NON_WEB))
def test_345_t4_every_listed_protocol_with_a_product_is_not_asked(service):
    assert web.NON_WEB_SERVICES == frozenset(NON_WEB)
    v = vtable({P_IP: [vrow(9000, service, "X 1.0"), vrow(9001, service)]})
    assert web.probe_only(v, {P_IP: [prow(9000), prow(9001)]}) == [(P_IP, f"http://{P_IP}:9001")]


@pytest.mark.parametrize("tools", [tool_infos("nuclei"), tool_infos("nuclei", rejected=("httpx",))])
def test_345_t5_without_httpx_nuclei_gets_todays_candidates_exactly(tmp_path, tools):
    """T5: no httpx to answer: probe-only URLs are dropped, never handed to nuclei."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    guard = probe_plays(tmp_path, {})
    result = run_web_probe(tmp_path, guard, tools=tools)
    assert [t for t, _a in guard.calls if t == "httpx"] == []
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert "probe_only" not in result.counts


@pytest.mark.parametrize("vers,ports,want", [
    # MF-5a: the host's -sV failed (versions has others, not it): today's port-number fallback only
    ({"192.0.2.3": [vrow(80, "http")]}, {P_IP: [prow(80), prow(9000)]}, []),
    # the quick profile: no versions stage at all
    (None, {P_IP: [prow(80), prow(9000)]}, []),
    # [J] a host with an unconfirmed port: the device may be the one struggling (R29)
    ({P_IP: [vrow(9000, "unknown")]}, {P_IP: [prow(9000), prow(22, unconfirmed=True)]}, []),
    # an unconfirmed port itself is never asked either
    ({P_IP: [vrow(9000, "unknown")]}, {P_IP: [prow(9000, unconfirmed=True)]}, []),
    # 2h: a confirmed port with no row in its host's entry: asked, http
    ({P_IP: [vrow(80, "http")]}, {P_IP: [prow(80), prow(9000)]}, [(P_IP, f"http://{P_IP}:9000")]),
    # today's rule already picked it (named http, or a WEB_PORTS number): not asked twice
    ({P_IP: [vrow(9000, "http-alt"), vrow(8080, "unknown")]}, {P_IP: [prow(9000), prow(8080)]}, []),
    # a TLS row: https
    ({P_IP: [vrow(9000, "unknown", ssl=True)]}, None, [(P_IP, f"https://{P_IP}:9000")]),
    # a port only versions.json lists (not in ports.json): never asked
    ({P_IP: [vrow(9000, "unknown")]}, {P_IP: []}, []),
    # one port listed twice: one URL
    ({P_IP: [vrow(9000, "unknown")]}, {P_IP: [prow(9000), prow(9000)]}, [(P_IP, f"http://{P_IP}:9000")]),
    # an address that is no IPv4 (RFC 3849): no URL can be built for it safely
    ({"2001:db8::2": [vrow(9000, "unknown")]}, None, []),
    # r1 (pr-test-analyzer): -sV answered for the host but wrote no open row ("ports": []): 2h for every confirmed
    # port, so each is asked as http (a WEB_PORTS number too: with a versions entry today's rule reads only its rows)
    ({P_IP: []}, {P_IP: [prow(9000), prow(8080)]}, [(P_IP, f"http://{P_IP}:9000"), (P_IP, f"http://{P_IP}:8080")]),
])
def test_345_t6_which_hosts_and_ports_get_a_probe_only_url(vers, ports, want):
    """T6 + the input shapes: only a host -sV answered for, with every port confirmed, gets probe-only URLs."""
    v = vtable(vers) if vers is not None else None
    p = ports if ports is not None else {ip: [prow(r["port"]) for r in rows] for ip, rows in vers.items()}
    assert web.probe_only(v, p) == want


@pytest.mark.parametrize("vers,ports", [
    ({P_IP: "not a mapping"}, {P_IP: [prow(9000)]}),
    ({P_IP: {"ports": "not a list"}}, {P_IP: [prow(9000)]}),
    ({P_IP: {"hostscripts": {}}}, {P_IP: [prow(9000)]}),
    (vtable({P_IP: [vrow(9000, None)]}), {P_IP: [prow(9000)]}),
    (vtable({P_IP: [vrow(9000, "unknown", None)]}), {P_IP: [prow(9000)]}),
    (vtable({P_IP: [vrow(9000, "unknown") | {"port": "9000"}]}), {P_IP: [prow(9000)]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: [prow("9000")]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: [prow(True)]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: [prow(70000)]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: [prow(9000, service=None)]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: [prow(9000, proto=7)]}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: "not a list"}),
    (vtable({P_IP: [vrow(9000, "unknown")]}), {P_IP: ["not a row"]}),
])
def test_345_t6_a_row_it_cannot_read_gives_no_url(vers, ports):
    """Fail closed: a host entry, a port row or a field the function cannot read gives that host no probe-only URL."""
    assert web.probe_only(vers, ports) == []


@pytest.mark.parametrize("vers", [None, {"192.0.2.3": [vrow(80, "http")]}], ids=["quick profile", "failed sv host"])
def test_345_t6_web_run_quick_profile_or_a_failed_sv_host_makes_no_probe_call(tmp_path, vers):
    """MF-5a at web.run: no versions file (the quick profile), or a versions file with no entry for the host (its -sV
    failed): today's port-number fallback only, no probe call. (r1 pr-test-analyzer: the old name promised both.)"""
    plant_probe(tmp_path, vers, {P_IP: [prow(80), prow(9000)]})
    guard = probe_plays(tmp_path, PLAIN_80)
    result = run_web_probe(tmp_path, guard, profile={"nuclei": False})
    assert [log for _a, log, _t in httpx_calls(guard)] == ["httpx.log"]
    assert "probe_only" not in result.counts


def test_345_t6_an_address_in_scope_only_through_a_name_gets_no_probe_only_url(tmp_path):
    """Rule 3: the bare-address side only; .3 is reached only through NAME (its bare probe would meet the CDN's
    default page), .4 is the site's own and keeps its probe-only URL."""
    plant_probe(tmp_path, {"192.0.2.3": [vrow(443, "https", ssl=True), vrow(9000, "unknown")],
                           "192.0.2.4": [vrow(9000, "unknown")]})
    guard = probe_plays(tmp_path, {})
    pairs = ((NAME, ("192.0.2.3",)),)
    result = web.run(name_web_ctx(tmp_path, guard, pairs))
    probe = [asked(a) for a, log, _t in httpx_calls(guard) if log == "httpx-probe.log"]
    assert probe == [["http://192.0.2.4:9000"]]
    assert result.counts["probe_only"] == 1
    vet_calls(guard, scope=NAME_SCOPE, names=pairs)


@pytest.mark.parametrize("rc,raises,reason", [
    (1, None, "httpx exited 1"),
    (0, subprocess.TimeoutExpired("httpx", 0), "timed out after 20 min"),
])
def test_345_t7_a_failed_probe_call_keeps_the_stage_and_todays_services(tmp_path, rc, raises, reason):
    """T7 (MF-3): the probe call times out or exits non-zero: the stage is done, nuclei gets today's
    answered URLs exactly, the rows that call wrote are not used, and the counts say why in fixed words."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    left = [hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")]
    guard = probe_plays(tmp_path, PLAIN_80 | {"httpx-probe.json": left}, probe_rc=rc, probe_raises=raises)
    result = run_web_probe(tmp_path, guard)
    assert result.state == "done", result
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert result.counts["probe_only"] == 1 and result.counts["probe_only_answered"] == 0
    assert result.counts["probe_only_failed"] == reason
    assert result.counts["confirmed"] == 1
    rows, _dropped = httpx_pairs(tmp_path / "httpx.json")
    assert [(r["ip"], r["port"]) for r, _raw in rows] == [(P_IP, 80)]


@pytest.mark.parametrize("raises", [Stopped(), Refused("a reason the guard gave")], ids=["stop", "refused"])
def test_345_t7_a_stop_or_a_guard_refusal_of_the_probe_call_propagates(tmp_path, raises):
    """A Stop ends the run; a guard refusal other than the quiet race is never swallowed (as at today's calls,
    tests/test_selffix_wiring.py pins the stage's refusal handlers): no nuclei call follows."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    guard = probe_plays(tmp_path, PLAIN_80, probe_raises=raises)
    with pytest.raises(type(raises)):
        run_web_probe(tmp_path, guard)
    assert [t for t, _a in guard.calls] == ["httpx", "httpx"]


def test_345_t7_the_probe_call_race_drops_the_quiet_address_and_recalls_once(tmp_path):
    """The QuietRefused race at the probe call: .3 turns quiet as the call starts; ONE re-call asks .2 alone, and
    its answer reaches nuclei; .3 is recorded not checked."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")],
                           "192.0.2.3": [vrow(9000, "cslistener")]})
    quiet: set = set()
    inner = probe_plays(tmp_path, PLAIN_80 | {"httpx-probe.json": [hx_row(f"http://{P_IP}:9000", P_IP, 9000,
                                                                          "http")]}).handler

    def handler(tool, args, log):
        if log == "httpx-probe.log" and not quiet:
            quiet.add("192.0.2.3")
            raise QuietRefused("192.0.2.3: the device is quiet: no further checks")
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    probe = [asked(a) for a, log, _t in httpx_calls(guard) if log == "httpx-probe.log"]
    assert probe == [[f"http://{P_IP}:9000", "http://192.0.2.3:9000"], [f"http://{P_IP}:9000"]]
    assert first_nuclei(guard) == [f"http://{P_IP}:80", f"http://{P_IP}:9000"]
    assert {"item": "192.0.2.3", "why": "quiet"} in result.counts["not_checked"]
    assert result.counts["probe_only_answered"] == 1 and "probe_only_failed" not in result.counts
    assert result.counts["probe_only"] == 1         # r1 (hunter #3): the URLs really asked, the re-call's list


@pytest.mark.parametrize("recall", ["timeout", "quiet again"])
def test_345_t7_the_probe_recall_hung_or_raced_again_keeps_the_stage(tmp_path, recall):
    """The race's ONE re-call hangs, or meets the race again: the stage is done with today's answers; a hang is
    counted in fixed words, a second race only records the quiet address."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")],
                           "192.0.2.3": [vrow(9000, "cslistener")]})
    quiet: set = set()
    left = {"httpx-probe.json": [hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")]}
    inner = probe_plays(tmp_path, PLAIN_80 | left).handler
    second = {"timeout": subprocess.TimeoutExpired("httpx", 0),
              "quiet again": QuietRefused(f"{P_IP}: the device is quiet: no further checks")}[recall]

    def handler(tool, args, log):
        if log == "httpx-probe.log":
            inner(tool, args, log)                   # it wrote its rows: none may be used
            if not quiet:
                quiet.add("192.0.2.3")
                raise QuietRefused("192.0.2.3: the device is quiet: no further checks")
            raise second
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    assert [log for _a, log, _t in httpx_calls(guard)] == ["httpx.log", "httpx-probe.log", "httpx-probe.log"]
    assert result.state == "done", result
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert result.counts["probe_only_answered"] == 0
    assert result.counts.get("probe_only_failed") == {"timeout": "timed out after 20 min",
                                                      "quiet again": None}[recall]
    rows, _dropped = httpx_pairs(tmp_path / "httpx.json")
    assert [(r["ip"], r["port"]) for r, _raw in rows] == [(P_IP, 80)]



def test_345_no_probe_only_url_keeps_todays_calls_and_counts(tmp_path):
    """Every open port already a candidate: the stage's calls and counts are exactly today's."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http")]})
    guard = probe_plays(tmp_path, PLAIN_80)
    result = run_web_probe(tmp_path, guard, profile={"nuclei": False})
    assert httpx_calls(guard) == [(["-u", f"http://{P_IP}:80", *HTTPX_FLAGS], "httpx.log", web.HTTPX_TIMEOUT)]
    assert result.counts == {"urls": 1, "confirmed": 1, "unparsed": 0}


# --- 345 r1: the fix round's pins (reviews-verbatim/B-345-r1-*-59f40ad0.md) --------------------------------------------
import time                                                          # noqa: E402

from scanengine.stages import RECALL_FLOOR                           # noqa: E402


def probe_logs(guard):
    return [log for _a, log, _t in httpx_calls(guard) if log.startswith("httpx-probe")]


def test_345_r1_the_probe_list_never_outgrows_one_calls_argv_budget():
    """r1 (safety minor 1): an all-ports host (65,535 confirmed ports, -sV answered) is split into calls whose -u
    argv stays under PROBE_ARGV_BYTES (well under Linux's 2 MiB ARG_MAX, with the environment beside it); every URL
    is asked once, in order. httpx takes its targets as -u only (the grammar has no list file)."""
    rows = [vrow(p, "unknown") for p in range(1, 65536)]
    urls = [url for _ip, url in web.probe_only(vtable({P_IP: rows}), {P_IP: [prow(p) for p in range(1, 65536)]})]
    assert len(set(urls)) == len(urls) > 65000      # every port but the never-asked ones and today's picks
    chunks = web._probe_chunks(urls)
    assert len(chunks) > 1 and [u for c in chunks for u in c] == urls
    assert all(c and web._argv_bytes([a for u in c for a in ("-u", u)]) <= web.PROBE_ARGV_BYTES for c in chunks)
    assert web.PROBE_ARGV_BYTES <= 512 * 1024
    assert web._probe_chunks([]) == []


def test_345_r1_probe_chunks_get_their_own_files_and_every_answer(tmp_path, monkeypatch):
    """Over the budget: one call per chunk, each with its own -o file and log (the first keeps httpx-probe.json /
    .log), all under the one PROBE_TIMEOUT; each chunk's answers reach nuclei."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", 2 * web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(p, "unknown") for p in (9000, 9001, 9002)]})
    outs = {"httpx-probe.json": [hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")],
            "httpx-probe-2.json": [hx_row(f"https://{P_IP}:9002", P_IP, 9002)]}
    guard = probe_plays(tmp_path, outs)
    result = run_web_probe(tmp_path, guard)
    calls = httpx_calls(guard)
    assert [(asked(a), a[-1], log) for a, log, _t in calls] == [
        ([f"http://{P_IP}:9000", f"http://{P_IP}:9001"], "httpx-probe.json", "httpx-probe.log"),
        ([f"http://{P_IP}:9002"], "httpx-probe-2.json", "httpx-probe-2.log")]
    assert calls[0][2] == web.PROBE_TIMEOUT and 0 < calls[1][2] <= web.PROBE_TIMEOUT
    assert first_nuclei(guard) == [f"http://{P_IP}:9000", f"https://{P_IP}:9002"]
    assert (result.counts["probe_only"], result.counts["probe_only_answered"]) == (3, 2)
    assert "probe_only_failed" not in result.counts
    vet_calls(guard)


@pytest.mark.parametrize("ending,reason", [(1, "httpx exited 1"), ("timeout", "timed out after 20 min")])
def test_345_r1_a_failed_chunk_ends_the_probe_and_keeps_the_answers_before_it(tmp_path, monkeypatch, ending, reason):
    """The second chunk exits 1 or times out: its rows are not used, no third chunk is asked, the first chunk's
    answer stands, and probe_only counts the two chunks really asked. r2 (critical nit 2, hunter L1): the third
    chunk's URL is counted as not asked; after a timeout (the one deadline spent) its address is also not_checked
    no_time, as _recall_after records a re-call it could not start (an exit has no such word: the count alone)."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(p, "unknown") for p in (9000, 9001, 9002)]})
    outs = {"httpx-probe.json": [hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")],
            "httpx-probe-2.json": [hx_row(f"http://{P_IP}:9001", P_IP, 9001, "http")]}
    inner = web_plays(tmp_path, outs).handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if log != "httpx-probe-2.log":
            return rc
        if ending == "timeout":
            raise subprocess.TimeoutExpired("httpx", 0)
        return ending
    guard = FakeGuard(tmp_path, handler=handler)
    result = run_web_probe(tmp_path, guard)
    assert probe_logs(guard) == ["httpx-probe.log", "httpx-probe-2.log"]
    assert first_nuclei(guard) == [f"http://{P_IP}:9000"]
    assert result.state == "done", result
    assert result.counts["probe_only_failed"] == reason
    assert (result.counts["probe_only"], result.counts["probe_only_answered"]) == (2, 1)
    assert result.counts["probe_only_not_asked"] == 1
    no_time = [r for r in result.counts.get("not_checked", []) if r["why"] == "no_time"]
    assert no_time == ([{"item": P_IP, "why": "no_time"}] if ending == "timeout" else [])


@pytest.mark.parametrize("spent,called", [(web.PROBE_TIMEOUT - RECALL_FLOOR + 1, False), (300, True)])
def test_345_r1_the_next_chunk_starts_only_inside_the_one_probe_deadline(tmp_path, monkeypatch, spent, called):
    """Chunks share PROBE_TIMEOUT: a later chunk gets what is left of it, and is not started with less than
    RECALL_FLOOR left (counted as the probe's timeout, the URLs not asked are not counted as asked)."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(p, "unknown") for p in (9000, 9001)]})
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    inner = web_plays(tmp_path, {"httpx-probe.json": [hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")]}).handler

    def handler(tool, args, log):
        if log == "httpx-probe.log":
            clock[0] += spent
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    result = run_web_probe(tmp_path, guard)
    assert result.state == "done", result
    assert first_nuclei(guard) == [f"http://{P_IP}:9000"]
    if called:
        assert probe_logs(guard) == ["httpx-probe.log", "httpx-probe-2.log"]
        assert httpx_calls(guard)[1][2] == web.PROBE_TIMEOUT - spent
        assert result.counts["probe_only"] == 2 and "probe_only_failed" not in result.counts
        assert "probe_only_not_asked" not in result.counts and "not_checked" not in result.counts
    else:
        assert probe_logs(guard) == ["httpx-probe.log"]
        assert result.counts["probe_only"] == 1
        assert result.counts["probe_only_failed"] == "timed out after 20 min"
        # r2 (critical nit 2, hunter L1): the chunk not started is counted, and its address not_checked no_time
        assert result.counts["probe_only_not_asked"] == 1
        assert result.counts["not_checked"] == [{"item": P_IP, "why": "no_time"}]


def test_345_r2_the_quiet_set_is_read_again_before_every_chunk(tmp_path, monkeypatch):
    """r2 MUST-FIX (critical #1; 624b r1 must-fix 4: every call re-reads before it is built): .3 turns quiet while
    the first probe call runs; the second call's -u list leaves it out (the fake never raises the race, so only the
    re-read can), not_checked holds it quiet, and probe_only counts only what was sent."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", 2 * web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(9000, "unknown"), vrow(9001, "unknown")],
                           "192.0.2.3": [vrow(9000, "unknown")], "192.0.2.5": [vrow(9000, "unknown")]})
    quiet: set = set()
    inner = probe_plays(tmp_path, {}).handler

    def handler(tool, args, log):
        if log == "httpx-probe.log":
            quiet.add("192.0.2.3")                  # the mark lands while the first chunk runs
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    assert [(log, asked(a)) for a, log, _t in httpx_calls(guard)] == [
        ("httpx-probe.log", [f"http://{P_IP}:9000", f"http://{P_IP}:9001"]),
        ("httpx-probe-2.log", ["http://192.0.2.5:9000"])]
    assert result.counts["not_checked"] == [{"item": "192.0.2.3", "why": "quiet"}]
    assert result.counts["probe_only"] == 3 and "probe_only_not_asked" not in result.counts
    assert result.state == "done", result


@pytest.mark.parametrize("ending", ["deadline", "exit", "timeout"])
def test_345_r3_urls_left_unasked_are_read_against_the_quiet_set_first(tmp_path, monkeypatch, ending):
    """r3 (critical nit 1): .3 turns quiet while the first chunk runs, then the loop stops before the next chunk (the
    deadline floor trips, or the chunk exits 1 or times out). .3 gets only its quiet row and is not counted as not
    asked; .5 is counted (and, when the one deadline is spent, not_checked no_time)."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(9000, "unknown")], "192.0.2.3": [vrow(9000, "unknown")],
                           "192.0.2.5": [vrow(9000, "unknown")]})
    quiet: set = set()
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    inner = probe_plays(tmp_path, {}).handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if log == "httpx-probe.log":
            quiet.add("192.0.2.3")                              # the mark lands while the first chunk runs
            if ending == "deadline":
                clock[0] += web.PROBE_TIMEOUT - RECALL_FLOOR + 1
            elif ending == "timeout":
                raise subprocess.TimeoutExpired("httpx", 0)
            else:
                return 1
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    assert probe_logs(guard) == ["httpx-probe.log"]
    assert result.state == "done", result
    assert result.counts["probe_only_not_asked"] == 1
    want = [{"item": "192.0.2.3", "why": "quiet"}]
    if ending != "exit":
        want.append({"item": "192.0.2.5", "why": "no_time"})
    assert result.counts["not_checked"] == want


def test_345_r2_a_chunk_the_quiet_set_empties_makes_no_call(tmp_path, monkeypatch):
    """The re-read leaves a chunk empty: no call for it (no file, no log), and the next chunk still runs."""
    monkeypatch.setattr(web, "PROBE_ARGV_BYTES", web._argv_bytes(["-u", f"http://{P_IP}:9000"]))
    plant_probe(tmp_path, {P_IP: [vrow(9000, "unknown")], "192.0.2.3": [vrow(9000, "unknown")],
                           "192.0.2.5": [vrow(9000, "unknown")]})
    quiet: set = set()
    inner = probe_plays(tmp_path, {}).handler

    def handler(tool, args, log):
        if log == "httpx-probe.log":
            quiet.add("192.0.2.3")
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    assert [(log, asked(a)) for a, log, _t in httpx_calls(guard)] == [
        ("httpx-probe.log", [f"http://{P_IP}:9000"]), ("httpx-probe-3.log", ["http://192.0.2.5:9000"])]
    assert result.counts["probe_only"] == 2 and result.counts["not_checked"] == [{"item": "192.0.2.3", "why": "quiet"}]


@pytest.mark.parametrize("quiet,want", [({"192.0.2.3"}, [[f"http://{P_IP}:9000"]]), ({P_IP, "192.0.2.3"}, [])],
                         ids=["one quiet", "all quiet"])
def test_345_r1_the_quiet_filter_runs_before_the_probe_call(tmp_path, quiet, want):
    """r1 (safety minor 2, hunter #3): an address quiet before the stage is left out of the probe call's -u list
    (the fake guard never raises the race, so only the pre-call filter keeps it out); probe_only counts what was
    really asked, and an empty list makes no call at all."""
    plant_probe(tmp_path, {P_IP: [vrow(9000, "cslistener")], "192.0.2.3": [vrow(9000, "cslistener")]})
    guard = probe_plays(tmp_path, {})
    guard.quiet_set = lambda: frozenset(quiet)
    result = run_web_probe(tmp_path, guard)
    assert [asked(a) for a, log, _t in httpx_calls(guard) if log == "httpx-probe.log"] == want
    assert result.counts["probe_only"] == len(want)
    assert {"item": "192.0.2.3", "why": "quiet"} in result.counts["not_checked"]


def test_345_r1_unreadable_probe_lines_are_counted_unparsed(tmp_path):
    """r1 (hunter #1): a non-object line and a torn last line of httpx-probe.json are counted in `unparsed`, not lost;
    the good row beside them still answers."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    good = json.dumps(hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http"))
    inner = probe_plays(tmp_path, PLAIN_80).handler

    def handler(tool, args, log):
        rc = inner(tool, args, log)
        if log == "httpx-probe.log":
            (tmp_path / "httpx-probe.json").write_text(f'{good}\n[1, 2]\n{{"url": "http://{P_IP}:90')
        return rc
    guard = FakeGuard(tmp_path, handler=handler)
    result = run_web_probe(tmp_path, guard)
    assert result.counts["unparsed"] == 2
    assert result.counts["probe_only_answered"] == 1
    assert first_nuclei(guard) == [f"http://{P_IP}:80", f"http://{P_IP}:9000"]


@pytest.mark.parametrize("port,url,scheme", [(443, f"https://{P_IP}", "https"), (80, f"http://{P_IP}", "http"),
                                             (443, f"https://{P_IP}:443", "https")])
def test_345_r1_an_answer_whose_url_leaves_out_the_default_port_still_answers(tmp_path, port, url, scheme):
    """r1 (hunter #2): asked http://ip:443 (2h: no versions row for it), httpx answered on https and wrote the url
    without its default port: the same socket, so it answers (as _socket / _obj_port read a URL elsewhere)."""
    plant_probe(tmp_path, {P_IP: [vrow(9000, "ssh", "OpenSSH 9.6")]}, {P_IP: [prow(9000), prow(port)]})
    guard = probe_plays(tmp_path, {"httpx-probe.json": [hx_row(url, P_IP, port, scheme)]})
    result = run_web_probe(tmp_path, guard)
    assert [asked(a) for a, _log, _t in httpx_calls(guard)] == [[f"http://{P_IP}:{port}"]]
    assert first_nuclei(guard) == [f"{scheme}://{P_IP}:{port}"]
    assert result.counts["probe_only_answered"] == 1 and result.counts["unparsed"] == 0


@pytest.mark.parametrize("bad", ["another address", "another port", "another scheme", "a repeat"])
def test_345_r1_a_row_whose_url_names_another_socket_is_not_used_and_is_counted(tmp_path, bad):
    """r1 (pr-test-analyzer M7, hunter #2): the row's host and port fields name the asked socket but its url names
    another (or it repeats an answered socket): it never joins httpx.json (login copies a row's url), nuclei gets
    only the first true answer, and the dropped row is counted in `unparsed`."""
    plant_probe(tmp_path, {P_IP: [vrow(9000, "cslistener")]})
    true = hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")
    other = {"another address": "http://192.0.2.9:9000", "another port": f"http://{P_IP}:9001",
             "another scheme": f"https://{P_IP}:9000", "a repeat": f"http://{P_IP}:9000"}[bad]
    stray = hx_row(other, P_IP, 9000, "http") | {"title": "stray"}
    rows = [true, stray] if bad == "a repeat" else [stray]
    guard = probe_plays(tmp_path, {"httpx-probe.json": rows})
    result = run_web_probe(tmp_path, guard)
    assert result.counts["unparsed"] == 1
    assert result.counts["probe_only_answered"] == (1 if bad == "a repeat" else 0)
    kept, _dropped = httpx_pairs(tmp_path / "httpx.json") if (tmp_path / "httpx.json").exists() else ([], 0)
    assert [raw.get("title") for _r, raw in kept] == (["Login"] if bad == "a repeat" else [])


def test_345_r1_a_stale_probe_file_is_never_read_as_this_calls_answers(tmp_path):
    """r1 (hunter #8): httpx writes no -o file when nothing answers; a httpx-probe.json left from an earlier attempt
    is removed before the call, so its rows never reach nuclei or httpx.json."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]})
    stale = json.dumps(hx_row(f"http://{P_IP}:9000", P_IP, 9000, "http")) + "\n"
    (tmp_path / "httpx-probe.json").write_text(stale)
    inner = probe_plays(tmp_path, PLAIN_80).handler

    def handler(tool, args, log):
        if log == "httpx-probe.log":
            assert not (tmp_path / "httpx-probe.json").exists()
            return 0                                  # nothing answered: no file written
        return inner(tool, args, log)
    guard = FakeGuard(tmp_path, handler=handler)
    result = run_web_probe(tmp_path, guard)
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert result.counts["probe_only_answered"] == 0 and result.counts["probe_only"] == 1
    rows, _dropped = httpx_pairs(tmp_path / "httpx.json")
    assert [(r["ip"], r["port"]) for r, _raw in rows] == [(P_IP, 80)]


def test_345_r1_a_host_with_an_unconfirmed_port_gets_no_probe_call_from_web_run(tmp_path):
    """r1 (pr-test-analyzer G1): web.run hands probe_only ports.json WITH its unconfirmed rows (spec 2c): a host
    holding one (the device may be the one struggling, R29) gets no probe-only URL; its confirmed 80 keeps today's."""
    plant_probe(tmp_path, {P_IP: [vrow(80, "http"), vrow(9000, "cslistener")]},
                {P_IP: [prow(80), prow(9000), prow(22, unconfirmed=True)]})
    guard = probe_plays(tmp_path, PLAIN_80)
    result = run_web_probe(tmp_path, guard)
    assert probe_logs(guard) == []
    assert first_nuclei(guard) == [f"http://{P_IP}:80"]
    assert "probe_only" not in result.counts


def test_345_r1_a_site_owned_address_that_is_also_named_keeps_its_probe_only_url(tmp_path):
    """r1 (pr-test-analyzer M6c, rule 3): .4 is the site's own AND a name points at it: seen from the bare side
    too, so its unnamed port is asked bare (no -H/-sni) in the probe call."""
    plant_probe(tmp_path, {"192.0.2.4": [vrow(443, "https", ssl=True), vrow(9000, "unknown")]})
    pairs = ((NAME, ("192.0.2.4",)),)
    guard = probe_plays(tmp_path, {})
    result = web.run(name_web_ctx(tmp_path, guard, pairs))
    probe = [(asked(a), "-H" in a) for a, log, _t in httpx_calls(guard) if log == "httpx-probe.log"]
    assert probe == [(["http://192.0.2.4:9000"], False)]
    assert result.counts["probe_only"] == 1
    vet_calls(guard, scope=NAME_SCOPE, names=pairs)
