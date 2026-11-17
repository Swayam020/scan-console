import json

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, xhost, xport, xscript
from scanengine.stages import discover, ports, versions, web


def read(run_dir, name):
    return json.loads((run_dir / name).read_text())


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
    assert result.counts == {"targets": 4, "live": 2, "tcp": 1, "arp_only": 1,
                             "arp_scan": "missing", "ping": "missing"}


def test_discover_tool_failure_is_failed(tmp_path):
    result = discover.run(make_ctx(tmp_path, FakeGuard(tmp_path, rc=1)))
    assert result.state == "failed" and "exited 1" in result.reason


def test_ports_uses_profile_top_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}]))
    guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))})
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000}))
    args = guard.calls[0][1]
    assert args[args.index("--top-ports") + 1] == "1000"
    assert read(tmp_path, "ports.json")["192.0.2.2"][0]["port"] == 22
    assert result.counts == {"hosts": 1, "with_open": 1, "open_ports": 1, "scanner": "nmap"}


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
    assert args[args.index("--script") + 1] == "default"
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
        # only hosts with an open port, only the ports naabu saw anywhere
        ("nmap", ["-sT", "-Pn", "-n", "-p", "22,443,445", "--max-retries", "1",
                  "--stats-every", "30s", "192.0.2.2", "192.0.2.3", "-oX", "ports.xml"])]
    assert guard.logs == ["naabu.log", "ports.log"]
    vet_calls(guard)
    saved = read(tmp_path, "ports.json")
    assert [p["port"] for p in saved["192.0.2.2"]] == [22, 445]
    assert saved["192.0.2.4"] == []                  # live, nothing open: still listed, as in M1
    assert result.state == "done"
    assert result.counts == {"hosts": 3, "with_open": 2, "open_ports": 3,
                             "scanner": "naabu+nmap", "unparsed": 0}


def test_ports_naabu_syn_scans_only_when_privileged(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_then_nmap(tmp_path, [("192.0.2.2", 22)],
                            xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh"))))
    ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                       tools=tool_infos("nmap", "naabu", privileged=("naabu",))))
    args = guard.calls[0][1]
    assert args[args.index("-s") + 1] == "s" and args[args.index("-top-ports") + 1] == "100"
    # nmap with file caps alone still needs --privileged for -sS, which the grammar never allows;
    # the confirmation touches only known-open ports, so a connect scan costs nothing there
    assert guard.calls[1][1][0] == "-sT"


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
    assert [t for t, _ in guard.calls] == ["naabu"]
    assert read(tmp_path, "ports.json") == {"192.0.2.2": [], "192.0.2.3": []}
    assert result.state == "done"
    assert result.counts == {"hosts": 2, "with_open": 0, "open_ports": 0,
                             "scanner": "naabu+nmap", "unparsed": 0}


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
    nmap_args = guard.calls[1][1]
    assert "192.0.2.9" not in nmap_args and nmap_args[nmap_args.index("-p") + 1] == "22"


def m1_ports_argv(top):
    return ["-sT", "-Pn", "-n", "--top-ports", top, "--max-retries", "1", "--stats-every", "30s",
            "192.0.2.2", "-oX", "ports.xml"]


def test_ports_without_naabu_is_the_m1_nmap_scan(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    for infos in (tool_infos("nmap"), tool_infos("nmap", rejected=("naabu",))):
        guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))})
        result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000}, tools=infos))
        assert guard.calls == [("nmap", m1_ports_argv("1000"))]
        assert result.counts["scanner"] == "nmap"


def test_ports_without_naabu_caps_the_full_profile_at_the_top_1000(tmp_path):
    # an unprivileged nmap connect scan of all 65535 ports on a /24 is the 12 Nov stall times 65
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = FakeGuard(tmp_path, {"ports.xml": nmap_xml(xhost("192.0.2.2"))})
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full"},
                                tools=tool_infos("nmap")))
    assert guard.calls == [("nmap", m1_ports_argv("1000"))]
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
    assert result.counts == {"targets": 4, "live": 0, "tcp": 0, "arp_only": 0,
                             "arp_scan": "missing", "ping": "missing"}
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
    assert result.counts == {"urls": 1, "confirmed": 0, "unparsed": 0, "findings": 0}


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
    assert t_vals == pass_a_template_paths()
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
    assert result.counts["pass_a_rule"] == "A-recommended/v2"
    assert result.counts["pass_a_templates_selected"] == 9
    assert result.counts["pass_a_total_requests"] == 230
    assert result.counts["pass_a_requests_per_service"] == 230
    assert result.counts["pass_b_total_requests"] == "not available"
    assert result.counts["pass_b_templates_selected"] == "not available"
    assert result.counts["pass_b_services_without_tags"] == 1
    assert "eta_s" not in result.counts
    # inventory still reads the merged file
    assert (tmp_path / "nuclei.jsonl").read_text() == line_a + line_b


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
    0 — the same word as "pass B ran and no service lacked tags"."""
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
    assert result.state == "failed" and "nuclei pass A exited 1" in result.reason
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


def versions_json(tmp_path, table):
    (tmp_path / "versions.json").write_text(json.dumps(
        {ip: {"ports": [{"port": n, "proto": "tcp", "service": svc, "product": "",
                         "scripts": {"ssl-cert": "x"} if cert else {}, "cert_sha1": None}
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
    assert result.counts == {"targets": 4, "checked": 4, "failed": 0, "skipped": 0, "issues": 24,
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
    assert got == {"192.0.2.5:25": "smtp", "192.0.2.5:587": "smtp", "192.0.2.5:143": "imap",
                   "192.0.2.5:110": "pop3", "192.0.2.5:21": "ftp", "192.0.2.5:5222": "xmpp",
                   "192.0.2.5:5432": "postgres", "192.0.2.5:3306": "mysql"}
    vet_calls(guard)
    assert result.state == "done" and result.counts["checked"] == 8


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
                                   "warn": 3, "cves": ["CVE-2021-41617"]}]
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


def test_ports_naabu_makes_one_extra_call_for_the_profiles_ai_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:2]))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(11434, "unknown")))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)],
                                [("192.0.2.2", 11434), ("192.0.2.9", 7860)], xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert guard.calls[1] == ("naabu", ["-host", "192.0.2.2,192.0.2.3", "-p", "11434,7860",
                                        "-s", "c", "-json", "-silent", "-nc",
                                        "-o", "naabu-extra.json"])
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


def test_ports_makes_no_extra_call_when_the_profile_names_none(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [])
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap", "naabu")))       # the quick profile
    assert [t for t, _ in guard.calls] == ["naabu", "nmap"]
    assert "extra_ports" not in result.counts


def test_ports_makes_no_extra_call_for_the_full_profile(tmp_path):
    """`full` already hands naabu the whole range: a second call for five ports would re-scan."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [])
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full",
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert [t for t, _ in guard.calls] == ["naabu", "nmap"]
    assert "extra_ports" not in result.counts


def test_ports_a_failing_extra_call_is_no_stage_failure(tmp_path):
    """An AI port nobody answers on, or a naabu that dies on it, must not lose the top-1000 result."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    xml = nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh")))
    guard = naabu_extra_handler(tmp_path, [("192.0.2.2", 22)], [], extra_rc=2, xml=xml)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap", "naabu")))
    assert result.state == "done"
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
    assert guard.calls[1] == ("nmap", ["-sT", "-Pn", "-n", "-p", "11434,7860", "--max-retries",
                                       "1", "--stats-every", "30s", "192.0.2.2",
                                       "-oX", "ports-extra.xml"])
    assert guard.logs == ["ports.log", "ports-extra.log"]
    vet_calls(guard)
    saved = read(tmp_path, "ports.json")["192.0.2.2"]
    assert [p["port"] for p in saved] == [22, 80, 11434]      # de-duplicated, lowest port first
    assert result.counts["extra_ports"] == 2                  # both ports the extra call reported
    assert result.counts["scanner"] == "nmap"


def test_ports_without_naabu_makes_no_extra_call_for_the_full_profile(tmp_path):
    """No naabu and `full`: the top-1000 cap is said out loud, and `full` asks for no second call."""
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": "full",
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log"]
    assert result.counts["capped"] == ports.CAPPED
    assert "extra_ports" not in result.counts


def test_ports_without_naabu_makes_no_extra_call_without_extra_ports(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 100},
                                tools=tool_infos("nmap")))
    assert guard.logs == ["ports.log"]
    assert "extra_ports" not in result.counts


def test_ports_without_naabu_a_failing_extra_call_is_no_stage_failure(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps(LIVE[:1]))
    guard = nmap_fallback_extra(tmp_path, extra_rc=3)
    result = ports.run(make_ctx(tmp_path, guard, profile={"top_ports": 1000,
                                                          "extra_ports": AI_PORTS},
                                tools=tool_infos("nmap")))
    assert result.state == "done"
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
    assert [t for t, _ in guard.calls] == ["naabu", "nmap"]
    assert guard.timeouts == [ports.NAABU_TIMEOUT, ports.NMAP_TIMEOUT]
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


# A hung extra_ports call (AI1) is that call's failure, never the stage's: the top-N result stands.

def test_ports_a_hung_naabu_extra_call_is_counted_and_the_stage_is_done(tmp_path):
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
    assert result.state == "done"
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
    assert result.state == "done"
    assert result.counts["extra_ports"] == "failed: timed out after 45 min"
    assert [p["port"] for p in read(tmp_path, "ports.json")["192.0.2.2"]] == [22]
    assert (tmp_path / "ports-extra.failed.xml").exists() and not (tmp_path / "ports-extra.xml").exists()
