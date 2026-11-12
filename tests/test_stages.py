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
    assert result.counts == {"targets": 4, "live": 2, "tcp": 1, "arp_only": 1}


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
    assert result.counts == {"hosts": 1, "with_open": 1, "open_ports": 1}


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
    assert result.counts == {"urls": 1, "findings": 0}


def test_web_runs_nuclei_with_detection_dirs(tmp_path):
    (tmp_path / "versions.json").write_text(json.dumps(
        {"192.0.2.2": {"ports": [{"port": 80, "service": "http", "scripts": {}}], "hostscripts": {}}}))
    line = json.dumps({"template-id": "tech-detect", "info": {"severity": "info", "name": "t"},
                       "host": "http://192.0.2.2:80", "ip": "192.0.2.2", "port": "80"})
    guard = FakeGuard(tmp_path, {"nuclei.jsonl": line + "\n"})
    result = web.run(make_ctx(tmp_path, guard, profile={"nuclei": True}))
    args = guard.calls[0][1]
    assert args[:2] == ["-u", "http://192.0.2.2:80"]
    assert args.count("-t") == len(web.NUCLEI_DIRS)
    assert result.counts == {"urls": 1, "findings": 1}
