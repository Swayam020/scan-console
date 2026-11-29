"""versions: one nmap -sV call per host with that host's own ports, in parallel (scan-speed Task 6).
Synthetic RFC 5737 addresses only."""
import json
import subprocess

from helpers import FakeGuard, make_ctx, make_scope, nmap_xml, xhost, xport
from scanengine.intensity import SCALE, TODAY
from scanengine.stages import versions

A, B, C = "192.0.2.2", "192.0.2.3", "192.0.2.4"


def write_ports(tmp_path, table):
    (tmp_path / "ports.json").write_text(json.dumps(
        {ip: [{"port": p} for p in ps] for ip, ps in table.items()}))


def host_xml(ip, *ports):
    return nmap_xml(xhost(ip, ports="".join(xport(p, "svc") for p in ports)))


def per_host_handler(tmp_path, fail=None, timeout=None):
    """Plays one nmap call per host: writes that host's -oX file, or fails/times out."""
    fail, timeout = fail or {}, timeout or set()

    def handler(tool, args, log):
        ip = next(a for a in args if a.startswith("192.0.2."))
        if ip in timeout:
            raise subprocess.TimeoutExpired("nmap", 1)
        if ip in fail:
            return fail[ip]
        ports = args[args.index("-p") + 1].split(",")
        (tmp_path / args[args.index("-oX") + 1]).write_text(host_xml(ip, *map(int, ports)))
        return 0
    return handler


def test_today_argv_equals_main(tmp_path):
    write_ports(tmp_path, {A: [22, 80], B: [443]})
    # NEXT 231: -Pn lists every asked host, so the fake answers for both (a missing one is a collect problem)
    guard = FakeGuard(tmp_path, {"versions.xml": nmap_xml(xhost(A, ports=xport(22, "svc")), xhost(B, ports=xport(443, "svc")))})
    result = versions.run(make_ctx(tmp_path, guard, intensity=TODAY))
    assert guard.calls == [("nmap", ["-sT", "-Pn", "-n", "-sV", "--script", "default and not external and not ftp-bounce",
                                     "--stats-every", "30s", "-p", "22,80,443", A, B,
                                     "-oX", "versions.xml"])]
    assert guard.logs == ["versions.log"] and guard.timeouts == [versions.VERSIONS_TIMEOUT]
    assert result.state == "done" and result.counts == {"probed": 2, "fragile_skipped": 0}


def test_each_host_gets_its_own_ports(tmp_path):
    write_ports(tmp_path, {A: [22, 80], B: [443]})
    guard = FakeGuard(tmp_path, handler=per_host_handler(tmp_path))
    result = versions.run(make_ctx(tmp_path, guard, intensity=SCALE))
    by_host = {next(a for a in args if a.startswith("192.0.2.")): args
               for _, args in guard.calls}
    assert len(guard.calls) == 2
    assert by_host[A][by_host[A].index("-p") + 1] == "22,80"
    assert by_host[B][by_host[B].index("-p") + 1] == "443"
    assert all(len([a for a in args if a.startswith("192.0.2.")]) == 1 for _, args in guard.calls)
    assert sorted(guard.logs) == [f"versions/{A}.log", f"versions/{B}.log"]
    assert set(guard.timeouts) == {versions.PER_HOST_TIMEOUT}
    assert (tmp_path / "versions" / f"{A}.xml").exists()
    merged = json.loads((tmp_path / "versions.json").read_text())
    assert set(merged) == {A, B}
    assert result.state == "done"
    assert result.counts == {"probed": 2, "fragile_skipped": 0, "failed_hosts": 0, "failed": []}


def test_one_host_failure_keeps_others(tmp_path):
    write_ports(tmp_path, {A: [22], B: [443], C: [80]})
    guard = FakeGuard(tmp_path, handler=per_host_handler(tmp_path, fail={B: 1}, timeout={C}))
    result = versions.run(make_ctx(tmp_path, guard, intensity=SCALE))
    assert result.state == "partial"
    assert B in result.reason and C in result.reason and A not in result.reason
    assert result.counts["failed_hosts"] == 2
    assert result.counts["failed"] == [{"ip": B, "reason": "nmap exited 1"},
                                       {"ip": C, "reason": "timed out after 15 min"}]
    assert set(json.loads((tmp_path / "versions.json").read_text())) == {A}


def test_every_host_failing_is_failed(tmp_path):
    write_ports(tmp_path, {A: [22], B: [443]})
    guard = FakeGuard(tmp_path, handler=per_host_handler(tmp_path, fail={A: 2, B: 2}))
    result = versions.run(make_ctx(tmp_path, guard, intensity=SCALE))
    assert result.state == "failed" and result.counts["failed_hosts"] == 2
    assert json.loads((tmp_path / "versions.json").read_text()) == {}


def test_fragile_host_gets_no_call(tmp_path):
    write_ports(tmp_path, {A: [22], B: [554], C: []})
    guard = FakeGuard(tmp_path, handler=per_host_handler(tmp_path))
    scope = make_scope(["192.0.2.0/24"], fragile=[f"{B}/32"])
    result = versions.run(make_ctx(tmp_path, guard, scope=scope, intensity=SCALE))
    assert [args for _, args in guard.calls if B in args or C in args] == []
    assert len(guard.calls) == 1 and result.counts["fragile_skipped"] == 1


def test_derive_reads_legacy_single_file(tmp_path):
    (tmp_path / "versions.xml").write_text(host_xml(A, 22))
    result = versions.derive(tmp_path)
    assert result.counts["probed"] == 1
    assert A in json.loads((tmp_path / "versions.json").read_text())


def test_derive_reads_every_per_host_file(tmp_path):
    (tmp_path / "versions").mkdir()
    (tmp_path / "versions" / f"{A}.xml").write_text(host_xml(A, 22))
    (tmp_path / "versions" / f"{B}.xml").write_text(host_xml(B, 443))
    (tmp_path / "versions.xml").write_text(host_xml(C, 80))     # ignored: the folder wins
    versions.derive(tmp_path)
    assert set(json.loads((tmp_path / "versions.json").read_text())) == {A, B}


def test_pool_size_follows_slots(tmp_path, monkeypatch):
    sizes = []
    real = versions.ThreadPoolExecutor

    def spy(max_workers=None, **kw):
        sizes.append(max_workers)
        return real(max_workers=max_workers, **kw)
    monkeypatch.setattr(versions, "ThreadPoolExecutor", spy)
    write_ports(tmp_path, {A: [22], B: [443]})
    versions.run(make_ctx(tmp_path, FakeGuard(tmp_path, handler=per_host_handler(tmp_path)),
                          intensity=SCALE))
    assert sizes == [16]
    # today's one slot makes main's single call: no pool at all
    sizes.clear()
    versions.run(make_ctx(tmp_path, FakeGuard(tmp_path, {"versions.xml": host_xml(A, 22)}),
                          intensity=TODAY))
    assert sizes == []
