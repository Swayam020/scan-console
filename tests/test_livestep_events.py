"""Swayam 29 Nov 19:05 (build 5: "Happening now showed only '22 devices found' for 5 minutes"): Live's "Happening now" streams
real events from the files the engine writes as it runs (app/livestep.py events). Synthetic files only (192.0.2.0/24, TEST-NET-1),
never office data. Every event is something a file proves; a device the feed does not draw is never named; a link is never
followed; nothing unreadable raises."""
import json
import os
import time
from datetime import datetime, timedelta, timezone

import pytest

from app import livestep

NET = "192.0.2."
T0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)


def dev(ip, *more):
    return {"id": ip, "ips": [ip, *more], "ports": [], "fragile": False}


def at(sec):
    return (T0 + timedelta(seconds=sec)).isoformat()


def nmap(start, end=None, ports=()):
    body = f'<?xml version="1.0"?>\n<nmaprun scanner="nmap" start="{int(T0.timestamp()) + start}">\n<host>'
    for port, state, svc in ports:
        body += f'<port protocol="tcp" portid="{port}"><state state="{state}"/>{svc}</port>'
    body += "</host>\n"
    if end is not None:
        body += f'<runstats><finished time="{int(T0.timestamp()) + end}"/></runstats>\n</nmaprun>\n'
    return body


@pytest.fixture(autouse=True)
def fresh_memo():
    livestep._MEMO.clear(); livestep._NAABU.clear()
    yield
    livestep._MEMO.clear(); livestep._NAABU.clear()


USABLE = json.dumps([{"id": "protocols", "finding": "offered"}, {"id": "scanTime", "finding": "12"}])


def kinds(out):
    return [(e["kind"], e["device"]) for e in out]


def test_ports_group_per_device_newest_first_and_only_drawn_devices(tmp_path):
    lines = [{"ip": f"{NET}1", "port": 443, "timestamp": at(10)}, {"ip": f"{NET}1", "port": 80, "timestamp": at(12)},
             {"ip": f"{NET}2", "port": 22, "timestamp": at(20)}, {"ip": "198.51.100.9", "port": 80, "timestamp": at(30)}]
    (tmp_path / "naabu.log").write_text("".join(json.dumps(x) + "\n" for x in lines) + '{"ip": "192.0.2.1", "po')
    out = livestep.events(tmp_path, [dev(f"{NET}1"), dev(f"{NET}2")], T0)
    assert out == [{"t": 20.0, "kind": "ports", "device": f"{NET}2", "ports": [22], "more": 0},
                   {"t": 12.0, "kind": "ports", "device": f"{NET}1", "ports": [80, 443], "more": 0}]


def test_a_device_with_two_addresses_is_named_by_its_drawn_id(tmp_path):
    (tmp_path / "naabu.log").write_text(json.dumps({"ip": f"{NET}5", "port": 80, "timestamp": at(3)}) + "\n")
    assert kinds(livestep.events(tmp_path, [dev(f"{NET}4", f"{NET}5")], T0)) == [("ports", f"{NET}4")]


def test_many_ports_are_cut_to_max_list_with_a_more_count(tmp_path):
    (tmp_path / "naabu.log").write_text("".join(json.dumps({"ip": f"{NET}1", "port": p, "timestamp": at(1)}) + "\n" for p in range(1, 21)))
    e = livestep.events(tmp_path, [dev(f"{NET}1")], T0)[0]
    assert e["ports"] == list(range(1, livestep.MAX_LIST + 1)) and e["more"] == 20 - livestep.MAX_LIST


def test_services_from_a_finished_nmap_file_and_checking_from_one_in_flight(tmp_path):
    v = tmp_path / "versions"
    v.mkdir()
    (v / f"{NET}1.xml").write_text(nmap(40, 95, [(22, "open", '<service name="ssh" product="OpenSSH" version="9.6"/>'),
                                                 (80, "open", '<service name="http" product="nginx &amp; co"/>'),
                                                 (81, "closed", '<service name="hosts2-ns"/>')]))
    (v / f"{NET}2.xml").write_text(nmap(60))
    (v / "198.51.100.9.xml").write_text(nmap(61))
    out = livestep.events(tmp_path, [dev(f"{NET}1"), dev(f"{NET}2")], T0)
    assert out == [{"t": 95.0, "kind": "services", "device": f"{NET}1", "more": 0,
                    "services": [{"port": 22, "name": "ssh", "product": "OpenSSH", "version": "9.6", "guess": False},
                                 {"port": 80, "name": "http", "product": "nginx & co", "version": "", "guess": False}]},
                   {"t": 60.0, "kind": "checking", "what": "services", "device": f"{NET}2"}]


def test_web_tls_and_ssh_events(tmp_path):
    (tmp_path / "httpx.json").write_text(json.dumps({"host": f"{NET}1", "port": "8443", "status_code": 200, "webserver": "Apache",
                                                    "timestamp": at(120)}) + "\n" + json.dumps({"host": f"{NET}1", "port": "x"}) + "\n")
    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / f"{NET}1_443.log").write_text("Start\nDone 2026-11-29 12:03:00 -->> 192.0.2.1:443 <<--\n")
    (tls / f"{NET}1_443.json").write_text(USABLE)
    (tls / f"{NET}2_8443.log").write_text("Start\n")
    ssh = tmp_path / "ssh"
    ssh.mkdir()
    (ssh / f"{NET}1_22.log").write_text(json.dumps({"banner": {}}))
    (ssh / f"{NET}2_22.log").write_text('{"banner": ')                              # half written: not yet an event
    for p, sec in ((tls / f"{NET}1_443.json", 150), (tls / f"{NET}2_8443.log", 160), (ssh / f"{NET}1_22.log", 170)):
        os.utime(p, (T0.timestamp() + sec, T0.timestamp() + sec))
    out = livestep.events(tmp_path, [dev(f"{NET}1"), dev(f"{NET}2")], T0, now=T0.timestamp() + 200)
    assert out == [{"t": 170.0, "kind": "ssh", "device": f"{NET}1", "port": 22},
                   {"t": 160.0, "kind": "checking", "what": "tls", "device": f"{NET}2", "port": 8443},
                   {"t": 150.0, "kind": "tls", "device": f"{NET}1", "port": 443},
                   {"t": 120.0, "kind": "web", "device": f"{NET}1", "port": 8443, "status": 200, "server": "Apache"}]


def test_at_most_max_events_and_long_words_are_cut(tmp_path):
    (tmp_path / "httpx.json").write_text("".join(json.dumps({"host": f"{NET}1", "port": p, "webserver": "W" * 500, "timestamp": at(p)}) + "\n"
                                                for p in range(1, 40)))
    out = livestep.events(tmp_path, [dev(f"{NET}1")], T0)
    assert len(out) == livestep.MAX_EVENTS and out[0]["port"] == 39 and len(out[0]["server"]) == livestep.MAX_TEXT


def test_symlinked_files_and_folders_are_never_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
    (outside / f"{NET}1.xml").write_text(nmap(1, 2, [(22, "open", '<service name="ssh"/>')]))
    (outside / f"{NET}1_22.log").write_text(json.dumps({"banner": {}}))
    run = tmp_path / "run"
    run.mkdir()
    os.symlink(outside / "naabu.log", run / "naabu.log")                    # a linked file
    os.symlink(outside / "naabu.log", run / "httpx.json")
    os.symlink(outside, run / "versions")                                   # a linked folder
    ssh = run / "ssh"
    ssh.mkdir()
    os.symlink(outside / f"{NET}1_22.log", ssh / f"{NET}1_22.log")           # a linked file in a real folder
    assert livestep.events(run, [dev(f"{NET}1")], T0) == []


def test_no_devices_no_start_or_nothing_readable_gives_none_or_empty_and_never_raises(tmp_path):
    (tmp_path / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
    assert livestep.events(tmp_path, [], T0) is None
    assert livestep.events(tmp_path, None, T0) is None
    assert livestep.events(tmp_path, [dev(f"{NET}1")], None) is None
    assert livestep.events(tmp_path / "missing", [dev(f"{NET}1")], T0) == []
    (tmp_path / "httpx.json").write_bytes(b"\xff\xfe garbage\n{]\n")
    assert kinds(livestep.events(tmp_path, [dev(f"{NET}1")], T0)) == [("ports", f"{NET}1")]


def test_an_event_before_the_start_reads_zero_never_negative(tmp_path):
    (tmp_path / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(-30)}) + "\n")
    assert livestep.events(tmp_path, [dev(f"{NET}1")], T0)[0]["t"] == 0.0


def test_an_unchanged_file_is_parsed_once(tmp_path, monkeypatch):
    (tmp_path / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
    calls = []
    real = livestep._json_lines
    monkeypatch.setattr(livestep, "_json_lines", lambda b: calls.append(1) or real(b))
    livestep.events(tmp_path, [dev(f"{NET}1")], T0)
    livestep.events(tmp_path, [dev(f"{NET}1")], T0)
    assert len(calls) == 1


# -- review 43a9ea57 (critical-reviewer CHANGES): memo bound, incremental naabu, TLS honesty, FIFO, nmap's table guess ------------

def test_m1_a_growing_file_keeps_one_small_entry_and_is_read_incrementally(tmp_path, monkeypatch):
    log = tmp_path / "naabu.log"
    log.write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n" + '{"ip": "192.0.2.1", "po')   # half a line
    devs = [dev(f"{NET}1")]
    assert livestep.events(tmp_path, devs, T0)[0]["ports"] == [80]
    sizes = []
    real = livestep._json_lines
    monkeypatch.setattr(livestep, "_json_lines", lambda b: sizes.append(len(b)) or real(b))
    with open(log, "a") as f:                                    # the half line is finished, two more land
        f.write('rt": 443, "timestamp": "' + at(2) + '"}\n' + json.dumps({"ip": f"{NET}1", "port": 22, "timestamp": at(3)}) + "\n")
    for _ in range(5):
        out = livestep.events(tmp_path, devs, T0)
    assert out[0]["ports"] == [22, 80, 443] and out[0]["t"] == 3.0
    assert len(sizes) == 1 and sizes[0] < 200                   # only the added bytes were parsed, once
    assert list(livestep._NAABU) == [str(log)] and not any(str(log) == k for k in livestep._MEMO)
    log.write_text(json.dumps({"ip": f"{NET}1", "port": 25, "timestamp": at(9)}) + "\n")   # a new, shorter file starts over
    assert livestep.events(tmp_path, devs, T0)[0]["ports"] == [25]


def test_m1_the_memo_keeps_one_entry_per_path(tmp_path):
    h = tmp_path / "httpx.json"
    for i in range(1, 30):
        with open(h, "a") as f:
            f.write(json.dumps({"host": f"{NET}1", "port": i, "timestamp": at(i)}) + "\n")
        livestep.events(tmp_path, [dev(f"{NET}1")], T0)
    assert list(livestep._MEMO) == [str(h)]


def test_read_and_events_share_one_naabu_parse(tmp_path, monkeypatch):
    (tmp_path / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
    calls = []
    real = livestep._json_lines
    monkeypatch.setattr(livestep, "_json_lines", lambda b: calls.append(1) or real(b))
    livestep.events(tmp_path, [dev(f"{NET}1")], T0)
    assert livestep.read(tmp_path, {"ports": {"state": "running"}}, [dev(f"{NET}1")])["ports"] == 1
    assert len(calls) == 1


def test_s1_a_tls_log_the_engine_gave_up_on_stops_reading_checking_and_a_retry_wins(tmp_path):
    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / f"{NET}1_443.log").write_text("Start\n")             # mass pass timed out, no Done
    (tls / f"{NET}1_8443.log").write_text("Start\n")
    (tls / f"{NET}1_8443.retry.log").write_text("Start\nDone\n")
    (tls / f"{NET}1_8443.retry.json").write_text(USABLE)         # the retry answered: checked
    (tls / f"site.example_{NET}2_443.log").write_text("Start\n")  # a name target, still running
    for p in tls.iterdir():
        os.utime(p, (T0.timestamp() + 100, T0.timestamp() + 100))
    devs = [dev(f"{NET}1"), dev(f"{NET}2")]
    fresh = livestep.events(tmp_path, devs, T0, now=T0.timestamp() + 150)
    assert sorted((e["kind"], e["device"], e["port"]) for e in fresh) == [
        ("checking", f"{NET}1", 443), ("checking", f"{NET}2", 443), ("tls", f"{NET}1", 8443)]
    stale = livestep.events(tmp_path, devs, T0, now=T0.timestamp() + 100 + livestep.TLS_FRESH + 1)
    assert [(e["kind"], e["port"]) for e in stale] == [("tls", 8443)]


@pytest.mark.parametrize("body", ["[]", json.dumps([{"id": "scanProblem", "finding": "x"}]),
                                  json.dumps([{"id": "protocols"}, {"id": "scanTime", "finding": "Scan interrupted"}]), "[{"])
def test_s2_tls_reads_checked_only_when_the_engine_would_count_it(tmp_path, body):
    tls = tmp_path / "tls"
    tls.mkdir()
    (tls / f"{NET}1_443.log").write_text("Start\nDone 2026-11-29\n")
    (tls / f"{NET}1_443.json").write_text(body)
    assert [e["kind"] for e in livestep.events(tmp_path, [dev(f"{NET}1")], T0)] == []


def test_s3_a_fifo_never_blocks_the_poll(tmp_path):
    for name in ("naabu.log", "httpx.json"):
        os.mkfifo(tmp_path / name)
    (tmp_path / "tls").mkdir()
    os.mkfifo(tmp_path / "tls" / f"{NET}1_443.json")
    assert livestep.events(tmp_path, [dev(f"{NET}1")], T0) == []
    assert livestep.read(tmp_path, {"ports": {"state": "running"}}, [dev(f"{NET}1")]) is None


def test_symlinked_tls_and_ssh_folders_are_never_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / f"{NET}1_443.log").write_text("Start\n")
    (outside / f"{NET}1_443.json").write_text(USABLE)
    (outside / f"{NET}1_22.log").write_text(json.dumps({"banner": {}}))
    run = tmp_path / "run"
    run.mkdir()
    os.symlink(outside, run / "tls")
    os.symlink(outside, run / "ssh")
    assert livestep.events(run, [dev(f"{NET}1")], T0, now=time.time()) == []


def test_s5_nmaps_port_table_name_is_marked_a_guess(tmp_path):
    v = tmp_path / "versions"
    v.mkdir()
    (v / f"{NET}1.xml").write_text(nmap(1, 2, [(8080, "open", '<service name="http-proxy" method="table" conf="3"/>'),
                                               (22, "open", '<service name="ssh" product="OpenSSH" method="probed"/>')]))
    s = livestep.events(tmp_path, [dev(f"{NET}1")], T0)[0]["services"]
    assert [(x["port"], x["guess"]) for x in s] == [(8080, True), (22, False)]


def test_s6_concurrent_polls_never_double_count_or_lose_lines(tmp_path):
    """review 57678386 S6: the feed route runs on a threadpool; two tabs polling while naabu appends keep every line once."""
    import threading
    log = tmp_path / "naabu.log"
    log.write_text("")
    stop, errors = threading.Event(), []

    def poll():
        while not stop.is_set():
            try:
                livestep.read(tmp_path, {"ports": {"state": "running"}}, [dev(f"{NET}1")])
                livestep.events(tmp_path, [dev(f"{NET}1")], T0)
            except Exception as e:                               # noqa: BLE001
                errors.append(e)
    threads = [threading.Thread(target=poll) for _ in range(4)]
    for t in threads:
        t.start()
    with open(log, "a") as f:
        for p in range(1, 801):
            f.write(json.dumps({"ip": f"{NET}1", "port": p, "timestamp": at(p)}) + "\n"); f.flush()
    stop.set()
    for t in threads:
        t.join()
    assert not errors
    assert livestep.read(tmp_path, {"ports": {"state": "running"}}, [dev(f"{NET}1")])["ports"] == 800


def test_the_naabu_map_keeps_few_paths(tmp_path):
    for i in range(livestep.NAABU_PATHS + 3):
        run = tmp_path / f"r{i}"
        run.mkdir()
        (run / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
        livestep.events(run, [dev(f"{NET}1")], T0)
    assert len(livestep._NAABU) <= livestep.NAABU_PATHS


def test_the_live_runs_naabu_map_survives_other_paths(tmp_path):
    """review b92160a0 N1: past NAABU_PATHS the least recently read path goes, never the run being polled."""
    live = tmp_path / "live"
    live.mkdir()
    (live / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 80, "timestamp": at(1)}) + "\n")
    key = str(live / "naabu.log")
    livestep._NAABU.clear()
    livestep.events(live, [dev(f"{NET}1")], T0)
    memo = livestep._NAABU[key]              # NEXT 219: the same memo object must survive (a clear-all re-reads it as a new one)
    for i in range(livestep.NAABU_PATHS + 3):
        livestep.events(live, [dev(f"{NET}1")], T0)
        run = tmp_path / f"r{i}"
        run.mkdir()
        (run / "naabu.log").write_text(json.dumps({"ip": f"{NET}1", "port": 81, "timestamp": at(1)}) + "\n")
        livestep.events(run, [dev(f"{NET}1")], T0)
    assert livestep._NAABU.get(key) is memo and len(livestep._NAABU) <= livestep.NAABU_PATHS
