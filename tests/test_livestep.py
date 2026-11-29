"""feat/ui-live3 items 2+3 (Swayam 29 Nov 16:24, pen): Live's per-stage live counter, read from files the engine already writes
while a stage runs (app/livestep.py). Synthetic files only (192.0.2.0/24, TEST-NET-1), never office data.

- discover: after hosts.json lands, one TTL ping per device, one at a time (scanengine/stages/discover.py _ping_families): a
  `ping/<ip>.log` whose statistics line is written is done; the one without is in flight.
- ports: naabu streams one JSON line per open port to `naabu.log` (stdout; naabu.json is written only at its end).
- versions: per-host mode writes `versions/<ip>.xml` + `.log`; a finished xml ends `</nmaprun>`; nmap's `--stats-every` prints
  "About x% done" in the log of the one in flight.
Every figure is a count of what landed, never a guess; anything unreadable gives no field (None), never a made-up number."""
import json
import os

import pytest

from app import livestep

NET = "192.0.2."
DONE_PING = "PING {ip} ({ip}) 56(84) bytes of data.\n\n--- {ip} ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"


def dev(ip, ports=(), fragile=False):
    return {"id": ip, "ips": [ip], "ports": [{"port": p} for p in ports], "fragile": fragile}


def running(name):
    return {name: {"state": "running"}}


def hosts(run_dir, n):
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": f"{NET}{i}"} for i in range(1, n + 1)]))


def test_discover_counts_the_finished_pings_and_names_the_one_in_flight(tmp_path):
    hosts(tmp_path, 5)
    (tmp_path / "ping").mkdir()
    for i in (1, 2, 3):
        (tmp_path / "ping" / f"{NET}{i}.log").write_text(DONE_PING.format(ip=f"{NET}{i}"))
    (tmp_path / "ping" / f"{NET}4.log").write_text(f"PING {NET}4 ({NET}4) 56(84) bytes of data.\n")
    devs = [dev(f"{NET}{i}") for i in range(1, 6)]
    out = livestep.read(tmp_path, running("discover"), devs)
    assert out == {"stage": "discover", "done": 3, "of": 5, "unit": "devices", "now": [f"{NET}4"], "pct": None, "ports": None}


def test_discover_counts_a_device_with_two_addresses_once(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": f"{NET}1"}, {"ip": f"{NET}2"}, {"ip": f"{NET}3"}]))
    (tmp_path / "ping").mkdir()
    for i in (1, 2):
        (tmp_path / "ping" / f"{NET}{i}.log").write_text(DONE_PING.format(ip=f"{NET}{i}"))
    two = {"id": f"{NET}1", "ips": [f"{NET}1", f"{NET}2"], "ports": [], "fragile": False}
    out = livestep.read(tmp_path, running("discover"), [two, dev(f"{NET}3")])
    assert (out["done"], out["of"], out["now"]) == (1, 2, [])


def test_discover_before_hosts_json_or_before_the_first_ping_says_nothing(tmp_path):
    assert livestep.read(tmp_path, running("discover"), None) is None
    hosts(tmp_path, 3)
    assert livestep.read(tmp_path, running("discover"), [dev(f"{NET}1")]) is None      # no ping folder yet: the sweep part


def test_an_ip_with_no_drawn_device_is_never_named(tmp_path):
    hosts(tmp_path, 2)
    (tmp_path / "ping").mkdir()
    (tmp_path / "ping" / f"{NET}2.log").write_text("PING\n")
    out = livestep.read(tmp_path, running("discover"), [dev(f"{NET}1")])
    assert out["now"] == [] and out["done"] == 0


def test_ports_counts_open_ports_as_naabu_streams_them_on_drawn_devices_only(tmp_path):
    lines = [{"ip": f"{NET}1", "port": 80}, {"ip": f"{NET}1", "port": 443}, {"ip": f"{NET}1", "port": 80},   # a repeat
             {"ip": f"{NET}2", "port": 22}, {"ip": "198.51.100.9", "port": 80}]                               # not a drawn device
    (tmp_path / "naabu.log").write_text("".join(json.dumps(x) + "\n" for x in lines) + '{"ip": "192.0.2.3", "po')   # half a line
    (tmp_path / "naabu-extra.log").write_text(json.dumps({"ip": f"{NET}2", "port": 8443}) + "\nnot json\n")
    devs = [dev(f"{NET}{i}") for i in (1, 2, 3)]
    out = livestep.read(tmp_path, running("ports"), devs)
    assert out == {"stage": "ports", "done": 2, "of": 3, "unit": "devices", "now": [], "pct": None, "ports": 4}


def test_ports_with_no_log_yet_says_nothing(tmp_path):
    assert livestep.read(tmp_path, running("ports"), [dev(f"{NET}1")]) is None


def test_versions_per_host_counts_finished_xml_and_names_the_one_in_flight_without_nmaps_estimate(tmp_path):
    v = tmp_path / "versions"
    v.mkdir()
    (v / f"{NET}1.xml").write_text("<nmaprun>\n</nmaprun>\n")
    (v / f"{NET}1.log").write_text("done\n")
    (v / f"{NET}2.xml").write_text("<nmaprun>\n<host>")
    (v / f"{NET}2.log").write_text("Stats: 0:00:31 elapsed\nService scan Timing: About 25.00% done; ETC: 06:07\n"
                                   "Stats: 0:01:01 elapsed\nService scan Timing: About 50.00% done; ETC: 06:07 (0:00:31 remaining)\n")
    devs = [dev(f"{NET}1", [80]), dev(f"{NET}2", [22, 80]), dev(f"{NET}3", [443]), dev(f"{NET}4"), dev(f"{NET}5", [554], fragile=True)]
    out = livestep.read(tmp_path, running("versions"), devs)
    assert out == {"stage": "versions", "done": 1, "of": 3, "unit": "devices", "now": [f"{NET}2"], "pct": None, "ports": None}


def test_versions_counts_a_device_with_two_probed_addresses_once_and_never_above_of(tmp_path):
    v = tmp_path / "versions"
    v.mkdir()
    for i in (1, 2, 3):
        (v / f"{NET}{i}.xml").write_text("<nmaprun>\n</nmaprun>\n")
    two = {"id": f"{NET}1", "ips": [f"{NET}1", f"{NET}2"], "ports": [{"port": 80}], "fragile": False}
    out = livestep.read(tmp_path, running("versions"), [two, dev(f"{NET}3", [22])])
    assert (out["done"], out["of"], out["now"]) == (2, 2, [])


def test_versions_one_call_mode_gives_nothing_since_nmaps_percent_is_an_estimate(tmp_path):
    (tmp_path / "versions.log").write_text("Service scan Timing: About 12.50% done; ETC: 06:07\n")
    assert livestep.read(tmp_path, running("versions"), [dev(f"{NET}1", [80])]) is None


def test_no_running_stage_or_another_stage_says_nothing(tmp_path):
    hosts(tmp_path, 1)
    assert livestep.read(tmp_path, {"discover": {"state": "done"}}, [dev(f"{NET}1")]) is None
    assert livestep.read(tmp_path, running("web"), [dev(f"{NET}1")]) is None
    assert livestep.read(tmp_path, {}, None) is None


def test_symlinks_are_never_followed(tmp_path):
    outside = tmp_path / "outside.log"
    outside.write_text(json.dumps({"ip": f"{NET}1", "port": 80}) + "\n")
    run = tmp_path / "run"
    run.mkdir()
    os.symlink(outside, run / "naabu.log")
    assert livestep.read(run, running("ports"), [dev(f"{NET}1")]) is None
    hosts(run, 1)
    (run / "ping").mkdir()
    os.symlink(outside, run / "ping" / f"{NET}1.log")
    assert livestep.read(run, running("discover"), [dev(f"{NET}1")])["now"] == []          # a linked log is not counted


def test_only_the_tail_of_a_big_log_is_read(tmp_path):
    big = "".join(json.dumps({"ip": f"{NET}1", "port": p % 65536}) + "\n" for p in range(1, 300001))
    (tmp_path / "naabu.log").write_text(big)
    out = livestep.read(tmp_path, running("ports"), [dev(f"{NET}1")])
    assert 0 < out["ports"] < 200000 and len(big) > livestep.NAABU_BYTES


@pytest.mark.parametrize("stage", ["discover", "ports", "versions"])
def test_a_folder_that_cannot_be_read_gives_no_field_and_never_raises(tmp_path, stage):
    assert livestep.read(tmp_path / "missing", running(stage), [dev(f"{NET}1", [80])]) is None
