import json

from scanengine.diff import diff, previous_run
from scanengine.run import RunState


def dev(id, mac="", ports=(), product="", agent=None):
    return {"id": id, "macs": [mac] if mac else [], "wazuh": agent,
            "ports": [{"port": p, "proto": "tcp", "product": product} for p in ports]}


def test_diff_new_gone_ports_versions_agents():
    prev = [dev("192.0.2.5", "aa:00:00:00:00:01", (22, 80), "nginx 1.18"),
            dev("192.0.2.6", "aa:00:00:00:00:02")]
    cur = [dev("192.0.2.9", "aa:00:00:00:00:01", (22, 443), "nginx 1.24", agent={"id": "6"}),   # DHCP moved it
           dev("192.0.2.7", "aa:00:00:00:00:03")]
    d = diff(prev, cur)
    assert d["new"] == ["192.0.2.7"] and d["gone"] == ["192.0.2.6"]
    change, = d["changes"]
    assert change["device"] == "192.0.2.9"
    assert change["opened"] == [443] and change["closed"] == [80]
    assert change["versions"] == [{"port": 22, "before": "nginx 1.18", "after": "nginx 1.24"}]
    assert d["agents"] == {"before": 0, "after": 1}


def save_run(runs, name, rng, profile, with_inventory=True):
    d = runs / name
    d.mkdir()
    RunState(id=name, range=rng, profile=profile, started="x", scanner_ip=None,
             privileged=False, stages={}).save(d)
    if with_inventory:
        (d / "inventory.json").write_text(json.dumps([]))
    return d


def test_previous_run_matches_range_and_profile(tmp_path):
    save_run(tmp_path, "20261101_100000", "192.0.2.0/24", "standard")
    want = save_run(tmp_path, "20261105_100000", "192.0.2.0/24", "standard")
    save_run(tmp_path, "20261106_100000", "192.0.2.0/24", "quick")
    save_run(tmp_path, "20261107_100000", "192.0.2.0/24", "standard", with_inventory=False)
    cur = save_run(tmp_path, "20261112_100000", "192.0.2.0/24", "standard")
    assert previous_run(cur, "192.0.2.0/24", "standard") == want
    assert previous_run(want.parent / "20261101_100000", "192.0.2.0/24", "standard") is None
