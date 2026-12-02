"""NEXT 419 (C6 tripwire: test_next401's caller pin): the console's live view (feedview, before analyse writes inventory.json)
builds its devices with the same samehost.merge analyse uses, so the device count no longer drops by one at analyse when one
machine answered on two addresses. Display only: the live build feeds the snapshot (devices, the Stop-hold services patch
v_patched, role hints), never the guard, the probe lists or the fragile marks (autofragile reads inventory.build itself).
Made-up hosts on 192.0.2.x only."""
import json

import live_fixture
from app import feedview
from app.feedview import FileMemo
from test_feed_live import of, plant_live, snap
from test_next401_same_ssh_key import KEY, audit

ANALYSE_RUNNING = 4                      # live_fixture.ORDER: discover, ports, versions, vulns done


def _one_machine_on_two(run_dir, root):
    """Two probed addresses with one SSH host key and one certificate name: samehost's merge case (test_next401)."""
    scope = live_fixture.site_scope(root)
    a, b = [ip for ip in live_fixture.addresses(6) if not scope.is_fragile(ip)][:2]
    versions = json.loads((run_dir / "versions.json").read_text())
    for ip in (a, b):
        for p in versions[ip]["ports"]:
            if p["port"] == 443:
                p["scripts"] = {"ssl-cert": "Subject: commonName=dash.example.com"}
    (run_dir / "versions.json").write_text(json.dumps(versions))
    (run_dir / "ssh.json").write_text(json.dumps({a: audit(KEY), b: audit(KEY)}))
    return a, b


def test_the_live_view_shows_one_machine_on_two_addresses_as_one_device(tmp_path):
    run_dir = plant_live(tmp_path, ANALYSE_RUNNING)
    before = len(of(snap(tmp_path, run_dir), "device"))
    a, b = _one_machine_on_two(run_dir, tmp_path)
    s = snap(tmp_path, run_dir)
    devices = of(s, "device")
    assert len(devices) == before - 1
    (merged,) = [d for d in devices if d["id"] == min(a, b, key=lambda x: int(x.rsplit(".", 1)[1]))]
    assert b in json.dumps(merged) or a in json.dumps(merged)


def test_the_live_devices_are_the_merged_build(tmp_path, monkeypatch):
    run_dir = plant_live(tmp_path, ANALYSE_RUNNING)
    a, b = _one_machine_on_two(run_dir, tmp_path)
    got = FileMemo().live_devices(run_dir, tmp_path / "sites", run_dir.parent.name, None)
    (dev,) = [d for d in got if a in d["ips"]]
    assert dev["ips"] == sorted([a, b], key=lambda x: int(x.rsplit(".", 1)[1]))
    assert not [d for d in got if d["id"] == max(a, b, key=lambda x: int(x.rsplit(".", 1)[1]))]


def test_a_live_view_without_a_shared_key_is_unchanged(tmp_path):
    run_dir = plant_live(tmp_path, ANALYSE_RUNNING)
    memo = FileMemo()
    got = memo.live_devices(run_dir, tmp_path / "sites", run_dir.parent.name, None)
    assert len(got) == 6 and all(len(d["ips"]) == 1 for d in got)


def test_the_live_build_reads_the_same_merge_function_analyse_does():
    from scanengine import samehost
    assert feedview.samehost is samehost
