"""NEXT 417 / G11: a Medium finding when the same SSH host key is seen on 3 or more
devices, or on 2 devices with different names (a cloned image or a firmware default
key). Pairs that NEXT 401 already merged into one machine must not fire. Made-up
data only (documentation addresses 192.0.2.x, invented fingerprints). No new probe.

test_one_device_with_several_addresses_is_not_a_finding was dropped: a single
hand-built record can never be two holders. The real case is covered by
test_a_pair_401_merged_is_not_a_finding (build + samehost.merge).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import shutil
from pathlib import Path

from helpers import make_scope
from test_inventory import port, write_run
from test_next401_same_ssh_key import KEY, RSA, SOFT, audit

from scanengine import samehost, sharedkey
from scanengine.inventory import build

SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])

# Mixed host-key types as ssh-audit records them on one machine.
ECDSA = "ecdsa-sha2-nistp256 SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFG"
MIXED = (KEY, RSA, ECDSA)
DROPBEAR = "Dropbear_2019.78"   # a second SSH vendor, used only as a recorded software string

TITLE_2 = "Same SSH host key on 2 devices"
TITLE_3 = "Same SSH host key on 3 devices"
MEANS = (
    "That usually means a cloned machine image or a factory-default key. "
    "Anyone who gets the private key from one of them can pose as any of the others."
)
IT = "Regenerate the SSH host keys on each of these devices, then scan again."
SEEN_2 = "The same SSH host key was seen on CAM01 (192.0.2.7), ADMIN (192.0.2.9)."
SEEN_3 = (
    "The same SSH host key was seen on FILE01 (192.0.2.5), "
    "CAM01 (192.0.2.7), ADMIN (192.0.2.9)."
)
TEXT_2 = f"{TITLE_2} {SEEN_2} {MEANS} {IT}"
TEXT_3 = f"{TITLE_3} {SEEN_3} {MEANS} {IT}"
FULL_LIST = "The full list is on the Findings page."


def _dev(ip, name=None, keys=(KEY,), software=SOFT, ips=None, fragile=False, tls=()):
    names = {"netbios": name, "rdp": None, "tls": list(tls)}
    return {
        "id": ip,
        "ips": list(ips or [ip]),
        "macs": [],
        "names": names,
        "ports": [],
        "ssh": [{"port": 22, "software": software, "fail": [], "warn": 0, "cves": [],
                 "fingerprints": list(keys)}],
        "fragile": fragile,
        "evidence": [],
    }


def _findings(devices, existing=None):
    return sharedkey.apply(list(existing or []), devices)


def _shared(findings):
    return [f for f in findings if str(f.get("rule") or "").startswith("ssh-shared-hostkey")]


def _plain(finding):
    return f"{finding['title']} {finding['action']}"


def _plant(tmp_path, ssh, names=None):
    ips = sorted(ssh)
    hosts = [{"ip": ip, "mac": f"00:11:22:00:00:{i:02x}", "seen_by": "tcp"}
             for i, ip in enumerate(ips, 1)]
    versions = {}
    for ip in ips:
        scripts = {"ssl-cert": f"Subject: commonName={names[ip]}"} if names and names.get(ip) else None
        versions[ip] = {"ports": [port(22, "ssh", "OpenSSH"),
                                  *([port(443, "https", scripts=scripts, sha1=f"c{ip[-1]}")] if scripts else [])],
                        "hostscripts": {}}
    write_run(tmp_path, hosts, versions)
    (tmp_path / "ssh.json").write_text(json.dumps(ssh))
    return tmp_path


def _merged(run_dir):
    return samehost.merge(build(run_dir, {}, SCOPE))


def _config(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    root = Path(__file__).resolve().parents[1] / "config"
    for name in ("rules.yml", "cdn.yml", "likely-roles.yml"):
        if (root / name).is_file():
            shutil.copy(root / name, cfg / name)
    return cfg


def test_three_devices_with_the_same_key_become_a_finding():
    findings = _findings([
        _dev("192.0.2.5", "FILE01"),
        _dev("192.0.2.7", "CAM01"),
        _dev("192.0.2.9", "ADMIN"),
    ])
    got = _shared(findings)
    assert len(got) == 1
    f = got[0]
    assert f["title"] == TITLE_3
    assert f["severity"] == "medium"
    assert _plain(f) == TEXT_3
    assert [d["id"] for d in f["devices"]] == ["192.0.2.5", "192.0.2.7", "192.0.2.9"]
    assert [d["name"] for d in f["devices"]] == ["FILE01", "CAM01", "ADMIN"]


def test_two_devices_with_different_names_become_a_finding():
    findings = _findings([
        _dev("192.0.2.7", "CAM01"),
        _dev("192.0.2.9", "ADMIN"),
    ])
    got = _shared(findings)
    assert len(got) == 1
    assert got[0]["title"] == TITLE_2
    assert _plain(got[0]) == TEXT_2


def test_two_devices_with_the_same_name_are_not_a_finding():
    # Same name, different SSH software: 401 does not merge, but 417 also does
    # not fire (not 3+ addresses, and the names are not different).
    assert _shared(_findings([
        _dev("192.0.2.7", "DASH", software=SOFT),
        _dev("192.0.2.9", "DASH", software="OpenSSH_8.0"),
    ])) == []


def test_two_devices_with_no_names_are_not_a_finding():
    assert _shared(_findings([
        _dev("192.0.2.7"),
        _dev("192.0.2.9"),
    ])) == []


def test_file01_and_file01_example_com_are_the_same_name():
    assert _shared(_findings([
        _dev("192.0.2.7", "FILE01"),
        _dev("192.0.2.9", tls=["file01.example.com"]),
    ])) == []


def test_cam01_and_cam02_are_different_names():
    got = _shared(_findings([
        _dev("192.0.2.7", "CAM01"),
        _dev("192.0.2.9", "CAM02"),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2


def test_overlapping_name_sets_are_not_different():
    assert _shared(_findings([
        _dev("192.0.2.7", tls=["a.example.com", "b.example.com"]),
        _dev("192.0.2.9", tls=["b.example.com"]),
    ])) == []


def test_a_pair_401_merged_is_not_a_finding(tmp_path):
    run = _plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)},
                 names={"192.0.2.11": "dash.example.com", "192.0.2.69": "dash.example.com"})
    devs = _merged(run)
    assert len(devs) == 1 and devs[0]["ips"] == ["192.0.2.11", "192.0.2.69"]
    assert _shared(_findings(devs)) == []


def test_three_addresses_still_become_a_finding_after_401_refuses_to_merge(tmp_path):
    run = _plant(tmp_path, {
        "192.0.2.5": audit(KEY),
        "192.0.2.7": audit(KEY),
        "192.0.2.9": audit(KEY),
    }, names={"192.0.2.5": "file01.example.com",
              "192.0.2.7": "cam01.example.com",
              "192.0.2.9": "admin.example.com"})
    devs = _merged(run)
    assert len(devs) == 3
    got = _shared(_findings(devs))
    assert len(got) == 1 and got[0]["title"] == TITLE_3
    assert [d["id"] for d in got[0]["devices"]] == ["192.0.2.5", "192.0.2.7", "192.0.2.9"]


def test_two_addresses_with_different_names_still_become_a_finding_after_401(tmp_path):
    run = _plant(tmp_path, {"192.0.2.7": audit(KEY), "192.0.2.9": audit(KEY)},
                 names={"192.0.2.7": "cam01.example.com", "192.0.2.9": "admin.example.com"})
    devs = _merged(run)
    assert len(devs) == 2
    got = _shared(_findings(devs))
    assert len(got) == 1 and got[0]["title"] == TITLE_2
    assert [d["id"] for d in got[0]["devices"]] == ["192.0.2.7", "192.0.2.9"]


def test_the_device_list_is_capped_and_the_full_list_stays_on_the_finding():
    devs = [_dev(f"192.0.2.{n}", f"H{n}") for n in range(1, 9)]
    got = _shared(_findings(devs))
    assert len(got) == 1
    f = got[0]
    assert f["title"] == "Same SSH host key on 8 devices"
    assert len(f["devices"]) == 8
    assert [d["id"] for d in f["devices"]] == [f"192.0.2.{n}" for n in range(1, 9)]
    assert "and 2 more" in f["action"]
    assert FULL_LIST in f["action"]
    assert "in the annex" not in f["action"]
    assert "H7 (192.0.2.7)" not in f["action"]
    assert "H1 (192.0.2.1)" in f["action"]


def test_three_devices_sharing_three_keys_give_one_finding():
    # One cloned image shares RSA, ECDSA and ED25519 on the same three hosts.
    findings = _findings([
        _dev("192.0.2.5", "FILE01", keys=MIXED),
        _dev("192.0.2.7", "CAM01", keys=MIXED),
        _dev("192.0.2.9", "ADMIN", keys=MIXED),
    ])
    got = _shared(findings)
    assert len(got) == 1
    assert got[0]["title"] == TITLE_3
    assert _plain(got[0]) == TEXT_3


def test_a_second_shared_key_is_its_own_finding():
    findings = _findings([
        _dev("192.0.2.5", "FILE01", keys=(KEY,)),
        _dev("192.0.2.7", "CAM01", keys=(KEY, RSA)),
        _dev("192.0.2.9", "ADMIN", keys=(RSA,)),
    ])
    got = _shared(findings)
    # KEY is on two devices with different names; RSA is on two with different names.
    assert len(got) == 2
    assert {f["title"] for f in got} == {TITLE_2}
    rules = {f["rule"] for f in got}
    assert len(rules) == 2
    assert all(r.startswith("ssh-shared-hostkey:") for r in rules)


def test_a_merged_device_is_listed_with_all_its_addresses():
    got = _shared(_findings([
        _dev("192.0.2.5", "DASH", ips=["192.0.2.5", "192.0.2.11"]),
        _dev("192.0.2.9", "ADMIN"),
    ]))
    assert len(got) == 1
    assert "DASH (192.0.2.5, 192.0.2.11)" in got[0]["action"]
    assert "ADMIN (192.0.2.9)" in got[0]["action"]


def test_analyse_writes_the_finding(tmp_path):
    from scanengine.analyse import analyse

    (tmp_path / "run").mkdir()
    run = _plant(tmp_path / "run", {
        "192.0.2.5": audit(KEY),
        "192.0.2.7": audit(KEY),
        "192.0.2.9": audit(KEY),
    }, names={"192.0.2.5": "file01.example.com",
              "192.0.2.7": "cam01.example.com",
              "192.0.2.9": "admin.example.com"})
    analyse(run, _config(tmp_path), SCOPE, {}, "192.0.2.0/24", "standard")
    doc = json.loads((run / "findings.json").read_text(encoding="utf-8"))
    got = _shared(doc["findings"])
    assert len(got) == 1 and got[0]["title"] == TITLE_3
    assert got[0]["severity"] == "medium"


def test_a_failed_check_is_a_warning_and_analyse_goes_on(tmp_path, monkeypatch):
    from scanengine.analyse import analyse

    def broken(findings, devices):
        raise RuntimeError("boom")

    monkeypatch.setattr(sharedkey, "apply", broken)
    (tmp_path / "run").mkdir()
    run = _plant(tmp_path / "run", {"192.0.2.5": audit(KEY)})
    analyse(run, _config(tmp_path), SCOPE, {}, "192.0.2.0/24", "standard")
    doc = json.loads((run / "findings.json").read_text(encoding="utf-8"))
    assert "shared host key check not done: RuntimeError" in doc["warnings"]
    assert _shared(doc["findings"]) == []


def test_ip_literal_names_are_compared_whole():
    """An appliance that uses its address as the name is compared whole, not cut at the first dot."""
    got = _shared(_findings([
        _dev("192.0.2.7", "192.0.2.5"),
        _dev("192.0.2.9", "192.0.2.6"),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2


def test_wildcard_names_are_compared_whole():
    got = _shared(_findings([
        _dev("192.0.2.7", tls=["*.example.com"]),
        _dev("192.0.2.9", tls=["*.example.org"]),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2


def test_the_rule_id_follows_the_keys_not_the_device_ids():
    import hashlib
    a = _shared(_findings([
        _dev("192.0.2.7", "CAM01"),
        _dev("192.0.2.9", "ADMIN"),
    ]))
    b = _shared(_findings([
        _dev("192.0.2.21", "CAM01"),
        _dev("192.0.2.22", "ADMIN"),
    ]))
    assert len(a) == 1 and len(b) == 1
    assert a[0]["rule"] == b[0]["rule"]
    expected = "ssh-shared-hostkey:" + hashlib.sha1(KEY.encode()).hexdigest()[:12]
    assert a[0]["rule"] == expected


def test_a_nested_key_group_is_dropped_when_a_larger_group_fires():
    # K1 on A,B,C and K2 only on A,B (one clone regenerated a key): one finding, on 3 devices.
    got = _shared(_findings([
        _dev("192.0.2.5", "FILE01", keys=(KEY, RSA)),
        _dev("192.0.2.7", "CAM01", keys=(KEY, RSA)),
        _dev("192.0.2.9", "ADMIN", keys=(KEY,)),
    ]))
    assert len(got) == 1
    assert got[0]["title"] == TITLE_3
    assert [d["id"] for d in got[0]["devices"]] == ["192.0.2.5", "192.0.2.7", "192.0.2.9"]


def test_a_second_ssh_vendor_still_becomes_a_finding():
    got = _shared(_findings([
        _dev("192.0.2.7", "CAM01", software=SOFT),
        _dev("192.0.2.9", "ADMIN", software=DROPBEAR),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2
    assert _plain(got[0]) == TEXT_2


def test_overlapping_key_groups_keep_both_findings():
    """K1 on A,B and K2 on B,C (neither set contains the other): two findings, different rule ids."""
    got = _shared(_findings([
        _dev("192.0.2.5", "FILE01", keys=(KEY,)),
        _dev("192.0.2.7", "CAM01", keys=(KEY, RSA)),
        _dev("192.0.2.9", "ADMIN", keys=(RSA,)),
    ]))
    assert len(got) == 2
    assert {f["title"] for f in got} == {TITLE_2}
    rules = {f["rule"] for f in got}
    assert len(rules) == 2
    groups = {tuple(d["id"] for d in f["devices"]) for f in got}
    assert groups == {("192.0.2.5", "192.0.2.7"), ("192.0.2.7", "192.0.2.9")}


def test_ip_port_and_trailing_dot_names_count_as_the_address():
    # The two spellings of the same address must not fire; two different addresses must.
    assert _shared(_findings([
        _dev("192.0.2.7", "192.0.2.5:443"),
        _dev("192.0.2.9", "192.0.2.5."),
    ])) == []
    got = _shared(_findings([
        _dev("192.0.2.7", "192.0.2.5:443"),
        _dev("192.0.2.9", "192.0.2.6:443"),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2


def test_bracketed_and_bare_ipv6_names_count_as_the_address():
    assert _shared(_findings([
        _dev("192.0.2.7", "[2001:db8::1]:22"),
        _dev("192.0.2.9", "2001:db8::1"),
    ])) == []
    got = _shared(_findings([
        _dev("192.0.2.7", "[2001:db8::1]:22"),
        _dev("192.0.2.9", "[2001:db8::2]:22"),
    ]))
    assert len(got) == 1 and got[0]["title"] == TITLE_2


def test_ipv6_names_are_compared_in_parsed_form():
    assert _shared(_findings([
        _dev("192.0.2.7", "2001:db8:0:0:0:0:0:1"),
        _dev("192.0.2.9", "2001:db8::1"),
    ])) == []


_ORDER_SCRIPT = r"""
import json
from scanengine import sharedkey

KEY = "ssh-ed25519 SHA256:7Wq0dXbN3vYp4m2s9LkQ1hJ8cR6tU5zA0eF3gH2iJkM"
RSA = "ssh-rsa SHA256:Zx9yW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7z6Yw"
ECDSA = "ecdsa-sha2-nistp256 SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFG"

def dev(ip, name, keys):
    return {"id": ip, "ips": [ip], "macs": [],
            "names": {"netbios": name, "rdp": None, "tls": []}, "ports": [],
            "ssh": [{"port": 22, "software": "OpenSSH_9.0", "fail": [], "warn": 0,
                     "cves": [], "fingerprints": list(keys)}],
            "fragile": False, "evidence": []}

devices = [
    dev("192.0.2.5", "HUB", (KEY, RSA, ECDSA)),
    dev("192.0.2.7", "CAM01", (KEY,)),
    dev("192.0.2.9", "ADMIN", (RSA,)),
    dev("192.0.2.11", "FILE01", (ECDSA,)),
]
got = [f for f in sharedkey.apply([], devices)
       if str(f.get("rule") or "").startswith("ssh-shared-hostkey")]
print(json.dumps([(f["rule"], [d["id"] for d in f["devices"]]) for f in got]))
"""


def _order_under(seed: str) -> str:
    env = {**os.environ, "PYTHONHASHSEED": seed}
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-c", _ORDER_SCRIPT],
        env=env, cwd=root, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_finding_order_is_stable_under_two_hash_seeds():
    one = _order_under("1")
    two = _order_under("5")
    assert one == two, (one, two)
    import json as _json
    rows = _json.loads(one)
    assert len(rows) == 3

