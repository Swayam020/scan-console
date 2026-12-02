"""NEXT 401 (pen check of a 1 Dec office run, SELF-SCAN-1N): one machine with two interfaces answered SSH on both with
the same host key and was counted as two devices, doubling plan counts. Pen ruling 401-Q (2 Dec):
- ssh-audit -j already prints the host-key fingerprints; parse_ssh_audit keeps the SHA256 ones (public hashes, no new
  probe, no new argv);
- the merge is a report-layer step after inventory.build (scanengine.samehost), never in inventory._groups or build():
  autofragile.classify / judged_devices (the fragile marks, the guard's hypervisor plan) read build() as before;
- two devices merge when their whole fingerprint set is equal (at least one key), their SSH software is equal, and their
  names are equal or one has none; a key on 3+ devices, or on 2 with different names, is an evidence note only (a cloned
  image or a maker's default key: NEXT 417 may make that a finding); a fragile device is never merged;
- the vulnerability step and analyse use the same merged list, so the rows and the devices keep one id.
Addresses RFC 5737."""
import json

import pytest

from helpers import make_scope
from test_inventory import port, write_run
from vuln_fixture import plant_run, vport

from scanengine import autofragile, inventory, parsers
from scanengine.inventory import build

try:
    from scanengine import samehost
except ImportError:          # RED before the module exists: each test fails on its own
    samehost = None

SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])
KEY = "ssh-ed25519 SHA256:7Wq0dXbN3vYp4m2s9LkQ1hJ8cR6tU5zA0eF3gH2iJkM"
RSA = "ssh-rsa SHA256:Zx9yW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7z6Yw"
SOFT = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.15"


def audit(*keys, software=SOFT):
    return [{"port": 22, "software": software, "fail": [], "warn": 0, "cves": [], "fingerprints": list(keys)}]


def plant(tmp_path, ssh: dict, names: dict | None = None, extra=()):
    ips = sorted({*ssh, *extra})
    hosts = [{"ip": ip, "mac": f"00:11:22:00:00:{i:02x}", "seen_by": "tcp"} for i, ip in enumerate(ips, 1)]
    versions = {}
    for ip in ips:
        scripts = {"ssl-cert": f"Subject: commonName={names[ip]}"} if names and names.get(ip) else None
        versions[ip] = {"ports": [port(22, "ssh", "OpenSSH"), *([port(443, "https", scripts=scripts, sha1=f"c{ip[-1]}")]
                                                                 if scripts else [])], "hostscripts": {}}
    write_run(tmp_path, hosts, versions)
    (tmp_path / "ssh.json").write_text(json.dumps(ssh))
    return tmp_path


def merged(run_dir):
    return samehost.merge(build(run_dir, {}, SCOPE))


# --- the parser ----------------------------------------------------------------------------------------------------

def _ssh_audit_json(fps):
    return json.dumps({"banner": {"software": SOFT}, "kex": [], "key": [], "enc": [], "mac": [], "cves": [],
                       "fingerprints": fps})


def test_the_parser_keeps_the_sha256_host_key_fingerprints_only():
    got = parsers.parse_ssh_audit(_ssh_audit_json([
        {"hash": "7Wq0dXbN3vYp4m2s9LkQ1hJ8cR6tU5zA0eF3gH2iJkM", "hash_alg": "SHA256", "hostkey": "ssh-ed25519"},
        {"hash": "aa:bb:cc", "hash_alg": "MD5", "hostkey": "ssh-ed25519"},
        {"hash": "Zx9yW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7z6Yw", "hash_alg": "SHA256", "hostkey": "ssh-rsa"},
        {"hash": "bad hash with spaces", "hash_alg": "SHA256", "hostkey": "ssh-rsa"},
        {"hash": "x" * 50, "hash_alg": "SHA256", "hostkey": "ssh rsa\n"}, "not-an-object", None]))
    assert got["fingerprints"] == sorted([KEY, RSA])


def test_the_parser_bounds_the_list_and_reads_none_as_empty():
    many = [{"hash": f"{i:043d}", "hash_alg": "SHA256", "hostkey": "ssh-ed25519"} for i in range(40)]
    assert len(parsers.parse_ssh_audit(_ssh_audit_json(many))["fingerprints"]) == parsers.SSH_FINGERPRINTS_MAX
    assert parsers.parse_ssh_audit(_ssh_audit_json(None))["fingerprints"] == []
    assert parsers.parse_ssh_audit(_ssh_audit_json("x"))["fingerprints"] == []


# --- the merge -----------------------------------------------------------------------------------------------------

def test_two_addresses_with_one_host_key_and_one_name_are_one_device(tmp_path):
    run = plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)},
                names={"192.0.2.11": "dash.example.com", "192.0.2.69": "dash.example.com"})
    (dev,) = merged(run)
    assert dev["id"] == "192.0.2.11" and dev["ips"] == ["192.0.2.11", "192.0.2.69"]
    assert dev["macs"] == ["00:11:22:00:00:01", "00:11:22:00:00:02"]
    assert [p["port"] for p in dev["ports"]] == [22, 443] and len(dev["ssh"]) == 2
    assert any("same SSH host key ssh-ed25519 SHA256:7Wq0dXbN" in e and "192.0.2.69" in e for e in dev["evidence"])


@pytest.mark.parametrize("names", [{"192.0.2.11": "dash.example.com"}, None,
                                   {"192.0.2.11": "localhost", "192.0.2.69": "localhost"}])
def test_a_key_with_no_second_signal_on_both_is_a_note_not_a_merge(tmp_path, names):
    """Pen Q-401-S: a copied public key (ssh-audit does not prove the private key) with one name missing, no names, or
    only a generated certificate name never merges."""
    run = plant(tmp_path, {"192.0.2.11": audit(KEY, RSA), "192.0.2.69": audit(RSA, KEY)}, names=names)
    a, b = merged(run)
    assert a["ips"] == ["192.0.2.11"] and b["ips"] == ["192.0.2.69"]
    assert any("not merged" in e and "copied public key alone" in e for e in a["evidence"])


def test_different_names_are_a_note_not_a_merge(tmp_path):
    run = plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)},
                names={"192.0.2.11": "a.example.com", "192.0.2.69": "b.example.com"})
    a, b = merged(run)
    assert a["ips"] == ["192.0.2.11"] and b["ips"] == ["192.0.2.69"]
    assert any("same SSH host key" in e and "not merged" in e for e in a["evidence"])
    assert any("same SSH host key" in e and "not merged" in e for e in b["evidence"])


def test_a_key_on_three_devices_is_a_note_not_a_merge(tmp_path):
    run = plant(tmp_path, {ip: audit(KEY) for ip in ("192.0.2.11", "192.0.2.12", "192.0.2.13")})
    devs = merged(run)
    assert [d["ips"] for d in devs] == [["192.0.2.11"], ["192.0.2.12"], ["192.0.2.13"]]
    assert all(any("3 devices" in e and "not merged" in e for e in d["evidence"]) for d in devs)


@pytest.mark.parametrize("b", [audit(KEY, software="OpenSSH_8.9p1 Ubuntu-3ubuntu0.18"), audit(KEY, RSA), audit(),
                               audit(RSA)])
def test_other_software_another_key_set_or_no_key_never_merges(tmp_path, b):
    run = plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.69": b},
                names={"192.0.2.11": "dash.example.com", "192.0.2.69": "dash.example.com"})
    assert [d["ips"] for d in merged(run)] == [["192.0.2.11"], ["192.0.2.69"]]


def test_a_fragile_device_is_never_merged(tmp_path):
    run = plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.40": audit(KEY)},
                names={"192.0.2.11": "dash.example.com", "192.0.2.40": "dash.example.com"})
    assert [d["ips"] for d in merged(run)] == [["192.0.2.11"], ["192.0.2.40"]]


def test_no_ssh_json_or_rows_an_older_run_wrote_change_nothing(tmp_path):
    run = plant(tmp_path, {"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)})
    old = [{"port": 22, "software": SOFT, "fail": [], "warn": 0, "cves": []}]          # before NEXT 401: no fingerprints
    for text in (None, json.dumps({"192.0.2.11": old, "192.0.2.69": old}), json.dumps({"192.0.2.11": ["x", None]})):
        if text is None:
            (run / "ssh.json").unlink()
        else:
            (run / "ssh.json").write_text(text)
        devs = build(run, {}, SCOPE)
        assert samehost.merge(devs) == devs


def test_every_key_build_writes_has_a_merge_rule(tmp_path):
    """A key build() gains later must get its own merge rule here, never be taken from the first device in silence."""
    run = plant(tmp_path, {"192.0.2.11": audit(KEY)})
    (dev,) = build(run, {}, SCOPE)
    assert set(dev) == set(samehost.MERGE_RULES)


# --- what it must never change: the fragile marks and the guard's plan read build() as before ------------------------

def test_classify_and_judged_devices_are_byte_identical_with_or_without_fingerprints(tmp_path):
    from scanengine.rules import load
    from pathlib import Path
    rs = load(Path(__file__).resolve().parents[1] / "config" / "rules.yml")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with_keys = plant(tmp_path / "a", {"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)})
    without = plant(tmp_path / "b", {"192.0.2.11": audit(), "192.0.2.69": audit()})
    oui = {"001122": "Example Maker"}
    for fn in (autofragile.classify, autofragile.judged_devices):
        a = json.dumps(fn(with_keys, oui, SCOPE, rs, extra_only=()), sort_keys=True, default=str)
        b = json.dumps(fn(without, oui, SCOPE, rs, extra_only=()), sort_keys=True, default=str)
        assert a == b
    assert [ips for ips, _ in autofragile.judged_devices(with_keys, oui, SCOPE, rs, extra_only=())] == \
        [("192.0.2.11",), ("192.0.2.69",)]                    # two devices for the guard's plan, as build says
    assert [d["ips"] for d in inventory.build(with_keys, {}, SCOPE)] == [["192.0.2.11"], ["192.0.2.69"]]


# --- one id for the rows and the devices -------------------------------------------------------------------------

def test_analyse_and_the_vulnerability_step_use_the_merged_device(tmp_path, monkeypatch):
    import shutil
    from pathlib import Path
    from helpers import make_ctx
    from test_pipeline import new_state
    from scanengine import pipeline, vulns
    from scanengine.analyse import analyse
    cert = dict(vport(443, "https", "nginx", "", []), scripts={"ssl-cert": "Subject: commonName=dash.example.com"},
                cert_sha1="d1")
    hosts = {ip: [vport(22, "ssh", "OpenSSH", "9.6p1 Ubuntu 3ubuntu13.15", []), cert] for ip in ("192.0.2.11", "192.0.2.69")}
    run = plant_run(tmp_path / "run", hosts)
    (run / "ssh.json").write_text(json.dumps({"192.0.2.11": audit(KEY), "192.0.2.69": audit(KEY)}))
    seen = []
    monkeypatch.setattr(vulns, "run_vulns", lambda run_dir, devices, kb=None: seen.append([d["ips"] for d in devices])
                        or vulns.VulnsResult("skipped", "test"))
    pipeline._vulns_stage(new_state(["vulns"]), make_ctx(run, scope=SCOPE), {})
    assert seen == [[["192.0.2.11", "192.0.2.69"]]]
    cfg = tmp_path / "config"
    cfg.mkdir()
    root = Path(__file__).resolve().parents[1] / "config"
    for name in ("rules.yml", "cdn.yml", "likely-roles.yml"):
        if (root / name).is_file():
            shutil.copy(root / name, cfg / name)
    # a row an older vulns step keyed by the second address is the merged device's too
    (run / "vulns.json").write_text(json.dumps({"vulns": [{"device": "192.0.2.69", "port": 22, "cve": "CVE-2026-0401",
                                                           "cvss": 5.0, "kev": False, "epss": 0.1, "confidence": "banner",
                                                           "status": "possible", "source": "nvd"}]}))
    analyse(run, cfg, SCOPE, {}, "192.0.2.0/24", "standard")
    inv = json.loads((run / "inventory.json").read_text())
    assert [d["ips"] for d in inv] == [["192.0.2.11", "192.0.2.69"]]
    assert [r["cve"] for r in inv[0]["vulns"]] == ["CVE-2026-0401"]


def test_a_merged_device_keeps_the_worse_smb_answer_of_its_two_addresses():
    """Security review of 261614f8: the merge never takes the first address's answer where the other's is worse."""
    a = {k: None for k in samehost.MERGE_RULES} | {"id": "192.0.2.11", "ips": ["192.0.2.11"], "smb_signing": "required",
                                                    "smb": {"domain": "EX", "smbv1": False, "null_auth": False, "dc": False}}
    b = dict(a, id="192.0.2.69", ips=["192.0.2.69"], smb_signing="not-required",
             smb={"domain": None, "smbv1": True, "null_auth": None, "dc": False})
    both = [a, b]
    assert samehost.MERGE_RULES["smb_signing"]([d["smb_signing"] for d in both]) == "not-required"
    assert samehost.MERGE_RULES["smb"]([d["smb"] for d in both]) == {"domain": "EX", "smbv1": True, "null_auth": False,
                                                                      "dc": False}
    assert samehost.MERGE_RULES["smb"]([{"dc": False}, {"dc": True}])["dc"] is True
    assert samehost.MERGE_RULES["smb_signing"](["required", None]) == "required"
    assert samehost.MERGE_RULES["smb"]([None, None]) is None


def test_a_merged_device_without_an_agent_on_either_address_shows_none():
    """Pen Q-401-S: every coverage or safety fact takes the worse value of the two addresses."""
    agent = {"id": "001", "name": "dash", "os": "", "status": "active", "last_keepalive": None, "other_agents": []}
    dark = dict(agent, id="002", status="disconnected")
    w = samehost.MERGE_RULES["wazuh"]
    assert w([agent, None]) is None and w([None, agent]) is None
    assert w([agent, dark]) == dark and w([dark, agent]) == dark and w([agent, agent]) == agent
    assert samehost.MERGE_RULES["fragile"]([False, True]) is True
    assert samehost.MERGE_RULES["wazuh_checked"]([True, False]) is False


def test_the_merge_never_reaches_a_probe_target_the_guard_scope_or_the_fragile_marks():
    """Pen Q-401-S: samehost's output goes only to analyse (inventory, findings, plan counts, the diff), the report, and
    the vulnerability step's rows (vulns attach), and (NEXT 419) the console's live view before analyse (display only); never
    to a module that picks targets, the Guard, scope or the fragile marks. Every function that names samehost is listed here; a new one fails this test until it is reviewed (C6)."""
    import ast
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    users = set()
    for f in sorted((root / "scanengine").rglob("*.py")) + sorted((root / "app").rglob("*.py")):
        if f.name == "samehost.py":
            continue
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "samehost" in ast.unparse(node):
                users.add(f"{f.relative_to(root)}:{node.name}")
    assert users == {"scanengine/analyse.py:analyse", "scanengine/pipeline.py:_vulns_stage",
                     "scanengine/cli.py:_vulns_step", "scanengine/evalcorpus.py:run_case",
                     "app/feedview.py:live_devices"}     # NEXT 419: the console's live view, display only (C6 review)
    # product r0 nit: an import under another name (module level or inside a function) is a caller too
    importers = set()
    for f in sorted((root / "scanengine").rglob("*.py")) + sorted((root / "app").rglob("*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            names = ([a.name for a in node.names] if isinstance(node, (ast.Import, ast.ImportFrom)) else [])
            mod = node.module or "" if isinstance(node, ast.ImportFrom) else ""
            if any("samehost" in n for n in names) or "samehost" in mod:
                importers.add(str(f.relative_to(root)))
    assert importers == {"scanengine/analyse.py", "scanengine/pipeline.py", "scanengine/cli.py",
                         "scanengine/evalcorpus.py", "app/feedview.py"}        # NEXT 419



def _dev(ip, mac="", tls=(), netbios=None, keys=(KEY,)):
    return {k: None for k in samehost.MERGE_RULES} | {
        "id": ip, "ips": [ip], "macs": [mac] if mac else [], "names": {"netbios": netbios, "rdp": None, "tls": list(tls)},
        "ssh": audit(*keys), "fragile": False, "evidence": [], "ports": [], "web": [], "http": [], "tls_issues": [],
        "cdn_names": [], "previous_agents": [], "web_carried": {}}


def test_a_shared_mac_is_a_second_signal_but_never_over_names_that_disagree():
    """Product r0 SHOULD-3: build() already joins same-MAC addresses, so this is for a list built otherwise; names that
    differ stay a note even with a shared MAC."""
    mac = "00:11:22:00:00:aa"
    (one,) = samehost.merge([_dev("192.0.2.11", mac), _dev("192.0.2.69", mac)])
    assert one["ips"] == ["192.0.2.11", "192.0.2.69"]
    a, b = samehost.merge([_dev("192.0.2.11", mac, netbios="A"), _dev("192.0.2.69", mac, netbios="B")])
    assert any("different names" in e for e in a["evidence"]) and b["ips"] == ["192.0.2.69"]


def test_safety_r0_minor2_a_key_on_many_devices_lists_a_bounded_number_of_addresses():
    """NEXT 423/419 safety r0 MINOR-2: the cloned-key note listed every holder on every holder (quadratic; the live view
    rebuilds it each poll): it names at most NOTE_IDS_SHOWN addresses and how many more."""
    devs = [_dev(f"192.0.2.{i}") for i in range(1, 41)]
    out = samehost.merge(devs)
    note = next(e for e in out[0]["evidence"] if "40 devices" in e)
    assert note.count("192.0.2.") == samehost.NOTE_IDS_SHOWN and "and 32 more" in note
    assert len(note) < 400
