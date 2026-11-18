import json

from helpers import make_scope
from scanengine import cdn
from scanengine.inventory import build, smb_signing


def port(n, service="", product="", scripts=None, sha1=None):
    return {"port": n, "proto": "tcp", "service": service, "product": product,
            "scripts": scripts or {}, "cert_sha1": sha1}


def write_run(run_dir, hosts, versions, agents=""):
    (run_dir / "hosts.json").write_text(json.dumps(hosts))
    (run_dir / "ports.json").write_text(json.dumps({ip: v["ports"] for ip, v in versions.items()}))
    (run_dir / "versions.json").write_text(json.dumps(versions))
    if agents:
        (run_dir / "wazuh_agents.txt").write_text(agents)


SCOPE = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40/32"])


def nb(name):
    return {"nbstat": f"NetBIOS name: {name}, NetBIOS user: <unknown>"}


def test_same_mac_merges(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": "00:09:0f:00:00:01", "seen_by": "tcp+arp"},
                         {"ip": "192.0.2.11", "mac": "00:09:0f:00:00:01", "seen_by": "arp"}], {})
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ips"] == ["192.0.2.10", "192.0.2.11"] and "same MAC" in dev["evidence"][0]


def test_two_nic_pc_merges_on_name_and_certificate(tmp_path):
    cert = {"ssl-cert": "Subject: commonName=AnyDesk Client"}
    write_run(tmp_path,
              [{"ip": "192.0.2.20", "mac": "00:11:22:00:00:01", "seen_by": "tcp"},
               {"ip": "192.0.2.21", "mac": "00:11:22:00:00:02", "seen_by": "tcp"}],
              {"192.0.2.20": {"ports": [port(7070, scripts=cert, sha1="abc123")], "hostscripts": nb("PC1")},
               "192.0.2.21": {"ports": [port(7070, scripts=cert, sha1="abc123")], "hostscripts": nb("PC1")}},
              agents="6|pc1|192.0.2.20|any|active|0|Microsoft Windows 11 Pro\n")
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ips"] == ["192.0.2.20", "192.0.2.21"]
    assert dev["wazuh"]["name"] == "pc1"
    assert dev["names"]["tls"] == ["AnyDesk Client"]
    assert "PC1" in dev["evidence"][0]


def test_netbios_names_merge_case_insensitively(tmp_path):
    cert = {"ssl-cert": "Subject: commonName=AnyDesk Client"}
    write_run(tmp_path,
              [{"ip": "192.0.2.20", "mac": "00:11:22:00:00:01", "seen_by": "tcp"},
               {"ip": "192.0.2.21", "mac": "00:11:22:00:00:02", "seen_by": "tcp"}],
              {"192.0.2.20": {"ports": [port(7070, scripts=cert, sha1="abc123")], "hostscripts": nb("pc1")},
               "192.0.2.21": {"ports": [port(7070, scripts=cert, sha1="abc123")], "hostscripts": nb("PC1")}})
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ips"] == ["192.0.2.20", "192.0.2.21"]
    assert "same NetBIOS name pc1" in dev["evidence"][0]      # the name as the host reported it


def test_mac_merge_notes_the_name_only_once(tmp_path):
    write_run(tmp_path,
              [{"ip": "192.0.2.30", "mac": "00:09:0f:00:00:01", "seen_by": "tcp"},
               {"ip": "192.0.2.31", "mac": "00:09:0f:00:00:01", "seen_by": "arp"}],
              {"192.0.2.30": {"ports": [port(445)], "hostscripts": nb("ADMIN")},
               "192.0.2.31": {"ports": [port(445)], "hostscripts": nb("ADMIN")}})
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ips"] == ["192.0.2.30", "192.0.2.31"]
    assert [e for e in dev["evidence"] if "same MAC" in e]
    assert not [e for e in dev["evidence"] if "not merged" in e]


def test_same_name_without_certificate_is_not_merged(tmp_path):
    write_run(tmp_path,
              [{"ip": "192.0.2.30", "mac": "", "seen_by": "tcp"}, {"ip": "192.0.2.31", "mac": "", "seen_by": "tcp"}],
              {"192.0.2.30": {"ports": [port(445)], "hostscripts": nb("ADMIN")},
               "192.0.2.31": {"ports": [port(445)], "hostscripts": nb("ADMIN")}})
    devices = build(tmp_path, {}, SCOPE)
    assert len(devices) == 2
    assert sum("possible duplicate" in e for d in devices for e in d["evidence"]) == 2  # once per group
    assert "possible duplicate" in devices[0]["evidence"][0]


def test_names_signing_fragile_and_vendor(tmp_path):
    write_run(tmp_path,
              [{"ip": "192.0.2.40", "mac": "02:00:00:00:00:01", "seen_by": "tcp"}],
              {"192.0.2.40": {"ports": [port(3389, "ms-wbt-server",
                                             scripts={"rdp-ntlm-info": "Target_Name: VAULT-X\n NetBIOS..."})],
                              "hostscripts": {"smb2-security-mode": "3.1.1: \n Message signing enabled but not required"}}})
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["names"]["rdp"] == "VAULT-X"
    assert dev["smb_signing"] == "not-required"
    assert dev["fragile"] is True
    assert dev["vendor"] == "Private MAC (randomized)"


def test_smb_signing_values():
    assert smb_signing({"smb2-security-mode": "Message signing enabled and required"}) == "required"
    assert smb_signing({}) is None


def test_host_without_versions_uses_ports_and_web(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.50", "mac": "", "seen_by": "tcp"}]))
    (tmp_path / "ports.json").write_text(json.dumps({"192.0.2.50": [port(80, "http")]}))
    (tmp_path / "nuclei.jsonl").write_text(json.dumps(
        {"template-id": "tech-detect", "info": {"severity": "info", "name": "t"},
         "host": "http://192.0.2.50:80", "ip": "192.0.2.50", "port": "80"}) + "\n")
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["ports"][0]["port"] == 80 and dev["web"] == ["tech-detect"]


def test_every_port_the_ports_stage_saw_survives_the_versions_pass(tmp_path):
    """-sV can re-confirm fewer ports than the port listing did; none of them may disappear."""
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.50", "mac": "", "seen_by": "tcp"}]))
    (tmp_path / "ports.json").write_text(json.dumps(
        {"192.0.2.50": [port(22, "ssh"), port(445, "microsoft-ds"), port(3389, "ms-wbt-server")]}))
    (tmp_path / "versions.json").write_text(json.dumps(
        {"192.0.2.50": {"ports": [port(22, "ssh", "OpenSSH 8.9p1")], "hostscripts": {}}}))
    dev, = build(tmp_path, {}, SCOPE)
    assert [p["port"] for p in dev["ports"]] == [22, 445, 3389]
    assert dev["ports"][0]["product"] == "OpenSSH 8.9p1"          # the versions detail is kept


def test_wazuh_coverage_is_unchecked_when_the_agents_file_is_absent(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": "", "seen_by": "tcp"}], {})
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["wazuh"] is None and dev["wazuh_checked"] is False


def test_wazuh_coverage_is_checked_when_the_agents_file_exists(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.10", "mac": "", "seen_by": "tcp"}], {},
              agents="6|pc1|192.0.2.10|any|active|0|Microsoft Windows 11 Pro\n")
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["wazuh"]["name"] == "pc1" and dev["wazuh_checked"] is True


# --- smb.json from the NetExec stage (M5 Task 4) -------------------------------------------
def smb_entry(**over):
    return {"name": "PC-11", "domain": "corp.example", "os": "Windows 10", "signing": True,
            "smbv1": False, "null_auth": False, "dc": False} | over


def test_smb_json_signing_beats_the_nmap_script(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.11", "mac": "", "seen_by": "tcp"},
                         {"ip": "192.0.2.12", "mac": "", "seen_by": "tcp"}],
              {"192.0.2.11": {"ports": [port(445)], "hostscripts": {
                  "smb2-security-mode": "Message signing enabled and required"}},
               "192.0.2.12": {"ports": [port(445)], "hostscripts": {
                  "smb2-security-mode": "Message signing enabled but not required"}}})
    (tmp_path / "smb.json").write_text(json.dumps({"192.0.2.11": smb_entry(signing=False)}))
    a, b = build(tmp_path, {}, SCOPE)
    assert a["smb_signing"] == "not-required"           # nxc says so, whatever nmap said
    assert b["smb_signing"] == "not-required"           # no nxc record: the nmap script stands
    assert a["smb"] == {"domain": "corp.example", "os": "Windows 10", "smbv1": False,
                        "null_auth": False, "dc": False}
    assert b["smb"] is None


def test_smb_json_name_is_the_netbios_fallback(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.11", "mac": "", "seen_by": "tcp"},
                         {"ip": "192.0.2.12", "mac": "", "seen_by": "tcp"}],
              {"192.0.2.11": {"ports": [port(445)], "hostscripts": {}},
               "192.0.2.12": {"ports": [port(445)], "hostscripts": nb("FROM-NMAP")}})
    (tmp_path / "smb.json").write_text(json.dumps({"192.0.2.11": smb_entry(),
                                                   "192.0.2.12": smb_entry(name="FROM-NXC")}))
    a, b = build(tmp_path, {}, SCOPE)
    assert a["names"]["netbios"] == "PC-11" and a["smb_signing"] == "required"
    assert b["names"]["netbios"] == "FROM-NMAP"


def test_httpx_rows_become_the_device_http_list(tmp_path):
    from helpers import FIXTURES
    write_run(tmp_path, [{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"},
                         {"ip": "192.0.2.5", "mac": "", "seen_by": "tcp"}], {})
    (tmp_path / "httpx.json").write_text((FIXTURES / "m5" / "httpx.json").read_text())
    a, b = build(tmp_path, {}, SCOPE)
    assert [(h["port"], h["url"], h["status"]) for h in a["http"]] == [
        (80, "http://192.0.2.2:80", 200), (443, "https://192.0.2.2:443", 302)]
    assert a["http"][0] == {"port": 80, "url": "http://192.0.2.2:80", "status": 200,
                            "title": "Router Login", "webserver": "nginx/1.18.0",
                            "tech": ["Nginx:1.18.0"]}
    assert b["http"] == []


def test_tls_json_becomes_the_device_tls_issues(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.5", "mac": "", "seen_by": "tcp"},
                         {"ip": "192.0.2.6", "mac": "", "seen_by": "tcp"}], {})
    issue = {"port": 443, "id": "POODLE_SSL", "kind": "vulnerability", "severity": "HIGH",
             "finding": "VULNERABLE", "cve": "CVE-2014-3566"}
    (tmp_path / "tls.json").write_text(json.dumps({"192.0.2.5": [issue]}))
    a, b = build(tmp_path, {}, SCOPE)
    assert a["tls_issues"] == [issue] and b["tls_issues"] == []


def test_ssh_json_becomes_the_device_ssh_list(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.5", "mac": "", "seen_by": "tcp"},
                         {"ip": "192.0.2.6", "mac": "", "seen_by": "tcp"}], {})
    entry = {"port": 22, "software": "OpenSSH_8.9p1", "fail": ["ssh-rsa"], "warn": 1, "cves": []}
    (tmp_path / "ssh.json").write_text(json.dumps({"192.0.2.5": [entry]}))
    a, b = build(tmp_path, {}, SCOPE)
    assert a["ssh"] == [entry] and b["ssh"] == []


# --- a CDN edge is labelled as an edge (Task 9) -------------------------------------------------

CDN_YML = """# Response evidence that this is a CDN's edge, not the application behind it.
cdns:
  - name: cloudflare
    server: [cloudflare]
    headers: [cf-ray]
    cookies: [__cf_bm, cf_clearance]
"""


def cdn_table(run_dir):
    """A cdn.yml of the test's own, loaded the way analyse, cli and pipeline each load their own
    config dir's copy of it; the fourth `build` argument is what carries it to the records."""
    (run_dir / "cdn.yml").write_text(CDN_YML, encoding="utf-8")
    return cdn.load(run_dir / "cdn.yml")


def http_row(url, ip, headers, name=None):
    """One httpx.json line for one answered URL, with the raw `header` object a CDN label is read
    from; `name` is what a row merged in from a name's own call carries."""
    row = {"port": "443", "url": url, "scheme": "https", "host": ip, "status_code": 200,
           "header": {k: [v] for k, v in headers.items()}}
    return row | ({"name": name} if name else {})


def write_httpx(run_dir, *rows):
    (run_dir / "httpx.json").write_text("".join(json.dumps(r) + "\n" for r in rows),
                                        encoding="utf-8")


def test_a_labelled_web_service_makes_the_device_an_edge(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}], {})
    write_httpx(tmp_path, http_row("https://app.example.com:443", "192.0.2.2",
                                   {"server": "cloudflare", "cf-ray": "0e0f0a0b0c0d-LHR"},
                                   name="app.example.com"))
    dev, = build(tmp_path, {}, SCOPE, cdn_table(tmp_path))
    assert dev["cdn"] == "cloudflare"
    assert dev["cdn_names"] == ["app.example.com"]
    # the device page prints the pair off the web row itself, next to the url it was answered on
    row, = dev["http"]
    assert row["name"] == "app.example.com" and row["cdn"] == "cloudflare"


def test_a_device_without_a_labelled_service_has_no_cdn_key_value(tmp_path):
    write_run(tmp_path, [{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}], {})
    write_httpx(tmp_path, http_row("https://app.example.com:443", "192.0.2.2",
                                   {"server": "nginx/1.25.3"}, name="app.example.com"))
    dev, = build(tmp_path, {}, SCOPE, cdn_table(tmp_path))
    assert dev["cdn"] is None and dev["cdn_names"] == []
    assert "cdn" not in dev["http"][0]          # an unlabelled web row claims no edge


def test_cdn_names_lists_only_the_labelled_name(tmp_path):
    """Two names answered on the one address; only one of them is served by an edge."""
    write_run(tmp_path, [{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}], {})
    write_httpx(tmp_path,
                http_row("https://app.example.com:443", "192.0.2.2",
                         {"server": "cloudflare"}, name="app.example.com"),
                http_row("https://api.example.com:443", "192.0.2.2",
                         {"server": "nginx/1.25.3"}, name="api.example.com"))
    dev, = build(tmp_path, {}, SCOPE, cdn_table(tmp_path))
    assert dev["cdn"] == "cloudflare"
    assert dev["cdn_names"] == ["app.example.com"]


def test_a_build_with_no_cdn_table_sees_no_edge(tmp_path):
    """`cdn_table=None` is an empty table, so a caller that was not updated records exactly what it
    recorded before this table existed — same rows, no label."""
    write_run(tmp_path, [{"ip": "192.0.2.2", "mac": "", "seen_by": "tcp"}], {})
    write_httpx(tmp_path, http_row("https://app.example.com:443", "192.0.2.2",
                                   {"server": "cloudflare", "cf-ray": "0e0f0a0b0c0d-LHR"},
                                   name="app.example.com"))
    dev, = build(tmp_path, {}, SCOPE)
    assert dev["cdn"] is None and dev["cdn_names"] == []
    assert "cdn" not in dev["http"][0]
