"""M5b deferred integration: the vulns step, update-kb in the cli, the CVE report section and the
vuln_* rule conditions. Synthetic data only: documentation addresses, invented products and CVE
ids, a store built in tmp_path. No network, no real knowledge base.
"""
import json
from pathlib import Path

from helpers import make_scope
from scanengine import inventory

SCOPE = make_scope(["192.0.2.0/24"])


def vport(n, service, product, version, cpes, proto="tcp"):
    """A port record as parsers._port writes it into versions.json."""
    return {"port": n, "proto": proto, "service": service,
            "product": " ".join(filter(None, (product, version))), "version": version,
            "cpes": list(cpes), "scripts": {}, "cert_sha1": None}


def plant_versions(run_dir: Path, hosts: dict, ports_only: dict | None = None) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    ips = sorted(set(hosts) | set(ports_only or {}))
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                                    for ip in ips]))
    (run_dir / "versions.json").write_text(json.dumps(
        {ip: {"ports": ports, "hostscripts": {}} for ip, ports in hosts.items()}))
    (run_dir / "ports.json").write_text(json.dumps(
        {ip: [{"port": p, "proto": "tcp", "service": "", "product": "", "scripts": {},
               "cert_sha1": None} for p in ps]
         for ip, ps in (ports_only or {}).items()}))
    return run_dir


# --- 1. inventory: port records carry cpes and version (Task 13's remainder) ----------------------

def test_inventory_port_records_carry_the_cpes_and_the_version(tmp_path):
    run = plant_versions(tmp_path / "run", {"192.0.2.10": [
        vport(22, "ssh", "WidgetSSH", "9.9p9 Ubuntu 1ubuntu0.5",
              ["cpe:/a:acme:widgetssh:9.9p9", "cpe:/o:canonical:ubuntu_linux"])]},
        ports_only={"192.0.2.10": [8080]})
    dev, = inventory.build(run, {}, SCOPE)
    by_port = {p["port"]: p for p in dev["ports"]}
    assert by_port[22] == {"port": 22, "proto": "tcp", "service": "ssh",
                           "product": "WidgetSSH 9.9p9 Ubuntu 1ubuntu0.5",
                           "version": "9.9p9 Ubuntu 1ubuntu0.5",
                           "cpes": ["cpe:/a:acme:widgetssh:9.9p9", "cpe:/o:canonical:ubuntu_linux"]}
    # a port only the port listing saw: no version, no cpes (a list, never "")
    assert by_port[8080]["version"] == "" and by_port[8080]["cpes"] == []


def test_a_versions_json_without_the_new_keys_still_builds(tmp_path):
    """versions.json from before Task 13 has neither key: the port reads as no version, no cpes."""
    old = {"port": 80, "proto": "tcp", "service": "http", "product": "Acme httpd 1.0",
           "scripts": {}, "cert_sha1": None}
    dev, = inventory.build(plant_versions(tmp_path / "run", {"192.0.2.11": [old]}), {}, SCOPE)
    assert dev["ports"][0]["version"] == "" and dev["ports"][0]["cpes"] == []
