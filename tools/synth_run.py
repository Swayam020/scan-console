#!/usr/bin/env python3
"""Generate synthetic scan run folder with fake tool outputs."""

import argparse
import json
import random
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

import yaml


def generate_addresses(n: int, network: str = "10.0.0") -> list[str]:
    """Generate n IP addresses from 10.0.0.0/8 range."""
    # Use deterministic seed for reproducibility
    random.seed(42)
    base = network.split(".")[0:3]
    addrs = []
    for i in range(n):
        octet = (i % 254) + 1
        addrs.append(f"{base[0]}.{base[1]}.{base[2]}.{octet}")
    return addrs


def generate_service_for_ip(ip: str, mix: dict) -> list[dict]:
    """Generate services for an IP based on mix weights."""
    services = []
    port_map = {
        "http": 80,
        "https": 443,
        "ssh": 22,
        "smb": 445,
        "rdp": 3389,
        "dns": 53,
        "snmp": 161,
        "mysql": 3306,
        "postgres": 5432,
    }
    for svc, weight in mix["services"].items():
        if random.random() < weight:
            port = port_map.get(svc)
            if port:
                services.append({
                    "ip": ip,
                    "port": port,
                    "protocol": "tcp",
                    "tls": svc == "https",
                    "timestamp": datetime.now().isoformat()
                })
    return services


def write_naabu(output_dir: Path, addresses: list[str], mix: dict):
    """Write fake naabu JSON output."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for ip in addresses:
        services = generate_service_for_ip(ip, mix)
        records.extend(services)

    with open(output_dir / "naabu.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_httpx(output_dir: Path, addresses: list[str], mix: dict):
    """Write fake httpx JSON output."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for ip in addresses:
        for svc, weight in mix["services"].items():
            if svc in ("http", "https") and random.random() < weight:
                port = 80 if svc == "http" else 443
                url = f"http{'s' if svc == 'https' else ''}://{ip}:{port}"
                records.append({
                    "timestamp": datetime.now().isoformat(),
                    "url": url,
                    "input": url,
                    "scheme": "http" if svc == "http" else "https",
                    "host": ip,
                    "port": str(port),
                    "status_code": random.choice([200, 301, 302, 403, 404]),
                    "failed": False,
                    "webserver": random.choice(["nginx/1.18.0", "Apache/2.4", None]),
                    "title": random.choice(["Login", "Admin", "Welcome", None])
                })

    with open(output_dir / "httpx.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_testssl(output_dir: Path, addresses: list[str], mix: dict):
    """Write fake testssl JSON output."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    severity_findings = {
        "OK": ["not offered", "offered", "supported"],
        "LOW": ["offered (deprecated)", "not vulnerable"],
        "MEDIUM": ["VULNERABLE, DoS threat"],
        "HIGH": ["offered (NOT ok)", "certificate does not match"],
        "CRITICAL": ["VULNERABLE, offered", "self signed"]
    }

    for ip in addresses:
        if random.random() < mix["services"].get("https", 0):
            for finding_id, severity in [
                ("TLS1_2", "OK"), ("TLS1_3", "OK"), ("heartbleed", "OK"),
                ("POODLE_SSL", "HIGH"), ("RC4", "CRITICAL"), ("cert_expirationStatus", "CRITICAL")
            ]:
                records.append({
                    "id": finding_id,
                    "ip": f"{ip}/{ip}",
                    "port": "443",
                    "severity": severity,
                    "finding": random.choice(severity_findings[severity])
                })

    with open(output_dir / "testssl.json", "w") as f:
        json.dump(records, f)


def write_nmap_xml(output_dir: Path, addresses: list[str]):
    """Write fake nmap ping scan XML."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {"scanner": "nmap", "args": "nmap -sn -PR 10.0.0.0/24"})
    for ip in addresses:
        host = ET.SubElement(root, "host", {"status": "up"})
        ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
    ET.ElementTree(root).write(output_dir / "nmap.xml", encoding="unicode")


def write_versions_xml(output_dir: Path, addresses: list[str], mix: dict):
    """Write fake nmap version scan XML."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {"scanner": "nmap", "args": "nmap -sV 10.0.0.0/24"})
    for ip in addresses:
        if random.random() < 0.4:  # 40% have version info
            host = ET.SubElement(root, "host", {"status": "up"})
            ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
            ports = ET.SubElement(host, "ports")
            for svc, weight in mix["services"].items():
                if svc in ("ssh", "http", "https") and random.random() < weight:
                    port = {"ssh": 22, "http": 80, "https": 443}[svc]
                    port_el = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": str(port)})
                    service = ET.SubElement(port_el, "service", {"name": svc})
                    ET.SubElement(service, "product", name="OpenSSH")
                    ET.SubElement(service, "version", name="8.0")
    ET.ElementTree(root).write(output_dir / "versions.xml", encoding="unicode")


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic scan run data")
    parser.add_argument("--addresses", type=int, required=True, help="Number of addresses")
    parser.add_argument("--mix", type=Path, required=True, help="YAML mix file")
    parser.add_argument("--output", type=Path, required=True, help="Output run directory")
    args = parser.parse_args()

    with open(args.mix) as f:
        mix = yaml.safe_load(f)

    addresses = generate_addresses(args.addresses)

    # Write raw tool outputs in same format as tests/fixtures/m5/
    write_nmap_xml(Path(str(args.output)) / "nmap-discover", addresses)
    write_naabu(Path(str(args.output)) / "naabu", addresses, mix)
    write_versions_xml(Path(str(args.output)) / "nmap-versions", addresses, mix)
    write_httpx(Path(str(args.output)) / "httpx", addresses, mix)
    write_testssl(Path(str(args.output)) / "testssl", addresses, mix)

    print(f"Synthetic run generated: {args.addresses} addresses -> {args.output}")


if __name__ == "__main__":
    main()