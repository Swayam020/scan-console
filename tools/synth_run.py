#!/usr/bin/env python3
"""Generate synthetic scan run folder with fake tool outputs."""

import argparse
import json
import random
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

# Fixed timestamp for reproducibility
FIXED_TIMESTAMP = "2026-11-13T10:01:02.123456+05:30"
FIXED_TIMESTAMP_HTTP = "2026-11-13T10:05:01.1+05:30"

# Default seed (can be overridden via CLI)
DEFAULT_SEED = 42


def generate_addresses(n: int, base_network: str = "10.0.0", seed: int | None = None) -> list[str]:
    """Generate n unique IP addresses across 10.0.0.0/8.

    Uses algorithm that fills /24s before wrapping to next /16,
    giving unique addresses up to the /8 limit (16M addresses).
    """
    if seed is not None:
        random.seed(seed)
    addrs = []
    parts = base_network.split(".")
    # Fill 254 hosts per /24 (skip .0 and .255), then move to next /24
    for i in range(n):
        # Each /24 has 254 usable addresses
        offset = i * 7  # Skip around to get variety (simple PRNG)
        second_octet = (offset // 65025) % 256  # /8 = 256 * 256
        third_octet = (offset // 254) % 256     # 256 /24s per /16
        fourth_octet = (offset % 254) + 1       # Skip .0 and .255
        addrs.append(f"{parts[0]}.{second_octet}.{third_octet}.{fourth_octet}")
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
                    "timestamp": FIXED_TIMESTAMP
                })
    return services


def generate_rich_service_for_ip(ip: str, mix: dict) -> list[dict]:
    """Generate richer service records matching m5 fixture format."""
    services = []
    web_servers = ["nginx/1.18.0", "Apache/2.4.41", "Microsoft-IIS/10.0", None]
    titles = ["Router Login", "Admin Panel", "Welcome", "Dashboard", "Login", None]
    port_map = {
        "http": 80, "https": 443, "ssh": 22, "smb": 445,
        "rdp": 3389, "dns": 53, "snmp": 161, "mysql": 3306, "postgres": 5432,
    }

    # Generate 0-3 services per host
    num_services = random.randint(0, 3)
    chosen_services = random.sample(list(mix["services"].keys()), min(num_services, len(mix["services"])))

    for svc in chosen_services:
        weight = mix["services"].get(svc, 0)
        if random.random() < min(weight * 3, 1.0):  # Boost probability for demo
            port = port_map.get(svc)
            if port:
                services.append({
                    "ip": ip,
                    "port": port,
                    "protocol": "tcp",
                    "tls": svc == "https",
                    "timestamp": FIXED_TIMESTAMP
                })
    return services


def write_naabu_jsonl(output_dir: Path, addresses: list[str], mix: dict):
    """Write naabu JSONL output matching fixtures/m5/naabu.json format."""
    # Flat files directly in run_dir (matching real run layout per ports.py:310)
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for ip in addresses:
        services = generate_rich_service_for_ip(ip, mix)
        records.extend(services)

    # Also add some edge cases like the fixture
    if records:
        records.append({"ip": addresses[0], "port": 445, "protocol": "tcp", "tls": False, "timestamp": FIXED_TIMESTAMP, "not": "json"})

    with open(output_dir / "naabu.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_httpx_jsonl(output_dir: Path, addresses: list[str], mix: dict):
    """Write httpx JSON output matching fixtures/m5/httpx.json format."""
    output_dir.mkdir(parents=True, exist_ok=True)

    http_services = [s for s in mix["services"].keys() if s in ("http", "https")]
    records = []

    for ip in addresses:
        for svc in http_services:
            if random.random() < mix["services"].get(svc, 0) * 2:  # Boost
                port = 80 if svc == "http" else 443
                url = f"http{'s' if svc == 'https' else ''}://{ip}:{port}"

                ts = FIXED_TIMESTAMP_HTTP
                if svc == "https":
                    ts = "2026-11-13T10:05:01.2+05:30"

                record: dict[str, Any] = {
                    "timestamp": ts,
                    "port": str(port),
                    "url": url,
                    "input": url,
                    "scheme": "http" if svc == "http" else "https",
                    "host": ip,
                    "path": "/",
                }

                if random.random() > 0.3:  # 70% success
                    record.update({
                        "title": random.choice(["Router Login", "Admin Panel", "Welcome", None]),
                        "webserver": random.choice(["nginx/1.18.0", "Apache", None]),
                        "content_type": "text/html",
                        "method": "GET",
                        "time": f"{random.randint(1,10)}.{random.randint(0,9)}ms",
                        "a": [ip],
                        "tech": random.choice([["Nginx:1.18.0"], ["Apache"], None]),
                        "words": random.randint(10, 500),
                        "lines": random.randint(3, 50),
                        "status_code": random.choice([200, 301, 302, 403, 404]),
                        "content_length": random.randint(100, 10000),
                        "failed": False,
                    })
                    if svc == "https":
                        record["tls"] = {"host": ip, "port": str(port), "probe_status": True}
                else:
                    record["failed"] = True
                    record["error"] = random.choice(['cause="context deadline exceeded"', 'cause="connection refused"'])

                records.append(record)

    with open(output_dir / "httpx.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_testssl_json(output_dir: Path, addresses: list[str], mix: dict):
    """Write testssl JSON output matching m5 fixture richness."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []

    severity_findings = {
        "OK": ["not offered", "offered", "supported"],
        "LOW": ["offered (deprecated)", "not vulnerable"],
        "MEDIUM": ["VULNERABLE, DoS threat"],
        "HIGH": ["offered (NOT ok)", "certificate does not match"],
        "CRITICAL": ["VULNERABLE, offered", "self signed"]
    }

    findings_def = [
        ("TLS1_2", "OK"), ("TLS1_3", "OK"), ("heartbleed", "OK"),
        ("POODLE_SSL", "HIGH"), ("RC4", "CRITICAL"), ("cert_expirationStatus", "CRITICAL"),
        ("cipherstore", "OK"), ("fs_2023_sha2", "OK"), ("zero_rte", "MEDIUM"),
    ]

    for ip in addresses:
        if random.random() < mix["services"].get("https", 0) * 2:
            for finding_id, severity in findings_def:
                records.append({
                    "id": finding_id,
                    "ip": f"{ip}/{ip}",
                    "port": "443",
                    "severity": severity,
                    "finding": random.choice(severity_findings[severity])
                })

    with open(output_dir / "testssl.json", "w") as f:
        json.dump(records, f, indent=2)


def write_nmap_xml(output_dir: Path, addresses: list[str]):
    """Write nmap ping scan XML matching ports.py output."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {
        "scanner": "nmap",
        "args": "nmap -sn -PR 10.0.0.0/24",
        "start": "1234567890",
        "version": "1.0"
    })
    for ip in addresses:
        host = ET.SubElement(root, "host", {"status": "up"})
        ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
        ET.SubElement(host, "times")

    tree = ET.ElementTree(root)
    tree.write(output_dir / "nmap.xml", encoding="unicode", xml_declaration=True)


def write_versions_xml(output_dir: Path, addresses: list[str], mix: dict):
    """Write nmap version scan XML with rich service info (attributes on <service>)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {
        "scanner": "nmap",
        "args": "nmap -sV 10.0.0.0/24",
        "start": "1234567890",
        "version": "1.0"
    })

    product_versions = {
        "ssh": [("OpenSSH", "8.0"), ("OpenSSH", "7.9"), ("Dropbear", "2020.81")],
        "http": [("nginx", "1.18.0"), ("Apache", "2.4.41"), ("Microsoft-IIS", "10.0")],
        "https": [("nginx", "1.18.0"), ("Apache", "2.4.41"), ("nginx", "1.20.1")],
    }

    for ip in addresses:
        if random.random() < 0.6:  # 60% have version info
            host = ET.SubElement(root, "host", {"status": "up"})
            ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
            ET.SubElement(host, "status", {"state": "up"})

            ports = ET.SubElement(host, "ports")
            for svc, weight in mix["services"].items():
                if svc in ("ssh", "http", "https") and random.random() < weight * 2:
                    port = {"ssh": 22, "http": 80, "https": 443}[svc]
                    port_el = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": str(port)})
                    state_el = ET.SubElement(port_el, "state", {"state": "open"})
                    # Use attributes on <service> like real nmap
                    prod, ver = random.choice(product_versions.get(svc, [("unknown", "1.0")]))
                    service = ET.SubElement(port_el, "service", {
                        "name": svc,
                        "product": prod,
                        "version": ver,
                        "extrainfo": "Ubuntu"
                    })

    tree = ET.ElementTree(root)
    tree.write(output_dir / "versions.xml", encoding="unicode", xml_declaration=True)


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic scan run data")
    parser.add_argument("--addresses", type=int, required=True, help="Number of addresses")
    parser.add_argument("--mix", type=Path, required=True, help="YAML mix file")
    parser.add_argument("--output", type=Path, required=True, help="Output run directory")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Random seed")
    args = parser.parse_args()

    # Seed random for reproducibility
    random.seed(args.seed)

    with open(args.mix) as f:
        mix = yaml.safe_load(f)

    addresses = generate_addresses(args.addresses)

    # Write flat files directly in run_dir (matching real run layout)
    write_nmap_xml(args.output, addresses)
    write_naabu_jsonl(args.output, addresses, mix)
    write_versions_xml(args.output, addresses, mix)
    write_httpx_jsonl(args.output, addresses, mix)
    write_testssl_json(args.output, addresses, mix)

    print(f"Synthetic run generated: {args.addresses} addresses -> {args.output}")


if __name__ == "__main__":
    main()