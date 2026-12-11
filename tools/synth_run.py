#!/usr/bin/env python3
"""Generate a synthetic scan run folder, in the layout a real run leaves, from made-up hosts.

Layout (compare tests/fixtures/m5 and the stages' own writers): hosts.json (discover), ports.xml and
ports.json (ports; ports.json is made by the real stages.ports.derive), versions.xml (versions; the
rebuild re-derives versions.json from it), naabu.json, httpx.json, testssl.json. Every address is in
10.0.0.0/8; every product name is a public one, every count and host is made up.
"""

import argparse
import json
import random
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

FIXED_TIMESTAMP = "2026-11-13T10:01:02.123456+05:30"
FIXED_TIMESTAMP_HTTP = "2026-11-13T10:05:01.1+05:30"
DEFAULT_SEED = 42


def generate_addresses(n: int, base_network: str = "10.0.0", seed: int | None = None) -> list[str]:
    """n unique addresses in 10.0.0.0/8, filling each /24 (.1-.254) before the next, so the first is 10.0.0.1.

    Unique up to 254 * 256 * 256 (16.6 M), which is every host a /8 can hold. `base_network` and
    `seed` are accepted for the old call shape and change nothing: the list is a function of n."""
    capacity = 254 * 256 * 256
    if not 0 <= n <= capacity:
        raise ValueError(f"n must be 0..{capacity}, not {n}")
    return [f"10.{i // (254 * 256)}.{(i // 254) % 256}.{i % 254 + 1}" for i in range(n)]


# service -> (port, products as (product, version, cpe)). Public product names and CPEs, so the
# vulns step has something to look up; addresses and counts are made up.
SERVICES: dict[str, tuple[int, list[tuple[str, str, str]]]] = {
    "http": (80, [("nginx", "1.18.0", "cpe:/a:igor_sysoev:nginx:1.18.0"),
                  ("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41"),
                  ("Microsoft IIS httpd", "10.0", "cpe:/a:microsoft:internet_information_services:10.0")]),
    "https": (443, [("nginx", "1.20.1", "cpe:/a:igor_sysoev:nginx:1.20.1"),
                    ("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41")]),
    "ssh": (22, [("OpenSSH", "8.0", "cpe:/a:openbsd:openssh:8.0"),
                 ("OpenSSH", "7.9", "cpe:/a:openbsd:openssh:7.9"),
                 ("Dropbear sshd", "2020.81", "cpe:/a:matt_johnston:dropbear_ssh_server:2020.81")]),
    "smb": (445, [("Samba smbd", "4.6.2", "cpe:/a:samba:samba:4.6.2")]),
    "rdp": (3389, [("Microsoft Terminal Services", "", "")]),
    "dns": (53, [("ISC BIND", "9.11.4", "cpe:/a:isc:bind:9.11.4")]),
    "snmp": (161, [("net-snmp", "5.8", "cpe:/a:net-snmp:net-snmp:5.8")]),
    "mysql": (3306, [("MySQL", "5.7.33", "cpe:/a:mysql:mysql:5.7.33")]),
    "postgres": (5432, [("PostgreSQL DB", "12.5", "cpe:/a:postgresql:postgresql:12.5")]),
}
SEED = DEFAULT_SEED          # set by main(); every per-host choice below is a function of (SEED, ip)


def _rng(ip: str, salt: str = "") -> random.Random:
    return random.Random(f"{SEED}:{salt}:{ip}")


def plan_for(ip: str, mix: dict) -> list[tuple[str, int, tuple[str, str, str]]]:
    """The open services of one host: (service name, port, (product, version, cpe)).

    A pure function of (SEED, ip, mix), so naabu.json, ports.xml, versions.xml, httpx.json and
    testssl.json all describe the same host the same way, in any order and in any process."""
    rng = _rng(ip, "plan")
    plan = []
    for svc, weight in mix["services"].items():
        port, products = SERVICES.get(svc, (None, None))
        if port is not None and rng.random() < min(weight * 2.5, 1.0):
            plan.append((svc, port, rng.choice(products)))
    return plan


def mac_for(ip: str) -> str:
    """A unique locally administered MAC per address (02:00:<its four octets>), so no two hosts merge."""
    return "02:00:" + ":".join(f"{int(o):02x}" for o in ip.split("."))


def write_hosts_json(output_dir: Path, addresses: list[str]) -> None:
    """hosts.json as the discover stage writes it (stages/discover.py derive): [{ip, mac, seen_by}].
    inventory.build makes one device per entry here; without this file analysis sees no host."""
    output_dir.mkdir(parents=True, exist_ok=True)
    hosts = [{"ip": ip, "mac": mac_for(ip), "seen_by": "tcp+arp"} for ip in addresses]
    (output_dir / "hosts.json").write_text(json.dumps(hosts, indent=1))


def _port_hosts(root: ET.Element, addresses: list[str], mix: dict, with_cpe: bool) -> None:
    for ip in addresses:
        host = ET.SubElement(root, "host")
        ET.SubElement(host, "status", {"state": "up"})
        ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
        ports = ET.SubElement(host, "ports")
        for svc, port, (product, version, cpe) in plan_for(ip, mix):
            el = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": str(port)})
            ET.SubElement(el, "state", {"state": "open"})
            attrs = {"name": svc, "product": product, "version": version}
            if with_cpe:
                attrs["extrainfo"] = "Ubuntu"
            if svc == "https":
                attrs["tunnel"] = "ssl"
            svc_el = ET.SubElement(el, "service", {k: v for k, v in attrs.items() if v})
            if with_cpe and cpe:
                ET.SubElement(svc_el, "cpe").text = cpe


def _write_nmap(path: Path, args: str, addresses: list[str], mix: dict, with_cpe: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {"scanner": "nmap", "args": args, "start": "1234567890", "version": "1.0"})
    _port_hosts(root, addresses, mix, with_cpe)
    ET.ElementTree(root).write(path, encoding="unicode", xml_declaration=True)


def write_ports_xml(output_dir: Path, addresses: list[str], mix: dict) -> None:
    """ports.xml, the confirmation call's nmap XML; stages.ports.derive turns it into ports.json."""
    _write_nmap(output_dir / "ports.xml", "nmap -sS", addresses, mix, with_cpe=False)


def write_versions_xml(output_dir: Path, addresses: list[str], mix: dict) -> None:
    """versions.xml: the same open ports, with product, version, extrainfo and CPE on <service>, as nmap -sV writes."""
    _write_nmap(output_dir / "versions.xml", "nmap -sV", addresses, mix, with_cpe=True)


def write_naabu_jsonl(output_dir: Path, addresses: list[str], mix: dict) -> None:
    """naabu JSONL (fixtures/m5/naabu.json shape), one line per open port, plus one line with an extra key."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = [{"ip": ip, "port": port, "protocol": "tcp", "tls": svc == "https", "timestamp": FIXED_TIMESTAMP}
               for ip in addresses for svc, port, _prod in plan_for(ip, mix)]
    if records:   # an edge case the fixture has too: an extra key on a line
        records.append({**records[0], "not": "json"})
    with open(output_dir / "naabu.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_httpx_jsonl(output_dir: Path, addresses: list[str], mix: dict) -> None:
    """httpx JSONL (fixtures/m5/httpx.json shape) for every host with an http or https port in its plan."""
    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for ip in addresses:
        rng = _rng(ip, "httpx")
        for svc, port, _prod in plan_for(ip, mix):
            if svc not in ("http", "https"):
                continue
            url = f"{svc}://{ip}:{port}"
            record: dict[str, Any] = {
                "timestamp": FIXED_TIMESTAMP_HTTP, "port": str(port), "url": url, "input": url,
                "scheme": svc, "host": ip, "path": "/"}
            if rng.random() > 0.3:   # 70% answer
                record.update({
                    "title": rng.choice(["Router Login", "Admin Panel", "Welcome", None]),
                    "webserver": rng.choice(["nginx/1.18.0", "Apache", None]),
                    "content_type": "text/html", "method": "GET",
                    "time": f"{rng.randint(1, 10)}.{rng.randint(0, 9)}ms", "a": [ip],
                    "tech": rng.choice([["Nginx:1.18.0"], ["Apache"], None]),
                    "words": rng.randint(10, 500), "lines": rng.randint(3, 50),
                    "status_code": rng.choice([200, 301, 302, 403, 404]),
                    "content_length": rng.randint(100, 10000), "failed": False})
                if svc == "https":
                    record["tls"] = {"host": ip, "port": str(port), "probe_status": True}
            else:
                record["failed"] = True
                record["error"] = rng.choice(['cause="context deadline exceeded"', 'cause="connection refused"'])
            records.append(record)
    with open(output_dir / "httpx.json", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def write_testssl_json(output_dir: Path, addresses: list[str], mix: dict) -> None:
    """testssl JSON findings for every host with port 443 in its plan."""
    output_dir.mkdir(parents=True, exist_ok=True)
    severity_findings = {
        "OK": ["not offered", "offered", "supported"],
        "LOW": ["offered (deprecated)", "not vulnerable"],
        "MEDIUM": ["VULNERABLE, DoS threat"],
        "HIGH": ["offered (NOT ok)", "certificate does not match"],
        "CRITICAL": ["VULNERABLE, offered", "self signed"]}
    findings_def = [
        ("TLS1_2", "OK"), ("TLS1_3", "OK"), ("heartbleed", "OK"),
        ("POODLE_SSL", "HIGH"), ("RC4", "CRITICAL"), ("cert_expirationStatus", "CRITICAL"),
        ("cipherstore", "OK"), ("fs_2023_sha2", "OK"), ("zero_rte", "MEDIUM")]
    records = []
    for ip in addresses:
        if any(svc == "https" for svc, _p, _prod in plan_for(ip, mix)):
            rng = _rng(ip, "testssl")
            records += [{"id": fid, "ip": f"{ip}/{ip}", "port": "443", "severity": sev,
                         "finding": rng.choice(severity_findings[sev])} for fid, sev in findings_def]
    with open(output_dir / "testssl.json", "w") as f:
        json.dump(records, f, indent=2)


def write_nmap_xml(output_dir: Path, addresses: list[str]) -> None:
    """nmap ping-sweep XML: every address up."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root = ET.Element("nmaprun", {"scanner": "nmap", "args": "nmap -sn", "start": "1234567890", "version": "1.0"})
    for ip in addresses:
        host = ET.SubElement(root, "host")
        ET.SubElement(host, "status", {"state": "up"})
        ET.SubElement(host, "address", {"addr": ip, "addrtype": "ipv4"})
    ET.ElementTree(root).write(output_dir / "nmap.xml", encoding="unicode", xml_declaration=True)


def main() -> None:
    global SEED
    parser = argparse.ArgumentParser(description="Generate synthetic scan run data")
    parser.add_argument("--addresses", type=int, required=True, help="Number of addresses")
    parser.add_argument("--mix", type=Path, required=True, help="YAML mix file")
    parser.add_argument("--output", type=Path, required=True, help="Output run directory")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Random seed")
    args = parser.parse_args()
    SEED = args.seed
    mix = yaml.safe_load(args.mix.read_text())
    addresses = generate_addresses(args.addresses)
    out = args.output
    write_hosts_json(out, addresses)
    write_nmap_xml(out, addresses)
    write_ports_xml(out, addresses, mix)
    from scanengine.stages import ports        # the real derive makes ports.json, as a real run's ports stage does
    ports.derive(out)
    write_naabu_jsonl(out, addresses, mix)
    write_versions_xml(out, addresses, mix)
    write_httpx_jsonl(out, addresses, mix)
    write_testssl_json(out, addresses, mix)
    print(f"Synthetic run generated: {args.addresses} addresses -> {out}")


if __name__ == "__main__":
    main()
