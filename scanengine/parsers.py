"""Tool output -> plain dicts. Pure functions; nothing here runs a tool."""
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

NEIGH_LIVE = {"REACHABLE", "STALE", "DELAY", "PROBE"}


def _port(port: ET.Element) -> dict:
    svc = port.find("service")
    attrs = svc.attrib if svc is not None else {}
    scripts = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
    sha1 = next((e.text for s in port.findall("script") if s.get("id") == "ssl-cert"
                 for e in s.iter("elem") if e.get("key") == "sha1"), None)
    return {"port": int(port.get("portid")), "proto": port.get("protocol", "tcp"),
            "service": attrs.get("name", ""),
            "product": " ".join(filter(None, (attrs.get(k) for k in ("product", "version", "extrainfo")))),
            "scripts": scripts, "cert_sha1": sha1}


def parse_nmap(path: Path) -> dict[str, dict]:
    hosts = {}
    for host in ET.parse(path).getroot().iter("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        status = host.find("status")
        ports = [_port(p) for p in host.iter("port")
                 if p.find("state") is not None and p.find("state").get("state") == "open"]
        hostscripts = {s.get("id"): (s.get("output") or "").strip()
                       for s in host.findall("hostscript/script")}
        hosts[addr.get("addr")] = {"state": status.get("state") if status is not None else "unknown",
                                   "ports": ports, "hostscripts": hostscripts}
    return hosts


def parse_ip_neigh(text: str, wanted: set[str]) -> dict[str, str]:
    live = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] in wanted and "lladdr" in fields and fields[-1] in NEIGH_LIVE:
            live[fields[0]] = fields[fields.index("lladdr") + 1]
    return live


def parse_nuclei(path: Path) -> list[dict]:
    """Skip anything unusable: a run stopped while nuclei was writing can leave a half-written
    last line, and the web stage must still produce records from what is there."""
    if not path.exists():
        return []
    results = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            f = json.loads(line)
        except ValueError:
            continue                                      # torn line, the writer was killed
        if not isinstance(f, dict) or "template-id" not in f or not isinstance(f.get("info"), dict):
            continue
        ip = f.get("ip") or urlsplit(f.get("host", "")).hostname or ""
        port = f.get("port")
        results.append({"template": f["template-id"], "severity": f["info"].get("severity", "unknown"),
                        "name": f["info"].get("name", ""), "ip": ip,
                        "port": int(port) if str(port or "").isdigit() else None,
                        "matched": f.get("matched-at", f.get("host", "")),
                        "extracted": f.get("extracted-results", [])})
    return results
