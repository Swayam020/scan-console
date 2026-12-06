"""NEXT 397: the one reader of a device's own name, for every label the client text and the console print.

A name is what the device told us (NetBIOS, RDP, a certificate common name). A certificate or banner can also carry a bare
service word ("jgroups" on port 7800); nmap's word for one of the device's own ports is a service, not a device, so it is
skipped: the next name is tried, then the caller falls back to the address (or its role words). Twin: feed.js bestName.
Display only: samehost and the rules read `names` as they always did.

NEXT 505: a certificate common name is a device name only when it looks like a host name and is not a known product or
service string. A certificate is often issued to the software that answers ("AnyDesk Client", "JGroups", "Wazuh Manager"),
not to the machine; printing that as the device's name mislabels it. The raw `names` list is unchanged: this is a display
filter only, and the rules, samehost and the evidence pages read exactly what they read before."""
from __future__ import annotations

import re

# One hostname label: ASCII letters/digits, hyphens only inside, at most 63 characters (RFC 1035). A raw non-ASCII
# certificate name is not a display name here (its DNS A-label form is); conservative and the same in the JS twin.
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
# The version a product string may carry: "nginx/1.18.0", "OpenSSH 8.9p1", "Wazuh Manager 4.7". A separator is required, so
# a real host "nginx01" or "esxi2" is never read as a product and its version.
_PRODUCT_VERSION = re.compile(r"^(.*?)[\s/_]+v?[0-9]+(?:\.[0-9]+)*[A-Za-z0-9.+_-]*(?:[\s/].*)?$", re.I)

# Product and service names seen as certificate subjects on real networks, plus the product vocabulary this repo already
# uses (scanengine/common_ports.py, config/rules.yml, lightjudge.py, tiers.py, vulnkb/header_products.py and eol.yml).
# Whole-string only, compared through _product_key (case, spaces, dashes and punctuation do not matter): a host that merely
# contains a product word ("wazuh-01.example.com") keeps its name. Protocol names such as mqtt, sip, rtsp and http are NOT
# here: NEXT 397 already handles those only when they are the device's own port service, and a host named "mqtt" keeps it.
PRODUCT_NAMES = (
    # remote access / privileged access
    "AnyDesk", "AnyDesk Client", "TeamViewer", "RustDesk", "RealVNC", "TightVNC", "UltraVNC", "VNC Server",
    "Chrome Remote Desktop", "Splashtop", "LogMeIn", "GoToMyPC", "ScreenConnect", "ConnectWise", "Dameware",
    "Radmin", "Remote Desktop", "BeyondTrust", "CyberArk", "Thycotic", "Delinea",
    # SIEM / logging / monitoring
    "Wazuh", "Wazuh Manager", "Wazuh Agent", "Wazuh Dashboard", "Wazuh Indexer", "Wazuh Server", "Wazuh API",
    "Wazuh Cluster", "Wazuh REG", "Elastic Agent", "Elastic Fleet", "Elastic Fleet Server", "Elasticsearch",
    "Kibana", "Logstash", "Beats", "Splunk", "Splunk Forwarder", "Splunk Universal Forwarder", "Grafana",
    "Grafana Loki", "Prometheus", "Alertmanager", "OpenTelemetry Collector", "Fluentd", "Fluent Bit",
    # web / application servers
    "Apache", "Apache httpd", "Apache HTTP Server", "Apache Tomcat", "Tomcat", "Apache Coyote", "nginx",
    "Microsoft-IIS", "IIS", "lighttpd", "Jetty", "JBoss", "WildFly", "WebLogic", "WebSphere", "GlassFish",
    "Node.js", "Express", "OpenSSL", "HAProxy", "Envoy", "Traefik", "Caddy", "Gunicorn", "uWSGI",
    "Phusion Passenger", "Cherokee", "JGroups",
    # SSH / FTP / mail / DNS / proxy services
    "OpenSSH", "Dropbear", "vsftpd", "ProFTPD", "Pure-FTPd", "FileZilla Server", "Postfix", "Dovecot", "Exim",
    "Sendmail", "BIND", "dnsmasq", "Unbound", "PowerDNS", "Squid", "Varnish", "WinGate", "Kerio",
    # Java clustering / messaging (JGroups; "jgroups" alone is already the port service word handled by NEXT 397)
    "JGroups Cluster",
    # databases / search / messaging
    "MySQL", "MariaDB", "PostgreSQL", "Microsoft SQL Server", "SQL Server", "Oracle Database", "Redis",
    "MongoDB", "Memcached", "CouchDB", "Cassandra", "ScyllaDB", "Neo4j", "RabbitMQ", "Apache Kafka", "Kafka",
    "Apache ZooKeeper", "ZooKeeper",
    # virtualisation / containers / management
    "VMware", "VMware ESXi", "VMware vCenter", "vCenter Server", "ESXi", "Proxmox", "Proxmox Virtual Environment",
    "Hyper-V", "Microsoft Hyper-V", "XenServer", "Citrix Hypervisor", "Nutanix", "Nutanix Prism", "QEMU", "KVM",
    "VirtualBox", "Docker", "Docker Engine", "containerd", "Kubernetes", "Kubernetes API", "etcd", "HashiCorp Nomad",
    "Portainer", "Tenable Nessus", "Nessus", "Cloudera Manager", "Streamlit", "Milvus", "Ray",
    # network / security appliances
    "FortiGate", "Fortinet", "Sophos", "Sophos Firewall", "SonicWall", "pfSense", "OPNsense", "MikroTik",
    "RouterOS", "UniFi", "UniFi Network", "Ubiquiti", "EdgeOS", "EdgeRouter", "Cisco", "Cisco IOS", "Juniper",
    "Junos", "Palo Alto", "GlobalProtect", "Check Point", "WatchGuard", "DrayTek", "Zyxel", "TP-Link", "Netgear",
    "Aruba", "Ruckus",
    # cameras / printers / office devices
    "Hikvision", "Dahua", "Axis", "Axis Communications", "Avigilon", "Hanwha", "Uniview", "Vivotek",
    "Mobotix", "CP Plus", "HP LaserJet", "HP OfficeJet", "HP DeskJet", "HPE", "Hewlett Packard Enterprise",
    "Brother", "Canon", "Kyocera", "Ricoh", "Xerox", "Konica Minolta", "Lexmark", "Epson", "Sharp", "Zebra",
    "Pantum", "OKI", "Fujifilm",
)


def _product_key(value: str) -> str:
    """Lower-case letters and digits only: "AnyDesk Client", "anydesk-client" and "anydeskclient" are one product."""
    return re.sub(r"[^a-z0-9]+", "", value.lower())


PRODUCT_KEYS = frozenset(_product_key(name) for name in PRODUCT_NAMES)


def is_product_name(value) -> bool:
    """True when `value` is a known product/service string, with or without a version; never a substring match."""
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if _product_key(text) in PRODUCT_KEYS:
        return True
    found = _PRODUCT_VERSION.match(text)
    return bool(found and _product_key(found.group(1)) in PRODUCT_KEYS)


def looks_like_host_name(value) -> bool:
    """True when `value` has the shape of a host name: dot-separated ASCII labels, each 1-63 letters/digits/hyphens and
    not starting or ending with a hyphen, at most 253 characters, and not an all-numeric address. A single label is a
    host name too (a printer or a PC may have no domain)."""
    if not isinstance(value, str) or value != value.strip():
        return False
    text = value
    if not text or len(text) > 253 or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text):
        return False
    labels = text.split(".")
    if any(_LABEL.fullmatch(label) is None for label in labels):
        return False
    return not all(label.isdigit() for label in labels)


def service_words(device: dict) -> frozenset:
    """Lower-cased service words of the device's own ports ("jgroups", "http-proxy"); nmap's "?" guess mark dropped."""
    ports = device.get("ports") if isinstance(device.get("ports"), list) else []
    return frozenset(p["service"].strip().rstrip("?").lower() for p in ports
                     if isinstance(p, dict) and isinstance(p.get("service"), str) and p["service"].strip().rstrip("?"))


def cert_name_ok(value, words: frozenset) -> bool:
    """Whether a certificate common name may be a device label: text, not one of the device's own service words, a
    host-name shape, and not a known product string."""
    return (isinstance(value, str) and bool(value.strip()) and value.strip().lower() not in words
            and looks_like_host_name(value) and not is_product_name(value))


def best_name(device: dict) -> str:
    """The first of NetBIOS, RDP, then the certificate names that is text; a certificate name must also be a host-name
    shape and not a product string (NEXT 505), and no name may be a service word of this device; "" if none."""
    n = device.get("names") if isinstance(device.get("names"), dict) else {}
    tls = n.get("tls") if isinstance(n.get("tls"), list) else []
    words = service_words(device)
    for x in (n.get("netbios"), n.get("rdp")):
        if isinstance(x, str) and x.strip() and x.strip().lower() not in words:
            return x
    for x in tls:
        if cert_name_ok(x, words):
            return x
    return ""
