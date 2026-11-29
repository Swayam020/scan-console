"""A synthetic vulnerability KB and scan run for the m5b integration tests.

Invented CVE ids (CVE-0000-xxxx), invented fix versions, documentation addresses. Three devices:
  192.0.2.10:80  "Acme Widget 1.2.3"                 banner layer (NVD): 0101 (9.8, KEV), 0102 (5.0)
  192.0.2.21:22  "OpenSSH 9.9p9 Ubuntu 1ubuntu0.5"   distro layer (jammy): 0201 vulnerable (7.5),
                                                     0202 no fix (5.0), 0203 no fix (8.1),
                                                     0204 fixed at exactly this version (the
                                                     release is inferred from it: no finding)
  192.0.2.30:80  "Apache httpd 9.9.9 ((Ubuntu))"     Ubuntu named, no revision: 0301 unverified
"""
import json
from pathlib import Path

from scanengine.vulnkb.store import (CpeMatch, CveRecord, EpssRecord, FeedMeta, KevRecord,
                                     OvalPackageState, VulnStore)

CVSS = {"CVE-0000-0101": 9.8, "CVE-0000-0102": 5.0, "CVE-0000-0201": 7.5, "CVE-0000-0202": 5.0,
        "CVE-0000-0203": 8.1, "CVE-0000-0204": 9.0, "CVE-0000-0301": 6.1}
CRITERIA = {"0101": "acme:widget", "0102": "acme:widget", "0201": "openbsd:openssh",
            "0202": "openbsd:openssh", "0203": "openbsd:openssh", "0204": "openbsd:openssh",
            "0301": "apache:http_server"}


def _cpe(cve: str, vp: str) -> CpeMatch:
    return CpeMatch(cve_id=cve, config_index=0, node_index=0, operator="OR", negate=False,
                    parent_operator=None, criteria=f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*:*",
                    vulnerable=True, version_end_including="99.0")


# (feed, retrieved_at, last_modified): the shapes the real importers write (NVD's ISO stamp,
# an HTTP Last-Modified date, EPSS's score date, none at all)
KB_META = [
    ("nvd-2025", "2026-11-13T09:00:00+00:00", "2026-01-02T03:00:00.000"),
    ("nvd-modified", "2026-11-13T09:00:00+00:00", "2026-11-12T23:10:00.000"),
    ("oval-jammy-cve", "2026-11-13T09:00:00+00:00", "Wed, 11 Nov 2026 18:00:00 GMT"),
    ("oval-jammy-pkg", "2026-11-13T09:05:00+00:00", None),
    ("kev", "2026-11-13T09:00:00+00:00", "Tue, 10 Nov 2026 15:00:00 GMT"),
    ("epss", "2026-11-13T09:00:00+00:00", "2026-11-12"),
]
KB_LINE = ("Knowledge base as of: NVD 2026-11-12, OVAL jammy-cve 2026-11-11, jammy-pkg 2026-11-13, "
           "KEV 2026-11-10, EPSS 2026-11-12")


def build_store(path: Path) -> Path:
    s = VulnStore(path)
    s.initialize()
    for cve, score in CVSS.items():
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", score, "3.1", None))
        s.replace_cpe_matches(cve, [_cpe(cve, CRITERIA[cve[-4:]])])
    for cve, fixed, status in (("CVE-0000-0201", "1:9.9p9-1ubuntu0.9", "vulnerable"),
                               ("CVE-0000-0202", None, "vulnerable-nofix"),
                               ("CVE-0000-0203", None, "vulnerable-nofix"),
                               ("CVE-0000-0204", "1:9.9p9-1ubuntu0.5", "vulnerable")):
        s.upsert_oval(OvalPackageState("jammy", "openssh-server", cve, fixed, None, status))
    s.upsert_kev(KevRecord("CVE-0000-0101", None, None, None, None))
    s.upsert_epss(EpssRecord("CVE-0000-0101", 0.91, 0.99, "v0", None))
    s.upsert_epss(EpssRecord("CVE-0000-0201", 0.02, 0.5, "v0", None))
    for feed, retrieved, modified in KB_META:
        s.set_meta(FeedMeta(feed, f"https://example.invalid/{feed}", retrieved, modified, None,
                            None, "synthetic", "synthetic"))
    s.close()
    return path


def empty_store(path: Path) -> Path:
    s = VulnStore(path)
    s.initialize()
    s.close()
    return path


def vport(n, service, product, version, cpes, proto="tcp"):
    return {"port": n, "proto": proto, "service": service,
            "product": " ".join(filter(None, (product, version))), "version": version,
            "cpes": list(cpes), "scripts": {}, "cert_sha1": None}


HOSTS = {
    "192.0.2.10": [vport(80, "http", "Acme Widget", "1.2.3", ["cpe:/a:acme:widget:1.2.3"])],
    "192.0.2.21": [vport(22, "ssh", "OpenSSH", "9.9p9 Ubuntu 1ubuntu0.5",
                         ["cpe:/a:openbsd:openssh:9.9p9", "cpe:/o:canonical:ubuntu_linux"])],
    "192.0.2.30": [vport(80, "http", "Apache httpd", "9.9.9 ((Ubuntu))",
                         ["cpe:/a:apache:http_server:9.9.9"])],
    "192.0.2.40": [vport(9100, "jetdirect", "", "", [])],        # nothing to match
}


def plant_run(run_dir: Path, hosts: dict = HOSTS) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": ip, "mac": "", "seen_by": "tcp"}
                                                    for ip in hosts]))
    (run_dir / "versions.json").write_text(json.dumps(
        {ip: {"ports": ports, "hostscripts": {}} for ip, ports in hosts.items()}))
    (run_dir / "ports.json").write_text(json.dumps({ip: ports for ip, ports in hosts.items()}))
    return run_dir


# (device, port, cve, confidence, status) the synthetic run yields
EXPECTED = [
    ("192.0.2.10", 80, "CVE-0000-0101", "banner", "possible, version banner only"),
    ("192.0.2.10", 80, "CVE-0000-0102", "banner", "possible, version banner only"),
    ("192.0.2.21", 22, "CVE-0000-0201", "distro", "vulnerable"),
    ("192.0.2.21", 22, "CVE-0000-0202", "distro", "vulnerable, no fix released"),
    ("192.0.2.21", 22, "CVE-0000-0203", "distro", "vulnerable, no fix released"),
    ("192.0.2.30", 80, "CVE-0000-0301", "banner", "distro-patched, unverified"),
]
