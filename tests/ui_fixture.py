"""Planted run folders for the UI feed tests (P1): the approved UI's `sample` set, trimmed.

Records are trimmed copies of the drafts' `sample` dataset (six devices, one of them fragile),
which uses documentation addresses only (192.0.2.0/24); the run-folder shapes are what the engine
writes (`inventory.json`, `vulns.json`, `findings.json`, `diff.json`, run.json through
`helpers.plant_run`). `plant(root, kind)` makes `<root>/sites/lab` (a real site and engagement) and
`<root>/runs/lab/<run id>`, and returns the run folder and the loaded Site. No real data.

`plants=True` (Task 3) writes the B5 carrier strings into the run's own files, under a runs root
`<root>/zz-planted-root/runs`: every `MUST_GO` string reaches the analyst shape or sits in a file it
reads, and none may reach the LAN shape. `smb.os` and a `web[]` item carry `zz-planted-*` strings
the LAN list keeps (they are the device's own words).
"""
import json
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from helpers import plant_run
from scanengine import auditlog
from scanengine.engagement import new_engagement
from scanengine.site import Site, load_site
from scanengine.vulnkb.model import NOFIX, RULED_OUT, UNVERIFIED
from scanengine.vulnkb.store import CveRecord, VulnStore

SITE = "lab"
EID = "2026-11-lab"
THIS_RUN = "20261117_100214"
OTHER_RUN = "20261110_100305"
FRAGILE_ID = "192.0.2.200"
STARTED = "2026-11-17T10:02:14+05:30"
FINISHED = "2026-11-17T10:03:54+05:30"
KINDS = ("full", "partial", "stopped", "stopped_unanalysed", "stopped_findings", "novulns", "prevulns", "imported", "interrupted", "failed",
         "unreadable", "noversion")

DEVICES = [{'id': '192.0.2.1',
  'ips': ['192.0.2.1'],
  'macs': ['00:00:5e:00:53:01'],
  'vendor': 'Palo Alto Networks',
  'names': {'netbios': None, 'rdp': None, 'tls': ['fw-hq-01.example.org']},
  'ports': [{'port': 22, 'proto': 'tcp', 'service': 'ssh', 'product': 'OpenSSH', 'version': '', 'cpes': []},
            {'port': 443,
             'proto': 'tcp',
             'service': 'ssl/http',
             'product': 'Palo Alto GlobalProtect Gateway httpd',
             'version': '',
             'cpes': []}],
  'smb_signing': None,
  'smb': None,
  'wazuh': None,
  'wazuh_checked': True,
  'web': [],
  'http': [{'port': 443,
            'url': 'https://192.0.2.1:443',
            'title': 'GlobalProtect Portal',
            'webserver': '',
            'tech': [],
            'status': 200}],
  'tls_issues': [],
  'ssh': [{'port': 22, 'banner': 'SSH-2.0-OpenSSH', 'fail': []}],
  'fragile': False,
  'role': 'firewall',
  'evidence': []},
 {'id': '192.0.2.10',
  'ips': ['192.0.2.10'],
  'macs': ['00:00:5e:00:53:06'],
  'vendor': 'Dell',
  'names': {'netbios': 'DC01', 'rdp': 'DC01', 'tls': []},
  'ports': [{'port': 53,
             'proto': 'tcp',
             'service': 'domain',
             'product': 'Simple DNS Plus',
             'version': '',
             'cpes': []},
            {'port': 88,
             'proto': 'tcp',
             'service': 'kerberos-sec',
             'product': 'Microsoft Windows Kerberos',
             'version': '',
             'cpes': []},
            {'port': 135,
             'proto': 'tcp',
             'service': 'msrpc',
             'product': 'Microsoft Windows RPC',
             'version': '',
             'cpes': []},
            {'port': 389,
             'proto': 'tcp',
             'service': 'ldap',
             'product': 'Microsoft Windows Active Directory LDAP',
             'version': '',
             'cpes': []},
            {'port': 445,
             'proto': 'tcp',
             'service': 'microsoft-ds',
             'product': '',
             'version': '',
             'cpes': []},
            {'port': 636, 'proto': 'tcp', 'service': 'tcpwrapped', 'product': '', 'version': '', 'cpes': []},
            {'port': 3389,
             'proto': 'tcp',
             'service': 'ms-wbt-server',
             'product': 'Microsoft Terminal Services',
             'version': '',
             'cpes': []}],
  'smb_signing': True,
  'smb': {'name': 'DC01',
          'domain': 'EXAMPLE',
          'os': 'Windows Server 2022 Build 20348',
          'signing': True,
          'smbv1': False,
          'null_auth': False,
          'dc': True},
  'wazuh': {'id': '001',
            'name': 'dc01',
            'ip': '192.0.2.10',
            'status': 'active',
            'os': 'Windows Server 2022',
            'last_keepalive': 1794889894},
  'wazuh_checked': True,
  'web': [],
  'http': [],
  'tls_issues': [],
  'ssh': [],
  'fragile': False,
  'role': 'domain-controller',
  'evidence': []},
 {'id': '192.0.2.20',
  'ips': ['192.0.2.20'],
  'macs': ['00:00:5e:00:53:0c'],
  'vendor': 'VMware',
  'names': {'netbios': None, 'rdp': None, 'tls': ['intranet.example.org']},
  'ports': [{'port': 22,
             'proto': 'tcp',
             'service': 'ssh',
             'product': 'OpenSSH',
             'version': '8.9p1 Ubuntu 3ubuntu0.1',
             'cpes': []},
            {'port': 80,
             'proto': 'tcp',
             'service': 'http',
             'product': 'nginx',
             'version': '1.18.0',
             'cpes': []},
            {'port': 443,
             'proto': 'tcp',
             'service': 'ssl/http',
             'product': 'nginx',
             'version': '1.18.0',
             'cpes': []}],
  'smb_signing': None,
  'smb': None,
  'wazuh': {'id': '006',
            'name': 'web-intranet',
            'ip': '192.0.2.20',
            'status': 'active',
            'os': 'Ubuntu 22.04',
            'last_keepalive': 1794889894},
  'wazuh_checked': True,
  'web': [],
  'http': [{'port': 80,
            'url': 'http://192.0.2.20:80',
            'title': '301 Moved Permanently',
            'webserver': 'nginx/1.18.0 (Ubuntu)',
            'tech': ['Nginx:1.18.0', 'Ubuntu'],
            'status': 301},
           {'port': 443,
            'url': 'https://192.0.2.20:443',
            'title': 'Example Org intranet',
            'webserver': 'nginx/1.18.0 (Ubuntu)',
            'tech': ['Nginx:1.18.0', 'Ubuntu'],
            'status': 200}],
  'tls_issues': [],
  'ssh': [{'port': 22, 'banner': 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1', 'fail': []}],
  'fragile': False,
  'role': 'linux',
  'evidence': []},
 {'id': '192.0.2.21',
  'ips': ['192.0.2.21'],
  'macs': ['00:00:5e:00:53:0d'],
  'vendor': 'VMware',
  'names': {'netbios': None, 'rdp': None, 'tls': ['erp.example.org']},
  'ports': [{'port': 22,
             'proto': 'tcp',
             'service': 'ssh',
             'product': 'OpenSSH',
             'version': '7.4',
             'cpes': []},
            {'port': 8009,
             'proto': 'tcp',
             'service': 'ajp13',
             'product': 'Apache Jserv',
             'version': '',
             'cpes': []},
            {'port': 8080,
             'proto': 'tcp',
             'service': 'http',
             'product': 'Apache Tomcat',
             'version': '9.0.30',
             'cpes': []},
            {'port': 8443,
             'proto': 'tcp',
             'service': 'ssl/http',
             'product': 'Apache Tomcat',
             'version': '9.0.30',
             'cpes': []}],
  'smb_signing': None,
  'smb': None,
  'wazuh': None,
  'wazuh_checked': True,
  'web': [],
  'http': [{'port': 8080,
            'url': 'http://192.0.2.21:8080',
            'title': 'ERP sign in',
            'webserver': 'Apache-Coyote/1.1',
            'tech': ['Apache Tomcat:9.0.30', 'Java'],
            'status': 200},
           {'port': 8443,
            'url': 'https://192.0.2.21:8443',
            'title': 'ERP sign in',
            'webserver': 'Apache-Coyote/1.1',
            'tech': ['Apache Tomcat:9.0.30', 'Java'],
            'status': 200}],
  'tls_issues': [],
  'ssh': [{'port': 22,
           'banner': 'SSH-2.0-OpenSSH_7.4',
           'fail': ['kex: diffie-hellman-group1-sha1', 'key: ssh-rsa (1024-bit)', 'mac: hmac-md5']}],
  'fragile': False,
  'role': 'linux',
  'evidence': []},
 {'id': '192.0.2.110',
  'ips': ['192.0.2.110'],
  'macs': ['00:00:5e:00:53:17'],
  'vendor': 'HP',
  'names': {'netbios': None, 'rdp': None, 'tls': ['NPI8A2F01']},
  'ports': [{'port': 80,
             'proto': 'tcp',
             'service': 'http',
             'product': 'HP LaserJet http config',
             'version': '',
             'cpes': []},
            {'port': 443,
             'proto': 'tcp',
             'service': 'ssl/http',
             'product': 'HP LaserJet http config',
             'version': '',
             'cpes': []},
            {'port': 515, 'proto': 'tcp', 'service': 'printer', 'product': '', 'version': '', 'cpes': []},
            {'port': 631, 'proto': 'tcp', 'service': 'ipp', 'product': '', 'version': '', 'cpes': []},
            {'port': 9100, 'proto': 'tcp', 'service': 'jetdirect', 'product': '', 'version': '', 'cpes': []}],
  'smb_signing': None,
  'smb': None,
  'wazuh': None,
  'wazuh_checked': True,
  'web': [],
  'http': [{'port': 443,
            'url': 'https://192.0.2.110:443',
            'title': 'HP LaserJet M507',
            'webserver': 'HP HTTP Server',
            'tech': [],
            'status': 200}],
  'tls_issues': [{'port': 443,
                  'id': 'TLS1',
                  'kind': 'protocol',
                  'severity': 'LOW',
                  'finding': 'offered (deprecated)',
                  'cve': None},
                 {'port': 443,
                  'id': 'TLS1_1',
                  'kind': 'protocol',
                  'severity': 'LOW',
                  'finding': 'offered (deprecated)',
                  'cve': None}],
  'ssh': [],
  'fragile': False,
  'role': 'printer',
  'evidence': []},
 {'id': '192.0.2.200',
  'ips': ['192.0.2.200'],
  'macs': ['00:00:5e:00:53:1e'],
  'vendor': 'Siemens',
  'names': {'netbios': None, 'rdp': None, 'tls': []},
  'ports': [],
  'smb_signing': None,
  'smb': None,
  'wazuh': None,
  'wazuh_checked': True,
  'web': [],
  'http': [],
  'tls_issues': [],
  'ssh': [],
  'fragile': True,
  'role': 'unknown',
  'evidence': []}]

MERGE_EVIDENCE = "192.0.2.21 merged with 192.0.2.22: same MAC address"     # inventory.py's wording
for _d in DEVICES:
    if _d["id"] == "192.0.2.21":
        _d["evidence"] = [MERGE_EVIDENCE]
# httpx rows as inventory.py:262 writes them: `status`, which the feed sends as `status_code`
HOSTS = [{"ip": d["id"], "mac": (d["macs"] or [""])[0], "seen_by": "tcp+arp"} for d in DEVICES]  # discover's hosts.json

for _d in DEVICES:      # the engine's ssh record also carries the software, the warning count and its CVEs
    for _a in _d["ssh"]:
        _a.setdefault("software", _a["banner"].split("-", 2)[-1])
        _a.setdefault("warn", 0)
        _a.setdefault("cves", [])

ROW = {"nuclei_hint": False, "cvss_version": "3.1"}
VULNS = [  # all four tiers: confirmed (distro), likely (banner, KEV), NOFIX low, possible (unverified, KEV)
    {"device": "192.0.2.20", "port": 22, "cve": "CVE-2026-2001", "source": "oval",
     "confidence": "distro", "cvss": 9.8, "kev": False, "epss": 0.31, "status": "vulnerable", **ROW},
    {"device": "192.0.2.20", "port": 443, "cve": "CVE-2026-2002", "source": "nvd",
     "confidence": "banner", "cvss": 7.5, "kev": True, "epss": 0.82, "status": "vulnerable", **ROW},
    {"device": "192.0.2.21", "port": 22, "cve": "CVE-2026-2003", "source": "oval",
     "confidence": "distro", "cvss": 3.1, "kev": False, "epss": 0.02, "status": NOFIX, **ROW},
    {"device": "192.0.2.21", "port": 8080, "cve": "CVE-2026-2004", "source": "nvd",
     "confidence": "banner", "cvss": 5.3, "kev": True, "epss": 0.09, "status": UNVERIFIED, **ROW},
]
RULED_OUT_ROWS = [
    {"device": "192.0.2.20", "port": 80, "cve": "CVE-2026-2005", "release": "jammy",
     "fixed_version": "1.18.0-6ubuntu14.5", "cvss": 7.7, "kev": False, "epss": 0.12,
     "cvss_version": "3.1", "status": RULED_OUT, "source": "oval"}]
KB = {"nvd": "2026-11-14", "kev": "2026-11-14", "epss": "2026-11-15",
      "line": "Knowledge base as of: NVD 2026-11-14, KEV 2026-11-14, EPSS 2026-11-15"}
VULNS_JSON = {"knowledge_base": KB, "vulns": VULNS, "ruled_out": RULED_OUT_ROWS}

FINDINGS = {"findings": [
    {"rule": "smb-signing-not-required", "severity": "high", "title": "SMB signing not required",
     "action": "Require SMB signing on every file server.",
     "devices": [{"id": "192.0.2.10", "name": "DC01"}]},
    {"rule": "tls-legacy-protocol", "severity": "medium", "title": "Legacy TLS offered",
     "action": "Turn off TLS 1.0 and 1.1.", "devices": [{"id": "192.0.2.110", "name": "NPI8A2F01"}]},
    {"rule": "vuln-kev-banner", "severity": "high", "title": "Known-exploited vulnerability",
     "action": "Update the affected product.",
     "devices": [{"id": "192.0.2.20", "name": "intranet"}]},      # only a device with a non-possible KEV row (rules.py _vuln_row_ok: an unverified row fires nothing)
], "rule_errors": []}
ODD_FINDING = {"rule": "snmp-default-community", "severity": "warning", "title": "SNMP answers the default community",
               "action": "Change the SNMP community string.", "devices": [{"id": "192.0.2.110", "name": "NPI8A2F01"}]}
DIFF = {"previous": OTHER_RUN, "new": ["192.0.2.104"], "gone": ["192.0.2.77"],
        "changes": [{"device": "192.0.2.21", "opened": [8080], "closed": [], "versions": []}],
        "agents": None}

# the stage order the engine writes; (name, seconds from the run start where it finished)
ORDER = (("discover", 14), ("ports", 30), ("versions", 45), ("smb", 52), ("web", 62), ("tls", 70),
         ("ssh", 76), ("wazuh", 82), ("vulns", 86), ("analyse", 100))
_START = datetime.fromisoformat(STARTED)


def _stamp(seconds: int) -> str:
    return (_START.fromtimestamp(_START.timestamp() + seconds, _START.tzinfo)).isoformat()


def _stage(name, state="done", reason=None, *, upto=None, counts=None) -> dict:
    """One run.json stage entry: it started where the one before finished and ended at `upto`."""
    ends = dict(ORDER)
    names = [n for n, _ in ORDER]
    begin = 0 if names.index(name) == 0 else ends[names[names.index(name) - 1]]
    stage = {"state": state, "reason": reason, "started": _stamp(begin), "finished": None,
             "progress": None, "counts": counts or {}}
    if state in ("done", "partial", "failed", "stopped"):
        stage["finished"] = _stamp(upto if upto is not None else ends[name])
    return stage


def _stages(**over) -> dict:
    """Every stage done, with `name=None` dropping one and `name=dict` replacing it."""
    out = {}
    for name, _ in ORDER:
        entry = over.get(name, _stage(name))
        if entry is not None:
            out[name] = entry
    return out


# kind -> (run.json state, finished, stages, files present)
def _spec(kind: str):
    inv, vul, fin, dif = "inventory.json", "vulns.json", "findings.json", "diff.json"
    if kind == "full":
        return "done", FINISHED, _stages(), (inv, vul, fin, dif)
    if kind == "partial":
        return "partial", FINISHED, _stages(tls=_stage("tls", "partial", "2 hosts did not answer")), \
            (inv, vul, fin)
    if kind == "stopped":     # as the pipeline leaves a Stop: later scan stages `stopped`, vulns and analyse still run
        why = "run stopped before this stage"
        never = {"state": "stopped", "reason": why, "started": None, "finished": None,
                 "progress": None, "counts": {}}          # stopped before it ran: no stamps
        return "stopped", FINISHED, _stages(wazuh=never), (inv, vul, fin)   # the vulns step still ran
    if kind == "stopped_unanalysed":     # the brief's table: vulns stopped, analyse queued, inventory only
        return "stopped", _stamp(88), _stages(
            vulns=_stage("vulns", "stopped", "stopped by the operator", upto=88),
            analyse={"state": "queued", "reason": None, "started": None, "finished": None,
                     "progress": None, "counts": {}}), (inv,)
    if kind == "stopped_findings":     # 3B frames' run: a Stop after Open ports; vulns stopped, analyse still ran (findings, no matches)
        return "stopped", _stamp(88), _stages(
            vulns=_stage("vulns", "stopped", "stopped by the operator", upto=88)), (inv, fin)
    if kind == "novulns":
        return "done", FINISHED, _stages(vulns=_stage(
            "vulns", "skipped", "no vulnerability knowledge base")), (inv, fin)
    if kind == "prevulns":
        return "done", FINISHED, _stages(vulns=None), (inv, fin)
    if kind == "imported":
        # cmd_import records no scan stage: only the vulns step (cli.py `_vulns_step`)
        return "imported", FINISHED, {"vulns": _stage("vulns")}, (inv, vul, fin)
    if kind == "interrupted":
        ports = {"state": "running", "reason": None, "started": _stamp(14), "finished": None,
                 "progress": None, "counts": {}}
        return "running", None, {"discover": _stage("discover"), "ports": ports}, (inv,)
    if kind == "noversion":     # pen 30 Nov 3b: a Stop during versions (no product read), the lookup still ran: nothing to match
        why = "run stopped before this stage"
        never = {"state": "stopped", "reason": why, "started": None, "finished": None, "progress": None, "counts": {}}
        return "stopped", FINISHED, _stages(versions=_stage("versions", "stopped", "stopped by the operator", upto=45),
                                            **dict.fromkeys(("smb", "web", "tls", "ssh", "wazuh"), never)), (inv, vul, fin)
    if kind == "failed":
        return "failed", _stamp(20), {}, ()
    if kind == "unreadable":
        return "done", FINISHED, {}, ()
    raise ValueError(f"unknown run kind {kind!r}")


def make_site(root: Path) -> Site:
    """`<root>/sites/lab`: a valid site whose fragile list holds FRAGILE_ID, with one engagement."""
    d = Path(root) / "sites" / SITE
    d.mkdir(parents=True, exist_ok=True)
    (d / "site.yml").write_text(yaml.safe_dump(
        {"name": SITE, "display_name": "Example Org", "timezone": "Asia/Kolkata",
         "siem": {"type": "none"}, "nuclei_templates": "~/nuclei-templates",
         "report": {"org": "Example Org", "footer": "Example Org"}}), encoding="utf-8")
    (d / "scope.allow").write_text("192.0.2.0/24\n198.51.100.0/28\n", encoding="utf-8")
    (d / "scope.deny").write_text("192.0.2.39/32\n", encoding="utf-8")
    (d / "scope.fragile").write_text(f"{FRAGILE_ID}/32\n", encoding="utf-8")
    site = load_site(SITE, root=Path(root) / "sites")
    if not (d / "engagements" / f"{EID}.yml").exists():
        new_engagement(site, EID, "Ada Ray", "CISO", "ada@example.org", ["192.0.2.0/24"],
                       ["standard"], datetime(2026, 11, 12, 9, 0, tzinfo=timezone.utc),
                       datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc), date(2026, 11, 12))
    return site


def audit_record(which: str, i: int = 0, result: str = "ALLOWED") -> dict:
    """One guard line, as scanengine/guard.py writes it; `which` is "this" run or "other"."""
    run = THIS_RUN if which == "this" else OTHER_RUN
    ts = _START.fromtimestamp(_START.timestamp() + 2 + i * 3, _START.tzinfo)
    base = {"ts": ts.strftime("%Y-%m-%dT%H:%M:%S%z"), "run": run, "result": result}   # +0530, as the guard writes
    if result == "REFUSED":
        return {**base, "tool": "nmap", "args": ["-sV", "192.0.2.39"], "reason": "address is denied"}
    return {**base, "tool": "nmap", "args": ["-sn", "-n", "192.0.2.0/24"], "targets": ["192.0.2.0/24"]}


def plant_audit(root: Path, *, rotated=("this", "other"), live=("this", "other", "this")) -> Path:
    """`<root>/runs/lab/audit.jsonl` plus one rotated file: each entry is "this" or "other" run.
    Returns the site's runs folder, which holds both."""
    site_dir = Path(root) / "runs" / SITE
    site_dir.mkdir(parents=True, exist_ok=True)
    if rotated:
        path = site_dir / auditlog.rotated_name(datetime(2026, 11, 18, tzinfo=timezone.utc), 1)
        for i, which in enumerate(rotated):
            auditlog.append(path, audit_record(which, i))
    for i, which in enumerate(live):
        auditlog.append(site_dir / auditlog.AUDIT,
                        audit_record(which, i, "REFUSED" if i == 2 and which == "this" else "ALLOWED"))
    return site_dir


# -- the B5 carriers (Task 3) ------------------------------------------------------------------------
PLANTED_ROOT = "zz-planted-root"
# a run id RUN_ID_RE allows whose folder name is too long for the filesystem (ENAMETOOLONG)
LONG_RUN = "20261124_120000-" + "1" * 240
SCANNER_IP = "198.51.100.77"
# every string here must be absent from the LAN shape; Task 4's test reads this list too
MUST_GO = ["zz-planted-root", "zz-planted-tool", "zz-planted-ver", "198.51.100.77", "zz-planted-refused", "zz-planted-gap",
           "zz-planted-profile", "zz-planted-fragile", "zz-planted-arg", "zz-planted-target", "zz-planted-log", "zz-planted-file",
           "testssl", "ssh-audit"]
TLS_ACTION = ("Patch or reconfigure the TLS service (the testssl.sh finding and CVE are in the appendix); "
              "then retest.")                                               # config/rules.yml:63
SSH_ACTION = ("Remove the failing key-exchange, host-key, cipher and MAC algorithms from the SSH server "
              "configuration (see the ssh-audit list in the appendix).")      # config/rules.yml:103
SITE_SSH_ACTION = "Run ssh-audit again once the server is changed."
PLANTED_RUN = {
    "tools": {"zz-planted-tool": {"path": "/zz-planted-root/bin/zz-planted-tool", "version": "zz-planted-ver",
                                  "privileged": True}},
    "scanner_ip": SCANNER_IP,
    "targets_refused": [{"name": "zz-planted-refused.example.com", "reason": "zz-planted-refused"}],
    "pre_run_gaps": ["zz-planted-gap"],
    "profile_definition": {"zz-planted-profile": 1},
    "auto_fragile": {"192.0.2.250": {"signature": "zz-planted-fragile", "why": "zz-planted-fragile"}},
}


def _planted_bodies(bodies: dict) -> dict:
    """The run's files with the carriers in them: copies, the module's records stay as they are."""
    devices = json.loads(json.dumps(bodies["inventory.json"]))
    for d in devices:
        d["zz-planted-extra"] = "zz-planted-tool"                  # a key no list names
        if d["id"] == "192.0.2.10":
            d["smb"]["os"] = "zz-planted-smb"
        if d["id"] == "192.0.2.20":
            d["web"] = ["zz-planted-web", "wazuh-panel"]          # a template id: engine words
        if d["id"] == "192.0.2.110":                              # testssl's own words
            d["tls_issues"].append({"port": 443, "id": "BREACH", "kind": "vulnerability",
                                    "severity": "MEDIUM", "finding": "testssl.sh: potentially VULNERABLE",
                                    "cve": "CVE-2013-3587"})
        if d["id"] == "192.0.2.21":                               # ssh-audit's own words
            d["ssh"][0]["fail"] = [*d["ssh"][0]["fail"], "ssh-audit: kex curve weak"]
    findings = json.loads(json.dumps(bodies["findings.json"]))
    findings["findings"] += [
        {"rule": "tls-known-weakness", "severity": "high", "title": "TLS service has a known vulnerability",
         "action": TLS_ACTION, "devices": [{"id": "192.0.2.110", "name": "NPI8A2F01"}]},
        {"rule": "ssh-weak-algorithms", "severity": "low", "title": "SSH offers weak algorithms",
         "action": SSH_ACTION, "unconfirmed_ports": ["zz-planted-tool"],
         "devices": [{"id": "192.0.2.21", "name": "erp", "unconfirmed_ports": ["zz-planted-tool"]}]},
        # a site rule's own wording (rules layer): a bare tool name, outside the appendix phrase
        {"rule": "site-ssh-recheck", "severity": "low", "title": "Re-check SSH after the change",
         "action": SITE_SSH_ACTION, "devices": [{"id": "192.0.2.20", "name": "intranet"}]},
        {"rule": "agents-not-reporting", "severity": "medium", "title": "SIEM agents not reporting",
         "action": "Bring the agents back.", "devices": [], "count": 1,
         "ignored_older_than_days": {"days": 30, "agents": ["zz-planted-tool"]},
         "agents": [{"id": "007", "name": "laptop-07", "ip": "192.0.2.77", "status": "disconnected",
                     "age_days": 3, "scope": "in scope", "last_keepalive": "zz-planted-ver"}]}]
    diff = {**bodies["diff.json"], "agents": {"before": 3, "after": 2}, "versions_unchecked": ["zz-planted-tool"],
            "changes": [{"device": "192.0.2.21", "opened": [8080], "closed": [8009], "filtered": [8009],
                         "versions": []}]}
    hosts = [{**h, "zz-planted-extra": "zz-planted-tool"} for h in bodies["hosts.json"]]
    return {**bodies, "inventory.json": devices, "findings.json": findings, "diff.json": diff, "hosts.json": hosts}


def _planted_stages(stages: dict) -> dict:
    """A tool's failure, an exception and the ports stage's own auto-fragile fallback, as the
    pipeline records them (scanengine/pipeline.py:74, :313)."""
    out = {**stages}
    out["ssh"] = _stage("ssh", "partial", "zz-planted-tool failed")        # partial: its area is shown
    out["tls"] = _stage("tls", "partial", "OSError: /zz-planted-root/x")
    out["ports"] = _stage("ports", counts={"auto_fragile_fallback": [{"ip": "192.0.2.250", "reason": "zz-planted-fragile"}]})
    return out


def _plant_carrier_files(root: Path, run_dir: Path) -> None:
    """A guard line with a planted argv and target, and stage logs (one of them a planted file name)."""
    auditlog.append(Path(root) / "runs" / SITE / auditlog.AUDIT,
                    {**audit_record("this", 9), "tool": "zz-planted-tool", "args": ["-sn", "zz-planted-arg"],
                     "targets": ["zz-planted-target"]})
    (run_dir / "discover.log").write_text("zz-planted-log: discover finished\n", encoding="utf-8")
    (run_dir / "tls").mkdir(exist_ok=True)
    (run_dir / "tls" / "zz-planted-file.log").write_text("zz-planted-log: testssl.sh done\n", encoding="utf-8")


def plant(root: Path, kind: str, *, audit: bool = True, plants: bool = False) -> tuple[Path, Site]:
    """One run of `kind` (see KINDS) under `root`; returns (run folder, the site). `plants=True` puts
    the B5 carriers in and moves the whole tree under `<root>/zz-planted-root`."""
    state, finished, stages, files = _spec(kind)
    if plants:
        root = Path(root) / PLANTED_ROOT
        stages = _planted_stages(stages) if stages else stages
        if state == "done" and stages:
            state = "partial"                     # a failed scan stage makes the run partial
    site = make_site(root)
    site_dir = Path(root) / "runs" / SITE
    bodies = {"hosts.json": HOSTS, "inventory.json": DEVICES, "vulns.json": VULNS_JSON, "findings.json": FINDINGS,
              "diff.json": DIFF}
    if "vulns.json" not in files:      # no vulns data: the engine cannot have written a finding derived from it
        bodies["findings.json"] = {**FINDINGS, "findings": [f for f in FINDINGS["findings"] if not f["rule"].startswith("vuln-")]}
    if kind == "noversion":     # 3b: no product or CPE on any port but one (192.0.2.20:22: the engine read it before the Stop; the
        # UI shows no product, since versions did not finish, feedview `shown`), no vulns rows
        bodies["inventory.json"] = [{**d, "ports": [{**p, "product": p.get("product") if (d["id"], p.get("port")) == ("192.0.2.20", 22) else "",
                                                     "version": "", "cpes": []} for p in d.get("ports") or []]} for d in DEVICES]
        bodies["vulns.json"] = {**VULNS_JSON, "vulns": [], "ruled_out": []}
        bodies["findings.json"] = {**FINDINGS, "findings": [f for f in FINDINGS["findings"] if not f["rule"].startswith("vuln-")]}
    if kind == "stopped_findings":     # review 3B MUST: a finding whose severity is not a level (the state keeps it as 'unknown', "No score")
        bodies["findings.json"] = {**bodies["findings.json"], "findings": [*bodies["findings.json"]["findings"], ODD_FINDING]}
    extra = {"stages": stages, "scanner_ip": "192.0.2.39", "privileged": True}
    if plants:
        bodies = _planted_bodies(bodies)
        extra.update(PLANTED_RUN)
    run_dir = plant_run(site_dir, THIS_RUN, files={n: json.dumps(bodies[n]) for n in (("hosts.json", *files) if files else files)},
                        state=state, profile="standard", started=STARTED, finished=finished,
                        engagement=EID, extra=extra)
    if kind == "unreadable":
        (run_dir / "run.json").write_text('{"oops')
    if audit:
        plant_audit(root, rotated=(), live=("this", "other", "this", "this"))
    if plants:
        _plant_carrier_files(root, run_dir)
    return run_dir, site


def make_kb(path: Path, titles: dict[str, str]) -> Path:
    """A KB through VulnStore holding these CVEs' descriptions, then closed."""
    store = VulnStore(path)
    try:
        store.initialize()
        for cve, text in titles.items():
            store.upsert_cve(CveRecord(cve, None, None, text, 7.5, "3.1", None))
    finally:
        store.close()
    return path
