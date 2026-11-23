"""rules.yml -> device roles and findings. Deterministic: roles and rules are data, not code.
A malformed entry, or a whole document that is not a mapping, is reported in RuleSet.errors and
skipped; it never raises.
load_layers() puts an optional per-site rules.yml on top of the product default (spec §8b)."""
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine.inventory import agent_active, agent_status
from scanengine.vulnkb.model import UNVERIFIED

CONDITIONS = {"ports_all", "ports_any", "name_regex", "vendor_regex", "product_regex",
              "role_in", "wazuh", "wazuh_status", "smb_signing", "smbv1", "smb_dc", "tls_ids_any",
              "tls_severity_at_least", "ssh_fail", "vuln_kev", "vuln_epss_min", "vuln_confidence_in"}
# The vulns step's rows (device["vulns"], scanengine/vulns.py): every vuln_* condition in a rule
# must hold on ONE row. A device the step never looked up has no "vulns" key and matches none.
VULN_KEYS = ("vuln_kev", "vuln_epss_min", "vuln_confidence_in")
VULN_CONFIDENCES = ("banner", "distro", "authenticated")
BANNER_NOT_CRITICAL = "banner alone never makes a critical: drop banner from vuln_confidence_in"
SEVERITIES = ("critical", "high", "medium", "low", "info")
RULE_KEYS = ("id", "severity", "title", "when", "action")
REGEX_KEYS = ("name_regex", "vendor_regex", "product_regex")
WAZUH_STATES = ("present", "absent")      # an ACTIVE agent or not: what "monitored" means
# wazuh_status: which state exactly — the register's connection statuses, or no agent registered
WAZUH_STATUSES = ("active", "disconnected", "never_connected", "pending", "absent")
SMB_SIGNING_STATES = ("required", "not-required")   # what inventory.smb_signing can report
SMBV1_STATES = ("enabled", "disabled")              # from the smb stage (NetExec)
TLS_SEVERITIES = ("low", "medium", "high", "critical")   # testssl.sh's, lower-cased, in order
NOT_A_MAPPING = "must be a mapping"                 # a file whose whole document is a list or text


@dataclass(frozen=True)
class RoleRule:
    role: str
    when: dict


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    when: dict
    action: str


@dataclass
class RuleSet:
    roles: list[RoleRule] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _is_ports(value) -> bool:
    return bool(value) and isinstance(value, list) \
        and all(type(p) is int and 1 <= p <= 65535 for p in value)


def _is_names(value) -> bool:
    return bool(value) and isinstance(value, list) and all(isinstance(x, str) for x in value)


def _check_when(when) -> str | None:
    if not isinstance(when, dict) or not when:
        return "when must be a non-empty mapping"
    unknown = sorted(set(when) - CONDITIONS)
    if unknown:
        return f"unknown condition {unknown[0]!r}"
    for key in ("ports_all", "ports_any"):
        if key in when and not _is_ports(when[key]):
            return f"{key} must be a non-empty list of ports 1-65535"
    for key in REGEX_KEYS:
        if key in when:
            if not isinstance(when[key], str):
                return f"{key} must be a string"
            try:
                re.compile(when[key])
            except re.error as exc:
                return f"{key}: {exc}"
    if "role_in" in when and not _is_names(when["role_in"]):
        return "role_in must be a non-empty list of role names"
    if "wazuh" in when and when["wazuh"] not in WAZUH_STATES:
        return f"wazuh must be one of {', '.join(WAZUH_STATES)}"
    if "wazuh_status" in when:
        want = when["wazuh_status"]
        values = want if isinstance(want, list) else [want]
        if not values or not all(isinstance(v, str) and v in WAZUH_STATUSES for v in values):
            return f"wazuh_status must be one of {', '.join(WAZUH_STATUSES)}, or a list of them"
    if "smb_signing" in when and when["smb_signing"] not in SMB_SIGNING_STATES:
        return f"smb_signing must be one of {', '.join(SMB_SIGNING_STATES)}"
    if "smbv1" in when and when["smbv1"] not in SMBV1_STATES:
        return f"smbv1 must be one of {', '.join(SMBV1_STATES)}"
    if "smb_dc" in when and type(when["smb_dc"]) is not bool:
        return "smb_dc must be true or false"
    if "tls_ids_any" in when and not _is_names(when["tls_ids_any"]):
        return "tls_ids_any must be a non-empty list of testssl.sh ids"
    if "tls_severity_at_least" in when and when["tls_severity_at_least"] not in TLS_SEVERITIES:
        return f"tls_severity_at_least must be one of {', '.join(TLS_SEVERITIES)}"
    if "ssh_fail" in when and when["ssh_fail"] != "any":
        return "ssh_fail must be any"
    if "vuln_kev" in when and type(when["vuln_kev"]) is not bool:
        return "vuln_kev must be true or false"
    if "vuln_epss_min" in when:
        v = when["vuln_epss_min"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            return "vuln_epss_min must be a number from 0 to 1"
    if "vuln_confidence_in" in when:
        v = when["vuln_confidence_in"]
        if not _is_names(v) or not all(x in VULN_CONFIDENCES for x in v):
            return f"vuln_confidence_in must be a non-empty list from {', '.join(VULN_CONFIDENCES)}"
    return None


def _parse(raw: dict) -> RuleSet:
    rs = RuleSet()
    for i, item in enumerate(raw.get("roles") or []):
        problem = ("must be a mapping" if not isinstance(item, dict)
                   else "role is required" if not item.get("role") else _check_when(item.get("when")))
        if problem:
            rs.errors.append(f"roles[{i}]: {problem}")
            continue
        rs.roles.append(RoleRule(str(item["role"]), item["when"]))
    for i, item in enumerate(raw.get("rules") or []):
        if not isinstance(item, dict):
            rs.errors.append(f"rules[{i}]: must be a mapping")
            continue
        missing = [k for k in RULE_KEYS if not item.get(k)]
        problem = (f"missing {missing[0]}" if missing
                   else f"severity must be one of {', '.join(SEVERITIES)}" if item["severity"] not in SEVERITIES
                   else _check_when(item["when"]))
        if not problem and item["severity"] == "critical" \
                and "banner" in (item["when"].get("vuln_confidence_in") or []):
            problem = BANNER_NOT_CRITICAL
        if problem:
            rs.errors.append(f"rules[{i}] ({item.get('id', '?')}): {problem}")
            continue
        rs.rules.append(Rule(*(item[k] for k in RULE_KEYS)))
    return rs


def load(path: Path) -> RuleSet:
    """The rules in one file; a document whose top level is not a mapping is one error, no rules."""
    raw = yaml.safe_load(Path(path).read_text()) or {}
    if not isinstance(raw, dict):
        return RuleSet(errors=[f"{Path(path).name}: {NOT_A_MAPPING}"])
    return _parse(raw)


def load_layers(default: Path, site: Path | None) -> RuleSet:
    """config/rules.yml as the product default with an optional site rules.yml on top (spec §8b).

    Roles: site roles first, so they win. Rules: the defaults minus anything named in the site's
    `disable`, then each site rule replaces the default rule of the same id in its position or is
    appended. Site problems are reported after the default ones, prefixed `site: `."""
    base = load(default)
    if site is None:
        return base
    site_raw = yaml.safe_load(Path(site).read_text()) or {}
    if not isinstance(site_raw, dict):        # a list, a string, a number: the layer holds nothing
        return RuleSet(roles=list(base.roles), rules=list(base.rules),
                       errors=[*base.errors, f"site: {Path(site).name}: {NOT_A_MAPPING}"])
    top = _parse(site_raw)
    rs = RuleSet(roles=[*top.roles, *base.roles], rules=list(base.rules),
                 errors=[*base.errors, *(f"site: {e}" for e in top.errors)])
    disable = site_raw.get("disable") or []
    if not isinstance(disable, list) or not all(isinstance(x, str) for x in disable):
        rs.errors.append("site: disable must be a list of rule ids")
        disable = []
    for rule_id in disable:
        if not any(r.id == rule_id for r in rs.rules):
            rs.errors.append(f"site: disable: unknown rule id {rule_id!r}")
    rs.rules = [r for r in rs.rules if r.id not in set(disable)]
    for rule in top.rules:
        at = next((i for i, r in enumerate(rs.rules) if r.id == rule.id), None)
        if at is None:
            rs.rules.append(rule)
        else:
            rs.rules[at] = rule
    return rs


def _names(device: dict) -> list[str]:
    n = device["names"]
    return [x for x in (n["netbios"], n["rdp"], *n["tls"]) if x]


def _vuln_row_ok(row: dict, when: dict, critical: bool) -> bool:
    confidence = row.get("confidence")
    if row.get("status") == UNVERIFIED:
        return False                      # distro-named banner, likely backported: no rule fires
    if critical and confidence not in ("distro", "authenticated"):
        return False                      # a banner (or unverified) row never makes a critical
    if "vuln_kev" in when and bool(row.get("kev")) is not when["vuln_kev"]:
        return False
    if "vuln_epss_min" in when:
        epss = row.get("epss")
        if isinstance(epss, bool) or not isinstance(epss, (int, float)) \
                or epss < when["vuln_epss_min"]:
            return False                  # no score is no claim
    if "vuln_confidence_in" in when and confidence not in when["vuln_confidence_in"]:
        return False
    return True


def _vulns_match(device: dict, when: dict, critical: bool) -> bool:
    rows = device.get("vulns")
    return isinstance(rows, list) and any(isinstance(r, dict) and _vuln_row_ok(r, when, critical)
                                          for r in rows)


def matches(device: dict, when: dict, critical: bool = False) -> bool:
    """critical: the rule is a critical one, so banner-confidence vuln rows do not count."""
    open_ports = {p["port"] for p in device["ports"]}
    if any(k in when for k in VULN_KEYS) and not _vulns_match(device, when, critical):
        return False
    for key, want in when.items():
        if key in VULN_KEYS:
            continue
        ok = {
            "ports_all": lambda: set(want) <= open_ports,
            "ports_any": lambda: bool(set(want) & open_ports),
            "name_regex": lambda: any(re.search(want, n) for n in _names(device)),
            "vendor_regex": lambda: bool(re.search(want, device["vendor"] or "")),
            "product_regex": lambda: any(re.search(want, p["product"] or "") for p in device["ports"]),
            "role_in": lambda: device["role"] in want,
            # present = an active agent; an installed one that stopped reporting is absent here,
            # because what this condition asks is whether the SIEM sees the host
            "wazuh": lambda: device.get("wazuh_checked", True)      # unchecked coverage proves nothing
            and agent_active(device) == (want == "present"),
            "wazuh_status": lambda: device.get("wazuh_checked", True)
            and agent_status(device) in (want if isinstance(want, list) else [want]),
            "smb_signing": lambda: device["smb_signing"] == want,
            # a device the smb stage has no record for matches neither state
            "smbv1": lambda: device.get("smb") is not None
            and device["smb"].get("smbv1") is (want == "enabled"),
            "smb_dc": lambda: device.get("smb") is not None and device["smb"].get("dc") is want,
            "tls_ids_any": lambda: any(i["id"] in want for i in device.get("tls_issues") or []),
            # vulnerabilities only: an offered protocol's severity is the legacy-protocol rule's
            "tls_severity_at_least": lambda: any(
                i["kind"] == "vulnerability" and i["severity"].lower() in TLS_SEVERITIES
                and TLS_SEVERITIES.index(i["severity"].lower()) >= TLS_SEVERITIES.index(want)
                for i in device.get("tls_issues") or []),
            "ssh_fail": lambda: any(a.get("fail") for a in device.get("ssh") or []),
        }[key]()
        if not ok:
            return False
    return True


def _confirmed_only(device: dict) -> dict:
    return {**device, "ports": [p for p in device["ports"] if not p.get("unconfirmed")]}


def assign_roles(devices: list[dict], roles: list[RoleRule]) -> None:
    """First match wins. A role the confirmed ports alone would not give (laptop U-1: no rule
    condition is negative over ports, so the difference can only come from an unconfirmed port)
    records the unconfirmed ports its rule leans on as `role_unconfirmed_ports`; findings that
    match on that role (`role_in`) then carry them too (UNCONF-MARK-1)."""
    for d in devices:
        chosen = next((r for r in roles if matches(d, r.when)), None)
        d["role"] = chosen.role if chosen is not None else "unknown"
        d.pop("role_unconfirmed_ports", None)
        marked = {p["port"] for p in d["ports"] if p.get("unconfirmed")}
        if chosen is None or not marked:
            continue
        plain = _confirmed_only(d)
        if next((r.role for r in roles if matches(plain, r.when)), "unknown") != chosen.role:
            wanted = {n for k in ("ports_all", "ports_any") for n in chosen.when.get(k, [])}
            if leaned := sorted(marked & wanted):
                d["role_unconfirmed_ports"] = leaned


def _unconfirmed_ports(device: dict, when: dict, critical: bool) -> list[int]:
    """The unconfirmed ports a finding on `device` rests on (UNCONF-MARK-1), [] when the rule matches
    without them: the ports its own port condition (ports_all / ports_any) leans on, plus, for a rule
    on the role (`role_in`), the ports the device's role rests on (assign_roles, laptop U-1). A
    finding that rests on other evidence, or on confirmed ports and a confirmed role, is not marked."""
    marked = {p["port"] for p in device["ports"] if p.get("unconfirmed")}
    if not marked:
        return []
    found: set[int] = set()
    if any(k in when for k in ("ports_all", "ports_any")) and not matches(_confirmed_only(device),
                                                                          when, critical):
        found |= marked & {n for k in ("ports_all", "ports_any") for n in when.get(k, [])}
    if "role_in" in when and device.get("role") in when["role_in"]:
        found |= set(device.get("role_unconfirmed_ports") or ())
    return sorted(found)


def evaluate(devices: list[dict], rules: list[Rule]) -> list[dict]:
    findings = []
    for rule in rules:
        critical = rule.severity == "critical"
        hits = []
        for d in devices:
            if matches(d, rule.when, critical):
                hit = {"id": d["id"], "name": (_names(d) or [""])[0]}
                if unconfirmed := _unconfirmed_ports(d, rule.when, critical):
                    hit["unconfirmed_ports"] = unconfirmed
                hits.append(hit)
        if hits:
            finding = {"rule": rule.id, "severity": rule.severity, "title": rule.title,
                       "action": rule.action, "devices": hits}
            if marked := sorted({n for h in hits for n in h.get("unconfirmed_ports", [])}):
                finding["unconfirmed_ports"] = marked
            findings.append(finding)
    return sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))
