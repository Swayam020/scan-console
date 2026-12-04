"""rules.yml -> device roles and findings. Deterministic: roles and rules are data, not code.
A malformed entry, or a whole document that is not a mapping, is reported in RuleSet.errors and
skipped; it never raises.
load_layers() puts an optional per-site rules.yml on top of the product default (spec §8b).

`fragile:` (Z0.2 auto-fragile) is a third list: signatures the classifier (scanengine/autofragile.py)
tests every device against after the ports stage, any-match, never first-match. Its problems go to
RuleSet.fragile_errors as well as errors, because the classifier refuses to run on any of them
(fail closed). A site may add signatures; disabling, replacing or re-using a built-in id is an error.

`fragile_tiers:` (NEXT 343, FRAGILE-TIERS-1N, spec v6 §1.2) is built in only: what each built-in signature earns, read by
scanengine/tiers.py for the guard. A site rules.yml that names the key at all is a fragile error (classification stops and
fails closed). A built-in table that does not name every loaded built-in signature exactly once with a known class goes to
RuleSet.tier_errors (and errors) and is withheld (`tiers` None: no device gets a tier); it never stops classification.
Because tier errors are also in `errors`, every reader of `errors` shows them too (findings.json rule_errors, the analyst's
rule-error line, the console's held-versions check): cautious and visible; the shipped table is pinned clean by a test."""
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanengine import devname
from scanengine.inventory import agent_active, agent_status
from scanengine.vulnkb.model import BANNER_ONLY, POSSIBLE_STATUSES

CONDITIONS = {"ports_all", "ports_any", "name_regex", "vendor_regex", "product_regex",
              "role_in", "wazuh", "wazuh_status", "smb_signing", "smbv1", "smb_dc", "tls_ids_any",
              "tls_severity_at_least", "ssh_fail", "vuln_kev", "vuln_epss_min", "vuln_confidence_in",
              "hypervisor_esxi"}
# NEXT 315: a role rule may also say which ports must NOT be open (a network maker's SSH box that also answers on a server
# port is a server). Role rules only: a finding's unconfirmed-port marking reads positive port conditions alone.
# NEXT 332 (pen 1 Dec): an iPhone or iPad is confirmed by its port shape and its card, which needs `ports_only` (every open port,
# any protocol, is in the list, as likely-roles reads it and every role-rule port condition does; none open holds; a fragile
# signature's ports_only reads TCP only, rules._fragile_facts) and `mac_private` (true:
# the device has a MAC and every one has the locally administered bit, likely_roles' own reading). Role rules only, as
# ports_none: a finding's unconfirmed-port marking reads positive port conditions alone.
# NEXT 494 r1: vendor_not_regex (the maker is not one of these) is a role-rule condition too, used to keep the Hyper-V
# rule off network-maker cards (a labelling choice). What keeps NEXT 343's tiers as on base (tiers.py:284) is the rule
# ORDER: the windows rule sits after both network-device rules, which are the only role those tiers read.
ROLE_ONLY = ("ports_none", "ports_only", "mac_private", "vendor_not_regex")
ROLE_CONDITIONS = CONDITIONS | set(ROLE_ONLY)
# The vulns step's rows (device["vulns"], scanengine/vulns.py): every vuln_* condition in a rule
# must hold on ONE row. A device the step never looked up has no "vulns" key and matches none.
VULN_KEYS = ("vuln_kev", "vuln_epss_min", "vuln_confidence_in")
VULN_CONFIDENCES = ("banner", "distro", "authenticated")
BANNER_NOT_CRITICAL = ("banner alone never makes a critical or a high: drop banner from "
                       "vuln_confidence_in")
# VULN-ACCURACY-29N (Swayam 29 Nov): no device reads critical or high from banner-only evidence
BANNER_CAPPED = ("critical", "high")
SEVERITIES = ("critical", "high", "medium", "low", "info")
RULE_KEYS = ("id", "severity", "title", "when", "action")
REGEX_KEYS = ("name_regex", "vendor_regex", "vendor_not_regex", "product_regex")
WAZUH_STATES = ("present", "absent")      # an ACTIVE agent or not: what "monitored" means
# wazuh_status: which state exactly — the register's connection statuses, or no agent registered
WAZUH_STATUSES = ("active", "disconnected", "never_connected", "pending", "absent", "unknown")   # unknown: NEXT 429 O2
SMB_SIGNING_STATES = ("required", "not-required")   # what inventory.smb_signing can report
SMBV1_STATES = ("enabled", "disabled")              # from the smb stage (NetExec)
TLS_SEVERITIES = ("low", "medium", "high", "critical")   # testssl.sh's, lower-cased, in order
NOT_A_MAPPING = "must be a mapping"                 # a file whose whole document is a list or text
# fragile signatures: only what is known once the ports stage is done (ports.json, hosts.json's
# MAC and ping TTL). Every other condition (names, products, roles, smb, tls, ssh, wazuh, vulns) is
# known only later, so a signature that names one is an error, not a signature that never fires.
FRAGILE_CONDITIONS = {"ports_all", "ports_any", "ports_only", "ports_none", "on_link",
                      "ttl_family", "vendor_regex", "vendor_not_regex"}
FRAGILE_KEYS = ("id", "when", "list_ports")
VENDOR_KEYS = ("vendor_regex", "vendor_not_regex")
TTL_FAMILIES = ("unix-like", "windows", "network-device")    # stages/discover.py ttl_family
# NEXT 343 (spec v6 §1.3): what a built-in signature earns, by class; scanengine/tiers.py gives each its meaning. A closed
# list: any other value is a tier error. embedded / truly_fragile: that tier. printer: embedded only with a confirmed 9100 or
# 515 or a printer-maker card. network: infrastructure only when the built-in first-match role is network-device.
# hypervisor: infrastructure only with the guard's own hypervisor-read record. ot_medical: leave_alone (truly_fragile under
# the site's fragile_ot_light). nothing: neutral.
TIER_CLASSES = ("embedded", "truly_fragile", "printer", "network", "hypervisor", "ot_medical", "nothing")
TIERS_KEY = "fragile_tiers"
SITE_TIERS = (f"{TIERS_KEY} is built in only: a site rules.yml may not set how a fragile device is tiered, so the "
              "classifier does not run on this file (every host with an open port is fragile) and no tier is planned")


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


@dataclass(frozen=True)
class FragileSig:
    """One auto-fragile signature. `builtin`: from config/rules.yml, not a site layer. `list_ports`:
    whether its ports_any / ports_all ports join the ports stage's extra list (built-in only; the
    embedded rows' ports are in every profile's top-N list already)."""
    id: str
    when: dict
    builtin: bool
    list_ports: bool = True


@dataclass
class RuleSet:
    roles: list[RoleRule] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    fragile: list[FragileSig] = field(default_factory=list)
    fragile_errors: list[str] = field(default_factory=list)   # also in errors; any one stops classify
    # NEXT 343: the built-in `fragile_tiers:` table {signature id: class}, None when absent or withheld (tier_errors)
    tiers: dict[str, str] | None = None
    tier_errors: list[str] = field(default_factory=list)      # also in errors; any one withholds the table
    site: bool = False          # a site layer was put on top (load_layers with a site file): tiers.py refuses such a set

    def fragile_error(self, text: str) -> None:
        self.errors.append(text)
        self.fragile_errors.append(text)

    def tier_error(self, text: str) -> None:
        self.errors.append(text)
        self.tier_errors.append(text)


def _is_ports(value) -> bool:
    return bool(value) and isinstance(value, list) \
        and all(type(p) is int and 1 <= p <= 65535 for p in value)


def _is_names(value) -> bool:
    return bool(value) and isinstance(value, list) and all(isinstance(x, str) for x in value)


def _check_when(when, allowed=CONDITIONS) -> str | None:
    if not isinstance(when, dict) or not when:
        return "when must be a non-empty mapping"
    for key in ROLE_ONLY:
        if key in when and key not in allowed:
            return f"{key} is a role-rule condition only"
    unknown = sorted(set(when) - allowed)
    if unknown:
        return f"unknown condition {unknown[0]!r}"
    for key in ("ports_all", "ports_any", "ports_none", "ports_only"):
        if key in when and not _is_ports(when[key]):
            return f"{key} must be a non-empty list of ports 1-65535"
    if "mac_private" in when and when["mac_private"] is not True:
        return "mac_private must be true"
    for key in REGEX_KEYS:
        if key in when:
            # NEXT 494 r1: vendor_not_regex may be a list of regexes, all of which must fail to match (the
            # network-maker and Cisco/Netgear lists stay separate so neither is copied and can drift).
            values = when[key] if key == "vendor_not_regex" and isinstance(when[key], list) else [when[key]]
            if not values or not all(isinstance(v, str) for v in values):
                return f"{key} must be a string" + (" or a list of strings" if key == "vendor_not_regex" else "")
            for value in values:
                try:
                    re.compile(value)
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
    if "hypervisor_esxi" in when and type(when["hypervisor_esxi"]) is not bool:
        return "hypervisor_esxi must be true or false"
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


def _check_fragile_when(when) -> str | None:
    if not isinstance(when, dict) or not when:
        return "when must be a non-empty mapping"
    for key in when:
        if key not in FRAGILE_CONDITIONS:
            return (f"condition {key!r} is not known before the ports stage" if key in CONDITIONS
                    else f"unknown condition {key!r}")
    for key in ("ports_all", "ports_any", "ports_only", "ports_none"):
        if key in when and not _is_ports(when[key]):
            return f"{key} must be a non-empty list of ports 1-65535"
    for key in VENDOR_KEYS:
        if key in when:
            if not isinstance(when[key], str):
                return f"{key} must be a string"
            try:
                re.compile(when[key])
            except re.error as exc:
                return f"{key}: {exc}"
    if "on_link" in when and type(when["on_link"]) is not bool:
        return "on_link must be true or false"
    if when.get("on_link") is False and any(k in when for k in VENDOR_KEYS):
        return "a vendor condition needs the network card's maker, which only on_link has"
    if "ttl_family" in when:
        want = when["ttl_family"]
        values = want if isinstance(want, list) else [want]
        if not values or not all(isinstance(v, str) and v in TTL_FAMILIES for v in values):
            return f"ttl_family must be one of {', '.join(TTL_FAMILIES)}, or a list of them"
    return None


def _check_fragile(item) -> str | None:
    if not isinstance(item, dict):
        return "must be a mapping"
    unknown = sorted(set(item) - set(FRAGILE_KEYS), key=str)
    if unknown:
        return f"unknown key {unknown[0]!r}"
    if not isinstance(item.get("id"), str) or not item["id"].strip():
        return "id is required"
    if "list_ports" in item and type(item["list_ports"]) is not bool:
        return "list_ports must be true or false"
    return _check_fragile_when(item.get("when"))


def _parse_fragile(raw: dict, rs: RuleSet, builtin: bool) -> None:
    items = raw.get("fragile")
    if items is None:
        return
    if not isinstance(items, list):
        rs.fragile_error("fragile must be a list of signatures")
        return
    seen = set()
    for i, item in enumerate(items):
        problem = _check_fragile(item)
        if not problem and item["id"] in seen:
            problem = f"duplicate signature id {item['id']!r}"
        if problem:
            name = item.get("id", "?") if isinstance(item, dict) else "?"
            rs.fragile_error(f"fragile[{i}] ({name}): {problem}")
            continue
        seen.add(item["id"])
        rs.fragile.append(FragileSig(item["id"], item["when"], builtin,
                                     item.get("list_ports", True)))


def _parse_tiers(raw: dict, rs: RuleSet, builtin: bool) -> None:
    """NEXT 343: the key in a site file is a fragile error, whatever its value. In the built-in file: a mapping naming
    exactly the loaded built-in signatures, each once, with a TIER_CLASSES value; anything else is a tier error and no
    table. Called after _parse_fragile, so a signature that failed to load leaves its row unmatched (no table)."""
    if TIERS_KEY not in raw:
        return
    if not builtin:
        rs.fragile_error(SITE_TIERS)
        return
    table = raw[TIERS_KEY]
    if not isinstance(table, dict) or not table:
        rs.tier_error(f"{TIERS_KEY} must be a non-empty mapping of signature id to class")
        return
    problems = []
    for sig, cls in table.items():
        if not isinstance(sig, str) or not isinstance(cls, str) or cls not in TIER_CLASSES:
            problems.append(f"{TIERS_KEY}: {sig!r}: the class must be one of {', '.join(TIER_CLASSES)}, not {cls!r}")
    loaded = [s.id for s in rs.fragile if s.builtin]
    named = [k for k in table if isinstance(k, str)]
    problems += [f"{TIERS_KEY}: {k!r} is not a loaded built-in signature" for k in named if k not in loaded]
    problems += [f"{TIERS_KEY}: built-in signature {k!r} has no row" for k in loaded if k not in table]
    for problem in problems:
        rs.tier_error(problem)
    if not problems:
        rs.tiers = dict(table)


def _parse(raw: dict, builtin: bool = True) -> RuleSet:
    rs = RuleSet()
    _parse_fragile(raw, rs, builtin)
    _parse_tiers(raw, rs, builtin)
    for i, item in enumerate(raw.get("roles") or []):
        problem = ("must be a mapping" if not isinstance(item, dict)
                   else "role is required" if not item.get("role") else _check_when(item.get("when"), ROLE_CONDITIONS))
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
        if not problem and item["severity"] in BANNER_CAPPED \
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
        problem = f"{Path(path).name}: {NOT_A_MAPPING}"
        return RuleSet(errors=[problem], fragile_errors=[problem])
    return _parse(raw)


def load_layers(default: Path, site: Path | None) -> RuleSet:
    """config/rules.yml as the product default with an optional site rules.yml on top (spec §8b).

    Roles: site roles first, so they win. Rules: the defaults minus anything named in the site's
    `disable`, then each site rule replaces the default rule of the same id in its position or is
    appended. Site problems are reported after the default ones, prefixed `site: `.

    Fragile signatures: the defaults, then the site's after them. A site entry that re-uses a
    built-in id, and a `disable` that names one, are errors (fragile_errors): a site adds
    signatures and never takes one away. A site file that is not a mapping, one that is not YAML
    at all (Z2 review finding 6) or cannot be read (gone, a folder, no permission, not UTF-8), or a
    `disable` that is not a list, is one too: whatever it meant
    cannot be read, so the classifier must not run. Such a file is the product layer alone, plus
    that error, as a file that is not a mapping always was."""
    base = load(default)
    if site is None:
        return base
    try:
        site_raw = yaml.safe_load(Path(site).read_text()) or {}
        problem = None if isinstance(site_raw, dict) else f"site: {Path(site).name}: {NOT_A_MAPPING}"
    except yaml.YAMLError as exc:             # not YAML: fail closed, never a crash
        problem = f"site: {Path(site).name}: not YAML: {' '.join(str(exc).split())}"
    except (OSError, UnicodeDecodeError) as exc:     # gone, a folder, unreadable, not UTF-8
        problem = f"site: {Path(site).name}: unreadable: {type(exc).__name__}: {exc}"
    if problem is not None:                   # a list, a string, a number, not YAML: holds nothing
        return RuleSet(roles=list(base.roles), rules=list(base.rules),
                       errors=[*base.errors, problem], fragile=list(base.fragile),
                       fragile_errors=[*base.fragile_errors, problem],
                       tiers=base.tiers, tier_errors=list(base.tier_errors), site=True)
    top = _parse(site_raw, builtin=False)
    rs = RuleSet(roles=[*top.roles, *base.roles], rules=list(base.rules),
                 errors=[*base.errors, *(f"site: {e}" for e in top.errors)],
                 fragile=list(base.fragile),
                 fragile_errors=[*base.fragile_errors, *(f"site: {e}" for e in top.fragile_errors)],
                 tiers=base.tiers, tier_errors=list(base.tier_errors), site=True)
    builtin_ids = {s.id for s in base.fragile}
    for sig in top.fragile:
        if sig.id in builtin_ids:
            rs.fragile_error(f"site: fragile: {sig.id!r} is a built-in signature id: a site may add "
                             "signatures, never replace one")
        else:
            rs.fragile.append(sig)
    disable = site_raw.get("disable") or []
    if not isinstance(disable, list) or not all(isinstance(x, str) for x in disable):
        rs.fragile_error("site: disable must be a list of rule ids")
        disable = []
    for rule_id in disable:
        if rule_id in builtin_ids:
            rs.fragile_error(f"site: disable: {rule_id!r} is a built-in fragile signature and "
                             "cannot be disabled")
        elif not any(r.id == rule_id for r in rs.rules):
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
    if row.get("status") in POSSIBLE_STATUSES and row.get("status") != BANNER_ONLY:
        return False                      # unverified, client-side or disputed: no rule fires
    if critical and confidence not in ("distro", "authenticated"):
        return False                      # a banner (or unverified) row never makes a critical/high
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


def _macs_private(device: dict) -> bool:
    """mac_private (NEXT 332): the device has a MAC and every one is locally administered, read exactly as
    likely_roles reads it (one rule for both; imported here, since likely_roles imports this module)."""
    from scanengine.likely_roles import _bare, _private
    macs = [_bare(m) for m in device.get("macs") or [] if isinstance(m, str) and m]
    return bool(macs) and all(_private(m) for m in macs)


def matches(device: dict, when: dict, critical: bool = False) -> bool:
    """critical: the rule is a critical or a high one (BANNER_CAPPED), so banner-confidence vuln
    rows do not count."""
    open_ports = {p["port"] for p in device["ports"]}
    if any(k in when for k in VULN_KEYS) and not _vulns_match(device, when, critical):
        return False
    for key, want in when.items():
        if key in VULN_KEYS:
            continue
        ok = {
            "ports_all": lambda: set(want) <= open_ports,
            "ports_any": lambda: bool(set(want) & open_ports),
            "ports_none": lambda: not set(want) & open_ports,           # NEXT 315: role rules only (_check_when)
            "ports_only": lambda: open_ports <= set(want),               # NEXT 332: role rules only
            "mac_private": lambda: _macs_private(device),               # NEXT 332: role rules only
            "name_regex": lambda: any(re.search(want, n) for n in _names(device)),
            "vendor_regex": lambda: bool(re.search(want, device["vendor"] or "")),
            # NEXT 494 r1: role rules only (ROLE_ONLY). No vendor at all is not a network-maker card, so the
            # negative holds (the positive vendor_regex is what a maker rule needs).
            "vendor_not_regex": lambda want=want: not any(re.search(w, device["vendor"] or "")
                                                          for w in (want if isinstance(want, list) else [want])),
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
            # HYPERVISOR-CHECK-30N: the one hypervisor read confirmed a VMware ESXi host (apiType HostAgent)
            "hypervisor_esxi": lambda: is_esxi(device) is want,
        }[key]()
        if not ok:
            return False
    return True


# vim.AboutInfo productLineId values that are ESXi (plan v4 §2, R17); HostAgent alone also answers for Workstation
# (ws) and GSX, which must never read the ESXi wording (review caa86a41 M1)
ESXI_PRODUCT_LINES = frozenset({"embeddedEsx", "esx", "esxio"})


def is_esxi(device: dict) -> bool:
    """True only when the device's hypervisor read is confirmed with apiType HostAgent AND an ESXi productLineId
    (ESXI_PRODUCT_LINES): an ESXi host's own answer."""
    hv = device.get("hypervisor")
    return (isinstance(hv, dict) and hv.get("verdict") == "confirmed" and isinstance(hv.get("product"), dict)
            and hv["product"].get("api_type") == "HostAgent"
            and hv["product"].get("product_line") in ESXI_PRODUCT_LINES)


def _confirmed_only(device: dict) -> dict:
    return {**device, "ports": [p for p in device["ports"] if not p.get("unconfirmed")]}


def _tcp_open(device: dict) -> set[int]:
    """The open ports a signature reads: every one but a UDP port (the signatures are TCP; RZ-3)."""
    return {p["port"] for p in device["ports"] if p.get("proto") != "udp"}


def _fragile_facts(device: dict, when: dict, confirmed: bool = False) -> list[str] | None:
    """The facts that make `device` match `when`, one per condition in its order; None when one
    fails. Port and TTL conditions read every host. A vendor condition reads the network card's
    maker, which only an on-link host (one with a MAC) has: off-link neither form of it holds.
    On-link, an empty maker is an unknown one. `confirmed`: `device` holds its confirmed ports only
    (fragile_hit's first pass), so a ports_only fact says "confirmed open" (NEXT 386)."""
    open_ports = _tcp_open(device)
    on_link = bool(device.get("macs"))
    vendor = device.get("vendor") or ""
    # every member address's ping family (autofragile adds `ttl_families`); a device built
    # without it has the one inventory kept
    families = set(device.get("ttl_families", [device.get("os_family_guess")])) - {None}
    facts = []
    for key, want in when.items():
        if key == "ports_any":
            hit = sorted(set(want) & open_ports)
            if not hit:
                return None
            facts.append(f"TCP {', '.join(map(str, hit))} open")
        elif key == "ports_all":
            if not set(want) <= open_ports:
                return None
            facts.append(f"TCP {' + '.join(map(str, want))} open")
        elif key == "ports_only":
            if not open_ports <= set(want):
                return None
            # NEXT 386: the first pass read the confirmed ports only, and quick never asks most ports, so it says
            # "confirmed"; the second pass (every port seen) keeps the plain words and gets "(an unconfirmed port counts)"
            seen = "confirmed open" if confirmed else "open"
            facts.append(f"only TCP {', '.join(map(str, sorted(open_ports)))} {seen}" if open_ports
                         else f"no TCP port {seen}")
        elif key == "ports_none":
            # RZ-9: only a confirmed port removes a mark, in both of fragile_hit's views. An unconfirmed
            # one never does, even when a positive condition (network-bgp's 179) holds only on the full
            # set (NEXT 339, review 09e37174 MUST-FIX 1: 179 and 6443 both unconfirmed stay fragile)
            if set(want) & _tcp_open(_confirmed_only(device)):
                return None
            # NEXT 376: only the confirmed ports were read, and a run may never have asked these (quick, full without naabu)
            facts.append(f"no confirmed TCP {', '.join(map(str, want))} open")
        elif key == "on_link":
            if on_link is not want:
                return None
            facts.append("on the local network" if on_link else "not on the local network")
        elif key == "ttl_family":
            hit = sorted(families & set(want if isinstance(want, list) else [want]))
            if not hit:
                return None                       # no ping reply: no TTL condition holds
            facts.append(f"ping TTL family {', '.join(hit)}")
        elif key == "vendor_regex":
            if not on_link or not re.search(want, vendor):
                return None
            facts.append(f"network card maker {vendor!r}")
        elif key == "vendor_not_regex":
            if not on_link or re.search(want, vendor):
                return None
            facts.append(f"network card maker {vendor or 'unknown'!r} is not a known PC or "
                         "server maker")
        else:
            raise KeyError(f"not a fragile condition: {key!r}")    # the loader lets none through
    return facts


def fragile_hit(device: dict, when: dict) -> str | None:
    """Why `device` matches one fragile signature's `when`, or None. It matches on its confirmed
    ports alone or on all of them, unconfirmed ones included (an unconfirmed port counts): a subset
    or absence condition (ports_only, ports_none) can hold on the first and fail on the second."""
    facts = _fragile_facts(_confirmed_only(device), when, confirmed=True)
    if facts is not None:
        return "; ".join(facts)
    facts = _fragile_facts(device, when)
    if facts is None:
        return None
    return "; ".join(facts) + " (an unconfirmed port counts)"


def assign_roles(devices: list[dict], roles: list[RoleRule]) -> None:
    """First match wins. Each device is also judged on its confirmed ports alone (UNCONF-MARK-1,
    laptop U-1): when that gives another role, `role_confirmed` keeps it and `role_unconfirmed_ports`
    the unconfirmed ports the chosen rule leans on. The two can differ only because of an unconfirmed port (an
    unconfirmed port has no product): one a positive condition (ports_all / ports_any) of the chosen rule reads, or one a
    role rule's ports_none (NEXT 315) refuses or its ports_only (NEXT 332) leaves out, so the rule the confirmed ports alone
    would give is passed over. The full set
    chooses, so an unconfirmed server port keeps a box a server. Both passes see the device as it came in
    (tpm3 review I-1d), never the role this pass sets."""
    for d in devices:
        d.pop("role_unconfirmed_ports", None)
        d.pop("role_confirmed", None)
        plain = _confirmed_only(d)
        at, chosen = next(((i, r) for i, r in enumerate(roles) if matches(d, r.when)), (len(roles), None))
        d["role"] = chosen.role if chosen is not None else "unknown"
        marked = {p["port"] for p in d["ports"] if p.get("unconfirmed")}
        if chosen is None or not marked:
            continue
        plain_at, plain_rule = next(((i, r) for i, r in enumerate(roles) if matches(plain, r.when)), (len(roles), None))
        plain_role = plain_rule.role if plain_rule is not None else "unknown"
        if plain_role != chosen.role:
            wanted = {n for k in ("ports_all", "ports_any") for n in chosen.when.get(k, [])}
            if plain_at < at:                   # review 445296d0 SHOULD-1: only a rule ahead of the chosen one was passed over
                wanted |= set(plain_rule.when.get("ports_none", []))
            d["role_confirmed"] = plain_role
            # `or sorted(marked)`: a defensive fallback that marks every unconfirmed port rather than
            # none. With today's shipped rules it is not reached: the confirmed copy can differ only through a
            # ports_all / ports_any port of the chosen rule, a ports_none port of the passed-over one, or (NEXT 332)
            # a port outside the passed-over one's ports_only, which today's later port rules all read (22, 445,
            # 3389) (an unconfirmed port has no product and no vuln rows). It is reached when a later rule needs no
            # port: windows' product rule on a for_Windows product on 62078 or 49152 (not seen), or a site rule
            # leaning only on 62078 or 49152 after apple-mobile; every unconfirmed port is then marked.
            d["role_unconfirmed_ports"] = sorted(marked & wanted) or sorted(marked)


def _plain(device: dict) -> dict:
    """The device as its confirmed evidence alone shows it: confirmed ports and the confirmed role."""
    return {**_confirmed_only(device), "role": device.get("role_confirmed", device.get("role"))}


def _unconfirmed_ports(device: dict, when: dict, critical: bool) -> list[int]:
    """The unconfirmed ports a hit on `device` rests on (UNCONF-MARK-1), [] when its confirmed
    evidence alone matches the rule (exact: tpm3 review I-1a). Otherwise the ports the rule's own
    port condition leans on, plus, for a rule on the role, the ports the role rests on (U-1)."""
    marked = {p["port"] for p in device["ports"] if p.get("unconfirmed")}
    if not marked or matches(_plain(device), when, critical):
        return []
    leaned = marked & {n for k in ("ports_all", "ports_any") for n in when.get(k, [])}
    # the role's ports count only when the confirmed role would fail role_in (tpm3 re-review minor 2).
    # Caveat (tpm4 review minor 1, NEXT 45): a site rule whose own unconfirmed port moves the
    # confirmed ports to a third role outside role_in still rests on the role's ports too; the hit
    # stays marked, but the list names only the rule's own port. No shipped rule can do this.
    if "role_in" in when and device.get("role_confirmed", device.get("role")) not in when["role_in"]:
        leaned |= set(device.get("role_unconfirmed_ports") or ())
    # `or sorted(marked)`: defensive, as in assign_roles; not reached with today's conditions (the
    # confirmed copy fails only on a port condition or on role_in, and each case fills `leaned`)
    return sorted(leaned) or sorted(marked)


def evaluate(devices: list[dict], rules: list[Rule]) -> list[dict]:
    """One finding per rule over the devices that match it. A device matches on its full evidence
    or on its confirmed evidence alone (ROLE-BOTH-1, Swayam 23 Nov): an unconfirmed port that moves
    a device to another role never removes the finding its confirmed role gives; a hit that needs an
    unconfirmed port is marked with it."""
    findings = []
    for rule in rules:
        critical = rule.severity in BANNER_CAPPED
        hits = []
        for d in devices:
            if matches(d, rule.when, critical) or ("role_confirmed" in d
                                                   and matches(_plain(d), rule.when, critical)):
                hit = {"id": d["id"], "name": devname.best_name(d)}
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
