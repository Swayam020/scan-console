"""NEXT 270 step 1 (Swayam 30 Nov): what a device no role rule named is likely to be, from data the scan already holds.

The rules are config/likely-roles.yml (data, a source per rule, first match wins). A device whose `role` is "unknown" gets
`role_likely`: {rule, label, why, source}; any other device has none. `role` is never touched: every count, filter, finding rule,
the fragile set and the probe plan keep reading it, so the guess is a label and nothing else (it is assigned in analyse, after
every probe). A table that will not load gives no guess at all (fails closed) and says why in its errors."""
from __future__ import annotations

import re
import ipaddress
from dataclasses import dataclass
from pathlib import Path

import yaml

from scanengine import rules as rules_mod

CONDITIONS = {"ports_any", "ports_all", "ports_none", "ports_only", "vendor_any", "mac_private", "mac_prefix_none",
              # NEXT 494 r1 (D2): names the tls stage already read (inventory names.tls, from nmap's ssl-cert) and the
              # web stage's Server header (inventory http[].webserver). Both are scan data, never a probe of their own.
              "tls_name_none", "web_server_regex"}
_PORT_LISTS = ("ports_any", "ports_all", "ports_none", "ports_only")
_TEXT_LISTS = ("tls_name_none",)
_REGEX_CONDS = ("web_server_regex",)
# S4 (review dd80035e, pen 30 Nov) and round 6d0ce384 item 5: a rule with no positive port condition (no ports_any, no
# ports_all: the maker alone, the maker with ports_none, a private MAC) never labels a device the scanner judged fragile; it
# names no service the device offers, and its guess would sit on the Scope page's fragile list against that judgement
PORT_HINTS = {"ports_any", "ports_all"}


@dataclass(frozen=True)
class LikelyRule:
    id: str
    label: str
    why: str
    source: str
    when: dict
    fragile_ok: tuple = ()     # NEXT 300: auto-fragile signature ids under which this maker-only rule may label a fragile device


def _check(item) -> str | None:
    if not isinstance(item, dict):
        return "an entry must be a mapping"
    for key in ("id", "label", "why", "source"):
        if not isinstance(item.get(key), str) or not item[key].strip():
            return f"{key} is required"
    when = item.get("when")
    if not isinstance(when, dict) or not when:
        return "when must be a non-empty mapping"
    unknown = sorted(set(when) - CONDITIONS)
    if unknown:
        return f"unknown condition(s): {', '.join(unknown)}"
    for key in _PORT_LISTS:
        if key in when and not (isinstance(when[key], list) and all(type(p) is int for p in when[key])):
            return f"{key} must be a list of port numbers"
    for key in ("vendor_any", "mac_prefix_none", *_TEXT_LISTS):
        if key in when and not (isinstance(when[key], list) and when[key] and all(isinstance(w, str) and w for w in when[key])):
            return f"{key} must be a list of words"
    for key in _REGEX_CONDS:
        if key in when:
            if not isinstance(when[key], str):
                return f"{key} must be a string"
            try:
                re.compile(when[key])
            except re.error as exc:
                return f"{key}: {exc}"
    if "mac_private" in when and when["mac_private"] is not True:
        return "mac_private must be true"
    if "fragile_ok" in item:
        ok = item["fragile_ok"]
        if not (isinstance(ok, list) and ok and all(isinstance(w, str) and w for w in ok)):
            return "fragile_ok must be a list of words"
        if not _maker_only(when):
            return "fragile_ok only on a rule with no positive port condition"
    return None


def load(path: Path) -> tuple[list[LikelyRule], list[str]]:
    """The table's rules and the entries it refused. No file: no rules and no error. A file that will not parse: no rules."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return [], []
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [], [f"{Path(path).name}: not valid YAML ({exc.__class__.__name__}); no likely roles"]
    items = data.get("likely") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return [], [f"{Path(path).name}: no `likely:` list; no likely roles"]
    rules, errors, seen = [], [], set()
    known = None
    for n, item in enumerate(items, 1):
        why = _check(item) or (f"id {item['id']!r} repeats" if item["id"] in seen else None)
        if not why and item.get("fragile_ok"):
            if known is None:
                known = _signature_ids(Path(path).parent / "rules.yml")
            bad = [x for x in item["fragile_ok"] if x not in known]
            why = f"fragile_ok names no fragile signature of rules.yml: {bad[0]!r}" if bad else None
        if why:
            errors.append(f"{Path(path).name} entry {n}: {why}")
            continue
        seen.add(item["id"])
        rules.append(LikelyRule(item["id"], item["label"].strip(), item["why"].strip(), item["source"].strip(), dict(item["when"]),
                                tuple(item.get("fragile_ok") or ())))
    return rules, errors


def _signature_ids(rules_yml: Path) -> frozenset:
    """NEXT 300 r3 (pen DECIDE-NIGHT-30N item 5, review 6c31d070 N2): the fragile signature ids of the product rules.yml beside the
    table, which `fragile_ok` may name; an id outside them refuses the entry (never a silent no-op). Unreadable: none (fails closed)."""
    try:
        return frozenset(s.id for s in rules_mod.load(rules_yml).fragile)
    except Exception:  # broad: an unreadable fragile table fails closed to none
        return frozenset()


def _bare(mac: str) -> str | None:
    """A MAC as 12 lower-case hex digits (colons, dashes or none: round 6d0ce384 item 6), else None (a dotted or torn MAC)."""
    hexed = mac.replace(":", "").replace("-", "").lower()
    return hexed if len(hexed) == 12 and all(c in "0123456789abcdef" for c in hexed) else None


def _private(hexed: str | None) -> bool:
    return hexed is not None and bool(int(hexed[1], 16) & 2)


def _bare_prefix(prefix: str) -> str:
    return prefix.replace(":", "").replace("-", "").lower()


_VENDOR_RE: dict = {}


def _vendor_re(word: str):
    """The vendor_any pattern for one table word, compiled once (NEXT 275 RED 12: the feed runs the table per done stage)."""
    pat = _VENDOR_RE.get(word)
    if pat is None:
        pat = _VENDOR_RE[word] = re.compile(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", re.IGNORECASE)
    return pat


def _tls_names(device: dict) -> list[str]:
    """NEXT 494 r1: the certificate names inventory.tls_names read from nmap's ssl-cert script output (names.tls)."""
    names = device.get("names")
    raw = names.get("tls") if isinstance(names, dict) else None
    return [x for x in raw if isinstance(x, str)] if isinstance(raw, list) else []


def _web_servers(device: dict) -> list[str]:
    """NEXT 494 r1: the Server headers httpx already read (inventory http[].webserver)."""
    rows = device.get("http")
    return [r["webserver"] for r in rows if isinstance(r, dict) and isinstance(r.get("webserver"), str)] \
        if isinstance(rows, list) else []


def _any_word(words: list[str], texts: list[str]) -> bool:
    """A whole word (case-insensitive), the vendor_any reading, in any of the device's texts."""
    return any(_vendor_re(word).search(text) for word in words for text in texts)


def matches(device: dict, when: dict) -> bool:
    ports = {p.get("port") for p in device.get("ports") or [] if isinstance(p, dict) and type(p.get("port")) is int}
    macs = [_bare(m) for m in device.get("macs") or [] if isinstance(m, str) and m]   # once, before every check
    vendor = device.get("vendor") if isinstance(device.get("vendor"), str) else ""
    checks = {
        "ports_any": lambda w: bool(ports & set(w)),
        "ports_all": lambda w: set(w) <= ports,
        "ports_none": lambda w: not ports & set(w),
        "ports_only": lambda w: ports <= set(w),
        "vendor_any": lambda w: any(_vendor_re(x).search(vendor) for x in w),
        "mac_private": lambda _w: bool(macs) and all(_private(m) for m in macs),
        # a MAC that is not 12 hex digits matches no prefix; mac_private already fails on it
        "mac_prefix_none": lambda w: not any(m is not None and m.startswith(_bare_prefix(x)) for m in macs for x in w),
        "tls_name_none": lambda w: not _any_word(w, _tls_names(device)),
        "web_server_regex": lambda w: any(re.search(w, s) for s in _web_servers(device)),
    }
    return all(checks[k](v) for k, v in when.items())


def _maker_only(when: dict) -> bool:
    """S4: no positive port condition (PORT_HINTS), so the rule names no service the device offers."""
    return not PORT_HINTS & set(when)


def _lift_ok(device: dict, ok: tuple, auto_fragile, site_fragile) -> bool:
    """NEXT 300: whether a maker-only rule with `fragile_ok` may label this fragile device. Only when EVERY one of its addresses
    (1) is on no network of the site's own fragile list (review 6c31d070 B1: autofragile.classify judges site-listed addresses too,
    so an auto entry alone does not mean the scanner's reason is the only one; the site's list wins, as report.fragile_reason) and
    (2) has an auto_fragile entry whose `signatures` (or an older entry's lone `signature`) meet `ok` (per address, review N1).
    `site_fragile` None (the site's list could not be read) or anything missing or odd: False (S4 holds)."""
    ips = device.get("ips")
    if site_fragile is None or not isinstance(auto_fragile, dict) or not isinstance(ips, list) or not ips:
        return False
    try:
        nets = tuple(site_fragile)
    except TypeError:
        return False
    for ip in ips:
        try:
            addr = ipaddress.IPv4Address(ip)          # stdlib (red13: no scope code here); odd or not a string: S4
        except (ipaddress.AddressValueError, TypeError, ValueError):
            return False
        try:
            if any(addr in n for n in nets):
                return False
        except TypeError:
            return False
        e = auto_fragile.get(ip)
        if not isinstance(e, dict):
            return False
        sigs = e.get("signatures")
        if sigs is None and isinstance(e.get("signature"), str):
            sigs = [e["signature"]]
        if not isinstance(sigs, list) or not all(isinstance(x, str) for x in sigs) or not set(sigs) & set(ok):
            return False
    return True


def _likely_hit(device: dict, rules: list[LikelyRule], judged: bool, auto_fragile=None, site_fragile=None) -> LikelyRule | None:
    """The table's first match. A maker-only rule skips every device while the fragile judgement is not in place (NEXT 275
    ruling B: a maker guess never sits on a device the scanner has not judged), and a fragile device (S4) unless the rule's
    `fragile_ok` meets the scanner's own auto-fragile signatures of every address and no address is on the site's own fragile
    list (NEXT 300, _lift_ok: the label agrees with the judgement)."""
    fragile = device.get("fragile") is True
    ports = {p.get("port") for p in device.get("ports") or [] if isinstance(p, dict) and type(p.get("port")) is int}

    def allowed(r: LikelyRule) -> bool:
        if not _maker_only(r.when):
            return True
        if not judged:
            return False
        if not fragile:
            return True
        if not r.fragile_ok:
            return False
        return _lift_ok(device, r.fragile_ok, auto_fragile, site_fragile)
    return next((r for r in rules if allowed(r) and _ports_may(r.when, ports) and matches(device, r.when)), None)


def _ports_may(when: dict, ports: set) -> bool:
    """False when the rule's port conditions alone already fail on these open ports (each is one AND-ed condition of both
    matchers, so a rule this refuses cannot match); a cheap first test, NEXT 275 RED 12's time cap."""
    if "ports_any" in when and not ports & set(when["ports_any"]):
        return False
    if "ports_all" in when and not set(when["ports_all"]) <= ports:
        return False
    return not ("ports_none" in when and ports & set(when["ports_none"]))


def assign(devices: list[dict], rules: list[LikelyRule], *, judged: bool, auto_fragile=None, site_fragile=None) -> None:
    """`role_likely` on each device whose role is unknown (first matching rule), and on no other device. `judged` (required,
    no default: NEXT 275 review I4) is `fragile_judged(run.json)`: without the fragile judgement no maker-only rule labels
    anyone (a Stop in ports, a hand-off that raised, an import, a run from before Z0.2); port rules still label. `auto_fragile` is
    run.json's map and `site_fragile` the site's own fragile networks (Scope.fragile; NEXT 300: a rule's fragile_ok is checked
    against both; either None or odd: S4 as before)."""
    for d in devices:
        d.pop("role_likely", None)
        if (d.get("role") or "unknown") != "unknown":
            continue
        hit = _likely_hit(d, rules, judged, auto_fragile, site_fragile)
        if hit is not None:
            d["role_likely"] = {"rule": hit.id, "label": hit.label, "why": hit.why, "source": hit.source}


# -- NEXT 275: likely roles while a scan runs (spec briefs/next275/SPEC-4315224d-APPROVED.md) ------------------------------------
# Pure functions over the live build (inventory.build over the stage files written so far); feedview is the only caller.
# Tiers: T2 once ports is done and the fragile judgement is in place (the likely table); T3 once versions is done (rules.yml
# roles as the class word of the group the device lands in at analyse), recomputed at each later done stage.

HANDOFF_FAILED = "auto-fragile hand-off failed"          # scanengine/pipeline.py _hand_off's reason
TIER_STAGES = ("ports", "versions", "smb", "web", "tls", "ssh", "wazuh")    # pipeline.STAGE_ORDER from ports on
DONE = ("done", "partial")
# feed.js classOf (role -> asset class) composed with model.js classOf's override; the class word is ASSET_CLASSES `one`
NETWORK_ROLES = ("firewall", "switch", "access-point", "router", "network-device")
SERVER_ROLES = ("domain-controller", "pam-vault", "jump-server", "linux", "nas", "website", "mail-gateway", "vpn-gateway",
                "esxi-host")
ENDPOINT_ROLES = ("apple-mobile", "apple-computer")   # NEXT 332, 344: a confirmed iPhone/iPad or Mac (feed.js ENDPOINT_ROLES, the twin)
CLASS_WORD = {"endpoint": "Endpoint", "server": "Server", "network": "Network device", "iot": "Printer or camera",
              # NEXT 497: an SMB/NTLM build shared by a client and a Server SKU: neither word is knowable, so neutral
              "windows": "Windows"}
_SERVER_OS = re.compile(r"server", re.IGNORECASE | re.ASCII)   # as JS /server/i: no "ſ" folding (review 2365e647 NIT-1)
_WORKSTATION_OS = re.compile(r"Windows (7|8|8\.1|10|11)\b", re.IGNORECASE | re.ASCII)


def fragile_judged(run: object) -> bool:
    """Whether the ports hand-off's fragile judgement is in place in a run.json dict (spec §1, review I2): ports done or
    partial, its counts a dict with an int auto_fragile_count, its reason None or a str without the hand-off's failure, and
    `auto_fragile` a mapping (an empty one is a judgement: nobody fragile). Anything else: not judged."""
    if not isinstance(run, dict):
        return False
    stages = run.get("stages")
    ports = stages.get("ports") if isinstance(stages, dict) else None
    if not isinstance(ports, dict) or ports.get("state") not in DONE:
        return False
    counts = ports.get("counts")
    if not isinstance(counts, dict) or type(counts.get("auto_fragile_count")) is not int:
        return False
    reason = ports.get("reason")
    if reason is not None and (not isinstance(reason, str) or HANDOFF_FAILED in reason):
        return False
    return isinstance(run.get("auto_fragile"), dict)


def strip(device: dict, done) -> dict:
    """A copy of a live device as of the done stages only (spec §1, review M2): each not-done stage's fields set to the
    empty value inventory.build gives them, never deleted (rules.matches subscripts them). The device is not changed."""
    d = dict(device)
    if "ports" not in done:
        d["ports"] = []
    if "versions" not in done:
        d["ports"] = [{**p, "service": "", "product": "", "version": "", "cpes": []} if isinstance(p, dict) else p
                      for p in d.get("ports") or []]
        d["names"] = {"netbios": None, "rdp": None, "tls": []}
    if "smb" not in done:
        d["smb"], d["smb_signing"] = None, None
        names = d.get("names") if isinstance(d.get("names"), dict) else {"netbios": None, "rdp": None, "tls": []}
        d["names"] = {**names, "netbios": None}      # pen (b): netbios falls back to nxc's name from smb.json
    if "web" not in done:
        d["http"], d["web"] = [], []
        if "web_services" in d:                      # NEXT 335: web's too (only when there: the strip never adds a key)
            d["web_services"] = {}
    if "tls" not in done:
        d["tls_issues"] = []
    if "ssh" not in done:
        d["ssh"] = []
    if "wazuh" not in done:
        d["wazuh"], d["wazuh_checked"], d["previous_agents"] = None, False, []
    return d


def _os_of(device: dict, key: str) -> str:
    part = device.get(key)
    os_ = part.get("os") if isinstance(part, dict) else None
    return os_ if isinstance(os_, str) else ""


def class_word(role: str, device: dict) -> str | None:
    """The class word of the group a device with this role lands in at analyse (feed.js classOf, then model.js classOf's
    Windows 7/8/10/11 override), or None for a role of no listed class (an unlisted site role): no class hint."""
    if role in NETWORK_ROLES:
        cls = "network"
    elif role in SERVER_ROLES:
        cls = "server"
    elif role == "windows":
        smb_os, wazuh_os = _os_of(device, "smb"), _os_of(device, "wazuh")
        os_text = f"{smb_os} {wazuh_os}"
        # NEXT 497: nxc writes "Windows 10 / Server 2019 Build 17763" for a build shared by client and Server SKUs: both
        # names, so neither Endpoint nor Server is knowable; the neutral "Windows". Client only stays Endpoint, Server only
        # Server (one reading may name the client and the other the Server: still ambiguous, so still neutral).
        cls = ("windows" if _WORKSTATION_OS.search(os_text) else "server") if _SERVER_OS.search(os_text) else "endpoint"
    elif role in ("printer", "camera"):
        cls = "iot"
    elif role in ENDPOINT_ROLES:
        cls = "endpoint"
    else:
        return None
    return CLASS_WORD[cls]


def hint_class_word(role: str, os_: str = "") -> str | None:
    """class_word for a device whose only OS reading is `os_` (as smb's): the test and probe entry point."""
    return class_word(role, {"smb": {"os": os_}})


def _role_hit(device: dict, role_rules) -> object | None:
    """rules.yml roles, first match wins (as rules.assign_roles); a maker-only first match on a fragile device gives none."""
    ports = {p["port"] for p in device["ports"]}           # the set rules.matches builds
    names = any(device["names"][k] for k in ("netbios", "rdp", "tls"))
    smb = device.get("smb") is not None
    hv = isinstance(device.get("hypervisor"), dict)
    # a cheap first test of what rules.matches would refuse anyway (ports_none, which role rules may carry since NEXT 315; name_regex reads only
    # truthy names, smb_dc needs an smb record, hypervisor_esxi: true a hypervisor record (NEXT 344; rules.is_esxi; `false` holds
    # without one, so only `true` is skipped)): NEXT 275 RED 12's time cap
    hit = next((r for r in role_rules if _ports_may(r.when, ports) and (names or "name_regex" not in r.when)
                and (smb or "smb_dc" not in r.when) and (hv or r.when.get("hypervisor_esxi") is not True)
                and rules_mod.matches(device, r.when)), None)
    if hit is None or (device.get("fragile") is True and _maker_only(hit.when)):
        return None
    return hit


def _hint_at(device: dict, done: frozenset, stage: str, *, rules: list[LikelyRule], role_rules, smb_in_run: bool,
             auto_fragile=None, site_fragile=None) -> dict | None:
    """The hint for one device with `done` the stages done so far (judged, ports among them)."""
    return _hint_of(strip(device, done), done, stage, rules=rules, role_rules=role_rules, smb_in_run=smb_in_run,
                    auto_fragile=auto_fragile, site_fragile=site_fragile)


def _hint_of(d: dict, done: frozenset, stage: str, *, rules: list[LikelyRule], role_rules, smb_in_run: bool,
             auto_fragile=None, site_fragile=None) -> dict | None:
    """_hint_at over `d`, the device already stripped to `done`."""
    return _hint_with(d, done, stage, _UNSET, _UNSET, rules=rules, role_rules=role_rules, smb_in_run=smb_in_run,
                      auto_fragile=auto_fragile, site_fragile=site_fragile)[0]


_UNSET = object()


def _hint_with(d: dict, done: frozenset, stage: str, role, hit, *, rules: list[LikelyRule], role_rules,
               smb_in_run: bool, auto_fragile=None, site_fragile=None) -> tuple:
    """(hint, role hit, likely hit): `role` and `hit` are the rule hits already found on this same view `d` (_UNSET: not yet).
    Both depend on the view alone, so timeline reuses them while a device's view is unchanged; `done` only gates them."""
    if "versions" in done and role_rules is not None:
        if role is _UNSET:
            role = _role_hit(d, role_rules)
        if role is not None and not (role.role == "windows" and smb_in_run and "smb" not in done):   # pen (a)
            word = class_word(role.role, d)
            if word is not None:
                return ({"rule": f"role:{role.role}", "label": word,
                         "why": f"a {role.role} role rule matched what the scan has read so far; the scan's last step confirms "
                                "or changes it",
                         "source": f"rules.yml roles: {role.role}", "stage": stage}, role, hit)
    if hit is _UNSET:
        hit = _likely_hit(d, rules, True, auto_fragile, site_fragile)       # judged: the callers return before this otherwise
    return (None if hit is None else {"rule": hit.id, "label": hit.label, "why": hit.why, "source": hit.source,
                                      "stage": "ports"}, role, hit)


def provisional(devices: list[dict], *, done, fragile_judged: bool, rules: list[LikelyRule], role_rules,
                smb_in_run: bool = True, auto_fragile=None, site_fragile=None) -> dict:
    """{device id: hint or None} for the stages in `done`: nothing at all before ports is done or while the fragile
    judgement is not in place (ruling B). `role_rules` None (a ruleset that will not load) gives no T3; `rules` [] no T2."""
    done = frozenset(done)
    out = {}
    stage = next((s for s in reversed(TIER_STAGES) if s in done), None)
    for d in devices:
        did = d.get("id")
        out[did] = None if not fragile_judged or "ports" not in done else _hint_at(
            d, done, stage, rules=rules, role_rules=role_rules, smb_in_run=smb_in_run, auto_fragile=auto_fragile,
            site_fragile=site_fragile)
    return out


def timeline(devices: list[dict], *, ready, fragile_judged: bool, rules: list[LikelyRule], role_rules,
             smb_in_run: bool = True, auto_fragile=None, site_fragile=None) -> dict:
    """{device id: [(stage, hint), ...]}: the hint after each tier stage of `ready` (the done stages in run order, each with an
    end that parses), keeping only changes of rule or label; `stage` is the step whose end stamps it. A step that gives none, or raises, keeps the hint before it (no
    withdrawal); a device with no hint is absent. At most one hint per done stage from ports on (review f32d5b9a NEW-1)."""
    if not fragile_judged or "ports" not in ready:
        return {}
    out = {}
    for d in devices:
        done, last, steps, seen, role, hit = set(), None, [], None, _UNSET, _UNSET
        for st in ready:
            done.add(st)
            if st not in TIER_STAGES or "ports" not in done:
                continue
            try:
                view = strip(d, done)
                if view == seen:
                    if st not in ("versions", "smb"):
                        continue     # nothing new for the rules to read; versions opens T3 and smb pen (a)'s gate, so never skipped
                else:
                    seen, role, hit = view, _UNSET, _UNSET      # a new view: its rule hits are found afresh
                h, role, hit = _hint_with(view, frozenset(done), st, role, hit, rules=rules, role_rules=role_rules,
                                          smb_in_run=smb_in_run, auto_fragile=auto_fragile, site_fragile=site_fragile)
            except Exception:        # odd data in one device: no new hint at this stage, never a feed failure; broad: odd data in one device gives no new hint, never a feed failure
                h, seen = None, None
            if h is not None and (last is None or (h["rule"], h["label"]) != (last["rule"], last["label"])):
                steps.append((st, h))
                last = h
        if steps:
            out[d.get("id")] = steps
    return out
