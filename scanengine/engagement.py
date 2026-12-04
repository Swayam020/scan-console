"""sites/<site>/engagements/<id>.yml: the client's written approval, checked before every run.

An engagement records who approved which ranges and hostnames, under which profiles, for how long,
and the hash of the site's scope files at approval time (spec §8b). The file carries a `checksum:`
over that whole approval, so an edit to anything in it — the window, a range, a host, a profile,
the intensity cap, the approver — is a refusal, not a widening. Both hashes are checksums, not
signatures: any edit to a scope file, or to this file, makes the engagement stale until a new one
is written. Every refusal is an EngagementError naming the file and the field.
"""
import hashlib
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

from scanengine.hostscope import matches_any, normalise
from scanengine.intensity import KEYS, Intensity, parse_intensity
from scanengine.scope import Scope
from scanengine.site import (FRAGILE_BUDGET_MAX, FRAGILE_BUDGET_MIN, FRAGILE_DEEP_MAX, FRAGILE_MODES, FragileSettings,
                             Site, SiteError, fragile_net, scope_sha256)

EID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
SHA_RE = re.compile(r"[0-9a-f]{64}")
PROFILES = ("quick", "standard", "full")
APPROVER_KEYS = ("name", "role", "email")


class EngagementError(ValueError):
    pass


@dataclass(frozen=True)
class Engagement:
    id: str
    site: str
    approver_name: str
    approver_role: str
    approver_email: str
    approved_on: date
    start: datetime          # aware
    end: datetime            # aware, start < end
    ranges: tuple[str, ...]  # normalised IPv4 CIDRs
    profiles: tuple[str, ...]
    scope_sha256: str
    intensity: Intensity | None = None   # optional cap; min() with the site, then the ceiling
    hosts: tuple[str, ...] = ()          # normalised names, narrowed by scope.hosts
    # D-12 (plan v2:1156): the client's sector and the compliance frameworks the report will map to
    # (CMP1, Phase 4). Free text, optional, approved and hashed with the rest; nothing gates on them.
    sector: str | None = None
    frameworks: tuple[str, ...] = ()     # sorted, each once
    # NEXT 277 RED 3 (pen 30 Nov): optional `time_budget_minutes`, in seconds; it can only LOWER the site's budget
    # (authority.effective_time_budget), never raise it; None = the site's own
    time_budget_s: int | None = None
    # NEXT 343 T9 (spec v6 §4, I14): the fragile-tier caps, each optional, approved and hashed with the rest; None = the
    # site's own. fragile_mode caps the site's mode; fragile_deep `none` is () (drops the site's networks) or the
    # networks it narrows them to; fragile_ot_light can only be False (drops the site's opt-in, never adds it).
    fragile_mode: str | None = None
    fragile_deep: tuple[str, ...] | None = None
    fragile_ot_light: bool | None = None


def _require(doc: dict, key: str, where: str):
    if key not in doc:
        raise EngagementError(f"{where}: {key}: missing required key")
    return doc[key]


def _text(value, field: str, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EngagementError(f"{where}: {field}: must be a non-empty string")
    return value


def _approved_on(value, where: str) -> date:
    if isinstance(value, datetime) or not isinstance(value, date):
        raise EngagementError(f"{where}: approved_on: must be a date, like 2026-11-12")
    return value


def _aware(value, field: str, where: str) -> datetime:
    """An ISO date-time carrying a UTC offset; a naive time is a refusal, never a guess."""
    if isinstance(value, datetime):
        when = value
    elif isinstance(value, str):
        try:
            when = datetime.fromisoformat(value)
        except ValueError as exc:
            raise EngagementError(
                f"{where}: {field}: {value!r} is not an ISO date-time") from exc
    else:
        raise EngagementError(f"{where}: {field}: must be an ISO date-time with a UTC offset")
    if when.tzinfo is None or when.tzinfo.utcoffset(when) is None:
        raise EngagementError(
            f"{where}: {field}: {value!r} has no UTC offset; window times must be offset-aware")
    return when


def _window(value, where: str) -> tuple[datetime, datetime]:
    if not isinstance(value, dict):
        raise EngagementError(f"{where}: window: must be a mapping of start and end")
    start = _aware(_require(value, "start", f"{where}: window"), "window.start", where)
    end = _aware(_require(value, "end", f"{where}: window"), "window.end", where)
    if not start < end:
        raise EngagementError(f"{where}: window: start {start.isoformat()} must be before "
                              f"end {end.isoformat()}")
    return start, end


def _cidrs(value, where: str, *, required: bool = True) -> tuple[str, ...]:
    """The `ranges:` list, normalised. `required=False` is for an engagement carrying hosts
    instead: an empty list of addresses is then the answer, not a refusal."""
    if not isinstance(value, (list, tuple)) or (required and not value):
        raise EngagementError(f"{where}: ranges: must be a non-empty list of IPv4 CIDRs")
    nets = []
    for item in value:
        if not isinstance(item, str):
            raise EngagementError(f"{where}: ranges: {item!r} is not a CIDR string")
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise EngagementError(f"{where}: ranges: {item!r}: {exc}") from exc
        if not isinstance(net, ipaddress.IPv4Network):
            raise EngagementError(f"{where}: ranges: {item!r}: IPv4 only")
        nets.append(str(net))        # normalised: netmask form and host-bit spellings collapse
    return tuple(nets)


def _hosts(value, where: str, patterns) -> tuple[str, ...]:
    """The `hosts:` list, normalised: a non-empty list of names, each matching one of `patterns`
    (a site's scope.hosts entries) — `None` where no site folder is in hand, which checks the shape
    and leaves the scope question to `_hosts_approved`. Sorted, each name once: the order a name was
    typed in cannot change the approval, any more than a range's spelling can."""
    if not isinstance(value, (list, tuple)) or not value:
        raise EngagementError(f"{where}: hosts: must be a non-empty list of hostnames")
    names = []
    for item in value:
        if not isinstance(item, str):
            raise EngagementError(f"{where}: hosts: {item!r} is not a hostname string")
        try:
            name = normalise(item)
        except ValueError as exc:
            raise EngagementError(f"{where}: hosts: {item!r}: {exc}") from exc
        if patterns is not None and not matches_any(name, patterns):
            raise EngagementError(
                f"{where}: hosts: {item!r} is not inside this site's scope.hosts")
        if name not in names:
            names.append(name)
    return tuple(sorted(names))


def _host_name(host) -> str:
    """The name a host argument stands for, in the form eng.hosts and scope.hosts store it. A name
    the DNS codec refuses is kept as it came, so the refusal still quotes what was asked for."""
    try:
        return normalise(str(host))
    except ValueError:
        return str(host)


def _frameworks(value, where: str) -> tuple[str, ...]:
    """The `frameworks:` list (D-12): non-empty strings, sorted, each once, so the order they were
    typed in cannot change the approval's checksum."""
    if not isinstance(value, (list, tuple)) or not value:
        raise EngagementError(f"{where}: frameworks: must be a non-empty list of framework names")
    for item in value:
        _text(item, "frameworks", where)
    return tuple(sorted(set(value)))


def _profiles(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise EngagementError(
            f"{where}: profiles: must be a non-empty list of {' or '.join(PROFILES)}")
    for item in value:
        if item not in PROFILES:
            raise EngagementError(
                f"{where}: profiles: {item!r} is not one of {', '.join(PROFILES)}")
    return tuple(value)


def _sha(value, where: str) -> str:
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise EngagementError(f"{where}: scope_sha256: must be 64 lowercase hex characters")
    return value


def _net(text) -> ipaddress.IPv4Network | None:
    try:
        net = ipaddress.ip_network(text, strict=True)
    except (ValueError, TypeError):
        return None
    return net if isinstance(net, ipaddress.IPv4Network) else None


def _engagement(where: str, eid: str, site_name: str, doc) -> Engagement:
    """Validate an engagement document, read from a file or built in memory, into an Engagement."""
    if not isinstance(doc, dict):
        raise EngagementError(f"{where}: must be a mapping")
    if _require(doc, "id", where) != eid:
        raise EngagementError(f"{where}: id: {doc['id']!r} does not match engagement id {eid!r}")
    if _require(doc, "site", where) != site_name:
        raise EngagementError(f"{where}: site: {doc['site']!r} does not match site {site_name!r}")
    approver = _require(doc, "approver", where)
    if not isinstance(approver, dict):
        raise EngagementError(f"{where}: approver: must be a mapping of name, role and email")
    missing = [k for k in APPROVER_KEYS if k not in approver]
    if missing:
        raise EngagementError(f"{where}: approver.{missing[0]}: missing required key")
    name = _text(approver["name"], "approver.name", where)
    role = _text(approver["role"], "approver.role", where)
    email = _text(approver["email"], "approver.email", where)
    approved_on = _approved_on(_require(doc, "approved_on", where), where)
    start, end = _window(_require(doc, "window", where), where)
    # the site's scope.hosts is not in hand here (a document can be validated without a site
    # folder), so this checks the names' shape; _hosts_approved makes them the site's own
    hosts = _hosts(doc["hosts"], where, None) if doc.get("hosts") else ()
    # a hand-written hosts-only approval may leave `ranges:` out entirely: what is refused is the
    # document that names nothing to scan at all — the check two lines below — not the bare key
    given = doc.get("ranges")
    if not hosts and not given:
        raise EngagementError(                 # an approval of nothing at all approves nothing
            f"{where}: at least one of ranges or hosts must name something to scan")
    ranges = _cidrs(given or [], where, required=not hosts)
    profiles = _profiles(_require(doc, "profiles", where), where)
    sha = _sha(_require(doc, "scope_sha256", where), where)
    try:
        intensity = parse_intensity(doc.get("intensity"), where, required=False)
    except ValueError as exc:
        raise EngagementError(str(exc)) from exc
    # D-12: absent is None / (); present must say something, so a blank line is not a silent no
    sector = _text(doc["sector"], "sector", where) if "sector" in doc else None
    frameworks = _frameworks(doc["frameworks"], where) if "frameworks" in doc else ()
    time_budget_s = _time_budget(doc["time_budget_minutes"], where) if "time_budget_minutes" in doc else None
    # NEXT 343 T9: present must say something, as D-12's keys; absent is None (the site's own)
    fragile_mode = _fragile_mode(doc["fragile_mode"], where) if "fragile_mode" in doc else None
    fragile_deep = _fragile_deep(doc["fragile_deep"], where) if "fragile_deep" in doc else None
    fragile_ot_light = _fragile_ot_light(doc["fragile_ot_light"], where) if "fragile_ot_light" in doc else None
    return Engagement(id=eid, site=site_name, approver_name=name, approver_role=role,
                      approver_email=email, approved_on=approved_on, start=start, end=end,
                      ranges=ranges, profiles=profiles, scope_sha256=sha, intensity=intensity,
                      hosts=hosts, sector=sector, frameworks=frameworks, time_budget_s=time_budget_s,
                      fragile_mode=fragile_mode, fragile_deep=fragile_deep, fragile_ot_light=fragile_ot_light)


def _fragile_mode(value, where: str) -> str:
    """NEXT 343 T9: an engagement's `fragile_mode`, a cap on the site's: one of site.FRAGILE_MODES exactly."""
    if type(value) is not str or value not in FRAGILE_MODES:
        raise EngagementError(f"{where}: fragile_mode: must be one of {', '.join(FRAGILE_MODES)}, got {value!r}")
    return value


def _fragile_ot_light(value, where: str) -> bool:
    """NEXT 343 T9 (I14): an engagement can drop the site's fragile_ot_light, never add it: false is the only value."""
    if value is not False:
        raise EngagementError(f"{where}: fragile_ot_light: an engagement can only turn it off (false), got {value!r}")
    return False


def _fragile_deep(value, where: str) -> tuple[str, ...]:
    """NEXT 343 T9 (I14): an engagement's `fragile_deep`: the word none (drops the site's networks: ()) or 1 to
    site.FRAGILE_DEEP_MAX networks written as a.b.c.d/n, which only narrow the site's (fragile_settings); sorted, each
    once."""
    if type(value) is str and value == "none":
        return ()
    bad = EngagementError(f"{where}: fragile_deep: must be none or a list of 1 to {FRAGILE_DEEP_MAX} IPv4 networks "
                          f"written as a.b.c.d/n, got {value!r}"[:400])
    if type(value) is not list or not 1 <= len(value) <= FRAGILE_DEEP_MAX:
        raise bad
    nets = {fragile_net(item) for item in value}
    if None in nets:
        raise bad
    return tuple(str(n) for n in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)))


def fragile_settings(site_settings, eng, cli_mode) -> FragileSettings:
    """NEXT 343 T9 (spec v6 §4, I14): a run's fragile-tier settings. The mode is the most cautious of the site's, the
    engagement's cap (None: none) and the CLI's `--fragile` (None: not given): neither can raise it above the site or
    the engagement. fragile_ot_light is the site's unless the engagement names the key at all (then off). fragile_deep
    is the site's networks narrowed to the engagement's (none: no networks); never an address the site did not list. The
    budget is the site's. A free run passes eng=None. Fails closed: a site error stays the error, and a value it cannot
    read (any source) gives the cautious defaults with an error, so the CLI builds no tier sources. Never raises."""
    try:
        return _fragile_settings(site_settings, eng, cli_mode)
    except Exception as exc:
        return FragileSettings(error=f"fragile settings: internal error ({type(exc).__name__}); fragile checks are off "
                                     f"for this run")


def _fragile_settings(site_fs, eng, cli_mode) -> FragileSettings:
    if type(site_fs) is not FragileSettings:
        return FragileSettings(error="fragile settings: the site's did not read; fragile checks are off for this run")
    if site_fs.error is not None:
        return FragileSettings(error=site_fs.error)
    eng_mode = None if eng is None else eng.fragile_mode
    said = (("site", site_fs.mode), ("engagement", eng_mode), ("cli", cli_mode))

    def off(why: str) -> FragileSettings:
        return FragileSettings(error=f"{why}; fragile checks are off for this run", said=said)

    for who, mode in said:
        if mode is None and who != "site":
            continue
        if type(mode) is not str or mode not in FRAGILE_MODES:
            return off(f"fragile settings: the {who} mode {mode!r} is not one of {', '.join(FRAGILE_MODES)}")
    mode = max((m for _, m in said if m is not None), key=FRAGILE_MODES.index)
    budget = site_fs.budget_minutes
    if type(budget) is not int or not FRAGILE_BUDGET_MIN <= budget <= FRAGILE_BUDGET_MAX:
        return off(f"fragile settings: the site's budget {budget!r} is out of bounds")
    site_deep = site_fs.deep
    if type(site_deep) is not tuple or any(type(n) is not ipaddress.IPv4Network for n in site_deep):
        return off("fragile settings: the site's fragile_deep did not read")
    deep = site_deep
    eng_deep = None if eng is None else eng.fragile_deep
    if eng_deep is not None:
        if type(eng_deep) is not tuple:
            return off("fragile settings: the engagement's fragile_deep did not read")
        narrow = tuple(fragile_net(text) for text in eng_deep)
        if None in narrow:
            return off("fragile settings: the engagement's fragile_deep did not read")
        both = set()
        for s in site_deep:                    # two networks nest or do not meet: the smaller of a nesting pair
            for e in narrow:
                if e.subnet_of(s):
                    both.add(e)
                elif s.subnet_of(e):
                    both.add(s)
        deep = tuple(sorted(both, key=lambda n: (int(n.network_address), n.prefixlen)))
    ot_light = site_fs.ot_light is True and (eng is None or eng.fragile_ot_light is None)
    return FragileSettings(mode=mode, deep=deep, ot_light=ot_light, budget_minutes=budget, said=said)


def _time_budget(value, where: str) -> int:
    """NEXT 277 RED 3: an engagement's `time_budget_minutes`, as the site key reads it (site.TIME_BUDGET_MIN..MAX, a plain int,
    never a bool, float, string or null: present must say something, as D-12's keys), in seconds."""
    from scanengine.site import TIME_BUDGET_MAX, TIME_BUDGET_MIN
    if type(value) is not int or not TIME_BUDGET_MIN <= value <= TIME_BUDGET_MAX:
        raise EngagementError(f"{where}: time_budget_minutes: must be one plain whole number of minutes, {TIME_BUDGET_MIN} "
                              f"to {TIME_BUDGET_MAX}, got {value!r}")
    return value * 60


def _engagement_path(site: Site, eid: str) -> Path:
    if not isinstance(eid, str) or not EID_RE.fullmatch(eid):
        raise EngagementError(
            f"invalid engagement id {eid!r}: must match {EID_RE.pattern}")
    return site.engagements_dir() / f"{eid}.yml"


def load_engagement(site: Site, eid: str) -> Engagement:
    f = _engagement_path(site, eid)
    if not f.is_file():
        raise EngagementError(f"{f}: not found")
    text = f.read_text(encoding="utf-8")     # read once: the line check below judges the very text that was parsed (r2 NIT 2)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise EngagementError(f"{f}: {exc}") from exc
    eng = _engagement(str(f), eid, site.name, doc)
    if eng.time_budget_s is not None:
        # review 2cd2bf2c NIT 4: the file's own line is plain digits, as site.yml's must be (no 017, 0x1e, 1_5, 1:30, +20)
        from scanengine.site import budget_line_ok
        if not budget_line_ok(text, eng.time_budget_s // 60):
            raise EngagementError(f"{f}: time_budget_minutes: must be written as one plain whole number of minutes on its "
                                  "own line")
    written = doc.get("checksum") if isinstance(doc, dict) else None
    if written != engagement_checksum(eng):
        # recomputed from what the file was read as: reformatting it changes nothing, an edit is a
        # refusal whatever the editor meant, and a file written before checksums is stale by default
        raise EngagementError(
            f"{f}: engagement {eid} was edited after approval (or predates checksums); "
            "write a new engagement")
    return eng


def _in_scope(scope: Scope, ranges, site: Site, where: str) -> None:
    """An engagement narrows the site scope, never widens it: every address must be allowed.

    scope.deny is not checked here: an approval normally covers a whole office /24, which always
    holds denied hosts, and the denied addresses are removed when the run builds its targets."""
    for text in ranges:
        net = _net(text)
        if not any(net.subnet_of(a) for a in scope.allow):
            raise EngagementError(
                f"{where}: ranges: {text} is not inside site {site.name}'s scope.allow")


def _hosts_approved(hosts, site: Site, where: str) -> None:
    """What `_in_scope` does for ranges, done for names: every approved name must be one the site's
    scope.hosts allows, and a site with no scope.hosts allows none, so it can approve no names."""
    _hosts(list(hosts), where, site.host_patterns())


def _intensity_doc(intensity: Intensity) -> dict:
    """The intensity block as written and hashed: preset and each key only when the file named it,
    so an approval written before any of them existed keeps the same checksum."""
    doc: dict = {}
    # name the preset whenever re-parsing the doc would lose it or refuse it: a non-scale preset, or
    # a block without both web keys (which only a preset may stand in for)
    if (intensity.preset_explicit or intensity.preset != "scale"
            or intensity.web_rps is None or intensity.web_concurrency is None):
        doc["preset"] = intensity.preset
    for key in KEYS:                      # only what the file named: an old approval hashes as before
        if getattr(intensity, key) is not None:
            doc[key] = getattr(intensity, key)
    return doc


def engagement_checksum(eng: Engagement) -> str:
    """Checksum of the whole approval: who approved, when, what window, which ranges and hosts,
    profiles, intensity cap and the scope hash it was given.

    `scope_sha256` inside it still binds the site's scope files; this hash also covers the approver,
    the approval date and the intensity cap, so none of them can be edited after the fact without
    `load_engagement` refusing the file. It is a checksum, not a signature: it catches an edit of a
    file somebody could as easily re-hash — it does not prove who approved, and someone with write
    access to the file who forges both the change and the line is not stopped by it.
    """
    intensity = None if eng.intensity is None else _intensity_doc(eng.intensity)
    payload = {"id": eng.id, "site": eng.site,
               "approver": {"name": eng.approver_name, "role": eng.approver_role,
                            "email": eng.approver_email},
               "approved_on": eng.approved_on.isoformat(),
               "ranges": list(eng.ranges),
               "profiles": list(eng.profiles), "window": {"start": eng.start.isoformat(),
                                                          "end": eng.end.isoformat()},
               "scope_sha256": eng.scope_sha256, "intensity": intensity}
    if eng.hosts:
        # hosts only when set, the tls_parallel trick above: an approval carrying no names hashes
        # byte-identically to the one written before hostnames could be approved at all
        payload["hosts"] = list(eng.hosts)
    if eng.sector is not None:             # D-12, the same trick: absent keeps the old hash
        payload["sector"] = eng.sector
    if eng.frameworks:
        payload["frameworks"] = list(eng.frameworks)
    if eng.time_budget_s is not None:      # NEXT 277 RED 3, the same trick: an approval without one keeps its old hash
        payload["time_budget_minutes"] = eng.time_budget_s // 60
    if eng.fragile_mode is not None:       # NEXT 343 T9, the same trick for each fragile cap
        payload["fragile_mode"] = eng.fragile_mode
    if eng.fragile_deep is not None:
        payload["fragile_deep"] = list(eng.fragile_deep) if eng.fragile_deep else "none"
    if eng.fragile_ot_light is not None:
        payload["fragile_ot_light"] = eng.fragile_ot_light
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def checksum(doc: dict, eid: str, site_name: str) -> str:
    """The `checksum:` line this document would be approved with: it validates first, then hashes
    what the tool understood, so ranges and window times are hashed as they are used."""
    return engagement_checksum(_engagement("<document>", eid, site_name, doc))


def new_engagement(site: Site, eid: str, approver_name: str, approver_role: str,
                   approver_email: str, ranges: list[str], profiles: list[str],
                   start: datetime, end: datetime, approved_on: date,
                   intensity: Intensity | None = None,
                   hosts: tuple[str, ...] | list[str] = (), sector: str | None = None,
                   frameworks: tuple[str, ...] | list[str] = ()) -> Path:
    """Write engagements/<eid>.yml for an approved window, with a `checksum:` over the whole
    approval; refuses to overwrite an existing one. Approval is of ranges, of hostnames, or of
    both — one of the two has to name something to scan."""
    f = _engagement_path(site, eid)
    where = str(f)
    try:
        current = scope_sha256(site.dir)
    except SiteError as exc:
        raise EngagementError(f"{where}: {exc}") from exc
    eng = _engagement(where, eid, site.name,
                      {"id": eid, "site": site.name,
                       "approver": {"name": approver_name, "role": approver_role,
                                    "email": approver_email},
                       "approved_on": approved_on,
                       "window": {"start": start, "end": end},
                       "ranges": list(ranges), "profiles": list(profiles),
                       "scope_sha256": current,
                       **({"hosts": list(hosts)} if hosts else {}),
                       **({"sector": sector} if sector is not None else {}),
                       **({"frameworks": list(frameworks)} if frameworks else {}),
                       **({"intensity": _intensity_doc(intensity)}
                          if intensity is not None else {})})
    _in_scope(site.scope(), eng.ranges, site, where)
    if eng.hosts:
        _hosts_approved(eng.hosts, site, where)
    if f.exists():
        raise EngagementError(f"{f}: engagement already exists; write a new id rather than "
                              "overwrite an approval")
    doc = {"id": eng.id, "site": eng.site,
           "approver": {"name": eng.approver_name, "role": eng.approver_role,
                        "email": eng.approver_email},
           "approved_on": eng.approved_on,
           "window": {"start": eng.start.isoformat(), "end": eng.end.isoformat()},
           "ranges": list(eng.ranges)}
    if eng.hosts:
        doc["hosts"] = list(eng.hosts)          # sorted, between ranges: and profiles:
    doc["profiles"] = list(eng.profiles)
    doc["scope_sha256"] = eng.scope_sha256
    if eng.intensity is not None:
        doc["intensity"] = _intensity_doc(eng.intensity)
    if eng.sector is not None:
        doc["sector"] = eng.sector
    if eng.frameworks:
        doc["frameworks"] = list(eng.frameworks)
    doc["checksum"] = engagement_checksum(eng)     # what load_engagement recomputes on every read
    f.parent.mkdir(parents=True, exist_ok=True)        # nothing is written until every check passes
    f.write_text("# Written approval to scan (spec §8b). Holds no secrets.\n"
                 + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return f


def check(eng: Engagement, site: Site, target_range: str | None, profile: str,
          now: datetime, current_sha256: str | None = None,
          host: str | None = None) -> list[str]:
    """Every reason this run may not go ahead now; empty means OK. Problems are lines, not raises.

    `current_sha256`: the site's scope files as they hash now, when the caller has already read them
    — a run hashes them once and then checks, records and audits exactly that one value, so a scope
    edit between the gate and the run folder cannot record a hash that was never compared to the
    approval. Read from disk here when the caller has not (an `engagement check`, a page).

    `host`: this run names a host rather than an address, so the range test is replaced by two host
    tests: the name must be one this engagement carries, and still one the site's `scope.hosts`
    allows as that file reads now. `target_range` None skips the range test altogether — judge the
    approval itself, which is what a caller whose engagement may approve names only has to do.
    """
    if not isinstance(now, datetime) or now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
        raise EngagementError("check: now must be an offset-aware datetime")
    problems = []
    if not eng.start <= now <= eng.end:
        problems.append(f"engagement window is {eng.start.isoformat()}..{eng.end.isoformat()}; "
                        f"now is {now.isoformat()}")
    if host is not None:
        name = _host_name(host)
        if name not in eng.hosts:
            problems.append(f"host {name} is not covered by engagement {eng.id}")
        if not matches_any(name, site.host_patterns()):
            problems.append(f"host {name} is no longer in site {site.name}'s scope.hosts")
    elif target_range is not None:
        target = _net(target_range)
        covered = target is not None and any(target.subnet_of(r)
                                             for r in map(_net, eng.ranges) if r is not None)
        if not covered:
            problems.append(f"range {target_range} is not covered by engagement {eng.id}")
    if profile not in eng.profiles:
        problems.append(f"profile {profile!r} is not in engagement {eng.id} "
                        f"(covers {', '.join(eng.profiles)})")
    try:
        current = current_sha256 if current_sha256 is not None else scope_sha256(site.dir)
    except SiteError as exc:                  # a missing scope file is stale scope, same refusal
        problems.append(f"scope files changed since engagement {eng.id} was approved ({exc}); "
                        "write a new engagement")
        return problems
    if current != eng.scope_sha256:
        problems.append(f"scope files changed since engagement {eng.id} was approved; "
                        "write a new engagement")
    return problems


# --- config/profiles.yml: the product's own profile list -------------------------------------------
# An engagement approves runs under named profiles, so this module owns what a profile may say.
# Everything above reads one site's approval; this part reads the product config both the CLI and
# the console load before they use a profile name, and refuses a bad value the same way: one line
# naming the file, the profile and the field, before a run folder or a child process exists.

EXTRA_PORTS_MAX = 32            # the extra call is one more scan: a longer list is a mistake
PORT_MIN, PORT_MAX = 1, 65535


class ProfileError(ValueError):
    pass


def _extra_ports(value, where: str) -> list[int]:
    """`extra_ports` (AI1): an optional list of at most EXTRA_PORTS_MAX distinct port numbers."""
    if not isinstance(value, (list, tuple)):
        raise ProfileError(f"{where}: extra_ports: must be a list of port numbers "
                           f"from {PORT_MIN} to {PORT_MAX}")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not PORT_MIN <= item <= PORT_MAX:
            raise ProfileError(f"{where}: extra_ports: {item!r} is not a port number "
                               f"from {PORT_MIN} to {PORT_MAX}")
        if item in ports:
            raise ProfileError(f"{where}: extra_ports: port {item} is listed twice")
        ports.append(item)
    if len(ports) > EXTRA_PORTS_MAX:
        raise ProfileError(f"{where}: extra_ports: at most {EXTRA_PORTS_MAX} ports, "
                           f"got {len(ports)}")
    return ports


def validate_profile(name: str, entry) -> dict:
    """One profile's entry, checked, and returned. `extra_ports` and `common_ports` (FIX 1: true or
    false, nothing else) are the only keys checked beyond the
    entry's shape: the stages and top_ports are the stages' own business, as they always were, and
    refusing them here would break every run written before this key existed."""
    where = f"profiles.yml: {name}"
    if not isinstance(entry, dict):
        raise ProfileError(f"{where}: must be a mapping of profile settings")
    if entry.get("extra_ports") is not None:
        entry["extra_ports"] = _extra_ports(entry["extra_ports"], where)
    if "common_ports" in entry and type(entry["common_ports"]) is not bool:
        raise ProfileError(f"{where}: common_ports: must be true or false, got {entry['common_ports']!r}")
    return entry


def load_profiles(path) -> dict:
    """config/profiles.yml as {name: settings}, every profile validated. An unreadable or malformed
    file is a ProfileError too, so a caller refuses with one line rather than a traceback."""
    try:
        text = Path(path).read_text(encoding="utf-8", newline="")   # round 3: as written, so a lone CR is seen, not made \n
    except OSError as exc:
        raise ProfileError(f"{path}: {exc}") from exc
    except UnicodeDecodeError as exc:              # round 4 MINOR-B: a UTF-16 or broken file is one refusal line too
        raise ProfileError(f"{path}: cannot be read as a profiles file (not UTF-8: {exc})") from exc
    _plain_profiles_file(path, text)
    try:
        doc = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError) as exc:    # round 4 MINOR-B: a value YAML cannot build (2026-13-45, 5000 digits); r5 NIT-C: one wording
        raise ProfileError(f"{path}: cannot be read as a profiles file ({exc})") from exc
    if not isinstance(doc, dict):
        raise ProfileError(f"{path}: must be a mapping of profile names to settings")
    out = {name: validate_profile(str(name), entry) for name, entry in doc.items()}
    _literal_common_ports(path, text, out)
    return out


# NEXT 276 round 3 (safety-reviewer on 2e02da11). PyYAML also breaks lines at a lone CR, NEL, LS and PS; grep, git diff and
# most editors do not, so a key the loader reads could sit inside what every reader sees as a comment (MUST-1)
_OTHER_BREAK = re.compile("\r(?!\n)|[\x85\u2028\u2029]")
PROFILE_DEPTH_MAX = 8          # the shipped file is 3 deep (the profiles, a profile, its stages list)


def _plain_profiles_file(path, text: str) -> None:
    """Refuse, before any YAML node is built, what makes the file read differently to its reader than to the loader, or
    makes loading it costly: a line break other than \\n or \\r\\n (MUST-1); an alias anywhere (MINOR-2/3: one linear
    pass over the parser's events, so no walk re-enters a shared node, a long chain cannot recurse, and no alias names a
    profile); nesting deeper than PROFILE_DEPTH_MAX (PyYAML's composer recurses once per level: RecursionError otherwise);
    a character outside plain ASCII in any key or value (NIT-5, round 4 MINOR-A: `common\\u200bports`, a combining mark
    or a Cyrillic letter reads as the key and loads another). Comments are not events, so a comment may hold any character
    but the four breaks."""
    m = _OTHER_BREAK.search(text)
    if m:
        raise ProfileError(f"{path}: line {text.count(chr(10), 0, m.start()) + 1}: a line break other than \\n or \\r\\n "
                           f"(a lone CR, NEL, U+2028 or U+2029), which the loader reads as a new line and grep, diffs and "
                           f"editors do not")
    depth = 0
    try:
        for ev in yaml.parse(text, Loader=yaml.SafeLoader):
            where = f"{path}: line {ev.start_mark.line + 1}"
            if isinstance(ev, yaml.AliasEvent):
                raise ProfileError(f"{where}: an alias (*{ev.anchor}): profiles.yml takes no aliases, every value is "
                                   f"written where it applies")
            if isinstance(ev, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > PROFILE_DEPTH_MAX:
                    raise ProfileError(f"{where}: nested deeper than {PROFILE_DEPTH_MAX} levels")
            elif isinstance(ev, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
            elif isinstance(ev, yaml.ScalarEvent) and not ev.value.isascii():
                # round 4 MINOR-A: not only Cf: a combining mark, a variation selector, a filler or a look-alike letter makes
                # a second `common_ports` line for the reader that loads as another key. Plain ASCII only; comments stay free
                ch = next(c for c in ev.value if not c.isascii())
                cf = any(unicodedata.category(c) == "Cf" for c in ev.value)
                raise ProfileError(f"{where}: a character outside plain ASCII in a key or value (U+{ord(ch):04X})"
                                   + (" (an invisible format character, Unicode Cf, such as a zero-width space)" if cf else ""))
    except ProfileError:                           # r5: a ProfileError is a ValueError; this pass's own refusals keep their words
        raise
    except (yaml.YAMLError, ValueError) as exc:    # r5 MINOR-1: PyYAML's scanner builds a \U escape with chr(), no range check
        raise ProfileError(f"{path}: cannot be read as a profiles file ({exc})") from exc


_COMMON_LINE = re.compile(r"\A([ \t]+)common_ports:[ \t]*(true|false)[ \t]*(#.*)?\Z")
_COMMENT = re.compile(r"(?:\A|[ \t])#")          # YAML: a comment starts at a '#' that begins the line or follows a blank
_YAML_LINES = re.compile("\r\n|[\r\n\x85  ]")  # PyYAML's own line breaks, so a node's mark.line is an index here
# (round 4 NIT-3: _plain_profiles_file now refuses every break but \n and \r\n first; the others stay here as a backstop)
_MERGE = "tag:yaml.org,2002:merge"


def _literal_common_ports(path, text: str, profiles: dict) -> None:
    """FIX 1 review NIT-6 + NEXT 276 (as site.yml's hypervisor_read): `common_ports` turns probes on, so the value loaded
    must be what the file's own lines say, profile by profile. YAML 1.1 reads yes/on/TRUE as true, a quoted or escaped
    key ("common\\x5fports") hides the name from a line search, and flow style, merges and aliases move a value away
    from its line. So the YAML node tree decides (round 2, automated security review of d2f8540a: line grouping guessed
    the structure): every key named common_ports anywhere is a plain key directly in a block-style profile of a
    block-style file, at most one per profile, its value a plain true or false on the key's own line, and that line is
    exactly `common_ports: true|false`; no merge key at the top or in a profile; the loaded value is that word. Then a
    line scan only adds refusals: a line that names common_ports outside a comment is one of those lines (a block
    scalar that reads like the key). A comment that mentions it is never read."""
    def fail(why):
        raise ProfileError(f"{path}: common_ports must be the word true or false, once in its own profile, on its own "
                           f"line ({why})")
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        fail(f"the file cannot be read: {exc}")
    lines = _YAML_LINES.split(text)
    found = []                                     # (mapping node, depth, key node, value node), aliases re-entered

    def walk(node, depth, path_ids):
        if id(node) in path_ids:                   # an alias back into its own parent
            return
        inner = path_ids | {id(node)}
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if isinstance(k, yaml.ScalarNode) and k.value == "common_ports":
                    found.append((node, depth, k, v))
                walk(k, depth + 1, inner)
                walk(v, depth + 1, inner)
        elif isinstance(node, yaml.SequenceNode):
            for x in node.value:
                walk(x, depth + 1, inner)
    walk(root, 0, frozenset())
    if not isinstance(root, yaml.MappingNode) or len(root.value) != len(profiles):
        fail("the file's top level is not its profiles, one each")
    blocks = [v for _, v in root.value]
    if any(k.tag == _MERGE for k, _ in root.value) or any(
            isinstance(v, yaml.MappingNode) and any(k.tag == _MERGE for k, _ in v.value) for v in blocks):
        fail("a merge key at the top or in a profile")
    if len({id(k) for _, _, k, _ in found}) != len(found):
        fail("an alias repeats it")                # backstop: _plain_profiles_file refuses every alias first (round 3)
    words, key_lines = {}, set()
    for node, depth, k, v in found:
        line = k.start_mark.line
        m = _COMMON_LINE.match(lines[line]) if line < len(lines) else None
        if (depth != 1 or not any(node is b for b in blocks) or node.flow_style or root.flow_style or id(node) in words
                or k.style is not None or not isinstance(v, yaml.ScalarNode) or v.style is not None
                or v.value not in ("true", "false") or v.start_mark.line != line or v.end_mark.line != line
                or not m or len(m.group(1)) != k.start_mark.column or m.group(2) != v.value):
            fail(f"line {line + 1}: not a plain `common_ports: true|false` line directly in a block-style profile")
        words[id(node)] = v.value
        key_lines.add(line)
    for (name, entry), block in zip(profiles.items(), blocks):
        loaded, word = isinstance(entry, dict) and "common_ports" in entry, words.get(id(block))
        if loaded != (word is not None) or (loaded and (word == "true") is not entry["common_ports"]):
            fail(f"profile {name}: what loaded is not its one line")
    for i, ln in enumerate(lines):
        if "common_ports" in _COMMENT.split(ln, 1)[0] and i not in key_lines:
            fail(f"line {i + 1}: names it but is not its key")


def stage_problems(profiles: dict, profile: str, stages) -> list[str]:
    """Every stage a run asked for that its profile does not run, one refusal line each; empty
    means the selection is inside the profile (SAFE1, architect review 20 Nov).

    An engagement approves profiles by name, and `check` above compares only that name: the
    approval never sees `--stages`. So the profile's own `stages:` list in config/profiles.yml is
    what a profile name means, and a run may narrow it — `standard` with `--stages ports,web` is a
    smaller standard run — but never widen it: a `quick` approval running `versions`, `smb`, `tls`
    or anything else `quick` does not list is a run nobody approved. The CLI and the console both
    call this one function, so a stage the form refuses is the stage `scan run` would refuse, in
    the same words.

    Unknown stage names are the caller's own refusal (each caller already says "unknown stage" with
    the full list to choose from), so a caller passes only the known ones and a typo is not refused
    twice; one that does reach here is refused like any other stage outside the profile. A profile
    whose entry names no `stages:` list allows nothing: a run that names its stages under it is
    refused rather than read as unbounded. The line names the file, the profile and the field, as
    every profiles.yml refusal does. The checksum is untouched: the binding is the profile name the
    approval already hashes, read against the product's own profile file."""
    entry = profiles.get(profile) if isinstance(profiles, dict) else None
    allowed = entry.get("stages") if isinstance(entry, dict) else None
    allowed = [str(s) for s in allowed] if isinstance(allowed, (list, tuple)) else []
    shown = ", ".join(allowed) if allowed else "none"
    return [f"stage {s!r} is not in profile {profile!r} "
            f"(profiles.yml: {profile}: stages: {shown}); "
            f"an approval for {profile!r} covers only those stages"
            for s in dict.fromkeys(stages) if s not in allowed]


def profile_digest(entry) -> str:
    """sha256 of one profile entry from config/profiles.yml as canonical JSON (keys sorted), D-23 (Swayam 20 Nov: "record
    the stages now, hash it later"). The approval hashes only the profile's name, so a run records this digest (run.json
    and every audit line) with the entry itself: a profile whose stages, ports or nuclei setting changed after the
    approval shows up in the run's own records. Binding it into the approval hash is SCH1 v1.5."""
    blob = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def extra_ports(profile) -> list[int]:
    """The AI-service ports (AI1) one loaded profile names, [] when it names none."""
    ports = profile.get("extra_ports") if isinstance(profile, dict) else None
    return list(ports) if ports else []
