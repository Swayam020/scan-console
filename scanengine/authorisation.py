"""sites/<site>/authorisation.yml: the one-time acknowledgement a free/internal site scans under (D-24a).

A site with no engagement may be scanned only on a network its operator has seen and acknowledged
(Z0.1): `scan site authorise` shows this host's network and a token, and only that token writes the
acknowledgement. One acknowledgement per site, never per scan, and each one is a line in the site's
audit log. The file keeps a list of acknowledged networks (ONECLICK-2 E), each bound to what stood
when that network was acknowledged: its default gateway's MAC (None for a network with no readable
gateway, ONECLICK-3 DQ2), the deny and fragile entries, and the site's resolved intensity (ONECLICK-2
D, every profile covered). `check_ack` judges a free run against the one entry that matches the
allowed network and its gateway now: narrowing never asks again, widening does (D-24b).

The file carries a `checksum:` over everything it says, the `engagement.engagement_checksum` scheme:
an edit is a refusal, not a widening. It is a checksum, not a signature: it catches an edit, not
someone who re-hashes one. `on_host` catches a file copied from another machine.
"""
import hashlib
import ipaddress
import json
import os
import pwd
import re
import socket
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

import yaml

from scanengine import auditlog, onboarding
from scanengine.estimate import duration_text, estimate
from scanengine.intensity import KEYS, resolve_intensity
from scanengine.scope import Scope, load_cidrs
from scanengine.scopeprop import NO_GATEWAY_COST, Network, scope_token
from scanengine.site import Site

ACK_FILE = "authorisation.yml"
ACK_STATEMENT = ("I am authorised by the owner of these networks to scan them, and I accept that a "
                 "scan can slow or wake devices on them.")
ACK_VERSION = 1

NOT_ACKNOWLEDGED = ("this network is not acknowledged (or its gateway changed): "
                    "run scan quickstart or scan site authorise")
GATEWAY_RETRY = "gateway not in the neighbour table yet: retry in a moment"
MANAGED = "a managed site: use its engagement"
TEMPLATE = "sites/example is the template: make a site of your own with scan site new"
NO_GATEWAY_LINE = f"no gateway recorded: {NO_GATEWAY_COST}"
REACK = "acknowledge again (scan site authorise)"
_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2})+")
_ENTRY_KEYS = {"cidr", "gateway_mac", "deny", "fragile", "intensity", "at", "by_user", "on_host"}
_TOP_KEYS = {"site", "version", "statement_sha256", "networks", "checksum"}
BIND_LIST_MAX = 5            # the screen names up to this many deny / fragile entries, else counts


class AuthorisationError(ValueError):
    pass


@dataclass(frozen=True)
class AckNetwork:
    cidr: str
    gateway_mac: str | None
    deny: tuple[str, ...]        # as they stood when this network was acknowledged [R2:N1]
    fragile: tuple[str, ...]
    intensity: dict              # intensity.KEYS only, resolved: never preset / preset_explicit
    at: datetime                 # aware
    by_user: str
    on_host: str


@dataclass(frozen=True)
class Acknowledgement:
    site: str
    networks: tuple[AckNetwork, ...]
    statement_sha256: str
    version: int
    checksum: str


def statement_sha256() -> str:
    """The hash of the statement in force now: read at call time, so a changed statement is a new ack."""
    return hashlib.sha256(ACK_STATEMENT.encode()).hexdigest()


def ack_path(site: Site) -> Path:
    return site.dir / ACK_FILE


def site_refusal(site: Site) -> str | None:
    """Why this site can never hold an acknowledgement, or None: the template, or a managed site."""
    if site.name == onboarding.TEMPLATE_SITE or site.dir.resolve() == onboarding.TEMPLATE_DIR.resolve():
        return TEMPLATE
    if any(site.engagements_dir().glob("*.yml")):      # D-26: any engagement makes it managed [R:M6]
        return MANAGED
    return None


def _mac(value: str | None) -> str | None:
    return None if value is None else value.lower()


def network_token(network: Network) -> str:
    """The token for `network` with its MAC lowercased: the one the screen shows and the one
    `acknowledge` accepts, whatever case the neighbour table printed it in (scopeprop's sources
    already print lowercase, so this is `scope_token` as `scan scope propose` shows it)."""
    return scope_token(replace(network, gateway_mac=_mac(network.gateway_mac)))


def _short_host(name: str) -> str:
    """The host part a copied-file check compares: `laptop.local` and `laptop.lan` are one machine."""
    return name.split(".")[0].lower()


def _payload(ack: Acknowledgement) -> dict:
    return {"site": ack.site, "version": ack.version, "statement_sha256": ack.statement_sha256,
            "networks": [{"cidr": e.cidr, "gateway_mac": e.gateway_mac, "deny": list(e.deny),
                          "fragile": list(e.fragile), "intensity": dict(e.intensity),
                          "at": e.at.isoformat(), "by_user": e.by_user, "on_host": e.on_host}
                         for e in ack.networks]}


def ack_checksum(ack: Acknowledgement) -> str:
    """Checksum of everything the acknowledgement says (its own `checksum` aside), hashed as it was
    understood: the `engagement.engagement_checksum` scheme, so reformatting the file changes nothing."""
    return hashlib.sha256(json.dumps(_payload(ack), sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


# -- reading ----------------------------------------------------------------------------------------

def _bad(where: str, what: str) -> AuthorisationError:
    return AuthorisationError(f"{where}: {what}; remove it and acknowledge again (scan site authorise)")


def _text(value, field: str, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _bad(where, f"{field}: not a text")
    return value


def _cidr(value, field: str, where: str) -> str:
    if not isinstance(value, str):
        raise _bad(where, f"{field}: {value!r} is not a CIDR")
    try:
        return str(ipaddress.IPv4Network(value, strict=True))
    except ValueError:
        raise _bad(where, f"{field}: {value!r} is not a network address") from None


def _cidr_list(value, field: str, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise _bad(where, f"{field}: not a list")
    return tuple(_cidr(v, field, where) for v in value)


def _entry(raw, where: str) -> AckNetwork:
    if not isinstance(raw, dict) or set(raw) != _ENTRY_KEYS:
        raise _bad(where, f"networks: an entry must hold exactly {sorted(_ENTRY_KEYS)}")
    mac = raw["gateway_mac"]
    if mac is not None and (not isinstance(mac, str) or not _MAC_RE.fullmatch(mac)):
        raise _bad(where, f"networks: gateway_mac {mac!r} is not a MAC address")
    intensity = raw["intensity"]
    if (not isinstance(intensity, dict) or not set(intensity) <= set(KEYS)
            or any(type(v) is not int or v < 1 for v in intensity.values())):
        raise _bad(where, f"networks: intensity must map {', '.join(KEYS)} to whole numbers")
    at = raw["at"]
    try:
        at = datetime.fromisoformat(at) if isinstance(at, str) else None
    except ValueError:
        at = None
    if at is None or at.tzinfo is None:
        raise _bad(where, "networks: at must be a time with a UTC offset")
    return AckNetwork(cidr=_cidr(raw["cidr"], "networks: cidr", where), gateway_mac=mac,
                      deny=_cidr_list(raw["deny"], "networks: deny", where),
                      fragile=_cidr_list(raw["fragile"], "networks: fragile", where),
                      intensity=dict(intensity), at=at,
                      by_user=_text(raw["by_user"], "networks: by_user", where),
                      on_host=_text(raw["on_host"], "networks: on_host", where))


def _parse(where: str, doc, *, check_version: bool = True) -> Acknowledgement:
    """The document as an Acknowledgement, every field checked; `checksum` is the one it carries."""
    if not isinstance(doc, dict):
        raise _bad(where, "not a mapping")
    unknown = set(doc) - _TOP_KEYS
    if unknown:
        raise _bad(where, f"unknown key(s) {sorted(map(str, unknown))}")
    version = doc.get("version")
    if type(version) is not int:
        raise _bad(where, "version: not a whole number")
    if check_version and version != ACK_VERSION:
        raise AuthorisationError(f"{where}: version {version}, this engine reads version {ACK_VERSION}: "
                                 f"{REACK}")
    sha = doc.get("statement_sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise _bad(where, "statement_sha256: not a sha256")
    networks = doc.get("networks")
    if not isinstance(networks, list) or not networks:
        raise _bad(where, "networks: not a list of acknowledged networks")
    checksum = doc.get("checksum")
    return Acknowledgement(site=_text(doc.get("site"), "site", where),
                           networks=tuple(_entry(e, where) for e in networks),
                           statement_sha256=sha, version=version,
                           checksum=checksum if isinstance(checksum, str) else "")


def load_acknowledgement(site: Site) -> Acknowledgement | None:
    """The site's acknowledgement, None when it has none; a refusal when it was edited, cannot be
    read, belongs to another site or is of another version."""
    f = ack_path(site)
    if not f.exists():
        return None
    where = str(f)
    try:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise AuthorisationError(f"{where}: unreadable ({exc}); remove it and {REACK}") from exc
    ack = _parse(where, doc)
    if ack.checksum != ack_checksum(ack):
        raise AuthorisationError(f"{where}: edited after it was acknowledged; remove it and {REACK}")
    if ack.site != site.name:
        raise AuthorisationError(f"{where}: an acknowledgement of site {ack.site}, not {site.name}: "
                                 f"a copied file; remove it and {REACK}")
    return ack


# -- writing ----------------------------------------------------------------------------------------

def _uid() -> int:
    return os.getuid()


def _this_user() -> str:
    """Who is acknowledging: the login of the real uid, never an environment variable it could set
    for itself. SUDO_USER is believed only under root, where sudo set it (and only root can forge it)."""
    uid = _uid()
    try:
        real = pwd.getpwuid(uid).pw_name
    except KeyError:
        real = str(uid)
    sudo = os.environ.get("SUDO_USER")
    return sudo if uid == 0 and sudo else real


def _resolved_intensity(site: Site) -> dict:
    resolved, _ = resolve_intensity(site.intensity, note_default=False)
    return {k: getattr(resolved, k) for k in KEYS}


def _write(f: Path, text: str) -> Path:
    """The new file beside the old one, not yet in place: `os.replace` puts it there."""
    fd, tmp = tempfile.mkstemp(dir=f.parent, prefix=f".{f.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return Path(tmp)


def _audit_path(site: Site) -> Path:
    # cli.runs_dir() is the one answer; imported at call time because the CLI imports this module
    # (the `environment._site_runs_dir` precedent)
    from scanengine.cli import runs_dir
    return runs_dir() / site.name / auditlog.AUDIT


def _previous(site: Site, f: Path) -> tuple[AckNetwork, ...]:
    """The entries a new acknowledgement keeps: none from a file of another version or given under
    another statement (each needs acknowledging again anyway); an edited, unreadable or copied file
    is a refusal, left in place as the evidence it is."""
    if not f.exists():
        return ()
    try:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        doc = None
    if isinstance(doc, dict) and type(doc.get("version")) is int and doc["version"] != ACK_VERSION:
        return ()
    ack = load_acknowledgement(site)
    if ack is None or ack.statement_sha256 != statement_sha256():
        return ()
    return ack.networks


def acknowledge(site: Site, network: Network, *, token: str, now: datetime) -> Acknowledgement:
    """Acknowledge `network` for `site`, bound to its gateway MAC and to the deny, fragile and
    intensity in force now. It supersedes every older entry behind the same gateway whose range
    overlaps it; every other acknowledged network is kept as it was. Nothing is written unless every
    check passes."""
    refusal = site_refusal(site)
    if refusal:
        raise AuthorisationError(f"site {site.name}: {refusal}")
    if now.tzinfo is None:
        raise AuthorisationError("acknowledge: the time needs a UTC offset")
    if network.gateway_mac is not None and not _MAC_RE.fullmatch(_mac(network.gateway_mac)):
        raise AuthorisationError(f"site {site.name}: the gateway MAC {network.gateway_mac!r} is not a MAC; "
                                 "nothing written")
    if token != network_token(network):
        raise AuthorisationError(f"site {site.name}: the token does not match {network.cidr} as this "
                                 "machine sees it now; nothing written")
    allow = load_cidrs(site.dir / "scope.allow")
    if [str(n) for n in allow] != [network.cidr]:
        raise AuthorisationError(f"site {site.name}: scope.allow must hold exactly {network.cidr}, the "
                                 f"network acknowledged: run scan scope propose --site {site.name} --write")
    if network.gateway_ip is not None and network.gateway_mac is None:
        raise AuthorisationError(GATEWAY_RETRY)                      # [R2:N4]
    f = ack_path(site)
    mac = _mac(network.gateway_mac)
    stamp = datetime.fromisoformat(now.isoformat(timespec="seconds"))
    entry = AckNetwork(cidr=network.cidr, gateway_mac=mac,
                       deny=tuple(str(n) for n in load_cidrs(site.dir / "scope.deny")),
                       fragile=tuple(str(n) for n in load_cidrs(site.dir / "scope.fragile")),
                       intensity=_resolved_intensity(site), at=stamp, by_user=_this_user(),
                       on_host=socket.gethostname())
    # the newest acknowledgement of a range supersedes every older one behind the same gateway that
    # overlaps it (a netmask change): an older entry's looser deny can never outlive a newer one
    new_net = ipaddress.IPv4Network(entry.cidr)
    kept = [e for e in _previous(site, f)
            if e.gateway_mac != entry.gateway_mac or not ipaddress.IPv4Network(e.cidr).overlaps(new_net)]
    networks = sorted([*kept, entry],
                      key=lambda e: (ipaddress.IPv4Network(e.cidr), e.gateway_mac or ""))
    draft = Acknowledgement(site=site.name, networks=tuple(networks), statement_sha256=statement_sha256(),
                            version=ACK_VERSION, checksum="")
    ack = replace(draft, checksum=ack_checksum(draft))
    doc = {**_payload(ack), "checksum": ack.checksum}
    text = ("# One-time acknowledgement of the networks this site may be scanned on with no engagement\n"
            "# (D-24a), written by `scan site authorise`. Holds no secrets, but it names this network's addresses: keep it local. Any edit is a refusal.\n"
            f"# Statement acknowledged: {ACK_STATEMENT}\n"
            + yaml.safe_dump(doc, sort_keys=False))
    tmp = _write(f, text)
    try:
        # the audit line first: an acknowledgement that is in force is always one the log records
        auditlog.append(_audit_path(site), {
            "ts": stamp.isoformat(), "event": "acknowledged", "site": site.name, "cidr": entry.cidr,
            "gateway_mac": entry.gateway_mac, "by_user": entry.by_user, "on_host": entry.on_host,
            "statement_sha256": ack.statement_sha256, "checksum": ack.checksum})
        os.replace(tmp, f)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return ack


# -- judging ----------------------------------------------------------------------------------------

def _covered(text: str, nets) -> bool:
    n = ipaddress.IPv4Network(text)
    return any(n.subnet_of(c) for c in nets)


def one_network_line(site: Site, count: int) -> str:
    return (f"scope.allow holds {count} networks: one network per scan for now "
            f"(scan scope propose --site {site.name} --write)")


def matching_entries(ack: Acknowledgement, allowed: ipaddress.IPv4Network,
                     network: Network) -> list[AckNetwork]:
    """The acknowledged entries a free run of `allowed` behind `network`'s gateway answers to: the
    entry's range holds the allow CIDR (narrowing passes [R2:N3]) and its MAC is the gateway's now."""
    mac = _mac(network.gateway_mac)
    return [e for e in ack.networks
            if allowed.subnet_of(ipaddress.IPv4Network(e.cidr)) and e.gateway_mac == mac]


def check_ack(ack: Acknowledgement | None, site: Site, network: Network,
              scope: Scope | None = None) -> list[str]:
    """What stops a free run of `site` on `network` (this host's network as read now): empty = OK.

    What it judges is scope.allow's one CIDR, not `network.cidr`. `scope` is the run's own Scope (the
    object `cmd_run` loads once and hands the guard): given, its allow, deny and fragile are judged
    and the files are not read again, so the run's ranges (`authority.from_acknowledgement`, from
    that same object) are exactly what passed here [R:S2]. None reads the three files now."""
    problems: list[str] = []
    refusal = site_refusal(site)
    if refusal:
        problems.append(refusal)
    if ack is None:
        return problems + [NOT_ACKNOWLEDGED]
    if ack.site != site.name:
        problems.append(f"the acknowledgement is of site {ack.site}, not {site.name}")
    if ack.statement_sha256 != statement_sha256():
        problems.append(f"the acknowledgement statement has changed since this site was acknowledged: "
                        f"{REACK}")
    allow = list(scope.allow) if scope is not None else load_cidrs(site.dir / "scope.allow")
    if len(allow) != 1:
        problems.append(one_network_line(site, len(allow)))
        return problems
    (allowed,) = allow
    attached = ipaddress.IPv4Network(network.cidr)
    if not allowed.subnet_of(attached):
        problems.append(f"scope.allow's {allowed} is not on this machine's network {attached} now")
    if network.gateway_ip is not None and network.gateway_mac is None:
        problems.append(GATEWAY_RETRY)                           # [R2:N4]: not "changed"
        return problems
    matched = matching_entries(ack, allowed, network)
    if not matched:
        problems.append(NOT_ACKNOWLEDGED)
        return problems
    if len(matched) > 1:
        # `acknowledge` never leaves two same-gateway entries overlapping: only a hand-forged file can
        problems.append(f"more than one acknowledged entry matches {allowed}: not a file this machine "
                        f"wrote; {REACK}")
        return problems
    (entry,) = matched
    host = socket.gethostname()
    if _short_host(entry.on_host) != _short_host(host):
        problems.append(f"{entry.cidr} was acknowledged on {entry.on_host}, not on this machine "
                        f"({host}): a copied file; {REACK}")
    deny = scope.deny if scope is not None else load_cidrs(site.dir / "scope.deny")
    fragile = scope.fragile if scope is not None else load_cidrs(site.dir / "scope.fragile")
    problems += [f"{d} was in scope.deny when {entry.cidr} was acknowledged and is not denied now: "
                 f"a widening needs a new acknowledgement; {REACK}"
                 for d in entry.deny if not _covered(d, deny)]
    problems += [f"{x} was in scope.fragile when {entry.cidr} was acknowledged and is not fragile now: "
                 f"a widening needs a new acknowledgement; {REACK}"
                 for x in entry.fragile if not _covered(x, fragile)]
    now = _resolved_intensity(site)
    for key in KEYS:
        if key not in entry.intensity:
            problems.append(f"intensity {key} was not part of the acknowledgement of {entry.cidr}: {REACK}")
        elif now[key] > entry.intensity[key]:
            problems.append(f"intensity {key} {now[key]} is above the acknowledged {entry.intensity[key]}: "
                            f"a raise needs a new acknowledgement; {REACK}")
    return problems


# -- the screen -------------------------------------------------------------------------------------

def _binds(label: str, nets) -> str:
    if not nets:
        return f"{label} none"
    if len(nets) > BIND_LIST_MAX:
        return f"{label} {len(nets)} entries"
    return f"{label} " + ", ".join(str(n) for n in nets)


def screen(site: Site, network: Network) -> list[str]:
    """What the operator sees before acknowledging (Z0.1 [R:M3], [R:S8]): the statement, the network,
    its gateway, its size, the discover estimate, what the acknowledgement binds (deny, fragile,
    intensity) and the token. A gateway known by address but not yet in the neighbour table gets the
    retry line and no token [R2:N4]: a token for half a read would acknowledge the wrong network."""
    resolved, _ = resolve_intensity(site.intensity, note_default=False)
    seconds = estimate("discover", {"targets": network.address_count}, resolved)
    half_read = network.gateway_ip is not None and network.gateway_mac is None
    gateway = (f"{network.gateway_ip} ({_mac(network.gateway_mac)})" if network.gateway_mac
               else f"{network.gateway_ip}: {GATEWAY_RETRY}" if half_read else NO_GATEWAY_LINE)
    deny = load_cidrs(site.dir / "scope.deny")
    fragile = load_cidrs(site.dir / "scope.fragile")
    speeds = ", ".join(f"{k} {getattr(resolved, k)}" for k in KEYS)
    lines = [f"site {site.name}: acknowledge this network once, for every scan of it without an engagement",
             f"  statement: {ACK_STATEMENT}",
             f"  network:   {network.cidr} on {network.iface} (this machine {network.scanner_ip})",
             f"  gateway:   {gateway}",
             f"  addresses: {network.address_count}",
             f"  discover estimate: {duration_text(seconds) if seconds is not None else 'unknown'}",
             f"  binds:     {_binds('deny', deny)}; {_binds('fragile', fragile)}",
             f"  intensity: {resolved.preset} ({speeds})"]
    return lines if half_read else [*lines, f"  token: {network_token(network)}"]
