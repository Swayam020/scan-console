"""Which existing sites cover the chosen network, and which answer for it (spec §4.1-4.2).

Safety code, read-only: `select` decides whose allow, deny and fragile apply and refuses a managed site.
Fail closed: an acknowledgement that cannot be read, a covering site that will not load, or a folder with
no readable scope.allow is a `CoverRefused` naming the site, never a skipped site; a half-read network is
a `CoverRefused` too. A scope.allow that does not parse is NOT a refusal: the site is listed, unusable,
with a `why`. Nothing here writes.
"""
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

from scanengine import onboarding
from scanengine.authorisation import (GATEWAY_RETRY, MANAGED, ROUTE_UNREAD, AuthorisationError, load_acknowledgement,
                                      previous_version, route_unread)
from scanengine.scope import load_cidrs
from scanengine.scopeprop import Network
from scanengine.site import NAME_RE, SiteError, load_site
from scanengine.sitekey import MAX_N, holds_lines, site_key, site_state



KEY_RE = re.compile(r"net-[0-9a-f]{10}")        # the shape of a key site's name


class CoverRefused(ValueError):
    """A site could not be judged: the call refuses, naming it, and writes nothing."""

    def __init__(self, site: str, reason: str):
        super().__init__(f"site {site}: {reason}" if site else reason)
        self.site, self.reason = site, reason


@dataclass(frozen=True)
class CoverItem:
    site: str
    display_name: str
    created: str                      # ISO 8601 with an offset
    created_kind: str                 # "created" (the site.yml key) or "modified" (the mtime fallback)
    last_scan: str | None             # the newest run.json `started`, or None
    allow: tuple[str, ...]
    deny_lines: int
    fragile_lines: int
    deny: tuple[str, ...]              # the CIDRs of scope.deny / scope.fragile, for the new site's union
    fragile: tuple[str, ...]
    managed: bool
    exact: bool                       # a key site whose acknowledgement holds this CIDR + this MAC
    use_ok: bool                      # scope.allow is exactly the network
    why: str | None                   # non-null exactly when use_ok is False
    confirmed_at: datetime | None     # the newest acknowledgement entry for this CIDR (any gateway)
    ack_note: str | None = None       # an older-version acknowledgement: no ack, asked again (reason text)


@dataclass(frozen=True)
class Selection:
    kind: str                         # "none" | "exact" | "list" | "refused"
    items: tuple[CoverItem, ...] = ()
    winner: CoverItem | None = None
    others: tuple[CoverItem, ...] = ()
    reason: str | None = None
    site: str | None = None


def _created(site_dir: Path) -> tuple[str, str]:
    """(iso, kind): the `created:` key when it is a string or an aware timestamp that parses, else the
    mtime of site.yml labelled "modified". Never raises."""
    f = site_dir / "site.yml"
    try:
        value = yaml.safe_load(f.read_text(encoding="utf-8")).get("created")
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
            if value.utcoffset() is not None:
                return value.isoformat(timespec="seconds"), "created"
        elif isinstance(value, datetime) and value.utcoffset() is not None:
            return value.isoformat(timespec="seconds"), "created"
    except (OSError, ValueError, AttributeError, yaml.YAMLError):
        pass
    try:
        mtime = f.stat().st_mtime
    except OSError:
        mtime = 0.0
    return datetime.fromtimestamp(mtime).astimezone().isoformat(timespec="seconds"), "modified"


def _last_scan(runs: Path) -> str | None:
    best, best_dt = None, None
    if not runs.is_dir():
        return None
    for d in runs.iterdir():
        try:
            started = json.loads((d / "run.json").read_text(encoding="utf-8"))["started"]
            when = datetime.fromisoformat(started)
            if when.utcoffset() is None:
                continue                       # no offset: cannot be compared with one that has
        except (OSError, ValueError, KeyError, TypeError):
            continue                           # not a run (no readable run.json): audit.jsonl etc.
        if best_dt is None or when > best_dt:
            best, best_dt = started, when
    return best


def _is_template_copy(f: Path) -> bool:
    template = onboarding.TEMPLATE_DIR / f.name
    try:
        return template.is_file() and f.read_bytes() == template.read_bytes()
    except OSError:
        return False


def _lines(f: Path, site: str) -> list:
    try:
        return load_cidrs(f)
    except (ValueError, OSError) as exc:
        raise CoverRefused(site, f"{f.name} cannot be read: {exc}") from exc


def covering_sites(sites_root: Path, runs_root: Path, network: Network) -> list[CoverItem]:
    sites_root, runs_root = Path(sites_root), Path(runs_root)
    if network.gateway_ip is not None and network.gateway_mac is None:
        raise CoverRefused("", GATEWAY_RETRY)    # half a read: no stable identity to compare
    if route_unread(network):                    # NEXT 434 (r2 NIT-D): nor an unread default route
        raise CoverRefused("", ROUTE_UNREAD)
    net = ipaddress.IPv4Network(network.cidr)
    mac = (network.gateway_mac or "").lower() or None
    keys = {site_key(network.cidr, network.gateway_mac, n) for n in range(MAX_N + 1)}
    template_allow = onboarding.TEMPLATE_DIR / "scope.allow"
    items: list[CoverItem] = []
    for d in sorted(p for p in sites_root.iterdir() if p.is_dir() and NAME_RE.fullmatch(p.name)):
        name = d.name
        if name == onboarding.TEMPLATE_SITE:
            continue
        if KEY_RE.fullmatch(name) and site_state(sites_root, runs_root, name) == "orphan" \
                and (name in keys or not holds_lines(d)):
            continue      # a draft of THIS network's family, or any untouched draft: not covering (QSPN-DRAFT-2)
        allow_file = d / "scope.allow"
        try:
            data = allow_file.read_bytes()
        except OSError as exc:
            raise CoverRefused(name, f"scope.allow cannot be read: {exc}") from exc
        if template_allow.is_file() and data == template_allow.read_bytes():
            continue                           # still the template's own copy: nothing of this network
        unparseable, ack_note = None, None
        try:
            allow = load_cidrs(allow_file)
        except ValueError as exc:
            allow, unparseable = [], str(exc)
        if unparseable is None and not any(a.overlaps(net) for a in allow):
            continue                           # empty, or another network
        if unparseable is not None:            # load_site would refuse this scope: no site object, no entries
            site, ack = None, None
        else:
            try:
                site = load_site(name, root=sites_root)
            except (SiteError, OSError, ValueError) as exc:
                raise CoverRefused(name, f"covers this network but cannot be loaded: {exc}") from exc
            try:
                ack = load_acknowledgement(site)
            except AuthorisationError as exc:
                if previous_version(site) is None:      # edited, unreadable, copied: a refusal, as in scan run
                    raise CoverRefused(name, f"covers this network but cannot be loaded: {exc}") from exc
                ack, ack_note = None, str(exc)           # another engine's file: the old path (no ack + a reason)
            except (OSError, ValueError) as exc:
                raise CoverRefused(name, f"covers this network but cannot be loaded: {exc}") from exc
        entries = [e for e in (ack.networks if ack else ()) if e.cidr == network.cidr]
        exact = bool(mac) and name in keys and any((e.gateway_mac or "").lower() == mac for e in entries)
        confirmed = max((e.at for e in entries), default=None)
        lines = [str(a) for a in allow]
        if unparseable is not None:
            use_ok, why = False, f"scope.allow does not parse ({unparseable}): this site cannot be used"
        elif lines != [network.cidr]:
            use_ok, why = False, (f"scope.allow {', '.join(lines)} is not exactly {network.cidr}: "
                                  f"this site cannot be used for this network")
        else:
            use_ok, why = True, None
        created, kind = _created(d)
        deny, fragile = _lines(d / "scope.deny", name), _lines(d / "scope.fragile", name)
        items.append(CoverItem(
            site=name, display_name=site.display_name if site else name, created=created, created_kind=kind,
            last_scan=_last_scan(runs_root / name), allow=tuple(lines),
            deny_lines=len(deny), fragile_lines=len(fragile),
            deny=() if _is_template_copy(d / "scope.deny") else tuple(str(n) for n in deny),
            fragile=() if _is_template_copy(d / "scope.fragile") else tuple(str(n) for n in fragile),   # the
            # template's documentation addresses are counted (they apply on --use-site) but never copied or warned
            managed=any((d / "engagements").glob("*.yml")) if (d / "engagements").is_dir() else False,
            exact=exact, use_ok=use_ok, why=why, confirmed_at=confirmed, ack_note=ack_note))
    return items


def order_items(items) -> tuple[CoverItem, ...]:
    """Newest confirmation first; ties and sites with no entry by sorted site name."""
    items = list(items)
    dated = sorted((i for i in items if i.confirmed_at), key=lambda i: (-i.confirmed_at.timestamp(), i.site))
    return tuple(dated) + tuple(sorted((i for i in items if not i.confirmed_at), key=lambda i: i.site))


def select(items: list[CoverItem], network: Network) -> Selection:
    managed = sorted((i for i in items if i.managed), key=lambda i: i.site)
    if managed:
        m = managed[0]
        return Selection("refused", site=m.site,
                         reason=f"site {m.site}: {MANAGED}: a free scan never runs on it")
    exact = [i for i in items if i.exact]
    if len(exact) == 1:
        (w,) = exact
        if not w.use_ok:
            return Selection("refused", site=w.site, reason=f"site {w.site}: {w.why}")
        return Selection("exact", winner=w, others=order_items(i for i in items if i is not w), items=tuple(items))
    if not items:
        return Selection("none")
    return Selection("list", items=order_items(items))
