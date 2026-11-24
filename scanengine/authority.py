"""What a run is authorised by: an engagement, or the site's acknowledgement (D-24a). One shape.

`scan run --engagement ID` is gated as it always was (`engagement.check`) and its approval becomes an
`Authority` with `from_engagement`. `scan run` with no engagement is a free run: `free_authority`
judges the site's acknowledgement against the network this machine is on now (ONECLICK-1/2/3) and,
only when nothing stops it, gives an `Authority` from `from_acknowledgement`. Either way `cmd_run`
reads one value for the ranges the guard's scope is narrowed to, the end of the window the guard
holds, the intensity cap, and what run.json and every audit line record.

The judged CIDR is the run's own Scope's (`ranges = (str(scope.allow[0]),)`): the one object
`cmd_run` loads, `check_ack` judges and the guard is handed, so nothing between the check and the
run can widen what is scanned [R:S2]. Fragile and deny are that Scope's too: a free run goes through
the same narrowing and the same guard as an engagement run.
"""
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from scanengine import authorisation, scopeprop
from scanengine.authorisation import Acknowledgement, AuthorisationError
from scanengine.intensity import Intensity
from scanengine.scope import Scope
from scanengine.scopeprop import Network
from scanengine.site import Site

FREE_RUN_MAX = timedelta(hours=8)          # ONECLICK-1: the guard stops a free run after this
NO_AUTHORITY = ("no engagement and no acknowledgement: run scan quickstart --site {site} "
                "(free/internal) or pass --engagement ID")


@dataclass(frozen=True)
class Authority:
    kind: Literal["engagement", "acknowledgement"]
    id: str
    checksum: str
    ranges: tuple[str, ...]           # what the run's scope is narrowed to
    not_after: datetime               # the guard starts no tool after this (aware)
    intensity: Intensity | None       # the approval's cap; None = the site's own
    record: dict                      # run.json `authorisation` for an acknowledgement


def from_engagement(eng, checksum: str) -> Authority:
    """An approval that `engagement.check` has passed, as the run reads it."""
    return Authority(kind="engagement", id=eng.id, checksum=checksum, ranges=tuple(eng.ranges),
                     not_after=eng.end, intensity=eng.intensity,
                     record={"id": eng.id, "checksum": checksum})


def from_acknowledgement(ack: Acknowledgement, network: Network, scope: Scope,
                         now: datetime) -> Authority:
    """The acknowledgement `check_ack(ack, site, network, scope)` has passed, as the run reads it:
    the ranges are `scope`'s one allow CIDR, the one that was judged. Refuses (AuthorisationError)
    whatever the check could not have passed, so a caller that skipped it still gets no Authority."""
    if now.tzinfo is None:
        raise AuthorisationError("a free run's start time needs a UTC offset")
    if len(scope.allow) != 1:
        raise AuthorisationError(f"scope.allow holds {len(scope.allow)} networks: not judged")
    (allowed,) = scope.allow
    matched = authorisation.matching_entries(ack, allowed, network)
    if len(matched) != 1:
        raise AuthorisationError(f"{allowed} behind {network.gateway_mac or 'no gateway'} is not "
                                 "one acknowledged network: not judged")
    (entry,) = matched
    aid = "ack-" + ack.checksum[:12]
    return Authority(kind="acknowledgement", id=aid, checksum=ack.checksum,
                     ranges=(str(allowed),), not_after=now + FREE_RUN_MAX, intensity=None,
                     record={"id": aid, "checksum": ack.checksum, "cidr": entry.cidr,
                             "gateway_mac": entry.gateway_mac, "by_user": entry.by_user,
                             "on_host": entry.on_host, "at": entry.at.isoformat()})


def attached_network(scope: Scope, site: Site,
                     read_host: Callable[[], tuple[str, str, str]] | None = None
                     ) -> tuple[Network | None, list[str]]:
    """The network this machine is on now that holds scope.allow's one CIDR [R:M8], or why none."""
    if len(scope.allow) != 1:
        return None, [authorisation.one_network_line(site, len(scope.allow))]
    (allowed,) = scope.allow
    proposal = scopeprop.propose(*(read_host or scopeprop.read_host)())
    holding = [n for n in proposal.networks if allowed.subnet_of(ipaddress.IPv4Network(n.cidr))]
    if not holding:
        on = ", ".join(n.cidr for n in proposal.networks) or "no network it could scan"
        return None, [f"scope.allow's {allowed} is not on a network this machine is on now ({on}): "
                      f"run scan quickstart --site {site.name}"]
    if len(holding) > 1:                              # nested subnets on two interfaces: fail closed
        return None, [f"scope.allow's {allowed} is on more than one of this machine's networks "
                      f"({', '.join(n.cidr for n in holding)}): one network per scan for now"]
    return holding[0], []


def free_authority(site: Site, scope: Scope, now: datetime,
                   read_host: Callable[[], tuple[str, str, str]] | None = None
                   ) -> tuple[Authority | None, list[str]]:
    """A free run's authority, or every line that stops it (None, problems). `scope` is the run's
    own Scope; `read_host` the three `ip -4` texts (default `scopeprop.read_host`, looked up now)."""
    refusal = authorisation.site_refusal(site)
    if refusal:
        return None, [refusal]                       # the template, or a managed site [R:M6]
    try:
        ack = authorisation.load_acknowledgement(site)
    except AuthorisationError as exc:                 # edited, unreadable, copied, other version
        return None, [str(exc)]
    if ack is None:
        return None, [NO_AUTHORITY.format(site=site.name)]
    network, problems = attached_network(scope, site, read_host)
    if network is None:
        return None, problems
    problems = authorisation.check_ack(ack, site, network, scope)
    if problems:
        return None, problems
    return from_acknowledgement(ack, network, scope, now), []
