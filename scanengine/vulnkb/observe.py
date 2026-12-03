"""Observed services (the matchers' input) and distro-token detection."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ObservedService:
    device: str
    port: int | None
    banner: str
    cpe: str | None              # primary application CPE, if one can be chosen
    cpes: tuple[str, ...] = ()   # all nmap <cpe> values for this port (Task 13)
    version: str | None = None
    package: str | None = None   # e.g. 'openssh-server', if known
    distro_release: str | None = None  # Ubuntu codename if known (inventory or inferred)
    service: str | None = None   # nmap service name, e.g. 'ssh' (helps the package table)
    # NEXT 461: set on a service whose product version came from the web server's response (a
    # Server header or a tech entry), not from an nmap version probe; None on every nmap service.
    disclosed_in: str | None = None
    # the product text that response named, e.g. "PHP 8.4.26": what the row says it saw (client-read)
    disclosed_as: str | None = None


DISTRO_TOKENS = (
    # Case-insensitive search in banner, CPE target_sw, or cpe string.
    "ubuntu", "debian",
    "el7", "el8", "el9", "el10",
    "rhel", "centos", "rocky", "alma",
    "amzn", "amazon linux",
    "fedora", "sles", "suse", "opensuse",
)
# A token must not be glued to other letters ("almanac" is not Alma, "model7" is
# not el7); "Linux" alone is deliberately not a token (too broad).
_DISTRO_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in DISTRO_TOKENS) + r")(?![a-z]|(?<=el\d)\d)",
    re.IGNORECASE,
)


def distro_tokens(svc: ObservedService) -> list[str]:
    """Lower-cased distro tokens found in the banner and the CPE strings."""
    haystacks = [svc.banner or "", svc.cpe or "", *svc.cpes]
    found: list[str] = []
    for text in haystacks:
        for m in _DISTRO_RE.finditer(text):
            token = m.group(0).lower()
            if token not in found:
                found.append(token)
    return found


def banner_names_distro(svc: ObservedService) -> bool:
    """True if the banner or CPE names a distro token from DISTRO_TOKENS."""
    return bool(distro_tokens(svc))


def banner_names_ubuntu(svc: ObservedService) -> bool:
    return "ubuntu" in distro_tokens(svc)
