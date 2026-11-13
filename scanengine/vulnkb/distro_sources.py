"""Pluggable distro layer. UbuntuOvalSource is the M5b implementation.

Follow-ups, not in this milestone: DebianOvalSource and RhelOvalSource on the
same interface, fed from Debian and RHEL OVAL.
"""
from __future__ import annotations

from typing import Protocol

from scanengine.vulnkb.match_banner import BannerMatch
from scanengine.vulnkb.match_distro import DistroDecision, decide_ubuntu
from scanengine.vulnkb.observe import ObservedService, banner_names_ubuntu
from scanengine.vulnkb.store import VulnStore


class DistroSource(Protocol):
    name: str

    def match(
        self,
        services: list[ObservedService],
        store: VulnStore,
        banner_matches: list[BannerMatch],
    ) -> list[DistroDecision]: ...


class UbuntuOvalSource:
    name = "ubuntu"

    def match(
        self,
        services: list[ObservedService],
        store: VulnStore,
        banner_matches: list[BannerMatch],
    ) -> list[DistroDecision]:
        return [decide_ubuntu(b.service, b.cve_id, store)
                for b in banner_matches if banner_names_ubuntu(b.service)]
