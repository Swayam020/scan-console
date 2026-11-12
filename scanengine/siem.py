"""SIEM connectors: what a stage may ask of the customer's SIEM, however it is reached.

A site picks one by siem.type; a stage only ever calls agents() and alerts_since(), so a second
SIEM means one class here plus one branch in for_site, not a new stage.
"""
import json
from pathlib import Path
from typing import Protocol

from scanengine.site import Site
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, SshRunner, parse_agents


class Siem(Protocol):
    """Read-only SIEM queries: agents() rows carry id, name, ip, status and os, alerts_since()
    rows have the ALERTS_PY record shape."""

    def agents(self) -> list[dict]: ...

    def alerts_since(self, since_utc: str, scanner_ip: str) -> list[dict]: ...


class WazuhSiem:
    """The Wazuh manager over SSH: a script on stdin, its stdout parsed here. The runner is
    injected in tests, so nothing here is exercised without a manager to talk to."""

    def __init__(self, host: str, credential_file: Path, runner=None):
        self.runner = runner if runner is not None else SshRunner(host, credential_file)

    def agents(self) -> list[dict]:
        return parse_agents(self.runner(AGENTS_PY, []))

    def alerts_since(self, since_utc: str, scanner_ip: str) -> list[dict]:
        return json.loads(self.runner(ALERTS_PY, [since_utc, scanner_ip]))


def for_site(site: Site) -> Siem | None:
    """The connector the site's siem.type asks for; None for a site with no SIEM."""
    if site.siem_type == "wazuh":
        return WazuhSiem(site.siem_host, site.credential_file)
    return None
