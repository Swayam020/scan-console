"""SIEM connectors: what a stage may ask of the customer's SIEM, however it is reached.

A site picks one by siem.type; a stage only ever calls agents() and alerts_since(), so a second
SIEM means one class here plus one branch in for_site, not a new stage.
"""
import json
from pathlib import Path
from typing import Protocol

from scanengine.site import Site
from scanengine.wazuh import AGENTS_PY, ALERTS_PY, Register, SshRunner, parse_agents


class Siem(Protocol):
    """Read-only SIEM queries: agents() returns the register rows — id, name, ip, status and os. A
    connector that read the register but not all of it returns a `scanengine.wazuh.Register`, whose
    `.dropped` says how many lines were not a row, so it can report a half-readable register instead
    of reporting nobody; a connector that returns plain rows is read as having dropped none.
    alerts_since() rows have the ALERTS_PY record shape."""

    def agents(self) -> list[dict]: ...

    def alerts_since(self, since_utc: str, scanner_ip: str | None) -> list[dict]: ...
    # a stage only calls this when it knows the scanner's own address; with none the run says
    # "alerts not checked" rather than asking a SIEM to search for nothing


class WazuhSiem:
    """The Wazuh manager over SSH: a script on stdin, its stdout parsed here. The runner is
    injected in tests, so nothing here is exercised without a manager to talk to."""

    def __init__(self, host: str, credential_file: Path, runner=None):
        self.runner = runner if runner is not None else SshRunner(host, credential_file)

    def agents(self) -> Register:
        return parse_agents(self.runner(AGENTS_PY, []))

    def alerts_since(self, since_utc: str, scanner_ip: str) -> list[dict]:
        return json.loads(self.runner(ALERTS_PY, [since_utc, scanner_ip]))


def for_site(site: Site) -> Siem | None:
    """The connector the site's siem.type asks for; None for a site with no SIEM."""
    if site.siem_type == "wazuh":
        return WazuhSiem(site.siem_host, site.credential_file)
    return None
