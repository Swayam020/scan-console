"""SIEM connectors: what a stage may ask of the customer's SIEM, however it is reached.

A site picks one by siem.type; a stage only ever calls agents() and alerts_since(), so a second
SIEM means one class here plus one branch in for_site, not a new stage.
"""
import json
from functools import partial
from pathlib import Path
from typing import Protocol

from scanengine.guard import siem_ssh_argv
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
    injected in tests, so nothing here is exercised without a manager to talk to. `vet` is how the
    real runner's argv is vetted (GUARD-W): a scan run's `Guard.vet_siem` (grammar and audit line);
    with none given, the grammar alone against this connector's own host (the doctor's probe)."""

    def __init__(self, host: str, credential_file: Path, runner=None, vet=None):
        if runner is None:
            runner = SshRunner(host, credential_file,
                               vet if vet is not None else partial(siem_ssh_argv, siem_host=host))
        self.runner = runner

    def agents(self) -> Register:
        return parse_agents(self.runner(AGENTS_PY, []))

    def alerts_since(self, since_utc: str, scanner_ip: str) -> list[dict]:
        return json.loads(self.runner(ALERTS_PY, [since_utc, scanner_ip]))


def for_site(site: Site, guard=None) -> Siem | None:
    """The connector the site's siem.type asks for; None for a site with no SIEM. A scan run passes
    its guard, so the ssh call is vetted and audited by it; the doctor's `--probe` has no run, so
    its call is vetted by the same grammar and writes no audit line."""
    if site.siem_type == "wazuh":
        return WazuhSiem(site.siem_host, site.credential_file,
                         vet=guard.vet_siem if guard is not None else None)
    return None
