"""Optional Wazuh vulnerability-detector connector: a stub in M5b.

It only ever ADDS authenticated-layer facts and is never a dependency: the
vulns step works with `siem: none` and analyse_vulns never calls this. No HTTP
client, no indexer URL, no credentials, no query here. Greenbone with
credentials (M6) is the other future authenticated source.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from scanengine.vulnkb.model import VulnFinding


class WazuhNotConfiguredError(RuntimeError):
    """Raised only when a caller explicitly invokes the stub."""


class WazuhVulnSource(Protocol):
    def fetch_agent_vulnerabilities(self, agent_ids: list[str]) -> list["VulnFinding"]:
        """Authenticated-layer findings, confidence='authenticated'."""
        ...


class WazuhVulnSourceStub:
    def fetch_agent_vulnerabilities(self, agent_ids: list[str]) -> list["VulnFinding"]:
        raise WazuhNotConfiguredError(
            "Wazuh vulnerability layer is an optional connector, stubbed in M5b. It needs a "
            "read-only indexer user created on the manager (server change under the house "
            "rule) before implementation. The vulns step does not require it."
        )
