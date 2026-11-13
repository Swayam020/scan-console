"""Read-only Wazuh queries over SSH: the agent register and alerts mentioning the scanner.

Uses the triage skill's SSH_ASKPASS method. The askpass helper reads the password file in
place; the password never enters argv, the repo, the run folder or a log. Scripts are sent on
stdin to `sudo python3 -` and only read (global.db is opened mode=ro). The host and the
credential file come from the site (see scanengine.siem), so nothing here names one deployment.
"""
import os
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

AGENTS_PY = """\
import sqlite3
c = sqlite3.connect("file:/var/ossec/queue/db/global.db?mode=ro", uri=True)
for r in c.execute("select id,name,ip,register_ip,connection_status,last_keepalive,os_name from agent order by id"):
    print("|".join("" if x is None else str(x) for x in r))
"""

ALERTS_PY = """\
import collections, json, re, sys
from datetime import datetime, timezone
since, scanner = sys.argv[1], sys.argv[2]
path = sys.argv[3] if len(sys.argv) > 3 else "/var/ossec/logs/alerts/alerts.json"

def utc_stamp(ts):
    # alert timestamps carry a local offset, so compare real times, not strings;
    # %f takes at most 6 fraction digits, so trim longer ones instead of losing the alert
    ts = re.sub(r"(\\.\\d{6})\\d+", r"\\1", ts)   # backslashes doubled: ALERTS_PY is not raw
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    return None

counts = collections.Counter()
with open(path, errors="replace") as f:
    for line in f:
        if scanner not in line:
            continue
        try:
            a = json.loads(line)
        except ValueError:
            continue
        stamp = utc_stamp(a.get("timestamp", ""))
        if stamp is None or stamp < since:
            continue
        agent, rule = a.get("agent", {}), a.get("rule", {})
        if agent.get("ip") == scanner:
            continue                      # the scanning machine's own agent
        if agent.get("id") == "000" and rule.get("id") == "5715":
            continue                      # our own SSH login to the manager
        counts[(rule.get("id"), rule.get("level"), rule.get("description", "")[:80], agent.get("name"))] += 1
print(json.dumps([{"rule": k[0], "level": k[1], "description": k[2], "agent": k[3], "count": v}
                  for k, v in counts.most_common()]))
"""


class WazuhError(Exception):
    """The manager could not be queried; str(exc) says why."""


def utc_since(started_iso: str) -> str:
    return datetime.fromisoformat(started_iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _keepalive(value: str) -> int | None:
    """global.db's last_keepalive as Wazuh stores it, epoch seconds; empty (NULL, an agent that
    never connected) or 0 is no keepalive at all, not 1970."""
    try:
        epoch = int(value)
    except ValueError:
        return None
    return epoch if epoch > 0 else None


def parse_agents(text: str) -> list[dict]:
    """The register as rows: every agent whatever its connection_status (active, disconnected,
    never_connected, pending), so an installed agent that stopped reporting is still visible."""
    agents = []
    for line in text.splitlines():
        f = line.split("|")
        if len(f) == 7:
            agents.append({"id": f[0], "name": f[1], "ip": f[2], "status": f[4], "os": f[6],
                           "last_keepalive": _keepalive(f[5])})
    return agents


class SshRunner:
    def __init__(self, host: str, pass_file: Path, timeout: int = 120):
        self.host, self.pass_file, self.timeout = host, pass_file, timeout

    def __call__(self, script: str, args: list[str]) -> str:
        if not self.pass_file.exists():
            raise WazuhError(f"credential file {self.pass_file} is missing")
        with tempfile.TemporaryDirectory(prefix="scan-askpass-") as tmp:
            askpass = Path(tmp) / "askpass.sh"
            askpass.write_text(f'#!/bin/sh\ncat {shlex.quote(str(self.pass_file))}\n')
            askpass.chmod(0o700)
            env = {**os.environ, "SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
                   "DISPLAY": os.environ.get("DISPLAY", ":0")}
            remote = "sudo python3 - " + " ".join(shlex.quote(a) for a in args)
            try:
                proc = subprocess.run(
                    ["ssh", "-q", "-o", "StrictHostKeyChecking=accept-new",
                     "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
                     "-o", "NumberOfPasswordPrompts=1", self.host, remote],
                    input=script, capture_output=True, text=True, env=env, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                raise WazuhError(f"ssh to {self.host} timed out after {self.timeout} s") from None
        if proc.returncode != 0:
            raise WazuhError(f"ssh exited {proc.returncode}: {proc.stderr.strip()[-200:]}")
        return proc.stdout
