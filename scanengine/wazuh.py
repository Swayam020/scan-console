"""Read-only Wazuh queries over SSH: the agent register and alerts mentioning the scanner.

Uses the triage skill's SSH_ASKPASS method. The askpass helper reads the password file in
place; the password never enters argv, the repo, the run folder or a log. Scripts are sent on
stdin to `sudo python3 -I -` (isolated: NEXT 432 O1) and only read (global.db is opened mode=ro). The host and the
credential file come from the site (see scanengine.siem), so nothing here names one deployment.

The ssh argv is not built here (GUARD-W). SshRunner hands `[host, *args]` to the vetter it was
given — a scan run's `Guard.vet_siem`, which vets it with the allow-only ssh grammar and writes the
audit line, or `guard.siem_ssh_argv` for the doctor, which has no run — and runs exactly the argv
that comes back. A refusal is a WazuhError naming the field, so the stage fails with the guard's
reason and ssh never starts.
"""
import json
import os
import shlex
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from scanengine.grammar import SIEM_SSH_OPTIONS, Refused

# NEXT 429 O1: one JSON array per row, ASCII (json.dumps escapes every character str.splitlines would break on, and
# every byte the register's text may hold): free text an agent reports (its OS name) can no longer end a row and start
# a forged one. A text column that is not UTF-8 reads with U+FFFD rather than stopping the read.
AGENTS_PY = """\
import json, sqlite3
c = sqlite3.connect("file:/var/ossec/queue/db/global.db?mode=ro", uri=True)
c.text_factory = lambda b: b.decode("utf-8", "replace")
for r in c.execute("select id,name,ip,register_ip,connection_status,last_keepalive,os_name from agent order by id"):
    print(json.dumps(list(r)))
"""

ALERTS_PY = """\
import collections, json, re, sys
from datetime import datetime, timezone
since, scanner = sys.argv[1], sys.argv[2]
# the scanner as a whole address: 10.0.0.1 must not count 10.0.0.15 or 110.0.0.1 (M2)
mentions = re.compile(r"(?<![0-9.])" + re.escape(scanner) + r"(?![0-9])")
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
        if mentions.search(line) is None:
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


REGISTER_FIELDS = 7         # AGENTS_PY's SELECT list, in that order; os_name is the last field


class Register(list):
    """The register rows, with `dropped` on them: how many lines of the register were not a row.
    A plain list of rows everywhere it is used, so every reader that only wants the agents keeps
    working — a SIEM that reports rows and nothing else is read as nothing dropped — and the one
    reader that has to say how much of the register it could not read (audit item 3) reads the
    count off the rows it was handed, instead of calling a dropped register an empty one."""

    def __init__(self, rows, dropped: int = 0):
        super().__init__(rows)
        self.dropped = dropped


def register_dropped(rows) -> int:
    """How many register lines the reader could not use: 0 for anything that is not a `Register`."""
    return getattr(rows, "dropped", 0)


def register_unreadable(rows) -> bool:
    """More than half the register's lines are not rows: it is no register. The wazuh stage then writes none and the
    inventory reads a .txt one as none (NEXT 432 OD-1), so both say "not checked" rather than "no agent" everywhere."""
    dropped = register_dropped(rows)
    return dropped * 2 > len(rows) + dropped


def _row(fields) -> dict | None:
    """One register row from AGENTS_PY's seven values, or None when they are not seven scalars of the right kind."""
    if not isinstance(fields, list) or len(fields) != REGISTER_FIELDS:
        return None
    if not all(x is None or isinstance(x, str) or (isinstance(x, int) and not isinstance(x, bool)) for x in fields):
        return None
    f = ["" if x is None else str(x) for x in fields]
    return {"id": f[0], "name": f[1], "ip": f[2], "status": f[4], "os": f[6], "last_keepalive": _keepalive(f[5])}


def parse_agents(text: str) -> Register:
    """The register as AGENTS_PY prints it: every agent whatever its connection_status (active, disconnected,
    never_connected, pending), so an installed agent that stopped reporting is still visible, plus the count of lines
    that are not a row (`Register.dropped`). One JSON array per line, split at "\\n" only (NEXT 429 O1: str.splitlines
    also breaks on \\x0b, \\x1c-\\x1e, \\x85, \\u2028..., which let an agent's OS name forge a second, active row); a
    line that is not an array of the register's seven scalars is counted, a blank line is neither."""
    agents, dropped = [], 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            row = _row(json.loads(line))
        except (ValueError, RecursionError):     # RecursionError: a line nested too deep (safety r0 N2)
            row = None
        if row is None:
            dropped += 1
            continue
        agents.append(row)
    return Register(agents, dropped)


def parse_pipe_register(text: str) -> Register:
    """The old wire format, `|`-joined fields, as M1 run folders and import-harness folders hold it
    (inventory.AGENTS_TXT): data already on disk, read as it always was. The split is capped at the register's
    own field count because the last field — the OS name — is free text and may hold a `|` itself:
    an exact field count used to drop such a row, and a whole register of them, with no count and no
    reason (audit item 3). A line with fewer fields than the register has is no row and is counted;
    a blank line is neither. Split at "\\n" only, one trailing "\\r" taken off (safety r0 M1: the OS name is the
    same free text here, and `scan import-harness` still copies such a file into a new run). A line holding a NUL is no
    row and is counted (NEXT 432 NIT-1). A CR-only (classic Mac) file reads as one line, its rows folded into the first
    OS name: fail-closed (the lost rows' devices read absent), no known producer (429 critical r1 NIT-2)."""
    agents, dropped = [], 0
    for line in text.split("\n"):
        line = line[:-1] if line.endswith("\r") else line
        if not line.strip():
            continue
        if "\x00" in line:          # NEXT 432 NIT-1: no register text holds a NUL; a UTF-16 file holds one per character
            dropped += 1
            continue
        f = line.split("|", REGISTER_FIELDS - 1)
        if len(f) != REGISTER_FIELDS:
            dropped += 1
            continue
        agents.append({"id": f[0], "name": f[1], "ip": f[2], "status": f[4], "os": f[6],
                       "last_keepalive": _keepalive(f[5])})
    return Register(agents, dropped)


# NEXT 432 r1 NIT-1: the wall's own literal, not the grammar's SIEM_REMOTE: a grammar that slid back to `sudo python3 -`
# is still refused here (tests pin grammar.SIEM_REMOTE to the same words)
ISOLATED_READ = ("sudo", "python3", "-I", "-")


def siem_remote(args: list[str]) -> str:
    """The one remote command an ssh call may carry: ISOLATED_READ plus each argument shell-quoted, as the grammar
    builds it."""
    return " ".join(ISOLATED_READ) + " " + " ".join(shlex.quote(a) for a in args)


class SshRunner:
    """One read-only script per call, on the manager over ssh. `vet` is required: there is no way
    to build a runner whose ssh call skips the guard's grammar."""

    def __init__(self, host: str, pass_file: Path, vet, timeout: int = 120):
        self.host, self.pass_file, self.vet, self.timeout = host, pass_file, vet, timeout

    def __call__(self, script: str, args: list[str]) -> str:
        if not self.pass_file.exists():
            raise WazuhError(f"credential file {self.pass_file} is missing")
        # vetted (and, in a run, audited) before any askpass helper exists: a refused call leaves
        # nothing behind and never starts ssh
        try:
            argv = self.vet([self.host, *args])
        except Refused as exc:
            raise WazuhError(f"guard refused the ssh call: {exc}") from None
        # second wall (NEXT 432 O1): ssh runs only the one argv the grammar builds, the isolated read on this runner's
        # host; any other remote command (the old `sudo python3 -` among them) is refused before ssh starts
        if argv != ["ssh", *SIEM_SSH_OPTIONS, "--", self.host, siem_remote(args)]:
            raise WazuhError("the vetted ssh call is not the isolated read on this host; its remote command is refused")
        with tempfile.TemporaryDirectory(prefix="scan-askpass-") as tmp:
            askpass = Path(tmp) / "askpass.sh"
            askpass.write_text(f'#!/bin/sh\ncat {shlex.quote(str(self.pass_file))}\n')
            askpass.chmod(0o700)
            env = {**os.environ, "SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
                   "DISPLAY": os.environ.get("DISPLAY", ":0")}
            # the argv is the grammar's (scanengine/grammar.py, vet_siem_ssh): the options forced,
            # `--` before the host so it is only ever the destination (OpenSSH getopt; checked with
            # `ssh -G -- -oProxyCommand=id x`: refused as a hostname, never an option. M1), and the
            # remote command `sudo python3 -I -` plus the shell-quoted args
            # NEXT 427: UTF-8 whatever the locale, errors="replace": bytes that are not UTF-8 in the manager's answer or
            # in ssh's stderr read as U+FFFD instead of raising; a line that is then no register row is dropped and
            # counted, an answer that is then no JSON is the ValueError it was. The script is ASCII: it goes on stdin
            # unchanged
            try:
                proc = subprocess.run(
                    argv, input=script, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
                    timeout=self.timeout)
            except subprocess.TimeoutExpired:
                raise WazuhError(f"ssh to {self.host} timed out after {self.timeout} s") from None
        if proc.returncode != 0:
            raise WazuhError(f"ssh exited {proc.returncode}: {proc.stderr.strip()[-200:]}")
        return proc.stdout
