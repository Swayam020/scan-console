"""GIVEUP-1: what the scan tools say when they stop testing something on their own (spec §2).

Pure: reads text the guard already wrote, starts nothing. Each regex records the tool version it
was taken from (REGEX_VERSIONS); a run that used another version of the tool is "not checked for
this version", never a count of zero. A line that names no target of the stage is `unattributed`,
never assigned to one.
"""
import re
from urllib.parse import urlsplit

# the tool versions the patterns below were taken from (checked against the binaries, 25 Nov)
REGEX_VERSIONS = {"nuclei": "3.11.1", "nmap": "7.993"}

# `Skipped <host>:<port> from target list as found unresponsive <n> times` and the "permanently"
# variant. The text after the first token repeats address= and URLs, so only that token counts.
# "from target list" is required: the binary also prints "Skipped %s from parameter ... uninteresting".
NUCLEI_GIVEUP = re.compile(r"\bSkipped\s+(\S+)\s+from target list as found unresponsive\b")
NMAP_GIVEUP = re.compile(r"giving up on port because retransmission cap hit", re.IGNORECASE)
NMAP_ADDRESS = re.compile(r"Warning:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+giving up on port")
NMAP_BANNER = "Starting Nmap"


def _host_port(token: str) -> tuple[str, int] | None:
    parts = urlsplit(token if "://" in token else f"//{token}")
    try:
        port = parts.port
    except ValueError:
        return None
    return (parts.hostname, port) if parts.hostname and port is not None else None


def parse_nuclei(text: str) -> list[tuple[str, int]]:
    """(ip, port) of every web service nuclei says it stopped testing, in log order."""
    out = []
    for m in NUCLEI_GIVEUP.finditer(text):
        hp = _host_port(m.group(1))
        if hp:
            out.append(hp)
    return out


def parse_nmap(text: str) -> list[str]:
    """The addresses nmap says it stopped retrying probes to, in log order."""
    return [m.group(1) for m in NMAP_ADDRESS.finditer(text)]


def last_attempt(text: str) -> str:
    """An nmap log a retry appended to holds one `Starting Nmap` banner per attempt; only the last
    attempt's lines count (a give-up in a failed first try that the retry then got past is no gap).
    No banner: the whole text."""
    at = text.rfind(NMAP_BANNER)
    return text[at:] if at >= 0 else text


def attribute(found: list, targets: set) -> tuple[list, int]:
    """(found rows that are targets of the stage, each once; how many found rows were not)."""
    rows, seen, unattributed = [], set(), 0
    for item in found:
        if item in targets:
            if item not in seen:
                seen.add(item)
                rows.append(item)
        else:
            unattributed += 1
    return rows, unattributed


def version_check(tool: str, recorded: str | None) -> str | None:
    """None when the run's recorded tool version is the one the regex was taken from, else the
    words the counts and the report carry instead of a number."""
    if recorded == REGEX_VERSIONS[tool]:
        return None
    return f"not checked for this version ({tool} {recorded or 'unknown'})"


# the stage's logs (spec §2 table), relative to the run folder: file names and one-level globs
_STAGE_LOGS = {
    "web": ("nuclei", ("web-pass-*.log", "nuclei/*.log")),
    "ports": ("nmap", ("ports.log", "ports-fragile.log", "ports/*.log", "ports-extra*.log")),
    "versions": ("nmap", ("versions.log", "versions/*.log")),
}


def _json(path) -> object:
    import json
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _web_targets(run_dir) -> set:
    """(host, port) of every web service this run knew: web-services.json keys (plain and name URLs)."""
    table = _json(run_dir / "web-services.json")
    out = set()
    for url in table if isinstance(table, dict) else ():
        parts = urlsplit(url)
        try:
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except ValueError:
            continue
        if parts.hostname and port:
            out.add((parts.hostname, port))
    return out


def stage_counts(run_dir, stage: str, tools: dict | None) -> dict | None:
    """The stage's give-up counts, read from its logs after it ended; None when none of its logs is
    there (the tool did not run: no claim either way). `tools` is run.json's `tools` (name ->
    {"version": ...}). A tool version other than the regexes' gives `give_up_check` and no number.
    `gave_up` is the number of services (web) or devices (ports, versions), 0 when the check ran and
    found none; `gave_up_hosts` the rows (hidden count); `unattributed` only when non-zero."""
    tool, patterns = _STAGE_LOGS[stage]
    logs = sorted({p for pat in patterns for p in run_dir.glob(pat) if p.is_file()})
    if not logs:
        return None
    recorded = ((tools or {}).get(tool) or {}).get("version")
    said = version_check(tool, recorded)
    if said:
        return {"give_up_check": said}
    texts = [p.read_text(encoding="utf-8", errors="replace") for p in logs]
    if tool == "nuclei":
        found = [hp for t in texts for hp in parse_nuclei(t)]
        rows, unattributed = attribute(found, _web_targets(run_dir))
        hosts = [{"ip": ip, "port": port, "tool": tool} for ip, port in rows]
    else:
        table = _json(run_dir / "ports.json")
        known = set(table) if isinstance(table, dict) else set()
        found = [ip for t in texts for ip in parse_nmap(last_attempt(t))]
        rows, unattributed = attribute(found, known)
        hosts = [{"ip": ip, "tool": tool} for ip in rows]
    counts = {"gave_up": len(rows), "gave_up_hosts": hosts}
    if unattributed:
        counts["unattributed"] = unattributed
    return counts
