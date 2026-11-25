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
