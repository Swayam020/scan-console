"""Where each tool lives, whether it can open raw sockets (root or cap_net_raw), and its version.

~/.local/bin is searched first: ProjectDiscovery's httpx lives there, and Fedora's
/usr/bin/httpx is a different program (the Python HTTP client).
"""
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

LOCAL_BIN = Path.home() / ".local" / "bin"
BINARIES = {"nmap": ("nmap",), "nuclei": ("nuclei",), "naabu": ("naabu",), "httpx": ("httpx",),
            "arp-scan": ("arp-scan",), "nxc": ("nxc",), "testssl": ("testssl", "testssl.sh"),
            "ssh-audit": ("ssh-audit",)}
RAW_TOOLS = {"nmap", "naabu", "arp-scan"}
# The tools a stage calls today; the rest of BINARIES arrive with M5. Only these are a gap worth
# a dashboard warning (a test keeps this in step with the guard.call sites in stages/).
STAGE_TOOLS = ("nmap", "nuclei")
# Fixed local argv per tool, so a version probe can never reach the network: the ProjectDiscovery
# tools get -duc, which switches their update-server check off, and every probe times out at 10 s.
VERSION_ARGS = {"nmap": ["--version"], "nuclei": ["-version", "-duc"],
                "naabu": ["-version", "-duc"], "httpx": ["-version", "-duc"],
                "nxc": ["--version"], "testssl": ["--version"],
                "ssh-audit": ["-h"], "arp-scan": ["--version"]}
VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")


@dataclass(frozen=True)
class ToolInfo:
    name: str
    path: str | None
    privileged: bool
    version: str | None = None


def _search_path() -> str:
    return os.pathsep.join(filter(None, [str(LOCAL_BIN), os.environ.get("PATH", "")]))


def find(name: str, search: str | None = None) -> str | None:
    for binary in BINARIES[name]:
        found = shutil.which(binary, path=search or _search_path())
        if found:
            return found
    return None


def has_raw_caps(path: str) -> bool:
    if os.geteuid() == 0:
        return True
    try:
        out = subprocess.run(["getcap", path], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "cap_net_raw" in out


def version(name: str, path: str, run=subprocess.run) -> str | None:
    """The tool's own version number, or None: any error, timeout or unparseable output means
    the report says "not available", never a guess. The number is read from the line that names
    the tool where there is one (tools print banners and update notices alike), else the first
    number anywhere in the output."""
    argv = VERSION_ARGS.get(name)
    if argv is None:
        return None
    try:
        out = run([path, *argv], capture_output=True, text=True, timeout=10,
                  stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    fallback = None
    for line in f"{out.stdout or ''}\n{out.stderr or ''}".splitlines():
        match = VERSION_RE.search(line)
        if not match:
            continue
        if name.lower() in line.lower():
            return match.group(1)
        if fallback is None:
            fallback = match.group(1)
    return fallback


def inventory(search: str | None = None, probe: bool = False) -> dict[str, ToolInfo]:
    """`probe` runs each found tool's version argv; only a run asks for it, because the console
    reads the inventory on every page view and must never execute a scanning tool."""
    infos = {}
    for name in BINARIES:
        path = find(name, search)
        privileged = bool(path) and name in RAW_TOOLS and has_raw_caps(path)
        infos[name] = ToolInfo(name, path, privileged,
                               version(name, path) if path and probe else None)
    return infos


def paths(infos: dict[str, ToolInfo]) -> dict[str, str]:
    return {name: info.path for name, info in infos.items() if info.path}
