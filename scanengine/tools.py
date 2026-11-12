"""Where each tool lives and whether it can open raw sockets (root or cap_net_raw).

~/.local/bin is searched first: ProjectDiscovery's httpx lives there, and Fedora's
/usr/bin/httpx is a different program (the Python HTTP client).
"""
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

LOCAL_BIN = Path.home() / ".local" / "bin"
BINARIES = {"nmap": ("nmap",), "nuclei": ("nuclei",), "naabu": ("naabu",), "httpx": ("httpx",),
            "arp-scan": ("arp-scan",), "nxc": ("nxc",), "testssl": ("testssl", "testssl.sh"),
            "ssh-audit": ("ssh-audit",)}
RAW_TOOLS = {"nmap", "naabu", "arp-scan"}


@dataclass(frozen=True)
class ToolInfo:
    name: str
    path: str | None
    privileged: bool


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


def inventory(search: str | None = None) -> dict[str, ToolInfo]:
    infos = {}
    for name in BINARIES:
        path = find(name, search)
        privileged = bool(path) and name in RAW_TOOLS and has_raw_caps(path)
        infos[name] = ToolInfo(name, path, privileged)
    return infos


def paths(infos: dict[str, ToolInfo]) -> dict[str, str]:
    return {name: info.path for name, info in infos.items() if info.path}
