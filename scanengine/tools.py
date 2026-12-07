"""Where each tool lives, whether it can open raw sockets (root or cap_net_raw), and its version.

~/.local/bin is searched first: ProjectDiscovery's httpx lives there, and Fedora's
/usr/bin/httpx is a different program (the Python HTTP client).
"""
import os
import re
import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from scanengine.grammar import WINREG_INV_SCRIPT

LOCAL_BIN = Path.home() / ".local" / "bin"
BINARIES = {"nmap": ("nmap",), "nuclei": ("nuclei",), "naabu": ("naabu",), "httpx": ("httpx",),
            "arp-scan": ("arp-scan",), "nxc": ("nxc",), "testssl": ("testssl", "testssl.sh"),
            "ssh-audit": ("ssh-audit",), "ping": ("ping",)}
RAW_TOOLS = {"nmap", "naabu", "arp-scan"}
# Tools that run as a SCRIPT under an interpreter of the deployment's (the guard execs
# [interpreter, script, *args]; grammar.forced_before carries the script). The value names the
# interpreter family `find_impacket_python` looks for; the reader needs NetExec's impacket.
SCRIPT_TOOLS = {"winreg-inv": "impacket-python"}
# Informational: the reader(s) a run only needs when the site and its approval ask for it (the one
# tool a site with no `cred:` block never needs). Nothing in production reads it since the
# dashboard's missing-tools line was removed; it is kept as the marker a doctor or console check may
# use, and its value is pinned by tests/test_tools.py.
CREDENTIALED_TOOLS = ("winreg-inv",)
# The tools a stage calls: since M5, every tool in BINARIES, plus the script tools. Only these are
# a gap worth a console warning (a test keeps this in step with the guard.call sites in stages/).
# ping joins as optional, the way arp-scan is: the discover sweep stands without it, the
# TTL family hint is simply not said.
STAGE_TOOLS = ("nmap", "nuclei", "naabu", "arp-scan", "nxc", "httpx", "testssl", "ssh-audit",
               "ping", "winreg-inv")
# Guard tool names that run another tool's binary under their own grammar: testssl-mass is
# testssl.sh in mass mode (one call over the tls stage's targets file, plan E).
TOOL_ALIASES = {"testssl-mass": "testssl"}
# Fixed local argv per tool, so a version probe can never reach the network: the ProjectDiscovery
# tools get -duc, which switches their update-server check off, and every probe times out at 10 s
# (an identity probe that does is asked once more under 30 s: IDENTITY_TIMEOUTS, NEXT 393).
VERSION_ARGS = {"nmap": ["--version"], "nuclei": ["-version", "-duc"],
                "naabu": ["-version", "-duc"], "httpx": ["-version", "-duc"],
                "nxc": ["--version"], "testssl": ["--version"],
                "ssh-audit": ["-h"], "arp-scan": ["--version"], "ping": ["-V"],   # iputils ping refuses --version
                "winreg-inv": [str(WINREG_INV_SCRIPT), "--version"]}
VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")
# Binary identity: the guard runs whatever PATH order found, and a name proves nothing (Fedora's
# /usr/bin/httpx is the Python HTTP client). Per tool: the argv to probe (None = VERSION_ARGS) and
# a case-insensitive pattern only that program prints. nxc --version prints just a number and a
# codename, so nxc is identified from its --help banner. Strings measured 13 Nov on the installed builds.
IDENTITY: dict[str, tuple[list[str] | None, str]] = {
    "nmap": (None, r"Nmap version"), "nuclei": (None, r"Nuclei Engine Version"),
    "naabu": (None, r"projectdiscovery\.io"), "httpx": (None, r"projectdiscovery\.io"),
    "arp-scan": (None, r"^arp-scan \d"), "ssh-audit": (None, r"ssh-audit v"),
    "testssl": (None, r"testssl\.sh"), "nxc": (["--help"], r"netexec"),
    # only iputils' ping names its suite; a BusyBox ping prints its own usage banner instead
    "ping": (None, r"iputils"),
    # run under the interpreter `path` is (the guard's exec is [interpreter, script, --version])
    "winreg-inv": (VERSION_ARGS["winreg-inv"], r"^winreg-inv ")}
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# NEXT 393 (1 Dec): under three test suites' load the probe inventory took ~30 s and nxc and testssl,
# both fine, were refused as "not nxc ... replace it". A probe that runs out of time says nothing about
# the binary, so it is its own answer. It is retried once with a longer limit (a tool's identity wait is
# at most sum(IDENTITY_TIMEOUTS) = 40 s), and a tool still unconfirmed after that is rejected with the
# busy words below: it is never run, because "unconfirmed" is never "confirmed". TIMED_OUT is the row's
# `rejected`, which run.json records and the client's main report prints, so it names the tool and nothing
# on the scanner (r2 MUST-1, NEXT 385). A binary that really hangs reads "busy" for ever, so the operator's
# places (doctor.BUSY's fix line, `scan tools`) add HAND_CHECK: the identity probe's own fixed argv on that
# path (`hand_check`), for the operator to run, never the app.
IDENTITY_TIMEOUTS = (10, 30)
TIMED_OUT = "could not confirm {name} in time: the machine is busy; try again"
HAND_CHECK = "if a quiet machine still says this, run {check} by hand"
# NEXT 442 (safety r0 MINOR-2, pen 2 Dec): a flag the guard forces on every call of the tool must be one this build knows,
# or every call fails with no word on why. The identity probe's own output must list it; a build that does not is
# refused at the start with these words (path-free: they reach run.json and the report).
NEEDED_FLAGS = {"ssh-audit": "--skip-rate-test"}
TOO_OLD = "{name} is too old: its help lists no {flag}, which every call needs; install a newer {name}"
# The per-tool probes run side by side, one worker per tool on the fixed list at most, so the
# inventory takes about as long as its slowest tool (worst case: getcap 5 s + 40 s + version 10 s),
# not the sum of all nine. Each worker runs the same fixed argv a serial inventory ran.
PROBE_WORKERS = len(BINARIES) + len(SCRIPT_TOOLS)


class Identity(Enum):
    """What an identity probe found. Only CONFIRMED lets a tool run; every other answer, and any
    value that is not one of these, keeps it out of the guard's paths."""
    CONFIRMED = "confirmed"
    WRONG = "wrong"            # answered, and not as that tool; or could not be started at all
    TIMED_OUT = "timed out"    # no answer within either limit: nothing is known about the binary
    TOO_OLD = "too old"        # the tool, but its help lists no flag the guard forces on it (NEEDED_FLAGS)


@dataclass(frozen=True)
class ToolInfo:
    name: str
    path: str | None
    privileged: bool
    version: str | None = None
    rejected: str | None = None    # why a found binary is not used; set only by a probing inventory
    timed_out: bool = False        # rejected because its identity probe ran out of time (NEXT 393)
    too_old: bool = False          # rejected because its help lists no flag every call needs (NEXT 442, 444)

    def __post_init__(self):
        if self.timed_out and not self.rejected:
            # a tool that could not be confirmed is never a usable one: refuse to build it as such
            raise ValueError(f"{self.name}: a timed-out tool must carry its rejection")
        if self.too_old and not self.rejected:
            # a row flagged too_old but not rejected would read as usable (paths() keeps it, and the
            # doctor's rejected branch never sees it): the flag is only a why for a rejection, never a
            # reason to build one
            raise ValueError(f"{self.name}: a too-old tool must carry its rejection")


def _search_path() -> str:
    return os.pathsep.join(filter(None, [str(LOCAL_BIN), os.environ.get("PATH", "")]))


def find(name: str, search: str | None = None) -> str | None:
    for binary in BINARIES[name]:
        found = shutil.which(binary, path=search or _search_path())
        if found:
            return found
    return None


# the only basenames a script tool may be started under: a python interpreter, never a shell (nit
# 3). Running the reader's source under /bin/sh executes its first lines as shell.
PYTHON_BASENAME = re.compile(r"python(\d+(\.\d+)*)?")
# pip/distlib's long-path launcher (distlib/scripts.py `_build_shebang`): `#!/bin/sh` plus a
# second line `'''exec' <python> "$0" "$@"`, the python double-quoted when its path holds a space.
TRAMPOLINE = re.compile(r"'''exec'\s+(\"[^\"]+\"|'[^']+'|\S+)\s+\"\$0\"\s+\"\$\@\"")
READ_HEAD = 4096                    # enough for the `#!` line and distlib's second line


def _is_python(path: str) -> bool:
    """True for an absolute path whose basename is a python interpreter (`python`, `python3`,
    `python3.13`), the only thing a script tool may be run under."""
    return (path.startswith("/") and os.path.basename(path).startswith("python")
            and PYTHON_BASENAME.fullmatch(os.path.basename(path)) is not None)


def _trampoline_python(line: str) -> str | None:
    """The interpreter distlib's `'''exec'` line names, unquoted, or None when the line is not that
    shape or names no python (a shell trampoline is no interpreter for this reader)."""
    match = TRAMPOLINE.match(line.strip())
    if match is None:
        return None
    token = match.group(1)
    if token[0] in "\"'":
        token = token[1:-1]
    return token if _is_python(token) else None


def find_impacket_python(search: str | None = None) -> str | None:
    """The interpreter a script tool runs under: `SCAN_IMPACKET_PYTHON` when the deployment set it
    to an executable, else the exact interpreter NetExec's `nxc` runs under, else None. Never a
    guess: the read needs impacket, and python3 alone does not have it.

    Only a python interpreter is accepted (nit 3): `#!/usr/bin/env python3` names a launcher and an
    argument, not one interpreter, and `#!/bin/sh` is pip's long-path trampoline, whose second line
    names the real one (`_trampoline_python`). Anything else — a bash or perl wrapper — is None."""
    override = os.environ.get("SCAN_IMPACKET_PYTHON")
    if override and _is_python(override) and os.access(override, os.X_OK):
        return override                 # the same basename rule as the launchers below
    nxc = find("nxc", search)
    if not nxc:
        return None
    try:
        with open(nxc, "rb") as handle:
            head = handle.read(READ_HEAD)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    first, _, rest = head.decode("utf-8", "replace").partition("\n")
    parts = first[2:].strip().split()
    candidate = None
    if len(parts) == 1 and _is_python(parts[0]):
        candidate = parts[0]
    elif parts == ["/bin/sh"]:            # distlib's trampoline names the python on line two
        candidate = _trampoline_python(rest.split("\n", 1)[0])
    if candidate is None or not os.access(candidate, os.X_OK):
        return None
    return candidate


def _cap_field(line: str, path: str) -> str:
    """What getcap says about a file's capabilities: everything after the path it printed, minus
    the bare "=" some versions write between the two. The path is cut off by its own length, never
    by splitting on blanks: a path holding a space and "cap_net_raw=ep" would otherwise grant
    itself the capability. "" for a line that is not about that path, or names the path only."""
    if not line.startswith(path):
        return ""
    rest = line[len(path):].split()
    return " ".join(rest[1:] if rest[:1] == ["="] else rest)


def _grants_raw(field: str) -> bool:
    """Whether that capability field grants cap_net_raw in both the effective and the permitted
    set. One entry (`cap_net_raw=ep`), a comma list sharing its flags at the end
    (`cap_net_raw,cap_net_bind_service=ep`), or the older `+ep` spelling."""
    for entry in field.split():
        caps, sep, flags = entry.rpartition("=")
        if not sep:
            caps, sep, flags = entry.rpartition("+")
        if sep and "e" in flags and "p" in flags \
                and "cap_net_raw" in caps.replace(",", " ").split():
            return True
    return False


def has_raw_caps(path: str, run=subprocess.run) -> bool:
    """Whether the tool may open a raw socket: root, or getcap showing cap_net_raw effective AND
    permitted on the file itself. Only the text after the path counts (audit 10): getcap prints the
    path first, so a tool installed under a path containing cap_net_raw proves nothing."""
    if os.geteuid() == 0:
        return True
    try:
        # NEXT 415: getcap prints the path, which may hold bytes that are not UTF-8: replaced, so the path no longer
        # matches and grants nothing (fail closed), never a UnicodeDecodeError
        out = run(["getcap", path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return any(_grants_raw(_cap_field(line, path)) for line in (out or "").splitlines())


# No tool may upload results, or fetch templates or checks from outside, because of what the engine's
# environment holds (NEXT 91 N1, 25 Nov; xhigh review of 9701bbc). Checked against the strings of the
# pinned binaries (nuclei 3.11.1, httpx 1.12.0, naabu 2.7.0) and testssl.sh 3.2.5:
#   PDCP_*: PDCP_API_KEY, PDCP_API_SERVER, PDCP_TEAM_ID, PDCP_DASHBOARD_URL in all three PD tools (results
#     to ProjectDiscovery's cloud); the whole family goes, so a new name in a later release is covered too.
#   ENABLE_CLOUD_UPLOAD (all three; ENABLE_CLOUD_UPLOADS is in none of them, dropped as harmless spelling).
#   nuclei's custom-template sources GITHUB_TEMPLATE_REPO, GITLAB_SERVER_URL, GITLAB_REPOSITORY_IDS,
#     AWS_TEMPLATE_BUCKET, AZURE_CONTAINER_NAME, and NUCLEI_CONFIG_DIR (moves config.yaml elsewhere).
#     Not covered here: nuclei still reads its default config under HOME (kept), so a `dashboard: true`
#     written there would turn upload on with no variable set (NEXT: pin the config or check it in doctor).
#   PHONE_OUT: testssl's CRL/OCSP fetches (testssl.sh:155).
#   Proxies (NEXT 96): HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY and FTP_PROXY, in any case. A scan
#     tool must never route through, or leak target traffic to, a proxy that happens to be in the
#     operator's shell. The readers: Go net/http in nuclei, httpx and naabu (HTTP(S)_PROXY, NO_PROXY), httpx's
#     own env fallback, nuclei's ALL_PROXY; nmap's NSE scripts read none. A tool that reads none loses nothing.
# Everything else is inherited. Guard.env (every scan call) and _probe (every identity and version
# probe, the 30 s identity retry included) use it.
PHONE_HOME_PREFIXES = ("PDCP_",)
PHONE_HOME_NAMES = frozenset({"ENABLE_CLOUD_UPLOAD", "ENABLE_CLOUD_UPLOADS", "PHONE_OUT",
                              "GITHUB_TEMPLATE_REPO", "GITLAB_SERVER_URL", "GITLAB_REPOSITORY_IDS",
                              "AWS_TEMPLATE_BUCKET", "AZURE_CONTAINER_NAME", "NUCLEI_CONFIG_DIR"})


PROXY_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"})


def scrubbed_environ() -> dict[str, str]:
    """The engine's environment without any phone-home or proxy variable (a proxy name in any case), as a
    fresh dict per call. Every tool and every version probe starts with this one."""
    return {name: value for name, value in os.environ.items()
            if name not in PHONE_HOME_NAMES and not name.startswith(PHONE_HOME_PREFIXES)
            and name.upper() not in PROXY_NAMES}


def _probe(path: str, argv: list[str], run, limit: int,
           env: dict[str, str] | None = None) -> tuple[str | None, bool]:
    """(stdout + stderr of a fixed local probe argv, ANSI colour stripped, or None on any error;
    whether the error was the time limit). The probe starts with the scrubbed environment, as a scan
    call does (env-strip review MAJOR-1); a caller with its own (the tier door's pinned config, T7b r1) passes it."""
    try:
        # NEXT 415: a banner that is not UTF-8 is replaced, never a UnicodeDecodeError that took the whole inventory down;
        # the identity words then simply do not match (WRONG: the binary runs no scan)
        out = run([path, *argv], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=limit,
                  stdin=subprocess.DEVNULL, env=scrubbed_environ() if env is None else env)
    except subprocess.TimeoutExpired:
        return None, True
    except OSError:
        return None, False
    return ANSI_RE.sub("", f"{out.stdout or ''}\n{out.stderr or ''}"), False


def _output(path: str, argv: list[str], run) -> str | None:
    """A version probe's text, or None on any error or timeout (10 s)."""
    return _probe(path, argv, run, IDENTITY_TIMEOUTS[0])[0]


def version(name: str, path: str, run=subprocess.run) -> str | None:
    """The tool's own version number, or None: any error, timeout or unparseable output means
    the report says "not available", never a guess. The number is read from the line that names
    the tool where there is one (tools print banners and update notices alike), else the first
    number anywhere in the output."""
    argv = VERSION_ARGS.get(name)
    text = _output(path, argv, run) if argv is not None else None
    if text is None:
        return None
    fallback = None
    for line in text.splitlines():
        match = VERSION_RE.search(line)
        if not match:
            continue
        if name.lower() in line.lower():
            return match.group(1)
        if fallback is None:
            fallback = match.group(1)
    return fallback


def identity_argv(name: str) -> list[str] | None:
    """The fixed local argv a tool's identity probe runs (IDENTITY's own, else VERSION_ARGS), as a fresh
    list (a caller that changes it never changes a later probe), or None for a name with neither."""
    argv = IDENTITY.get(name, (None, None))[0]
    argv = argv if argv is not None else VERSION_ARGS.get(name)
    return list(argv) if argv is not None else None


def hand_check(name: str, path: str) -> str:
    """The identity probe as one shell-quoted command line, for the operator to run by hand when a
    quiet machine still cannot confirm the tool (words only: nothing here runs it). A name with no
    identity argv, which no timed-out row has, falls back to `<path> --version`."""
    return shlex.join([path, *(identity_argv(name) or ["--version"])])


def identity_check(name: str, path: str, run=subprocess.run) -> Identity:
    """Whether the binary at path is the tool it is named after. A probe that runs out of time is
    asked once more under the longer limit, with the same argv; still no answer is TIMED_OUT, which
    says nothing about the binary. Any other error (it cannot be started) and any answer without the
    tool's own words is WRONG, as is a name with no identity on file."""
    pattern = IDENTITY.get(name, (None, None))[1]
    argv = identity_argv(name)
    if pattern is None or argv is None:
        return Identity.WRONG
    for limit in IDENTITY_TIMEOUTS:
        text, timed_out = _probe(path, argv, run, limit)
        if not timed_out:
            break
    else:
        return Identity.TIMED_OUT
    if text is not None and re.search(pattern, text, re.IGNORECASE | re.MULTILINE) is not None:
        flag = NEEDED_FLAGS.get(name)
        return Identity.TOO_OLD if flag is not None and flag not in text else Identity.CONFIRMED
    return Identity.WRONG


def identify(name: str, path: str, run=subprocess.run) -> bool:
    """Whether the binary at path is the tool it is named after; False on any error or timeout, so a
    binary that cannot prove what it is never runs a scan."""
    return identity_check(name, path, run=run) is Identity.CONFIRMED


def _tool_info(name: str, search: str | None, probe: bool, run) -> ToolInfo:
    """One tool's inventory row. Allow-only: a probed tool keeps no rejection only when its identity
    is CONFIRMED; TIMED_OUT gets the busy words, TOO_OLD its own named words (the tool, but a build
    that lacks a flag every call needs), and anything else the wrong-binary words."""
    # a script tool has no binary of its own: its `path` is the interpreter it runs under, and the
    # probe argv (VERSION_ARGS/IDENTITY) starts with the script, so [path, *argv] is the real call
    path = find_impacket_python(search) if name in SCRIPT_TOOLS else find(name, search)
    privileged = bool(path) and name in RAW_TOOLS and has_raw_caps(path, run=run)
    if not (path and probe):
        return ToolInfo(name, path, privileged)
    outcome = identity_check(name, path, run=run)
    if outcome is Identity.CONFIRMED:
        return ToolInfo(name, path, privileged, version(name, path, run=run))
    if outcome is Identity.TIMED_OUT:
        return ToolInfo(name, path, privileged, None, TIMED_OUT.format(name=name), timed_out=True)
    if outcome is Identity.TOO_OLD:
        return ToolInfo(name, path, privileged, None, TOO_OLD.format(name=name, flag=NEEDED_FLAGS[name]),
                        too_old=True)
    return ToolInfo(name, path, privileged, None, f"not {name}: identity check failed")


def inventory(search: str | None = None, probe: bool = False,
              run=subprocess.run) -> dict[str, ToolInfo]:
    """`probe` runs each found tool's version argv and identity check; only a run asks for it,
    because the console reads the inventory on every page view and must never execute a scanning
    tool. A found binary that fails the identity check is kept (the run records it) but marked
    rejected, so paths() leaves it out and its stage skips as missing. A probing inventory runs the
    tools side by side in a pool of at most PROBE_WORKERS; the rows come back in BINARIES order, and
    an error no probe classifies stops the whole inventory, as a serial one would, with one difference:
    the other tools' probes are not cut short, they run to their own end (each capped by its time
    limits, up to ~55 s) before the error is raised, and a Ctrl-C waits for them the same way. That is
    harmless because every probe is a fixed local argv with no target (VERSION_ARGS, IDENTITY)."""
    names = (*BINARIES, *SCRIPT_TOOLS)
    if not probe:
        return {name: _tool_info(name, search, False, run) for name in names}
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        rows = {name: pool.submit(_tool_info, name, search, True, run) for name in names}
        return {name: row.result() for name, row in rows.items()}


def paths(infos: dict[str, ToolInfo]) -> dict[str, str]:
    """The tools the guard may start: found and not rejected (an alias only with its binary)."""
    found = {name: info.path for name, info in infos.items() if info.path and not info.rejected}
    return found | {alias: found[name] for alias, name in TOOL_ALIASES.items() if name in found}
