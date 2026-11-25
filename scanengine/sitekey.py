"""The site key of one network and what state a key site is in (spec §3 steps 6-7).

A per-network site is named `net-` plus 10 hex of a hash of the network's CIDR and its gateway MAC: no
address text in the name, so two clients on one private range with different gateways never share a
site. The key is NOT a secret (a CIDR-only key hashes back from the private /24s): treat it like an
address. Pure functions over the sites and runs folders; nothing here writes.
"""
import hashlib
import ipaddress
from pathlib import Path
from typing import Literal

from scanengine import onboarding
from scanengine.authorisation import _MAC_RE, ACK_FILE
from scanengine.scopeprop import shared_router_mac
from scanengine.site import NAME_RE

MAX_N = 9               # the highest key number tried: beyond it a call that must create a site refuses

State = Literal["absent", "orphan", "in_use"]


def site_key(cidr: str, mac: str | None, n: int = 0) -> str:
    """`net-` + 10 hex of sha256("<cidr>|<mac>") for n = 0, "<cidr>|<mac>|<n>" for n >= 1. `mac` is
    lowercased; no MAC, or a shared router MAC (propose clears it), is the empty string. The CIDR is
    normalised (`str(IPv4Network(cidr))`: a host-bits CIDR is a ValueError) and a MAC that is not one is
    a ValueError, so no spelling of one network gives two keys."""
    cidr = str(ipaddress.IPv4Network(cidr))
    mac = (mac or "").lower()
    if mac and not _MAC_RE.fullmatch(mac):
        raise ValueError(f"{mac!r} is not a MAC address")
    if shared_router_mac(mac):
        mac = ""
    text = f"{cidr}|{mac}" + (f"|{n}" if n else "")
    return "net-" + hashlib.sha256(text.encode()).hexdigest()[:10]


LABEL = "# from site "          # the comment that precedes every line copied from a covering site


def _union_block(sources: dict[str, list[str]]) -> str:
    """The lines copied from covering sites (QSPN-COVER-SCOPE-25N), each preceded by its sources."""
    def key(cidr):
        return ipaddress.IPv4Network(cidr)
    return "".join(f"{LABEL}{', '.join(sorted(set(src)))}\n{cidr}\n"
                   for cidr, src in sorted(sources.items(), key=lambda kv: key(kv[0])))


def write_union(site_dir: Path, files: dict[str, dict[str, list[str]]]) -> None:
    """Rewrite scope.deny and scope.fragile of a site WE made as the template's comment header plus the
    labelled lines copied from covering sites (`files`: file name -> {cidr: [source site, ...]}); an empty
    mapping leaves the header alone. Only ever called on a machine-written site (an orphan)."""
    for fname in ("scope.deny", "scope.fragile"):
        template = onboarding.TEMPLATE_DIR / fname
        header = onboarding._comment_header(template.read_text(encoding="utf-8"))
        onboarding._replace_text(Path(site_dir) / fname, header + _union_block(files.get(fname, {})))


def _machine_written(f: Path, template: Path) -> bool:
    """A deny or fragile file still the template's own copy, its comment header, or that header plus
    lines each labelled with the covering site they were copied from (`write_union`); a missing file is
    not machine-written (fail closed)."""
    if not f.is_file() or not template.is_file():
        return False
    data = f.read_bytes()
    header = onboarding._comment_header(template.read_text(encoding="utf-8"))
    if data in (template.read_bytes(), header.encode("utf-8")):
        return True
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text.startswith(header):
        return False
    prev = ""
    for line in text[len(header):].splitlines():
        if line.strip() and not line.startswith("#"):
            try:
                ipaddress.IPv4Network(line.strip())
            except ValueError:
                return False
            if not prev.startswith(LABEL):         # an unlabelled line is a hand edit
                return False
        prev = line
    return True


def site_state(sites_root: Path, runs_root: Path, name: str) -> State:
    """absent: no folder. orphan: made but never confirmed: no acknowledgement, no run folder, no
    engagement, and machine-written scope files. in_use: anything else. A hand edit of site.yml,
    rules.yml or scope.hosts is NOT looked for: it is adopted, and what matters is shown and bound
    on the confirm screen."""
    if not NAME_RE.fullmatch(name or ""):
        return "in_use"                                     # never a path: no ../ , no absolute name
    d = Path(sites_root) / name
    runs = Path(runs_root) / name
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        return "in_use"                                     # a plain file or a link where a site would go
    if not d.is_dir():
        return "in_use" if runs.exists() else "absent"      # old runs under a name: never reused
    if (d / ACK_FILE).exists() or runs.exists():
        return "in_use"
    if (d / "engagements").is_dir() and any((d / "engagements").glob("*.yml")):
        return "in_use"
    allow = d / "scope.allow"
    if not (allow.is_file() and onboarding._ours_to_rewrite(allow)):
        return "in_use"
    for fname in ("scope.deny", "scope.fragile"):
        if not _machine_written(d / fname, onboarding.TEMPLATE_DIR / fname):
            return "in_use"
    return "orphan"


def free_key(sites_root: Path, runs_root: Path, cidr: str, mac: str | None) -> str | None:
    """The lowest n (0..MAX_N) whose key site is absent or an orphan; a site in use is skipped, whether
    or not it covers the network. None when all are in use."""
    for n in range(MAX_N + 1):
        key = site_key(cidr, mac, n)
        if site_state(sites_root, runs_root, key) != "in_use":
            return key
    return None
