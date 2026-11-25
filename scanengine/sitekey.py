"""The site key of one network and what state a key site is in (spec §3 steps 6-7).

A per-network site is named `net-` plus 10 hex of a hash of the network's CIDR and its gateway MAC: no
address text in the name, so two clients on one private range with different gateways never share a
site. The key is NOT a secret (a CIDR-only key hashes back from the private /24s): treat it like an
address. Pure functions over the sites and runs folders; only `write_union` writes, once, at draft creation.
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
    """Write scope.deny and scope.fragile of a site WE just made as the template's comment header plus the
    labelled lines copied from covering sites (`files`: file name -> {cidr: [source site, ...]}); an empty
    mapping leaves the header alone. CREATE-ONLY (QSPN-DRAFT-25N): a file that already holds anything but
    the template's own copy or its header is refused (ValueError), so an edit of a draft is never undone."""
    for fname in ("scope.deny", "scope.fragile"):
        template = onboarding.TEMPLATE_DIR / fname
        header = onboarding._comment_header(template.read_text(encoding="utf-8"))
        f = Path(site_dir) / fname
        if f.read_bytes() not in (template.read_bytes(), header.encode("utf-8")):
            raise ValueError(f"{fname}: the union is written once, at creation; this file already holds more")
        onboarding._replace_text(f, header + _union_block(files.get(fname, {})))


def holds_lines(site_dir: Path) -> bool:
    """True when scope.deny or scope.fragile holds anything beyond the template's own copy or its bare
    comment header: a site with lines is "unioned" (or hand-edited) and is never rewritten."""
    for fname in ("scope.deny", "scope.fragile"):
        template = onboarding.TEMPLATE_DIR / fname
        header = onboarding._comment_header(template.read_text(encoding="utf-8")).encode("utf-8")
        f = Path(site_dir) / fname
        if not f.is_file() or f.read_bytes() not in (template.read_bytes(), header):
            return True
    return False


def site_state(sites_root: Path, runs_root: Path, name: str) -> State:
    """absent: no folder. orphan: made but never confirmed: no acknowledgement, no run folder, no
    engagement, and a scope.allow still marked ours. in_use: anything else. A draft's deny and fragile
    files are never looked at: whatever the operator edited is reused as it stands (QSPN-DRAFT-25N). A hand edit of site.yml,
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
        if not (d / fname).is_file():
            return "in_use"                                 # a missing scope file: fail closed
    return "orphan"                                         # a draft: its bytes, edited or not, are shown and bound


def free_key(sites_root: Path, runs_root: Path, cidr: str, mac: str | None) -> str | None:
    """The key to use: the lowest n (0..MAX_N) whose key site is an orphan HOLDING lines (an edited draft is
    never stranded behind a fresh lower key), else the lowest n that is absent or an orphan; a site in use
    is skipped, whether or not it covers the network. None when all are in use."""
    keys = [site_key(cidr, mac, n) for n in range(MAX_N + 1)]
    states = {k: site_state(sites_root, runs_root, k) for k in keys}
    for key in keys:
        if states[key] == "orphan" and holds_lines(Path(sites_root) / key):
            return key
    for key in keys:
        if states[key] != "in_use":
            return key
    return None
