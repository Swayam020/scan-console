"""NEXT 302 (GO-RECS-30N; spec /data/agentic/briefs/next302/SPEC.md, pen rulings DECIDE-NIGHT-30N item 4): a device no role rule
names this run, that an earlier scan of the same site identified, gets that identification back as a LABEL.

Shape: the 21:53 scan read 47 raw ports instead of 198 (three suites overlapped its port stage), and devices the afternoon scans had
named fell to "Not identified yet". The earlier scans' evidence was not wrong; this run's was thin.

The label is `role_likely` = {rule: "earlier:<role>", label, why, source: "scan <run id>"}, the field NEXT 270's likely roles use,
so every console reader works unchanged. `role` is never touched: counts, filters, findings, the fragile set, the probe plan and
the report (LAN, `roles.role_or_guess`) read what they read today. Assigned in analyse, after likely_roles.assign; no probe.

Rules (each pinned in tests/test_next302_earlier_identification.py):
- the source is an earlier run's confirmed `role` only, never its role_likely (a guess, or an earlier "earlier:" label, must not
  become fact through repetition);
- the same site's runs folder only: a real directory resolving inside it (a symlinked run folder is skipped), a run id before this
  one, inventory.json and run.json present; at most LOOKBACK_RUNS runs and LOOKBACK_DAYS days back; a file that cannot be read or
  has an odd shape is skipped, never a failed analyse;
- matched by MAC only (any shared one); no MAC, a private (locally administered) or torn MAC gives nothing: an address or a
  rotating MAC can be another device;
- the newest run in which a matched device had a role gives it; two of this device's MACs naming two different roles in that run:
  nothing (fails closed);
- this run's own evidence first: a port-hint likely rule's guess (the device said something about itself) is kept; an earlier
  OS role (OS_ROLES: linux, windows) never replaces any guess of this run, only fills a device with none (r3, NEXT 308);
- a fragile device gets the label too (pen Q1: it says what the device is and changes nothing about how it is treated)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from scanengine import likely_roles
from scanengine.roles import UNKNOWN
from scanengine.run import RUN_ID_RE

LOOKBACK_RUNS = 20
LOOKBACK_DAYS = 30
RULE_PREFIX = "earlier:"
# r3 (pen, DECIDE-NIGHT-30N item 12; NEXT 308): an OS role, not a device type. Scans confirm "linux" on network gear (its OS), so an
# earlier OS role never replaces a guess this run made (maker or port hint); it fills only a device with no guess at all.
# The product's confirmed OS roles (config/rules.yml). A site rule's own role id (e.g. "linux-server") is not read as an OS: it acts
# as a device type (review 8cfd0c83 N2; whether a site role can declare itself an OS is a question for Swayam, not built).
OS_ROLES = frozenset({"linux", "windows"})

# the console's own words for each role (app/static/ui/feed.js ROLE_LABEL; a test keeps the two the same)
ROLE_LABEL = {
    "firewall": "Firewall", "switch": "Network switch", "access-point": "Wi-Fi access point", "domain-controller": "Domain controller",
    "network-device": "Network equipment",
    "pam-vault": "Privileged-access vault", "jump-server": "Jump server", "windows": "Windows computer", "linux": "Linux server",
    "nas": "Network storage", "printer": "Printer", "camera": "Camera or video recorder", "website": "Public website",
    "mail-gateway": "Mail gateway", "vpn-gateway": "VPN gateway", "apple-mobile": "Apple iPhone or iPad",
    "esxi-host": "VMware ESXi host", "apple-computer": "Apple computer (Mac)",
}
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


# The words for roles.UNKNOWN (pen 1 Dec, DECIDE-NIGHT-30N 13.1; report_main imports it). feed.js keeps it as ROLE_LABEL.unknown,
# so a site role reading these words takes the marker too (review 7307158a SHOULD-1: py == js)
NOT_IDENTIFIED = "Not identified yet"


def label_of(role: str) -> str:
    """The role in words: the console's label, else a site role's id said as words (never the raw id). A site role whose words
    equal a console label says so (review f6f4c2f7 NIT-1, pen 1 Dec: "linux-server" beside "linux" reads "Linux server (site
    role)"). feed.js roleWords is the twin (DECIDE-NIGHT-30N item 20; tests/test_report_role_nits.py runs both)."""
    if role in ROLE_LABEL:
        return ROLE_LABEL[role]
    words = " ".join(role.replace("-", " ").replace("_", " ").split()).capitalize()   # NEXT 319-H: a run of - or _ is one space
    return f"{words} (site role)" if words in ROLE_LABEL.values() or words == NOT_IDENTIFIED else words


def _when(run_id: str) -> datetime | None:
    try:
        return datetime.strptime(run_id[:15], "%Y%m%d_%H%M%S")
    except ValueError:
        return None


def _said(run_id: str) -> str:
    t = _when(run_id)
    return f"{t.day} {_MONTHS[t.month - 1]}, {t:%H:%M}"


def _macs(device: dict) -> set[str]:
    """This device's MACs that can name it: 12 hex digits, universally administered."""
    macs = device.get("macs")
    if not isinstance(macs, list):
        return set()
    out = set()
    for m in macs:
        hexed = likely_roles._bare(m) if isinstance(m, str) else None
        if hexed is not None and not likely_roles._private(hexed):
            out.add(hexed)
    return out


def _own_file(run: Path, name: str) -> bool:
    """A plain file of the run folder itself: never a symlink (review abffe205 M1: a linked inventory.json could be read from
    anywhere), resolving inside that folder."""
    f = run / name
    return not f.is_symlink() and f.is_file() and f.resolve().parent == run.resolve()


def earlier_runs(run_dir: Path) -> list[Path]:
    """The same site's earlier run folders this run may read, newest first (the folder rules of diff.previous_run, any range,
    profile or end state), at most LOOKBACK_RUNS and none more than LOOKBACK_DAYS before this run."""
    now = _when(run_dir.name)
    if now is None or not run_dir.parent.is_dir():
        return []
    root = run_dir.parent.resolve()
    try:
        names = sorted((d for d in run_dir.parent.iterdir()
                        if not d.is_symlink() and d.is_dir() and d.resolve().parent == root
                        and RUN_ID_RE.match(d.name) and d.name < run_dir.name
                        and _own_file(d, "inventory.json") and _own_file(d, "run.json")), key=lambda d: d.name, reverse=True)
    except OSError:
        return []
    out = []
    for d in names[:LOOKBACK_RUNS]:
        t = _when(d.name)
        if t is not None and (now - t).days < LOOKBACK_DAYS:
            out.append(d)
    return out


def _earlier_map(run: Path) -> dict[str, set[str]]:
    """MAC -> the confirmed roles devices with that MAC had in one earlier run; {} for a file that cannot be read or is odd."""
    try:
        devices = json.loads((run / "inventory.json").read_text())
    except Exception:                              # review M2: any file that will not read (a RecursionError too): skipped; broad: any file that will not read (a RecursionError too) gives no earlier roles
        return {}
    if not isinstance(devices, list):
        return {}
    out: dict[str, set[str]] = {}
    for d in devices:
        if not isinstance(d, dict):
            continue
        role = d.get("role")                       # the run's confirmed role only (never its role_likely)
        if not isinstance(role, str) or not role or role == UNKNOWN:
            continue
        for mac in _macs(d):
            out.setdefault(mac, set()).add(role)
    return out


def assign(devices: list[dict], run_dir: Path, *, port_hint_rules: frozenset) -> None:
    """role_likely from an earlier scan on each device whose role is unknown, has a MAC that can name it, and carries no
    port-hint guess of this run (`port_hint_rules`: the ids of likely-roles.yml's rules with a positive port condition)."""
    want = [d for d in devices if (d.get("role") or UNKNOWN) == UNKNOWN and _macs(d)
            and not (isinstance(d.get("role_likely"), dict) and d["role_likely"].get("rule") in port_hint_rules)]
    if not want:
        return
    left = {id(d): (d, _macs(d)) for d in want}
    for run in earlier_runs(run_dir):
        if not left:
            break
        seen = _earlier_map(run)
        if not seen:
            continue
        for key, (d, macs) in list(left.items()):
            found = set().union(*(seen.get(m, set()) for m in macs))
            if not found:
                continue                           # not identified in this run: an older one may have
            del left[key]
            if len(found) != 1:
                continue                           # two roles for one device: no label (fails closed)
            (role,) = found
            if role in OS_ROLES and isinstance(d.get("role_likely"), dict):
                continue                           # r3: this run's own guess (e.g. "Network equipment") stays
            label = label_of(role)
            d["role_likely"] = {"rule": f"{RULE_PREFIX}{role}", "label": label,
                                "why": f"Identified as {label} in the scan of {_said(run.name)}. This scan did not see enough to confirm it.",
                                "source": f"scan {run.name}"}


def port_hint_ids(rules: list) -> frozenset:
    """The ids of the likely rules that read a positive port condition (likely_roles.PORT_HINTS)."""
    return frozenset(r.id for r in rules if not likely_roles._maker_only(r.when))
