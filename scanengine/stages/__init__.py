"""Stage interface. A stage reads earlier stages' files from the run folder, calls tools only
through ctx.guard, writes its own files, and returns a StageResult."""
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from scanengine.creds import SiteCreds
from scanengine.engagement import Engagement
from scanengine.intensity import DEFAULT_INTENSITY, Intensity
from scanengine.scope import Scope
from scanengine.tools import ToolInfo


def confirmed_only(table: dict | None) -> dict | None:
    """ports.json as a deep stage may use it (ruling R29): a port the ports stage marked
    `unconfirmed` (its nmap confirmation group failed, PORTS-FAIL-1) stays in the inventory and the
    report but gets no version, web, TLS, SMB or SSH probe, because the device may be the one that
    is struggling; its host stays listed with what is left (possibly nothing). Never mutates."""
    if table is None:
        return None
    return {ip: [p for p in ps if not p.get("unconfirmed")] for ip, ps in table.items()}


def unconfirmed_hosts(table: dict | None) -> int:
    """How many hosts in ports.json have a port that confirmed_only drops."""
    return sum(1 for ps in (table or {}).values() if any(p.get("unconfirmed") for p in ps))


# NEXT 624b (§4.5): the quiet set's stage side. Every probe stage reads the guard's quiet addresses before it builds
# each call and leaves those addresses out; each left-out address is recorded "not checked" (why quiet). This is the
# filter the spec puts before the (624c1) gate, and it is what actually keeps a quiet device from being probed.
QUIET = "quiet"


def quiet_snapshot(guard) -> frozenset[str] | None:
    """The guard's quiet addresses at this moment, or None when it cannot read its set. A filter that gets None
    leaves every address out (fail closed): an address it cannot judge quiet is never probed."""
    reader = getattr(guard, "quiet_set", None)
    if reader is None:
        return None
    try:
        return frozenset(reader())
    except Exception:  # broad: fail closed: a set that cannot be read filters every address out
        return None


def without_quiet(guard, items, ip_of=lambda item: item):
    """§4.5: (kept, not_checked) for one call's item list. An item whose address the quiet set holds is left out,
    and each left-out address gets one {"item": ip, "why": "quiet"} row (deduplicated, list order). An unreadable
    set leaves every item out: the caller makes no call (fail closed). An item that names no address (a -u URL with
    no readable socket, review r1 nit 7) writes no row: a row always names an address."""
    kept, rows, _readable = without_quiet_read(guard, items, ip_of)
    return kept, rows


def without_quiet_read(guard, items, ip_of=lambda item: item):
    """`without_quiet` plus whether the set could be read at all. Review r2 R2-b: the ports stage treats a set
    its own re-read cannot read as a failed signature call (the call that re-read was for was not made)."""
    quiet = quiet_snapshot(guard)
    kept, rows = _split_quiet(quiet, items, ip_of)
    return kept, rows, quiet is not None


def _split_quiet(quiet, items, ip_of):
    kept: list = []
    rows: list[dict] = []
    seen: set[str] = set()
    for item in items:
        ip = ip_of(item)
        if quiet is not None and (not ip or ip not in quiet):
            kept.append(item)
        elif ip and ip not in seen:
            seen.add(ip)
            rows.append({"item": ip, "why": QUIET})
    return kept, rows


# NEXT 624d1 (§4.3, spec r3 n2): the QuietRefused race. A `QuietRefused` is a mark that landed after the stage's
# filter and before the guard's vet. A list call gets ONE re-call without the quiet items; a one-target call is
# "not checked". The re-call shares the original call's deadline, and under RECALL_FLOOR seconds left it is not
# started. `quiet` is the 624b word; the other two are the spec's (§4.3).
QUIET_REFUSED = "quiet_refused"
NO_TIME = "no_time"
RECALL_FLOOR = 60             # a re-call with less than this of the original's deadline left is not started


def recall_items(guard, items, ip_of=lambda item: item):
    """A list call's first QuietRefused: (kept, rows). Re-read the guard's set, drop the quiet items and
    record each why quiet (an unreadable set drops every item: fail closed, never probe)."""
    return without_quiet(guard, items, ip_of)


def second_refusal_rows(guard, items, ip_of=lambda item: item):
    """A list call's re-call refused again: one row per item naming an address — `quiet` for an item the
    re-read set holds, `quiet_refused` for the rest (the race alone refused it). An unreadable set reads
    every item quiet (fail closed)."""
    kept, rows = without_quiet(guard, items, ip_of)
    for item in kept:
        ip = ip_of(item)
        if ip:
            rows.append({"item": ip, "why": QUIET_REFUSED})
    return rows


def no_time_rows(items, ip_of=lambda item: item):
    """The rows for a list call's re-call that was not started: under RECALL_FLOOR of the original was left."""
    return [{"item": ip, "why": NO_TIME} for item in items if (ip := ip_of(item))]


def recall_left(started: float, timeout: float) -> float:
    """What is left of a call's deadline now (`time.monotonic`, so a test can patch the clock)."""
    return timeout - (time.monotonic() - started)


def recall_timeout(normal: float, left: float) -> float:
    """A re-call's timeout: never longer than the normal call, never past the original's deadline."""
    return min(normal, left)


def note_not_checked(counts: dict, rows) -> None:
    """Merge a stage's left-out rows into its counts under "not_checked", without duplicates. Until 624c2 folds
    these into run.json's `self_fix.not_checked` (with the stage name), this is the stage's own record of what it
    did not check and why."""
    if not rows:
        return
    have = counts.get("not_checked")
    out = list(have) if isinstance(have, list) else []
    keys = {(r.get("item"), r.get("why")) for r in out if isinstance(r, dict)}
    for row in rows:
        key = (row["item"], row["why"])
        if key not in keys:
            keys.add(key)
            out.append(dict(row))
    counts["not_checked"] = out


def _noop_counts(_counts: dict) -> None:
    return None


def _noop_revise_estimate(_seconds: int, **_kw) -> None:
    """Default no-op for revise_estimate hook (NEXT 641b)."""
    return None


@dataclass
class StageContext:
    run_dir: Path
    target_range: str
    scope: Scope
    guard: object                  # scanengine.guard.Guard, or a test fake with .call/.stopped
    profile: dict
    local_ips: set[str]
    read_neigh: Callable[[], str]
    started: str                   # ISO time the run started (local offset)
    scanner_ip: str | None
    config_dir: Path
    siem: object | None = None     # a scanengine.siem.Siem; None = the site has no SIEM
    site_rules: Path | None = None # the site's rules.yml, on top of config_dir/rules.yml (spec §8b)
    # the run's probed tool inventory (tools.inventory(probe=True)): a stage asks it whether an
    # optional tool can run before choosing a path, so a missing or rejected one is a skip or a
    # fallback with a reason, never a guard refusal that reads as a failed stage
    tools: dict[str, ToolInfo] = field(default_factory=dict)
    # `ip -4 -o addr show` text: which interface and subnet the scanner address sits on, so
    # discover can tell whether ARP reaches the range. "" (the default) means "cannot tell".
    read_addrs: Callable[[], str] = lambda: ""
    # NEXT 434: this machine's links (run.attached_links): Scope.hosts never targets their broadcast or network address
    links: tuple = ()
    # the post-scan stages (pipeline.POST_STAGES): the site the analyst and the report are written
    # for (a scanengine.site.Site, or None), and whether this run asked for the analyst at all
    # (`scan run --no-analyst` turns it off; a site without an analyst block skips it anyway)
    site: object | None = None
    analyst: bool = True
    intensity: Intensity = DEFAULT_INTENSITY
    # intensity.tls_parallel_source(): where tls_parallel came from, put in the tls counts:
    # "default" (today) | "scale preset" | "site" | "engagement cap"
    tls_parallel_source: str = "default"
    # pipeline sets this so a long-running stage can write counts into run.json mid-stage
    report_counts: Callable[[dict], None] = _noop_counts
    # NEXT 641b: revise the stage-start estimate from inside the stage (e.g., once web carry plan is known)
    revise_estimate: Callable[..., None] = _noop_revise_estimate
    # site nuclei-templates root; Pass A walks it only to log the live selected count
    templates_dir: Path | None = None
    # incremental web (scanengine.webcarry): the profile's name, for the same-profile baseline
    # (None = no baseline, every web service is scanned), and `scan run --full-web`
    profile_name: str | None = None
    full_web: bool = False
    # the scope the engagement approved (run.json scope_sha256): a web baseline must share it
    scope_sha256: str | None = None
    # the vulnerability KB the vulns step reads (scanengine.vulns.kb_path() when None)
    vulnkb: Path | None = None
    # NEXT 277: the site's time budget in seconds (Site.time_budget_s); None = no budget, today's run (pipeline.BUDGET_STAGES)
    time_budget_s: int | None = None
    # the run's target label (scanengine.resolve.run_target_label): what the run names its target,
    # which is the CIDR for a range run and `hosts:<names>` for a name run. A baseline is matched on
    # it, because that is what run.json records as its `range`; "" = a context built without one.
    run_label: str = ""
    # the run's name targets as they resolved at run start (scanengine.resolve.Target): discover
    # sweeps these addresses beside the range's, and an address no probe answered is still a host
    targets: tuple = ()
    # the site's `ports: extra:` (Site.ports_extra()): ports beyond the profile's, scanned as a
    # second call of a stage's own; () = the site asked for nothing beyond its profile's ports
    ports_extra: tuple[int, ...] = ()
    # NEXT 409 (CAM-DEFLOGIN-1N): the site's `default_login_read: true` (Site.default_login_read);
    # False = the site did not turn the vendor default-login read on, and the stage skips (stages/login.py)
    login_read: bool = False
    # M6b-win: the site's `cred:` block (Site.creds), and the engagement whose `credentialed:`
    # clause approves the hosts the winreg stage may log into; both None outside a run that
    # carries them, and the stage skips itself then (stages/winreg.py)
    creds: SiteCreds | None = None
    engagement: Engagement | None = None
    # NEXT 495: the listener's setup, built by cli's `_scan_listen_setup` (a guard.ListenSetup), or None with
    # `listen_skip` when the listener cannot run: (skip id, skip text) is the §5.2 reason the run records. Both
    # None = the site's `listen:` is off (or an old context); the pipeline starts no thread then either way.
    listen_setup: object | None = None
    listen_skip: tuple[str, str] | None = None
    # NEXT 624c2 (spec §6): the stage's one fix deadline (monotonic seconds, min of the window left and the
    # budget left, None when neither is known) and the time a stage may spend on fixes (max(300 s, 25% of its
    # estimate)). Both None when the classifier did not run; 624d's doors read them, 624c2 only sets them.
    fix_until: float | None = None
    fix_allowance: int | None = None

    @property
    def label(self) -> str:
        """What this run calls its target, and so what its web carry baseline is looked up by."""
        return self.run_label or self.target_range


@dataclass
class StageResult:
    state: str                     # done | partial | skipped | failed
    counts: dict = field(default_factory=dict)
    reason: str | None = None


def usable(ctx: StageContext, name: str) -> ToolInfo | None:
    """The tool if this run may start it: found, and not rejected by the identity check."""
    info = ctx.tools.get(name)
    return info if info is not None and info.path and not info.rejected else None


def unusable_reason(ctx: StageContext, name: str) -> str:
    """Why a stage could not use a tool, naming it: the identity-check reason, or not installed."""
    info = ctx.tools.get(name)
    return info.rejected if info is not None and info.rejected else f"{name} is not installed"


def timeout_reason(seconds: float) -> str:
    """What a stage says when a tool ran past the ceiling it was given (audit 8): the stage name is
    already in run.json, so the reason names the one thing worth knowing — how long it was given.
    Minutes, the unit every ceiling here is written in."""
    return f"timed out after {int(seconds) // 60} min"
