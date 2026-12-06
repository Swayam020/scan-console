"""Stage interface. A stage reads earlier stages' files from the run folder, calls tools only
through ctx.guard, writes its own files, and returns a StageResult."""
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


def _noop_counts(_counts: dict) -> None:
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
