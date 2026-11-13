"""Stage interface. A stage reads earlier stages' files from the run folder, calls tools only
through ctx.guard, writes its own files, and returns a StageResult."""
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from scanengine.scope import Scope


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


@dataclass
class StageResult:
    state: str                     # done | skipped | failed
    counts: dict = field(default_factory=dict)
    reason: str | None = None
