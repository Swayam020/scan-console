"""sites/<site>/: one organisation's SIEM, timezone, scope, templates and report strings.

A site folder is gitignored (client ranges never enter the product repo) except sites/example/;
SCAN_SITES_DIR overrides where sites live. site.yml holds no secrets: the SIEM credential file
must resolve outside the repo. Every refusal is a SiteError naming the offending file.
"""
import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from scanengine.intensity import DEFAULT_INTENSITY, Intensity, parse_intensity
from scanengine.scope import Scope

REPO_ROOT = Path(__file__).resolve().parents[1]
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
SCOPE_FILES = ("scope.allow", "scope.deny", "scope.fragile")
SIEM_TYPES = ("wazuh", "none")


class SiteError(ValueError):
    pass


def sites_dir() -> Path:
    """Where sites live; read at call time so tests and deployments can move it."""
    env = os.environ.get("SCAN_SITES_DIR")
    return Path(env) if env else REPO_ROOT / "sites"


@dataclass(frozen=True)
class AnalystConfig:
    """The site's own model endpoint for the analyst (spec §8c): OpenAI-compatible, never a default
    host — run data goes only where this site's owner pointed it. The key, if any, stays in a file."""
    url: str
    model: str
    api_key_file: Path | None = None


@dataclass(frozen=True)
class Site:
    name: str
    display_name: str
    timezone: str
    siem_type: str          # "wazuh" | "none"
    siem_host: str | None
    credential_file: Path | None
    baseline_file: Path | None
    nuclei_templates: Path
    report_org: str
    report_footer: str
    dir: Path
    analyst: AnalystConfig | None = None
    intensity: Intensity = DEFAULT_INTENSITY

    def scope(self) -> Scope:
        return Scope.load(self.dir)

    def rules_file(self) -> Path | None:
        f = self.dir / "rules.yml"
        return f if f.is_file() else None

    def engagements_dir(self) -> Path:
        return self.dir / "engagements"

    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    def tz_label(self, when: datetime) -> str:
        """Short label for report and baseline lines, e.g. "IST"."""
        return when.astimezone(self.tz()).tzname()


def _require(mapping: dict, key: str, where: str):
    if key not in mapping:
        raise SiteError(f"{where}: missing required key '{key}'")
    return mapping[key]


def _expanded(value) -> Path:
    return Path(os.path.expanduser(str(value)))


def load_site(name: str, root: Path | None = None) -> Site:
    root = Path(root) if root is not None else sites_dir()
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise SiteError(f"invalid site name {name!r}: site name must match {NAME_RE.pattern}")
    d = root / name
    f = d / "site.yml"
    if not d.is_dir():
        raise SiteError(f"{f}: no site folder '{d}'")
    if not f.is_file():
        raise SiteError(f"{f}: not found")
    try:
        cfg = yaml.safe_load(f.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise SiteError(f"{f}: {exc}") from exc
    if not isinstance(cfg, dict):
        raise SiteError(f"{f}: must be a mapping")
    where = str(f)
    if _require(cfg, "name", where) != name:
        raise SiteError(f"{f}: name {cfg['name']!r} does not match folder name {name!r}")
    display_name = str(_require(cfg, "display_name", where))
    timezone = str(_require(cfg, "timezone", where))
    try:
        ZoneInfo(timezone)
    except (KeyError, ValueError, ZoneInfoNotFoundError) as exc:
        raise SiteError(f"{f}: invalid timezone {timezone!r}") from exc

    siem = _require(cfg, "siem", where)
    if not isinstance(siem, dict):
        raise SiteError(f"{f}: siem must be a mapping")
    siem_type = siem.get("type")
    if siem_type not in SIEM_TYPES:
        raise SiteError(f"{f}: siem.type must be one of {' or '.join(SIEM_TYPES)}, got {siem_type!r}")
    siem_host, credential_file = None, None
    if siem_type == "wazuh":
        host = siem.get("host")
        if not isinstance(host, str) or not host.strip():
            raise SiteError(f"{f}: siem.host must be a non-empty string for type wazuh")
        if "credential_file" not in siem:
            raise SiteError(f"{f}: siem.credential_file is required for type wazuh")
        siem_host = host
        credential_file = _expanded(siem["credential_file"])
        resolved = credential_file.resolve()     # symlinks too: a link into the repo is in the repo
        if resolved == REPO_ROOT or REPO_ROOT in resolved.parents:
            raise SiteError("credential_file must live outside the repository")

    baseline_file = None
    if cfg.get("baseline_file") is not None:
        baseline_file = _expanded(cfg["baseline_file"])
    nuclei_templates = _expanded(_require(cfg, "nuclei_templates", where))
    report = _require(cfg, "report", where)
    if not isinstance(report, dict):
        raise SiteError(f"{f}: report must be a mapping")
    report_org = str(_require(report, "org", f"{f} (report)"))
    report_footer = str(_require(report, "footer", f"{f} (report)"))

    analyst = _analyst(cfg.get("analyst"), f) if "analyst" in cfg else None

    try:
        intensity = parse_intensity(cfg.get("intensity"), f, required=True)
    except ValueError as exc:
        raise SiteError(str(exc)) from exc

    for fname in SCOPE_FILES:
        if not (d / fname).is_file():
            raise SiteError(f"{d / fname}: not found")
    try:
        Scope.load(d)
    except ValueError as exc:
        raise SiteError(str(exc)) from exc

    return Site(name=name, display_name=display_name, timezone=timezone, siem_type=siem_type,
                siem_host=siem_host, credential_file=credential_file, baseline_file=baseline_file,
                nuclei_templates=nuclei_templates, report_org=report_org,
                report_footer=report_footer, dir=d, analyst=analyst, intensity=intensity)


def _analyst(block, f) -> AnalystConfig:
    if not isinstance(block, dict):
        raise SiteError(f"{f}: analyst must be a mapping")
    url, model = block.get("url"), block.get("model")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise SiteError(f"{f}: analyst.url must be an http(s) URL")
    if not isinstance(model, str) or not model:
        raise SiteError(f"{f}: analyst.model must be a non-empty string")
    key = block.get("api_key_file")
    return AnalystConfig(url=url.rstrip("/"), model=model,
                         api_key_file=_expanded(key) if key else None)


def scope_sha256(site_dir: Path) -> str:
    """Checksum of the three scope files for engagement binding: name, newline, bytes, in order."""
    h = hashlib.sha256()
    for fname in SCOPE_FILES:
        p = Path(site_dir) / fname
        if not p.is_file():
            raise SiteError(f"{p}: not found")
        h.update(fname.encode("utf-8"))
        h.update(b"\n")
        h.update(p.read_bytes())
    return h.hexdigest()
