"""sites/<site>/: one organisation's SIEM, timezone, scope, templates and report strings.

A site folder is gitignored (client ranges never enter the product repo) except sites/example/;
SCAN_SITES_DIR overrides where sites live. site.yml holds no secrets: the SIEM credential file and
the `cred:` secret file must both resolve outside the repo. Every refusal is a SiteError naming the
offending file.

A site that excludes nothing says so with a `no_deny_list: "<reason>"` key: `scope.deny` stays a
required file, so an empty one is a choice the doctor warns about until the key answers for it
(ONE-LIST #13), and the key beside a deny file with entries in it is a refusal, not a comment.
"""
import base64
import ipaddress
import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from scanengine.cloudgate import (CloudCred, CloudRefusal, key_name, parse_site_cloud_cred,
                                  parse_site_cloud_deny, refusal_text)
from scanengine.coverage import CoverageConfig, parse_coverage
from scanengine.creds import CredError, SiteCreds, check_secret_file, parse_cred
from scanengine.hostscope import HOSTS_FILE, MAX_LABEL, MAX_NAME, HostPattern, load_host_patterns
from scanengine.intensity import DEFAULT_INTENSITY, Intensity, parse_intensity
from scanengine.scope import Scope

REPO_ROOT = Path(__file__).resolve().parents[1]
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
SCOPE_FILES = ("scope.allow", "scope.deny", "scope.fragile")   # required; scope.hosts is optional
# A cloud secret file (credentials_file, external_id_file) is refused anywhere under these roots:
# the product repo and its parent, /data/agentic, and the /root/.assistant* trees — the trees the Spark
# backup copies (coord/spark-backup/spark-backup.sh: /root/Agentic-Red-Team, /data/agentic,
# /root/.assistant, /root/.assistant-alt1, /root/.assistant-alt2), so no backed-up tree can hold one.
# The tuple is patched in tests; the runs root is read from SCAN_RUNS_DIR at load, as cli.runs_dir.
SECRET_FORBIDDEN_ROOTS = (
    REPO_ROOT,
    Path("/data/agentic"),
    Path("/root/Agentic-Red-Team"),
    Path("/root/.assistant"),
    Path("/root/.assistant-alt1"),
    Path("/root/.assistant-alt2"),
)
CLOUD_SITE_KEYS = ("cloud_deny", "cloud_cred")
# the product's named port lists: a site's `ports: extra: cdn` asks for a list config holds rather
# than one hard-coded here, and a site that wants a different list writes it in its own site.yml
PORTS_FILE = REPO_ROOT / "config" / "ports.yml"
SIEM_TYPES = ("wazuh", "none")
# The looks the product ships: app/static/themes/<name>.css for the console,
# scanengine/templates/themes/<name>.css for the report. A site picks one, and `navy` is the one it
# wears when its site.yml says nothing. `neutral` is not a stylesheet but the absence of one — the
# plain look this product had before any theme — so a site naming it loads with no theme at all.
THEMES = ("navy", "midgrey-teal", "neutral")
NEUTRAL_THEME = "neutral"           # the accepted name for "no theme"; the themeless default
DEFAULT_THEME = "navy"              # what a site.yml with no `theme:` key gets
LOGO_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
              ".webp": "image/webp", ".svg": "image/svg+xml"}
LOGO_MAX_BYTES = 512 * 1024
# Optional report strings a themed cover and running header show; neutral unless a site sets them.
REPORT_TEXT_DEFAULTS = {
    "marking": "Confidential · internal",
    "cover_kicker": "Security assessment",
    "cover_note": ("Prepared from one scan run's own files. Internal and sensitive: share it "
                   "deliberately, and only as the redacted version outside the security team."),
}

# NEXT 309 (report R7 review NIT-1): the longest report text that fits its place on the page, in characters. A longer one
# refuses the site at load (it was clipped without a word in the PDF), never cut.
REPORT_TEXT_MAX = {
    "footer": 120,          # shares the running footer's box (~4 lines) with marking + run id: ~2.4 lines (440 chars clipped)
    "cover_kicker": 60,     # one line on the cover, before " · " and the run's title
    "cover_note": 400,      # the cover's note: a short paragraph (the default is ~150)
    "marking": 60,          # pen 1 Dec (review 00ad3fb5 item 5): in the footer box too, and upper-case beside the org
    "org": 60,              # pen 1 Dec r3: measured (briefs/next309): 80 wide letters push the cover onto page 2; 60 fits
}
REPORT_TEXT_WHERE = {"footer": "the page footer", "cover_kicker": "the cover's top line", "cover_note": "the cover note",
                     "marking": "the cover band and page footer", "org": "the cover title, band and running header"}
# what to shorten to, where a key has a usual long form (pen 1 Dec r3)
REPORT_TEXT_HINT = {"org": 'use a shorter form of the name, e.g. without "Private Limited"'}


def _report_text_fits(key: str, text: str, f) -> str:
    """`text` when it fits REPORT_TEXT_MAX[key]; else the site is refused with what to shorten."""
    cap = REPORT_TEXT_MAX[key]
    if len(text) > cap:
        hint = f"; {REPORT_TEXT_HINT[key]}" if key in REPORT_TEXT_HINT else ""
        raise SiteError(f"{f}: report.{key} is {len(text)} characters; at most {cap} fit {REPORT_TEXT_WHERE[key]} "
                        f"(shorten it in site.yml{hint})")
    return text


def _logo_mime(head: bytes) -> str | None:
    """The image type the file's first bytes say it is, or None: the extension is not trusted."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    text = head.lstrip(b"\xef\xbb\xbf").lstrip()
    if text.startswith(b"<svg") or text.startswith(b"<?xml"):
        return "image/svg+xml"
    return None


def _checked_mime(path: Path, head: bytes, size: int) -> str:
    expected = LOGO_TYPES.get(path.suffix.lower())
    if size > LOGO_MAX_BYTES:
        raise OSError(f"logo {path} is larger than {LOGO_MAX_BYTES} bytes")
    actual = _logo_mime(head)
    if expected is None or actual != expected:
        raise OSError(f"logo {path} is not a {path.suffix} image (its first bytes say {actual})")
    return actual


def _not_a_link(path: Path) -> None:
    if path.is_symlink():
        raise OSError(f"logo {path} is a symlink")
    if not path.is_file():
        raise OSError(f"logo {path} is not a file")


def check_logo(path: Path) -> str:
    """Cheap check at site load (a stat and 64 bytes): not a symlink (a logo.png linked to a key
    file must never be inlined), a regular file of at most LOGO_MAX_BYTES, and magic bytes that
    match its extension. Returns the MIME type; OSError naming the reason otherwise."""
    path = Path(path)
    _not_a_link(path)
    with path.open("rb") as fh:
        head = fh.read(64)
    return _checked_mime(path, head, path.stat().st_size)


def read_logo(path: Path) -> tuple[bytes, str]:
    """A logo's bytes and MIME type, with every check_logo rule applied again to the bytes actually
    read (the file may have changed since the site loaded). OSError otherwise."""
    path = Path(path)
    _not_a_link(path)
    data = path.read_bytes()
    return data, _checked_mime(path, data[:64], len(data))


class SiteError(ValueError):
    pass


def _site_yaml_error(f: Path, exc: yaml.YAMLError) -> SiteError:
    """A YAML error from its mark only: line and column, never the snippet PyYAML embeds in str(exc),
    which can quote a secret pasted into site.yml (NEXT 464a m7)."""
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None) or "it is not valid YAML"
    if mark is not None:
        return SiteError(f"{f}: YAML error at line {mark.line + 1}, column {mark.column + 1}: {problem}")
    return SiteError(f"{f}: YAML error: {problem}")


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
class Theme:
    """A site's chosen look: one of THEMES, and optionally its logo, which lives in the site folder
    (or anywhere outside the repo) so no client's mark is ever committed with the product."""
    name: str
    logo: Path | None = None

    def logo_bytes(self) -> tuple[bytes, str] | None:
        """The logo's bytes and MIME type, re-checked (read_logo); OSError if it no longer passes."""
        return read_logo(self.logo) if self.logo is not None else None

    def logo_uri(self) -> str | None:
        """The logo inline, for the printed report, which must fetch nothing. The console serves
        it from GET /brand/logo instead, so it is not repeated in every page."""
        got = self.logo_bytes()
        if got is None:
            return None
        data, mime = got
        return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


@dataclass(frozen=True)
class Retention:
    """site.yml `retention:`: how long this site's run files are kept. A `*_days` of None means
    "never purge this class"; `keep_last` spares the newest runs of every class whatever their age,
    so a purge can never leave a site with nothing to look at; a purge moves files to the site's
    trash folder (kept trash_days) instead of deleting them. `trash_days: null` is the fourth `never`:
    the trash still takes files, it just has no age to expire them at (purge_delete.expire_trash
    expires nothing on a None cap), which is not the same site as `trash: false`."""
    raw_days: int | None = 90            # the run's own capture: nmap/testssl/nuclei output
    derived_days: int | None = 365       # what that capture produced: parsed findings, report inputs
    record_days: int | None = None       # the run's record: run.json, audit log, report
    keep_last: int = 3                   # newest runs kept of every class
    trash: bool = True                   # move purged files to a trash folder, do not delete them
    trash_days: int | None = 7           # how long the trash keeps them; None: never expires
    # 8 MiB, not 64: keeps a site's audit log small enough to read whole; a rotation is one more
    # file a reader then has to reach into
    audit_max_bytes: int = 8 * 1024 * 1024


DEFAULT_RETENTION = Retention()         # what a site.yml with no `retention:` key gets
RETENTION_KEYS = ("raw_days", "derived_days", "record_days", "keep_last", "trash", "trash_days",
                  "audit_max_bytes")
# The shortest policy that still leaves a run rebuildable and an audit trail readable; under it is a
# refusal, not a clamp. Being under the 180-day compliance floor is NOT refused here (compliance
# scope is still an open product question): it only warns at dry-run time.
RETENTION_BOUNDS = {"raw_days": 7, "derived_days": 30, "record_days": 7, "keep_last": 1,
                    "trash_days": 1, "audit_max_bytes": 1048576}
# The knobs a written `null` is meaningful for: null says "never purge this class", which is NOT the
# same as saying nothing (an absent knob takes the product policy, e.g. raw_days 90). Writing 0 is a
# refusal, never a way to spell "never". The other knobs have no "never" reading, so a null there is
# just their product default.
RETENTION_NEVER_KEYS = ("raw_days", "derived_days", "record_days", "trash_days")


def parse_retention(block, where: str) -> Retention:
    """The `retention:` mapping, checked like coverage:/vulns:; ValueError naming the file and the
    dotted key. An absent block or an absent knob is the product policy; a written null on a `*_days`
    is "never purge this class", and a null on any other knob is that knob's product policy."""
    if block is None:
        return DEFAULT_RETENTION
    if not isinstance(block, dict):
        raise ValueError(f"{where}: retention must be a mapping")
    unknown = sorted(str(k) for k in block if k not in RETENTION_KEYS)
    if unknown:
        raise ValueError(f"{where}: retention: unknown key(s) {', '.join(unknown)} "
                         f"(known: {', '.join(RETENTION_KEYS)})")
    out = {}
    for key in RETENTION_KEYS:
        if key not in block:
            continue                                     # absent = this knob's product policy
        value = block[key]
        if value is None:
            if key in RETENTION_NEVER_KEYS:              # written null = never, not the default
                out[key] = None
            continue
        if key == "trash":
            if type(value) is not bool:                  # `yes` and 1 are not true/false, as in vulns
                raise ValueError(f"{where}: retention.trash must be true or false, got {value!r}")
        elif type(value) is not int:                     # a bool here is a mistake, not a 0 or a 1
            raise ValueError(f"{where}: retention.{key} must be null or a whole number, "
                             f"got {value!r}")
        elif value < RETENTION_BOUNDS[key]:
            raise ValueError(f"{where}: retention.{key} must be ≥ {RETENTION_BOUNDS[key]}, "
                             f"got {value}")
        out[key] = value
    return Retention(**out)


# NEXT 343 T9 (spec v6 §4, §5.3, I14; plan next343-remaining-plan-4d task A): the fragile-tier settings. The modes, least to
# most cautious, are the guard's own (guard.MODES; a test pins them equal: site.py imports no guard). Every default is the
# cautious one (the brief's hard limit): no tier checks, no networks, no OT/medical light reads; the phase budget is
# Ruling 2's 5 minutes. The engagement drops or narrows (engagement.fragile_settings); the CLI builds the guard's
# TierSources from the result (cli.tier_sources_for), never from a stage.
FRAGILE_MODES = ("slow-deep", "light-only", "leave-alone")
FRAGILE_MODE_DEFAULT = "leave-alone"          # an absent key; T9-Q1-4D's slow-deep proposal waits on Swayam (T11)
FRAGILE_MODE_FAILED = "leave-alone"           # a key that did not read: the cautious value, kept apart from the default
FRAGILE_BUDGET_DEFAULT = 5                            # minutes (spec v6 §5.3)
FRAGILE_BUDGET_MIN, FRAGILE_BUDGET_MAX = 1, 15
FRAGILE_DEEP_MAX = 64                                 # networks in one fragile_deep list
FRAGILE_KEYS = ("fragile_mode", "fragile_deep", "fragile_ot_light", "fragile_budget_minutes")


@dataclass(frozen=True)
class FragileSettings:
    """The fragile-tier settings of a site (load_site), or of a run (engagement.fragile_settings). `deep` is a tuple of
    IPv4Network; `error` is why a setting did not read, and then every other field is its cautious default (fail closed:
    the CLI gives the guard no tier sources). `said` is the (who, mode) pairs a run's settings were resolved from."""
    mode: str = FRAGILE_MODE_DEFAULT
    deep: tuple = ()
    ot_light: bool = False
    budget_minutes: int = FRAGILE_BUDGET_DEFAULT
    error: str | None = None
    said: tuple = ()

    def record(self) -> dict:
        """What run.json and the audit line say (plain JSON values only)."""
        return {"mode": self.mode,
                "said": {who: (m if m is None or type(m) is str else repr(m)) for who, m in self.said},
                "fragile_deep": [str(n) for n in self.deep], "fragile_ot_light": self.ot_light is True,
                "fragile_budget_minutes": self.budget_minutes, "error": self.error}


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
    theme: Theme | None = None
    # report.marking / cover_kicker / cover_note in site.yml; REPORT_TEXT_DEFAULTS when absent
    report_marking: str = REPORT_TEXT_DEFAULTS["marking"]
    report_cover_kicker: str = REPORT_TEXT_DEFAULTS["cover_kicker"]
    report_cover_note: str = REPORT_TEXT_DEFAULTS["cover_note"]
    # lines the CLI prints as `scan: note: ...` (a retired key in site.yml); never a doctor check
    notices: tuple[str, ...] = ()
    # site.yml `coverage:` (the fleet-coverage finding); the product defaults when absent
    coverage: CoverageConfig = CoverageConfig()
    # site.yml `ports: extra:`, preset names looked up, sorted and deduped; () for a site with no
    # `ports:` block, which scans exactly the ports it scans today
    extra_ports: tuple[int, ...] = ()
    # site.yml `no_deny_list: "<reason>"`: this site excludes nothing, on purpose, and said so. None
    # is a site that said nothing, which is a doctor warning and one line at run start when its
    # scope.deny also holds no entry (ONE-LIST #13); the reason is what those two then quote.
    no_deny_list: str | None = None
    # site.yml `hypervisor_read: true` (review 7d987276 M1, the pen's ruling): the one safe hypervisor read at the
    # hand-off runs only on a site that turned it on, on Swayam's go; absent, null or false is off (no read, no plan)
    hypervisor_read: bool = False
    # site.yml `default_login_read: true` (NEXT 409, CAM-DEFLOGIN-1N): the vendor default-login read
    # runs only on a site that turned it on, on Swayam's go; absent, null or false is off (no read)
    default_login_read: bool = False
    # site.yml `listen: true` (NEXT 495, §2): the passive listener runs only on a site that turned it on;
    # absent, null or false is off, and a v1 default of off is binding (Swayam, 6 Dec: §14 defaults)
    listen: bool = False
    # site.yml `time_budget_minutes: <n>` (NEXT 277, TIME-BUDGET-S-30N), in seconds; None = no budget, today's run
    time_budget_s: int | None = None
    # site.yml `fragile_mode`, `fragile_deep`, `fragile_ot_light`, `fragile_budget_minutes` (NEXT 343 T9); the cautious
    # defaults when absent, and when any of them does not read (`error` then says why: the site still loads)
    fragile: FragileSettings = FragileSettings()
    # site.yml `cloud_deny:`: AWS accounts this site never has checked (NEXT 464a, spec §2). It joins
    # scope_sha256, so removing or changing it makes an approval written against the old hash stale.
    cloud_deny: frozenset[str] = frozenset()
    # site.yml `cloud_cred:`: where the read-only key is, an optional audit role + external id file
    cloud_cred: CloudCred | None = None
    # site.yml `self_fix:` (NEXT 624c2, self-fixing scans spec §2): off | record | on. Absent is
    # "record" (the v1 default: the classifier records, nothing acts). "on" is refused until 624d
    # lifts the refusal, whether the raw word is quoted or bare (YAML reads a bare `on` as True).
    self_fix: str = "record"
    # site.yml `cred:` (the account a credentialed check logs in as, and its one-line secret file);
    # None when the site has no `cred:` block. The bytes are never loaded here: see scanengine.creds.
    creds: SiteCreds | None = None
    # site.yml `retention:` (how long this site's run files are kept); the product policy when absent.
    # Kept last because test_site_retention pins it (new fields go above it).
    retention: Retention = DEFAULT_RETENTION

    def scope(self) -> Scope:
        return Scope.load(self.dir)

    def host_patterns(self) -> tuple[HostPattern, ...]:
        """scope.hosts as entries; () when the site has no such file, which is a site that scans
        addresses only."""
        return load_host_patterns(self.dir / HOSTS_FILE)

    def ports_extra(self) -> tuple[int, ...]:
        """The ports this site asks for on top of its profile's, scanned as a second tool call of
        its own; () when the site has no `ports:` block."""
        return self.extra_ports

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


# siem.credential_file holds the SIEM reader's password (the askpass helper wazuh.SshRunner starts
# cats it to ssh), so a copy any other local account can read is a leaked client credential (SAFE3,
# architect review 20 Nov). Checked at load, like ssh checks a private key: the read bits for group and other must be
# clear. stat() follows a symlink, so the bits judged are those of the file the password is read
# from. A file that is not there (yet) is not a load refusal: the doctor's SIEM fix line names it.
CREDENTIAL_GROUP_OTHER_READ = 0o044


def _credential_owner_only(path: Path, site_yml: Path) -> None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SiteError(f"{site_yml}: siem.credential_file {path}: cannot stat: {exc}") from exc
    mode = st.st_mode & 0o7777
    if mode & CREDENTIAL_GROUP_OTHER_READ:
        raise SiteError(f"{site_yml}: siem.credential_file {path} is mode {mode:04o}, readable by "
                        f"group or other; it holds the SIEM password: chmod 600 {path}")


# siem.host: `[user@]host`, the host an IPv4 literal or an RFC 1123 hostname. The host lands in an ssh
# argv (wazuh.SshRunner), so a value ssh could read as an option (`-oProxyCommand=...`), or one holding
# whitespace or any character a hostname cannot, is refused here, at load (M1). Label lengths are
# hostscope's (RFC 1035); a label is letters, digits and inner hyphens, never a leading or trailing one.
SIEM_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
SIEM_LABEL = re.compile(rf"[A-Za-z0-9](?:[A-Za-z0-9-]{{0,{MAX_LABEL - 2}}}[A-Za-z0-9])?")
SIEM_HOST_RULE = ("an IPv4 address or an RFC 1123 hostname, optionally after `user@`; "
                  "no leading '-', no whitespace, no other characters")


def _siem_host_ok(value: str) -> bool:
    """Is this `[user@]host`, the user a plain login name and the host an IPv4 literal or an RFC 1123
    hostname? A dotted all-digit name is an address or nothing (RFC 1123 §2.1)."""
    user, at, host = value.rpartition("@")
    if at and SIEM_USER.fullmatch(user) is None:
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    return (0 < len(host) <= MAX_NAME and all(SIEM_LABEL.fullmatch(label) for label in labels)
            and not labels[-1].isdigit())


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
        raw_text = f.read_text(encoding="utf-8")
        cfg = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise _site_yaml_error(f, exc) from None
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
        if not _siem_host_ok(host):
            raise SiteError(f"{f}: siem.host {host!r} must be {SIEM_HOST_RULE}")
        if "credential_file" not in siem:
            raise SiteError(f"{f}: siem.credential_file is required for type wazuh")
        siem_host = host
        credential_file = _expanded(siem["credential_file"])
        resolved = credential_file.resolve()     # symlinks too: a link into the repo is in the repo
        if resolved == REPO_ROOT or REPO_ROOT in resolved.parents:
            raise SiteError("credential_file must live outside the repository")
        _credential_owner_only(credential_file, f)
    creds = _cred(cfg.get("cred"), f)            # the other secret file, same outside-the-repo rule

    baseline_file = None
    if cfg.get("baseline_file") is not None:
        baseline_file = _expanded(cfg["baseline_file"])
    nuclei_templates = _expanded(_require(cfg, "nuclei_templates", where))
    report = _require(cfg, "report", where)
    if not isinstance(report, dict):
        raise SiteError(f"{f}: report must be a mapping")
    report_org = _report_text_fits("org", str(_require(report, "org", f"{f} (report)")), f)
    report_footer = _report_text_fits("footer", str(_require(report, "footer", f"{f} (report)")), f)
    report_text = dict(REPORT_TEXT_DEFAULTS)
    for key in REPORT_TEXT_DEFAULTS:
        if report.get(key) is not None:
            if not isinstance(report[key], str):
                raise SiteError(f"{f}: report.{key} must be a string")
            report_text[key] = _report_text_fits(key, report[key], f) if key in REPORT_TEXT_MAX else report[key]

    analyst = _analyst(cfg.get("analyst"), f) if "analyst" in cfg else None
    # no `theme:` key at all is the product's default look, not the plain one; `neutral` is the
    # plain one, and it is no theme, so the site wears nothing client-specific
    theme = (_theme(cfg["theme"], d, f) if cfg.get("theme") is not None
             else Theme(name=DEFAULT_THEME, logo=None))

    try:
        intensity = parse_intensity(cfg.get("intensity"), f, required=True)
    except ValueError as exc:
        raise SiteError(str(exc)) from exc
    notices = _vulns(cfg.get("vulns"), f)
    extra_ports = _ports(cfg.get("ports"), f)
    no_deny_list = _no_deny_list(cfg.get("no_deny_list"), f)
    hypervisor_read = _hypervisor_read(cfg.get("hypervisor_read"), f, raw_text)
    default_login_read = _default_login_read(cfg.get("default_login_read"), f, raw_text)
    listen = _listen_read(cfg.get("listen"), f, raw_text)
    self_fix = _self_fix_read(cfg.get("self_fix"), f, raw_text)
    time_budget_s = _time_budget(cfg.get("time_budget_minutes"), raw_text, f)
    try:
        # read by hand like report.*, with its own unknown-key check (site.yml has none overall)
        coverage = parse_coverage(cfg.get("coverage"), str(f))
    except ValueError as exc:
        raise SiteError(str(exc)) from exc
    try:
        retention = parse_retention(cfg.get("retention"), str(f))
    except ValueError as exc:
        raise SiteError(str(exc)) from exc

    # NEXT 464a: every `cloud*` key at the top of site.yml must be one v1 knows, in any letter case
    # (P9: a `cloud_denny`, `Cloud_deny` or `CLOUD_DENY` typo must not pass silently), then the two
    # blocks are parsed strictly. A CloudRefusal names the field, never a value; the load refuses the
    # site, as it does for every other bad key. A key that is not a plain lower-case name is
    # "an unknown key" (m8), so a value pasted as a key is never echoed.
    unknown_cloud = sorted(key_name(k) for k in cfg
                           if str(k).lower().startswith("cloud") and k not in CLOUD_SITE_KEYS)
    if unknown_cloud:
        raise SiteError(f"{f}: unknown key(s) {', '.join(unknown_cloud)} "
                        f"(known: {', '.join(CLOUD_SITE_KEYS)})")
    try:
        cloud_deny = parse_site_cloud_deny(cfg.get("cloud_deny"))
        cloud_cred = parse_site_cloud_cred(cfg.get("cloud_cred"))
    except CloudRefusal as exc:
        # the loader's door into the CLI: the message only, never a traceback and never frame locals
        raise SiteError(f"{f}: {refusal_text(exc)}") from None
    if cloud_cred is not None:
        _check_cloud_secret_files(cloud_cred, f)

    for fname in SCOPE_FILES:
        if not (d / fname).is_file():
            raise SiteError(f"{d / fname}: not found")
    try:
        loaded = Scope.load(d)
        load_host_patterns(d / HOSTS_FILE)        # optional file; a bad entry still names file:line
    except ValueError as exc:
        raise SiteError(str(exc)) from exc
    # the key is only true of a site that really excludes nothing: a deny file with entries in it is
    # the one fact that contradicts it, so the load refuses rather than carry a reason for nothing
    if no_deny_list is not None and loaded.deny:
        raise SiteError(f"{f}: no_deny_list is set but scope.deny has {len(loaded.deny)} entries")
    fragile = _fragile(cfg, raw_text, f, tuple(loaded.allow))

    return Site(name=name, display_name=display_name, timezone=timezone, siem_type=siem_type,
                siem_host=siem_host, credential_file=credential_file, baseline_file=baseline_file,
                nuclei_templates=nuclei_templates, report_org=report_org,
                report_footer=report_footer, dir=d, analyst=analyst, intensity=intensity,
                theme=theme, report_marking=report_text["marking"],
                report_cover_kicker=report_text["cover_kicker"],
                report_cover_note=report_text["cover_note"],
                notices=notices, coverage=coverage, retention=retention,
                extra_ports=extra_ports, no_deny_list=no_deny_list, hypervisor_read=hypervisor_read,
                default_login_read=default_login_read, listen=listen, self_fix=self_fix,
                time_budget_s=time_budget_s, fragile=fragile,
                cloud_deny=cloud_deny, cloud_cred=cloud_cred, creds=creds)


class _FragileBad(ValueError):
    pass


def _key_lines(text: str, key: str) -> list[str]:
    """The file's own top-level lines that name `key` (PyYAML keeps the last of two keys, and reads yes/on as true)."""
    return re.findall(rf"^{key}\b.*$", text, re.MULTILINE)


def fragile_cap_lines(text: str, key: str) -> list[int]:
    """The indexes of the lines that name `key` as a YAML key in any spelling: indented (a nested key), quoted, an
    explicit `? key`, or tagged `!!str key`. Only a plain column-0 `key:` line is a spelling the loader may trust."""
    pat = re.compile(rf"^[ \t]*(\?[ \t]*)?(!!\w+[ \t]+)?[\"']?{re.escape(key)}\b")
    return [i for i, line in enumerate(text.splitlines()) if pat.match(line)]


def _starts_top_level(line: str) -> bool:
    """A column-0 line that starts a new top-level key: not blank, not a comment, not a block-list item."""
    return bool(line.strip()) and line[0] not in " \t-#"


def fragile_cap_line_ok(text: str, key: str, value) -> bool:
    """NEXT 343 T9 review 81d104ec findings 1 and 4: `key` is named on exactly one plain top-level line, and that
    line plus the lines under it, loaded alone, equal `{key: value}`. Refuses a quoted/`?`/tagged/aliased second
    spelling, a decoy inside a multi-line scalar, and a plain line whose own load differs from what the file loaded.
    safe_dump writes a top-level list's items at column 0, so a block-style list stays one block."""
    lines = text.splitlines()
    named = fragile_cap_lines(text, key)
    if len(named) != 1:
        return False
    i = named[0]
    if not lines[i].startswith(key + ":"):
        return False
    end = i + 1
    while end < len(lines) and not _starts_top_level(lines[end]):
        end += 1
    try:
        got = yaml.safe_load("\n".join(lines[i:end]) + "\n")
    except yaml.YAMLError:
        return False
    return got == {key: value}


def _fragile(cfg: dict, text: str, f, allow: tuple) -> FragileSettings:
    """site.yml's fragile-tier keys (NEXT 343 T9), each optional; absent or null is its cautious default. Strict like
    hypervisor_read: for the three scalar keys the plain top-level line's own word is compared with the value loaded, so
    a second or quoted spelling that reads differently is refused. `fragile_deep` is held to the stronger rule
    (fragile_cap_line_ok): its one plain top-level line plus the lines under it, loaded alone, must equal the list
    loaded, which also refuses a quoted second line and an alias on that line. Nothing is trusted from the list either:
    each network is checked canonical and inside scope.allow. Any key that does not read, and any other top-level key
    whose name starts with "fragile", fails closed: the cautious defaults with `error` naming the file and the key, and
    the error's mode is FRAGILE_MODE_FAILED, kept apart from FRAGILE_MODE_DEFAULT. Never raises."""
    try:
        unknown = sorted(str(k) for k in cfg if isinstance(k, str) and k.lower().startswith("fragile")
                         and k not in FRAGILE_KEYS)
        if unknown:
            raise _FragileBad(f"unknown key(s) {', '.join(unknown)} (known: {', '.join(FRAGILE_KEYS)})")
        return FragileSettings(mode=_fragile_mode(cfg.get("fragile_mode"), text),
                               deep=_fragile_deep(cfg.get("fragile_deep"), text, allow),
                               ot_light=_fragile_ot_light(cfg.get("fragile_ot_light"), text),
                               budget_minutes=_fragile_budget(cfg.get("fragile_budget_minutes"), text))
    except _FragileBad as exc:
        return FragileSettings(mode=FRAGILE_MODE_FAILED,
                               error=f"{f}: {str(exc)[:400]}; fragile checks are off for this site")
    except Exception as exc:                       # broad: anything it cannot parse: off, never a guess
        return FragileSettings(mode=FRAGILE_MODE_FAILED,
                               error=f"{f}: the fragile settings could not be read ({type(exc).__name__}); "
                                     f"fragile checks are off for this site")


_MODE_LINE = re.compile(r"\Afragile_mode:[ \t]*(slow-deep|light-only|leave-alone)[ \t]*(#.*)?\r?\Z")
_OT_LINE = re.compile(r"\Afragile_ot_light:[ \t]*(true|false)[ \t]*(#.*)?\r?\Z")
_FBUDGET_LINE = re.compile(r"\Afragile_budget_minutes:[ \t]*([1-9][0-9]*)[ \t]*(#.*)?\r?\Z")


def _absent(value, lines: list[str]) -> bool:
    return value is None and len(lines) <= 1


def _fragile_mode(value, text: str) -> str:
    lines = _key_lines(text, "fragile_mode")
    if _absent(value, lines):
        return FRAGILE_MODE_DEFAULT
    m = _MODE_LINE.match(lines[0]) if len(lines) == 1 else None
    if type(value) is not str or m is None or m.group(1) != value:
        raise _FragileBad(f"fragile_mode must be one of {', '.join(FRAGILE_MODES)}, as a plain word on one line, "
                          f"got {value!r}")
    return value


def _fragile_ot_light(value, text: str) -> bool:
    lines = _key_lines(text, "fragile_ot_light")
    if _absent(value, lines):
        return False
    m = _OT_LINE.match(lines[0]) if len(lines) == 1 else None
    if type(value) is not bool or m is None or m.group(1) != ("true" if value else "false"):
        raise _FragileBad(f"fragile_ot_light must be the word true or false, on one line, got {value!r}")
    return value


def _fragile_budget(value, text: str) -> int:
    lines = _key_lines(text, "fragile_budget_minutes")
    if _absent(value, lines):
        return FRAGILE_BUDGET_DEFAULT
    m = _FBUDGET_LINE.match(lines[0]) if len(lines) == 1 else None
    if (type(value) is not int or not FRAGILE_BUDGET_MIN <= value <= FRAGILE_BUDGET_MAX or m is None
            or int(m.group(1)) != value):
        raise _FragileBad(f"fragile_budget_minutes must be one plain whole number of minutes, {FRAGILE_BUDGET_MIN} to "
                          f"{FRAGILE_BUDGET_MAX}, on its own line, got {value!r}")
    return value


def fragile_net(text) -> ipaddress.IPv4Network | None:
    """One fragile_deep entry: an IPv4 network written exactly in its canonical a.b.c.d/n form, host bits clear; else
    None. Shared with the engagement's own key."""
    if type(text) is not str:
        return None
    try:
        net = ipaddress.IPv4Network(text, strict=True)
    except ValueError:
        return None
    return net if str(net) == text else None


def _fragile_deep(value, text: str, allow: tuple) -> tuple:
    lines = _key_lines(text, "fragile_deep")
    if _absent(value, lines):
        return ()
    bad = (f"fragile_deep must be a list of 1 to {FRAGILE_DEEP_MAX} IPv4 networks written as a.b.c.d/n, each inside "
           f"scope.allow, on one fragile_deep line, got {value!r}")
    if (not fragile_cap_line_ok(text, "fragile_deep", value) or type(value) is not list
            or not 1 <= len(value) <= FRAGILE_DEEP_MAX):
        raise _FragileBad(bad)
    nets = set()
    for item in value:
        net = fragile_net(item)
        if net is None or not any(type(a) is ipaddress.IPv4Network and net.subnet_of(a) for a in allow):
            raise _FragileBad(bad)
        nets.add(net)
    return tuple(sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)))


def _runs_root() -> Path:
    """The tree run folders are written to, read the way cli.runs_dir does: SCAN_RUNS_DIR when set,
    this repo's runs/ otherwise. Resolved, because the location check compares resolved paths."""
    env = os.environ.get("SCAN_RUNS_DIR")
    return (Path(env) if env else REPO_ROOT / "runs").resolve()


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _forbidden_secret_roots() -> tuple[Path, ...]:
    """SECRET_FORBIDDEN_ROOTS plus the runs root of the moment, all resolved. Patched in tests
    through SECRET_FORBIDDEN_ROOTS; the runs root follows SCAN_RUNS_DIR."""
    return tuple(Path(root).resolve() for root in SECRET_FORBIDDEN_ROOTS) + (_runs_root(),)


def _check_cloud_secret_files(cred: CloudCred, site_yml: Path) -> None:
    """site.yml `cloud_cred`'s secret files: each must live outside the repo, any runs root and
    /data/agentic (spec §3 l.45-46), and then get the shared kind check, which only stats. A refusal
    names the field (credentials_file / external_id_file), never a byte it read."""
    for field, path in (("credentials_file", cred.credentials_file),
                        ("external_id_file", cred.external_id_file)):
        if path is None:
            continue
        where = f"{site_yml}: cloud_cred.aws.{field}"
        resolved = path.resolve()            # symlinks too: a link into the repo is in the repo
        for root in _forbidden_secret_roots():
            if _inside(resolved, root):
                raise SiteError(f"{where} must live outside {root}, which holds source, captured "
                                f"network data or backups; keep it under /var/lib/scan-cloud")
        try:
            check_secret_file(path, where)
        except CredError as exc:
            raise SiteError(str(exc)) from None


def _cred(block, site_yml: Path) -> SiteCreds | None:
    """site.yml `cred:`: parse_cred's shape rules (a CredError becomes a SiteError, like
    coverage:/retention:), then the one rule only the loader can apply — the secret file sits in
    none of the roots `_forbidden_secret_roots` names, the repo and the runs root among them — and
    then creds.check_secret_file, which only ever stats it. The site keeps the expanded path; the
    bytes stay in that file until a stage wants them."""
    if block is None:
        return None
    try:
        parsed = parse_cred(block, str(site_yml))
    except ValueError as exc:
        raise SiteError(str(exc)) from exc
    path = _expanded(parsed.secret_file)
    resolved = path.resolve()                    # symlinks too: a link into the repo is in the repo
    for root in _forbidden_secret_roots():
        if _inside(resolved, root):
            raise SiteError(f"{site_yml}: cred.secret_file must live outside {root}, which holds "
                            f"source, captured network data or backups")
    try:
        check_secret_file(path, str(site_yml))
    except CredError as exc:
        raise SiteError(str(exc)) from None
    return SiteCreds(user=parsed.user, domain=parsed.domain, secret_file=path)


TIME_BUDGET_MIN, TIME_BUDGET_MAX = 15, 1440          # minutes: below 15 not even discover + ports on a /24; 1440 one day
_BUDGET_KEY = re.compile(r"^time_budget_minutes\s*:")
_BUDGET_LINE = re.compile(r"^time_budget_minutes:[ \t]*([0-9]+)[ \t]*(#.*)?$")


def budget_line_ok(text: str, value) -> bool:
    """Whether a file's own text holds exactly one top-level `time_budget_minutes:` line, written as plain digits that are
    `value` (refuses YAML 1.1's other int forms: 017, 0x1e, 1_5, 1:30, +20; a duplicate key, an anchor or a merge)."""
    lines = [ln for ln in text.splitlines() if _BUDGET_KEY.match(ln)]
    m = _BUDGET_LINE.match(lines[0]) if len(lines) == 1 else None
    return m is not None and int(m.group(1)) == value and not (len(m.group(1)) > 1 and m.group(1).startswith("0"))


def _time_budget(value, text: str, f) -> int | None:
    """site.yml's optional `time_budget_minutes: <n>` (NEXT 277): the site's scan time budget, in seconds. Absent or null is no
    budget, so the run is today's. Strict: a YAML int literal (never a bool, a float, a string or a unit), 15..1440, on exactly
    one top-level line of the file's own text whose digits are the loaded value (a duplicate key, an anchor or a merge is
    refused). Anything else is a load error naming the file and the key."""
    lines = [ln for ln in text.splitlines() if _BUDGET_KEY.match(ln)]
    if value is None and not any(_BUDGET_LINE.match(ln) for ln in lines) and len(lines) <= 1:
        return None
    bad = SiteError(f"{f}: time_budget_minutes must be one plain whole number of minutes, {TIME_BUDGET_MIN} to "
                    f"{TIME_BUDGET_MAX}, on its own line, got {value!r}")
    if type(value) is not int or not TIME_BUDGET_MIN <= value <= TIME_BUDGET_MAX or not budget_line_ok(text, value):
        raise bad
    return value * 60


# `vulns.hide_low_nofix` is retired: every CVE match is counted and listed. A site.yml written
# before that still carries it, so it loads (whatever the value) and the CLI says it does nothing.
RETIRED_VULNS_KEY = "hide_low_nofix"
HIDE_LOW_NOFIX_GONE = ("vulns.hide_low_nofix no longer does anything: every CVE match is counted "
                       "and listed (remove the vulns: block from site.yml)")


_HV_READ_KEY = re.compile(r"^hypervisor_read\b.*$", re.MULTILINE)
_HV_READ_LINE = re.compile(r"\Ahypervisor_read:[ \t]*(true|false)[ \t]*(#.*)?\r?\Z")


def _hypervisor_read(value, f, text: str) -> bool:
    """site.yml's optional `hypervisor_read:` (review 7d987276 M1): the literal word true or false only; absent or null
    is off. Any other value is a load error naming the file (a "yes" or 1 never turns a probe on by accident). YAML 1.1
    reads an unquoted yes, on or TRUE as a boolean too, and PyYAML keeps the last of two keys, so the file's own lines
    are read again (review 72b4ecd2 SHOULD-1 + the pen's line-read): exactly one top-level line names the key, it says
    true or false in those letters, and its word is the value loaded. A second line, even saying the same, is an error."""
    if value is None:
        return False
    lines = _HV_READ_KEY.findall(text)
    m = _HV_READ_LINE.match(lines[0]) if len(lines) == 1 else None
    if not isinstance(value, bool) or m is None or m.group(1) != ("true" if value else "false"):
        raise SiteError(f"{f}: hypervisor_read must be the word true or false, on one line, got {value!r}"
                        + (f" ({len(lines)} lines name it)" if len(lines) > 1 else ""))
    return value


_LOGIN_READ_KEY = re.compile(r"^default_login_read\b.*$", re.MULTILINE)
_LOGIN_READ_LINE = re.compile(r"\Adefault_login_read:[ \t]*(true|false)[ \t]*(#.*)?\r?\Z")


def _default_login_read(value, f, text: str) -> bool:
    """site.yml's optional `default_login_read:` (NEXT 409, CAM-DEFLOGIN-1N): the same rule as
    hypervisor_read — the literal word true or false only, on one line; absent or null is off, any
    other value refuses the file (a "yes" or 1 never turns a probe on by accident)."""
    if value is None:
        return False
    lines = _LOGIN_READ_KEY.findall(text)
    m = _LOGIN_READ_LINE.match(lines[0]) if len(lines) == 1 else None
    if not isinstance(value, bool) or m is None or m.group(1) != ("true" if value else "false"):
        raise SiteError(f"{f}: default_login_read must be the word true or false, on one line, got {value!r}"
                        + (f" ({len(lines)} lines name it)" if len(lines) > 1 else ""))
    return value


_LISTEN_KEY = re.compile(r"^listen\b.*$", re.MULTILINE)
_LISTEN_LINE = re.compile(r"\Alisten:[ \t]*(true|false)[ \t]*(#.*)?\r?\Z")


def _listen_read(value, f, text: str) -> bool:
    """site.yml's optional `listen:` (NEXT 495, §2): the same strict rule as hypervisor_read — the literal word true
    or false only, on exactly one line; absent or null is off. Anything else refuses the site (a "yes" or 1 never
    starts a capture by accident), and the v1 default is off (Swayam, 6 Dec: §14 defaults)."""
    if value is None:
        return False
    lines = _LISTEN_KEY.findall(text)
    m = _LISTEN_LINE.match(lines[0]) if len(lines) == 1 else None
    if not isinstance(value, bool) or m is None or m.group(1) != ("true" if value else "false"):
        raise SiteError(f"{f}: listen must be the word true or false, on one line, got {value!r}"
                        + (f" ({len(lines)} lines name it)" if len(lines) > 1 else ""))
    return value


SELF_FIX_MODES = ("off", "record", "on")

_SELF_FIX_KEY = re.compile(r"""^(?:\?[ \t]*)?["']?self_fix["']?[ \t]*(?::.*|#.*)?$""", re.MULTILINE)
# a quoted or bare word; C2: the raw word `on` is read as on whatever YAML made of it
_SELF_FIX_LINE = re.compile(
    r"""\Aself_fix:[ \t]*(?:'(off|record|on)'|"(off|record|on)"|(off|record|on))[ \t]*(#.*)?\r?\Z""")


def _self_fix_read(value, f, text: str) -> str:
    """site.yml's optional `self_fix:` (NEXT 624c2, spec §2): the literal word off, record or on, on exactly one
    line, quoted or bare. Absent is "record", the v1 default (the classifier records, nothing acts). `on` is
    refused until 624d lifts it, in either spelling: YAML 1.1 reads a bare `on` as a boolean, so the file's own
    line is read again rather than trusting the loaded value (C2). Any other value refuses the site."""
    lines = _SELF_FIX_KEY.findall(text)
    if value is None and len(lines) <= 1:
        return "record"                       # absent, or one null line: the key's own default
    m = _SELF_FIX_LINE.match(lines[0]) if len(lines) == 1 else None
    word = next((group for group in (m.groups()[:3] if m else ()) if group), None)
    if word is None:
        raise SiteError(f"{f}: self_fix must be one of {', '.join(SELF_FIX_MODES)}, as a plain word on one line, "
                        f"got {value!r}" + (f" ({len(lines)} lines name it)" if len(lines) > 1 else ""))
    if word == "on":
        raise SiteError(f"{f}: self_fix: on is not available yet (use off or record); "
                        f"the fixes are switched on later")
    return word


def _no_deny_list(value, f) -> str | None:
    """site.yml's optional `no_deny_list: "<reason>"` (ONE-LIST #13): a site that excludes nothing,
    saying so, with the reason a reader of `scan doctor` or of a run's start line is owed. Absent or
    null is no declaration, which is the state a deny file of no entries is warned about; a wrong
    type or a blank reason is a load error naming the file, like every other optional key. The
    reason is stored stripped, because it is quoted as it stands by the doctor's own `scope` check.

    The declaration is only ever true of a site whose `scope.deny` holds nothing: the file is still
    required (`SCOPE_FILES`), so a site cannot drop the file to agree with its key, and the count of
    a file that has entries is refused by the caller once the scope parses."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise SiteError(f"{f}: no_deny_list must be a non-empty string, got {value!r}")
    return value.strip()


def _vulns(block, f) -> tuple[str, ...]:
    """site.yml `vulns:` has no settings any more; the retired `hide_low_nofix` still loads, with a
    notice. Null or absent = no notice. Any other key is a load error."""
    if block is None:
        return ()
    if not isinstance(block, dict):
        raise SiteError(f"{f}: vulns must be a mapping")
    unknown = sorted(str(k) for k in block if k != RETIRED_VULNS_KEY)
    if unknown:
        raise SiteError(f"{f}: vulns: unknown key(s) {', '.join(unknown)} "
                        "(vulns has no settings any more)")
    return (HIDE_LOW_NOFIX_GONE,) if RETIRED_VULNS_KEY in block else ()


PORTS_KEYS = ("extra",)


def _port_list(value, f, where: str) -> tuple[int, ...]:
    """A list of ports, sorted and deduped. A bool and a numeric string are not ports; neither is 0
    or anything above 65535. An empty list asks for no extra scan at all, which is a typo."""
    if not value:
        raise SiteError(f"{f}: {where} is empty")
    for port in value:
        if type(port) is not int or not 1 <= port <= 65535:
            raise SiteError(f"{f}: {where} must be TCP ports 1-65535, got {port!r}")
    return tuple(sorted(set(value)))


def _port_presets(f) -> dict[str, tuple[int, ...]]:
    """config/ports.yml's `presets:`: the named lists a site may ask for. No readable file, or no
    `presets:` key, is no preset at all, which the refusal below says by listing nothing."""
    try:
        data = yaml.safe_load(PORTS_FILE.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    presets = data.get("presets") if isinstance(data, dict) else None
    return {str(name): _port_list(ports, f, f"{PORTS_FILE} preset {name}")
            for name, ports in (presets or {}).items()}


def _ports(block, f) -> tuple[int, ...]:
    """site.yml `ports:` read by hand with its own unknown-key check, like `vulns:`; null or absent
    is no extra ports, so every site written today scans exactly the ports it scans now. `extra` is
    a list of ports or one of config/ports.yml's preset names."""
    if block is None:
        return ()
    if not isinstance(block, dict):
        raise SiteError(f"{f}: ports must be a mapping")
    unknown = sorted(str(k) for k in block if k not in PORTS_KEYS)
    if unknown:
        raise SiteError(f"{f}: ports: unknown key(s) {', '.join(unknown)} "
                        f"(known: {', '.join(PORTS_KEYS)})")
    extra = block.get("extra")
    if isinstance(extra, str):
        presets = _port_presets(f)
        if extra not in presets:
            raise SiteError(f"{f}: ports.extra preset {extra!r} is not one of the named lists in "
                            f"{PORTS_FILE} (known: {', '.join(sorted(presets)) or 'none'})")
        return presets[extra]
    if not isinstance(extra, list):
        raise SiteError(f"{f}: ports.extra must be a list of ports or one of the named lists in "
                        f"{PORTS_FILE} ({', '.join(sorted(_port_presets(f))) or 'none'})")
    return _port_list(extra, f, "ports.extra")


def _theme(block, d: Path, f) -> Theme | None:
    """`theme: <name>` or `theme: {name: <name>, logo: <path>}`; a relative logo path is the site
    folder's. `neutral` is the plain look and so returns None. Refused, naming the file: a theme the
    product does not ship, a logo the plain look cannot show, or a logo that is not a readable image
    of a sensible size."""
    if isinstance(block, str):
        block = {"name": block}
    if not isinstance(block, dict):
        raise SiteError(f"{f}: theme must be a theme name or a mapping with name and logo")
    name = block.get("name")
    if name not in THEMES:
        raise SiteError(f"{f}: theme.name must be one of {', '.join(THEMES)}, got {name!r}")
    logo = None
    if block.get("logo") is not None:
        if name == NEUTRAL_THEME:
            raise SiteError(f"{f}: theme.logo is shown by no theme: the neutral look has no logo")
        logo = _expanded(block["logo"])
        logo = logo if logo.is_absolute() else d / logo
        if logo.suffix.lower() not in LOGO_TYPES:
            raise SiteError(f"{f}: theme.logo must be one of {', '.join(LOGO_TYPES)}, got {logo.name!r}")
        try:
            check_logo(logo)                  # no symlink, a regular file, size, magic bytes
        except OSError as exc:
            raise SiteError(f"{f}: theme.logo refused: {exc}") from exc
    return None if name == NEUTRAL_THEME else Theme(name=name, logo=logo)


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


def hash_files(site_dir: Path) -> tuple[str, ...]:
    """The files scope_sha256 covers: the three required ones, plus `scope.hosts` when the site has
    one. A site with no such file is exactly the list (and so the hash) it had before hostnames
    existed, so no engagement already written against it goes stale."""
    d = Path(site_dir)
    return SCOPE_FILES + ((HOSTS_FILE,) if (d / HOSTS_FILE).is_file() else ())


def _cloud_deny_for_hash(site_dir: Path, *, required: bool = False) -> frozenset[str]:
    """site.yml's `cloud_deny:` as scope_sha256 binds it. A site without the key, or without a
    site.yml at all, has no cloud deny and hashes exactly as it did before the key existed. A block
    present in a site.yml the loader would refuse is refused here too, with the loader's wording.

    A site.yml that cannot be read at check time (gone, a directory, unreadable, not UTF-8, empty
    or not a mapping) yields no deny unless `required`: with a cloud section the caller asks for it,
    so the check is a named refusal, never a traceback; without one the hash stays exactly as base
    (NEXT 464a m6, m1 round 2)."""
    f = Path(site_dir) / "site.yml"
    if not f.is_file():
        if required:
            raise SiteError(f"{f}: site.yml cannot be read now")
        return frozenset()
    try:
        text = f.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        if required:
            raise SiteError(f"{f}: site.yml cannot be read now") from None
        return frozenset()
    try:
        cfg = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise _site_yaml_error(f, exc) from None
    if not isinstance(cfg, dict):
        if required:
            raise SiteError(f"{f}: site.yml cannot be read now")
        return frozenset()
    try:
        return parse_site_cloud_deny(cfg.get("cloud_deny"))
    except CloudRefusal as exc:
        raise SiteError(f"{f}: {refusal_text(exc)}") from None


def scope_sha256_with_deny(site_dir: Path, *, required: bool = False) -> tuple[str, frozenset[str]]:
    """The scope hash and the `cloud_deny` that went into it, both from ONE read of site.yml, so a
    check cannot bind one deny and enforce another (NEXT 464a m2). `required` is `_cloud_deny_for_hash`'s."""
    h = hashlib.sha256()
    for fname in hash_files(site_dir):
        p = Path(site_dir) / fname
        if not p.is_file():
            raise SiteError(f"{p}: not found")
        h.update(fname.encode("utf-8"))
        h.update(b"\n")
        h.update(p.read_bytes())
    deny = _cloud_deny_for_hash(site_dir, required=required)
    if deny:
        h.update(b"cloud_deny\naws\n")
        for account in sorted(deny):
            h.update(account.encode("utf-8"))
            h.update(b"\n")
    return h.hexdigest(), deny


def scope_sha256(site_dir: Path) -> str:
    """Checksum of this site's scope files for engagement binding: name, newline, bytes, in
    hash_files order (spec §8b). site.yml's `cloud_deny:` joins it when the site has one, so
    removing or changing a deny needs a new engagement (NEXT 464a, spec §2 l.29-30). A site without
    the key hashes byte-for-byte as before, so no approval already written goes stale."""
    return scope_sha256_with_deny(site_dir)[0]
