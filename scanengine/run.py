"""run.json: what a run is and how far each stage has got. Written atomically on every change,
so the console (M2) can poll it while the pipeline runs."""
import errno
import json
import os
import re
from dataclasses import asdict, dataclass, field
from dataclasses import fields as dataclass_fields
from datetime import datetime
from pathlib import Path
from scanengine import hostnet, parsers      # no blank line above: every line below keeps its number

STAGE_STATES = ("queued", "running", "done", "skipped", "partial", "failed", "stopped")
# A stage that failed outright, or on part of its targets (`partial`): either way part of the
# network was never looked at, so the run is partial, the diff takes no automatic baseline from it
# and the caller's exit code is a failure.
PROBLEM_STATES = ("failed", "partial")
# NEXT 277: a scan stage a site's time budget left out (pipeline.BUDGET_STAGES, fragile included) is "skipped" with a reason starting with one of
# these: the budget's own end, or the authorised window's when that ends first (NEXT 281 change request)
BUDGET_REASON = "time budget"
WINDOW_FIRST = "authorised time ends first"
# the tail of the reason the pipeline skips every deep stage with when the auto-fragile set is not in place (its two hand-off
# block reasons): such a run is never "done", so a budget skip beside it never makes it a baseline (review 2cd2bf2c MUST 1)
BLOCKED_MARK = ": not run, so no deep probe can reach a host"


def budget_skipped(state) -> list[str]:
    """The scan stages the site's time budget left out, in run.json's order. A run with any is partial; the report's cover names
    them; the ports diff still takes such a run as a baseline (pen ruling (c): ports is never left out)."""
    return [name for name, stage in state.stages.items()
            if stage.state == "skipped" and isinstance(stage.reason, str)
            and stage.reason.startswith((f"{BUDGET_REASON}:", f"{WINDOW_FIRST}:"))]


def left_out_labels(stages) -> list[str]:
    """The stages a time budget left out, each with why, for the report cover and the console's notices (review 2cd2bf2c
    MINOR 2): "versions (time budget)", or "(authorised time ends first)" when the window was the nearer end. `stages` is
    run.json's stages as RunState holds them or as a dict body; anything else gives []."""
    out = []
    for name, stage in (stages.items() if isinstance(stages, dict) else ()):
        st, reason = ((stage.get("state"), stage.get("reason")) if isinstance(stage, dict)
                      else (getattr(stage, "state", None), getattr(stage, "reason", None)))
        if st != "skipped" or not isinstance(reason, str):
            continue
        for head in (BUDGET_REASON, WINDOW_FIRST):
            if reason.startswith(f"{head}:"):
                out.append(f"{name} ({head})")
    return out
RUN_ID_RE = re.compile(r"^\d{8}_\d{6}(-\d+)?$")
# RUN_ID_RE has no length limit and its \d takes any Unicode digit, so it accepts names no folder can
# have (over 255 bytes: ENAMETOOLONG) or that only a hand-typed id would hold. A NEW run id, from
# `scan run --run-id` or `quickstart --run-id`, and every console route take only `run_id_ok` ids:
# ASCII and at most RUN_ID_MAX characters (NEXT 73). The engine's own ids are a stamp plus "-<n>".
# RUN_ID_RE stays as it is for reading folders that already exist (purge, history, diff).
RUN_ID_MAX = 128


def run_id_ok(run_id: str) -> bool:
    """A run id a new run may take and a console route may look up."""
    return run_id.isascii() and len(run_id) <= RUN_ID_MAX and bool(RUN_ID_RE.fullmatch(run_id))
# The run states whose artefacts are all there, so a reader may treat the run as finished: `done`,
# `partial` (it finished, naming the scan stage that failed) and `imported` (a harness run
# `scan import-harness` recorded whole). The engine owns the tuple because a keep rule inside it
# cannot import the app; app.rundata aliases it, so the console's import still resolves (M7b).
COMPLETE = ("done", "partial", "imported")
# run.json's schema, "MAJOR.MINOR" (SCH1-min). A file without the key was written before it existed
# and is 1.0. A newer minor only adds keys, which `load` ignores; a newer major may change what a key
# means, so `load` refuses it rather than misread a run. Bump the minor for an added key, the major
# only for a change an older engine would misread.
# stage counts run.json keeps but no reader prints as a count (the client report's): an address list
# (Z3's ports fallback; its _count is shown instead), the estimate's basis
# and its fallback reason (Z4). One tuple, so the two readers cannot drift (Z0 final review S1).
COUNTS_NOT_SHOWN = ("estimate_basis", "auto_fragile_fallback", "estimate_extra_error",
                     "gave_up_hosts",   # GIVEUP-1: the per-service give-up rows; the stage shows the number
                     "give_up_stopped",  # NEXT 440: the budget's per-socket rows; give_up_skipped_calls/_urls are shown
                     "vmsa_refused",    # HYPERVISOR-CHECK-30N: our own data file's check, never a client count
                     "finished", "not_finished",   # NEXT 255 (review ac9e0d6a S3): a Stop in versions; `probed` shows the number
                     "cache_checked", "cache_not_answering",   # NEXT 301 r2 (pen): evidence in run.json + discover.log, not a report row
                     "templates_version", "templates_installed",   # NEXT 355: the method section's line says them
                     "template_safety",   # NEXT 352: per-rule counts (a map of rules: its size is no count); template_safety_entries is shown
                     "estimate_first_s", "estimate_revised",  # NEXT 641b: stage-start value and carry flag for revised estimate
                     "raw_scrub_failed",  # NEXT 388(b): the method line says it (report._raw_left)
                     # NEXT 513: the vulns stage's internal time split (Stage times shows estimate/took);
                     # NEXT 514: the scanner load at a stage start (section 7's scanner-load line says them)
                     "inventory_build_s", "lookup_s", "load_1m", "load_5m", "load_15m", "load_cores")
# NEXT 335: a raw count that gives way to its grouped one where a stage records both: the web stage's `findings` (nuclei's result
# lines, one per missing header per URL) and `checks` (one per device, port and check). run.json keeps both; the client report's
# section 7 and the AI report's stage facts show the grouped one (client_counts), the annex both, the raw one labelled.
GROUPED_COUNTS = {"findings": "checks"}


def client_counts(counts) -> dict:
    """`counts` without each raw count whose grouped count is there too; anything that is not a mapping reads as none."""
    if not isinstance(counts, dict):
        return {}
    return {k: v for k, v in counts.items() if not (k in GROUPED_COUNTS and GROUPED_COUNTS[k] in counts)}


RUN_SCHEMA = "1.10"   # 1.1: `intensity`; 1.2: `auto_fragile`; 1.3: `authorisation`; 1.4: `scan_link`, give-up counts (GIVEUP-1); 1.5: `free_run_hours`; 1.6: `hypervisor`, `hypervisor_signatures`; 1.7: `fragile_tiers` (NEXT 343 T7a-1); 1.8: `listen` (NEXT 495); 1.9: `fragile`, `fragile_settings`, `fragile_devices_parallel` (null: not an intensity key, T11 lane decision) (NEXT 343 T8); 1.10: `self_fix` (NEXT 624c2, self-fixing scans §8)
SCHEMA_RE = re.compile(r"([0-9]+)\.([0-9]+)")   # fullmatch only; ASCII digits


class SchemaError(ValueError):
    """A run file this engine cannot read safely: a newer major, or a schema_version that is not
    MAJOR.MINOR. A ValueError, so every caller's existing `except ValueError` refuses it too."""


def check_schema(raw: dict, path: Path, supported: str = RUN_SCHEMA) -> None:
    """Refuse `raw` (read from `path`) if its schema_version is malformed or of a newer major than
    `supported`; a missing key is 1.0, and an older or equal major, or a newer minor, reads."""
    version = raw.get("schema_version", "1.0")
    match = SCHEMA_RE.fullmatch(version) if isinstance(version, str) else None
    if match is None:
        raise SchemaError(f"{path}: schema_version {version!r} is not MAJOR.MINOR "
                          f"(this engine reads {supported})")
    if int(match.group(1)) > int(SCHEMA_RE.fullmatch(supported).group(1)):
        raise SchemaError(f"{path}: schema_version {version} is newer than this engine reads "
                          f"({supported}); read it with the engine that wrote it, or upgrade")


@dataclass
class StageState:
    state: str = "queued"
    reason: str | None = None
    started: str | None = None
    finished: str | None = None
    progress: int | None = None
    counts: dict = field(default_factory=dict)


@dataclass
class RunState:
    id: str
    range: str                 # the run's target label (scanengine.resolve): a CIDR, hosts, or both
    profile: str
    started: str
    scanner_ip: str | None
    privileged: bool
    stages: dict[str, StageState]
    state: str = "running"   # running | done | partial | stopped | interrupted
    # `partial`: the run finished but a scan stage failed, so its artefacts are there and incomplete
    # (scanengine.pipeline.failed_scan_stages); every reader that treats `done` as "the scan
    # happened" treats `partial` as happened-but-flagged and says which stages failed.
    finished: str | None = None
    site: str = ""           # site name, "" for an M1 run with no site
    engagement: str | None = None
    scope_sha256: str | None = None   # the scope the engagement approved
    # {name: {"path": str, "version": str | None, "privileged": bool}} for every found tool;
    # {} for a run whose engine recorded none (an old run.json): the report says "not available".
    tools: dict = field(default_factory=dict)
    full_web: bool = False   # `scan run --full-web`: no web service was carried from an earlier run
    # the engagement's approved ranges the run's scope was narrowed to; None for an import or an
    # older run.json. A rebuild narrows the site scope by them again, so it judges as the run did.
    ranges: list[str] | None = None
    # the `checksum:` of the approval this run was gated on (scanengine.engagement): the record of
    # which approval, not just which id; None for a run recorded before engagements were hashed
    engagement_checksum: str | None = None
    # every gap the doctor found and this run did not block on (`scanengine/doctor.py`: `gap_lines`),
    # the one it was refused for first when `--allow-gaps` started it anyway, marked
    # `started despite: <detail>`; [] for a clean host, and for a `run.json` written before this key
    # existed — `load` defaults an absent key, so a reader never has to tell "no gaps" from "older
    # engine" (spec §8d step 2, decision E1)
    pre_run_gaps: list = field(default_factory=list)
    # what the run's name targets resolved to (scanengine.resolve): [{name, addresses, resolved_at,
    # refused}], and the names it could use at all ({name, reason}) — a run that went ahead on one
    # good name still says out loud that the other got nothing. Both None for a range-only run.
    targets: list[dict] | None = None
    targets_refused: list[dict] | None = None
    # the site's `ports: extra:` as the run started, a preset name already looked up: so the run
    # can use the final list even when the ports stage never ran. None for a site with no block.
    ports_extra: list[int] | None = None
    # the git commit of the engine that wrote this run (scanengine.engineversion): None outside a git checkout and for
    # a run.json written before this key existed. ACC1's index (`scan validate --all`) compares runs by it.
    engine_commit: str | None = None
    # D-23: the profile entry from config/profiles.yml exactly as this run loaded it, and its digest
    # (scanengine.engagement.profile_digest), which also goes on every audit line. The approval names
    # only the profile, so this is how a later edit to the profile shows up. None in older run.json files.
    profile_definition: dict | None = None
    profile_sha256: str | None = None
    # the resolved intensity the run used (dataclasses.asdict of scanengine.intensity.Intensity, after the
    # guard's last cap), so a run says how fast it really was. None in a run.json older than schema 1.1.
    intensity: dict | None = None
    # Z0.2: the hosts this run's scanner judged fragile after `ports`, {ip: {"signature", "why"}}
    # (scanengine.pipeline's hand-off). None = never classified (the hand-off did not run, or a
    # run.json older than schema 1.2); {} = classified and none found. run_pipeline applies a
    # recorded set before its first stage; an older engine's `load` drops the key.
    auto_fragile: dict | None = None
    # D-24a: what a free run (no engagement) was authorised by, the site's acknowledgement of the
    # network it ran on: {"id", "checksum", "cidr", "gateway_mac", "no_gateway_reason", "by_user", "on_host", "at"}
    # (scanengine.authority). None for an engagement run, an import and a run.json older than 1.3.
    authorisation: dict | None = None
    # GIVEUP-1 (schema 1.4): the link to the FIRST target: {"iface": name, "wireless": true|false|null}
    scan_link: dict | None = None
    # NEXT 236 (schema 1.5): a free run's time limit in force when it started (authority.FREE_RUN_MAX, whole hours), recorded
    # for display only (Settings); the guard enforces the Authority's not_after, never this. None for an engagement run, an
    # import, a run.json older than 1.5 and one rebuilt from an older run.json (the page then says the limit at the time was
    # not recorded)
    free_run_hours: int | None = None
    # HYPERVISOR-CHECK-30N (schema 1.6): the one hypervisor read of each candidate, {ip: {"verdict", "kinds", "why"[,
    # "product"]}}: every candidate is written "reading" before the first read, the verdicts (confirmed | cleared | kept)
    # before the widen. None = no read was planned. Any value at all means "read once already": the hand-off never reads
    # again (one try), and a value it cannot read clears nothing (scanengine.pipeline).
    hypervisor: dict | None = None
    # NEXT 168 R4 Q4 (schema 1.6, the pen's ruling 30 Nov): the built-in hypervisor signatures the hand-off judged with,
    # {id: its `when`} (hvread.signature_record), written once from the ruleset classify loaded, the read on or off, so a
    # report built later names the ports this run used, never today's rules. None = no hand-off classified (an older
    # run.json, a ports stage that did not finish, a classification that failed) or a record that does not read
    # (hypervisor_signatures_record): the report then says the short sentence. NEXT 283: the field holds what run.json
    # holds, a malformed value included, so a resumed hand-off (which writes only over None) never rewrites it from the
    # rules at the resume. Every reader asks `signatures()`, the fail-closed reading (no report reads it yet): the app's rows
    # which replace the asdict copy with it (manager.status/history, web_runs._rows; hv5e-r4 review SHOULD-1)
    hypervisor_signatures: dict | None = None
    # fragile_tiers (NEXT 343 T7a-1, ruling (B) 1 Dec): the guard's own tier plan, copied for the record and the report
    # (Guard.tier_record: {"devices": [...]}, or {"error": why there is none}); written by the pipeline after the hand-off,
    # read back by nothing (the guard's plan is the only source of a tier)
    fragile_tiers: dict | None = None
    # NEXT 495 (schema 1.8): the passive listener's short summary, {"setting", "state", "reason", "devices", "chunks"}
    # (listen.py's run summary: never a name, never an address; listen.json holds the detail). None in a run.json
    # older than 1.8; the listener writes it once at its start and updates it at its end.
    listen: dict | None = None
    # fragile (NEXT 343 T8, spec v6 §5.3): what the `fragile` stage did, per device of the guard's plan: {"devices": [{ips,
    # tier, why, steps_run, steps_skipped}]}, or {"error": ...}; None when the stage never started (tiers off, Stop, not in
    # the profile). Written by the pipeline only; read back by nothing (the guard decides every step)
    fragile: dict | None = None
    # fragile_settings (NEXT 343 T8 for T9): the run's fragile-tier settings as T9's FragileSettings.record() gives them (the
    # most cautious of site, engagement and --fragile); written by the CLI, read back by nothing
    fragile_settings: dict | None = None
    # self_fix (NEXT 624c2, spec §8, schema 1.10): the classifier's record for this run: mode, the guard's start and end
    # values, quiet, host_cuts, cut_short, not_checked, observed, unattributed, observer and the action rows. None when
    # the classifier did not run (site self_fix off, no site, a run.json older than 1.10).
    self_fix: dict | None = None

    def signatures(self) -> dict | None:
        """The recorded hypervisor signatures, read fail-closed (hypervisor_signatures_record): a fresh copy, or None
        when the run recorded none or its record does not read."""
        return hypervisor_signatures_record(self.hypervisor_signatures)

    def save(self, run_dir: Path) -> None:
        tmp = run_dir / "run.json.tmp"
        # the version first, so a reader meets it before anything it governs
        tmp.write_text(json.dumps({"schema_version": RUN_SCHEMA, **asdict(self)}, indent=1))
        os.replace(tmp, run_dir / "run.json")

    @classmethod
    def load(cls, run_dir: Path) -> "RunState":
        path = run_dir / "run.json"
        raw = json.loads(path.read_text())
        if isinstance(raw, dict):            # not an object: the TypeError below, as before
            check_schema(raw, path)          # before any key is read: a newer major may reshape them
        raw["stages"] = {name: StageState(**s) for name, s in raw["stages"].items()}
        if raw.get("hypervisor") is not None:
            raw["hypervisor"] = hypervisor_record(raw["hypervisor"])
        known = {f.name for f in dataclass_fields(cls)}   # a newer minor's key is ignored, as is
        # schema_version itself: the object is always this engine's shape, and `save` writes RUN_SCHEMA
        return cls(**{k: v for k, v in raw.items() if k in known})


HV_VERDICTS = ("reading", "confirmed", "cleared", "kept")
SIGNATURE_WHENS = ("ports_all", "ports_any")


def hypervisor_signatures_record(value) -> dict | None:
    """run.json `hypervisor_signatures` read fail-closed (schema 1.6): a non-empty mapping of known hypervisor signature
    ids (hvread.HYPERVISOR_SIGNATURES), each with exactly one of `ports_all` / `ports_any`, a non-empty list of port
    numbers 1-65535 (ints, never bools). Anything else is None, never a partial record: a reader then names no port."""
    from scanengine.hvread import HYPERVISOR_SIGNATURES      # here: hvread is a leaf, but run.py's header stays fixed
    if not isinstance(value, dict) or not value:
        return None
    out = {}
    for sig, when in value.items():
        if sig not in HYPERVISOR_SIGNATURES or not isinstance(when, dict) or len(when) != 1:
            return None
        (key, ports), = when.items()
        if (key not in SIGNATURE_WHENS or not isinstance(ports, list) or not ports
                or not all(type(x) is int and 1 <= x <= 65535 for x in ports)):
            return None
        out[sig] = {key: list(ports)}
    return out


def hypervisor_record(value) -> dict:
    """HYPERVISOR-CHECK-30N (plan v4 §10 §4; review a3934e5d N3): run.json `hypervisor` read fail-closed, for the engine
    and for every reader (cli, console, report). A value that is not a mapping is an empty record: still "read once
    already" (not None), clearing nothing. A key that is not an IPv4 address string is dropped. An entry that is not a
    mapping, has an unknown verdict, or says "cleared" without a well-formed `device` list holding its own address
    (strings only) and, when present, a `kinds` list, becomes kept ("unreadable-record"). Other entries are returned as written."""
    import ipaddress                 # here, not at the top: the header's lines keep their numbers (see line 11)
    if not isinstance(value, dict):
        return {}
    out = {}
    for ip, entry in value.items():
        try:
            if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
                continue
        except ValueError:
            continue
        ok = isinstance(entry, dict) and entry.get("verdict") in HV_VERDICTS
        if ok and entry["verdict"] == "cleared":
            device, kinds = entry.get("device"), entry.get("kinds", [])
            ok = (isinstance(device, list) and ip in device and all(isinstance(x, str) for x in device)
                  and isinstance(kinds, list))
        if ok:
            out[ip] = entry
        else:
            kept = dict(entry) if isinstance(entry, dict) else {}
            out[ip] = {**kept, "verdict": "kept", "why": "unreadable-record"}
    return out


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


# Run folders and a site's runs folder hold the client's data — addresses, banners, findings, the
# audit log's argv — so the engine makes every one it creates owner-only (SAFE3, architect review
# 20 Nov). Only folders made here are set: one that already exists is someone's choice (an
# operator's shared runs root, a site folder the console made first) and is left exactly as it is.
PRIVATE_DIR_MODE = 0o700


def private_mkdir(path: Path, exist_ok: bool = False) -> None:
    """`path.mkdir(parents=True)`, except that each folder this call creates — the leaf and any
    missing parent — is 0700. mkdir's own mode is masked by the umask, which may only take bits
    away; the chmod after it makes the mode exactly 0700 whatever the umask, so a run started from
    a shell with umask 000 is as private as one started from a normal one. An existing leaf raises
    FileExistsError unless `exist_ok` (and is then not chmodded), as Path.mkdir does."""
    path = Path(path)
    missing = []
    for p in (path, *path.parents):
        if p.exists():
            break
        missing.append(p)
    if not missing:
        if not exist_ok or not path.is_dir():
            raise FileExistsError(errno.EEXIST, "File exists", str(path))
        return
    for p in reversed(missing):                  # outermost first
        try:
            p.mkdir(mode=PRIVATE_DIR_MODE)
        except FileExistsError:
            # a racing creator made it between the check and here: theirs, not ours to chmod; the
            # leaf itself is still a clash unless the caller allowed one
            if p == path and (not exist_ok or not p.is_dir()):
                raise                            # as Path.mkdir: a non-folder leaf always clashes
            continue
        os.chmod(p, PRIVATE_DIR_MODE)


def new_run_dir(runs_dir: Path, now: datetime) -> Path:
    base = now.strftime("%Y%m%d_%H%M%S")
    candidate, n = base, 1
    while (runs_dir / candidate).exists():
        n += 1
        candidate = f"{base}-{n}"
    path = runs_dir / candidate
    private_mkdir(path)                          # and the site folder too, if this run makes it
    return path


def parse_route_src(text: str) -> str | None:
    """The source address `ip route get` names, read by position (parsers.parse_route_get, NEXT 433); an IPv4
    address or None."""
    route = parsers.parse_route_get(text)
    src = route.src if route else None
    return src if src is not None and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", src) else None


def parse_route_dev(text: str) -> str | None:
    route = parsers.parse_route_get(text)
    return route.dev if route else None


def scanner_route_for(target: str, run=hostnet.run) -> tuple[str | None, str | None]:
    """(source address, interface) the routing table picks for `target`, from ONE `ip route get`."""
    out = hostnet.host_text(run(["ip", "-4", "route", "get", target], capture_output=True).stdout)
    return parse_route_src(out), parse_route_dev(out)


def scanner_ip_for(target: str, run=hostnet.run) -> str | None:
    return scanner_route_for(target, run)[0]


class OwnAddressesUnread(ValueError):
    """This machine's own addresses could not be read: every caller refuses (an empty set would scan this machine)."""


def _attached(run) -> tuple[dict, str]:     # (address -> (interface, ipaddress.IPv4Network), the answer's text)
    """This machine's IPv4 addresses, each with its interface and subnet, and the text they were read from:
    OwnAddressesUnread when they cannot be read (NEXT 433 O3, OD-1), never an empty answer."""
    try:
        proc = run(["ip", "-4", "-o", "addr"], capture_output=True)
    except OSError as exc:      # no `ip` on this host (NEXT 433 O3): not read, never read as none
        raise OwnAddressesUnread(f"this machine's own addresses could not be read ({exc.strerror or exc}): "
                                 "nothing is scanned, so the scan cannot reach this machine itself") from exc
    text = hostnet.host_text(proc.stdout)
    attached = parsers.parse_ip_addr(text)
    # NEXT 433 safety r0 OD-1: `ip` that ran and failed, or an answer with no IPv4 address at all (every host has
    # loopback; macOS answers "" when ifconfig cannot be run) is not read either, never "this machine has none"
    if proc.returncode != 0 or not attached:
        raise OwnAddressesUnread(f"this machine's own addresses could not be read (ip exited {proc.returncode}, "
                                 f"{len(attached)} addresses): nothing is scanned, so the scan cannot reach this "
                                 "machine itself")
    return attached, text


def local_ips(run=hostnet.run) -> set[str]:
    # by field position, an address only (parse_ip_addr; NEXT 431: an interface named `inet` gave {'inet'}, so this
    # machine's own address was not excluded); own LAN addresses only, scope.allow decides loopback
    return {ip for ip in _attached(run)[0] if not ip.startswith("127.")}


def attached_links(run=hostnet.run) -> tuple:     # of ipaddress.IPv4Network
    """Every network this machine is on (NEXT 434): whose broadcast and network address `Scope.hosts` never targets."""
    return tuple(sorted(set(parsers.parse_ip_subnets(_attached(run)[1]))))      # every line, not one per address