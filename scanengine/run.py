"""run.json: what a run is and how far each stage has got. Written atomically on every change,
so the console (M2) can poll it while the pipeline runs."""
import errno
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from dataclasses import fields as dataclass_fields
from datetime import datetime
from pathlib import Path

STAGE_STATES = ("queued", "running", "done", "skipped", "failed", "stopped")
RUN_ID_RE = re.compile(r"^\d{8}_\d{6}(-\d+)?$")
# The run states whose artefacts are all there, so a reader may treat the run as finished: `done`,
# `partial` (it finished, naming the scan stage that failed) and `imported` (a harness run
# `scan import-harness` recorded whole). The engine owns the tuple because a keep rule inside it
# cannot import the app; app.rundata aliases it, so every page's import still resolves (M7b).
COMPLETE = ("done", "partial", "imported")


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
    # the site's `ports: extra:` as the run started, a preset name already looked up: the run page
    # can show the final list even when the ports stage never ran. None for a site with no block.
    ports_extra: list[int] | None = None
    # the git commit of the engine that wrote this run (scanengine.engineversion): None outside a git checkout and for
    # a run.json written before this key existed. ACC1's index (`scan validate --all`) compares runs by it.
    engine_commit: str | None = None
    # D-23: the profile entry from config/profiles.yml exactly as this run loaded it, and its digest
    # (scanengine.engagement.profile_digest), which also goes on every audit line. The approval names
    # only the profile, so this is how a later edit to the profile shows up. None in older run.json files.
    profile_definition: dict | None = None
    profile_sha256: str | None = None

    def save(self, run_dir: Path) -> None:
        tmp = run_dir / "run.json.tmp"
        tmp.write_text(json.dumps(asdict(self), indent=1))
        os.replace(tmp, run_dir / "run.json")

    @classmethod
    def load(cls, run_dir: Path) -> "RunState":
        raw = json.loads((run_dir / "run.json").read_text())
        raw["stages"] = {name: StageState(**s) for name, s in raw["stages"].items()}
        known = {f.name for f in dataclass_fields(cls)}   # a key from a newer version is ignored
        return cls(**{k: v for k, v in raw.items() if k in known})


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
    match = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", text)
    return match.group(1) if match else None


def scanner_ip_for(target: str, run=subprocess.run) -> str | None:
    out = run(["ip", "-4", "route", "get", target], capture_output=True, text=True).stdout
    return parse_route_src(out)


def local_ips(run=subprocess.run) -> set[str]:
    out = run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
    ips = set()
    for line in out.splitlines():
        fields = line.split()
        if "inet" in fields:
            ip = fields[fields.index("inet") + 1].split("/")[0]
            if not ip.startswith("127."):     # own LAN addresses only; scope.allow decides loopback
                ips.add(ip)
    return ips