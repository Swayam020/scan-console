"""The run-file loader: one read of a run folder, in one place.

Every M3 page shows a run that has already finished, and every number it shows is counted here,
from the files the engine left, at request time — nothing is remembered from the last request and
nothing is typed in. This is the only module in the app that opens a run's `inventory.json`,
`findings.json`, `diff.json` and `wazuh.json`; pages get plain dicts and lists and the KPIs, so two
pages cannot disagree about how many findings were high or how many devices were seen with an
agent.

What a run may be missing is most of the care taken here. An M1 run wrote no `diff.json` and no
`wazuh.json`, and an inventory written before agent coverage was checked says nothing about it, so
`load_run` hands back empty lists and `None` rather than raising, and `kpis` reports coverage as
not checked rather than claiming every device was looked at. Three answers are kept apart, because
they are three facts: no such file (`None`), a file this run wrote that this loader cannot parse
(`RunData.unreadable`, which a page prints as "unreadable: findings.json"), and a file that parses.
`run.json` is the one file we cannot do without: a folder whose run.json is missing or unreadable is
not a run this module can show, exactly as `app.console.load_run` already reads a run folder, so a
half-written folder never reaches a page as a run whose everything is empty — `app.manager.history`
is where such a folder is listed, as an unreadable run rather than as nothing.

Names are validated before the disk is touched — a site must be a site name and a run id must be an
id the engine could have written — so a URL can neither climb out of the runs tree nor ask for a
folder the engine never made.
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

from scanengine import run
from scanengine.inventory import agent_active
from scanengine.rules import SEVERITIES
from scanengine.diff import profiles_comparable
from scanengine.run import RUN_ID_RE
from scanengine.site import NAME_RE

INVENTORY_FILE, FINDINGS_FILE, DIFF_FILE, WAZUH_FILE = (
    "inventory.json", "findings.json", "diff.json", "wazuh.json")
# The run states whose artefacts are all there, so a page may show the run's numbers: `done`, and
# `partial`, which finished with a failed stage and says which (audit item 1 — every reader that
# treated `done` as "the scan happened" now treats `partial` as happened-but-flagged), and
# `imported`, a harness run `scan import-harness` recorded whole (audit item 9). The tuple is the
# engine's own, because a purge's keep rule reads it and cannot import this module (M7b).
COMPLETE = run.COMPLETE
ARTIFACTS = (INVENTORY_FILE, FINDINGS_FILE, DIFF_FILE, WAZUH_FILE)


class _Unreadable:
    """The third answer a run file can give, beside its JSON and beside `None`."""

    def __repr__(self) -> str:
        return "UNREADABLE"


UNREADABLE = _Unreadable()


@dataclass(frozen=True)
class RunData:
    """One run folder read once. `state` is run.json as it stands, keys and all; the rest are the
    artefacts, empty or None when this run did not write them. `unreadable` names the artefacts this
    run DID write that this loader could not parse, in the order above: a page says so rather than
    showing their counts as zeroes."""
    site: str
    run_id: str
    dir: Path
    state: dict
    devices: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    rule_errors: list[str] = field(default_factory=list)
    diff: dict | None = None
    wazuh: dict | None = None
    unreadable: list[str] = field(default_factory=list)


def unreadable_note(rd: RunData) -> str | None:
    """What a page says about artefacts that exist but cannot be read: "unreadable: findings.json",
    or None when every artefact this run wrote could be read."""
    return f"unreadable: {', '.join(rd.unreadable)}" if rd.unreadable else None


def run_dir_for(runs_root: Path, site: str, run_id: str) -> Path | None:
    """runs_root/<site>/<run id> for names that cannot climb or smuggle; None for anything else."""
    if not (NAME_RE.fullmatch(site) and RUN_ID_RE.fullmatch(run_id)):
        return None
    return runs_root / site / run_id


def _read_json(path: Path):
    """A run file as parsed JSON, `None` for one this run never wrote, or `UNREADABLE` for one it
    wrote and this loader cannot parse (audit item 6: a half-written `findings.json` is not the same
    fact as no `findings.json`, and a page has to be able to tell the reader which it is). The
    caller decides what shape it wanted; a file that is not the shape wanted reads as nothing."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):        # a folder, an unreadable file, bytes that are not UTF-8
        return UNREADABLE
    try:
        return json.loads(text)
    except ValueError:                   # a half-written, truncated or hand-edited file
        return UNREADABLE


def _read_state(run_dir: Path) -> dict | None:
    """A folder's run.json as a dict, or None if the folder is not a readable run."""
    state = _read_json(run_dir / "run.json")
    return state if isinstance(state, dict) else None


def load_run(runs_root: Path, site: str, run_id: str) -> RunData | None:
    """Everything an M3 page needs about one run, or None for a run there is nothing to show: a
    name that cannot be one, no folder, no readable run.json. Artefacts that are not there, or not
    readable, come back as nothing rather than as a guess."""
    run_dir = run_dir_for(runs_root, site, run_id)
    if run_dir is None or not run_dir.is_dir():
        return None
    state = _read_state(run_dir)
    if state is None:
        return None
    devices = _read_json(run_dir / INVENTORY_FILE)
    block = _read_json(run_dir / FINDINGS_FILE)
    found = block.get("findings") if isinstance(block, dict) else None
    errors = block.get("rule_errors") if isinstance(block, dict) else None
    diff = _read_json(run_dir / DIFF_FILE)
    wazuh = _read_json(run_dir / WAZUH_FILE)
    read = {INVENTORY_FILE: devices, FINDINGS_FILE: block, DIFF_FILE: diff, WAZUH_FILE: wazuh}
    return RunData(
        site=site, run_id=run_id, dir=run_dir, state=state,
        devices=devices if isinstance(devices, list) else [],
        findings=found if isinstance(found, list) else [],
        rule_errors=[e for e in errors if isinstance(e, str)] if isinstance(errors, list) else [],
        diff=diff if isinstance(diff, dict) else None,
        wazuh=wazuh if isinstance(wazuh, dict) else None,
        unreadable=[name for name in ARTIFACTS if read[name] is UNREADABLE])


AGENT_SCOPE = {"in": "in scope", "out": "outside scope"}


def _word(value) -> str:
    """A register field as the page prints it: a string or a number as written, else unknown."""
    if isinstance(value, str) and value:
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return "unknown"


def agent_rows(finding) -> list[dict]:
    """A device-less fleet finding's agents as the console shows them (name, last address,
    status, silent for, scope), the same evidence the report prints; [] for any other finding."""
    if not isinstance(finding, dict) or finding.get("devices"):
        return []
    agents = finding.get("agents")
    if not isinstance(agents, list):
        return []
    rows = []
    for a in agents:
        if not isinstance(a, dict):
            continue
        age = a.get("age_days")
        known = isinstance(age, int) and not isinstance(age, bool)
        rows.append({"name": _word(a.get("name")) if a.get("name") else _word(a.get("id")),
                     "ip": _word(a.get("ip")), "status": _word(a.get("status")),
                     "age": (f"{age} day{'' if age == 1 else 's'}" if known else "unknown"),
                     "scope": AGENT_SCOPE.get(a.get("scope"), "address unknown")})
    return rows


def device_findings(rd: RunData, device_id: str) -> list[dict]:
    """The findings that name this device, in the order findings.json holds them (worst first)."""
    named = []
    for finding in rd.findings:
        hits = finding.get("devices") if isinstance(finding, dict) else None
        if isinstance(hits, list) and any(isinstance(h, dict) and h.get("id") == device_id
                                          for h in hits):
            named.append(finding)
    return named


def kpis(rd: RunData) -> dict:
    """The counts a page puts in its KPI strip, recounted from this run's files on every request.

    `agents_checked` is what the run itself claims: every device must say its agent state was
    looked up, so a skipped or failed wazuh stage — and an inventory written before that key
    existed — reads as not checked. A run that found no devices proves nothing either, so it reads
    as not checked too, rather than as coverage of nothing. `alerts_from_scan` is wazuh.json's own
    total, and None when there is no wazuh.json to take it from: unknown, not zero.
    """
    devices = [d for d in rd.devices if isinstance(d, dict)]
    by_severity = dict.fromkeys(SEVERITIES, 0)      # all five, always, so a page can loop
    for finding in rd.findings:
        severity = finding.get("severity") if isinstance(finding, dict) else None
        if severity in by_severity:
            by_severity[severity] += 1
    alerts = rd.wazuh.get("alerts_from_scan") if rd.wazuh is not None else None
    counted = alerts if isinstance(alerts, int) and not isinstance(alerts, bool) else None
    return {
        "devices": len(devices),
        "addresses": sum(len(d["ips"]) for d in devices if isinstance(d.get("ips"), list)),
        "agents_checked": bool(devices) and all(d.get("wazuh_checked") for d in devices),
        # monitored = an active agent; one installed but silent is counted on its own
        "agented_devices": sum(1 for d in devices if agent_active(d)),
        "agent_not_reporting": sum(1 for d in devices
                                   if isinstance(d.get("wazuh"), dict) and not agent_active(d)),
        "findings_by_severity": by_severity,
        "alerts_from_scan": counted}


def comparable_runs(runs_root: Path, site: str, run_id: str) -> list[str]:
    """Run ids this run may be diffed against: other finished runs of the same site, on the same
    range, with the same profile — so a difference between two of them means a change on the
    network and not a different scan — newest first, the run itself left out. An imported harness
    run is also offered on the same range (the compare page warns). A folder that is not a run, or
    a run.json we cannot read, is not a candidate; a run that is not there has nothing to compare
    to, which is an empty list rather than an error."""
    run_dir = run_dir_for(runs_root, site, run_id)
    ours = _read_state(run_dir) if run_dir is not None else None
    if ours is None:
        return []
    site_dir = run_dir.parent                       # runs_root/<site>
    try:
        folders = sorted(site_dir.iterdir(), reverse=True)   # a run id starts with its date
    except OSError:                                 # the site folder went away under us
        return []
    ids = []
    for folder in folders:
        if folder.name == run_id or not RUN_ID_RE.fullmatch(folder.name):
            continue                                # audit.jsonl, a notes folder, junk
        state = _read_state(folder)
        if state is None or state.get("state") not in COMPLETE:   # running or stopped: no inventory
            continue
        if (state.get("range") == ours.get("range")
                and profiles_comparable(str(state.get("profile") or ""),
                                       str(ours.get("profile") or ""))):
            ids.append(folder.name)
    return ids
