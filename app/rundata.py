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

A run is not the only place a fact about it can come from: the SITE may have accepted some of what
the run found, in `sites/NAME/exceptions.yml` (`scanengine/exceptions.py`), and `load_run` reads
that too when the caller names the sites tree. A site file's problems go to `exception_problems` and
never to `unreadable`, which names this run's own artefacts, and an exception only annotates: a run
folder is read here and never written.
"""
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from scanengine import exceptions as site_exceptions, roles, run, unclassified
from scanengine.inventory import agent_active, agent_not_reporting, agent_status_unknown
from scanengine.rules import SEVERITIES
from scanengine.diff import profiles_comparable
from scanengine.run import RUN_ID_RE, run_id_ok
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
# The product's rules, the first layer of every site's: read to make the rule ids a site's
# `exceptions.yml` is checked against, beside the site's own rules and the built-in fleet ones
# (`scanengine/exceptions.py`: `known_rule_ids`, which the findings page, the report and the doctor all
# call, names the same file). Re-exported under this name for `app/web_unclassified.py`, which layers a
# site's own rules over it to show what a suggestion would add.
PRODUCT_RULES = site_exceptions.PRODUCT_RULES


class _Unreadable:
    """The third answer a run file can give, beside its JSON and beside `None`."""

    def __repr__(self) -> str:
        return "UNREADABLE"


UNREADABLE = _Unreadable()


@dataclass(frozen=True)
class RunData:
    """One run folder read once. `state` is run.json as it stands, keys and all; the rest are the
    artefacts, empty or None when this run did not write them — the two name-target lists included,
    read out of run.json and handed over as it holds them. `unreadable` names the artefacts this run
    DID write that this loader could not parse, in the order above: a page says so rather than
    showing their counts as zeroes. `exceptions` is what the SITE has accepted beside this run
    (`scanengine/exceptions.py:39-46`), read from its own folder, and `exception_problems` what
    that file complained about — a site file is a different fact from a missing artefact of this
    run, so it gets its own list and never lands in `unreadable`."""
    site: str
    run_id: str
    dir: Path
    state: dict
    devices: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    rule_errors: list[str] = field(default_factory=list)
    # NEXT 270 round 6d0ce384 item 3: config/likely-roles.yml entries analyse refused (the console lists them; the report's main pages say how many, its Annex A lists them)
    likely_role_errors: list[str] = field(default_factory=list)
    diff: dict | None = None
    wazuh: dict | None = None
    unreadable: list[str] = field(default_factory=list)
    exceptions: list = field(default_factory=list)
    exception_problems: list = field(default_factory=list)
    # A name run's two run.json keys, as run.json holds them (scanengine.resolve writes them): one
    # record per target name — the name, the addresses it resolved to, when, the `scope.hosts` entry
    # that admitted it, and the addresses this run refused, each with a reason — and one per name
    # that got no scan at all. `None` is nothing to show: a range-only run, and every run written
    # before name targets existed, holds neither key.
    targets: list | None = None
    targets_refused: list | None = None


def unreadable_note(rd: RunData) -> str | None:
    """What a page says about artefacts that exist but cannot be read: "unreadable: findings.json",
    or None when every artefact this run wrote could be read."""
    return f"unreadable: {', '.join(rd.unreadable)}" if rd.unreadable else None


def run_name_ok(site: str, run_id: str) -> bool:
    """A site and run id that cannot climb, smuggle or overflow a file name."""
    return bool(NAME_RE.fullmatch(site) and run_id_ok(run_id))     # NEXT 73: no ENAMETOOLONG 500


def run_dir_for(runs_root: Path, site: str, run_id: str) -> Path | None:
    """runs_root/<site>/<run id> for names that cannot climb, smuggle or overflow; None for anything
    else."""
    if not run_name_ok(site, run_id):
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
    """A folder's run.json as a dict, or None if the folder is not a readable run. A run.json of
    a newer schema major, or with a malformed schema_version, is not readable either (SCH1): its
    keys may not mean what this console takes them to, so it is no run, the same as a corrupt one."""
    state = _read_json(run_dir / "run.json")
    if not isinstance(state, dict):
        return None
    try:
        run.check_schema(state, run_dir / "run.json")
    except run.SchemaError:
        return None
    return state


def _site_exceptions(sites_root: Path, site: str) -> tuple[list, list[str]]:
    """This site's accepted risks and what its file complained about. No sites tree, no site folder,
    no `exceptions.yml` is no items and no problems — every site starts without one, and a run of a
    site someone deleted still renders — so the site's rules are only read once a file asks. The rule
    ids are the engine's own union, the one the report and the doctor check the same file against
    (`scanengine/exceptions.py`: `known_rule_ids`), so three readers cannot disagree about one site."""
    site_dir = Path(sites_root) / site
    if not (site_dir / site_exceptions.EXCEPTIONS_FILE).is_file():
        return [], []
    return site_exceptions.for_site(site_dir, site_exceptions.known_rule_ids(site_dir))


def load_run(runs_root: Path, site: str, run_id: str,
             sites_root: Path | None = None) -> RunData | None:
    """Everything an M3 page needs about one run, or None for a run there is nothing to show: a
    name that cannot be one, no folder, no readable run.json. Artefacts that are not there, or not
    readable, come back as nothing rather than as a guess, and a run's two name-target keys come
    straight out of run.json as it holds them — a run that named no name target has neither.
    `sites_root` is where the SITE's own `exceptions.yml` lives (M7); left out, there is no site to
    ask and the run loads as itself."""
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
    likely_errors = block.get("likely_role_errors") if isinstance(block, dict) else None
    diff = _read_json(run_dir / DIFF_FILE)
    wazuh = _read_json(run_dir / WAZUH_FILE)
    read = {INVENTORY_FILE: devices, FINDINGS_FILE: block, DIFF_FILE: diff, WAZUH_FILE: wazuh}
    items, problems = _site_exceptions(sites_root, site) if sites_root is not None else ([], [])
    targets, targets_refused = state.get("targets"), state.get("targets_refused")
    return RunData(
        site=site, run_id=run_id, dir=run_dir, state=state,
        devices=devices if isinstance(devices, list) else [],
        findings=found if isinstance(found, list) else [],
        rule_errors=[e for e in errors if isinstance(e, str)] if isinstance(errors, list) else [],
        likely_role_errors=[e for e in likely_errors if isinstance(e, str)] if isinstance(likely_errors, list) else [],
        diff=diff if isinstance(diff, dict) else None,
        wazuh=wazuh if isinstance(wazuh, dict) else None,
        # a run that named no name target wrote neither key, which is nothing to show, not a run
        # whose every name was refused: a list is the only thing that reads as a list here
        targets=targets if isinstance(targets, list) else None,
        targets_refused=targets_refused if isinstance(targets_refused, list) else None,
        unreadable=[name for name in ARTIFACTS if read[name] is UNREADABLE],
        exceptions=items, exception_problems=problems)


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


def accepted(rd: RunData, finding, today: date) -> dict | None:
    """What the site's exceptions say about this finding as of `today`, or None: the annotation a
    page puts beside a row the site has signed off, and nothing else — the finding keeps its place
    in the list, because an exception annotates and never rewrites.

    The rule is the engine's own (`scanengine/exceptions.py:accepted`), because the report's section
    2 answers the same question and the two must not disagree: a finding is accepted only when EVERY
    device it names is excepted for its rule and still in date, the acceptance that lapses first is
    the one shown, and some but not all gives the answer with `partial` true, which counts as none.
    Expired items hold nothing down."""
    return site_exceptions.accepted(rd.exceptions, finding, today)


def kpis(rd: RunData) -> dict:
    """The counts a page puts in its KPI strip, recounted from this run's files on every request.

    `agents_checked` is what the run itself claims: every device must say its agent state was
    looked up, so a skipped or failed wazuh stage — and an inventory written before that key
    existed — reads as not checked. A run that found no devices proves nothing either, so it reads
    as not checked too, rather than as coverage of nothing. `alerts_from_scan` is wazuh.json's own
    total, and None when there is no wazuh.json to take it from: unknown, not zero. `accepted`
    counts the findings every device of which the SITE has excepted, as of today — annotated, not
    removed, so the same finding still counts under its own severity too. `unknown_role` is how
    many devices this run gave no role to, however the inventory words that: the hosts table's own
    rule (`scanengine/unclassified.py`), so this count and that page's `role=unknown` filter can
    never be counting different devices.
    """
    devices = [d for d in rd.devices if isinstance(d, dict)]
    by_severity = dict.fromkeys(SEVERITIES, 0)      # all five, always, so a page can loop
    for finding in rd.findings:
        severity = finding.get("severity") if isinstance(finding, dict) else None
        if severity in by_severity:
            by_severity[severity] += 1
    alerts = rd.wazuh.get("alerts_from_scan") if rd.wazuh is not None else None
    counted = alerts if isinstance(alerts, int) and not isinstance(alerts, bool) else None
    today = date.today()                            # an exception lapses on a date, not on a count
    accepts = [accepted(rd, f, today) for f in rd.findings]
    return {
        "devices": len(devices),
        "addresses": sum(len(d["ips"]) for d in devices if isinstance(d.get("ips"), list)),
        # the devices no rule recognised, whichever way the record says it (`unknown`, a null, an
        # empty string, no key): the number the report's caption and the dashboard's line print
        "unknown_role": len(unclassified.unknown(devices)),
        # NEXT 496: the fixed reason per unknown device, and the per-reason counts, in the one order
        "unknown_reasons": {d["id"]: why for d in devices if isinstance(d, dict)
                            if (why := roles.unknown_reason(d))},
        "unknown_reason_counts": roles.unknown_reason_counts(devices),
        "agents_checked": bool(devices) and all(d.get("wazuh_checked") for d in devices),
        # monitored = an active agent; one installed but silent is counted on its own
        "agented_devices": sum(1 for d in devices if agent_active(d)),
        "agent_not_reporting": sum(1 for d in devices if agent_not_reporting(d)),
        # NEXT 432 N6: a status the scanner does not know is its own count, never "not reporting"
        "agent_status_unknown": sum(1 for d in devices if agent_status_unknown(d)),
        "findings_by_severity": by_severity,
        "alerts_from_scan": counted,
        "accepted": sum(1 for a in accepts if a is not None and not a["partial"])}


def comparable_runs(runs_root: Path, site: str, run_id: str) -> list[str]:
    """Run ids this run may be diffed against: other finished runs of the same site, on the same
    range, with the same profile — so a difference between two of them means a change on the
    network and not a different scan — newest first, the run itself left out. An imported harness
    run is also offered on the same range (the compare page warns). A folder that is not a run, or
    a run.json we cannot read, is not a candidate; a run that is not there has nothing to compare
    to, which is an empty list rather than an error.

    The range is compared as the LABEL run.json holds it, never parsed as a network, so a run aimed
    at a name offers only runs pointed at the same labels — an address a name resolved to is that
    run's own, and a run of the range it happens to sit in is a different target."""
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
