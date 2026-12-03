"""The run-file loader: one read of a run folder, in one place.

The unknowns page (app/web_unclassified.py, until 458b) reads a finished run through `load_run`: the files the engine left,
at request time, nothing remembered and nothing typed in; pages get plain dicts and lists. The KPI, compare and
device-finding helpers the old M3 pages read went with those pages (NEXT 458a). The new console (/ui) reads a run
through app/feedview.py.

What a run may be missing is most of the care taken here. An M1 run wrote no `diff.json` and no
`wazuh.json`, and an inventory written before agent coverage was checked says nothing about it, so
`load_run` hands back empty lists and `None` rather than raising. Three answers are kept apart, because
they are three facts: no such file (`None`), a file this run wrote that this loader cannot parse
(`RunData.unreadable`, which a page prints as "unreadable: findings.json"), and a file that parses.
`run.json` is the one file we cannot do without: a folder whose run.json is missing or unreadable is
not a run this module can show, exactly as the manager reads a run folder, so a
half-written folder never reaches a page as a run whose everything is empty (/api/sites lists such a
folder as an unreadable run rather than as nothing).

Names are validated before the disk is touched — a site must be a site name and a run id must be an
id the engine could have written — so a URL can neither climb out of the runs tree nor ask for a
folder the engine never made.

A run is not the only place a fact about it can come from: the SITE may have accepted some of what
the run found, in `sites/NAME/exceptions.yml` (`scanengine/exceptions.py`), and `load_run` reads
that too when the caller names the sites tree (the report applies them with the engine's own rule). A site file's problems go to `exception_problems` and
never to `unreadable`, which names this run's own artefacts, and an exception only annotates: a run
folder is read here and never written.
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

from scanengine import exceptions as site_exceptions, run
from scanengine.run import run_id_ok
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
# (`scanengine/exceptions.py`: `known_rule_ids`, which the report and the doctor both
# call, names the same file). Re-exported under this name for `app/web_unclassified.py` and app/feedview.py, which layers a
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
    # NEXT 270 round 6d0ce384 item 3: config/likely-roles.yml entries analyse refused (the report's main pages say how many, its Annex A lists them)
    likely_role_errors: list[str] = field(default_factory=list)
    diff: dict | None = None
    wazuh: dict | None = None
    unreadable: list[str] = field(default_factory=list)
    exceptions: list = field(default_factory=list)
    exception_problems: list = field(default_factory=list)
    # kept for NEXT 467 (the refused-name panel moves to /ui)
    # A name run's two run.json keys, as run.json holds them (scanengine.resolve writes them): one
    # record per target name — the name, the addresses it resolved to, when, the `scope.hosts` entry
    # that admitted it, and the addresses this run refused, each with a reason — and one per name
    # that got no scan at all. `None` is nothing to show: a range-only run, and every run written
    # before name targets existed, holds neither key.
    targets: list | None = None
    targets_refused: list | None = None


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
    """Everything the console's run reader needs about one run, or None for a run there is nothing to show: a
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
