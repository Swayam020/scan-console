"""rule-stats.json: what each rule did in this run, as counts and nothing else.

Rows come from the findings and the inventory this run wrote: nothing is typed in, and nothing here
names a device, an address or an agent. This is the one run artefact meant to leave the run folder and
be summed across runs (spec §8d product loop `:483-485`: "exported as counts only, never hostnames"),
so the test writes a corpus in which every device, name and agent carries an RFC 5737 address.

Three columns record the site's exceptions (`scanengine/exceptions.py`) against the devices a rule
named: a hit the site accepted counts in `accepted`, one it called a false positive in
`false_positive`, and one whose expiry has lapsed in `expired` and in no other column — that row reads
"was accepted, came back", which is the drift a site is shown rather than a finding that silently
changed shape. The device is still named and the rule still fired, so `fired` and `devices` do not
move with the exceptions.

A `fleet-agent-dark-*` finding names agents, not devices (scanengine/coverage.py:137-148), so its
per-device columns are 0 by construction and its size goes in `agents`, read from the finding's own
`count`; the loader already refuses an item naming one of those ids and this module never asks about
one (E4), so no accepted column of such a row can ever be non-zero.

`analyse` is the only writer, so a live run and `scan rebuild` count the same figures from the same
inputs: the file is a derived artefact, and a rebuild rewrites it.

The other half of this module reads those files back over a site's runs: `aggregate` sums one site
into one row per rule and `export_rows` the same over several sites, one row per rule per site. Both
keep the three answers `read` gives apart: the runs whose file counted, the runs that wrote no file
at all (`no_stats`, an old run — an absence, not a failure) and the runs whose file this reader
cannot parse (`unreadable`), neither of the two ever summed as zeroes. `fp_rate` is the column an
operator sorts by, and `assert_no_hostnames` is the guard on the way out: the rows are the export,
so the spec's promise is checked against them and not against the run folder they came from.
"""
import json
import os
import re
from datetime import date
from pathlib import Path

from scanengine.exceptions import named_devices, status
# the role rule the console's hosts table uses too, reached through the engine rather than through a
# page (`scanengine/roles.py`): a row of run statistics has no business importing a web framework
from scanengine.roles import UNKNOWN as UNKNOWN_ROLE, role as device_role
from scanengine.run import RUN_ID_RE, now_iso

STATS_FILE = "rule-stats.json"
VERSION = 1
# an exception's decision, as the column of a row it counts in
COLUMNS = {"accepted-risk": "accepted", "false-positive": "false_positive"}
EXPIRED = "expired"


class _Unreadable:
    """The third answer a rule-stats.json can give, beside its counts and beside `None` — the same
    shape `scanengine/vulns.py:41-52` and app/rundata.py keep apart for a run's other artefacts."""

    def __repr__(self) -> str:
        return "UNREADABLE"


UNREADABLE = _Unreadable()


def _row(finding: dict) -> dict:
    """One rule's row before this finding is counted into it: the columns every row has, whatever the
    finding named. A rule's severity is the severity of the first of its findings."""
    return {"rule": str(finding.get("rule") or ""), "severity": finding.get("severity"),
            "fired": 0, "devices": 0, "accepted": 0, "false_positive": 0, "expired": 0}


def _agents(finding: dict) -> int:
    """A device-less finding's size, read off its own `count` (`scanengine/coverage.py:144-146`); the
    evidence list answers for a finding written without one."""
    n = finding.get("count")
    if isinstance(n, int) and not isinstance(n, bool):
        return n
    agents = finding.get("agents")
    return len(agents) if isinstance(agents, list) else 0


def _lapsed(items, rule: str, device: str) -> bool:
    """Whether these exceptions hold an item for this rule and device whose expiry has passed:
    `status` said nothing of the pair, so anything naming it is one that ran out (`status` keeps an
    item only while `expires >= today`)."""
    return any(getattr(i, "rule", None) == rule and getattr(i, "device", None) == device
               for i in items)


def count(findings, devices, exceptions, today: date, site: str, run_id: str) -> dict:
    """This run's per-rule statistics: one row per rule that produced a finding, the devices it
    named, and what the site's exceptions (`items`) say about those devices as of `today`. A rule that
    fired nowhere gets no row, and a run that found nothing has no rows at all. `devices` and
    `unknown_roles` describe the inventory rather than the findings: how many devices a run left
    unclassified is what reads a thin run as a thin run. `unknown_roles` asks the same rule the hosts
    table asks (`scanengine/roles.py`: `role`), imported at module level: this is engine code, and the
    export leaves the building on a host that may never have seen the console."""
    items = list(exceptions or [])
    records = [d for d in devices if isinstance(d, dict)]
    rows: dict[str, dict] = {}
    named: dict[str, set] = {}            # rule id -> the devices already counted in its row
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        row = rows.setdefault(str(finding.get("rule") or ""), _row(finding))
        row["fired"] += 1
        ids = named_devices(finding)
        if ids is None:                   # names no device: the fleet finding, size in `agents` (E4)
            row["agents"] = row.get("agents", 0) + _agents(finding)
            continue
        seen = named.setdefault(row["rule"], set())
        for device in ids:
            if device in seen:            # one device is one device, whatever found it twice
                continue
            seen.add(device)
            row["devices"] += 1
            held = status(items, row["rule"], device, today)
            column = COLUMNS.get(held["decision"]) if held else (
                EXPIRED if _lapsed(items, row["rule"], device) else None)
            if column:
                row[column] += 1
    return {"version": VERSION, "site": site, "run": run_id, "generated": now_iso(),
            "unknown_roles": sum(1 for d in records if device_role(d) == UNKNOWN_ROLE),
            "devices": len(records), "rules": list(rows.values())}


def write(run_dir: Path, stats: dict) -> Path:
    """The file, written the way run.json is (`scanengine/run.py:65-68`): a temp in the same folder
    renamed over any earlier one, so a reader never sees half a file and a rebuild simply replaces the
    figures the last one wrote. Returns the path it wrote."""
    tmp = Path(run_dir) / (STATS_FILE + ".tmp")
    tmp.write_text(json.dumps(stats, indent=1))
    final = Path(run_dir) / STATS_FILE
    os.replace(tmp, final)
    return final


def read(run_dir: Path) -> dict | None:
    """A run folder's statistics: its parsed counts, `None` for a run that never reached the analysis
    that writes this file, or `UNREADABLE` for one the run wrote that this reader cannot parse — three
    facts, three answers, and this module's own read rather than a ride into
    `app/rundata.py:107-121`'s. An unreadable file is never counted as a run of zero statistics."""
    try:
        raw = json.loads((Path(run_dir) / STATS_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):         # a folder, bytes that are not UTF-8, a truncated document
        return UNREADABLE
    return raw if isinstance(raw, dict) else UNREADABLE


# The columns that add up across a site's runs, and the two an aggregated row has and a run's own row
# has not. `agents` is a fleet rule's device-less size (`count`'s own column), summed the same way: a
# device rule writes no such key and its site row reads 0, which is the truth about it.
SUMMED = ("fired", "devices", "accepted", "false_positive", "expired", "agents")
# A dotted quad anywhere in a row is an address that came along for the ride. Hyphenated digits —
# `192-0-2-50` inside a rule id — are a name, not an address, and are no refusal.
ADDRESS = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


def _run_day(run_id: str) -> date | None:
    """The day a run folder names itself after (`scanengine/run.py:13`: `YYYYMMDD_HHMMSS`), which is
    the run's date for a `--since` cut — never the mtime, which a restore, a copy or a purge to the
    trash and back resets. None for a folder whose digits are no calendar day."""
    try:
        return date(int(run_id[:4]), int(run_id[4:6]), int(run_id[6:8]))
    except ValueError:
        return None


def _run_folders(site_runs: Path) -> list[Path]:
    """One site's run folders, newest name first: the order `app/console.py:57-63` lists a site's runs
    in, reached the same way — a run id starts with its start time, so the names sort. Only run-id
    folders are asked, because a site's folder also holds `audit.jsonl`, a lock and a trash."""
    base = Path(site_runs)
    if not base.is_dir():
        return []
    return sorted((folder for folder in base.iterdir()
                   if folder.is_dir() and RUN_ID_RE.fullmatch(folder.name)), reverse=True)


def _sum_into(rows: dict[str, dict], rule: dict) -> None:
    """One run's row added into the site's row for that rule: the counts add, `runs` counts the files
    this rule appeared in, and the severity is the first this rule's rows carried — a rule is one
    severity whatever the runs that wrote it thought."""
    rule_id = str(rule.get("rule") or "")
    row = rows.get(rule_id)
    if row is None:
        row = rows[rule_id] = {"rule": rule_id, "severity": rule.get("severity"),
                               **{column: 0 for column in SUMMED}, "runs": 0}
    row["runs"] += 1
    for column in SUMMED:
        value = rule.get(column)
        if isinstance(value, int) and not isinstance(value, bool):
            row[column] += value
    if not row["severity"]:
        row["severity"] = rule.get("severity")


def aggregate(site_runs: Path, today: date,
              since: date | None = None) -> tuple[list[dict], dict]:
    """One site's runs summed into one row per rule, and what the sum could not say: `runs` counts the
    runs whose file counted, `no_stats` names the run folders that hold no `rule-stats.json` (a run
    scanned before this artefact existed) and `unreadable` the ones whose file this reader cannot
    parse. Neither silence is a run of zero statistics, so neither adds anything to a row;
    `unknown_trend` is one figure per run that answered, oldest run first — how many devices a run
    left unclassified is what reads a thin run as a thin run rather than as a quiet network.

    `since` drops the runs whose own id predates it, and `today` is the day the figures were struck:
    this module reads no clock, so the same tree gives the same table until the tree changes."""
    rows: dict[str, dict] = {}
    meta = {"runs": 0, "as_of": today.isoformat(), "no_stats": [], "unreadable": [],
            "unknown_trend": []}
    for folder in _run_folders(site_runs):
        day = _run_day(folder.name)
        if since is not None and day is not None and day < since:
            continue
        stats = read(folder)
        if stats is None:
            meta["no_stats"].append(folder.name)
            continue
        if stats is UNREADABLE:
            meta["unreadable"].append(folder.name)
            continue
        meta["runs"] += 1
        unknown = stats.get("unknown_roles")
        meta["unknown_trend"].append(unknown if isinstance(unknown, int)
                                     and not isinstance(unknown, bool) else 0)
        for rule in stats.get("rules") or []:
            if isinstance(rule, dict):
                _sum_into(rows, rule)
    meta["unknown_trend"].reverse()          # a trend reads oldest first; the walk is newest first
    return list(rows.values()), meta


def fp_rate(row) -> float | None:
    """How often a rule's firings were called wrong — the column a reader sorts by, and the one row
    it must not answer: a rule that never fired has no rate, which is not the same claim as a rule
    that fired and was never argued about."""
    fired = row.get("fired") or 0
    return (row.get("false_positive") or 0) / fired if fired else None


def assert_no_hostnames(rows) -> None:
    """The product loop's own guard (spec §8d `:483-485`: exported as counts only, never hostnames):
    a row carrying a dotted quad anywhere — in its rule id, its severity, its site — is refused, so an
    address picked up on the way through a run folder cannot leave in the one artefact meant to
    leave. The refusal names the row and the column, and not the value: repeating it would say the
    thing the guard exists to stop."""
    for row in rows or ():
        for key, value in row.items():
            for text in (value if isinstance(value, (list, tuple)) else [value]):
                if isinstance(text, str) and ADDRESS.search(text):
                    raise ValueError(f"rule {row.get('rule')!r}: a count-only export carries an "
                                     f"address in its {key}")


def export_rows(sites: list[Path], today: date, since: date | None = None,
                per_site: dict | None = None) -> list[dict]:
    """Every site's rows in one list, each tagged with the site it came from: a rule two sites ran
    appears twice, each with its own site's counts and neither borrowing the other's. The guard runs
    here, on the way out, because this list is the export — the one place it is applied, so a caller
    that prints these rows per site (`scanengine/cli.py`: `cmd_stats`) cannot print an unchecked row.

    `per_site`, when a dict is handed in, is filled as it goes: one entry per site folder, the site's
    untagged rows under `rules` and `aggregate`'s silences and trend beside them. A table printed site
    by site needs those two answers and the flat list has nowhere to carry them; summing an absent run
    as a zero is the mistake this whole module is built to avoid, so it travels with the rows."""
    rows = []
    for site_runs in sites:
        found, meta = aggregate(site_runs, today, since)
        if per_site is not None:
            per_site[Path(site_runs).name] = dict(meta, rules=found)
        for row in found:
            rows.append({"site": Path(site_runs).name, **row})
    assert_no_hostnames(rows)
    return rows
