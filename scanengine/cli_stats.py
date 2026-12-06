"""`scan stats`: per-rule counts across a site's runs (spec §8d product loop).

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


import json
from datetime import date

from scanengine import rulestats
from scanengine.site import sites_dir


STATS_COLUMNS = ("rule", "severity", "fired", "accepted", "false_positive", "expired",
                 "fp_rate", "runs")


STATS_LEFT = ("rule", "severity")


def _stats_since(value: str | None):
    """`--since` as a date, or an error line for `_refused`: the cut is one calendar day, and a
    half-read filter would print a table of runs the operator never asked for rather than say it
    could not cut."""
    if value is None:
        return None, None
    try:
        return date.fromisoformat(value), None
    except ValueError:
        return None, f"--since {value!r} is not a date: YYYY-MM-DD"


def _stats_sites(args):
    """The sites to read: the ones named, or every site folder under the runs root when none was. A
    name is `NAME_RE` (`scanengine/site.py:23`) or the call is refused, because a typo is no table of
    zeroes, and a well-formed name is refused too when it is no site and never ran: neither
    `sites_dir()/<name>` (the site a `site.yml` describes) nor `runs_dir()/<name>` (the runs a deleted
    site left behind) exists, so the two places this command could read counts from both answer nothing
    and the name is what the operator typed wrong.

    No site folder is loaded, and neither folder has to be the *site*: these are a run's own artefacts,
    so a site whose folder is gone still gets its counts printed from the runs it left, and a site that
    exists and has never run gets the absence, not a refusal."""
    if not args.site:
        base = runs_dir()
        if not base.is_dir():
            return [], None
        return sorted(d.name for d in base.iterdir()
                      if d.is_dir() and NAME_RE.fullmatch(d.name)), None
    for name in args.site:
        if not NAME_RE.fullmatch(name):
            return None, (f"unknown site {name!r}: a site name is lower-case letters, digits "
                          f"and -, and it is a folder under {runs_dir()}")
        if not (sites_dir() / name).is_dir() and not (runs_dir() / name).is_dir():
            return None, (f"unknown site {name!r}: no folder under {sites_dir()} or {runs_dir()}")
    return list(dict.fromkeys(args.site)), None


def _stats_sort_key(row: dict):
    """The row a site argued with most first (`fp_rate` descending, then the rule id): a rule that
    never fired has no rate, and that row is last, not first by an accident of arithmetic."""
    rate = rulestats.fp_rate(row)
    return (-(rate if rate is not None else -1.0), str(row.get("rule") or ""))


def _stats_cells(row: dict) -> list[str]:
    """One aggregated row as the table's cells, in `STATS_COLUMNS`' order. A rule that never fired
    shows a dash where its rate would be, which is not the claim a printed 0.00 makes."""
    rate = rulestats.fp_rate(row)
    cells = {"rule": str(row.get("rule") or "-"), "severity": str(row.get("severity") or "-"),
             "fp_rate": "-" if rate is None else f"{rate:.2f}"}
    for column in ("fired", "accepted", "false_positive", "expired", "runs"):
        cells[column] = str(row.get(column, 0))
    return [cells[column] for column in STATS_COLUMNS]


def _stats_table(rows: list[dict]) -> list[str]:
    """The table: the header, then one row per rule, every column padded to the widest cell in it."""
    grid = [list(STATS_COLUMNS)] + [_stats_cells(row) for row in sorted(rows, key=_stats_sort_key)]
    widths = [max(len(cells[i]) for cells in grid) for i in range(len(STATS_COLUMNS))]
    return ["  ".join((cell.ljust if STATS_COLUMNS[i] in STATS_LEFT else cell.rjust)(widths[i])
                      for i, cell in enumerate(cells)).rstrip() for cells in grid]


def _stats_silences(meta: dict) -> list[str]:
    """The two silences, one line each, by run folder: an old run that wrote no `rule-stats.json` and
    a file nobody can parse are named, never added to a row as a zero (`rulestats.aggregate` keeps
    the three answers apart, and so does this table)."""
    lines = []
    if meta["no_stats"]:
        lines.append("runs with no rule-stats.json: " + " ".join(meta["no_stats"]))
    if meta["unreadable"]:
        lines.append("rule-stats.json this reader cannot parse: " + " ".join(meta["unreadable"]))
    return lines


def cmd_stats(args) -> int:
    """`scan stats` (spec §8d product loop `:483-485`): what each rule did across a site's runs, as
    counts and nothing else. It reads `runs/<site>/*/rule-stats.json` and writes nothing, so it takes
    no site lock — a purge that moves a run folder mid-read costs that run a line in the silence
    lists, which is the same answer the console would give for it, and never a wrong sum.

    A site with no statistics at all is an absence and says so, still exiting 0: a site whose runs all
    predate the artefact, or that has never run, is one `scan rebuild` away from the table, not a
    failure. A refusal is a cut that cannot be made (`--since`), a name that is not a site name, or a
    name that is no site and no run folder anywhere (`_stats_sites`): a table with one empty section
    reads as a site that scanned nothing, which is a claim about a site the operator may never have
    had."""
    since, error = _stats_since(args.since)
    if error:
        return _refused(error)
    names, error = _stats_sites(args)
    if error:
        return _refused(error)
    today = date.today()
    # one call for every site, because that is where the guard on the way out lives: `export_rows`
    # checks each row before it returns it, so a row this command prints has been checked, and the
    # check is not something a second reader of the same artefacts could forget
    # (`scanengine/rulestats.py`: `assert_no_hostnames`, spec §8d: counts only, never hostnames).
    per_site: dict[str, dict] = {}
    rulestats.export_rows([runs_dir() / name for name in names], today, since, per_site=per_site)
    sites, blocks = [], []
    for name in names:                              # one entry per site, in the order it was named
        got = per_site[name]
        sites.append({"site": name, "rules": got["rules"],
                      "unknown_trend": got["unknown_trend"], "no_stats": got["no_stats"],
                      "unreadable": got["unreadable"]})
        blocks.append((name, got["rules"], got))
    if args.json:
        print(json.dumps({"sites": sites}, indent=1))     # one object, so it parses whole
        return 0
    print(f"scan stats: counts as of {today}")
    for name, rows, meta in blocks:
        print(f"\nsite {name}")
        if rows:
            for line in _stats_table(rows):
                print(line)
            if meta["unknown_trend"]:
                print("unknown-role devices, oldest→newest: "
                      + " ".join(str(n) for n in meta["unknown_trend"]))
        else:
            print(f"no rule statistics yet for {name}; run scan rebuild on its runs")
        for note in _stats_silences(meta):
            print(note)
    return 0


# NEXT 520: bound after the definitions above (not at the top) so this module can be imported
# directly; scanengine.cli imports it at the end of its own load (circular-import safe).
from scanengine.cli import NAME_RE, _refused, runs_dir
