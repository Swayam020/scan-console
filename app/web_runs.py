"""The run page: one run as it stands, its log tail, and Stop while it is going.

Everything here is read from the run folder through the manager (`status`, `log_tail`,
`history`), so a run another console started reads the same, and a run whose engine died reads
as `interrupted` rather than as a lie. The page is rendered complete in one go; while its state
is `running`, app.js patches the stage rows, the clock and the tail from the status endpoint and
then reloads, so the finished page — summary, downloads, no Stop button — is always what the
server would have written, not what a script left behind. A run this console launched a second ago
has no run.json yet: it renders and polls as `starting`, which the poller treats as still running,
so the page a POST redirects to is never missing. A run aimed at hostnames lists them, what each
resolved to and what the run refused to probe; a run with no `targets` key in its run.json — every
range-only run, and every run written before names — shows none of that block at all.

Artefacts are served from a fixed allow-list: a run folder also holds `audit.jsonl` and the
tools' raw output, and this page has no business handing those out.

State words, lights and labels come from app/views.py, the same maps the dashboard uses, so a
`stopped` run is grey in the list and on its own page.

The CVE tile row a finished run shows is `scanengine.report_vulns.vulns_context`'s own figures —
the ones the report prints — never a second count of the run's rows, and a run whose vulns step
skipped keeps the step's own sentence instead of a strip of noughts."""
from dataclasses import asdict
import json
import logging
import re
from datetime import datetime

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response

from app import rundata, views
from app.console import Console, console, unreadable_row, unreadable_runs
from app.security import check_token
from app.manager import stop_fields
from app.scanprogress import progress_fields
from scanengine import acktext
from scanengine.area_words import configured_off
from scanengine.run import check_schema, left_out_labels
from scanengine import cli, report, report_plan, report_vulns, roles, rulestats, vulns
from scanengine.site import SiteError, load_site
from scanengine.sitelock import LockHeld, acquire, acquire_print

router = APIRouter()

# What /files may serve, in the order the page lists them. Everything else a run folder holds —
# audit.jsonl, the stage logs, run.json.tmp, the rule-stats.json.tmp its atomic write renames —
# stays inside it. `rule-stats.json` is the one artefact meant to leave the folder (E9, spec §8d
# `:483-485`: counts only, never hostnames), named by the writer so the two cannot drift.
RUN_FILES = ("run.json", "inventory.json", "findings.json", "diff.json", "wazuh.json",
             "login.json", rulestats.STATS_FILE)
LOG_TAIL_BYTES = 16384            # the same window the manager tails for the status endpoint
LOG = logging.getLogger("scan-console.runs")


def _run_dir(c: Console, site: str, run_id: str):
    """runs_root/<site>/<run id> for names that cannot climb, smuggle or overflow (rundata.run_name_ok);
    anything else is a 404."""
    if not rundata.run_name_ok(site, run_id):
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    return c.runs_root / site / run_id


def _gaps_as_recorded(status: dict, run_dir) -> list | None:
    """run.json's own `pre_run_gaps`, or None when the file never carried the key at all. The
    manager's state defaults an absent key to the same [] a host the doctor found nothing missing
    from writes, so only the file still tells a clean host from a run written before the pre-run
    check existed (M7 Task 10); the page prints a third sentence for that third case."""
    try:
        raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            check_schema(raw, run_dir / "run.json")    # a newer major reads as unreadable (SCH1)
    except (OSError, ValueError):
        return status.get("pre_run_gaps")        # unreadable here too, so the state's word stands
    gaps = raw.get("pre_run_gaps") if isinstance(raw, dict) else None
    return gaps if isinstance(gaps, list) else None


def _status(c: Console, site: str, run_id: str) -> dict:
    """The manager's status for this run, or a 404: a bad name, no folder, unreadable run.json.
    `pre_run_gaps` is replaced by what run.json itself holds, so an old run's page can say it
    recorded no check rather than claim a host passed one."""
    status = c.manager.status(site, run_id) if c.manager is not None else None
    if status is None:
        raise HTTPException(status_code=404, detail=f"no run {site}/{run_id} on record")
    status["pre_run_gaps"] = _gaps_as_recorded(status, _run_dir(c, site, run_id))
    return status


def _starting(c: Console, site: str, run_id: str) -> dict | None:
    """The status of a run this console launched a moment ago whose engine has written no run.json
    yet. For that moment the page the POST redirected to would 404 on its own author, so the run
    reads as `starting`: no stages, no elapsed time, nothing claimed. None — a 404, or the
    manager's own status — for any other run, and for ours once run.json exists."""
    run_dir = _run_dir(c, site, run_id)          # a name that cannot be a run is still a 404
    if c.manager is None or c.manager.active() != (site, run_id):
        return None
    if (run_dir / "run.json").exists():          # from here on run.json is the truth
        return None
    return {"state": "starting", "stages": {}, "elapsed_s": 0, "current_stage": None}


def _between(started: str | None, finished: str | None) -> str:
    """Two ISO stamps as m:ss; "" when either is missing or cannot be read."""
    if not started or not finished:
        return ""
    try:
        began, ended = datetime.fromisoformat(started), datetime.fromisoformat(finished)
    except ValueError:
        return ""
    if began.tzinfo is None:
        began = began.astimezone()                 # a naive stamp is this machine's time
    if ended.tzinfo is None:
        ended = ended.astimezone()
    secs = max(int((ended - began).total_seconds()), 0)
    return f"{secs // 60}:{secs % 60:02d}"


def _elapsed_text(status: dict) -> str:
    """The header's clock: how long the run has been going, or how long it took once run.json has
    a finish stamp. app.js keeps counting from status.elapsed_s while the run is running."""
    elapsed = status.get("elapsed_s") or 0
    return _between(status.get("started"), status.get("finished")) \
        or f"{elapsed // 60}:{elapsed % 60:02d}"


def _stage_rows(status: dict) -> list[dict]:
    """One row per stage, in the order run.json holds them. `counts` spells the pairs out as
    text — "live 3 · ports 2" — because that is what app.js writes back after each poll, and it
    goes through views.counts_text so the row says "rule errors 2" and not "rule_errors 2" and
    keeps a zero that only means "nothing was lost" out."""
    rows = []
    ended = status.get("state") not in ("running", "starting")
    for name, stage in (status.get("stages") or {}).items():
        state = stage.get("state") or "queued"
        # SAFETY NEXT 205: a dead engine writes no end, so an ended run can keep a `running` stage: never "Running" with the busy light
        shown = "interrupted" if ended and state == "running" else state
        configured = configured_off(shown, stage.get("reason"))     # NEXT 351: left out by the site's settings
        rows.append({"name": name, "state": shown, "configured": configured,
                     "label": views.CONFIGURED_LABEL if configured else views.stage_label(shown),
                     "reason": stage.get("reason") or "",
                     "counts": views.counts_text(stage.get("counts"))})
    return rows


def _summary(status: dict) -> str:
    """The finished run's headline line, from the analyse stage's counts."""
    analyse = (status.get("stages") or {}).get("analyse") or {}
    return views.counts_line(analyse.get("counts"))


def _unreadable(rd: rundata.RunData | None) -> str | None:
    """What the run's own artefacts say about themselves (audit item 6): "unreadable: findings.json"
    when this run wrote a file this console cannot parse, so the page says the counts it shows are
    not this run's counts instead of printing zeroes and looking like an empty scan. Read through
    app/rundata.py, the one reader of a run's files, so the two pages cannot disagree — and taken
    from the caller's one read of the folder, which is also where the run's targets come from."""
    return rundata.unreadable_note(rd) if rd is not None else None


def _unknowns(c: Console, site: str, run_id: str) -> tuple[int, list]:
    """How many of this run's devices its rules gave no role to, and the count per NEXT 496 reason.
    Counted by `app/rundata.py` over the run's own inventory — the count the dashboard's line and
    the unknowns page's rows are built from too — so the run page, that page and the hosts table
    cannot show three numbers for one run. 0 and no reasons for a run whose files this console
    cannot read, which the page already says in its own words."""
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    if rd is None:
        return 0, []
    return rundata.kpis(rd)["unknown_role"], roles.unknown_reason_counts(
        [d for d in rd.devices if isinstance(d, dict)])


class _StageRow:
    """One run.json stage row with the attributes `report_vulns.vulns_context` reads a stage for
    (state, reason, counts): the page holds the manager's dict, the context wants an object."""

    def __init__(self, row: dict):
        self.state = row.get("state") or ""
        self.reason = row.get("reason") or ""
        self.counts = row.get("counts")


def _vulns(c: Console, site: str, run_id: str, status: dict) -> dict | None:
    """The run's CVE tiers exactly as `scanengine.report_vulns.vulns_context` computes them for
    the report, so the run page, the report and a later export cannot each invent their own
    arithmetic — the page counts nothing a second time. None for a run with no vulns step of its
    own: no section, not an empty one."""
    row = (status.get("stages") or {}).get("vulns")
    if row is None:
        return None
    run_dir = _run_dir(c, site, run_id)
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    kb = vulns.load_kb_as_of(run_dir)
    return report_vulns.vulns_context(
        vulns.load_vulns(run_dir), rd.devices if rd is not None else [], _StageRow(row),
        (kb or {}).get("line"),
        # None is the run whose vulns.json holds no `ruled_out` key: "not recorded", which is not
        # "none ruled out"
        vulns.load_ruled_out(run_dir), kev_unlisted=report_plan.kev_list_missing(kb))     # NEXT 374


def _text(item: dict, key: str) -> str:
    """A run-file record's string field, or "": a target may hold a null, a list, nothing at all."""
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _words(item: dict, key: str) -> list[str]:
    """A run-file record's list-of-strings field, junk and all: only the strings survive, and they
    keep run.json's order, which for a target's addresses IS this run's scan order."""
    values = item.get(key)
    return [v for v in values if isinstance(v, str)] if isinstance(values, list) else []


def _records(item: dict, key: str) -> list[dict]:
    """A run-file record's list-of-records field: only the records survive."""
    values = item.get(key)
    return [v for v in values if isinstance(v, dict)] if isinstance(values, list) else []


def _stamps(iso: str) -> tuple[str, str]:
    """A run-file timestamp as the page prints it and as its hover title spells it; one we cannot
    read prints the text run.json held rather than raising a 500 on the page."""
    try:
        return views.when(iso), views.exact(iso)
    except (TypeError, ValueError):
        return iso, iso


def _target_rows(rd: rundata.RunData | None) -> list[dict]:
    """The names this run was pointed at, as its page shows them: each name, the addresses it
    resolved to in the order this run scans them, when they were resolved, the `scope.hosts` entry
    that admitted it, and the addresses this run would not probe, each with the resolver's own
    reason. Empty for a run with no name targets — every range-only run, and every run written
    before names — which is what leaves the page as it was; junk in run.json reads as nothing, as
    every other run file does here."""
    rows = []
    for target in (rd.targets if rd is not None else None) or []:
        if not isinstance(target, dict) or not _text(target, "name"):
            continue
        when, exact = _stamps(_text(target, "resolved_at"))
        rows.append({"name": _text(target, "name"),
                     "addresses": _words(target, "addresses"),
                     "resolved": when, "resolved_exact": exact,
                     "matched": _text(target, "matched"),
                     "refused": [{"address": _text(r, "address"), "reason": _text(r, "reason")}
                                 for r in _records(target, "refused")]})
    return rows


def _refused_rows(rd: rundata.RunData | None) -> list[dict]:
    """The name targets this run refused outright, each with the reason it got no scan and the one
    line the page's alert says for it: a run that went ahead on the names that did resolve is still
    `done`, and these are the hole in what it looked at."""
    rows = []
    for refused in (rd.targets_refused if rd is not None else None) or []:
        if not isinstance(refused, dict) or not _text(refused, "name"):
            continue
        name, reason = _text(refused, "name"), _text(refused, "reason")
        rows.append({"name": name, "reason": reason,
                     "label": f"{name} ({reason})" if reason else name})
    return rows


def _rows(c: Console, site: str | None) -> list[dict]:
    """One row per run, newest first, over one site or all of them: the manager's history when
    this console has one, and the same rows built from run.json when it does not — the unreadable
    folders included either way (audit item 7), so a run a power loss left half-written is on the
    list whichever kind of console is showing it."""
    if c.manager is not None:
        rows = c.manager.history(site)
    else:
        rows = []
        for name in ([site] if site else c.site_names()):
            for run in c.runs(name):
                row = asdict(run)
                row["hypervisor_signatures"] = run.signatures()     # fail-closed, as the manager's rows (hv5e SHOULD-1)
                row["site"], row["run_id"] = name, run.id
                rows.append(row)
            for run_id in unreadable_runs(c.runs_root, name):
                row = unreadable_row(c.runs_root / name / run_id)
                row["site"], row["run_id"] = name, run_id
                rows.append(row)
        rows.sort(key=lambda row: row["run_id"], reverse=True)
    for row in rows:
        analyse = (row.get("stages") or {}).get("analyse") or {}
        row["counts"] = views.counts_line(analyse.get("counts"))
        row["took"] = _between(row.get("started"), row.get("finished"))
    return rows


def _day(row: dict) -> str:
    """The heading a row belongs under; a run.json whose start time we cannot read is undated,
    not a 500 on the list page."""
    try:
        return views.day_label(row["started"])
    except (KeyError, TypeError, ValueError):
        return "Undated"


def _day_groups(rows: list[dict]) -> list[dict]:
    """Rows under day headers (Today, Yesterday, 3 Nov): a run id starts with its start time, so
    newest-first rows land in consecutive days and one pass is enough."""
    groups: list[dict] = []
    for row in rows:
        day = _day(row)
        if not groups or groups[-1]["day"] != day:
            groups.append({"day": day, "rows": []})
        groups[-1]["rows"].append(row)
    return groups


@router.get("/runs")
def runs_index(request: Request, site: str = ""):
    """Every run on record, newest first, all sites or the one ?site= names."""
    c = console(request)
    return c.render(request, "runs.html",
                    {"site": site, "sites": c.site_names(),
                     "groups": _day_groups(_rows(c, site or None))})


def _report_info(run_dir) -> dict | None:
    """The generated report of a run, if any: when it was written and whether a PDF exists."""
    page = run_dir / "report.html"
    if not report.is_plain_file(page):               # a planted link offers no link (NEXT 132 N-b)
        return None
    return {"generated": datetime.fromtimestamp(page.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
            "pdf": report.is_plain_file(run_dir / "report.pdf")}


def _analyst_info(c, site: str, run_dir) -> dict:
    """Whether this site has an analyst, and where this run's analysis stands. A run whose
    analyst.json exists but will not parse has no notes to show and no successful analysis either:
    the panel says the output is unreadable rather than offering a link to a page that 404s (audit
    item 10), and the failed word stands in for the run.json stage row, which the engine wrote
    before whatever truncated the file.

    A site that will not load is a third answer, beside configured and unconfigured: `error` holds
    the loader's own reason (as console.overview() keeps it) and the panel says so, rather than
    reporting "no analyst" for a site whose site.yml was never read (audit item 17)."""
    error = None
    try:
        configured = load_site(site, c.sites_root).analyst is not None
    except (SiteError, OSError) as exc:
        configured, error = False, f"site could not be loaded: {exc}"
    try:
        status = (run_dir / "analyst.status").read_text(encoding="utf-8").strip() or None
    except OSError:
        status = None
    notes = (run_dir / "analyst.json").is_file()
    if notes:
        try:
            json.loads((run_dir / "analyst.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            notes = False
            if status in (None, "done"):        # the file is there, and nothing can read it
                status = f"failed: analyst output unreadable: {exc}"
    return {"configured": configured, "status": status, "notes": notes, "error": error}


@router.get("/runs/{site}/{run_id}")
def run_page(request: Request, site: str, run_id: str):
    """The run itself: its facts, one row per stage, the log tail, Stop while it runs, and the
    artefacts it left once it does not. A run this console started a second ago has no run.json
    to read yet, so it is rendered as starting rather than 404: the redirect target must exist."""
    return _run_page(request, site, run_id)


# NEXT 165 / 165 b: the server's own refusal behind the UI's held buttons, from the same facts (`_held`)
REPORT, CSV, ANALYSIS = "the report", "the CVE list", "the analysis"


def _held(c, site: str, run_id: str, what: str) -> str | None:
    """The 409 line when `what` (REPORT, CSV, ANALYSIS) of this run must wait, else None (NEXT 165, 165 b, 165 c): a stop of this run
    that did not confirm it stopped (`_stop_failed`, the run page's and the UI's fact), or this console's stop of this run still
    out (`manager.stop_out`: from the Stop click to its verdict, the finishing gap included), or (165 c, on BOTH consoles) the
    run folder's stop-not-confirmed marker (manager.STOP_MARKER, ui-1's NEXT 162), read as the LAN feed reads it
    (`feedview.stop_unconfirmed`: lstat + S_ISREG, never opened or followed). The in-memory facts are the loopback console's
    only; the marker is what the LAN instance can see, and what outlives a restart of the loopback console (its record lives
    in memory, P2 I-8): written with the record, removed when the record drops, so after a restart it stays (fail closed)."""
    if _stop_failed(c, site, run_id) is not None:
        return f"The scan did not confirm it stopped; {what} waits until its tools are gone."
    if not c.readonly and c.manager is not None and c.manager.stop_out(site, run_id):
        return f"The stop is still being confirmed; {what} waits until it is."
    from app.feedview import stop_unconfirmed      # here, not at the top: feedview imports this module
    if stop_unconfirmed(_run_dir(c, site, run_id)):
        return f"The scan did not confirm it stopped; {what} waits until its tools are gone."
    return None


# NEXT 255 review 2f6613f0 r4 SHOULD-2 (pen ruling b): what a held page or file says in place of what a Stop in versions kept
HELD_NOTICE = ("Held until the stop is confirmed: this run was stopped during the version check, and what that step kept is "
               "not shown until the stop is done and confirmed.")
HELD_VULNS = {"held": True, "note": "CVE results wait until the stop is confirmed"}
HELD_FILES = ("inventory.json", "findings.json", "diff.json",      # the files that carry what versions kept, and the
              rulestats.STATS_FILE)                                 # per-rule counts over it (review c7291fb3 r5 NIT 2)


def versions_held(c, site: str, run_id: str, state, run_dir) -> bool:
    """NEXT 255 [SAFETY: the Stop path]: the one check the host page, the hosts table, the findings page and the held files read
    (review cc5b300f, 2f6613f0 r4 SHOULD-2). With the versions stage stopped, nothing it kept is shown until the Stop is done
    and confirmed: run.json not yet "stopped" (a Stop still out, a window end), the stop-not-confirmed marker, or on loopback
    this console's own stop of this run out or failed (web_ui._stop_held). Fails closed: any error reading those facts holds."""
    try:
        stages = state.get("stages") if isinstance(state, dict) else None
        v = stages.get("versions") if isinstance(stages, dict) else None
        if not isinstance(v, dict) or v.get("state") != "stopped":
            return False
        from app.feedview import stop_unconfirmed      # here, not at the top: feedview imports this module
        from app.web_ui import _stop_held
        return bool(state.get("state") != "stopped" or stop_unconfirmed(run_dir)
                    or (not c.readonly and _stop_held(c, site, run_id)))
    except Exception:                                   # noqa: BLE001  (any failure: hold)
        return True


def _stop_failed(c, site: str, run_id: str) -> dict | None:
    """`{note}` when a stop of this run did not confirm it stopped, else None (P2 final I-1, pen 26 Nov):
    this console's live run whose stop said not_stopped (`own`, the same gate as /status), or a failed
    stop's record of this run whose tool lives on or cannot be checked (`failed_stop`, after the slot
    has freed). The run page shows the fail-closed line from it on every page state, above the end
    view, so a reload never reads as all clear. Never on a read-only console."""
    if c.readonly or c.manager is None:
        return None
    note = c.manager.failed_stop(site, run_id)
    own = _own(c, site, run_id)
    if note is None and not (own is not None and own.get("stop_failed") is True):
        return None
    return {"note": note}


def _run_page(request: Request, site: str, run_id: str, report_error: str | None = None,
              status_code: int = 200):
    c = console(request)
    status = _starting(c, site, run_id)
    if status is not None:
        return c.render(request, "run.html", {
            "stop_failed": _stop_failed(c, site, run_id),
            "site": site, "run_id": run_id, "run": status, "state": "starting",
            "stages": _stage_rows(status), "elapsed": _elapsed_text(status),
            "current": None, "log_tail": c.manager.log_tail(site, run_id, LOG_TAIL_BYTES),
            "authorised": None,
            "summary": "", "artefacts": [], "failed": [], "unreadable": None, "vulns": None,
            "cves_csv": False, "targets": [], "targets_refused": [],
        })
    status = _status(c, site, run_id)
    running = status["state"] == "running"
    # The page offers Stop whenever the run is going; whether this console can actually stop it is
    # the POST's answer (409 when it is not the run this console launched).
    artefacts = [] if running else [n for n in RUN_FILES
                                    if (_run_dir(c, site, run_id) / n).is_file()]
    # run.json plus the artefacts, read once: what the run's files cannot say (audit item 6) and
    # what its name targets resolved to both come out of this one read. run.json holds the targets
    # from the moment the run starts, so a live run shows them too.
    rd = rundata.load_run(c.runs_root, site, run_id, sites_root=c.sites_root)
    # NEXT 496: the no-role count and its per-reason split, from one read of the same inventory
    unknowns = None if running else _unknowns(c, site, run_id)
    tail = c.manager.log_tail(site, run_id, LOG_TAIL_BYTES) if c.manager is not None else ""
    return c.render(request, "run.html", {
        "stop_failed": _stop_failed(c, site, run_id),
        "site": site, "run_id": run_id, "run": status, "state": status["state"],
        "stages": _stage_rows(status), "elapsed": _elapsed_text(status),
        "current": status.get("current_stage"), "log_tail": tail,
        # a free run's one-line authority (the report cover words it the same way); None otherwise
        "authorised": None if status.get("engagement") else acktext.sentence(status.get("authorisation")),
        "summary": _summary(status), "artefacts": artefacts,
        # the scan stages that failed, which a `partial` run has to name (audit item 1), and the
        # artefacts this run wrote that this console cannot read (audit item 6)
        "failed": views.failed_stages(status.get("stages")),
        # NEXT 277 (review 2cd2bf2c MINOR 2): the stages a time budget left out, each with why
        "left_out": left_out_labels(status.get("stages")),
        "unreadable": None if running else _unreadable(rd),
        # the devices this run's rules gave no role to, counted the way every other page counts them
        "unknowns": None if unknowns is None else unknowns[0],
        "unknown_reasons": None if unknowns is None else unknowns[1],
        # the names this run was pointed at, and the ones it refused: empty for a range-only run,
        # so its page is the page it was
        "targets": _target_rows(rd), "targets_refused": _refused_rows(rd),
        "report": None if running else _report_info(_run_dir(c, site, run_id)),
        "analyst": None if running else _analyst_info(c, site, _run_dir(c, site, run_id)),
        # the CVE tier tiles, counted once by the report's own context reader
        # (NEXT 255 r5 NIT 2: held, like the host page, while a Stop in versions is held)
        "vulns": None if running else (HELD_VULNS if "vulns" in (status.get("stages") or {})   # r6 NIT 3b: no vulns step, no panel
                                       and versions_held(c, site, run_id, status, _run_dir(c, site, run_id))
                                       else _vulns(c, site, run_id, status)),
        # the run page only offers the CVE download when the route can answer with rows
        "cves_csv": None if running else (_run_dir(c, site, run_id) / vulns.VULNS_JSON).is_file(),
        "report_error": report_error,
    }, status_code=status_code)


@router.get("/runs/{site}/{run_id}/status")
def run_status(request: Request, site: str, run_id: str):
    """What app.js polls: the manager's status dict plus the log tail, so one fetch per 2 s can
    refresh the rows, the clock and the tail together. `starting` is the one state the manager
    cannot report: our own run, launched, with no run.json to read yet."""
    c = console(request)
    status = _starting(c, site, run_id)
    if status is None:
        status = _status(c, site, run_id)
    status["log_tail"] = c.manager.log_tail(site, run_id, LOG_TAIL_BYTES) if c.manager else ""
    # the running step's name and its own estimate (P2 §7.4): any run, read only
    status["progress"] = progress_fields(status, _run_dir(c, site, run_id))
    if not c.readonly:                 # the LAN never gets the key at all (pen condition, 26 Nov)
        status["own"] = _own(c, site, run_id)
    return status


def _own(c, site: str, run_id: str) -> dict | None:
    """The run page's Stop source (P2-AFTER-START-26N): the five stop fields of `quickstart_phase()`
    when this console's live child runs exactly this run (`active()`) and the phase says so too
    (`here` true, a non-null `kind`, this site and run id); else None (another console's run, a CLI
    run, a finished run, a held answer, a child that has exited but is not reaped yet, any other
    run). No pid, no path: only the five fields."""
    if c.manager is None or c.manager.active() != (site, run_id):
        return None
    phase = c.manager.quickstart_phase()
    if (phase.get("here") is not True or phase.get("kind") is None
            or phase.get("site") != site or phase.get("run_id") != run_id):
        return None
    return stop_fields(phase)


@router.get("/runs/{site}/{run_id}/files/{name}")
def run_file(request: Request, site: str, run_id: str, name: str):
    """A run's artefact as JSON, for the page's download links — the allow-list only, so a run's
    audit log and a smuggled "../" are both just a 404."""
    c = console(request)
    if name not in RUN_FILES:
        raise HTTPException(status_code=404, detail=f"{name} is not a file this console serves")
    run_dir = _run_dir(c, site, run_id)
    if name in HELD_FILES:
        # NEXT 255 r4 SHOULD-2: while a Stop in versions is held, the raw files are not served (run.json read here; a run.json
        # that cannot be read or parsed holds too, fail closed)
        try:
            state = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        except FileNotFoundError:                    # no run.json: no versions stage to hold (written temp-then-replace)
            state = None
        except (OSError, ValueError):                # any other read error, or not JSON: hold (review c7291fb3 r5 NIT 3)
            state = {"state": "unreadable", "stages": {"versions": {"state": "stopped"}}}
        if versions_held(c, site, run_id, state, run_dir):
            raise HTTPException(status_code=409, detail=HELD_NOTICE)
    try:
        body = (run_dir / name).read_bytes()
    except OSError:                                  # a name on the list this run did not write
        raise HTTPException(status_code=404, detail=f"this run has no {name}")
    return Response(content=body, media_type="application/json")


@router.post("/runs/{site}/{run_id}/stop")
def stop_run(request: Request, site: str, run_id: str, token: str = Form(default="")):
    """Stop the run this console is running: SIGINT, then the kill the manager does after its
    grace. Back to the page, which now says stopped; any other run is a 409."""
    c = console(request)
    check_token(c, token)                            # a foreign page is refused before anything
    if c.manager is None or c.manager.active() != (site, run_id):
        raise HTTPException(status_code=409,
                            detail=f"run {site}/{run_id} is not the scan this console is running")
    if not c.manager.stop(site, run_id):             # it finished between the check and the call
        raise HTTPException(status_code=409,
                            detail=f"run {site}/{run_id} had already finished")
    return RedirectResponse(url=f"/runs/{site}/{run_id}", status_code=303)


@router.post("/runs/{site}/{run_id}/report")
def make_report(request: Request, site: str, run_id: str, token: str = Form(default="")):
    """Write report.html and report.pdf for a finished run, in the request (a print takes a
    second or two). A run that cannot be reported comes back as its own page with the reason:
    409 when the run's files cannot make one, 503 when this machine cannot print it. A site a
    purge is emptying is a third refusal, a 409 that says so and can be asked again after: the
    print writes into the run folder, and a purge moving its bytes out from under it would leave a
    page half written (M7b Task 5). Shared, so a scan of this site does not stop a report."""
    c = console(request)
    check_token(c, token)
    run_dir = _run_dir(c, site, run_id)
    # NEXT 165 / 165 b: a run whose stop failed or is still out gets no report, before any lock or write (the UI holds the
    # button on the same facts; this is the server's own refusal). Its own line, not "still running".
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    if c.manager is not None and c.manager.active() == (site, run_id):
        raise HTTPException(status_code=409, detail=f"run {site}/{run_id} is still running")
    status = _status(c, site, run_id)
    if status["state"] == "running":
        raise HTTPException(status_code=409, detail=f"run {site}/{run_id} is still running")
    try:
        loaded = load_site(site, c.sites_root)
    except (SiteError, OSError):
        loaded = None                              # a run whose site folder is gone still reports
    try:                                           # the site lock first, as `scan report` does: purge-vs-print before print-vs-print
        lock = acquire(run_dir.parent, shared=True)         # the run's own site, the purge's territory
    except LockHeld:
        raise HTTPException(status_code=409,
                            detail=f"site {site} is busy: a purge holds {run_dir.parent}")
    try:                                           # whatever happens below gives the site lock back
        try:                                       # exclusive, non-blocking, per run folder, across processes (NEXT 104)
            printing = acquire_print(run_dir)
        except LockHeld as held:
            raise HTTPException(status_code=409, detail=str(held))
        try:
            report.generate(run_dir, loaded, datetime.now().astimezone())
            try:                                   # NEXT 438: as `scan report` does, after a print that made the PDFs
                report.record_remade(run_dir, site, datetime.now().astimezone())
            except OSError as exc:
                LOG.warning("report made, run.json not updated (%s): site %s run %s", type(exc).__name__, site, run_id)
        except report.PrintError as exc:
            return _run_page(request, site, run_id, report_error=str(exc), status_code=503)
        except report.ReportError as exc:
            return _run_page(request, site, run_id, report_error=str(exc), status_code=409)
        finally:
            printing.release()                     # freed whichever way the print went
    finally:
        lock.release()
    return RedirectResponse(url=f"/runs/{site}/{run_id}", status_code=303)


@router.api_route("/runs/{site}/{run_id}/report", methods=["GET", "HEAD"])
def report_page(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:   # NEXT 165 b S1: a page written before the stop is not served
        raise HTTPException(status_code=409, detail=held)
    page = _run_dir(c, site, run_id) / "report.html"
    if not report.is_plain_file(page):               # a planted link is not served (NEXT 127 N4)
        raise HTTPException(status_code=404, detail="no report generated for this run")
    return FileResponse(page, media_type="text/html")


@router.api_route("/runs/{site}/{run_id}/report.pdf", methods=["GET", "HEAD"])
def report_pdf(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:   # NEXT 165 b S1: as report_page
        raise HTTPException(status_code=409, detail=held)
    pdf = _run_dir(c, site, run_id) / "report.pdf"
    if not report.is_plain_file(pdf):
        raise HTTPException(status_code=404, detail="no report PDF generated for this run")
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return FileResponse(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'inline; filename="{name}_{run_id}.pdf"'})


# NEXT 168 step 4: the technical annex, the report's second file. Loopback only (pen, Q2): neither path is in
# app/security.py LAN_ROUTE_PATTERNS, so the LAN instance answers 404 before these run
# (tests/test_next168_annex_routes.py pins it). Otherwise exactly as report_page / report_pdf: a held run is a 409, a
# missing or planted file a 404.
@router.api_route("/runs/{site}/{run_id}/annex", methods=["GET", "HEAD"])
def annex_page(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    page = _run_dir(c, site, run_id) / report.ANNEX_HTML
    if not report.is_plain_file(page):
        raise HTTPException(status_code=404, detail="no annex generated for this run")
    return FileResponse(page, media_type="text/html")


@router.api_route("/runs/{site}/{run_id}/annex.pdf", methods=["GET", "HEAD"])
def annex_pdf(request: Request, site: str, run_id: str):
    c = console(request)
    if (held := _held(c, site, run_id, REPORT)) is not None:
        raise HTTPException(status_code=409, detail=held)
    pdf = _run_dir(c, site, run_id) / report.ANNEX_PDF
    if not report.is_plain_file(pdf):
        raise HTTPException(status_code=404, detail="no annex PDF generated for this run")
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return FileResponse(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'inline; filename="{name}_{run_id}_annex.pdf"'})


@router.get("/runs/{site}/{run_id}/cves.csv")
def run_cves_csv(request: Request, site: str, run_id: str):
    """Every CVE this run's lookup decided, with its verdict, as a download — the very rows
    `scan export-cves` writes, because `scanengine.cli.cves_csv` builds both, so the console and
    the command cannot give one run two answers. A run with no readable vulns.json has no such
    file, the way it has no PDF: the 404 names the missing file rather than serving a header over
    no rows (a lookup that decided nothing, when nothing was looked up)."""
    c = console(request)
    run_dir = _run_dir(c, site, run_id)
    if (held := _held(c, site, run_id, CSV)) is not None:   # NEXT 165 / 165 b: as make_report, before the rows are built
        raise HTTPException(status_code=409, detail=held)
    text, error = cli.cves_csv(run_dir)
    if text is None:
        raise HTTPException(status_code=404, detail=error)
    try:
        org = load_site(site, c.sites_root).report_org
    except (SiteError, OSError):
        org = site
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", org).strip("_") or site
    return Response(content=text, media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}_{run_id}.csv"'})
