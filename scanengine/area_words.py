"""The eight areas' words (spec §5.4): one answer for the console's pages and the report (NEXT 168, plan section 8 C1).

Moved from app/feedview.py (changed since: r7d, a partial vulns step with no results reads "not checked", not "partly";
review a3a6ec11 NIT-4), with the follow-up the feed's snapshot applied after the table (an area whose stage file is
missing or unreadable reads "not checked", an import's areas read "recorded by an import", unreadable vulnerability results read
"not checked") as `area_words`, so a report can never print "checked" where the console says "not checked". feedview imports
every name back, so its behaviour and its importers stay as they were."""

CHECKED, BEING, WAITING, PARTLY, NOT_CHECKED = (
    "checked", "being checked", "waiting", "partly checked", "not checked in this scan")
# an area an import recorded (a file, no stage this console ran): never read as "checked" (the pen, 24 Nov)
RECORDED = "recorded by an import"
AREA_STAGE = {"devices": "discover", "ports": "ports", "services": "versions", "smb": "smb",
              "web": "web", "tls": "tls", "ssh": "ssh", "agent": "wazuh", "vulns": "vulns",
              "findings": "analyse"}
LIVE = ("starting", "running")
# the run states whose stage words the table gives; any other word (unreadable, failed, one that
# is not known at all) reads "not checked" for every area: fail closed
TABLE_STATES = (*LIVE, "done", "partial", "stopped", "interrupted", "imported")
# the stage files each area stands on: a stage that says done with its file missing or unreadable
# is not "checked"
AREA_FILE = {**dict.fromkeys(("devices", "ports", "services", "smb", "web", "tls", "ssh", "agent"),
                             "inventory.json"), "vulns": "vulns.json", "findings": "findings.json"}


def _word(table: bool, live: bool, state, reason) -> dict:
    nc = {"word": NOT_CHECKED, "reason": None}
    if not table or not isinstance(state, str):
        return nc
    if state == "done":
        return {"word": CHECKED, "reason": None}
    if state == "running":
        return {"word": BEING, "reason": None} if live else nc
    if state == "queued":
        return {"word": WAITING, "reason": None} if live else nc
    why = reason if isinstance(reason, str) and reason else None
    if state == "partial":
        return {"word": PARTLY, "reason": why}
    if state in ("failed", "stopped", "skipped"):
        return {"word": NOT_CHECKED, "reason": why}
    return nc


def coverage_words(run_state: str, stages: dict[str, dict]) -> dict[str, dict]:
    """Per area, `{"word", "reason"}` by the spec's table. `reason` is the stage's own (raw) one, for
    the analyst; a missing or unknown stage, and every area of a run that is `unreadable`, `failed`
    or in a state this table does not know, reads "not checked in this scan"."""
    table, live = run_state in TABLE_STATES, run_state in LIVE
    out = {}
    for area, stage in AREA_STAGE.items():
        entry = stages.get(stage) if isinstance(stages, dict) else None
        entry = entry if isinstance(entry, dict) else {}
        out[area] = {**_word(table, live, entry.get("state"), entry.get("reason")),
                     # analyst only: what decided the word (the stage's state, or the run's own
                     # when the whole run reads "not checked"); Task 3 picks its plain reason by it
                     "state": entry.get("state") if table else run_state}
    return out


def area_words(run_state: str, stages: dict[str, dict], *, file_problems: dict | None = None,
               devices: list | None = None, findings_read: bool = False, matches_known: bool = True) -> dict[str, dict]:
    """`coverage_words`, then what the files say. `file_problems` is None when no file is read (a run state outside the
    table): the table's words stand. Otherwise it names every AREA_FILE file: None when usable, else `(state, reason)`
    ("missing" or "unreadable", and the reason line). `devices` is the inventory read, `findings_read` whether
    findings.json was read, `matches_known` whether the vulnerability results gave totals."""
    coverage = coverage_words(run_state, stages)
    if file_problems is None:
        return coverage
    for area, name in AREA_FILE.items():
        problem = file_problems[name]
        if coverage[area]["word"] in (CHECKED, PARTLY) and problem is not None:
            coverage[area] = {"word": NOT_CHECKED, "reason": problem[1], "state": problem[0]}
    if run_state == "imported":
        # an import records files, not stages: an area with no stage record reads "recorded by an
        # import" when its file is there to read, never "checked" (no step of this console ran
        # it); a recorded stage, the vulns step, keeps its own state
        has_ports = any(isinstance(d.get("ports"), list) and d["ports"] for d in devices or [])
        recorded = {"devices": bool(devices), "ports": has_ports, "services": has_ports,
                    "findings": findings_read}
        for area, ok in recorded.items():
            if ok and AREA_STAGE[area] not in stages:
                coverage[area] = {"word": RECORDED, "reason": None, "state": "recorded"}
    # r7d (safety review ab12f846 NIT-2): a partial step whose file gave no results is no more checked than a done one
    if not matches_known and coverage["vulns"]["word"] in (CHECKED, PARTLY):
        coverage["vulns"] = {"word": NOT_CHECKED, "state": "unreadable",
                             "reason": "the vulnerability results cannot be read"}
    return coverage


# N2: one sentence per state, never the stage's own reason (that names tools, paths, exceptions)
PLAIN_REASON = {
    "partial": "Part of the network could not be checked in this step.",
    "failed": "This step could not finish.",
    "stopped": "The scan was stopped before this step finished.",
    "skipped": "This step did not run in this scan.",
    "not checked": "This step did not run in this scan.",    # any other state that reads "not checked"
    "missing": "This step's results could not be read.",     # a done step whose file is missing
    "unreadable": "This step's results could not be read.",  # ... or cannot be parsed
    "recorded": "From an imported scan file, not a scan this console ran.",
    "fragile": "Not probed, on purpose: this device is marked fragile.",
    # NEXT 277: a step the site's time budget left out (stage reason "time budget: ..."), or that would not finish before the
    # authorised scan time ends (stage reason "authorised time ends first: ..."; the window is the hard cut, NEXT 281)
    "time budget": "Left out to keep to this site's time budget.",
    "authorised time ends first": "Left out: it would not finish before the authorised scan time ends.",
}
# NEXT 336: a step the site's own settings leave out is not part of the scan, not a step that did not run. Keyed by the stage's
# whole reason (never a head; the raw reason is never shown): the SIEM read on a site with no SIEM (stages/wazuh.py; a SIEM is
# an optional add-on, siem none), and (T11 lane r1, safety final MINOR-3) the fragile stage on a site whose fragile mode is
# leave-alone by its own choice (absent or set; the pipeline's gate gives this reason only for settings that read).
# A fragile setting that did not read is never this: it stays a gap.
FRAGILE_LEFT_ALONE = "fragile mode leave-alone: this site leaves every device judged fragile alone"
CONFIGURED_OFF = {
    "site has no SIEM configured": "This site has no SIEM connected (an optional add-on), so its monitoring was not read.",
    FRAGILE_LEFT_ALONE: ("This site's settings leave devices the scanner judged fragile alone, so their deeper checks were "
                         "not part of this scan."),
}


def configured_off(state, reason) -> bool:
    """NEXT 351: one test for a step the site's settings leave out: a skip whose WHOLE reason is a CONFIGURED_OFF key (the
    report's section 7, the agent area's sentence and the analyst's gap list all ask this)."""
    return state == "skipped" and isinstance(reason, str) and reason in CONFIGURED_OFF


_BUDGET_REASONS = ("time budget", "authorised time ends first")      # scanengine.run BUDGET_REASON, WINDOW_FIRST
_STAGE_REASONS = ("partial", "failed", "stopped", "skipped")
_FILE_REASONS = ("missing", "unreadable")


def _not_checked_reason(run_state, state, raw=None) -> str:
    """The sentence for an area that reads not (or partly) checked. A run in a state the coverage
    table does not know (unreadable, failed, ...) gave every area its own state: that one decides.
    Otherwise the area's: a step still `running` in a run no longer live was stopped; a done step
    whose file is missing or unreadable could not be read."""
    if run_state not in TABLE_STATES:
        return PLAIN_REASON[run_state if run_state in _STAGE_REASONS else "not checked"]
    if state == "running":
        return PLAIN_REASON["stopped"]
    if configured_off(state, raw):                     # NEXT 351: not part of this scan, never "did not run"
        return CONFIGURED_OFF[raw]
    if state == "skipped" and isinstance(raw, str):
        for key in _BUDGET_REASONS:                    # NEXT 277: only the reason's fixed head is read, never its figures
            if raw.startswith(f"{key}:"):
                return PLAIN_REASON[key]
    if state in _STAGE_REASONS or state in _FILE_REASONS:
        return PLAIN_REASON[state]
    return PLAIN_REASON["not checked"]
