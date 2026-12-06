"""Display helpers shared by the pages: labels, lights and times. Presentation only: nothing
here opens a file, so a template can call any of it with the data it was handed."""
from datetime import datetime

from app.rundata import COMPLETE
from scanengine.estimate import duration_text
from scanengine.run import COUNTS_NOT_SHOWN, RunState, client_counts, left_out_labels
from scanengine.text import plural              # re-exported: templates use it as a filter

# A run goes running -> done | partial | stopped | interrupted; failed is the manager's word for an
# engine that died before it could write a final run.json (Task 3), and unreadable is its word for a
# run folder whose run.json it cannot parse at all (item 7: listed, never hidden). starting is never
# in a run.json: it is what the pages call a run this console launched whose engine has not written
# its folder yet, and imported is a harness run `scan import-harness` recorded (item 9: it has no
# stages of its own, so it can never claim a scan happened).
RUN_LABELS = {"starting": "Starting", "running": "Running", "done": "Done", "partial": "Partial",
              "stopped": "Stopped", "interrupted": "Interrupted", "failed": "Failed",
              "unreadable": "unreadable run", "imported": "Imported"}
# A stage goes queued -> running -> done, or ends skipped, failed or stopped part-way
# through (scanengine.run.STAGE_STATES).
STAGE_LABELS = {"queued": "Queued", "running": "Running", "done": "Done", "skipped": "Skipped",
                "partial": "Partial", "failed": "Failed", "stopped": "Stopped",
                # NEXT 205: not an engine state: the page's word for a stage a dead engine left `running` (web_runs._stage_rows)
                "interrupted": "Interrupted"}
# One light per state word: the two vocabularies share their names, so one map serves both.
# Grey covers what is neither progress nor a result worth colouring: queued, skipped, stopped by
# hand, interrupted by a restart. Green covers anything still working, including a run that has
# not written its folder yet. A partial run is amber, never the green light: it scanned something,
# and part of the network was never looked at.
LIGHTS = {"queued": "idle", "running": "busy", "starting": "busy", "done": "ok",
          "partial": "warn", "skipped": "idle", "failed": "bad", "stopped": "idle",
          "interrupted": "idle", "unreadable": "bad", "imported": "idle"}
# The counts a run row headlines: the run.json key, and the noun in the singular, because
# `plural` agrees it with the number it is printed beside ("1 device", "3 devices").
COUNT_LABELS = (("devices", "device"), ("findings", "finding"))
# M6b-win (the winreg stage's counts): the run.json keys in the words the run page prints beside
# the number — "access denied 2", never "failed_access_denied 2" — with the noun agreeing with
# the count ("approved host 1", "approved hosts 4"). This is that stage's vocabulary and no
# other stage's (r2 nit 10), so `counts_text` applies it only to the winreg row.
# app/static/app.js carries the same pairs, so the live row and the saved row say one thing.
WINREG_STAGE = "winreg"
COUNT_WORDS = {
    "approved": ("approved host", "approved hosts"),
    "attempted": ("host tried", "hosts tried"),
    "ok": ("host read", "hosts read"),
    "fragile_skipped": ("fragile host skipped", "fragile hosts skipped"),
    "not_windows": ("non-Windows host skipped", "non-Windows hosts skipped"),
    "not_tried": ("host not tried", "hosts not tried"),
    "remote_registry_started": ("remote registry started", "remote registries started"),
    "remote_registry_not_restored": ("remote registry not restored", "remote registries not restored"),
    "remote_registry_unknown": ("remote registry state unknown", "remote registry states unknown"),
    "failed_auth_failed": ("authentication failure", "authentication failures"),
    "failed_access_denied": ("access denied", "access denied"),
    "failed_no_remote_registry": ("remote registry absent", "remote registries absent"),
    "failed_smb_unreachable": ("SMB unreachable", "SMB unreachable"),
    "failed_timeout": ("timed out", "timed out"),
    "failed_other": ("other failure", "other failures"),
}
# scanengine.pipeline.POST_STAGES: advisory, and a failure there is not a failed scan.
POST_STAGES = ("analyst", "report")


def failed_stages(stages: dict | None) -> list[str]:
    """The scan stages a run.json body says failed, in its own order — the ones a `partial` run is
    partial for. The two advisory post stages are left out, as the engine leaves them out."""
    if not isinstance(stages, dict):
        return []
    return [name for name, stage in stages.items()
            if name not in POST_STAGES and isinstance(stage, dict)
            and stage.get("state") in ("failed", "partial")]


def run_notice(state: dict | None) -> dict:
    """The two keys an artefact page (the device table, one device, the findings) needs to say
    anything about the run it is showing, for a template to spread straight into its context.

    `run_finished` is whether this run is over at all: the states app/rundata.py COMPLETE lists, so
    a page cannot tell a reader a run is still being written when it has written all it ever will —
    a `partial` run finished and an import (`imported`, no stages of its own) finished too.
    `partial_failed` is the scan stages a `partial` run failed, which such a page names instead, in
    the same words the run page uses: the amber light alone does not say which part of the network
    was never looked at. Every other state — `running`, `stopped`, `interrupted`, a word from a
    newer engine — is one where the artefacts really may be incomplete, so those pages keep saying
    so."""
    word = state.get("state") if isinstance(state, dict) else None
    return {"run_finished": word in COMPLETE,
            "partial_failed": (failed_stages(state.get("stages")) if word == "partial" else []),
            # NEXT 277 (review 2cd2bf2c MINOR 2): the stages a time budget left out, each with why
            "partial_left_out": (left_out_labels(state.get("stages")) if word == "partial" else [])}


def run_label(state: str) -> str:
    """A run state as a word; a state from a newer engine is shown as it is."""
    return RUN_LABELS.get(state, state)


# NEXT 351: the run page's chip for a step the site's settings leave out (scanengine.area_words.configured_off); app.js
# CONFIGURED_LABEL is its twin (tests/test_next351_nosiem_words.py)
CONFIGURED_LABEL = "Not part of this scan"


def stage_label(state: str) -> str:
    """A stage state as a word, with the same rule for unknown states."""
    return STAGE_LABELS.get(state, state)


def light(state: str) -> str:
    """The `light-<name>` suffix for any state word; an unknown state stays grey."""
    return LIGHTS.get(state, "idle")


# The counts a stage prints only when they say something: each of these names what a stage lost or
# could not read (the parsers' unparsed lines, a tool's dropped or rejected records, the rules it
# would not run), so a zero is what every healthy stage has to report and is not worth the row.
QUIET_COUNTS = ("unparsed", "errors", "dropped", "rule_errors")


# the two times each stage records (scanengine.estimate, Z0): read as times, not as "estimate s 120"
# run.json keeps these; the run page does not print them. auto_fragile_fallback is an address
# list (Z3): the page prints auto_fragile_fallback_count instead; estimate_extra_error (Z4) is the
# estimate's fallback reason
HIDDEN_COUNTS = COUNTS_NOT_SHOWN                 # scanengine.run: shared with the client report
TIME_COUNTS = {"estimate_s": "estimate", "actual_s": "took"}


def counts_text(counts: dict | None, stage: str | None = None) -> str:
    """One stage's own counts as the run page's stage table prints them: "live 3 · ports 2", with
    the run.json key spoken as words ("rule errors 2", not "rule_errors 2", "arp_scan" as it is
    called) and a zero of the loss kinds left out. `stage` names the row: only the winreg row
    speaks COUNT_WORDS, so another stage's `ok` keeps its own name. run.json is never rewritten:
    this is how a console reads a count, not what the engine records."""
    parts = []
    for key, value in client_counts(counts or {}).items():     # NEXT 335: `checks` in place of the raw result lines
        if key in HIDDEN_COUNTS or (not value and key.endswith(QUIET_COUNTS)):
            continue
        if key in TIME_COUNTS and isinstance(value, (int, float)) and not isinstance(value, bool):
            parts.append(f"{TIME_COUNTS[key]} {duration_text(value)}")
            continue
        pair = COUNT_WORDS.get(key) if stage == WINREG_STAGE else None
        parts.append(f"{(pair[0] if value == 1 else pair[1])} {value}" if pair
                     else f"{key.replace('_', ' ')} {value}")
    return " · ".join(parts)


def counts_line(counts: dict | None) -> str:
    """A stage's headline numbers for a run row: "3 devices · 2 findings". Every noun is agreed
    with the number beside it, so a scan that saw one host never reads as "1 devices"."""
    if not counts:
        return ""
    parts = [plural(counts[key], label) for key, label in COUNT_LABELS
             if counts.get(key) is not None]
    if counts.get("rule_errors"):        # zero rule errors is not a fact worth the space
        parts.append(plural(counts["rule_errors"], "rule error"))
    return " · ".join(parts)


def day_label(iso: str, now: datetime | None = None) -> str:
    """Today, Yesterday, 3 Nov, or 3 Nov 2025 for other years."""
    dt, now = datetime.fromisoformat(iso), now or datetime.now()
    days = (now.date() - dt.date()).days
    if days == 0:
        return "Today"
    if days == 1:
        return "Yesterday"
    return f"{dt.day} {dt:%b}" if dt.year == now.year else f"{dt.day} {dt:%b %Y}"


def clock(iso: str) -> str:
    return f"{datetime.fromisoformat(iso):%H:%M}"


def when(iso: str | None, now: datetime | None = None) -> str:
    """2026-11-12T14:50:00+05:30 -> Today, 14:50 (or Yesterday, 5 Nov, 5 Nov 2025)."""
    return f"{day_label(iso, now)}, {clock(iso)}" if iso else ""


def exact(iso: str | None) -> str:
    """The full timestamp, for hover titles: 5 Nov 2026, 14:48:20."""
    if not iso:
        return ""
    dt = datetime.fromisoformat(iso)
    return f"{dt.day} {dt:%b %Y}, {dt:%H:%M:%S}"


def took(run: RunState) -> str:
    """How long a finished run took; "" while it is still going."""
    if not run.finished:
        return ""
    secs = int((datetime.fromisoformat(run.finished) - datetime.fromisoformat(run.started))
               .total_seconds())
    return f"{secs} s" if secs < 90 else f"{secs // 60} min {secs % 60} s"
