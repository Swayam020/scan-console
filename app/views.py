"""Display helpers shared by the pages: labels, lights and times. Presentation only: nothing
here opens a file, so a template can call any of it with the data it was handed."""
from datetime import datetime

from scanengine.run import RunState

# A run goes running -> done | stopped | interrupted; failed is the manager's word for an engine
# that died before it could write a final run.json (Task 3). starting is never in a run.json: it is
# what the pages call a run this console launched whose engine has not written its folder yet.
RUN_LABELS = {"starting": "Starting", "running": "Running", "done": "Done", "stopped": "Stopped",
              "interrupted": "Interrupted", "failed": "Failed"}
# A stage goes queued -> running -> done, or ends skipped, failed or stopped part-way
# through (scanengine.run.STAGE_STATES).
STAGE_LABELS = {"queued": "Queued", "running": "Running", "done": "Done", "skipped": "Skipped",
                "failed": "Failed", "stopped": "Stopped"}
# One light per state word: the two vocabularies share their names, so one map serves both.
# Grey covers what is neither progress nor a result worth colouring: queued, skipped, stopped by
# hand, interrupted by a restart. Green covers anything still working, including a run that has
# not written its folder yet.
LIGHTS = {"queued": "idle", "running": "busy", "starting": "busy", "done": "ok",
          "skipped": "idle", "failed": "bad", "stopped": "idle", "interrupted": "idle"}
COUNT_LABELS = (("devices", "devices"), ("findings", "findings"))


def run_label(state: str) -> str:
    """A run state as a word; a state from a newer engine is shown as it is."""
    return RUN_LABELS.get(state, state)


def stage_label(state: str) -> str:
    """A stage state as a word, with the same rule for unknown states."""
    return STAGE_LABELS.get(state, state)


def light(state: str) -> str:
    """The `light-<name>` suffix for any state word; an unknown state stays grey."""
    return LIGHTS.get(state, "idle")


def counts_line(counts: dict | None) -> str:
    """A stage's headline numbers for a run row: "3 devices · 2 findings"."""
    if not counts:
        return ""
    parts = [f"{counts[key]} {label}" for key, label in COUNT_LABELS
             if counts.get(key) is not None]
    if counts.get("rule_errors"):        # zero rule errors is not a fact worth the space
        parts.append(f"{counts['rule_errors']} rule errors")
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
