"""The running step of a scan, as the Scanning card and the run page show it (P2 spec §7.4).

`progress_fields(status, run_dir, now=…)` reads a status dict (`ScanManager.status`'s shape: `stages`
maps a stage name to `{state, started, counts}`) and gives three fields:
- `step_name`: the running stage's plain words from the P1 feed's STAGE_CATALOG; None for a stage the
  catalogue does not know, or when no stage is running (between two stages).
- `step_pct`: that stage's own estimate as a whole percent, min(elapsed / estimate_s, 0.95), from its
  `counts.estimate_s` (scanengine/pipeline.py) and its `started` stamp; elapsed is never below 0, and
  the figure is the highest this process has shown for that (run, stage), so a clock that steps back
  never lowers it. None without a positive, finite number for the estimate (a bool is no number) or
  a readable `started`. Never 100 %: the cap. A whole-run percent is not given (no fixed denominator).
- `step_over`: True once elapsed >= estimate_s, so the page can say the step is taking longer than
  estimated instead of a 95 % that never moves.

It never raises: any shape it does not expect gives the nulls (step_over False)."""
import math
import threading
import time
from datetime import datetime
from pathlib import Path


CAP = 0.95
NULLS = {"step_name": None, "step_pct": None, "step_over": False}

# (run_dir, stage) -> the highest percent shown; only the latest run's entries are kept
_SHOWN: dict[tuple[str, str], int] = {}
_SHOWN_LOCK = threading.Lock()


def progress_fields(status, run_dir: Path, *, now: float | None = None) -> dict:
    """`{step_name, step_pct, step_over}` of the running stage in `status`; never raises."""
    try:
        return _fields(status, str(run_dir), time.time() if now is None else now)
    except Exception:                      # noqa: BLE001 — a progress line must never break a poll
        return dict(NULLS)


def _fields(status, run_key: str, now) -> dict:
    stages = status.get("stages") if isinstance(status, dict) else None
    if not isinstance(stages, dict):
        return dict(NULLS)
    running = next(((name, s) for name, s in stages.items()
                    if isinstance(name, str) and isinstance(s, dict) and s.get("state") == "running"), None)
    if running is None:
        return dict(NULLS)
    name, stage = running
    from app.feedview import STAGE_CATALOG     # here, not at import: feedview's imports reach the routes
    entry = STAGE_CATALOG.get(name)
    step_name = entry.get("plain") if isinstance(entry, dict) else None
    estimate, started = _estimate(stage.get("counts")), _timestamp(stage.get("started"))
    if estimate is None or started is None or not _number(now):
        return {**NULLS, "step_name": step_name}
    elapsed = max(0.0, now - started)
    pct = int(min(elapsed / estimate, CAP) * 100)
    return {"step_name": step_name, "step_pct": _shown(run_key, name, pct), "step_over": elapsed >= estimate}


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _estimate(counts) -> float | None:
    value = counts.get("estimate_s") if isinstance(counts, dict) else None
    return float(value) if _number(value) and value > 0 else None


def _timestamp(value) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.astimezone()).timestamp()   # naive: local time


def _shown(run_key: str, stage: str, pct: int) -> int:
    """The highest figure shown for (run, stage), this one included; other runs' entries dropped."""
    with _SHOWN_LOCK:
        if any(key[0] != run_key for key in _SHOWN):
            for key in [k for k in _SHOWN if k[0] != run_key]:
                del _SHOWN[key]
        top = max(pct, _SHOWN.get((run_key, stage), 0))
        _SHOWN[(run_key, stage)] = top
        return top
