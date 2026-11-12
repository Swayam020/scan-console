"""Record scan windows in the Wazuh triage baseline, so the daily triage reports the scan's
traffic as expected rather than as an incident."""
import os
from datetime import datetime
from pathlib import Path

DEFAULT = Path.home() / ".assistant" / "skills" / "wazuh-daily-triage" / "references" / "known-context.md"
HEADING = "## Authorized scan windows (scan-console)"


def _path(path: Path | None) -> Path:
    return path or Path(os.environ.get("SCAN_BASELINE_FILE", DEFAULT))


def path(path: Path | None = None) -> Path:
    """Where the baseline file would be written; cmd_run checks it is writable first."""
    return _path(path)


def append_start(run_id: str, scanner_ip: str | None, target_range: str, profile: str,
                 started: str, path: Path | None = None) -> None:
    f = _path(path)
    text = f.read_text() if f.exists() else ""
    if HEADING not in text:
        text = text.rstrip("\n") + f"\n\n{HEADING}\n\nTraffic from these sources in these windows is "\
               "an authorized scan: report it as expected, not as an incident.\n\n"
    when = datetime.fromisoformat(started).strftime("%Y-%m-%d %H:%M")
    text += f"- {when} IST · run {run_id} · source {scanner_ip} · {target_range} · profile {profile}\n"
    f.write_text(text)


def mark_end(run_id: str, finished: str, path: Path | None = None) -> None:
    f = _path(path)
    if not f.exists():
        return
    end = datetime.fromisoformat(finished).strftime("%H:%M")
    lines = [line + f" · finished {end}" if f"run {run_id} " in line and "finished" not in line else line
             for line in f.read_text().splitlines()]
    f.write_text("\n".join(lines) + "\n")
