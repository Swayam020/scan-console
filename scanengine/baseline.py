"""Record scan windows in the Wazuh triage baseline, so the daily triage reports the scan's
traffic as expected rather than as an incident."""
import os
from datetime import datetime
from pathlib import Path

HEADING = "## Authorized scan windows (scan-console)"
# Written under a window whenever the run includes the smb stage (NetExec).
SMB_ANON_NOTE = ("NetExec will attempt one anonymous (null-session) SMB login per host; "
                 "any resulting anonymous-logon alerts in this window are expected.")


def _path(path: Path | None) -> Path | None:
    """The site (or the caller) decides where the baseline lives; there is no product default."""
    if path is not None:
        return Path(path)
    env = os.environ.get("SCAN_BASELINE_FILE")
    return Path(env) if env else None


def path(path: Path | None = None) -> Path | None:
    """Where the baseline file would be written, or None if there is none; cmd_run checks it is
    writable first."""
    return _path(path)


def append_start(run_id: str, scanner_ip: str | None, target_range: str, profile: str,
                 started: str, *, tz_label: str, site: str = "",
                 path: Path | None = None, notes: list[str] | None = None) -> None:
    f = _path(path)
    if f is None:
        return                                    # no baseline file for this site: not an error
    text = f.read_text() if f.exists() else ""
    if HEADING not in text:
        text = text.rstrip("\n") + f"\n\n{HEADING}\n\nTraffic from these sources in these windows is "\
               "an authorized scan: report it as expected, not as an incident.\n\n"
    when = datetime.fromisoformat(started).strftime("%Y-%m-%d %H:%M")
    text += (f"- {when} {tz_label} · site {site} · run {run_id} · source {scanner_ip} · "
             f"{target_range} · profile {profile}\n")
    for note in notes or []:
        if note:
            text += f"  {note}\n"
    f.write_text(text)


def mark_end(run_id: str, finished: str, path: Path | None = None) -> None:
    f = _path(path)
    if f is None or not f.exists():
        return
    end = datetime.fromisoformat(finished).strftime("%H:%M")
    lines = [line + f" · finished {end}" if f"run {run_id} " in line and "finished" not in line else line
             for line in f.read_text().splitlines()]
    f.write_text("\n".join(lines) + "\n")
