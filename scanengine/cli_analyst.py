"""`scan analyst`: AI notes beside a run.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


from datetime import datetime
from pathlib import Path

from scanengine import analyst, report
from scanengine.run import RunState


def cmd_analyst(args) -> int:
    from scanengine.analyst_validate import AnalystError
    run_dir = Path(args.run_dir)
    name, error = _run_site(run_dir, RunState.load(run_dir), args.site)
    if error:
        return _refused(error)
    # the slow writer of the five: a model call sits between the read of the run and the write of
    # its notes, which is exactly the room a purge needs to take a file out from under it.
    lock, error = _site_lock(run_dir.parent)
    if error:
        return _refused(error)
    try:
        try:
            analyst.run_analyst(run_dir, load_site(name), datetime.now().astimezone())
        except (AnalystError, report.ReportError) as exc:
            return _refused(str(exc))
        print(run_dir / "analyst.md")
        return 0
    finally:
        lock.release()


# NEXT 520: bound after the definitions above (not at the top) so this module can be imported
# directly; scanengine.cli imports it at the end of its own load (circular-import safe).
from scanengine.cli import _refused, _run_site, _site_lock, load_site
