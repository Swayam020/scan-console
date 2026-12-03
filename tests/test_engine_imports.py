"""The engine's import graph: `scan report`, `scan rebuild` and `scan run` import these modules, and
none of them is a web page.

`scanengine/unclassified.py` and `scanengine/rulestats.py` used to reach across the line for
`app.web_hosts._role` (the old hosts page, removed 3 Dec with NEXT 458a), one of them inside a
function with a comment about an import cycle — and the cycle was real in one direction only:
`app.web_hosts` imported `app.rundata`, which imports this
module. The role rule now lives in `scanengine/roles.py`, which needs nothing but a device dict, so
the engine's readers of it import it at module level and the console imports the same function. What
that buys is pinned here, in a child process, because an import is a fact about a process: importing
the report, the statistics exporter and the unknown-role reader costs the engine no `app` package and
no web framework, so `scan report` on a host that has the engine and not the console still works.

A subprocess is the only way to see it: this suite has already imported the console, so an in-process
`sys.modules` answers yes to everything."""
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# one question per answer, so the line the test compares is three words long and says all three
CODE = ("import sys; import scanengine.report, scanengine.rulestats;"
        "import scanengine.unclassified, scanengine.roles;"
        "print('app' in sys.modules, 'fastapi' in sys.modules,"
        " sorted(m for m in list(sys.modules) if m.split('.')[0] in"
        " ('app', 'fastapi', 'starlette', 'uvicorn')))")


def test_the_engine_modules_import_with_no_console_and_no_web_framework():
    """A clean interpreter, the three modules an engine-side reader needs, and the answer: no `app`
    package, no `fastapi`, nothing from the console's family at all — and the import exits 0 rather
    than failing on one of them not being installed, which is the point of the whole exercise."""
    got = subprocess.run([sys.executable, "-c", CODE], cwd=REPO, capture_output=True, text=True,
                         env=dict(os.environ, PYTHONPATH=str(REPO)))
    assert got.returncode == 0, got.stderr
    assert got.stdout.splitlines()[0] == "False False []"


def test_the_unknowns_page_and_the_engine_ask_one_and_the_same_role_rule():
    """One rule, two readers: the unknowns page's rule (scanengine.unclassified) is the role layer's own function, so the
    count and the list cannot drift apart by one copy of the fallback (the hosts page's copy went, NEXT 458a)."""
    from scanengine import unclassified
    from scanengine.roles import role

    assert unclassified.device_role is role
    assert role({"role": "printer"}) == "printer"        # the run's own word, kept as written
    for junk in (None, "", ["linux"], 7):
        assert role({"role": junk}) == "unknown"         # a null, an empty word, a list, a number
    assert role({}) == "unknown"                         # an inventory written before roles existed
