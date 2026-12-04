"""`scan update-oui` / `scan import-oui`.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


import http.client
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from scanengine import oui


def _user_agent() -> str:
    """The honest product name and version; never a browser's or curl's. No metadata, no version."""
    from importlib import metadata
    try:
        return f"scan-console/{metadata.version('scan-console')}"
    except metadata.PackageNotFoundError:
        return "scan-console"


def cmd_update_oui(args) -> int:
    """Download to a temp file beside the table, then install it through `oui.import_table`: the
    download passes exactly the checks `scan import-oui` does, and the old table survives any failure."""
    def fail(what: str) -> int:
        print(f"scan: update-oui failed: {what}; download oui.csv from {oui.OUI_URL} in a browser "
              f"and run `scan import-oui FILE`", file=sys.stderr)
        return 1
    req = urllib.request.Request(oui.OUI_URL, headers={"User-Agent": _user_agent()})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        return fail(f"HTTP {e.code}")
    except http.client.HTTPException as e:
        return fail(f"download interrupted ({type(e).__name__})")
    except OSError as e:           # URLError, timeouts, resets
        return fail(f"network error ({e})")
    tmp = None
    try:
        oui.DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=oui.DEFAULT_OUI.parent, prefix=".oui-dl-", suffix=".tmp")
        tmp = Path(name)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        n = oui.import_table(tmp)
    except oui.OuiImportError as e:
        print(f"scan: update-oui: the download was refused: {e}; or run `scan import-oui FILE`",
              file=sys.stderr)
        return 1
    except OSError as e:
        print(f"scan: update-oui: cannot write the table under {oui.DEFAULT_OUI.parent}: "
              f"{e.strerror or e}", file=sys.stderr)
        return 1
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    print(f"{n} vendors -> {oui.DEFAULT_OUI}")
    return 0


def cmd_import_oui(args) -> int:
    try:
        n = oui.import_table(Path(args.file))
    except oui.OuiImportError as e:
        print(f"scan: import-oui: {e}", file=sys.stderr)
        return 1
    print(f"{n} vendors -> {oui.DEFAULT_OUI}")
    return 0
