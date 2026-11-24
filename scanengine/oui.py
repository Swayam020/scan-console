"""MAC vendor lookup from the IEEE MA-L registry (oui.csv). `scan update-oui` downloads it."""
import csv
import io
import os
import tempfile
from pathlib import Path

DEFAULT_OUI = Path.home() / ".local" / "share" / "scan-console" / "oui.csv"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
# The real IEEE MA-L registry has well over 30,000 rows. A file under this floor is a truncated
# download, an error page or the wrong registry (MA-M/MA-S/CID), and installing it would silently
# turn most vendors into "Unknown vendor" and the doctor green, so `import_table` refuses it.
MIN_MAL_ROWS = 10000
# The one fix line every "no / old vendor table" message ends with: online, or offline by hand.
FIX = "scan update-oui (online) or scan import-oui FILE (offline)"
PRIVATE = "Private MAC (randomized)"


def _parse(text: str) -> dict[str, str]:
    return {row[1].upper(): row[2] for row in csv.reader(io.StringIO(text, newline=""))
            if len(row) > 2 and row[0] == "MA-L"}


def load_oui(path: Path = DEFAULT_OUI) -> dict[str, str]:
    if not path.exists():
        return {}
    with open(path, newline="", encoding="utf-8") as f:
        return {row[1].upper(): row[2] for row in csv.reader(f)
                if len(row) > 2 and row[0] == "MA-L"}


def vendor(mac: str, table: dict[str, str]) -> str:
    hexed = (mac or "").replace(":", "").replace("-", "").upper()
    if len(hexed) != 12:
        return ""
    if int(hexed[1], 16) & 2:      # locally administered bit: a randomized MAC
        return PRIVATE
    return table.get(hexed[:6], "Unknown vendor")


class OuiImportError(Exception):
    """A file `import_table` refused; the message is the one line the operator sees."""


def import_table(src: Path, floor: int | None = None) -> int:
    """Validate `src` as the IEEE MA-L csv and install it atomically at DEFAULT_OUI. The source is
    read once and the same bytes are validated and written (no check-then-copy gap). The table keeps
    the source's mtime, so the doctor's age check sees the file's real date. A refused file leaves
    any existing table untouched. Returns the vendor count."""
    src = Path(src)
    floor = MIN_MAL_ROWS if floor is None else floor
    kept = "; kept the old table" if DEFAULT_OUI.exists() else ""
    if not src.exists():
        raise OuiImportError(f"{src} does not exist")
    if not src.is_file():
        raise OuiImportError(f"{src} is not a file")
    try:
        st = src.stat()
        data = src.read_bytes()
        text = data.decode("utf-8")
        count = len(_parse(text))
    except OSError as e:
        raise OuiImportError(f"cannot read {src}: {e.strerror or e}") from None
    except (UnicodeDecodeError, csv.Error):
        raise OuiImportError(f"{src} is not UTF-8 csv text: not the IEEE oui.csv{kept}") from None
    if count == 0:
        raise OuiImportError(f"{src} has no MA-L rows: not the IEEE oui.csv{kept}")
    if count < floor:
        raise OuiImportError(f"{src} has only {count} MA-L rows, under the {floor} a real IEEE "
                             f"oui.csv has: truncated or wrong file{kept}")
    DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DEFAULT_OUI.parent, prefix=".oui-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, DEFAULT_OUI)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return count
