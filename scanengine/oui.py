"""MAC vendor lookup from the IEEE MA-L registry (oui.csv). `scan update-oui` downloads it."""
import csv
import os
from pathlib import Path

DEFAULT_OUI = Path.home() / ".local" / "share" / "scan-console" / "oui.csv"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
# The real IEEE MA-L registry has well over 30,000 rows. A file under this floor is a truncated
# download, an error page or the wrong registry (MA-M/MA-S/CID), and installing it would silently
# turn most vendors into "Unknown vendor" and the doctor green, so `import_table` refuses it.
MIN_MAL_ROWS = 10000
PRIVATE = "Private MAC (randomized)"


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
    """Validate `src` as the IEEE MA-L csv and install it atomically at DEFAULT_OUI (tmp +
    os.replace). A refused file leaves any existing table untouched. Returns the vendor count."""
    floor = MIN_MAL_ROWS if floor is None else floor
    try:
        count = len(load_oui(Path(src))) if Path(src).is_file() else None
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise OuiImportError(f"cannot read {src}: {e}") from None
    if count is None:
        raise OuiImportError(f"{src} is not a file")
    if count == 0:
        raise OuiImportError(f"{src} has no MA-L rows: not the IEEE oui.csv; kept the old table")
    if count < floor:
        raise OuiImportError(f"{src} has only {count} MA-L rows, under the {floor} a real IEEE "
                             f"oui.csv has: truncated or wrong file; kept the old table")
    DEFAULT_OUI.parent.mkdir(parents=True, exist_ok=True)
    tmp = DEFAULT_OUI.with_suffix(".tmp")
    tmp.write_bytes(Path(src).read_bytes())
    os.replace(tmp, DEFAULT_OUI)
    return count
