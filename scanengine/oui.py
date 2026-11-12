"""MAC vendor lookup from the IEEE MA-L registry (oui.csv). `scan update-oui` downloads it."""
import csv
from pathlib import Path

DEFAULT_OUI = Path.home() / ".local" / "share" / "scan-console" / "oui.csv"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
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
