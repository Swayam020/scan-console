"""NEXT 377 (357 product r2 item 4, pen pick A, 1 Dec): database-on-printer-maker fires on role printer or unknown with a
printer maker's network card. Those makers' cards also go in PCs and point-of-sale terminals (HP Inc., old Hewlett Packard,
Toshiba TEC, Zebra, Sharp), and no port shape separates such a PC with only a database port open from a printer with one,
so the rule no longer claims "the scan identified it as a printer": it states the card and says the device may be a
printer or a computer. Same id, same role_in, same match; a confirmed printer (515/9100) gets the same cautious words.
Vendors and addresses are generic (UNKNOWN-ENV-30N)."""
import re
from pathlib import Path

import pytest
import yaml

from test_next357_unflagged_services import CONFIG_RULES, RS, real, rule

ROOT = Path(__file__).resolve().parents[1]
TITLE = "Database port open to the scanner on a device with a printer maker's network card"


def test_title_states_the_card_not_a_printer():
    assert rule("database-on-printer-maker").title == TITLE


def test_action_says_the_card_is_also_in_pcs_and_pos_and_asks_what_the_device_is():
    a = rule("database-on-printer-maker").action
    assert "network card maker is a printer maker" in a
    assert "also built into PCs and point-of-sale terminals" in a
    assert "may be a printer or a computer" in a
    assert "confirm what it is and what is listening" in a
    assert "Open to the scanner means" in a and "restrict it by firewall to the hosts that use it" in a


def test_the_rule_claims_no_identification():
    r = rule("database-on-printer-maker")
    assert "identified" not in (r.title + r.action).lower()


def test_no_client_text_in_the_product_says_identified_as_a_printer_camera_or_recorder():
    """NEXT 387 (377 review N1, pen): the camera rule's words too."""
    hits = []
    for top in ("config", "scanengine", "app", "docs"):
        for p in (ROOT / top).rglob("*"):
            if p.is_file() and p.suffix in {".yml", ".yaml", ".py", ".js", ".html", ".md", ".json", ".txt"}:
                if re.search(r"identified (it )?as a (printer|camera|recorder)", p.read_text(encoding="utf-8", errors="replace")):
                    hits.append(str(p.relative_to(ROOT)))
    assert hits == []


def _printer_role_regexes():
    return [r.when["vendor_regex"] for r in RS.roles if r.role == "printer" and "vendor_regex" in r.when]


def test_the_role_printer_row_regex_equals_the_finding_and_the_fragile_printer_maker_regex():
    fragile = next(f for f in yaml.safe_load(CONFIG_RULES.read_text())["fragile"] if f["id"] == "printer-maker")
    role = _printer_role_regexes()
    assert len(role) == 1
    assert role[0] == rule("database-on-printer-maker").when["vendor_regex"] == fragile["when"]["vendor_regex"]


@pytest.mark.parametrize("vendor,ports,role", [
    ("HP Inc.", (1433,), "unknown"),                       # a PC with SMB, RDP and SSH closed
    ("Hewlett Packard", (3306,), "unknown"),               # an old pre-split card
    ("Toshiba Tec Corporation", (1433,), "unknown"),       # a point-of-sale terminal with a local SQL
    ("Zebra Technologies Inc", (5432,), "unknown"),
    ("Sharp Corporation", (27017,), "unknown"),
    ("Kyocera Document Solutions", (80, 3306), "unknown"),
    ("Canon Inc.", (9100, 1433), "printer"),               # a confirmed printer: raw printing
    ("Brother Industries", (515, 6379), "printer"),        # a confirmed printer: LPD
])
def test_every_printer_maker_card_fires_with_the_cautious_words(vendor, ports, role):
    d, found = real(ports, vendor)
    assert d["role"] == role
    f = found["database-on-printer-maker"]
    assert f["severity"] == "medium" and f["title"] == TITLE and "may be a printer or a computer" in f["action"]
