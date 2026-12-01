"""NEXT 387 (377 review N3, pen 1 Dec): database-on-camera-maker fires on role camera or unknown with a camera maker's
network card, and the card-only camera role (rules.yml) takes a Hikvision, Dahua or Axis card whatever ports are open, so
a recorder or a PC running video software reads as a camera. Like 377, the words state the card and say the device may
be a camera, a recorder or a computer; they never say the scan identified it. Same id, role_in, match and severity; a
confirmed camera (RTSP 554) gets the same words. Vendors and addresses are generic (UNKNOWN-ENV-30N)."""
import pytest

from test_next357_unflagged_services import real, rule

TITLE = "Database port open to the scanner on a device with a camera maker's network card"


def test_title_states_the_card_not_a_camera():
    assert rule("database-on-camera-maker").title == TITLE


def test_action_says_the_card_is_also_in_recorders_and_pcs_and_asks_what_the_device_is():
    a = rule("database-on-camera-maker").action
    assert "network card maker is a camera maker" in a
    assert "also built into video recorders and the PCs that run them" in a
    assert "may be a camera, a recorder or a computer" in a
    assert "confirm what it is and what is listening" in a
    assert "Open to the scanner means" in a and "restrict it by firewall to the hosts that use it" in a


def test_the_rule_claims_no_identification():
    r = rule("database-on-camera-maker")
    assert "identified" not in (r.title + r.action).lower()


def test_the_maker_rules_read_alike():
    """One report can hold both: the printer and camera rules hedge the same way."""
    p, c = rule("database-on-printer-maker"), rule("database-on-camera-maker")
    assert p.title.replace("printer", "X") == c.title.replace("camera", "X")
    for r in (p, c):
        assert r.action.startswith("A database service port (SQL Server 1433, MySQL 3306, PostgreSQL 5432, Oracle 1521, "
                                   "MongoDB 27017 or Redis 6379) is open to the scanner on a device whose network card maker")
        assert r.action.endswith("If the service is not needed, stop it, otherwise restrict it by firewall to the hosts "
                                 "that use it.")


@pytest.mark.parametrize("vendor,ports,role", [
    ("Hikvision Digital Technology", (80, 6379), "camera"),   # camera by card
    ("Dahua Technology", (445, 1433), "camera"),              # camera by card on a PC-like port set
    ("Axis Communications AB", (1521,), "camera"),
    ("Milesight Technology", (554, 3306), "camera"),          # a confirmed camera: RTSP
    ("Bosch Security Systems", (554, 27017), "camera"),       # a confirmed camera: RTSP
    ("Vivotek Inc.", (80, 1433), "unknown"),
    ("Mobotix AG", (5432,), "unknown"),
    ("Raysharp Technology", (80, 1433), "unknown"),
])
def test_every_camera_maker_card_fires_with_the_cautious_words(vendor, ports, role):
    d, found = real(ports, vendor)
    assert d["role"] == role
    f = found["database-on-camera-maker"]
    assert f["severity"] == "medium" and f["title"] == TITLE and "may be a camera, a recorder or a computer" in f["action"]
