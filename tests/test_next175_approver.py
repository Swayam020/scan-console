"""NEXT 175 (29 Nov, Swayam 14:24 "keep building"): Settings' "Approved by" on an engagement run. The loopback (analyst)
feed carries the engagement's approver, name and role only, never the email; the LAN (client view) feed carries no approver
at all, at any depth, so the client's Settings keeps "Not read" there (showing it on the LAN is Swayam's exposure call).
Checked on the feed functions and on the real routes of both apps. Synthetic data only (tests/ui_fixture.py's `lab` site,
approver "Ada Ray", CISO, ada@example.org; RFC 5737 addresses)."""
from __future__ import annotations

import json

import ui_fixture
from fastapi.testclient import TestClient

from app.feedview import LAN_ENGAGEMENT, lan_view
from app.main import create_app
from test_feedview import _snap

NAME, ROLE, EMAIL = "Ada Ray", "CISO", "ada@example.org"


def test_the_loopback_feed_names_the_approver_but_never_the_email(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    snap = _snap(tmp_path, run_dir)
    assert snap["engagement"]["approver"] == {"name": NAME, "role": ROLE}
    assert EMAIL not in json.dumps(snap)


def test_the_lan_snapshot_never_holds_the_approver(tmp_path):
    # review 0b2f0793 SHOULD 1: not even before lan_view strips it, so it never sits in the LAN instance's memory
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    snap = _snap(tmp_path, run_dir, lan=True)
    assert snap["engagement"]["from"] and "approver" not in snap["engagement"]
    assert NAME not in json.dumps(snap) and EMAIL not in json.dumps(snap)


def test_the_lan_copy_carries_no_approver_at_any_depth(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    lan = lan_view(_snap(tmp_path, run_dir, lan=True))
    assert set(lan["engagement"]) == {"id", "from", "to"} and lan["engagement"]["from"]   # the window still shows
    text = json.dumps(lan)
    assert "approver" not in text and NAME not in text and ROLE not in text and EMAIL not in text
    assert LAN_ENGAGEMENT == ("id", "from", "to")


def test_an_unreadable_engagement_carries_no_approver(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    eng = next((tmp_path / "sites" / ui_fixture.SITE / "engagements").glob("*.yml"))
    eng.write_text("not: [an engagement")
    snap = _snap(tmp_path, run_dir)
    assert snap["engagement"]["from"] is None and "approver" not in snap["engagement"]   # Settings: "Not read"


def _feeds(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    runs, sites = tmp_path / "runs", tmp_path / "sites"
    path = f"/api/runs/{ui_fixture.SITE}/{run_dir.name}/feed"
    loop = TestClient(create_app(runs, sites, port=8765), base_url="http://127.0.0.1:8765").get(path)
    lan_client = TestClient(create_app(runs, sites, lan_addr="192.0.2.50", lan_password="pw", port=8765),
                            base_url="http://192.0.2.50:8765")
    lan_client.auth = ("x", "pw")
    return loop, lan_client.get(path)


def test_the_routes_loopback_has_the_approver_and_lan_does_not(tmp_path):
    loop, lan = _feeds(tmp_path)
    assert loop.status_code == 200 and lan.status_code == 200
    assert loop.json()["engagement"]["approver"] == {"name": NAME, "role": ROLE} and EMAIL not in loop.text
    assert lan.json()["shape"] == "lan" and lan.json()["engagement"]["from"]
    assert "approver" not in lan.text and NAME not in lan.text and ROLE not in lan.text and EMAIL not in lan.text
