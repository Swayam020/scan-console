"""NEXT 73: a run id RUN_ID_RE accepts but no folder can have (over 255 bytes, or Unicode digits
that make it so) is a 404 on every loopback run route, never a 500 from ENAMETOOLONG; and the
engine never makes one (`scan run` / `quickstart --run-id` take the same scanengine.run.run_id_ok)."""
from pathlib import Path

import pytest

from app import rundata
from scanengine.run import RUN_ID_MAX
from test_web_runs import DONE_ID, SITE, build, plant_run

LONG = "20261124_120000-" + "1" * 240                 # ASCII, 256 characters
WIDE = "2026112٤_120000-" + "१" * 100       # Unicode digits: 2-3 bytes each in UTF-8
TAILS = ["", "/status", "/files/x.json", "/report", "/report.pdf", "/cves.csv", "/findings",
         "/unclassified", "/analyst", "/analyst/status", "/hosts", "/hosts/x"]


@pytest.mark.parametrize("run_id", [LONG, WIDE])
def test_every_run_route_is_404_for_a_name_no_folder_can_have(tmp_path, monkeypatch, run_id):
    _app, _l, client = build(tmp_path, monkeypatch)
    plant_run(tmp_path / "runs", DONE_ID)
    for tail in TAILS:
        r = client.get(f"/runs/{SITE}/{run_id}{tail}")
        assert r.status_code == 404, (tail, r.status_code)


@pytest.mark.parametrize("run_id", [LONG, WIDE])
def test_a_token_bearing_post_is_404_too(tmp_path, monkeypatch, run_id):
    app, _l, client = build(tmp_path, monkeypatch)
    r = client.post(f"/runs/{SITE}/{run_id}/report", follow_redirects=False,
                    data={"token": app.state.console.token})
    assert r.status_code == 404


def test_the_cap_keeps_every_id_the_engine_makes():
    for rid in ("20261124_120000", "20261124_120000-1", "20261124_120000-" + "9" * 112):
        assert rundata.run_name_ok(SITE, rid), rid
    assert len("20261124_120000-" + "9" * 112) == RUN_ID_MAX
    assert not rundata.run_name_ok(SITE, "20261124_120000-" + "9" * 113)
    assert not rundata.run_name_ok(SITE, "2026112٤_120000")        # one Unicode digit
    root = Path("/runs")
    assert rundata.run_dir_for(root, SITE, LONG) is None
    assert rundata.run_dir_for(root, SITE, DONE_ID) == root / SITE / DONE_ID
