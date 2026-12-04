"""NEXT 466(a) (pen, 3 Dec; 458a final review P3): the /ui Analyst pipeline view printed a stage's
counts raw, including the keys scanengine/run.py COUNTS_NOT_SHOWN says no reader prints (give_up_stopped
rows, an address list...). It skips them now, as the run page and the report do; the list comes from
the server payload (meta.counts_not_shown, the one tuple in scanengine.run), never a copy in the JS.
Documentation addresses only; nothing here runs a scan."""
import re
from pathlib import Path

import ui_fixture
from app.feedview import FileMemo, snapshot
from app.manager import ScanManager
from scanengine.run import COUNTS_NOT_SHOWN
from test_web_ui import app, base, client, planted_full  # noqa: F401  (the app's own feed route, as test_web_ui builds it)

REPO = Path(__file__).resolve().parents[1]
PIPE = REPO / "app" / "static_analyst" / "pipeline" / "main.js"
FEED = REPO / "app" / "static" / "ui" / "feed.js"


def _snapshot(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    return snapshot(runs_root, run_dir.parent.name, run_dir.name, status,
                    memo=FileMemo(), sites_root=tmp_path / "sites")


def test_the_snapshot_payload_carries_the_one_tuple(tmp_path):
    snap = _snapshot(tmp_path)
    assert snap["meta"]["counts_not_shown"] == list(COUNTS_NOT_SHOWN)


def test_the_feed_route_carries_the_list(client, planted_full):
    snap = client.get(f"/api/runs/{ui_fixture.SITE}/{planted_full}/feed").json()
    assert snap["meta"]["counts_not_shown"] == list(COUNTS_NOT_SHOWN)


def test_the_feed_model_passes_the_list_on_loopback_only():
    feed = FEED.read_text(encoding="utf-8")
    # the page model takes the list from the snapshot's meta (the server), and only on loopback: LAN gets [] (no meta there)
    assert "counts_not_shown: (!lan && Array.isArray(snap.meta?.counts_not_shown))" in feed


def test_the_analyst_bundle_never_carries_a_key_of_its_own():
    js = PIPE.read_text(encoding="utf-8")
    assert "meta.counts_not_shown" in js                     # the view reads the server's list...
    assert "hiddenCounts" in js                              # ...and filters every count key through it
    for key in COUNTS_NOT_SHOWN:                             # no copy of the tuple in the pipeline script
        if key == "finished":                                # (the run's own "finished" word is not a count key)
            continue
        assert not re.search(rf"\b{re.escape(key)}\b", js), key
