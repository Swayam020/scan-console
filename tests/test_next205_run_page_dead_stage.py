"""SAFETY NEXT 205 (pen 29 Nov, SHOULD-2/3 of review 66edb7cf): a dead engine writes no end, so run.json keeps the stage it was on as
`running` while app/manager.py status() reads the run `interrupted`. The old run page's stage rows and track said "Running" with
the busy light and the animated bar for good (app.js stops polling an ended run), and the /runs list showed the run as running
(manager.history() had no interrupted read). Now an ended run's leftover `running` stage reads "Interrupted" (idle light, no bar)
on the page and in app.js's patch, and the list reads the run interrupted. Synthetic data only (ui_fixture, RFC 5737)."""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import ui_fixture
from app import views
from app.main import create_app

APP_JS = Path(__file__).resolve().parents[1] / "app" / "static" / "app.js"


@pytest.fixture
def client(tmp_path):
    base = tmp_path / ui_fixture.PLANTED_ROOT
    run = ui_fixture.plant(base, "interrupted")[0]
    return TestClient(create_app(base / "runs", base / "sites", port=8765), base_url="http://127.0.0.1:8765"), run


def test_safety_next205_the_planted_run_is_a_dead_engine_with_a_running_stage(client):
    c, run = client
    st = c.get(f"/runs/lab/{run.name}/status").json()
    assert st["state"] == "interrupted" and "running" in {s["state"] for s in st["stages"].values()}


def test_safety_next205_run_page_never_says_a_dead_runs_stage_is_running(client):
    c, run = client
    html = c.get(f"/runs/lab/{run.name}").text
    rows = re.findall(r'<tr data-stage="(\w+)">.*?light-(\w+)".*?<span class="state">([^<]*)</span>', html, re.S)
    track = re.findall(r'<li data-track-stage="(\w+)" data-state="(\w+)">', html)
    assert rows and track
    assert dict((n, (lt, w)) for n, lt, w in rows)["ports"] == ("idle", "Interrupted"), rows
    assert not any(w == "Running" or lt == "busy" for _, lt, w in rows), rows
    assert "running" not in {s for _, s in track} and ("ports", "interrupted") in track, track
    assert 'data-state="running"' not in html


def test_safety_next205_runs_list_reads_a_dead_engine_run_interrupted(client):
    c, run = client
    html = c.get("/runs").text
    row = re.search(rf'<tr data-state="(\w+)"[^>]*>(?:(?!</tr>).)*{run.name}', html, re.S)
    assert row and row.group(1) == "interrupted", html[:2000]
    assert "live-row" not in row.group(0)


def test_safety_next205_labels_and_app_js_patch():
    assert views.STAGE_LABELS["interrupted"] == "Interrupted" and views.light("interrupted") == "idle"
    js = APP_JS.read_text()
    assert 'interrupted: "Interrupted"' in js.split("const LIGHTS")[0]
    # an ended run's leftover running stage is patched as interrupted, never "Running" with the busy light
    assert ('const seen = (st) => (st && st.state === "running" && !LIVE.includes(status.state) ? {...st, state: "interrupted"} : st);'
            in js)
    assert "const shown = seen(stages[row.dataset.stage]);\n        if (shown) patch(row, shown);" in js
    assert "const stage = seen(stages[seg.dataset.trackStage]);" in js            # the track too
    assert 'const mine = Boolean(shown) && shown.state === "running"' in js       # no estimate on a dead stage


def test_safety_next205_interrupted_bar_is_drawn_as_a_stopped_one():
    """review S1: an interrupted stage's bar is full and red as a stopped one, never the empty bar of a step that never started."""
    css = (APP_JS.parent / "style.css").read_text()
    assert '.stage-bar[data-state="stopped"] i, .stage-bar[data-state="interrupted"] i { width: 100%; background: var(--bad); }' in css
