"""M4b Task 4: run_analyst end to end with a fake model, the `scan analyst` command and the
console's analyst button and page. No network: the model call is always a fake."""
import json
import time

import pytest
import yaml

from scanengine import analyst, cli
from scanengine.analyst_validate import AnalystError
from scanengine.site import load_site
from test_report_context import DEVICES, NOW, RUN_ID, plant
from test_report_context import make_site as make_report_site
from test_web_runs import DONE_ID, SITE, build, plant_run

GOOD = json.dumps({"summary": [{"text": "SMB signing is off on FILE01.", "cites": ["F:smb-unsigned"]}],
                   "chains": [], "priorities": [], "gaps": [], "rule_proposals": []})


def with_analyst(site_dir):
    cfg = yaml.safe_load((site_dir / "site.yml").read_text())
    cfg["analyst"] = {"url": "http://198.51.100.20:8888/v1", "model": "test/model"}
    (site_dir / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")


@pytest.fixture
def lab(tmp_path):
    d = make_report_site(tmp_path)
    with_analyst(d)
    return load_site("lab", root=tmp_path)


def fake_ask(raw=GOOD, seen=None):
    def ask(cfg, messages, **kw):
        if seen is not None:
            seen.append((cfg, messages))
        return raw
    return ask


def test_run_analyst_writes_json_and_markdown_beside_the_run(tmp_path, lab):
    run_dir = plant(tmp_path)
    seen = []
    result = analyst.run_analyst(run_dir, lab, NOW, ask=fake_ask(seen=seen),
                                 messages=lambda pack: [{"role": "user", "content": "x"}])
    saved = json.loads((run_dir / "analyst.json").read_text())
    assert saved["summary"][0]["cites"] == ["F:smb-unsigned"] and saved == result
    assert saved["meta"]["model"] == "test/model" and saved["meta"]["run_id"] == RUN_ID
    assert "the run's findings are the record" in (run_dir / "analyst.md").read_text()
    assert seen and seen[0][0] == lab.analyst


def test_an_unusable_answer_is_kept_raw_and_raised(tmp_path, lab):
    run_dir = plant(tmp_path)
    with pytest.raises(AnalystError):
        analyst.run_analyst(run_dir, lab, NOW, ask=fake_ask("not json"), messages=lambda p: [])
    assert (run_dir / "analyst.raw.txt").read_text() == "not json"
    assert not (run_dir / "analyst.json").exists()


def test_a_site_without_an_analyst_is_refused(tmp_path):
    make_report_site(tmp_path)
    with pytest.raises(AnalystError, match="no analyst configured"):
        analyst.run_analyst(plant(tmp_path), load_site("lab", root=tmp_path), NOW,
                            ask=fake_ask(), messages=lambda p: [])


# --- scan analyst ---------------------------------------------------------------------------------

def test_cli_analyst_writes_the_files(tmp_path, lab, monkeypatch, capsys):
    run_dir = plant(tmp_path)
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path))
    real = analyst.run_analyst
    monkeypatch.setattr(cli.analyst, "run_analyst",
                        lambda rd, site, now: real(rd, site, now, ask=fake_ask(), messages=lambda p: []))
    assert cli.main(["analyst", str(run_dir)]) == 0
    assert str(run_dir / "analyst.md") in capsys.readouterr().out


def test_cli_analyst_without_config_is_exit_2(tmp_path, monkeypatch, capsys):
    make_report_site(tmp_path)
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path))
    assert cli.main(["analyst", str(plant(tmp_path))]) == 2
    assert "no analyst configured" in capsys.readouterr().err


# --- console ---------------------------------------------------------------------------------------

ANALYSED = {"inventory.json": json.dumps(DEVICES),
            "findings.json": json.dumps({"findings": [{"rule": "smb-unsigned", "severity": "high",
                                                       "title": "SMB signing not required",
                                                       "action": "Sign.",
                                                       "devices": [{"id": "192.0.2.5", "name": "FILE01"}]}]})}


def console_with_analyst(tmp_path, monkeypatch, raw=GOOD):
    app, _l, client = build(tmp_path, monkeypatch)
    with_analyst(tmp_path / "sites" / SITE)
    run_dir = plant_run(tmp_path / "runs", DONE_ID, files=ANALYSED)
    real = analyst.run_analyst
    monkeypatch.setattr(analyst, "run_analyst",
                        lambda rd, site, now: real(rd, site, now, ask=fake_ask(raw), messages=lambda p: []))
    return app, client, run_dir


def wait_status(run_dir, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st = (run_dir / "analyst.status").read_text() if (run_dir / "analyst.status").exists() else ""
        if st and not st.startswith("running"):
            return st
        time.sleep(0.02)
    raise AssertionError("analyst never finished")


def test_console_post_needs_the_token(tmp_path, monkeypatch):
    _app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    assert client.post(f"/runs/{SITE}/{DONE_ID}/analyst", follow_redirects=False).status_code == 403


def test_console_runs_the_analyst_in_the_background_and_shows_the_page(tmp_path, monkeypatch):
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token},
                       follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == f"/runs/{SITE}/{DONE_ID}/analyst"
    assert wait_status(run_dir) == "done"
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert page.status_code == 200 and "the run's findings are the record" in page.text
    assert "test/model" not in page.text and "AI-generated" not in page.text   # no model on the page
    assert '<span class="cite">[F:' in page.text and "/findings" not in page.text   # cites are tags: the findings page went (458a)
    assert "SMB signing is off on FILE01." in page.text


def test_console_analyst_page_offers_start_and_no_notes_before_any_analysis(tmp_path, monkeypatch):
    # NEXT 458a (pen Q2): the analyst page is always there for a run on record; it carries the run page's old Start form
    _app, client, _run = console_with_analyst(tmp_path, monkeypatch)
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst")
    assert page.status_code == 200 and "Ask the analyst" in page.text and 'id="advisory"' not in page.text
    assert client.get(f"/runs/{SITE}/20261112_000000/analyst").status_code == 404   # a run with no record


def test_a_second_post_while_running_is_409(tmp_path, monkeypatch):
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    (run_dir / "analyst.status").write_text("running")
    resp = client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token},
                       follow_redirects=False)
    assert resp.status_code == 409


def test_a_failed_analysis_is_shown_on_the_analyst_page(tmp_path, monkeypatch):
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch, raw="not json")
    client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token})
    assert wait_status(run_dir).startswith("failed")
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert "the answer is not JSON" in page and "Ask the analyst" in page


def test_hostile_text_in_the_analysis_is_escaped(tmp_path, monkeypatch):
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    client.post(f"/runs/{SITE}/{DONE_ID}/analyst", data={"token": app.state.console.token})
    wait_status(run_dir)
    data = json.loads((run_dir / "analyst.json").read_text())
    data["summary"][0]["text"] = "<script>alert(1)</script>"            # as if it had slipped through
    (run_dir / "analyst.json").write_text(json.dumps(data))
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page


def test_the_analyst_status_endpoint_and_the_page_hook_let_the_page_refresh_itself(tmp_path, monkeypatch):
    """While the analyst works the analyst page polls a small status URL and reloads when it is done,
    instead of asking the reader to reload by hand."""
    app, client, run_dir = console_with_analyst(tmp_path, monkeypatch)
    assert client.get(f"/runs/{SITE}/{DONE_ID}/analyst/status").json() == {"status": None}
    (run_dir / "analyst.status").write_text("running")
    assert client.get(f"/runs/{SITE}/{DONE_ID}/analyst/status").json() == {"status": "running"}
    page = client.get(f"/runs/{SITE}/{DONE_ID}/analyst").text
    assert f'data-analyst-status-url="/runs/{SITE}/{DONE_ID}/analyst/status"' in page
    assert "Reload to check" not in page
