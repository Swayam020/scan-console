"""NEXT 379 console twins (the real feed.js, model.js and pages in node over a ui_fixture run, analyst and LAN shapes):
7. a positive known-exploited count is shown ahead of 'not checked' (a broken KB: kev rows, no dated CISA list); a zero
   count keeps the not-checked words
2. the lower-case not-checked words come from model.js alone (one constant), never hand-typed in a page
3. monitoring.js sig() changes when the KB does, so a KB that arrives later redraws the page"""
import json
import re
from pathlib import Path

import pytest
import ui_fixture
from test_l98_js_modules_parse import needs_node
from test_next354_final_node import SUMMARY, WORDS, ZERO_KEV, _node, _page, _ui_copy

from app.feedview import FileMemo, lan_view, snapshot
from app.manager import ScanManager

import subprocess

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
SHAPES = ["analyst", "lan"]


def _snaps(tmp_path, kev, kev_row):
    """A ui_fixture run whose KB's kev is `kev` (None: no CISA list) and whose first distro row is known-exploited or not."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    v = json.loads((run_dir / "vulns.json").read_text())
    v["knowledge_base"]["kev"] = kev
    first = next(r for r in v["vulns"] if r["confidence"] == "distro" and r["status"] == "vulnerable")
    for r in v["vulns"]:
        r["kev"] = kev_row if r is first else False
    (run_dir / "vulns.json").write_text(json.dumps(v))
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    end = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=tmp_path / "sites")
    return {"analyst": json.loads(json.dumps(end)), "lan": json.loads(json.dumps(lan_view(end)))}


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("page", ["reports", "monitoring", "history", "fix"])
def test_a_positive_count_is_shown_ahead_of_not_checked(tmp_path, page, shape):
    broken = _page(tmp_path / "b", page, _snaps(tmp_path / "b", None, True)[shape], shape)
    assert WORDS not in broken["html"], broken["text"]
    zero = _page(tmp_path / "z", page, _snaps(tmp_path / "z", None, False)[shape], shape)
    assert WORDS in zero["html"] and not ZERO_KEV.search(zero["text"]), zero["text"]


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
def test_the_vulnerabilities_card_shows_a_positive_count_ahead_of_not_checked(tmp_path, shape):
    def card(sub, kev_row):
        snap = _snaps(tmp_path / sub, None, kev_row)[shape]
        root = _ui_copy(tmp_path / sub)
        (tmp_path / sub / "h.mjs").write_text(SUMMARY)
        path, env = _node()
        r = subprocess.run([path, str(tmp_path / sub / "h.mjs"), root.as_uri(), json.dumps({"snap": snap})],
                           capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr[-2000:]
        out = json.loads(r.stdout.strip().splitlines()[-1])
        return out["kev"], out["html"].split('class="panel vn-kevcard"')[1].split("</section>")[0]
    n, broken = card("b", True)
    assert n and WORDS not in broken and f'<span class="n">{n}</span>' in broken, broken
    _, zero = card("z", False)
    assert WORDS in zero, zero


def test_model_js_has_one_lower_case_form_and_the_kev_gate():
    model = (UI / "model.js").read_text()
    assert "export const KEV_MISSING_LOWER = KEV_MISSING_WORDS" in model
    assert "export const kevNotChecked = " in model


def test_no_page_hand_types_the_not_checked_words():
    hand = []
    for path in [*UI.glob("*.js"), *(UI / "pages").glob("*.js")]:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if "CISA known-exploited list loaded" in line and not (path.name == "model.js" and "KEV_MISSING_WORDS = " in line):
                hand.append(f"{path.name}:{n}")
    assert hand == [], hand


def test_every_page_gate_uses_kev_not_checked():
    """A page's not-checked gate reads the count too (kevNotChecked), never kevListMissing alone."""
    bare = []
    for path in (UI / "pages").glob("*.js"):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if re.search(r"\bkevOff\w*\s*[:=].*kevListMissing\(", line):
                bare.append(f"{path.name}:{n}")
    frame = (UI / "frame.js").read_text()
    bare += [f"frame.js:{n}" for n, line in enumerate(frame.splitlines(), 1) if re.search(r"\bkevOff\s*=.*kevListMissing\(", line)]
    assert bare == [], bare


def test_monitoring_sig_reads_the_knowledge_base():
    src = (UI / "pages" / "monitoring.js").read_text()
    sig = next(line for line in src.splitlines() if "const sig = () =>" in line)
    assert "feed.meta.knowledge_base" in sig, sig
