"""NEXT 252 (engine part) + NEXT 263 (pen 30 Nov): vuln_totals carries the engine's own 'likely' count, through tier(), and no
longer 'not_confirmed' (it counted banner rows in the headline, which tier() reads possible: always 0). The same key in
STAGE_TOTALS, LAN_TOTALS (xhigh: safety-reviewer) and model.totals; the console's tiers read likely = T.likely, confirmed =
matches - likely. Needed before HV-BUILD-LIKELY-30N's product-build rows make likely real. An older snapshot whose totals carry
no 'likely' key reads likely 0 when its matches are known, never "—" or an error.
Synthetic data only: RFC 5737 addresses, made-up CVE ids."""
import json

import pytest

import ui_fixture
from app import feedview
from scanengine import vulns
from scanengine.report_vulns import summary_point, tier, vuln_totals
from test_feedview_lan import _snap_of
from test_uip_a3_one_stop_source_node import UI, _node

DEV = "192.0.2.10"


def _row(cve, confidence, status="vulnerable", **kw):
    return {"device": DEV, "port": 443, "cve": cve, "cvss": 7.5, "kev": False, "epss": None,
            "confidence": confidence, "status": status, "source": "oval", **kw}


CONFIRMED = _row("CVE-2099-6301", "distro")
LIKELY = _row("CVE-2099-6302", "product-build", source="vmsa")       # hvcheck 5e's likely row
POSSIBLE = _row("CVE-2099-6303", "banner", "possible, version banner only")


# --- the engine --------------------------------------------------------------------------------------------------------

def test_vuln_totals_counts_likely_through_tier_and_has_no_not_confirmed():
    assert [tier(r) for r in (CONFIRMED, LIKELY, POSSIBLE)] == ["confirmed", "likely", "possible"]
    t = vuln_totals([CONFIRMED, LIKELY, POSSIBLE], [{"id": DEV}], [])
    assert (t["matches"], t["likely"], t["possible"]) == (2, 1, 1)
    assert "not_confirmed" not in t


def test_likely_sits_where_not_confirmed_sat():
    assert list(vuln_totals([], [], None)) == ["devices_found", "devices_matched", "matches", "cves", "kev", "likely",
                                               "by_severity", "possible", "possible_kev", "ruled_out"]
    assert vuln_totals([], [], None)["likely"] == 0


def test_the_vulns_stage_records_likely_not_not_confirmed():
    assert vulns.STAGE_TOTALS == ("matches", "kev", "likely", "possible", "ruled_out")


def test_the_lan_view_sends_likely_and_never_not_confirmed():
    assert "likely" in feedview.LAN_TOTALS and "not_confirmed" not in feedview.LAN_TOTALS
    assert set(feedview.LAN_TOTALS) == {*feedview.TOTALS_KEYS, "findings"}


def test_the_report_has_no_banner_count_left():
    from scanengine import report_vulns
    import inspect
    src = inspect.getsource(report_vulns)
    assert "not_confirmed" not in src and '"banner": totals' not in src
    point = summary_point({"status": "done", "shown": 1, "devices": 1, "kev": 0, "banner": 2})
    assert "service banners" not in point          # an older context's 'banner' key never comes back as words


# --- a run on disk: both snapshot shapes -------------------------------------------------------------------------------

def _plant(tmp_path, rows):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    doc = json.loads((run_dir / "vulns.json").read_text())
    doc["vulns"] = rows
    (run_dir / "vulns.json").write_text(json.dumps(doc))
    return run_dir


@pytest.mark.parametrize("lan", [False, True])
def test_a_snapshot_carries_the_likely_count(tmp_path, lan):
    run_dir = _plant(tmp_path, [CONFIRMED, LIKELY, POSSIBLE])
    t = _snap_of(run_dir, lan=lan)["totals"]
    assert (t["matches"], t["likely"]) == (2, 1) and "not_confirmed" not in t


@pytest.mark.parametrize("lan", [False, True])
def test_an_older_run_with_no_likely_anywhere_reads_likely_0(tmp_path, lan):
    run_dir = _plant(tmp_path, [CONFIRMED, POSSIBLE])               # a vulns.json written before 'likely' existed
    assert "likely" not in (run_dir / "vulns.json").read_text()
    t = _snap_of(run_dir, lan=lan)["totals"]
    assert t["likely"] == 0 and t["matches"] == 1


# --- the console -------------------------------------------------------------------------------------------------------

def _totals(T):
    src = f"""(async () => {{
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const m = await import({json.dumps((UI / 'model.js').as_uri())});
const t = m.totals({{ totals: {json.dumps(T)}, devices: new Map(), coverage: {{}} }});
console.log(JSON.stringify({{ likely: t.likely === undefined ? 'undefined' : t.likely, nc: 'notConfirmed' in t }}));
}})();"""
    return _node(src)


def test_model_totals_reads_likely():
    assert _totals({"matches": 5, "likely": 2}) == {"likely": 2, "nc": False}


def test_an_older_snapshot_with_no_likely_key_reads_likely_0_when_matches_are_known():
    assert _totals({"matches": 5, "not_confirmed": 0}) == {"likely": 0, "nc": False}
    assert _totals({"matches": 0}) == {"likely": 0, "nc": False}


def test_no_matches_figure_keeps_likely_unknown():
    assert _totals({}) == {"likely": None, "nc": False}
    assert _totals({"matches": None, "likely": None}) == {"likely": None, "nc": False}
    assert _totals({"matches": 5, "likely": "2"}) == {"likely": None, "nc": False}    # num(): a non-number never prints


def test_the_vulns_page_tiers_read_the_engines_likely():
    js = (UI / "pages" / "vulns.js").read_text()
    assert ("confirmed: T.matches != null && T.likely != null ? T.matches - T.likely : null, likely: T.likely, "
            "possible: T.possible") in js
    assert "notConfirmed" not in js and "not_confirmed" not in js and "NEXT 263" not in js


def test_no_console_or_template_reads_the_old_key():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for path in [*(root / "app").rglob("*.js"), *(root / "app").rglob("*.py"), *(root / "app").rglob("*.html"),
                 *(root / "scanengine").rglob("*.py"), *(root / "scanengine" / "templates").rglob("*")]:
        if path.is_file():
            text = path.read_text(errors="ignore")
            assert "not_confirmed" not in text and "notConfirmed" not in text, path
