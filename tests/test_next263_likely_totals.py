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
from test_l98_js_modules_parse import needs_node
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
console.log(JSON.stringify({{ likely: t.likely === undefined ? 'undefined' : t.likely, nc: 'notConfirmed' in t,
                              confirmed: t.confirmed === undefined ? 'undefined' : t.confirmed }}));
}})();"""
    return _node(src)


def test_model_totals_reads_likely_and_works_out_confirmed():
    assert _totals({"matches": 5, "likely": 2}) == {"likely": 2, "nc": False, "confirmed": 3}
    assert _totals({"matches": 3, "likely": 1}) == {"likely": 1, "nc": False, "confirmed": 2}
    assert _totals({"matches": 3, "likely": 3}) == {"likely": 3, "nc": False, "confirmed": 0}


def test_an_older_snapshot_with_no_likely_key_reads_likely_0_when_matches_are_known():
    assert _totals({"matches": 5, "not_confirmed": 0}) == {"likely": 0, "nc": False, "confirmed": 5}
    assert _totals({"matches": 0}) == {"likely": 0, "nc": False, "confirmed": 0}


def test_no_matches_figure_keeps_likely_and_confirmed_unknown():
    assert _totals({}) == {"likely": None, "nc": False, "confirmed": None}
    assert _totals({"matches": None, "likely": None}) == {"likely": None, "nc": False, "confirmed": None}
    assert _totals({"matches": 5, "likely": "2"}) == {"likely": None, "nc": False, "confirmed": None}   # num(): never prints


@pytest.mark.parametrize("T", [{"matches": 1, "likely": 3}, {"matches": 3, "likely": -1}])
def test_a_likely_out_of_range_reads_unknown_never_a_negative_confirmed(T):
    """Review 3b336c8f NIT-1: the engine never writes it (likely rows are a subset of the matches); a bad snapshot is "—"."""
    assert _totals(T) == {"likely": None, "nc": False, "confirmed": None}


def _summary(T):
    """vulns.js summaryData's tiers on a checked run whose totals are T (review 3b336c8f SHOULD-1: behaviour, not a grep)."""
    from test_none_checked_words_node import MODEL, TO_STATE, _js, shape
    state = {**shape("all"), "totals": {**shape("all")["totals"], **T}}
    state["coverage"]["services"] = {"state": "done", "word": "checked"}
    return _js(f"""
const M = await import({json.dumps(MODEL)});
const {{ summaryData }} = await import({json.dumps((UI / "pages/vulns.js").as_uri())});
{TO_STATE}
const feed = {{ state: toState({json.dumps(state)}) }};
const sd = summaryData({{ rows: [], possible: [], cves: [], prods: [] }}, feed, M);
console.log(JSON.stringify(sd.tier));
""")


@needs_node
def test_the_vulns_page_tiers_split_the_matches_by_the_engines_likely():
    assert _summary({"matches": 3, "likely": 1, "possible": 2}) == {"confirmed": 2, "likely": 1, "possible": 2}
    assert _summary({"matches": 3, "likely": 0, "possible": 0}) == {"confirmed": 3, "likely": 0, "possible": 0}


@needs_node
def test_the_vulns_page_tiers_read_unknown_on_a_bad_likely():
    assert _summary({"matches": 1, "likely": 3, "possible": 0}) == {"confirmed": None, "likely": None, "possible": 0}


def test_the_vulns_page_reads_confirmed_from_the_model():
    js = (UI / "pages" / "vulns.js").read_text()
    assert "confirmed: T.confirmed, likely: T.likely, possible: T.possible" in js
    assert "notConfirmed" not in js and "not_confirmed" not in js and "NEXT 263" not in js


def _reports(tmp_path, monkeypatch, likely, confirmed):
    import test_uip_reports_newest_held_node as rp
    old = "const totals = () => ({ devices: 6, matches: 3, likely: 1, confirmed: 2, "
    assert rp.HARNESS.count(old) == 1
    h = rp.HARNESS.replace(old, f"const totals = () => ({{ devices: 6, matches: 3, likely: {json.dumps(likely)}, "
                                f"confirmed: {json.dumps(confirmed)}, ")
    h = h.replace("const look = () => ({ ", "const look = () => ({ all: text(root2.innerHTML), ")
    monkeypatch.setattr(rp, "HARNESS", h)
    return rp.run_reports(tmp_path, runId="r1")["after"]["all"]


@needs_node
def test_the_reports_page_says_confirmed_only_of_the_confirmed_rows(tmp_path, monkeypatch):
    """Review 3b336c8f MUST-1: likely 1 of 3 prints "2 confirmed", never every match (the LAN client gets this page too)."""
    text = _reports(tmp_path, monkeypatch, 1, 2)
    assert "2 confirmed from the operating system vendor's security data" in text and "3 confirmed" not in text, text


@needs_node
def test_the_reports_page_prints_a_dash_when_confirmed_is_unknown(tmp_path, monkeypatch):
    text = _reports(tmp_path, monkeypatch, None, None)
    assert "— confirmed from the operating system vendor's security data" in text and "3 confirmed" not in text, text


def test_the_reports_page_reads_confirmed_from_the_model():
    js = (UI / "pages" / "reports.js").read_text()
    assert "sure: t.confirmed" in js and "sure: rows" not in js and "likely is NEXT 263" not in js


def test_the_home_comment_no_longer_speaks_of_a_not_confirmed_subset():
    js = (UI / "pages" / "home.js").read_text()
    assert "not-confirmed count is a SUBSET" not in js


# --- review 3b336c8f SHOULD-1: the engine's split on a real mix of rows ----------------------------------------------------

def test_vuln_totals_on_a_mix_of_tiers():
    from scanengine.vulnkb.model import NOFIX, RULED_OUT
    rows = [_row("CVE-2099-6311", "distro", NOFIX),                                # confirmed, no fix released
            _row("CVE-2099-6312", "product-build", source="vmsa", kev=True),       # likely, known exploited
            _row("CVE-2099-6313", "banner", "possible, version banner only", kev=True),   # possible, known exploited
            _row("CVE-2099-6314", "distro"),                                        # confirmed
            _row("CVE-2099-6315", "distro", RULED_OUT, kev=True)]                  # ruled out by its status
    t = vuln_totals(rows, [{"id": DEV}], [])
    assert (t["matches"], t["likely"], t["possible"], t["possible_kev"], t["kev"], t["ruled_out"]) == (3, 1, 1, 1, 1, 1)
    assert t["matches"] - t["likely"] == 2


def test_no_console_or_template_reads_the_old_key():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for path in [*(root / "app").rglob("*.js"), *(root / "app").rglob("*.py"), *(root / "app").rglob("*.html"),
                 *(root / "scanengine").rglob("*.py"), *(root / "scanengine" / "templates").rglob("*")]:
        if path.is_file():
            text = path.read_text(errors="ignore")
            assert "not_confirmed" not in text and "notConfirmed" not in text, path
