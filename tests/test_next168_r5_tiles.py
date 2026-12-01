"""NEXT 168 R5 (NEXT 263 in the report; PLAN §2 "263, confirmed and likely"; RED list item 6): p4's tier tiles say the figures the
console says. Confirmed = matches - likely and Likely = likely, read from the engine's one count (report_vulns.vuln_totals), the
keys app/static/ui/model.js totals() reads; no second count from the rows. A row in vulns.json's `ruled_out` list is ruled out
whatever its own status says (vuln_totals already counts it so): before R5 a row there with no status, or another one, was a
Confirmed tile and a confirmed row on the host view while the console counted it ruled out.

Fixture addresses are RFC 5737 only."""
import json
import re
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_next168_r7c_stage_reason as r7c                           # noqa: E402
from test_l98_js_modules_parse import needs_node                       # noqa: E402
from test_none_checked_words_node import _js, TO_STATE                 # noqa: E402

from scanengine.report import render_main                              # noqa: E402
from test_cli import site  # noqa: E402,F401  (the fixture, for S1)

UI = Path(__file__).resolve().parent.parent / "app" / "static" / "ui"
BASE = {"device": "192.0.2.10", "port": 22, "product": "OpenSSH", "version": "8.9p1", "kev": False, "epss": 0.5}
CONFIRMED = {**BASE, "cve": "CVE-2024-6387", "cvss": 8.1, "severity": "high", "confidence": "distro", "status": "vulnerable"}
LIKELY = {**BASE, "port": 443, "product": "VMware ESXi", "cve": "CVE-2024-37085", "cvss": 6.8, "severity": "medium",
          "confidence": "product-build", "status": "vulnerable"}
POSSIBLE = {**BASE, "device": "192.0.2.11", "cve": "CVE-2023-48795", "cvss": 5.9, "severity": "medium", "confidence": "banner",
            "status": "vulnerable"}
RULED = {**BASE, "cve": "CVE-2023-38408", "cvss": 9.8, "severity": "critical", "confidence": "distro",
         "status": "fixed by distro backport"}
NO_STATUS = {k: v for k, v in {**RULED, "cve": "CVE-2021-41617", "cvss": 9.1}.items() if k != "status"}
OTHER_STATUS = {**RULED, "cve": "CVE-2020-15778", "cvss": 7.8, "status": "vulnerable"}


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def ctx_of(tmp_path, rows, ruled_out):
    return r7c.vulns_run(tmp_path, "done", {"vulns": rows, "ruled_out": ruled_out})


def tiles(page: str) -> dict:
    p4 = re.search(r'<section class="page" id="cves">(.*?)</section>', page, re.S).group(1)
    out = {}
    for big, name in re.findall(r'<div class="big[^"]*">([^<]*)</div><p class="note"><b>(\w[\w ]*)</b>', p4):
        out[name] = big.strip()
    return out


CASES = {"plain": ([CONFIRMED, LIKELY, POSSIBLE], [RULED]),
         "ruled-no-status": ([CONFIRMED, LIKELY, POSSIBLE], [RULED, NO_STATUS]),
         "ruled-other-status": ([CONFIRMED, POSSIBLE], [RULED, OTHER_STATUS]),
         "nothing-ruled": ([CONFIRMED, LIKELY], []),
         "only-likely": ([LIKELY], [NO_STATUS]),
         # r5b (review 455c096e SHOULD-1): a torn ruled_out entry naming a real row's device and CVE takes nothing from that row
         "same-cve-torn": ([CONFIRMED], [{**CONFIRMED, "status": "vulnerable"}])}


@pytest.mark.parametrize("case", CASES)
def test_the_tiles_are_the_engines_totals(tmp_path, case):
    rows, ruled = CASES[case]
    ctx = ctx_of(tmp_path, rows, ruled)
    T = ctx["vulns"]["totals"]
    got = tiles(render_main(ctx))
    assert got["Confirmed"] == str(T["matches"] - T["likely"])
    assert got["Likely"] == str(T["likely"])
    assert got["Possible"] == str(T["possible"])
    assert got["Ruled out"] == str(T["ruled_out"])


@pytest.mark.parametrize("row", [NO_STATUS, OTHER_STATUS], ids=["no-status", "other-status"])
def test_a_ruled_out_list_row_is_ruled_out_whatever_its_status(tmp_path, row):
    ctx = ctx_of(tmp_path, [CONFIRMED], [row])
    v = ctx["vulns"]
    assert v["tiers"]["confirmed"]["count"] == 1 and v["tiers"]["ruled_out"]["count"] == 1
    assert v["tiers"]["ruled_out"]["by_severity"]["critical" if row["cvss"] >= 9 else "high"] == 1
    host = next(h for h in v["hosts"]["rows"] if h["id"] == "192.0.2.10")
    assert host["counts"]["confirmed"] == 1 and host["counts"]["ruled_out"] == 1
    shown = [r["cve"] for s in host["services"] for r in s["rows"]]
    assert row["cve"] not in shown
    assert tiles(render_main(ctx))["Confirmed"] == "1"


@pytest.mark.parametrize("case", CASES)
def test_every_tier_tile_equals_its_bands(tmp_path, case):
    v = ctx_of(tmp_path, *CASES[case])["vulns"]
    tiles_ = v["tiles"]
    for name in ("confirmed", "likely", "possible", "ruled_out"):
        assert tiles_[name] == v["tiers"][name]["count"] == sum(v["tiers"][name]["by_severity"].values()), name


@needs_node
@pytest.mark.parametrize("case", CASES)
def test_report_and_console_say_the_same_figures(tmp_path, case):
    """RED item 6: the console's own totals() (model.js) over the same engine totals gives the report's tiles."""
    from app import feedview
    import test_report_context as t
    ctx = ctx_of(tmp_path, *CASES[case])
    status = json.loads((tmp_path / "runs" / t.SITE / t.RUN_ID / "run.json").read_text())
    # r5b (review 455c096e NIT-3): the console's own totals, as the LAN feed hands them to the page
    T = feedview.lan_view(feedview.snapshot(tmp_path / "runs", t.SITE, t.RUN_ID, status, lan=True, sites_root=tmp_path))["totals"]
    state = {"run": {"state": "done"}, "phase": {"live": False, "text": ""},
             "coverage": {"vulns": {"state": "done", "word": "checked"}, "ports": {"state": "done", "word": "checked"}},
             "totals": T, "findings": [], "notes": [], "devices": []}
    got = _js(f"""const model = await import({json.dumps((UI / "model.js").as_uri())});
{TO_STATE}
const t = model.totals(toState({json.dumps(state)}));
console.log(JSON.stringify({{confirmed: t.confirmed, likely: t.likely, possible: t.possible}}));""")
    page = tiles(render_main(ctx))
    assert (str(got["confirmed"]), str(got["likely"]), str(got["possible"])) \
        == (page["Confirmed"], page["Likely"], page["Possible"])


def test_the_tiles_print_the_tile_figures_not_a_second_count(tmp_path):
    """The template reads vulns.tiles (the engine totals), never the tier rows' own counts."""
    ctx = ctx_of(tmp_path, *CASES["plain"])
    ctx["vulns"]["tiles"] = {"confirmed": 41, "likely": 42, "possible": 43, "ruled_out": 44}
    got = tiles(render_main(ctx))
    assert (got["Confirmed"], got["Likely"], got["Possible"], got["Ruled out"]) == ("41", "42", "43", "44")


@pytest.mark.parametrize("matches,likely", [(2, 3), (2, -1), (None, 0), (2, None), (2, True), ("2", 1)])
def test_a_likely_out_of_range_reads_a_dash_as_the_console_does(matches, likely):
    from scanengine.report_vulns import _tiles
    t = _tiles({"matches": matches, "likely": likely, "possible": 1, "ruled_out": 0})
    assert t["confirmed"] is None and t["likely"] is None and t["possible"] == 1


def test_a_dash_tile_prints_a_dash(tmp_path):
    ctx = ctx_of(tmp_path, *CASES["plain"])
    ctx["vulns"]["tiles"] = {**ctx["vulns"]["tiles"], "confirmed": None, "likely": None}
    got = tiles(render_main(ctx))
    assert got["Confirmed"] == "—" and got["Likely"] == "—"


def test_a_real_row_keeps_its_place_beside_a_torn_entry_for_the_same_cve(tmp_path):
    """SHOULD-1: the headline, the tile and the host view still hold the confirmed row."""
    v = ctx_of(tmp_path, *CASES["same-cve-torn"])["vulns"]
    assert v["totals"]["matches"] == 1 and v["tiles"]["confirmed"] == 1 and v["tiles"]["ruled_out"] == 1
    host = next(h for h in v["hosts"]["rows"] if h["id"] == "192.0.2.10")
    assert [r["cve"] for s in host["services"] for r in s["rows"]] == ["CVE-2024-6387"]


def test_the_analyst_panel_and_the_csv_read_a_torn_ruled_out_row_as_ruled_out(tmp_path):
    """NIT-2: one helper (report_vulns.ruled_out_rows) for the report, the device CVE panel and the CSV export."""
    import csv
    import io
    from types import SimpleNamespace
    from app import web_hosts
    from scanengine import cli
    import test_report_context as t
    ctx_of(tmp_path, [CONFIRMED], [NO_STATUS, OTHER_STATUS])
    run_dir = tmp_path / "runs" / t.SITE / t.RUN_ID
    panel = web_hosts._cves(SimpleNamespace(dir=run_dir), "192.0.2.10", "all", "/x")
    tiers = {r["cve"]: r["tier"] for r in panel["rows"]}
    assert tiers == {"CVE-2024-6387": "confirmed", NO_STATUS["cve"]: "ruled_out", OTHER_STATUS["cve"]: "ruled_out"}
    text_, err = cli.cves_csv(run_dir)
    assert err is None
    rows = list(csv.DictReader(io.StringIO(text_)))
    col = next(c for c in rows[0] if c.lower() in ("tier", "verdict"))
    assert {r["cve"] if "cve" in r else r["CVE"]: r[col] for r in rows} == tiers


def test_a_torn_ruled_out_row_reads_not_recorded_in_the_annex(tmp_path):
    """NIT-1: no "None" where the row carries no release or fixed version."""
    from scanengine.report import render_annex
    annex = text(render_annex(ctx_of(tmp_path, [CONFIRMED], [NO_STATUS])))
    assert "None" not in annex
    assert "not recorded" in annex


def test_the_csv_keeps_a_torn_rows_own_status(tmp_path):
    """r5c (review fd5ef6d6 NIT-B): tier ruled out, status as the file said it."""
    import csv
    import io
    from scanengine import cli
    import test_report_context as t
    ctx_of(tmp_path, [CONFIRMED], [RULED, NO_STATUS, OTHER_STATUS])
    text_, _ = cli.cves_csv(tmp_path / "runs" / t.SITE / t.RUN_ID)
    rows = {r["cve"]: r for r in csv.DictReader(io.StringIO(text_))}
    assert rows[OTHER_STATUS["cve"]]["tier"] == "ruled_out" and rows[OTHER_STATUS["cve"]]["status"] == "vulnerable"
    assert rows[NO_STATUS["cve"]]["tier"] == "ruled_out" and rows[NO_STATUS["cve"]]["status"] == ""
    assert rows[RULED["cve"]]["status"] == "fixed by distro backport"
    assert rows[CONFIRMED["cve"]]["status"] == "vulnerable"


def test_a_row_with_neither_fix_field_reads_one_phrase(tmp_path):
    """r5c (NIT-A)."""
    from scanengine.report import render_annex
    annex = text(render_annex(ctx_of(tmp_path, [CONFIRMED], [NO_STATUS])))
    assert "fixed in a version not recorded" in annex and "release not recorded version not recorded" not in annex


def test_s1_a_versions_stopped_run_reads_the_same_on_report_and_console(tmp_path, monkeypatch, site):  # noqa: F811
    """NEXT 312 (pen 1 Dec): a run stopped during versions, then `scan rebuild`, gives the report the same Confirmed count as
    the console. The run is left with an unfinished host's file (an older run or a failed clean-up), and the CVE lookup is
    recorded: it writes one confirmed row per device it is given. Before 312 rebuild gave it both hosts and the report said
    2 while the console's NEXT 255 filter said 1. A vulns.json written by a rebuild before 312 is NEXT 318 (pen: not now)."""
    from app import feedview
    from scanengine import cli
    from scanengine.report import build_context
    from scanengine.site import load_site
    from scanengine.vulns import VulnsResult
    from test_cli import SITE
    from test_next312_rebuild_versions_stopped import A, B, _run, _stopped
    from test_report_context import NOW

    def lookup(run_dir, devices, store_path=None):
        rows = [{**CONFIRMED, "device": d["id"], "port": 22, "cve": f"CVE-2024-{6387 + i}"} for i, d in enumerate(devices)]
        (run_dir / "vulns.json").write_text(json.dumps({"vulns": rows, "ruled_out": []}))
        return VulnsResult("done", None, {"devices": len(devices)})
    monkeypatch.setattr(cli.vulns, "run_vulns", lookup)
    run = _run(site, tmp_path)
    _stopped(run, {A: "8.9p1", B: "7.4"}, finished=[A])
    assert cli.main(["rebuild", str(run)]) == 0
    assert [r["device"] for r in json.loads((run / "vulns.json").read_text())["vulns"]] == [A]
    ctx = build_context(run, load_site(SITE, root=tmp_path / "sites"), NOW)
    status = json.loads((run / "run.json").read_text())
    T = feedview.lan_view(feedview.snapshot(tmp_path / "runs", SITE, run.name, status, lan=True,
                                            sites_root=tmp_path / "sites"))["totals"]
    assert T["matches"] - T["likely"] == 1
    assert tiles(render_main(ctx)).get("Confirmed") == "1"


def test_a_row_with_one_fix_field_names_it_and_the_missing_one(tmp_path):
    """r5c (mutant R4): only the both-missing row reads the one phrase; a row with a release says which part is missing."""
    from scanengine.report import render_annex
    annex = text(render_annex(ctx_of(tmp_path, [CONFIRMED], [{**NO_STATUS, "release": "jammy"}])))
    assert "fixed in jammy version not recorded" in annex and "a version not recorded" not in annex
