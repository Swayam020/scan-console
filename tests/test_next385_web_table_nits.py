"""NEXT 385 (363 product r1 nits, pen 1 Dec): Appendix C's web table. The "absent" stage note and a row hidden only by the
run's own auto-fragile set get tests; the host-text scrub also takes the line and paragraph separators, the word joiner and
invisible operators, the Arabic letter mark, the Mongolian vowel separator and the soft hyphen; a hand-edited URL that
cannot be split costs its own row, never the report; a stage reason names no file path on the scanner, in Appendix C and in
Appendix B alike. Made-up hosts on 192.0.2.x only."""
import json

from scanengine import report
from scanengine.report import build_context, render_annex
from scanengine.run import StageState
from test_next363_web_table import _row, _with_http
from test_report_context import NOW, STAGES
from test_report_render import annex_part, site  # noqa: F401  (fixtures)

SCRUBBED = "(a path on the scanner)"


def _c(run, site):
    return annex_part(render_annex(build_context(run, site, NOW)), "C")


def test_an_absent_web_stage_says_the_profile_has_no_web_step(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()]})
    raw = json.loads((run / "run.json").read_text())
    raw["stages"].pop("web")
    (run / "run.json").write_text(json.dumps(raw))
    ctx = build_context(run, site, NOW)
    assert ctx["appendix_web_services"]["state"] == "absent"
    ctx["appendix_web_services"]["rows"] = []
    c = annex_part(render_annex(ctx), "C")
    assert "this run's profile has no web step" in c and "No web service answered" not in c


def test_a_row_hidden_only_by_the_runs_auto_fragile_set(tmp_path, site):
    """192.0.2.9 is in no site list: the run's own auto-fragile classification alone drops its row."""
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row()], "192.0.2.9": [_row(80, "http://192.0.2.9:80")]},
                        web=StageState(state="done"), httpx=True)
    rows = [r["url"] for r in build_context(run, site, NOW)["appendix_web_services"]["rows"]]
    assert "http://192.0.2.9:80" in rows                                   # not fragile by the site: listed
    raw = json.loads((run / "run.json").read_text())
    raw["auto_fragile"] = {"192.0.2.9": {"signature": "ot-ics-ports", "why": "TCP 502 open"}}
    (run / "run.json").write_text(json.dumps(raw))
    rows = [r["url"] for r in build_context(run, site, NOW)["appendix_web_services"]["rows"]]
    assert rows == ["http://192.0.2.5:80"]


def test_separators_joiners_marks_and_the_soft_hyphen_are_scrubbed(tmp_path, site):
    title = "a b c⁠d؜e­f᠎g⁡h⁤i"
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(title=title, webserver="ng inx")]})
    row = build_context(run, site, NOW)["appendix_web_services"]["rows"][0]
    assert row["title"].replace(" ", "") == "abcdefghi" and row["server"].replace(" ", "") == "nginx"
    for ch in "  ⁠؜­᠎⁡⁤":
        assert ch not in row["title"]


def test_an_unsplittable_url_costs_its_row_not_the_report(tmp_path, site):
    run, _ = _with_http(tmp_path, {"192.0.2.5": [_row(url="http://[bad"), _row(443, "https://192.0.2.5:443")]},
                        web=StageState(state="done"), httpx=True)
    ctx = build_context(run, site, NOW)
    assert [r["url"] for r in ctx["appendix_web_services"]["rows"]] == ["https://192.0.2.5:443"]
    assert "[bad" not in annex_part(render_annex(ctx), "C")


def test_appendix_c_stage_reason_names_no_path(tmp_path, site):
    reason = "/usr/local/bin/httpx is not ProjectDiscovery httpx; templates at ~/nuclei-templates/http unreadable"
    run, _ = _with_http(tmp_path, {}, web=StageState(state="skipped", reason=reason))
    c = _c(run, site)
    assert "/usr/local" not in c and "nuclei-templates/http" not in c and "~/" not in c
    assert SCRUBBED in c and "is not ProjectDiscovery" in c


def test_appendix_b_stage_reason_names_no_path(tmp_path, site):
    reason = "nmap -sV gave no result: cannot read /data/agentic/runs/x/versions.xml"
    run, _ = _with_http(tmp_path, {})
    raw = json.loads((run / "run.json").read_text())
    raw["stages"]["versions"] = {"state": "failed", "reason": reason}
    (run / "run.json").write_text(json.dumps(raw))
    ctx = build_context(run, site, NOW)
    b = annex_part(render_annex(ctx), "B")
    assert "/data/agentic" not in b and "versions.xml" not in b
    assert "nmap -sV gave no result: cannot read " + SCRUBBED in ctx["versions_step"]["reason"]


def test_the_path_scrub_leaves_ports_urls_and_words_alone():
    assert report.PATH_SCRUBBED == SCRUBBED
    text = "TCP 80/443 open, and/or N/A, 1/2 done, see http://192.0.2.5/admin/x and https://example.com/a/b"
    assert report.no_paths(text) == text
    assert report.no_paths("read /etc/x.conf and ~/a/b, then /opt") == f"read {SCRUBBED} and {SCRUBBED}, then {SCRUBBED}"
    assert report.no_paths(None) is None


def test_the_shared_scrub_takes_the_new_characters_for_every_caller():
    """After the rebase onto NEXT 353: the widened set lives in the shared scanengine/textscrub.py (web table and
    certificate text alike); report._CTRL is that same pattern."""
    from scanengine import textscrub
    assert report._CTRL is textscrub.CTRL
    assert textscrub.scrub("a b­c؜d⁠e") == "a b c d e"
