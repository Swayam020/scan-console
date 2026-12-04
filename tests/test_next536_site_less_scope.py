"""NEXT 536 (C6 report wording): the site-less scope sentence must be true for every run shape.

The console remakes a report with site=None when the run's site folder is gone
(app/web_runs.py:581-583). report-main.html:402 then said "This run recorded no site ... only the
range run.json names was scanned", false for a name or mixed run: run.json records its site, and
names were scanned (review next484-safety-reviewer-1a3d45c3.md observation O1). `build_context`
has no run-targets key (scanengine/report.py), so one sentence must be true for range-only,
name-only and mixed runs without saying which targets were scanned. It must also stay true for
an M1 run that never had a site, which is the other way a report gets site=None.

Made-up names and RFC 5737 addresses only; nothing here resolves DNS or reads a real site."""
import json
import re

from test_report_context import NOW, RANGE, make_site, plant, run_files
from scanengine.report import build_context, render_main
from scanengine.site import load_site

SITE = "lab"
NAME = "app.example.com"
NAME_RANGE = "hosts:app.example.com"
MIXED_RANGE = "192.0.2.0/29 + hosts:app.example.com"
TARGETS = [{"name": NAME, "addresses": ["198.51.100.77"],
            "resolved_at": "2026-11-12T14:00:00+05:30", "refused": [], "matched": ""}]
OLD_NO_SITE = "This run recorded no site"
OLD_RANGE_ONLY = "only the range run.json names was scanned"
NEW_NO_SITE = "The run's site folder is not available to this report"
NEW_TARGETS = "the targets scanned are in the run record"


def _scope_sentence(page: str) -> str:
    """The section 7 scope paragraph, whitespace-flattened (line 400 with a site, 402 without)."""
    method = re.search(r'<section class="page[^"]*" id="method">(.*?)</section>', page, re.S)
    assert method, "method section"
    paragraph = re.search(r'<p class="quiet">(.*?)</p>', method.group(1), re.S)
    assert paragraph, "scope paragraph"
    return " ".join(paragraph.group(1).split())


def _render(tmp_path, *, with_site: bool, range_label: str, targets=None,
            site_name: str = SITE) -> str:
    """A finished run's scope sentence, rendered with its site or with site=None.

    `targets` is run.json's name-target record (the console's site-less remake path passes
    site=None whether the run was range-only, name-only or mixed); build_context does not read it.
    A site-less render of a run whose `site` is still recorded is the deleted-folder case; an M1
    run is site_name="".
    """
    if with_site:
        make_site(tmp_path)
    run_dir = plant(tmp_path, site_name=site_name, engagement=None, artefacts=run_files({}))
    raw = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    raw["range"] = range_label
    if targets is not None:
        raw["targets"] = targets
    (run_dir / "run.json").write_text(json.dumps(raw), encoding="utf-8")
    site = load_site(SITE, root=tmp_path) if with_site else None
    return _scope_sentence(render_main(build_context(run_dir, site, NOW)))


def test_a_range_only_site_less_run_keeps_a_true_target_claim(tmp_path):
    """An M1 range-only run never had a site, so the old sentence was true for this shape; the
    replacement must stay true too: it still names the unavailable scope files, and its target
    clause is true for a range-only run."""
    scope = _render(tmp_path, with_site=False, range_label=RANGE, site_name="")
    assert "allow, deny and fragile" in scope
    assert OLD_RANGE_ONLY in scope or NEW_TARGETS in scope


def test_a_name_only_site_less_run_does_not_deny_its_recorded_site_or_name(tmp_path):
    """run.json records the site and the name target, so both old clauses are false here."""
    scope = _render(tmp_path, with_site=False, range_label=NAME_RANGE, targets=TARGETS)
    assert OLD_NO_SITE not in scope
    assert OLD_RANGE_ONLY not in scope
    assert NEW_NO_SITE in scope
    assert NEW_TARGETS in scope


def test_a_mixed_site_less_run_does_not_say_only_the_range_was_scanned(tmp_path):
    """A range plus a name: the name was scanned too, and the report must not deny it."""
    scope = _render(tmp_path, with_site=False, range_label=MIXED_RANGE, targets=TARGETS)
    assert OLD_NO_SITE not in scope
    assert OLD_RANGE_ONLY not in scope
    assert NEW_NO_SITE in scope
    assert NEW_TARGETS in scope


def test_a_run_with_its_site_keeps_the_scope_files_sentence(tmp_path):
    """Control: with a readable site folder the line 400 sentence is unchanged and names the
    scope files; the site-less wording never appears."""
    scope = _render(tmp_path, with_site=True, range_label=RANGE)
    assert scope.startswith(
        "Scope, exactly as the site folder holds it: allow 192.0.2.0/29; "
        "deny 192.0.2.1/32; fragile 192.0.2.7/32.")
    assert NEW_NO_SITE not in scope
    assert OLD_RANGE_ONLY not in scope