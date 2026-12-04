"""NEXT 536 (C6 report wording): the site-less scope sentence must be true for every run shape.

The console remakes a report with site=None when the run's site folder is gone
(app/web_runs.py:581-583). report-main.html:402 then said "This run recorded no site ... only the
range run.json names was scanned", false for a name or mixed run: run.json records its site, and
names were scanned (review next484-safety-reviewer-1a3d45c3.md observation O1). `build_context`
has no run-targets key (scanengine/report.py), so one sentence must be true for range-only,
name-only and mixed runs without saying which targets were scanned. It must also stay true for
an M1 run that never had a site, which is the other way a report gets site=None.

Fix round r1 (safety review next536-safety-reviewer-7aed5ee9.md MINOR-1): the range-only shape
with a RECORDED site whose folder is gone is the console's real deleted-folder path, and the old
sentence was false there too; it is now tested. Every site=None test pins the WHOLE site-less
paragraph, so a reworded "only the range ... was scanned" or a re-added "recorded no site" fails.
The same false "No site is recorded" claim was on the retention line (review observation O1):
report-main.html:527 now says the policy is not available to this report, tested for both a
recorded site and an M1 run.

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
# The whole line 402 paragraph, whitespace-flattened: a site=None render must say exactly this,
# whatever the run's target shape, and nothing that claims which targets were scanned.
SCOPE_SITE_LESS = ("The run's site folder is not available to this report, so it cannot list its "
                   "allow, deny and fragile scope rules here; the targets scanned are in the run "
                   "record.")
# Line 527 (review O1): true whether run.json records a site whose folder is gone or no site.
RETENTION_SITE_LESS = "The site's retention policy is not available to this report."
OLD_RETENTION = "No site is recorded for this run, so its retention policy is not known here."


def _method(page: str) -> str:
    section = re.search(r'<section class="page[^"]*" id="method">(.*?)</section>', page, re.S)
    assert section, "method section"
    return section.group(1)


def _scope_sentence(page: str) -> str:
    """The section 7 scope paragraph, whitespace-flattened (line 400 with a site, 402 without)."""
    paragraph = re.search(r'<p class="quiet">(.*?)</p>', _method(page), re.S)
    assert paragraph, "scope paragraph"
    return " ".join(paragraph.group(1).split())


def _retention_sentence(page: str) -> str:
    """The section 7 data-handling paragraph (line 525 with a site, 527 without)."""
    hits = [" ".join(p.split()) for p in re.findall(r'<p class="quiet">(.*?)</p>', _method(page), re.S)
            if "retention" in p.lower() or "Data handling" in p]
    assert len(hits) == 1, hits
    return hits[0]


def _render(tmp_path, *, with_site: bool, range_label: str, targets=None,
            site_name: str = SITE) -> str:
    """A finished run's main report, rendered with its site or with site=None.

    `targets` is run.json's name-target record (the console's site-less remake path passes
    site=None whether the run was range-only, name-only or mixed); build_context does not read it.
    with_site=False with the default site_name is the console's deleted-folder case: run.json still
    records the site, the folder is gone. site_name="" is an M1 run that never had one.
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
    return render_main(build_context(run_dir, site, NOW))


def test_a_range_only_site_less_run_with_a_recorded_site_says_exactly_the_neutral_sentence(tmp_path):
    """The console's deleted-folder path: run.json records the site, the folder is gone. The old
    "This run recorded no site ... only the range run.json names was scanned" was false here too
    (the header still names the site), so the whole paragraph must be the neutral sentence."""
    page = _render(tmp_path, with_site=False, range_label=RANGE)
    assert _scope_sentence(page) == SCOPE_SITE_LESS


def test_an_m1_range_only_site_less_run_says_exactly_the_neutral_sentence(tmp_path):
    """An M1 range-only run never had a site, so the old sentence was true for this shape; the
    replacement must be exactly the neutral sentence too."""
    page = _render(tmp_path, with_site=False, range_label=RANGE, site_name="")
    assert _scope_sentence(page) == SCOPE_SITE_LESS


def test_a_name_only_site_less_run_says_exactly_the_neutral_sentence(tmp_path):
    """run.json records the site and the name target, so both old clauses were false here."""
    page = _render(tmp_path, with_site=False, range_label=NAME_RANGE, targets=TARGETS)
    assert _scope_sentence(page) == SCOPE_SITE_LESS


def test_a_name_only_site_less_run_without_a_targets_record_says_the_same_sentence(tmp_path):
    """An imported/hand-edited name run may carry no `targets` record: the sentence still must not
    claim which targets were scanned, and must be the same neutral sentence."""
    page = _render(tmp_path, with_site=False, range_label=NAME_RANGE)
    assert _scope_sentence(page) == SCOPE_SITE_LESS


def test_a_mixed_site_less_run_says_exactly_the_neutral_sentence(tmp_path):
    """A range plus a name: the name was scanned too, and the report must not deny it."""
    page = _render(tmp_path, with_site=False, range_label=MIXED_RANGE, targets=TARGETS)
    assert _scope_sentence(page) == SCOPE_SITE_LESS


def test_the_retention_line_is_neutral_when_the_recorded_site_folder_is_gone(tmp_path):
    """Review O1: run.json records the site, so "No site is recorded" was false; the report cannot
    read the site's retention policy and says exactly that."""
    page = _render(tmp_path, with_site=False, range_label=RANGE)
    assert _retention_sentence(page) == RETENTION_SITE_LESS
    assert OLD_RETENTION not in page


def test_the_retention_line_is_neutral_for_an_m1_run_that_never_had_a_site(tmp_path):
    """The other site=None shape: no site was ever recorded, and the same neutral sentence holds."""
    page = _render(tmp_path, with_site=False, range_label=RANGE, site_name="")
    assert _retention_sentence(page) == RETENTION_SITE_LESS
    assert OLD_RETENTION not in page


def test_a_run_with_its_site_keeps_the_scope_files_sentence(tmp_path):
    """Control: with a readable site folder the line 400 sentence is unchanged and names the
    scope files; the site-less wording never appears."""
    scope = _scope_sentence(_render(tmp_path, with_site=True, range_label=RANGE))
    assert scope.startswith(
        "Scope, exactly as the site folder holds it: allow 192.0.2.0/29; "
        "deny 192.0.2.1/32; fragile 192.0.2.7/32.")
    assert "The run's site folder is not available to this report" not in scope
    assert "only the range run.json names was scanned" not in scope
