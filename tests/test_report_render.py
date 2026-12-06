"""The rendering step of the report (M4 Task 3): the context becomes two printable pages, the main report (`render_main`,
eight pages) and the technical annex (`render_annex`), and a page becomes a PDF through headless Chrome.

Nothing new is computed here. The two renders are handed exactly what Task 2's `build_context` returns and must put every
part of it in front of a reader: the cover and the glance page, every finding with the devices it fired on, the fix list, the
monitoring picture, the changes since the previous run, how the run was made, and the annex tables (inventory, service
versions, web, SMB, TLS/SSH). Each figure and name is asserted inside the page and section that is meant to carry it
(`part` for a main page, `annex_part` for an annex letter), so a number cannot satisfy an assertion by turning up
somewhere else. The main report prints titles and actions in client words (S3); the annex keeps the technical words.
C4b (29 Nov): the v1 report is gone, and with it the tests of its house stylesheet, KPI strip and numbering.

Two properties of a printed page are checked as properties rather than as fixed markup. The header,
the footer and "Page N of M" must come from CSS `@page` margin boxes: that is the only way Chrome 131+
prints page numbers. And every value taken from the run files must arrive
escaped — a device that answered with the name `<script>` is a name, not markup, and the page carries
no script and no inline handler at all.

`render_pdf` is tested against a fake subprocess, never a real browser: the exact argv the plan pins,
and a refusal for every way the print can fail — no Chrome, a non-zero exit, a timeout, a PDF never
written or written empty. The print's own process handling (a throwaway profile in the run folder, a
new session, a whole-group kill) is tested against a plain Python script standing in for the browser:
no scanning tool and no browser starts anywhere here. The data is the Task 2 fixture: three RFC 5737
hosts, three findings, a diff against an earlier run, two alert groups.

Section 7 also states what the pre-run doctor found on this host (M7 Task 10), and there the two
properties above are the whole test: the sentence is asserted *inside* section 7, between headings
located on the rendered page rather than hard-coded, and no value the site's `env.json` holds may
appear in it at all — a gap is a name, never a measured address or distro.

Section 2 also carries what the SITE has accepted (M7 Task 14), and here the same rule holds: the
date, the decision and the count line are asserted inside section 2 — inside the finding's own card
for the first two — and an exception moves no other word on the page. Lines of that file the loader
could not read are stated inside the block that already carries the run's malformed rules, because a
reader who came for one wants the other too.

The glance page's devices row keeps the count of devices the run gave no role to in its own caption (M7 Task 17, E6).
"""
import json
import re
import shutil
import subprocess
import sys
from html import unescape
from pathlib import Path

import pytest

from scanengine import report
from scanengine.exceptions import EXCEPTIONS_FILE
from scanengine.report import (ReportError, build_context, find_chrome, generate, render_annex,
                               render_main, render_pdf)
from scanengine.site import load_site
from test_report_context import (ALERTS, DEFAULT_RETENTION_LINE, DEVICES, DESC_ADDRESS, DIFF, EID,
                                EXC_ACCEPTED, EXC_ACTION, EXC_APPROVER, EXC_COUNT_LINE, EXC_DOC,
                                EXC_FALSE_POSITIVE, EXC_LAPSED, EXC_NOT_SIGNED, EXC_PROBLEM,
                                EXC_PROBLEM_HEADING, EXC_REASON, EXC_TITLE, EXC_UNTIL_TEXT,
                                F_AGENT, FOOTER, GAPS, GAP_FIX, GAP_SENTENCE, NO_CHECK_SENTENCE,
                                NO_GAP_SENTENCE, NO_SIEM, ORG, PROFILE, RANGE, RETENTION_BLOCK,
                                RETENTION_LINE, RULE_ERRORS, RUN_ID, SCANNER, SITE, NOW,
                                accept_both_hosts, build_ctx, device, exception_item, exc_run,
                                make_site, plant, plant_descriptor, plant_exceptions, port,
                                unrecord_gaps)

TEMPLATES = Path(__file__).resolve().parents[1] / "scanengine" / "templates"
HOSTILE = "<script>hostile</script>"        # a device name that must arrive as text, not markup
FIRST_RUN = "First comparable run — nothing to compare"    # section 5 with nothing to compare
UNKNOWN = r"not checked|not available|not recorded|no site|unknown"
# Section 7's fallback when the report has no site to read (an M1 folder, or a recorded site whose
# folder is gone): the policy is not unknown to the product, only to this report, and the page says
# which. NEXT 536 r1 (review O1): the old pin said "No site is recorded", false when run.json records
# a site whose folder is gone, so it asserted the false sentence O1 found.
NO_POLICY = "The site's retention policy is not available to this report."
# One analyst note, so a page has a section 8 to bound section 7 with (M7 Task 10).
NOTE = {"summary": [{"text": "Fix SMB signing on the file server first.",
                    "cites": ["F:smb-unsigned"]}],
        "chains": [], "priorities": [], "gaps": [], "rule_proposals": [], "dropped": []}


# --- the run whose report is rendered, and the two shapes the wording turns on -------------------

@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


@pytest.fixture
def run_dir(tmp_path):
    """The standard finished run folder, planted on disk: `generate` writes beside the artefacts it
    counts from, so it needs the folder, not just a context."""
    return plant(tmp_path)


@pytest.fixture
def html(run_dir, site):
    """The main report (v2) of the standard run."""
    return render_main(build_context(run_dir, site, NOW))


@pytest.fixture
def annex(run_dir, site):
    """The technical annex of the standard run."""
    return render_annex(build_context(run_dir, site, NOW))


@pytest.fixture
def bare_ctx(tmp_path, site):
    """A run with one host, one product and nothing else to say: no findings, no agent state looked
    up, nothing to compare against, no SIEM file, no web match, no recorded tool version."""
    host = device("192.0.2.5", netbios="LAP01", role="workstation",
                  ports=[port(22, service="ssh", product="OpenSSH 9.6")])
    return build_ctx(tmp_path, site, tools={}, over={
        "inventory.json": [host], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}})


@pytest.fixture
def unchecked_ctx(tmp_path, site):
    """The wazuh stage never looked at these hosts, so the run can claim no agent figure at all."""
    return build_ctx(tmp_path, site, over={
        "inventory.json": [dict(d, wazuh=None, wazuh_checked=False) for d in DEVICES],
        "wazuh.json": None})


# --- how a printed page has to be built ---------------------------------------------------------

def part(page, sid):
    """One page of the v2 main report: its own <section>, opening tag to close."""
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, f"the main report has no page {sid!r}"
    return m.group(1)


def annex_part(page, letter):
    """One lettered section of the annex."""
    i = page.index(f'<section id="annex-{letter.lower()}"')
    return page[i:page.index("</section>", i)]


def cover(html):
    """The cover page."""
    return part(html, "cover")


def monitoring(html):
    """The 'Seen by your monitoring' half of the main report's changes page (v1 section 4, moved)."""
    body = part(html, "changes")
    return body[body.index("Seen by your monitoring"):]


def changes_since(html):
    """The 'Changes since the previous run' half of the same page (v1 section 5, moved)."""
    body = part(html, "changes")
    return body[body.index("Changes since the previous run"):body.index("Seen by your monitoring")]


def glance_rows(html):
    """The glance page's figures, in order, each as (its key, its class, its text)."""
    return [(k, c, t) for k, c, t in re.findall(
        r'data-figure="([a-z_]+)">.*?<div class="(v[^"]*)">([^<]*)</div></div>', part(html, "glance"), re.S)]


def section(html, heading):
    """One section's body: from its heading to the next, so an assertion about a figure is an
    assertion about the section that is meant to hold it. Case and a leading section number are the
    template's business; the words of the section name, taken from the plan, are not."""
    match = re.search(rf"<h[1-3][^>]*>[^<]*{heading}", html, re.I)
    assert match, f"no section heading matching {heading!r}"
    rest = html[match.end():]
    nxt = re.search(r"<h[1-3]", rest)
    return rest[:nxt.start()] if nxt else rest


def heading_at(html, words):
    """Where the section whose heading says these words begins. The section numbers and their titles
    moved twice this month, so a test that asks *where* something is printed locates the heading
    rather than hard-coding the number it had when the test was written."""
    match = re.search(rf"<h[1-3][^>]*>[^<]*{words}", html, re.I)
    assert match, f"no section heading matching {words!r}"
    return match.start()


def heading_after(html, pos):
    """Where the section that begins at `pos` ends: the start of the next heading of any level."""
    match = re.search(r"<h[1-3]", html[pos + 1:])
    assert match, "nothing follows this section, so it bounds nothing"
    return pos + 1 + match.start()


def sentence_at(html, sentence):
    """Where a sentence is on the page — a position, not merely a presence — tolerant of wherever the
    template chose to break its lines and of what autoescape did to an apostrophe. Pass the page with
    its entities resolved, so the offsets and the words are both the reader's."""
    match = re.search(r"\s+".join(re.escape(w) for w in sentence.split()), html)
    assert match, f"the page does not print {sentence!r}"
    return match.start()


def shows_number(body, value):
    """A figure printed on its own, the way a KPI or a table cell prints it: nothing but the digits
    between the element's brackets, so a count can never be satisfied by a digit inside an address."""
    assert re.search(rf">\s*{value}\s*<", body), f"{value} is not shown as a figure: {body[:400]}"


def figure_position(body, value):
    """Where a figure first appears, tolerant of a cell that prints `22/tcp` for port 22."""
    match = re.search(rf">\s*{value}\b", body)
    assert match, f"{value} is not shown as a figure: {body[:400]}"
    return match.start()


def rows(body):
    return re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S)


def row_holding(body, needle):
    """The one table row that carries this text: a figure asserted inside a row is asserted about
    the device or service that row is about."""
    hits = [r for r in rows(body) if needle in r]
    assert len(hits) == 1, f"expected exactly one row holding {needle!r}, found {len(hits)}"
    return hits[0]


def row_matching(body, pattern):
    hits = [r for r in rows(body) if re.search(pattern, r)]
    assert len(hits) == 1, f"expected exactly one row matching {pattern!r}, found {len(hits)}"
    return hits[0]


def says_nothing(body):
    assert re.search(r"nothing", body, re.I), f"no 'nothing was found' sentence: {body[:400]}"


def plain(fragment):
    """A fragment as a reader reads it: markup dropped, entities resolved, every run of whitespace
    collapsed. An assertion about a sentence is about the sentence, not about where the template
    chose to break its lines or how autoescape spelled an apostrophe."""
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def paragraph(html, needle):
    """The one paragraph that prints this sentence, as a reader reads it: an assertion about a
    sentence is about the paragraph that carries it, not about whatever else its section says."""
    hits = [p for p in (plain(m) for m in re.findall(r"<p[^>]*>(.*?)</p>", html, re.S))
            if needle in p]
    assert len(hits) == 1, f"expected one paragraph holding {needle!r}, found {len(hits)}"
    return hits[0]


# --- the document as a whole --------------------------------------------------------------------

@pytest.mark.parametrize("which", ["main", "annex"])
def test_the_page_is_a_standalone_printable_document_with_no_scripting(html, annex, which):
    """Autoescape on and everything served from inside the file: no script, no inline handler, and
    no reference to anything an offline reader cannot reach."""
    page = html if which == "main" else annex
    assert page.lstrip().lower().startswith("<!doctype html>")
    assert "<html" in page and "</html>" in page
    assert "<script" not in page
    assert not re.search(r"\son[a-z]+\s*=", page), "an inline JS handler reached the page"
    assert not re.search(r'(?:src|href)\s*=\s*"[^"]*?//', page), "an external resource is linked"


@pytest.mark.parametrize("which", ["main", "annex"])
def test_the_page_header_footer_and_page_numbers_are_css_page_margin_boxes(html, annex, which):
    """No `position: fixed`, nothing a browser could drop between pages: the running header, the footer
    and `Page N of M` are all `content:` strings inside `@page`, taken from the context."""
    page = html if which == "main" else annex
    assert "@page" in page
    assert f'content:"{ORG}"' in page                                   # the organisation, top left
    assert f'{RUN_ID}' in page[page.index("@bottom-left"):page.index("@bottom-right")]   # the run, bottom left
    assert 'content:"Page " counter(page) " of " counter(pages)' in page
    assert "position: fixed" not in page and "position:fixed" not in page


def test_the_sites_own_footer_prints_in_the_page_footer(html):
    assert f'"{FOOTER}"' in html


def test_the_cover_names_the_run_it_reports_on(html):
    top = cover(html)
    for text in ("Internal Network Scan", ORG, SITE, RUN_ID, RANGE, PROFILE, EID, SCANNER,
                 "2026-11-12 14:50 IST", "2026-11-12 15:30 IST", "2026-11-13 14:30 IST"):
        assert text in top, f"the cover does not say {text}"


# --- 1 at a glance (v1's executive summary) -----------------------------------------------------

def test_the_glance_page_counts_devices_problems_and_the_levels(html):
    """Counted from the planted files: 3 devices, 2 open problems (1 critical, 1 high); the findings in all (3)
    and the SIEM figures are on the findings and changes pages, asserted below."""
    body = part(html, "glance")
    rows_ = {k: t for k, _, t in glance_rows(html)}
    assert rows_["devices"] == "3" and rows_["open"] == "2"
    assert re.search(r"1\s*Critical\s*1\s*High", plain(body))
    assert "3 findings from this scan" in part(html, "findings")                    # findings in all
    assert "2 of them run an active SIEM agent" in plain(body)                      # addresses with an agent
    assert "1 of 3 devices have an active agent" in plain(monitoring(html))         # agent coverage, as the plan writes it
    assert "7 SIEM alerts about this scan" in plain(monitoring(html))               # alerts the SIEM raised about this scan


def test_the_glance_page_lists_the_sentences_the_context_produced(html, run_dir, site):
    """The first three summary points, in client words, as the management meeting reads them."""
    from scanengine.client_words import client_text
    body = plain(part(html, "glance"))
    points = build_context(run_dir, site, NOW)["summary_points"]
    assert points
    for point in points[:3]:
        assert plain(client_text(point)) in body, f"a summary point is missing: {point}"


def test_agent_coverage_the_run_never_checked_is_a_sentence_not_a_zero(unchecked_ctx):
    """The run never looked, so the page cannot claim `0 of 3`: it says it does not know instead."""
    page = render_main(unchecked_ctx)
    assert "run an active SIEM agent" not in plain(part(page, "glance"))
    body = plain(monitoring(page))
    assert "SIEM agent coverage was not checked in this run" in body
    assert "have an active agent" not in body


def test_a_run_that_never_asked_the_siem_says_it_did_not_check_alerts(tmp_path, site):
    """No `wazuh.json` is not zero alerts: there is no alert count, and the page says why."""
    body = plain(monitoring(render_main(build_ctx(tmp_path, site, over={"wazuh.json": None}))))
    assert "SIEM alerts were not checked in this run" in body
    assert "SIEM alerts about this scan" not in body


def test_a_glance_figure_keeps_the_big_setting_and_a_word_does_not(html):
    """A number keeps the big setting (`v`), a word is the smaller one (`v word`): this run checked no CVEs and had
    no outside scan, so those two are words, and the three counts are figures."""
    assert [(k, c) for k, c, _ in glance_rows(html)] == [
        ("devices", "v"), ("open", "v"), ("kev", "v word"), ("internet", "v word"), ("fragile", "v")]
    assert dict((k, t) for k, _, t in glance_rows(html))["kev"] == "Not checked"


def test_the_devices_row_carries_the_unknown_count_in_its_caption(tmp_path, site):
    """E6: the unknown count is a figure that should fall run over run, and it goes inside the devices row's own
    caption, so no further row appears and no figure loses the big setting."""
    hosts = [device("192.0.2.5", netbios="HOST01", role="workstation",
                    ports=[port(22, service="ssh", product="OpenSSH 9.6")],
                    agent={"id": "3", "name": "host01.lab", "os": "Linux"}),
             device("192.0.2.7", netbios="BOX02", role="unknown", ports=[port(8888)])]
    page = render_main(build_ctx(tmp_path, site, over={
        "inventory.json": hosts, "diff.json": None,
        "findings.json": {"findings": [], "rule_errors": []}}))
    assert "Devices found Every device that answered inside the range this scan was given; 1 of them could not be given a type yet: 1 services seen, no matching rule." in plain(part(page, "glance"))
    assert [k for k, _, _ in glance_rows(page)] == ["devices", "open", "kev", "internet", "fragile"]


def test_a_run_that_gave_every_device_a_role_says_so_in_the_same_caption(html):
    """The same caption over a run that labelled all three hosts: the count is printed at nought too,
    which is the only way a reader can see it fall from one report to the next."""
    assert "0 of them could not be given a type yet" in plain(part(html, "glance"))


# --- 2 findings ---------------------------------------------------------------------------------

def test_every_finding_is_a_line_with_its_rule_its_devices_and_its_action(html):
    """The main report prints each finding in client words (S3): the rule "No Wazuh agent" reads "No SIEM agent", with the
    verbatim title in mono beside its rule id, and the action says SIEM manager."""
    body = part(html, "findings")
    assert len(re.findall(r'class="[^"]*\bfinding\b', body)) >= 3
    for title, rule, devices, action in (
            ("SMB signing not required", "smb-unsigned", (("FILE01", "192.0.2.5"),),
             "Require SMB signing on every file server."),
            ("No SIEM agent", "no-agent", (("CAM01", "192.0.2.7"), ("ADMIN", "192.0.2.9")),
             "Enrol the host with the SIEM manager."),
            ("Web panel exposed", "web-panel", (("CAM01", "192.0.2.7"),),
             "Confirm the panel should face the LAN.")):
        assert title in body, f"no line for {title}"
        assert rule in body, f"the line for {title} does not name the rule"
        assert action in body, f"the line for {title} does not give the action"
        for name, ip in devices:
            assert name in body and ip in body, f"{title} does not name {name} ({ip})"
    assert "no-agent · No Wazuh agent" in body, "the verbatim title does not sit beside its rule id"
    assert "Wazuh" not in re.sub(r"no-agent · No Wazuh agent", "", body), "a tool name reached the client words"


def test_the_annex_has_no_findings_list_and_keeps_the_technical_words(annex):
    assert "No Wazuh agent" not in annex and 'class="finding' not in annex


def test_finding_lines_are_ordered_worst_first_and_carry_their_severity(html):
    """The severity classes are how the lines are coloured, so they have to be in the markup,
    and the critical finding has to be the one a reader meets first."""
    body = part(html, "findings")
    places = [body.index(t) for t in ("SMB signing not required", "No SIEM agent")]
    assert places == sorted(places), "the critical finding is not first"
    for cls, badge in (("f-critical", "critical"), ("f-high", "high"), ("f-info", "info")):
        assert cls in body, f"no line carries {cls}"
        assert badge in body.lower()


def test_the_rule_errors_the_run_reported_are_stated_on_the_findings_page(html):
    body = part(html, "findings")
    # r7d (SHOULD-1): the rule's own error line can name a file and an exception, so main counts it; Appendix J names it
    assert ("1 rule could not be read, so what it would have caught is unknown; Appendix J of the technical annex lists it."
            in plain(body)) and RULE_ERRORS[0] not in body
    assert re.search(r'class="[^"]*\bnote\b', body), "a rule error is not in a note"


# --- 2's accepted risks (M7 Task 14): a date, a name, and the file that would not read ------------

SECOND_CARD = "Web panel exposed"        # the finding of the same run the site accepted nothing on


def exc_page(tmp_path, site, **run) -> str:
    """The page of a run holding one finding the site can accept and one it cannot."""
    return render_main(build_context(exc_run(tmp_path, **run), site, NOW))


def between(body, first, last) -> str:
    """The section's text between two things it prints in this order, as a reader reads it: an
    assertion about a line inside a card is about that card, not about the section somewhere."""
    start, end = body.index(first), body.index(last)
    assert start < end, f"{last!r} does not follow {first!r}"
    return plain(body[start:end])


def note_blocks(page, needle) -> list:
    """Every `note` block of the page holding this text, markup and all."""
    return [m for m in re.findall(r'<div class="note"[^>]*>(.*?)</div>', page, re.S)
            if needle in plain(m)]


@pytest.fixture
def accepted_page(tmp_path, site):
    """A page whose site has accepted one finding on every device it names, to a date after the day
    this report is built: `sites/NAME/exceptions.yml`, written by the site, read beside the run."""
    accept_both_hosts(site.dir)
    return exc_page(tmp_path, site)


def test_an_accepted_finding_prints_its_date_in_its_device_line(accepted_page):
    """The date sits where the run names the devices it fired on, once for each device the site
    excepted, and nowhere else on the page — a suffix on a name, not a finding of its own."""
    body = part(accepted_page, "findings")
    assert EXC_UNTIL_TEXT in between(body, EXC_TITLE, "Action:")
    assert body.count(EXC_UNTIL_TEXT) == 2, "one date per excepted device"


def test_the_acceptance_says_who_signed_it_and_the_card_is_unchanged(accepted_page):
    """Under the action the run still asks for, in the words the plan pins: the decision, the person,
    the reason. The badge, the card and the action are the ones this finding always had."""
    body = part(accepted_page, "findings")
    assert EXC_ACCEPTED in between(body, EXC_ACTION, SECOND_CARD)
    assert 'class="finding f-high"' in body                     # the line this finding always had
    assert EXC_ACTION in body


def test_the_count_line_sits_above_the_findings_and_counts_them_all(accepted_page):
    """One line, once, above the cards, saying the count out of the findings this report lists: an
    accepted finding is still listed, which is the whole point of counting it this way."""
    body = plain(part(accepted_page, "findings"))
    assert EXC_COUNT_LINE in body
    assert body.index("are accepted for a date") < body.index(EXC_TITLE)


@pytest.mark.parametrize("decision, words", [("accepted-risk", EXC_ACCEPTED),
                                             ("false-positive", EXC_FALSE_POSITIVE)])
def test_either_decision_prints_its_own_words(tmp_path, site, decision, words):
    """Two decisions, two sentences: a risk the site chose to carry is not the same statement as a
    finding the site says was never true, and the page does not merge them."""
    plant_exceptions(site.dir, exception_item(decision=decision),
                     exception_item(device="192.0.2.7", decision=decision))
    assert words in plain(part(exc_page(tmp_path, site), "findings"))


def test_a_partly_excepted_finding_prints_one_date_and_no_line(tmp_path, site):
    """Half a finding signed off is not one finding accepted: the date belongs to the host the site
    did except, the card carries no acceptance, and nothing is counted above the cards."""
    plant_exceptions(site.dir, exception_item())                # 192.0.2.9 of the two hosts
    body = part(exc_page(tmp_path, site), "findings")
    assert body.count(EXC_UNTIL_TEXT) == 1
    assert "Accepted risk by" not in body
    assert "are accepted for a date" not in body


def test_an_expired_exception_prints_nowhere_on_the_page(tmp_path, site):
    """A lapsed acceptance annotates nothing at all — not a date, not an approver, not a reason, not
    a count — so the finding reappears on its own the morning after the date the site wrote."""
    plant_exceptions(site.dir, exception_item(expires=EXC_LAPSED),
                     exception_item(device="192.0.2.7", expires=EXC_LAPSED))
    page = exc_page(tmp_path, site)
    for text in ("accepted until", EXC_APPROVER, EXC_REASON, "are accepted for a date"):
        assert text not in page, text


def test_a_site_that_wrote_nothing_prints_no_word_about_acceptance(tmp_path, site):
    """The same run, a site with no `exceptions.yml`: every card reads as it did before M7."""
    body = part(exc_page(tmp_path, site), "findings")
    for text in ("accepted until", "Accepted risk", "Marked false positive", "are accepted for a date", 'id="accepted-findings"'):
        assert text not in body, text           # the page's own lede says a finding "the site accepted" keeps its line: that is not a card's word


def test_an_exception_line_the_site_cannot_read_joins_the_rule_errors(tmp_path, site):
    """One block, two lists: what the run's rules would have caught and what this site's exception
    lines would have annotated are the same kind of unknown, and a reader who came for the rules that
    did not run has to be told the file that would not read, too."""
    plant_exceptions(site.dir, EXC_NOT_SIGNED)                  # every key but the approver
    page = exc_page(tmp_path, site)
    blocks = note_blocks(page, "1 rule could not be read")
    assert len(blocks) == 1, "the rule count and the exception list are in the one block the page already had"
    assert RULE_ERRORS[0] not in blocks[0]                      # r7d: counted on main, named in the annex's Appendix J
    assert EXC_PROBLEM in blocks[0]
    assert EXC_PROBLEM_HEADING in plain(blocks[0])
    assert len(re.findall(r"<ul\b", blocks[0])) == 1, blocks[0]
    assert plain(page).count("what they would have annotated is unknown") == 1


def test_an_exception_file_that_holds_no_list_is_stated_without_any_rule_error(tmp_path, site):
    """A whole file that says nothing readable is one line, and the block prints for it alone: this
    run's rules all read, both findings are still listed, and no figure elsewhere changed."""
    (site.dir / EXCEPTIONS_FILE).write_text("exceptions: 3\n", encoding="utf-8")
    page = exc_page(tmp_path, site, doc=dict(EXC_DOC, rule_errors=[]))
    body = part(page, "findings")
    assert EXC_PROBLEM_HEADING in plain(body)
    assert "exceptions must be a list of items" in body
    assert body.count('class="finding') == 2, "both findings are still on the page"
    assert "are accepted for a date" not in body


# --- 3 exposed services -------------------------------------------------------------------------

def exposed_services(annex):
    """The annex's exposed-services table (v1 section 3, moved to Appendix B)."""
    return section(annex_part(annex, "B"), "Exposed services")


def test_the_services_table_holds_one_row_per_service_with_its_device_count(annex):
    body = exposed_services(annex)
    assert len(rows(body)) - 1 == 5, "one row per service, plus a header"
    for port_, service, devices, examples in (
            (22, "ssh", 2, ("192.0.2.5", "192.0.2.9")),
            (80, "http", 1, ("192.0.2.7",)),
            (445, "smb", 1, ("192.0.2.5",)),
            (3389, "ms-wbt-server", 1, ("192.0.2.9",)),
            (8000, "http-alt", 1, ("192.0.2.5",))):
        row = row_matching(body, rf">\s*{port_}\b")
        assert "tcp" in row and service in row, f"the row for {port_} names no protocol or service"
        assert re.search(rf">\s*{devices}\s*<", row), f"the row for {port_} gives no device count"
        for example in examples:
            assert example in row, f"the row for {port_} names no device"


def test_the_services_table_leads_with_the_widest_spread(annex):
    """Widest spread first, then by port, so a reader meets ssh before 3389 and 3389 before 8000."""
    body = exposed_services(annex)
    places = [figure_position(body, p) for p in (22, 80, 445, 3389, 8000)]
    assert places == sorted(places), "the service rows are not in the order the context counted"


def test_the_main_report_counts_the_services_and_points_at_the_annex(html):
    assert "5 open services answered on the network" in plain(part(html, "network")) and "Appendix B" in part(html, "network")


def test_a_single_host_run_still_fills_the_service_table(bare_ctx):
    """One host, one open port: the service table is about what answered, so it stands even when
    everything else the run could have said came up empty."""
    body = section(annex_part(render_annex(bare_ctx), "B"), "Exposed services")
    assert "ssh" in body and "22" in body and "LAP01" in body


# --- 4 monitoring coverage ----------------------------------------------------------------------

def test_the_coverage_section_names_the_monitored_and_the_unmonitored(html):
    body = monitoring(html)
    assert "file01.lab" in body and "192.0.2.5" in body       # the agented host, by both names
    assert "Workstation" in body and "192.0.2.9" in body      # unmonitored, grouped by role (r9: in the console's words)
    assert "192.0.2.7" in body                                # a camera: a host, not a role


def test_the_alerts_the_siem_raised_are_listed_by_agent(html):
    body = monitoring(html)
    alert_rows = [r for r in rows(body) if "2501" in r]
    assert len(alert_rows) == 2, f"one row per alert group, found {len(alert_rows)}"
    for agent, count in (("CAM01", 5), ("ADMIN", 2)):
        assert any(agent in r and f">{count}<" in r for r in alert_rows), \
            f"no row gives {agent} its {count} alert(s)"
    assert "Scanned ports" in body


def test_a_run_that_never_asked_the_siem_says_so_in_coverage(tmp_path, site):
    body = monitoring(render_main(build_ctx(tmp_path, site, over={"wazuh.json": None})))
    assert "2501" not in body and "Scanned ports" not in body
    assert re.search(UNKNOWN, body, re.I), "coverage states nothing about not checking"


def test_coverage_of_hosts_whose_agent_state_was_never_looked_at_says_so(unchecked_ctx):
    body = monitoring(render_main(unchecked_ctx))
    assert "file01.lab" not in body
    assert re.search(UNKNOWN, body, re.I)


def test_a_site_with_no_siem_says_that_once_and_says_nothing_else_about_agents(tmp_path):
    """A report for a site whose `siem:` type is `none` has no register to report on: the monitoring
    half of the changes page holds the one line that explains the empty section, and none of the sentences — not the agent
    lists, not the alerts, not either of the two "was not checked" lines, which would each blame
    the run for what the site.yml decided."""
    root = tmp_path / "no-siem"
    make_site(root, name="none-site", siem=NO_SIEM)
    none = load_site("none-site", root=root)
    body = monitoring(render_main(build_ctx(tmp_path / "run", none)))
    assert "No SIEM is configured for this site." in body
    assert 'id="no-siem"' in body
    for text in ("2501", "Scanned ports", "file01.lab", "Active agent", "No agent",
                 "was not checked", "agent register"):
        assert text not in body, f"section 4 talks about agents: {text}"


def test_a_site_that_names_a_siem_reports_agents_without_the_no_siem_line(html):
    """The same report, a site that does name a SIEM: the agents are reported and the line that
    would have explained an empty section is nowhere on the page."""
    assert "No SIEM is configured" not in html
    assert "file01.lab" in monitoring(html)


def no_siem_html(tmp_path, over: dict | None = None):
    """The standard run's two pages (main, annex), reported against a site whose `siem:` type is `none`: the same run
    files, a site.yml that names no SIEM (so a register was never read and no alerts were asked
    for). The run folder and the site folder are named away from the `site` fixture's."""
    root = tmp_path / "nosiem-strip"
    make_site(root, name="nosiem-strip", siem=NO_SIEM)
    ctx = build_ctx(tmp_path / "run-nosiem-strip", load_site("nosiem-strip", root=root), over=over or {})
    return render_main(ctx), render_annex(ctx)


def test_a_site_with_no_siem_names_no_siem_figure_and_says_why_once(tmp_path):
    """Such a site has no register to look in: the glance page's lede drops its agent clause, no page says a SIEM
    figure was "not checked" (the site decided that, not the run), and the one line that explains why is printed (N1, N2)."""
    main, _ = no_siem_html(tmp_path)
    glance = plain(part(main, "glance"))
    assert "run an active SIEM agent" not in glance and "SIEM agent coverage" not in glance
    assert "SIEM alerts about this scan" not in plain(part(main, "changes"))
    assert [k for k, _, _ in glance_rows(main)] == ["devices", "open", "kev", "internet", "fragile"]
    assert "No SIEM is configured for this site" in plain(monitoring(main))
    assert "was not checked" not in plain(monitoring(main))


def test_a_site_that_names_a_siem_keeps_the_agent_clause_in_the_lede(html):
    """The same page, a site with a SIEM: the agent clause of the quiet line is printed."""
    assert "2 of them run an active SIEM agent" in plain(part(html, "glance"))      # the two-NIC host's addresses


def test_appendix_a_of_a_site_with_no_siem_has_no_siem_agent_column(tmp_path):
    """The column a no-SIEM site cannot fill is not printed at all (N3): six columns, one fewer
    cell per row, and every other column of the inventory still there."""
    body = annex_part(no_siem_html(tmp_path)[1], "A")
    assert "SIEM agent" not in body
    header = rows(body)[0]
    assert [re.sub(r"<[^>]+>", "", c) for c in re.findall(r"<th>(.*?)</th>", header)] == \
        ["Device", "Other addresses", "Name", "Vendor", "Role", "Open ports"]
    row = row_holding(body, "192.0.2.5")
    assert len(re.findall(r"<td[^>]*>", row)) == 6, row
    assert "22/tcp" in row and "FILE01" in row


def test_appendix_a_of_a_site_with_a_siem_keeps_its_siem_agent_column(annex):
    body = annex_part(annex, "A")
    assert "<th>SIEM agent</th>" in body
    row = row_holding(body, "192.0.2.5")
    assert len(re.findall(r"<td[^>]*>", row)) == 7, row
    assert "file01.lab" in row


# --- 5 changes since the previous run ----------------------------------------------------------

def test_the_changes_since_the_previous_run_name_every_moved_host(html):
    body = changes_since(html)
    for text in (DIFF["previous"], "192.0.2.9", "192.0.2.4", "192.0.2.5"):
        assert text in body, f"the change list does not name {text}"


@pytest.mark.parametrize("diff", [None, {"previous": None, "new": [], "gone": [],
                                        "changes": [], "agents": None}])
def test_a_run_with_nothing_to_compare_against_says_so(tmp_path, site, diff):
    """No `diff.json` at all and a first comparable run are the same statement on a page: it is not
    a run with no changes, it is a run with nothing to have changed against."""
    body = changes_since(render_main(build_ctx(tmp_path, site, over={"diff.json": diff})))
    assert FIRST_RUN in body


GAP_WHY = "previous run not comparable: its web stage failed"


def test_a_run_whose_previous_run_is_no_baseline_says_why(tmp_path, site):
    """diff.json's previous_why (the engine's own words) replaces "First comparable run" in section 5."""
    diff = {"previous": None, "previous_why": GAP_WHY, "new": [], "gone": [], "changes": [], "agents": None}
    body = changes_since(render_main(build_ctx(tmp_path, site, over={"diff.json": diff})))
    assert "Previous run not comparable: its web stage failed — nothing to compare" in body
    assert FIRST_RUN not in body


@pytest.mark.parametrize("why", ["previous run not comparable: 192.0.2.5 secret", "its web stage failed", 7,
                                 "previous run not comparable: its bogus stage failed", "<script>x</script>"])
def test_an_odd_previous_why_falls_back_to_first_comparable_run(tmp_path, site, why):
    diff = {"previous": None, "previous_why": why, "new": [], "gone": [], "changes": [], "agents": None}
    body = changes_since(render_main(build_ctx(tmp_path, site, over={"diff.json": diff})))
    assert FIRST_RUN in body and "not comparable" not in body and "192.0.2.5 secret" not in body


# --- 6 recommended actions ---------------------------------------------------------------------

def test_the_fix_list_ranks_the_two_fixes_worst_first_with_their_device_counts(html):
    """v1's action table, moved to page 2 'Fix first': one ranked fix per problem that has something to fix,
    worst first, with what to do (client words) and how many devices each reaches. The info finding is not a fix;
    its action is on the findings page, which lists all three in the same order."""
    body = plain(part(html, "fix-first"))
    for action, devices in (("Require SMB signing on every file server.", "1 device"),
                            ("Enrol the host with the SIEM manager.", "2 devices")):
        assert action in body, f"{action} is not a fix"
        assert devices in body[body.index(action):], f"{action} has no device count"
    assert body.index("Require SMB signing") < body.index("Enrol the host")
    assert "Confirm the panel" not in body
    findings = part(html, "findings")
    assert len(rows(findings)) - 1 == 3, "one line per finding, plus a header"
    places = [findings.index(a) for a in ("Require SMB signing", "Enrol the host", "Confirm the panel")]
    assert places == sorted(places), "the findings are not in the order the context counted"


# --- 7 methodology and scope -------------------------------------------------------------------

def test_the_methodology_reports_each_stage_with_its_state_and_its_reason(html):
    body = part(html, "method")
    for stage in ("discover", "ports", "versions", "web", "wazuh", "analyse"):
        assert stage in body, f"the stage table omits {stage}"
    # r7c: a skipped stage says why in page 2's plain words; its own reason is in the loopback annex (Appendix J) only
    assert "<td>web</td><td>skipped</td><td>—</td><td>This step did not run in this scan.</td>" in body
    assert "site has no nuclei templates" not in body
    assert "deterministic" in body.lower()              # the run is repeatable, not judgement-based


def test_the_methodology_names_the_hosts_only_ever_listed_and_the_scope(html):
    body = part(html, "method")
    assert "192.0.2.0/29" in body and "192.0.2.1/32" in body
    assert "192.0.2.7/32" in body                # the fragile host's range, as the site holds it
    assert re.search(r"\b1\b[^.]{0,60}fragile|fragile[^.]{0,60}\b1\b", body, re.I), \
        "the page never states that exactly one host was listed only, never probed"


def test_the_methodology_prints_the_tool_versions_this_run_recorded(html):
    body = part(html, "method")
    assert "nmap" in body and "7.95" in body


def test_no_tool_path_is_printed_on_either_page(run_dir, site):
    """R1 A4 (pen 30 Nov: M8 is the accepted reason): no tool path in the main report or the annex (the approved SPEC: paths
    describe our scanner machine; analysts still have run.json). The tools are still named, each with its version."""
    ctx = build_context(run_dir, site, NOW)
    paths = [t["path"] for t in ctx["method"]["tools"].values() if isinstance(t, dict) and t.get("path")]
    assert paths
    main, annex_page = render_main(ctx), render_annex(ctx)
    for page in (main, annex_page):
        assert not any(path in page for path in paths), paths
    assert "nmap" in part(main, "method")


def test_an_old_run_that_recorded_no_versions_says_so(bare_ctx):
    """A run made before the engine recorded versions has no version to print, and says so rather
    than leaving a gap a reader could take for 'the tool was missing'."""
    page = render_main(bare_ctx)
    assert "7.95" not in page
    assert "not recorded" in part(page, "method").lower()


def test_a_run_with_no_site_has_no_scope_of_its_own_to_show(tmp_path):
    """An M1 run folder knows its range but not its site's deny list, and states that it has no
    scope files rather than printing an empty table."""
    body = part(render_main(build_ctx(tmp_path, None, site_name="", engagement=None)), "method")
    assert "192.0.2.1/32" not in body
    assert re.search(UNKNOWN, body, re.I)


@pytest.fixture
def kept_site(tmp_path):
    """The same site, but with its own `retention:` block, so section 7 has this site's numbers to
    print and not the product's (`raw_days` 30 against the default 90)."""
    make_site(tmp_path, retention=RETENTION_BLOCK)
    return load_site(SITE, root=tmp_path)


@pytest.fixture
def kept_html(run_dir, kept_site):
    return render_main(build_context(run_dir, kept_site, NOW))


def test_section_7_prints_the_product_policy_for_a_site_that_says_nothing(html):
    """A site.yml with no `retention:` block keeps the product policy, and the page states it rather
    than leaving the reader to guess whether the site said nothing or the report forgot to say."""
    assert DEFAULT_RETENTION_LINE in plain(part(html, "method"))


def test_section_7_prints_this_site_s_retention_numbers(kept_html):
    """M7b Task 12: the one data-handling paragraph carries the site's own policy, so a client can
    read when this run's raw output goes and what no purge may take."""
    body = plain(part(kept_html, "method"))
    assert RETENTION_LINE in body
    assert "365" not in body                       # the default this site overrode is not printed
    assert NO_POLICY not in body                  # a run with a site never falls back to not knowing


def test_the_retention_paragraph_carries_no_client_and_no_run_data(kept_html):
    """The sentence is the same on every report of this site: a display name, an address or a run id
    in it would make one report's clause differ from its neighbour's for no reason."""
    text = paragraph(kept_html, "Data handling:")
    for word in (ORG, FOOTER, "Example Org", "192.0.2", RUN_ID):
        assert word not in text, word
    assert SITE not in text.lower()             # the site's own name, whatever case it arrives in


def test_a_run_with_no_site_says_its_retention_policy_is_not_known_here(tmp_path):
    """No site, no policy: the paragraph is still there, and says what it cannot say instead of
    printing the product defaults a site that is not there never chose."""
    body = part(render_main(build_ctx(tmp_path, None, site_name="", engagement=None)), "method")
    assert NO_POLICY in plain(body)
    assert "Data handling:" not in body


# --- 7's pre-run host gaps (M7 Task 10): named, never measured ----------------------------------

@pytest.fixture
def gap_html(tmp_path, site):
    """The standard run, recorded on a host the doctor found three gaps on, with one analyst note
    beside it so the page has a section 8 for section 7 to be bounded against."""
    run_dir = plant(tmp_path, gaps=GAPS)
    (run_dir / "analyst.json").write_text(json.dumps(NOTE), encoding="utf-8")
    return render_main(build_context(run_dir, site, NOW))


@pytest.fixture
def unchecked_html(tmp_path, site):
    """The standard run as a folder written before run.json carried `pre_run_gaps` at all: nobody
    checked this host, which is not the same page as one that checked it and found nothing."""
    return render_main(build_context(unrecord_gaps(plant(tmp_path, gaps=GAPS)), site, NOW))


def test_the_gap_sentence_sits_inside_section_7(gap_html):
    """The bounds are the two pages this report actually prints — method's own and the analyst's — located by their
    ids, so a gap that satisfied an assertion by turning up in the findings' warnings or the annex still fails here."""
    page = unescape(gap_html)
    start, end = page.index('<section class="page" id="method">'), page.index('<section class="page" id="analyst">')
    assert page.index("</section>", start) < end             # the analyst's page is what follows the method page
    assert start < sentence_at(page, GAP_SENTENCE) < end
    # and the sentence that says where the fixes are is part of the same page: a reader who came
    # for one gap is told, on the spot, how to find out what to do about it
    assert start < sentence_at(page, GAP_FIX) < end


def test_the_gap_sentence_names_every_gap_the_run_recorded(gap_html):
    body = plain(part(gap_html, "method"))
    assert GAP_SENTENCE in body
    assert GAP_FIX in body                        # `scan doctor --site lab`, named as this site's
    for gap in GAPS:                              # r7d (SHOULD-1): counted here, named in the annex's Appendix J
        assert gap not in body, gap


def test_a_gap_is_methodology_and_not_a_finding_warning(gap_html):
    """Section 2's `#engine-warnings` block is what the tools could not do during this run; a gap is
    what the host lacked before it. Two blocks, never one merged list."""
    body = part(gap_html, "findings")
    assert 'id="engine-warnings"' not in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body


def test_a_clean_host_is_said_to_have_passed_its_check(html):
    """The standard run recorded the key with nothing in it, so the page states the pass in words
    instead of leaving an empty list a reader could take for a gap that was never written down."""
    body = plain(part(html, "method"))
    assert NO_GAP_SENTENCE in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body
    assert NO_CHECK_SENTENCE not in body


def test_a_run_that_recorded_no_check_does_not_claim_a_pass(unchecked_html):
    """The third answer (M7 Task 10): a run written before the pre-run check existed may not read as
    a host that passed it, and it is not the "no gaps" answer either — the report says what it
    cannot say."""
    body = plain(part(unchecked_html, "method"))
    assert NO_CHECK_SENTENCE in body
    assert NO_GAP_SENTENCE not in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body


def test_section_7_names_the_gaps_and_repeats_no_descriptor_value(tmp_path, site):
    """E3, on the page: this site's own `env.json` says the host is `labos` at 198.51.100.77, and
    neither the address nor the distro reaches the section that lists what the host lacked — a run
    folder is treated as sensitive, and a gap is a name."""
    plant_descriptor(tmp_path / SITE)
    body = plain(part(render_main(build_context(plant(tmp_path, gaps=GAPS), site, NOW)), "method"))
    assert GAP_SENTENCE in body
    assert GAP_FIX in body                            # naming the site is not naming the host
    assert DESC_ADDRESS not in body
    for value in ("labos", "Lab OS", "12.3"):
        assert value not in body, value


# --- appendices --------------------------------------------------------------------------------

def test_appendix_a_lists_every_device_with_its_names_agent_and_open_ports(annex):
    body = annex_part(annex, "A")
    assert len(rows(body)) - 1 == 3, "one row per device, plus a header"
    row = row_holding(body, "192.0.2.5")
    for text in ("FILE01", "192.0.2.6", "Apple, Inc.", "Server", "file01.lab",          # r9: role in the console's words
                 "22/tcp", "445/tcp", "8000/tcp"):
        assert text in row, f"192.0.2.5's row omits {text}"               # two NICs, three ports
    for ip, name, role, port_ in (("192.0.2.7", "CAM01", "Camera or video recorder", "80/tcp"),   # r9: roles in the console's words
                                  ("192.0.2.9", "ADMIN", "Workstation", "3389/tcp")):
        host = row_holding(body, ip)
        assert name in host and role in host and port_ in host, f"{ip}'s row is incomplete"
        assert "file01.lab" not in host                      # the agent belongs to the other host


def test_appendix_b_lists_every_port_that_gave_a_product(annex):
    """80/http and 8000/http-alt answered with nothing at all, so neither is evidence of a version
    and neither belongs in this appendix."""
    body = annex_part(annex, "B")
    body = body[body.index("<h3>Service versions</h3>"):body.index("<h3>Exposed services</h3>")]
    assert len(rows(body)) - 1 == 4
    for product, ip, port_ in (("OpenSSH 8.9", "192.0.2.5", "22"),
                               ("Samba smbd 4.16", "192.0.2.5", "445"),
                               ("OpenSSH 9.6", "192.0.2.9", "22"),
                               ("xrdp", "192.0.2.9", "3389")):
        row = row_holding(body, product)
        assert ip in row and re.search(rf">\s*{port_}\b", row), f"{product} is not tied to a port"


def test_appendix_c_lists_the_web_results_of_each_device(annex):
    body = annex_part(annex, "C")
    assert len(rows(body)) - 1 == 2
    for template, ip, name in (("apache-verify", "192.0.2.5", "FILE01"),
                               ("tech-detect", "192.0.2.7", "CAM01")):
        row = row_holding(body, template)
        assert ip in row and name in row


@pytest.mark.parametrize("letter", ["A", "B", "C"])
def test_an_empty_appendix_says_nothing_was_found(tmp_path, site, letter):
    """An empty appendix is a fact about the run, not a blank page: it says so in words."""
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}})
    says_nothing(annex_part(render_annex(ctx), letter))


def test_each_appendix_with_rows_starts_a_fresh_page(annex):
    assert re.findall(r'<section id="annex-([a-z]+)"( class="page")?', annex) == [
        ("a", ' class="page"'), ("b", ' class="page"'), ("c", ' class="page"'), ("d", ""), ("e", ""),
        ("f", ""), ("cve", ""), ("j", ' class="page"')]          # G-I have no section at all in a run that has none of them;
    # J (r7c), each step's own reason, is always there


def test_an_appendix_with_rows_breaks_the_page_and_one_without_does_not(tmp_path, site, run_dir):
    """The two halves of the same rule: the appendices of the standard run have rows and start a
    fresh page; the same report over an empty inventory has nothing to break, and a two-line
    "nothing was found" does not get a page to itself."""
    page = render_annex(build_context(run_dir, site, NOW))
    assert '<section id="annex-b" class="page"' in page
    assert '<section id="annex-c" class="page"' in page
    # this run ran no smb and no tls stage, so those two appendices have no rows here either
    assert '<section id="annex-d">' in page and '<section id="annex-e">' in page
    empty = render_annex(build_ctx(tmp_path / "empty", site, over={
        "inventory.json": [], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}}))
    assert '<section id="annex-a" class="page"' in empty, "the inventory appendix still starts a page"
    for letter in ("b", "c", "d", "e"):
        assert f'<section id="annex-{letter}">' in empty, f"Appendix {letter} breaks a page or is not on the page at all"


# --- escaping ----------------------------------------------------------------------------------

def test_a_hostile_device_name_cannot_start_a_script(tmp_path, site):
    """A name is text. Everything the run read off the wire arrives escaped, wherever it lands."""
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [device("192.0.2.7", netbios=HOSTILE, role="camera",
                                  ports=[port(80, service="http")])],
        "findings.json": {"findings": [dict(F_AGENT, devices=[{"id": "192.0.2.7",
                                                              "name": HOSTILE}])],
                          "rule_errors": []},
        "diff.json": None, "wazuh.json": None})
    for page in (render_main(ctx), render_annex(ctx)):
        assert HOSTILE not in page
        assert "&lt;script&gt;hostile&lt;/script&gt;" in page
        assert "<script" not in page


def test_an_org_with_a_quote_survives_css_string_escaping(tmp_path):
    """A `@page` box holds a CSS string, not HTML, so a quote in an organisation's name is escaped
    the CSS way, with a backslash: an HTML entity would print as the characters `&#34;`."""
    make_site(tmp_path, org='Lab "SOC" Org')
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    for page in (render_main(ctx), render_annex(ctx)):
        assert 'Lab \\22 SOC\\22  Org' in page        # CSS hex escape: the string cannot end early
        assert 'content:"Lab "SOC"' not in page


def test_an_org_cannot_close_the_style_element_or_break_the_css_string(tmp_path, site):
    """site.yml is hand-edited: a `</style>` or a newline in it must stay inside the CSS string."""
    plain_ctx = build_context(plant(tmp_path / "plain"), site, NOW)
    make_site(tmp_path / "hostile", org='SOC </style><script>alert(1)</script>\nnext')
    ctx = build_context(plant(tmp_path / "hostile"), load_site(SITE, root=tmp_path / "hostile"), NOW)
    for render in (render_main, render_annex):
        page = render(ctx)
        assert "<script>" not in page and page.count("</style>") == render(plain_ctx).count("</style>")
        assert "\\3c /style\\3e " in page and "\\a next" in page


# R1 A3 + B1: the site's own report.footer is back in the running footer (v2_css), with v1's two escaping tests
def test_a_footer_with_a_quote_survives_css_string_escaping(tmp_path):
    make_site(tmp_path, footer='Lab "SOC" Org')
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    for page in (render_main(ctx), render_annex(ctx)):
        assert 'Lab \\22 SOC\\22  Org' in page        # CSS hex escape: the string cannot end early
        assert 'Lab &#34;SOC' not in page and 'Lab "SOC"' not in page          # neither an HTML entity nor a raw quote


def test_a_footer_cannot_close_the_style_element_or_break_the_css_string(tmp_path, site):
    plain_ctx = build_context(plant(tmp_path / "plain"), site, NOW)
    make_site(tmp_path / "hostile", footer='SOC </style><script>alert(1)</script>\nnext')
    ctx = build_context(plant(tmp_path / "hostile"), load_site(SITE, root=tmp_path / "hostile"), NOW)
    for render in (render_main, render_annex):
        page = render(ctx)
        assert "<script>" not in page and page.count("</style>") == render(plain_ctx).count("</style>")
        assert "\\3c /style\\3e " in page and "\\a next" in page


def test_a_footer_that_is_the_org_is_not_printed_twice(tmp_path):
    make_site(tmp_path, footer=ORG)
    page = render_main(build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW))
    foot = page[page.index("@bottom-left"):page.index("@bottom-right")]
    assert ORG not in foot


def test_an_earlier_pdf_does_not_pass_for_a_print_that_wrote_nothing(page_files):
    html_path, pdf_path = page_files
    pdf_path.write_bytes(b"%PDF-1.4 from last week")
    with pytest.raises(ReportError, match="no PDF"):
        render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=FakeChrome(payload=None))
    assert not pdf_path.exists()          # NEXT 132 S-2: the old PDF is gone before the print (mutant: no unlink), not just ignored


# --- finding chrome ----------------------------------------------------------------------------

def test_the_chrome_path_env_wins_over_the_path(monkeypatch, tmp_path):
    fake = tmp_path / "chrome-bin"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("CHROME_PATH", str(fake))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/google-chrome")
    assert find_chrome() == str(fake)


def test_a_blank_chrome_path_is_no_chrome_at_all(monkeypatch):
    monkeypatch.setenv("CHROME_PATH", "")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium")
    assert find_chrome() == "/usr/bin/chromium"


def test_without_the_env_it_tries_the_four_browsers_in_order(monkeypatch):
    tried = []

    def which(name):
        tried.append(name)
        return "/usr/bin/chromium-browser" if name == "chromium-browser" else None

    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", which)
    assert find_chrome() == "/usr/bin/chromium-browser"
    assert tried == ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]


def test_no_chrome_on_the_machine_is_reported_as_none(monkeypatch):
    monkeypatch.delenv("CHROME_PATH", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert find_chrome() is None


# --- printing the pdf --------------------------------------------------------------------------

class FakeChrome:
    """A stand-in for the Chrome subprocess: records the argv and keywords it was handed and writes
    bytes to the `--print-to-pdf=` target, the way the real browser leaves the file behind."""

    def __init__(self, *, payload=b"%PDF-1.7 a page\n", returncode=0, raises=None):
        self.payload, self.returncode, self.raises = payload, returncode, raises
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if self.raises:
            raise self.raises(list(argv))
        if self.payload is not None:
            Path(self.target(argv)).write_bytes(self.payload)
        return subprocess.CompletedProcess(list(argv), self.returncode, "", "")

    @staticmethod
    def target(argv):
        flags = [a for a in argv if a.startswith("--print-to-pdf=")]
        assert len(flags) == 1, f"no single --print-to-pdf= in {argv}"
        return flags[0].split("=", 1)[1]


@pytest.fixture
def page_files(tmp_path):
    html_path, pdf_path = tmp_path / "report.html", tmp_path / "report.pdf"
    html_path.write_text("<!doctype html><p>x</p>", encoding="utf-8")
    return html_path, pdf_path


def test_render_pdf_hands_chrome_exactly_the_argv_the_plan_pins(page_files):
    html_path, pdf_path = page_files
    printed = FakeChrome()
    assert render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome",
                      run=printed) == pdf_path
    argv, kwargs = printed.calls[0]
    # one flag is the run's, not the plan's: the throwaway profile this print made for itself
    assert argv[:6] == ["/usr/bin/google-chrome", "--headless=new", "--disable-gpu",
                        "--no-sandbox", "--no-pdf-header-footer", "--no-proxy-server"]
    assert argv[6].startswith("--user-data-dir=")
    profile = argv[6].split("=", 1)[1]
    # NEXT 127 N3: the browser prints into its own profile; the engine renames the file onto report.pdf afterwards
    assert argv[7:] == [f"--print-to-pdf={profile}/report.pdf.part", "--virtual-time-budget=10000",
                        html_path.resolve().as_uri()]
    assert kwargs.get("timeout") == 120           # a browser that hangs must not hang the report


# --- the throwaway profile, and killing a hung browser whole (audit 13) -------------------------

class ProfileProbe(FakeChrome):
    """The fake browser, looking at the profile it was handed: a directory, in the folder the PDF
    lands in, that exists while the print is running."""

    def __call__(self, argv, **kwargs):
        dirs = [a.split("=", 1)[1] for a in argv if a.startswith("--user-data-dir=")]
        assert len(dirs) == 1, f"not exactly one --user-data-dir= in {argv}"
        self.profile, self.existed = dirs[0], Path(dirs[0]).is_dir()
        return super().__call__(argv, **kwargs)


def test_chrome_gets_a_profile_of_its_own_inside_the_run_folder(page_files):
    """No --user-data-dir and Chrome makes a profile under $HOME: two runs share one profile, a
    locked profile fails the print, and browser state from a run sits in a home directory."""
    html_path, pdf_path = page_files
    probe = ProfileProbe()
    render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=probe)
    assert probe.existed, "the profile was named but not there for the browser to use"
    assert Path(probe.profile).is_absolute() and Path(probe.profile).parent == pdf_path.parent
    assert Path(probe.profile).name.startswith(report.PROFILE_PREFIX)


def test_the_profile_is_left_behind_by_no_print(page_files):
    """A print that fails leaves the run folder as it found it: the profile goes either way, so a
    failed report does not pile browser junk into the folder the analyst reads."""
    html_path, pdf_path = page_files
    for broken in (FakeChrome(returncode=1), FakeChrome(payload=None),
                   FakeChrome(raises=lambda argv: subprocess.TimeoutExpired(argv, 120))):
        with pytest.raises(ReportError):
            render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=broken)
        assert not [p for p in pdf_path.parent.iterdir()
                    if p.name.startswith(report.PROFILE_PREFIX)]


def test_print_in_group_starts_the_browser_in_its_own_session(tmp_path):
    """`subprocess.run` puts the child in this process's group; a timeout would then kill the
    leader and leave a daemon. A new session makes the leader its own group, so the kill is whole."""
    seen = tmp_path / "pids"
    script = tmp_path / "browser.py"
    script.write_text("#!" + sys.executable + "\n"
                      "import os, sys\n"
                      f"with open({str(seen)!r}, 'w') as f:\n"
                      "    f.write(f'{os.getpid()} {os.getpgid(0)} ' + sys.stdin.read())\n"
                      "sys.stdout.write('printed\\n')\n", encoding="utf-8")
    script.chmod(0o755)
    done = report._print_in_group([sys.executable, str(script)], timeout=60, capture_output=True,
                                  text=True, stdin=subprocess.DEVNULL)
    assert done.returncode == 0 and done.stdout == "printed\n"    # the caller still gets a run()
    pid, pgid = seen.read_text().split()
    assert pid == pgid, "the browser is not its own session: a group kill would miss its children"


def test_a_hung_browser_and_its_child_are_both_killed(tmp_path, monkeypatch):
    """The real thing, with a stand-in browser that hangs: the timeout is a ReportError, the child
    the browser started is gone with it, and no profile dir is left in the run folder.

    NEXT 625: the print's 1 s timeout is measured from the browser's OWN readiness, never from a loaded
    VM's exec. The stand-in writes its child's pid and only then hangs; the test waits for that pid
    file first (bounded, loud) and hands the real `communicate(timeout=1)` on after it, so the same
    1 s still times out and the same group kill still takes the browser and its child. Was
    `FileNotFoundError` on child.pid under load: the 1 s had run out while the interpreter was still
    starting, so the kill left the test nothing to check."""
    import os
    import time

    child_pid = tmp_path / "child.pid"
    browser = tmp_path / "fake-browser.py"
    browser.write_text("#!" + sys.executable + "\n"
                       "import os, subprocess, sys, time\n"
                       f"child = subprocess.Popen(['sleep', '30'])   # a child in this group\n"
                       f"pid_path = {str(child_pid)!r}\n"
                       "with open(pid_path + '.tmp', 'w') as f:   # same directory: os.replace is atomic\n"
                       "    f.write(str(child.pid))\n"
                       "os.replace(pid_path + '.tmp', pid_path)   # exists() implies the full content\n"
                       "time.sleep(30)\n", encoding="utf-8")
    browser.chmod(0o755)
    html_path = tmp_path / "report.html"
    html_path.write_text("<!doctype html><p>x</p>", encoding="utf-8")
    pdf_path = tmp_path / "report.pdf"

    real_communicate = subprocess.Popen.communicate

    def communicate_once_ready(proc, input=None, timeout=None):
        if timeout is not None:            # the print's own timeout: start it only once the browser is up
            end = time.monotonic() + 30
            while not child_pid.exists():
                if proc.poll() is not None:
                    raise AssertionError("the stand-in browser exited before it wrote its child's pid")
                if time.monotonic() >= end:
                    raise AssertionError(f"the stand-in browser never wrote {child_pid.name}")
                time.sleep(0.02)
        return real_communicate(proc, input, timeout=timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate_once_ready)
    with pytest.raises(ReportError, match="did not finish in 1 s"):
        render_pdf(html_path, pdf_path, chrome=str(browser), timeout=1)
    pid = int(child_pid.read_text())

    def gone() -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        return False

    deadline = time.time() + 10                       # SIGTERM, then SIGKILL, both to the group
    while time.time() < deadline and not gone():
        time.sleep(0.1)
    assert gone(), "the browser's child outlived the print that hung"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(report.PROFILE_PREFIX)]


@pytest.mark.parametrize("broken", [
    pytest.param(lambda: FakeChrome(returncode=1), id="exit-1"),
    pytest.param(lambda: FakeChrome(payload=None), id="no-file-left"),
    pytest.param(lambda: FakeChrome(payload=b""), id="empty-file-left"),
    pytest.param(lambda: FakeChrome(
        raises=lambda argv: subprocess.TimeoutExpired(argv, 120)), id="timeout")])
def test_every_way_the_print_can_fail_is_a_report_error(page_files, broken):
    """A missing or empty PDF counts as a failure: half a report must not be handed out as a whole
    one, and a hung browser is Chrome's failure to report, not the caller's to catch."""
    with pytest.raises(ReportError):
        render_pdf(page_files[0], page_files[1], chrome="/usr/bin/google-chrome", run=broken())


def test_no_chrome_at_all_is_a_report_error_not_a_traceback(page_files, monkeypatch):
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    printed = FakeChrome()
    with pytest.raises(ReportError):
        render_pdf(page_files[0], page_files[1], run=printed)
    assert printed.calls == [], "Chrome was run although none could be found"


# --- generate ----------------------------------------------------------------------------------

@pytest.fixture
def fake_print(monkeypatch):
    """`generate` starts Chrome itself, so the print is stood in for: the page it writes first and
    the arguments it passes on are what this task is about, not what a browser does with them."""
    calls = []

    def fake_render_pdf(html_path, pdf_path, chrome=None, **kwargs):
        calls.append((html_path, pdf_path, chrome))
        Path(pdf_path).write_bytes(b"%PDF-1.7 a page\n")
        return Path(pdf_path)

    monkeypatch.setattr(report, "render_pdf", fake_render_pdf)
    return calls


def test_generate_writes_both_files_into_the_run_folder_it_read(tmp_path, site, run_dir,
                                                               fake_print):
    """`scan report` points at a finished run folder; the page and the PDF land beside the artefacts
    they were counted from, and the page carries what build_context computed from those files."""
    html_path, pdf_path = generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    annex_path, annex_pdf = report.annex_paths(run_dir)                                      # NEXT 168 (plan C3)
    assert html_path == run_dir / "report.html" and pdf_path == run_dir / "report.pdf"
    assert annex_path == run_dir / "annex.html" and annex_pdf == run_dir / "annex.pdf"      # NEXT 168
    assert fake_print == [(html_path, pdf_path, "/usr/bin/chromium"), (annex_path, annex_pdf, "/usr/bin/chromium")]
    assert pdf_path.read_bytes().startswith(b"%PDF")
    page = html_path.read_text(encoding="utf-8")
    # C4a: the page is the v2 main report, which prints rule titles in client words (S3): the
    # rule "No Wazuh agent" reads "No SIEM agent", with the verbatim title in mono beside its rule id
    # (the pen 29 Nov, review afb3447c item 1); the annex has no findings list.
    for text in ("Internal Network Scan", ORG, "SMB signing not required", "No SIEM agent",
                 "Web panel exposed", "192.0.2.9", "file01.lab", "7.95",
                 "This step did not run in this scan.", DIFF["previous"], "counter(pages)"):
        assert text in page, f"the rendered page does not carry {text}"
    assert "site has no nuclei templates" not in page                       # r7c: the step's own reason is the annex's
    assert "site has no nuclei templates" in annex_path.read_text(encoding="utf-8")


def test_generate_writes_the_page_before_it_prints(tmp_path, site, run_dir, monkeypatch):
    """The page is the artefact a reader can always have; only the PDF needs a browser."""
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    with pytest.raises(ReportError):
        generate(run_dir, site, NOW)
    assert (run_dir / "report.html").is_file()
    assert not (run_dir / "report.pdf").exists()


def test_a_run_that_recorded_no_stages_never_claims_every_stage_ran(bare_ctx):
    """An imported run (12 Nov) carries no stage list: saying "every stage ran" would be invented."""
    ctx = dict(bare_ctx, method=dict(bare_ctx["method"], stages=[]))
    page = render_main(ctx)
    assert "every stage ran to the end" not in page
    assert "recorded no stages" in page


def test_engine_warnings_are_stated_on_the_findings_page(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ctx = dict(ctx, warnings=["IEEE vendor table missing: every vendor reads unknown"])
    page = part(render_main(ctx), "findings")
    assert 'id="engine-warnings"' in page and "IEEE vendor table missing" in page


# --- M5 Task 8: appendices D and E, rejected tools ---------------------------------------------
import test_report_context as trc                                    # noqa: E402


@pytest.fixture
def m5_html(tmp_path, site, monkeypatch):
    monkeypatch.setattr(trc, "STAGES", trc.M5_STAGES)
    hostile = dict(trc.SSH_AUDIT, software=HOSTILE)
    devices = [dict(trc.M5_DEVICES[0], ssh=[hostile]), *trc.M5_DEVICES[1:]]
    tools = dict(trc.TOOL_VERSIONS, httpx={"path": "/usr/bin/httpx", "version": None,
                                           "privileged": False,
                                           "rejected": "not httpx: identity check failed"})
    ctx = build_ctx(tmp_path, site, tools=tools, over={"inventory.json": devices})
    return render_main(ctx), render_annex(ctx)


def test_appendix_d_is_the_smb_fingerprint_table(m5_html):
    body = annex_part(m5_html[1], "D")
    row = row_holding(body, "lab.example")
    for value in ("192.0.2.5", "FILE01", "Windows Server 2019", "not-required", "enabled"):
        assert value in row


def test_appendix_e_holds_tls_and_ssh_weaknesses_escaped(m5_html):
    main, annex = m5_html
    body = annex_part(annex, "E")
    assert "TLS1" in row_holding(body, "offered (deprecated)")
    row = row_holding(body, "ssh-rsa, hmac-sha1")
    assert "CVE-2021-41617" in row and "&lt;script&gt;" in row and HOSTILE not in annex and HOSTILE not in main


def test_a_rejected_tool_is_named_in_the_methodology(m5_html):
    row = row_holding(part(m5_html[0], "method"), "httpx")
    assert "rejected" in row and "identity check failed" in row


def test_a_rejected_tool_is_named_and_said_rejected_with_no_path(m5_html):
    """R1 A5 (M8): the rejected tool keeps its name and its reason; its path is printed on neither page."""
    assert "rejected: not httpx: identity check failed" in row_holding(part(m5_html[0], "method"), "httpx")
    assert all("/usr/bin/httpx" not in page for page in m5_html)


def test_appendices_d_and_e_say_nothing_was_found_or_not_checked(tmp_path, site, monkeypatch):
    page = render_annex(build_ctx(tmp_path, site))                 # no smb/tls/ssh stage ran
    for letter in ("D", "E"):
        assert "not checked" in annex_part(page, letter)
    monkeypatch.setattr(trc, "STAGES", trc.M5_STAGES)
    clean = [dict(d, smb=None, tls_issues=[], ssh=[]) for d in DEVICES]
    page = render_annex(build_ctx(tmp_path / "2", site, over={"inventory.json": clean}))
    for letter in ("D", "E"):
        body = annex_part(page, letter)
        says_nothing(body)
        assert "not checked" not in body


def test_chrome_starts_without_a_shell_proxy(page_files, monkeypatch):
    """NEXT 105 (laptop NIT): the print inherited HTTP(S)_PROXY from the operator's shell."""
    for name in ("HTTP_PROXY", "https_proxy", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.setenv(name, "http://proxy.example.com:3128")
    monkeypatch.setenv("KEEP_ME", "yes")
    html_path, pdf_path = page_files
    printed = FakeChrome()
    render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
    env = printed.calls[0][1]["env"]
    assert not [n for n in env if n.upper().endswith("_PROXY")] and env["KEEP_ME"] == "yes"


def test_chrome_is_told_not_to_use_a_proxy_at_all(page_files):
    """NEXT 105 NIT-1: besides the stripped variables, Chrome also reads the system/PAC proxy settings."""
    html_path, pdf_path = page_files
    printed = FakeChrome()
    render_pdf(html_path, pdf_path, chrome="/usr/bin/google-chrome", run=printed)
    assert "--no-proxy-server" in printed.calls[0][0]
