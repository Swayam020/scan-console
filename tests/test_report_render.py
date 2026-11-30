"""The rendering step of the report (M4 Task 3): the context becomes a house-format page, the page
becomes a PDF through headless Chrome.

Nothing new is computed here. `render_html` is handed exactly what Task 2's `build_context` returns
and must put every part of it in front of a reader: the cover, the five KPIs, the summary sentences,
every finding with the devices it fired on, the service table, the monitoring picture, the changes
since the previous run, the action list, how the run was made and the three appendices. Each figure
and name is asserted inside the section that is meant to carry it, so a number cannot satisfy an
assertion by turning up somewhere else on the page.

Two properties of a printed page are checked as properties rather than as fixed markup. The header,
the signature and "Page N of M" must come from CSS `@page` margin boxes: that is the house rule and
the only way Chrome 131+ prints page numbers. And every value taken from the run files must arrive
escaped — a device that answered with the name `<script>` is a name, not markup, and the page carries
no script and no inline handler at all. The stylesheet is the skill's, copied verbatim into
`scanengine/templates/house.css`, so the tests take its shape from that file instead of restating it.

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

Section 1's KPI strip keeps its five tiles (M7 Task 17, E6): the count of devices the run gave no
role to is a KPI, and it is printed inside the devices tile's own caption, so a test that counts the
tiles or reads their classes says what it said before this number existed.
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
from scanengine.report import (ReportError, build_context, find_chrome, generate, render_html,
                               render_pdf)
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
# Section 7's fallback for a run that recorded no site (an M1 folder): the policy is not unknown to
# the product, only to this report, and the page says which.
NO_POLICY = "No site is recorded for this run, so its retention policy is not known here."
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
    return render_html(build_context(run_dir, site, NOW))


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

def house_lines():
    """The house stylesheet as the file holds it, non-blank lines only: it is a verbatim copy, so
    the tests take its shape from the file rather than restating any of it."""
    body = (TEMPLATES / "house.css").read_text(encoding="utf-8")
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    assert len(lines) >= 8, f"house.css looks like a stub: {len(lines)} lines"
    return lines


def cover(html):
    """Everything before section 1: the cover block."""
    match = re.search(r"<h[1-3][^>]*>[^<]*Executive summary", html)
    assert match, "the page has no executive summary section"
    return html[:match.start()]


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


def kpi_tiles(html):
    """The KPI strip's values, in order, each as (its class, its text): what a tile is printed as is
    as much of a fact about it as what it prints, so the two are read together."""
    body = section(html, "Executive summary")
    return re.findall(r'<span class="(v[^"]*)">([^<]*)</span>', body)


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

def test_the_page_is_a_standalone_printable_document_with_no_scripting(html):
    """Autoescape on and everything served from inside the file: no script, no inline handler, and
    no reference to anything an offline reader cannot reach."""
    assert html.lstrip().lower().startswith("<!doctype html>")
    assert "<html" in html and "</html>" in html
    assert "<script" not in html
    assert not re.search(r"\son[a-z]+\s*=", html), "an inline JS handler reached the page"
    assert not re.search(r'(?:src|href)\s*=\s*"[^"]*?//', html), "an external resource is linked"


def test_the_house_stylesheet_is_inlined_and_the_report_only_adds_its_page_boxes(html):
    """The skill's stylesheet goes in as it stands, and what the report adds of its own — the
    `@page` margin boxes, and the couple of rules an appendix or the KPI strip needs — comes after
    it, so a house rule is only ever overridden deliberately and in the open."""
    lines = house_lines()
    for line in (lines[0], lines[-1]):
        assert line in html, f"the house stylesheet is not inlined whole: {line!r}"
    assert (TEMPLATES / "report-extra.css").is_file(), \
        "the report has no stylesheet of its own for the page boxes"
    assert html.index(lines[-1]) < html.index('content: "Page " counter(page)'), \
        "the report's own CSS precedes the house CSS"


def test_the_kpi_strip_lays_out_whichever_tiles_the_page_prints(html):
    """A no-SIEM page prints three tiles, any other five: a fixed five-column strip would leave the
    three sitting in three fifths of the row, so the rule the page ends up with — the last one,
    since house.css is inlined first and every later sheet may override it — repeats to fit."""
    grids = [r for r in re.findall(r"\.kpis\s*\{([^}]*)\}", html) if "grid-template-columns" in r]
    assert grids, "no stylesheet on the page sets the KPI grid"
    assert "repeat(auto-fit" in grids[-1], f"the KPI grid is not auto-fitting: {grids[-1]}"
    assert "repeat(5" not in grids[-1], f"the KPI grid pins five columns: {grids[-1]}"


def test_the_page_header_footer_and_page_numbers_are_css_page_margin_boxes(html):
    """No `position: fixed`, nothing a browser could drop between pages: the running header, the
    signature and `Page N of M` are all `content:` strings inside `@page`, taken from the context.
    Only the report's own additions are checked, since the house file is a verbatim copy."""
    assert "@page" in html
    assert '"Internal Network Scan · Lab Org"' in html        # the meta title, then the org
    assert f'"{FOOTER}"' in html                              # the site's own footer
    assert 'content: "Page " counter(page) " of " counter(pages)' in html
    assert "position: fixed" not in html[html.index(house_lines()[-1]):]


def test_the_cover_names_the_run_it_reports_on(html):
    top = cover(html)
    for text in ("Internal Network Scan", ORG, SITE, RUN_ID, RANGE, PROFILE, EID, SCANNER,
                 "2026-11-12 14:50 IST", "2026-11-12 15:30 IST", "2026-11-13 14:30 IST"):
        assert text in top, f"the cover does not say {text}"


# --- 1 executive summary ------------------------------------------------------------------------

def test_the_summary_strip_shows_the_five_kpis(html):
    """Devices, agent coverage, worst findings, findings in all, alerts — every one of them counted
    from the planted files: 3 devices, 1 of them agented, 2 high or critical, 3 findings, 7 alerts."""
    body = section(html, "Executive summary")
    for label in ("device", "agent", "critical", "finding", "alert"):
        assert label in body.lower(), f"the strip has no KPI about {label}"
    shows_number(body, "3")           # devices, and findings in all
    assert "1/3" in body              # agent coverage, as the plan writes it: a/d
    shows_number(body, "2")           # high + critical
    shows_number(body, "7")           # alerts the SIEM raised about this scan


def test_the_summary_lists_the_sentences_the_context_produced(html, run_dir, site):
    body = section(html, "Executive summary")
    for point in build_context(run_dir, site, NOW)["summary_points"]:
        assert point in body, f"a summary point is missing: {point}"


def test_agent_coverage_the_run_never_checked_is_a_sentence_not_a_zero(unchecked_ctx):
    """The run never looked, so the strip cannot claim `0/3`: it says it does not know instead."""
    body = section(render_html(unchecked_ctx), "Executive summary")
    assert "1/3" not in body
    assert "not checked" in body


def test_a_run_that_never_asked_the_siem_shows_a_dash_for_alerts(tmp_path, site):
    """No `wazuh.json` is not zero alerts: the KPI has no figure, and the summary says why."""
    body = section(render_html(build_ctx(tmp_path, site, over={"wazuh.json": None})),
                   "Executive summary")
    assert "—" in body
    assert "SIEM alerts were not checked" in body


def test_a_kpi_figure_keeps_the_big_setting_and_a_word_does_not(html):
    """Every tile of a run that looked at everything shows a number, and a number keeps the big
    setting: no tile on this page is the text setting."""
    tiles = kpi_tiles(html)
    assert len(tiles) == 5, f"five tiles, found {len(tiles)}"
    assert [cls for cls, _ in tiles] == ["v"] * 5, tiles


def test_a_kpi_with_no_agent_figure_says_so_in_words_at_a_smaller_size(unchecked_ctx):
    """The run never looked, so the agent tile has no figure to show: words, and in the smaller
    setting — words at figure size read as a number the reader cannot parse. This run has no
    alerts file either, so the alerts tile is set the same way."""
    tiles = kpi_tiles(render_html(unchecked_ctx))
    assert ("v text", "not checked") in tiles, tiles
    assert ("v text", "—") in tiles, tiles


def test_a_kpi_with_no_alert_figure_says_so_while_the_figures_it_has_stay_big(bare_ctx):
    """No `wazuh.json` is not zero alerts, so the alerts tile has no figure and takes the text
    setting; the agent tile of this run was looked up and keeps the figure it has."""
    tiles = kpi_tiles(render_html(bare_ctx))
    assert ("v text", "—") in tiles, tiles
    assert ("v text", "not checked") not in tiles
    assert any(cls == "v" and "/" in text for cls, text in tiles), tiles


def test_the_devices_tile_carries_the_unknown_count_in_its_caption(tmp_path, site):
    """E6: the unknown count is a KPI that should fall run over run, and the strip keeps the five
    tiles the tests above pin — the number goes inside the devices tile's own caption, so no sixth
    cell appears and no figure loses the big setting."""
    hosts = [device("192.0.2.5", netbios="HOST01", role="workstation",
                    ports=[port(22, service="ssh", product="OpenSSH 9.6")],
                    agent={"id": "3", "name": "host01.lab", "os": "Linux"}),
             device("192.0.2.7", netbios="BOX02", role="unknown", ports=[port(8888)])]
    page = render_html(build_ctx(tmp_path, site, over={
        "inventory.json": hosts, "diff.json": None,
        "findings.json": {"findings": [], "rule_errors": []}}))
    assert "Devices found; 1 of unknown role" in plain(section(page, "Executive summary"))
    tiles = kpi_tiles(page)
    assert len(tiles) == 5, f"five tiles, found {len(tiles)}"
    assert [cls for cls, _ in tiles] == ["v"] * 5, tiles


def test_a_run_that_gave_every_device_a_role_says_so_in_the_same_caption(html):
    """The same caption over a run that labelled all three hosts: the count is printed at nought too,
    which is the only way a reader can see it fall from one report to the next."""
    assert "Devices found; 0 of unknown role" in plain(section(html, "Executive summary"))


# --- 2 findings ---------------------------------------------------------------------------------

def test_every_finding_is_a_card_with_its_rule_its_devices_and_its_action(html):
    body = section(html, "Findings")
    assert len(re.findall(r'class="[^"]*\bfinding\b', body)) >= 3
    for title, rule, devices, action in (
            ("SMB signing not required", "smb-unsigned", (("FILE01", "192.0.2.5"),),
             "Require SMB signing on every file server."),
            ("No Wazuh agent", "no-agent", (("CAM01", "192.0.2.7"), ("ADMIN", "192.0.2.9")),
             "Enrol the host with the Wazuh manager."),
            ("Web panel exposed", "web-panel", (("CAM01", "192.0.2.7"),),
             "Confirm the panel should face the LAN.")):
        assert title in body, f"no card for {title}"
        assert rule in body, f"the card for {title} does not name the rule"
        assert action in body, f"the card for {title} does not give the action"
        for name, ip in devices:
            assert name in body and ip in body, f"{title} does not name {name} ({ip})"


def test_finding_cards_are_ordered_worst_first_and_carry_their_severity(html):
    """The house severity classes are how the cards are coloured, so they have to be in the markup,
    and the critical card has to be the one a reader meets first."""
    body = section(html, "Findings")
    places = [body.index(t) for t in ("SMB signing not required", "No Wazuh agent")]
    assert places == sorted(places), "the critical finding is not first"
    for cls, badge in (("f-critical", "critical"), ("f-high", "high"), ("f-info", "info")):
        assert cls in body, f"no card carries {cls}"
        assert badge in body.lower()


def test_the_rule_errors_the_run_reported_are_stated_on_the_findings_page(html):
    body = section(html, "Findings")
    assert RULE_ERRORS[0] in body
    assert re.search(r'class="[^"]*\bnote\b', body), "a rule error is not in a note"


# --- 2's accepted risks (M7 Task 14): a date, a name, and the file that would not read ------------

SECOND_CARD = "Web panel exposed"        # the finding of the same run the site accepted nothing on


def exc_page(tmp_path, site, **run) -> str:
    """The page of a run holding one finding the site can accept and one it cannot."""
    return render_html(build_context(exc_run(tmp_path, **run), site, NOW))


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
    body = section(accepted_page, "Findings")
    assert EXC_UNTIL_TEXT in between(body, EXC_TITLE, "Action:")
    assert body.count(EXC_UNTIL_TEXT) == 2, "one date per excepted device"


def test_the_acceptance_says_who_signed_it_and_the_card_is_unchanged(accepted_page):
    """Under the action the run still asks for, in the words the plan pins: the decision, the person,
    the reason. The badge, the card and the action are the ones this finding always had."""
    body = section(accepted_page, "Findings")
    assert EXC_ACCEPTED in between(body, EXC_ACTION, SECOND_CARD)
    assert 'class="finding f-high"' in body
    assert EXC_ACTION in body


def test_the_count_line_sits_above_the_findings_and_counts_them_all(accepted_page):
    """One line, once, above the cards, saying the count out of the findings this report lists: an
    accepted finding is still listed, which is the whole point of counting it this way."""
    body = plain(section(accepted_page, "Findings"))
    assert EXC_COUNT_LINE in body
    assert body.index("are accepted for a date") < body.index(EXC_TITLE)


@pytest.mark.parametrize("decision, words", [("accepted-risk", EXC_ACCEPTED),
                                             ("false-positive", EXC_FALSE_POSITIVE)])
def test_either_decision_prints_its_own_words(tmp_path, site, decision, words):
    """Two decisions, two sentences: a risk the site chose to carry is not the same statement as a
    finding the site says was never true, and the page does not merge them."""
    plant_exceptions(site.dir, exception_item(decision=decision),
                     exception_item(device="192.0.2.7", decision=decision))
    assert words in plain(section(exc_page(tmp_path, site), "Findings"))


def test_a_partly_excepted_finding_prints_one_date_and_no_line(tmp_path, site):
    """Half a finding signed off is not one finding accepted: the date belongs to the host the site
    did except, the card carries no acceptance, and nothing is counted above the cards."""
    plant_exceptions(site.dir, exception_item())                # 192.0.2.9 of the two hosts
    body = section(exc_page(tmp_path, site), "Findings")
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
    assert "accepted" not in section(exc_page(tmp_path, site), "Findings").lower()


def test_an_exception_line_the_site_cannot_read_joins_the_rule_errors(tmp_path, site):
    """One block, two lists: what the run's rules would have caught and what this site's exception
    lines would have annotated are the same kind of unknown, and a reader who came for the rules that
    did not run has to be told the file that would not read, too."""
    plant_exceptions(site.dir, EXC_NOT_SIGNED)                  # every key but the approver
    page = exc_page(tmp_path, site)
    blocks = note_blocks(page, "These rules could not be read")
    assert len(blocks) == 1, "the two lists are in the one block the page already had"
    assert RULE_ERRORS[0] in blocks[0]
    assert EXC_PROBLEM in blocks[0]
    assert EXC_PROBLEM_HEADING in plain(blocks[0])
    assert len(re.findall(r"<ul\b", blocks[0])) == 2, blocks[0]
    assert plain(page).count("what they would have annotated is unknown") == 1


def test_an_exception_file_that_holds_no_list_is_stated_without_any_rule_error(tmp_path, site):
    """A whole file that says nothing readable is one line, and the block prints for it alone: this
    run's rules all read, both findings are still listed, and no figure elsewhere changed."""
    (site.dir / EXCEPTIONS_FILE).write_text("exceptions: 3\n", encoding="utf-8")
    page = exc_page(tmp_path, site, doc=dict(EXC_DOC, rule_errors=[]))
    body = section(page, "Findings")
    assert EXC_PROBLEM_HEADING in plain(body)
    assert "exceptions must be a list of items" in body
    assert body.count('class="finding') == 2, "both findings are still on the page"
    assert "are accepted for a date" not in body


# --- 3 exposed services -------------------------------------------------------------------------

def test_the_services_table_holds_one_row_per_service_with_its_device_count(html):
    body = section(html, "Exposed services")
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


def test_the_services_table_leads_with_the_widest_spread(html):
    """Widest spread first, then by port, so a reader meets ssh before 3389 and 3389 before 8000."""
    body = section(html, "Exposed services")
    places = [figure_position(body, p) for p in (22, 80, 445, 3389, 8000)]
    assert places == sorted(places), "the service rows are not in the order the context counted"


def test_a_single_host_run_still_fills_the_service_table(bare_ctx):
    """One host, one open port: the service table is about what answered, so it stands even when
    everything else the run could have said came up empty."""
    body = section(render_html(bare_ctx), "Exposed services")
    assert "ssh" in body and "22" in body and "LAP01" in body


# --- 4 monitoring coverage ----------------------------------------------------------------------

def test_the_coverage_section_names_the_monitored_and_the_unmonitored(html):
    body = section(html, "Monitoring coverage")
    assert "file01.lab" in body and "192.0.2.5" in body       # the agented host, by both names
    assert "workstation" in body and "192.0.2.9" in body      # unmonitored, grouped by role
    assert "192.0.2.7" in body                                # a camera: a host, not a role


def test_the_alerts_the_siem_raised_are_listed_by_agent(html):
    body = section(html, "Monitoring coverage")
    alert_rows = [r for r in rows(body) if "2501" in r]
    assert len(alert_rows) == 2, f"one row per alert group, found {len(alert_rows)}"
    for agent, count in (("CAM01", 5), ("ADMIN", 2)):
        assert any(agent in r and f">{count}<" in r for r in alert_rows), \
            f"no row gives {agent} its {count} alert(s)"
    assert "Scanned ports" in body


def test_a_run_that_never_asked_the_siem_says_so_in_coverage(tmp_path, site):
    body = section(render_html(build_ctx(tmp_path, site, over={"wazuh.json": None})),
                   "Monitoring coverage")
    assert "2501" not in body and "Scanned ports" not in body
    assert re.search(UNKNOWN, body, re.I), "coverage states nothing about not checking"


def test_coverage_of_hosts_whose_agent_state_was_never_looked_at_says_so(unchecked_ctx):
    body = section(render_html(unchecked_ctx), "Monitoring coverage")
    assert "file01.lab" not in body
    assert re.search(UNKNOWN, body, re.I)


def test_a_site_with_no_siem_says_that_once_and_says_nothing_else_about_agents(tmp_path):
    """A report for a site whose `siem:` type is `none` has no register to report on: section 4
    holds the one line that explains the empty section, and none of the sentences — not the agent
    lists, not the alerts, not either of the two "was not checked" lines, which would each blame
    the run for what the site.yml decided."""
    root = tmp_path / "no-siem"
    make_site(root, name="none-site", siem=NO_SIEM)
    none = load_site("none-site", root=root)
    body = section(render_html(build_ctx(tmp_path / "run", none)), "Monitoring coverage")
    assert "No SIEM is configured for this site." in body
    assert 'id="no-siem"' in body
    for text in ("2501", "Scanned ports", "file01.lab", "Active agent", "No agent",
                 "was not checked", "agent register"):
        assert text not in body, f"section 4 talks about agents: {text}"


def test_a_site_that_names_a_siem_reports_agents_without_the_no_siem_line(html):
    """The same report, a site that does name a SIEM: the agents are reported and the line that
    would have explained an empty section is nowhere on the page."""
    assert "No SIEM is configured" not in html
    assert "file01.lab" in section(html, "Monitoring coverage")


def no_siem_html(tmp_path, over: dict | None = None):
    """The standard run's page, reported against a site whose `siem:` type is `none`: the same run
    files, a site.yml that names no SIEM (so a register was never read and no alerts were asked
    for). The run folder and the site folder are named away from the `site` fixture's."""
    root = tmp_path / "nosiem-strip"
    make_site(root, name="nosiem-strip", siem=NO_SIEM)
    return render_html(build_ctx(tmp_path / "run-nosiem-strip",
                                 load_site("nosiem-strip", root=root), over=over or {}))


def test_a_site_with_no_siem_prints_three_kpis_and_names_no_siem(tmp_path):
    """The two SIEM tiles have no figure to show on such a site and no figure to be "not checked"
    against — the site has no register — so they are left out rather than printed as a dash, and
    the summary carries the one line that explains why (N1, N2)."""
    body = section(no_siem_html(tmp_path), "Executive summary")
    assert "SIEM agent coverage" not in body
    assert "SIEM alerts about this scan" not in body
    assert "run an active SIEM agent" not in body        # the quiet line's clause, too
    assert body.count('<div class="kpi">') == 3, f"three tiles expected: {body[:600]}"
    for label in ("devices found", "high and critical findings", "findings, all severities"):
        assert label in body.lower(), f"the strip lost its own tile: {label}"
    assert "No SIEM is configured for this site" in body


def test_a_site_that_names_a_siem_prints_the_two_siem_tiles_and_the_clause(html):
    """The same page, a site with a SIEM: five tiles, both SIEM labels and the agent clause of the
    quiet line are printed as they were before."""
    body = section(html, "Executive summary")
    assert body.count('<div class="kpi">') == 5
    assert "SIEM agent coverage (active)" in body and "SIEM alerts about this scan" in body
    assert "2 of them run an active SIEM agent" in body      # the two-NIC host's addresses


def test_appendix_a_of_a_site_with_no_siem_has_no_siem_agent_column(tmp_path):
    """The column a no-SIEM site cannot fill is not printed at all (N3): six columns, one fewer
    cell per row, and every other column of the inventory still there."""
    body = section(no_siem_html(tmp_path), "Appendix A")
    assert "SIEM agent" not in body
    header = rows(body)[0]
    assert [re.sub(r"<[^>]+>", "", c) for c in re.findall(r"<th>(.*?)</th>", header)] == \
        ["Device", "Other addresses", "Name", "Vendor", "Role", "Open ports"]
    row = row_holding(body, "192.0.2.5")
    assert len(re.findall(r"<td[^>]*>", row)) == 6, row
    assert "22/tcp" in row and "FILE01" in row


def test_appendix_a_of_a_site_with_a_siem_keeps_its_siem_agent_column(html):
    body = section(html, "Appendix A")
    assert "<th>SIEM agent</th>" in body
    row = row_holding(body, "192.0.2.5")
    assert len(re.findall(r"<td[^>]*>", row)) == 7, row
    assert "file01.lab" in row


# --- 5 changes since the previous run ----------------------------------------------------------

def test_the_changes_since_the_previous_run_name_every_moved_host(html):
    body = section(html, "Changes since the previous run")
    for text in (DIFF["previous"], "192.0.2.9", "192.0.2.4", "192.0.2.5"):
        assert text in body, f"the change list does not name {text}"


@pytest.mark.parametrize("diff", [None, {"previous": None, "new": [], "gone": [],
                                        "changes": [], "agents": None}])
def test_a_run_with_nothing_to_compare_against_says_so(tmp_path, site, diff):
    """No `diff.json` at all and a first comparable run are the same statement on a page: it is not
    a run with no changes, it is a run with nothing to have changed against."""
    body = section(render_html(build_ctx(tmp_path, site, over={"diff.json": diff})),
                   "Changes since the previous run")
    assert FIRST_RUN in body


# --- 6 recommended actions ---------------------------------------------------------------------

def test_the_action_table_is_one_row_per_finding_in_the_order_worst_first(html):
    body = section(html, "Recommended actions")
    assert len(rows(body)) - 1 == 3, "one row per finding, plus a header"
    for action, devices in (("Require SMB signing on every file server.", "1"),
                            ("Enrol the host with the Wazuh manager.", "2"),
                            ("Confirm the panel should face the LAN.", "1")):
        assert f">{devices}<" in row_holding(body, action), f"{action} has no device count"
    order = ["Require SMB signing", "Enrol the host", "Confirm the panel"]
    places = [body.index(a) for a in order]
    assert places == sorted(places), "the action list is not in the order the context counted"


# --- 7 methodology and scope -------------------------------------------------------------------

def test_the_methodology_reports_each_stage_with_its_state_and_its_reason(html):
    body = section(html, "Methodology")
    for stage in ("discover", "ports", "versions", "web", "wazuh", "analyse"):
        assert stage in body, f"the stage table omits {stage}"
    assert "site has no nuclei templates" in body       # a skipped stage says why, in plain words
    assert "deterministic" in body.lower()              # the run is repeatable, not judgement-based


def test_the_methodology_names_the_hosts_only_ever_listed_and_the_scope(html):
    body = section(html, "Methodology")
    assert "192.0.2.0/29" in body and "192.0.2.1/32" in body
    assert "192.0.2.7/32" in body                # the fragile host's range, as the site holds it
    assert re.search(r"\b1\b[^.]{0,60}fragile|fragile[^.]{0,60}\b1\b", body, re.I), \
        "the page never states that exactly one host was listed only, never probed"


def test_the_methodology_prints_the_tool_versions_this_run_recorded(html):
    body = section(html, "Methodology")
    assert "nmap" in body and "7.95" in body and "/usr/bin/nmap" in body


def test_an_old_run_that_recorded_no_versions_says_so(bare_ctx):
    """A run made before the engine recorded versions has no version to print, and says so rather
    than leaving a gap a reader could take for 'the tool was missing'."""
    page = render_html(bare_ctx)
    assert "7.95" not in page
    assert "not recorded" in section(page, "Methodology").lower()


def test_a_run_with_no_site_has_no_scope_of_its_own_to_show(tmp_path):
    """An M1 run folder knows its range but not its site's deny list, and states that it has no
    scope files rather than printing an empty table."""
    body = section(render_html(build_ctx(tmp_path, None, site_name="", engagement=None)),
                   "Methodology")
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
    return render_html(build_context(run_dir, kept_site, NOW))


def test_section_7_prints_the_product_policy_for_a_site_that_says_nothing(html):
    """A site.yml with no `retention:` block keeps the product policy, and the page states it rather
    than leaving the reader to guess whether the site said nothing or the report forgot to say."""
    assert DEFAULT_RETENTION_LINE in plain(section(html, "Methodology"))


def test_section_7_prints_this_site_s_retention_numbers(kept_html):
    """M7b Task 12: the one data-handling paragraph carries the site's own policy, so a client can
    read when this run's raw output goes and what no purge may take."""
    body = plain(section(kept_html, "Methodology"))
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
    body = section(render_html(build_ctx(tmp_path, None, site_name="", engagement=None)),
                   "Methodology")
    assert NO_POLICY in plain(body)
    assert "Data handling:" not in body


# --- 7's pre-run host gaps (M7 Task 10): named, never measured ----------------------------------

@pytest.fixture
def gap_html(tmp_path, site):
    """The standard run, recorded on a host the doctor found three gaps on, with one analyst note
    beside it so the page has a section 8 for section 7 to be bounded against."""
    run_dir = plant(tmp_path, gaps=GAPS)
    (run_dir / "analyst.json").write_text(json.dumps(NOTE), encoding="utf-8")
    return render_html(build_context(run_dir, site, NOW))


@pytest.fixture
def unchecked_html(tmp_path, site):
    """The standard run as a folder written before run.json carried `pre_run_gaps` at all: nobody
    checked this host, which is not the same page as one that checked it and found nothing."""
    return render_html(build_context(unrecord_gaps(plant(tmp_path, gaps=GAPS)), site, NOW))


def test_the_gap_sentence_sits_inside_section_7(gap_html):
    """The bounds are the two headings this page actually prints — methodology's own and the
    analyst's — located by their words, so a gap that satisfied an assertion by turning up in
    section 2's warnings or in an appendix still fails here."""
    page = unescape(gap_html)
    start = heading_at(page, "Methodology")
    end = heading_at(page, "Analyst notes")
    assert heading_after(page, start) == end          # the analyst's section is what follows §7
    assert start < sentence_at(page, GAP_SENTENCE) < end
    # and the sentence that says where the fixes are is part of the same section: a reader who came
    # for one gap is told, on the spot, how to find out what to do about it
    assert start < sentence_at(page, GAP_FIX) < end


def test_the_gap_sentence_names_every_gap_the_run_recorded(gap_html):
    body = plain(section(gap_html, "Methodology"))
    assert GAP_SENTENCE in body
    assert GAP_FIX in body                        # `scan doctor --site lab`, named as this site's
    for gap in GAPS:
        assert gap in body, f"a gap the run carried is not named: {gap}"


def test_a_gap_is_methodology_and_not_a_finding_warning(gap_html):
    """Section 2's `#engine-warnings` block is what the tools could not do during this run; a gap is
    what the host lacked before it. Two blocks, never one merged list."""
    body = section(gap_html, "Findings")
    assert 'id="engine-warnings"' not in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body


def test_a_clean_host_is_said_to_have_passed_its_check(html):
    """The standard run recorded the key with nothing in it, so the page states the pass in words
    instead of leaving an empty list a reader could take for a gap that was never written down."""
    body = plain(section(html, "Methodology"))
    assert NO_GAP_SENTENCE in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body
    assert NO_CHECK_SENTENCE not in body


def test_a_run_that_recorded_no_check_does_not_claim_a_pass(unchecked_html):
    """The third answer (M7 Task 10): a run written before the pre-run check existed may not read as
    a host that passed it, and it is not the "no gaps" answer either — the report says what it
    cannot say."""
    body = plain(section(unchecked_html, "Methodology"))
    assert NO_CHECK_SENTENCE in body
    assert NO_GAP_SENTENCE not in body
    assert "a check of the scanning computer reported" not in body and "found to lack" not in body


def test_section_7_names_the_gaps_and_repeats_no_descriptor_value(tmp_path, site):
    """E3, on the page: this site's own `env.json` says the host is `labos` at 198.51.100.77, and
    neither the address nor the distro reaches the section that lists what the host lacked — a run
    folder is treated as sensitive, and a gap is a name."""
    plant_descriptor(tmp_path / SITE)
    body = plain(section(render_html(build_context(plant(tmp_path, gaps=GAPS), site, NOW)),
                         "Methodology"))
    assert GAP_SENTENCE in body
    assert GAP_FIX in body                            # naming the site is not naming the host
    assert DESC_ADDRESS not in body
    for value in ("labos", "Lab OS", "12.3"):
        assert value not in body, value


# --- appendices --------------------------------------------------------------------------------

def test_appendix_a_lists_every_device_with_its_names_agent_and_open_ports(html):
    body = section(html, "Appendix A[^<]*inventory")
    assert len(rows(body)) - 1 == 3, "one row per device, plus a header"
    row = row_holding(body, "192.0.2.5")
    for text in ("FILE01", "192.0.2.6", "Apple, Inc.", "server", "file01.lab",
                 "22/tcp", "445/tcp", "8000/tcp"):
        assert text in row, f"192.0.2.5's row omits {text}"               # two NICs, three ports
    for ip, name, role, port_ in (("192.0.2.7", "CAM01", "camera", "80/tcp"),
                                  ("192.0.2.9", "ADMIN", "workstation", "3389/tcp")):
        host = row_holding(body, ip)
        assert name in host and role in host and port_ in host, f"{ip}'s row is incomplete"
        assert "file01.lab" not in host                      # the agent belongs to the other host


def test_appendix_b_lists_every_port_that_gave_a_product(html):
    """80/http and 8000/http-alt answered with nothing at all, so neither is evidence of a version
    and neither belongs in this appendix."""
    body = section(html, "Appendix B[^<]*service versions")
    assert len(rows(body)) - 1 == 4
    for product, ip, port_ in (("OpenSSH 8.9", "192.0.2.5", "22"),
                               ("Samba smbd 4.16", "192.0.2.5", "445"),
                               ("OpenSSH 9.6", "192.0.2.9", "22"),
                               ("xrdp", "192.0.2.9", "3389")):
        row = row_holding(body, product)
        assert ip in row and re.search(rf">\s*{port_}\b", row), f"{product} is not tied to a port"


def test_appendix_c_lists_the_web_results_of_each_device(html):
    body = section(html, "Appendix C[^<]*web")
    assert len(rows(body)) - 1 == 2
    for template, ip, name in (("apache-verify", "192.0.2.5", "FILE01"),
                               ("tech-detect", "192.0.2.7", "CAM01")):
        row = row_holding(body, template)
        assert ip in row and name in row


@pytest.mark.parametrize("heading", ["Appendix A[^<]*inventory", "Appendix B[^<]*service versions",
                                    "Appendix C[^<]*web"])
def test_an_empty_appendix_says_nothing_was_found(tmp_path, site, heading):
    """An empty appendix is a fact about the run, not a blank page: it says so in words."""
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}})
    says_nothing(section(render_html(ctx), heading))


def test_each_appendix_starts_a_fresh_page(html):
    assert len(re.findall(r'class="[^"]*\bpb\b', html)) >= 3, \
        "the appendices do not each begin on a new page"


def test_an_appendix_with_rows_breaks_the_page_and_one_without_does_not(tmp_path, site, run_dir):
    """The two halves of the same rule: the appendices of the standard run have rows and start a
    fresh page; the same report over an empty inventory has nothing to break, and a two-line
    "nothing was found" does not get a page to itself."""
    page = render_html(build_context(run_dir, site, NOW))
    assert '<h2 class="pb">Appendix B' in page
    assert '<h2 class="pb">Appendix C' in page
    # this run ran no smb and no tls stage, so those two appendices have no rows here either
    assert '<h2>Appendix D' in page and '<h2>Appendix E' in page
    empty = render_html(build_ctx(tmp_path / "empty", site, over={
        "inventory.json": [], "diff.json": None, "wazuh.json": None,
        "findings.json": {"findings": [], "rule_errors": []}}))
    assert '<h2 class="pb">Appendix A' in empty, "the inventory appendix still starts a page"
    for letter in ("B", "C", "D", "E"):
        assert f'<h2 class="pb">Appendix {letter}' not in empty, f"Appendix {letter} breaks a page"
        assert f"<h2>Appendix {letter}" in empty, f"Appendix {letter} is not on the page at all"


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
    page = render_html(ctx)
    assert HOSTILE not in page
    assert "&lt;script&gt;hostile&lt;/script&gt;" in page
    assert "<script" not in page


def test_a_footer_with_a_quote_survives_css_string_escaping(tmp_path):
    """A `@page` box holds a CSS string, not HTML, so a quote in an organisation's name is escaped
    the CSS way, with a backslash: an HTML entity would print as the characters `&#34;`."""
    make_site(tmp_path, footer='Lab "SOC" Org')
    page = render_html(build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW))
    assert 'Lab \\22 SOC\\22  Org' in page        # CSS hex escape: the string cannot end early
    assert "&#34;" not in page


def test_a_footer_cannot_close_the_style_element_or_break_the_css_string(tmp_path):
    """site.yml is hand-edited: a `</style>` or a newline in it must stay inside the CSS string."""
    make_site(tmp_path, footer='SOC </style><script>alert(1)</script>\nnext')
    page = render_html(build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW))
    assert "<script>" not in page and page.count("</style>") == 2   # only the two real ones
    assert "\\3c /style\\3e " in page and "\\a next" in page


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


def test_a_hung_browser_and_its_child_are_both_killed(tmp_path):
    """The real thing, with a stand-in browser that hangs: the timeout is a ReportError, the child
    the browser started is gone with it, and no profile dir is left in the run folder."""
    import os
    import time

    child_pid = tmp_path / "child.pid"
    browser = tmp_path / "fake-browser.py"
    browser.write_text("#!" + sys.executable + "\n"
                       "import subprocess, sys, time\n"
                       f"child = subprocess.Popen(['sleep', '30'])   # a child in this group\n"
                       f"with open({str(child_pid)!r}, 'w') as f:\n"
                       "    f.write(str(child.pid))\n"
                       "time.sleep(30)\n", encoding="utf-8")
    browser.chmod(0o755)
    html_path = tmp_path / "report.html"
    html_path.write_text("<!doctype html><p>x</p>", encoding="utf-8")
    pdf_path = tmp_path / "report.pdf"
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
                 "site has no nuclei templates", DIFF["previous"], "counter(pages)"):
        assert text in page, f"the rendered page does not carry {text}"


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
    page = render_html(ctx)
    assert "every stage ran to the end" not in page
    assert "recorded no stages" in page


def test_engine_warnings_are_stated_on_the_findings_page(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ctx = dict(ctx, warnings=["IEEE vendor table missing: every vendor reads unknown"])
    page = render_html(ctx)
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
    return render_html(build_ctx(tmp_path, site, tools=tools, over={"inventory.json": devices}))


def test_appendix_d_is_the_smb_fingerprint_table(m5_html):
    body = section(m5_html, "Appendix D — SMB fingerprint")
    row = row_holding(body, "lab.example")
    for value in ("192.0.2.5", "FILE01", "Windows Server 2019", "not-required", "enabled"):
        assert value in row


def test_appendix_e_holds_tls_and_ssh_weaknesses_escaped(m5_html):
    body = section(m5_html, "Appendix E — TLS and SSH weaknesses")
    assert "TLS1" in row_holding(body, "offered (deprecated)")
    row = row_holding(body, "ssh-rsa, hmac-sha1")
    assert "CVE-2021-41617" in row and "&lt;script&gt;" in row and HOSTILE not in m5_html


def test_a_rejected_tool_is_named_in_the_methodology(m5_html):
    row = row_holding(section(m5_html, "Methodology"), "/usr/bin/httpx")
    assert "rejected" in row and "identity check failed" in row


def test_appendices_d_and_e_say_nothing_was_found_or_not_checked(tmp_path, site, monkeypatch):
    html = render_html(build_ctx(tmp_path, site))                 # no smb/tls/ssh stage ran
    for heading in ("Appendix D — SMB fingerprint", "Appendix E — TLS and SSH weaknesses"):
        assert "not checked" in section(html, heading)
    monkeypatch.setattr(trc, "STAGES", trc.M5_STAGES)
    clean = [dict(d, smb=None, tls_issues=[], ssh=[]) for d in DEVICES]
    html = render_html(build_ctx(tmp_path / "2", site, over={"inventory.json": clean}))
    for heading in ("Appendix D — SMB fingerprint", "Appendix E — TLS and SSH weaknesses"):
        body = section(html, heading)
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
