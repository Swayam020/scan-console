"""Task 3: the PDF report shows the tiers.

Section 2b gains a tile row over every CVE the run decided — **Checked**, Confirmed, Likely, Possible,
Ruled out, each with its count and a strip of the severities that tier counted — the one sentence that
explains the two verdicts the tables above do not show, and a "CVEs by host" view after the existing
tables: per host a heading with its KEV badge and its tier counts, per service a table of its confirmed
and likely rows, one line for the service's possible group with its ids, one for its ruled-out group
with the release and the package version that decided it. Appendix H stays as it was; Appendix I lists
the ruled-out groups. A run whose `vulns.json` holds no `ruled_out` key prints "not recorded (older
run)" on the Ruled-out tile, never a zero.

Nothing is computed here: every figure is the one `scanengine.report_vulns.vulns_context` put in the
context (tests/test_report_tiers.py), so the tests read the counts, the bands and the order off that
context and ask only where the page prints them. Markup the tests depend on, in the house sheet's own
shape: the row is `<div class="tiers">` of `<div class="tier ...">` tiles, each a `<span class="v">`
figure, a `<span class="l">` label and a `<span class="strip">` of segments whose class names the
severity band (`b-critical` … `b-low`, the house's own) and whose style carries its share of the tier;
one `<div class="cve-host">` per host; the ids of a group in a `<p>`. A tier word is always the label
of the tile that counts it, capitalized: the one lowercase "confirmed" section 2b may print is the one
inside the confidence label "banner (not confirmed)".

Synthetic data only: RFC 5737 addresses, invented products and CVE ids.
"""
import re
from html import unescape
from pathlib import Path

import pytest

import test_report_context as trc
from scanengine.report import render_html
from scanengine.report_vulns import NOTICES, vulns_context
from scanengine.site import load_site
from scanengine.vulnkb.model import RULED_OUT, UNVERIFIED

TEMPLATES = Path(__file__).resolve().parents[1] / "scanengine" / "templates"

APACHE = "Apache httpd 2.4.52"
SSH = "OpenSSH 8.9p1"
RELEASE = "jammy"
FIXED = "1:8.9p1-1ubuntu0.9"
WEB, FILE = "192.0.2.20", "192.0.2.21"

# one row of each tier: two confirmed (a KEV on the web host, a medium on the file host), one likely,
# two possible on the web host's Apache, and one CVE the distro backport rules out on the ssh
CONF = {"device": WEB, "port": 80, "cve": "CVE-2026-2001", "cvss": 9.8, "kev": True, "epss": 0.91,
        "confidence": "distro", "status": "vulnerable", "source": "oval"}
LIKELY = {"device": WEB, "port": 80, "cve": "CVE-2026-2002", "cvss": 7.5, "kev": False, "epss": None,
          "confidence": "banner", "status": "vulnerable", "source": "nvd"}
POSS1 = {"device": WEB, "port": 80, "cve": "CVE-2026-2003", "cvss": 5.0, "kev": True, "epss": None,
         "confidence": "banner", "status": UNVERIFIED, "source": "oval"}
POSS2 = {"device": WEB, "port": 80, "cve": "CVE-2026-2004", "cvss": 3.1, "kev": False, "epss": None,
         "confidence": "banner", "status": UNVERIFIED, "source": "oval"}
CONF2 = {"device": FILE, "port": 22, "cve": "CVE-2026-2005", "cvss": 4.0, "kev": False,
         "epss": None, "confidence": "distro", "status": "vulnerable", "source": "oval"}
ROWS = [CONF, LIKELY, POSS1, POSS2, CONF2]
RULED = {"device": FILE, "port": 22, "cve": "CVE-2026-2006", "release": RELEASE,
         "fixed_version": FIXED, "cvss": 9.1, "kev": False, "epss": None, "cvss_version": "3.1",
         "status": RULED_OUT, "source": "oval"}

WEB01 = trc.device(WEB, netbios="WEB01", role="server",
                   ports=[trc.port(80, service="http", product=APACHE)])
FILE02 = trc.device(FILE, netbios="FILE02", role="server",
                    ports=[trc.port(22, service="ssh", product=SSH)])
DEVICES = [WEB01, FILE02]

# the two sentences and the two group lines the brief pins, as a reader reads them
POSSIBLE_SENTENCE = ("Possible: the advertised upstream version is affected and the distribution has "
                     "most likely patched it; a credentialed check confirms.")
RULED_SENTENCE = ("Ruled out: other scanners report these; the distribution's own security data shows "
                  "this build is fixed.")
POSSIBLE_LINE = f"2 CVEs match {APACHE} upstream — possible, see list"
RULED_LINE = f"1 ruled out: fixed in {RELEASE} {FIXED}"
NOT_RECORDED = "not recorded (older run)"

# the whole fixture, its figures read off the same function the page is built from
CTX = vulns_context(ROWS, DEVICES, stage=None, hide_low_nofix=True, ruled_out=[RULED])


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _page(tmp_path, site, rows, ruled_out):
    """The standard run's page, its CVE section built from these rows."""
    ctx = trc.build_ctx(tmp_path, site)
    ctx["vulns"] = vulns_context(rows, DEVICES, stage=None, hide_low_nofix=True,
                                 ruled_out=ruled_out)
    return render_html(ctx)


@pytest.fixture
def tier_page(tmp_path, site):
    """Every tier counted, the run's `ruled_out` key recorded."""
    return _page(tmp_path / "tiers", site, ROWS, [RULED])


@pytest.fixture
def unrecorded_page(tmp_path, site):
    """The same rows on a run that wrote no `ruled_out` key at all."""
    return _page(tmp_path / "older", site, ROWS, None)


@pytest.fixture
def groups_page(tmp_path, site):
    """A run whose only checked CVEs are the two groups: nothing confirmed or likely anywhere."""
    return _page(tmp_path / "groups", site, [POSS1, POSS2], [RULED])


# --- reading the rendered page ------------------------------------------------------------------

def plain(fragment):
    """A fragment as a reader reads it: markup dropped, entities resolved, whitespace collapsed."""
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def vulns_section(page):
    """Section 2b, up to the section after it: everything a tier figure has to be inside."""
    return page[page.index('id="cves"'):page.index("3 Exposed services")]


def hosts_body(page):
    """The CVEs by host view to the end of 2b, the KB notice left out: the part the hosts print."""
    body = vulns_section(page)
    match = re.search(r"<h[1-6][^>]*>[^<]*CVEs by host", body, re.I)
    assert match, "2b has no CVEs by host section"
    tails = [i for i in (body.find(n, match.start()) for n in NOTICES) if i > match.start()]
    return body[match.start():min(tails)] if tails else body[match.start():]


def tiles(body):
    """The tier row's tiles, in the order printed."""
    return re.findall(r'<div class="[^"]*\btier\b[^"]*"[^>]*>(.*?)</div>', body, re.S)


def tile(body, label):
    """The one tile of the row whose own label starts with this tier's name."""
    hits = [t for t in tiles(body)
            if re.search(rf'class="[^"]*\bl\b[^"]*"[^>]*>\s*{label}\b', t, re.I)]
    assert len(hits) == 1, f"expected one tile labelled {label!r}, found {len(hits)}: {body[:400]}"
    return hits[0]


def strip_shares(fragment):
    """A tile's severity strip as the band shares it prints: band -> percentage. A band the tier did
    not count may be left out or printed at nought."""
    strip = re.search(r'<[a-z]+ class="[^"]*strip[^"]*"[^>]*>(.*)', fragment, re.S)
    assert strip, f"this tile carries no severity strip: {fragment[:200]}"
    out = {}
    for segment in re.findall(r"<[a-z]+[^>]*>", strip.group(1)):
        band = re.search(r"\bb-(critical|high|medium|low|unknown)\b", segment)
        width = re.search(r"width:\s*([\d.]+)%", segment)
        if band and width:
            out[band.group(1)] = float(width.group(1))
    assert out, f"this tile's strip prints no band share: {strip.group(1)[:200]}"
    return {b: w for b, w in out.items() if w > 0}


def expected_shares(name):
    """The shares the context's own bands imply for one tier, in percentages."""
    bands = CTX["tiers"][name]["by_severity"]
    total = CTX["tiers"][name]["count"]
    return {b: 100.0 * n / total for b, n in bands.items() if n}


def host_part(body, name, other):
    """One host's own block of the view: from the heading that names it to the next host's heading,
    so a badge or a count about a host is about that host."""
    match = re.search(rf"<h[1-6][^>]*>[^<]*{name}", body)
    assert match, f"no host heading naming {name}"
    rest = body[match.end():]
    nxt = re.search(rf"<h[1-6][^>]*>[^<]*{other}", rest)
    return plain(rest[:nxt.start()] if nxt else rest)


def service_tables(body):
    """The per-service tables of the view: the ones that carry a confirmed or likely row."""
    return re.findall(r"<table[^>]*>.*?</table>", body, re.S)


def rows_of(body):
    return re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S)


def row_holding(body, needle):
    hits = [r for r in rows_of(body) if needle in r]
    assert len(hits) == 1, f"expected one row holding {needle!r}, found {len(hits)}"
    return hits[0]


def marks_the_tier(row, label):
    """The row's own Tier cell, showing the tier under the label of the tile that counts it. Written
    as the tile writes it, capitalized: the one lowercase "confirmed" this section may print is the
    label "banner (not confirmed)", which says a banner match is not one."""
    shown = re.search(rf"<td>\s*{label}\s*</td>", row)
    assert shown, f"this row's Tier cell is not {label}: {plain(row)}"


def shows_a_count(text, count, words):
    """A tier's count printed as that tier's: the figure and the word within a few characters of one
    another, whichever way round the template puts them."""
    assert re.search(rf"\b{count}\b[^.]{{0,30}}\b{words}\b|{words}[^.]{{0,30}}\b{count}\b",
                     text, re.I), f"{words} {count} is not printed: {text[:300]}"


def appendix(page, words):
    match = re.search(rf"<h[1-3][^>]*>[^<]*Appendix {words}", page, re.I)
    assert match, f"the page has no Appendix {words}"
    return page[match.start():]


def css_of(page):
    return "\n".join(re.findall(r"<style>(.*?)</style>", page, re.S))


# --- the tile row -------------------------------------------------------------------------------

def test_the_section_prints_a_tile_for_every_tier_with_its_count(tier_page):
    """Checked big, then the four verdicts: 6 checked, 2 confirmed, 1 likely, 2 possible, 1 ruled
    out — the context's own counts, each printed as a figure on its own."""
    body = vulns_section(tier_page)
    assert len(tiles(body)) == 5, f"five tiles expected: {body[:600]}"
    for label, count in (("Checked", 6), ("Confirmed", 2), ("Likely", 1), ("Possible", 2),
                         ("Ruled out", 1)):
        t = tile(body, label)
        assert re.search(rf">\s*{count}\s*<", t), f"{label} does not print {count}: {plain(t)}"


def test_each_tile_carries_a_strip_of_the_severities_that_tier_counted(tier_page):
    """The bands come from the same count as the tile's own figure: a possible 3.1 is a low share of
    the possible tile and of no other."""
    body = vulns_section(tier_page)
    for name, label in (("confirmed", "Confirmed"), ("likely", "Likely"), ("possible", "Possible"),
                        ("ruled_out", "Ruled out")):
        assert set(strip_shares(tile(body, label))) == set(expected_shares(name)), name


def test_a_strip_shows_the_share_of_each_severity_the_tier_counted(tier_page):
    """One critical and one medium CVE is half and half, a tier of one CVE is a whole strip, and the
    Checked tile shares out every CVE of both files."""
    body = vulns_section(tier_page)
    assert strip_shares(tile(body, "Confirmed")) == {"critical": 50.0, "medium": 50.0}
    assert strip_shares(tile(body, "Possible")) == {"medium": 50.0, "low": 50.0}
    assert strip_shares(tile(body, "Ruled out")) == {"critical": 100.0}
    checked = strip_shares(tile(body, "Checked"))
    assert abs(sum(checked.values()) - 100) < 1, checked
    assert checked["critical"] == pytest.approx(100.0 * 2 / 6, abs=1)


def test_the_tier_row_is_at_the_top_of_the_section_and_the_host_view_after_the_tables(tier_page):
    """The tiles announce the section, the per-host view comes after the tables it lays out per host,
    and both are inside 2b."""
    body = vulns_section(tier_page)
    row = re.search(r'<div class="[^"]*\btier\b', body)
    assert row, "the section prints no tier tiles"
    assert row.start() < body.index("By device"), "the tier row is not above the tables"
    hosts = re.search(r"<h[1-6][^>]*>[^<]*CVEs by host", body)
    assert hosts, "2b has no CVEs by host section"
    assert hosts.start() > body.index("By CVE"), "the host view is not after the existing tables"


def test_the_two_verdicts_the_tables_leave_out_are_explained_once(tier_page):
    """A possible and a ruled-out CVE are in no table above, so the sentence has to be there — and
    only there, wherever in the section the template puts it."""
    page, body = plain(tier_page), plain(vulns_section(tier_page))
    for sentence in (POSSIBLE_SENTENCE, RULED_SENTENCE):
        assert sentence in body, sentence
        assert page.count(sentence) == 1, f"{sentence!r} is printed more than once"


def test_the_new_words_never_read_as_a_confidence_label(tier_page):
    """Everything the tiers add is a label or a heading, never the word a confidence label owns: the
    only lowercase "confirmed" in 2b is the one inside "banner (not confirmed)", which is what
    tests/test_m5b_integration.py counts over a real run to the same rule."""
    body = vulns_section(tier_page)
    assert body.count("confirmed") == body.count("not confirmed"), plain(body)[:400]


# --- the per-host view --------------------------------------------------------------------------

def test_a_host_heading_names_it_with_its_kev_badge_and_its_tier_counts(tier_page):
    """The host the KEVs are on carries the badge, and it carries it alone: the CVE the distro ruled
    out was a KEV, and a decided negative is no exposure."""
    body = hosts_body(tier_page)
    web = host_part(body, "WEB01", "FILE02")
    assert "192.0.2.20" in web and "KEV" in web
    for count, word in ((1, "confirmed"), (1, "likely"), (1, "possible")):
        shows_a_count(web, count, word)
    file_ = host_part(body, "FILE02", "WEB01")
    assert "192.0.2.21" in file_
    shows_a_count(file_, 1, "confirmed")
    shows_a_count(file_, 1, "ruled out")
    assert "KEV" not in file_, "a KEV the distro ruled out gave this host a badge"


def test_a_service_table_lists_its_confirmed_and_likely_rows_with_their_tier(tier_page):
    body = hosts_body(tier_page)
    table = [t for t in service_tables(body) if "CVE-2026-2001" in t]
    assert len(table) == 1, "the web host's Apache prints one service table"
    header = rows_of(table[0])[0]
    for column in ("cve", "cvss", "kev", "epss", "tier"):
        assert re.search(rf"<th[^>]*>{column}\b[^<]*</th>", header, re.I), f"no {column} column"
    assert len(rows_of(table[0])) - 1 == 2, "one row per confirmed or likely CVE"
    row = row_holding(table[0], "CVE-2026-2001")
    assert "9.8" in row and "0.91" in row
    marks_the_tier(row, "Confirmed")
    assert re.search(r"\byes\b|KEV", row), "the known-exploited hit is not marked"
    marks_the_tier(row_holding(table[0], "CVE-2026-2002"), "Likely")


def test_a_possible_or_ruled_out_cve_never_sits_in_a_confirmed_table(tier_page):
    """Neither of them is a vulnerability, so neither rides in a table of them, and neither turns up
    anywhere in 2b above the per-host view."""
    body = vulns_section(tier_page)
    tables = service_tables(hosts_body(tier_page))
    assert tables, "the view prints no service table"
    for cve in ("CVE-2026-2003", "CVE-2026-2004", "CVE-2026-2006"):
        for table in tables:
            assert cve not in table, f"{cve} is a row of a confirmed table"
        assert cve not in body[:body.index("CVEs by host")], f"{cve} is in the tables above"


def test_the_possible_group_is_one_line_with_its_ids_in_a_paragraph(tier_page):
    """One line per service, the ids under it in one paragraph that wraps — never one row per CVE."""
    body = hosts_body(tier_page)
    assert POSSIBLE_LINE in plain(body)
    listed = [plain(p) for p in re.findall(r"<p[^>]*>(.*?)</p>", body, re.S)
              if "CVE-2026-2003" in p]
    assert len(listed) == 1, "the possible ids are printed once, in one block"
    assert "CVE-2026-2004" in listed[0]


def test_a_group_of_one_cve_agrees_its_noun_and_its_verb(tmp_path, site):
    """84 CVEs match a banner, one CVE matches it: the group line is a sentence, and its count goes
    through the page's own `plural` filter like every other count on the sheet."""
    body = plain(hosts_body(_page(tmp_path / "one", site, [POSS1], [])))
    assert f"1 CVE matches {APACHE} upstream — possible, see list" in body
    assert "1 CVEs" not in body, body[:400]


def test_the_ruled_out_group_names_the_release_and_the_package_that_fixed_it(tier_page):
    """The decided negative says what decided it, and keeps its ids for the appendix."""
    body = plain(hosts_body(tier_page))
    assert RULED_LINE in body
    assert "CVE-2026-2006" not in body[:body.index(RELEASE)], "the ids are the appendix's own"


def test_a_host_with_nothing_but_the_two_groups_still_gets_its_block(groups_page):
    """No confirmed and no likely CVE is not an empty host: the possible line, the ruled-out line and
    no service table at all."""
    body = hosts_body(groups_page)
    assert POSSIBLE_LINE in plain(body) and RULED_LINE in plain(body)
    assert re.search(r"<th[^>]*>epss", body, re.I) is None, "an empty table was printed"
    assert "CVE-2026-2003" in body and "CVE-2026-2006" in body


# --- the appendices -----------------------------------------------------------------------------

def test_appendix_i_lists_the_ruled_out_group_with_what_fixed_it(tier_page):
    body = appendix(tier_page, "I")
    assert "ruled out" in body.lower()
    row = row_holding(body, "CVE-2026-2006")
    assert RELEASE in row and FIXED in row and "192.0.2.21" in row


def test_appendix_h_still_lists_the_possible_cves(tier_page):
    body = appendix(tier_page, "H")
    assert "CVE-2026-2003" in body and "CVE-2026-2004" in body


def test_a_run_with_nothing_to_list_prints_no_appendix_i(unrecorded_page, groups_page):
    """Nothing ruled out, or nothing recorded: no appendix, and no empty table standing in for one."""
    assert "Appendix I" in groups_page                      # one group, so the appendix stands
    assert "Appendix I" not in unrecorded_page               # nothing recorded, nothing listed


# --- a run that recorded nothing about its ruled-out CVEs ----------------------------------------

def test_a_run_that_wrote_no_ruled_out_key_reads_as_not_recorded(unrecorded_page):
    """Not recorded is not none ruled out: the tile has no figure, and no zero stands in for one."""
    body = vulns_section(unrecorded_page)
    t = tile(body, "Ruled out")
    assert NOT_RECORDED in plain(t), plain(t)
    assert re.search(r">\s*0\s*<", t) is None, "a nought was printed for a count nobody took"
    assert len(tiles(body)) == 5, "the row keeps its five tiles"


# --- how the new page has to print --------------------------------------------------------------

def test_the_new_markup_adds_no_smaller_type_and_no_preformatted_block(tier_page):
    """Body text stays 10–12 pt: every size on this page is one the house sheet or the report's own
    sheet already set, and a long CVE id list is a paragraph, never a `pre`."""
    known = set()
    for name in ("house.css", "report-extra.css"):
        known |= set(re.findall(r"font-size:\s*([^;}]+)",
                                (TEMPLATES / name).read_text(encoding="utf-8")))
    added = set(re.findall(r"font-size:\s*([^;}]+)", css_of(tier_page))) - known
    assert not added, f"new type, smaller than the body's own: {added}"
    assert "<pre" not in tier_page


def test_each_host_block_is_kept_whole_on_a_printed_page(tier_page):
    css = css_of(tier_page)
    assert re.search(r"\.cve-host\b[^{]*\{[^}]*(break-inside|page-break-inside):\s*avoid", css), \
        "a host block may be split across a page"


def test_the_tier_row_does_not_pin_a_fixed_number_of_columns(tier_page):
    """The KPI strip's rule is the last grid rule the tests read, so a second strip may not pin a
    fixed column count after it."""
    for rule in re.findall(r"\.tiers\s*\{([^}]*)\}", css_of(tier_page)):
        if "grid-template-columns" in rule:
            assert "repeat(auto-fit" in rule, f"the tier row pins its columns: {rule}"
