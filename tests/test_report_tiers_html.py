"""Task 3: the PDF report shows the tiers.

(C4b: the page is now the v2 pair. The tile row is on page 4 of the main report, `render_main`; the per-host view and Appendices
H and I are in the annex, `render_annex`. A page is the `Pages` pair below; each test reads the one that carries its fact.)

Section 2b gains a tile row over every CVE the run decided — **Checked**, Confirmed, Likely, Possible,
Ruled out, each with its count and a strip of the severities that tier counted — the one sentence that
explains the two verdicts the tables above do not show, and a "CVEs by host" view after the existing
tables: per host a heading with its KEV badge and its tier counts, per service a table of its confirmed
and likely rows, one line for the service's possible group with its ids, one for its ruled-out group
with every release and package version that decided one of its CVEs. Appendix H stays as it was;
Appendix I lists the ruled-out groups, and it is built from an uncapped walk of the hosts
(`appendix_ruled`) rather than from the 25-row host table, because the hosts it exists for are the
ones that table sorts last. A run whose `vulns.json` holds no `ruled_out` key prints "not recorded (older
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
from collections import namedtuple
from html import unescape
from pathlib import Path

import pytest

import test_report_context as trc
from scanengine.report import render_annex, render_main
from scanengine.report_vulns import NOTICES, TABLE_CAP, vulns_context
from scanengine.site import load_site
from scanengine.vulnkb.model import RULED_OUT, UNVERIFIED

TEMPLATES = Path(__file__).resolve().parents[1] / "scanengine" / "templates"
Pages = namedtuple("Pages", "main annex")      # the two pages one context prints

APACHE = "Apache httpd 2.4.52"
SSH = "OpenSSH 8.9p1"
RELEASE = "jammy"
FIXED = "1:8.9p1-1ubuntu0.9"
FIXED_B = "1:8.9p1-1ubuntu2.0"          # a second fix on the same release, for a two-row group
WEB, FILE = "192.0.2.20", "192.0.2.21"

# two confirmed (a KEV on the web host, a medium on the file host), three possible on the web host's
# Apache (VULN-ACCURACY-29N: the banner-only 2002, once "likely", is possible now, with its reason;
# no row the lookup writes reaches "likely" any more), and one CVE the distro backport rules out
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
POSSIBLE_SENTENCE = ("Possible: listed apart and never counted, each with its reason (version banner "
                     "only, version seen in the web server's response, distro-patched unverified, SSH "
                     "client-side, disputed in NVD); a credentialed check confirms.")
RULED_SENTENCE = ("Ruled out: other scanners report these; the operating system vendor's own security data shows "
                  "this exact build is fixed.")
POSSIBLE_LINE = (f"3 CVEs match {APACHE} upstream — possible (version banner only, vendor backports not checked: possible, needs a check; "
                 f"the distribution has most likely patched it; not confirmed), see list")
RULED_LINE = f"1 ruled out: fixed in {RELEASE} {FIXED}"
NOT_RECORDED = "not recorded (older run)"

# the whole fixture, its figures read off the same function the page is built from
CTX = vulns_context(ROWS, DEVICES, stage=None, ruled_out=[RULED])


@pytest.fixture
def site(tmp_path):
    trc.make_site(tmp_path)
    return load_site(trc.SITE, root=tmp_path)


def _page(tmp_path, site, rows, ruled_out):
    """The standard run's two pages, its CVE section built from these rows."""
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(rows, DEVICES, stage=None,
                                 ruled_out=ruled_out)
    return Pages(render_main(ctx), render_annex(ctx))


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
    """Page 4 of the main report (id="cves"): where the tier tiles are."""
    m = re.search(r'<section class="page[^"]*" id="cves">(.*?)</section>', page.main, re.S)
    assert m, "the main report has no known-vulnerabilities page"
    return m.group(1)


def annex_section(page, sid):
    """One annex section, opening tag to close."""
    m = re.search(rf'<section id="{sid}"[^>]*>(.*?)</section>', page.annex, re.S)
    assert m, f"the annex has no {sid}"
    return m.group(1)


def cve_detail(page):
    """The annex's CVE detail: its tables by device, product and CVE, the sentence on the two verdicts, the per-host view."""
    return annex_section(page, "annex-cve")


def hosts_body(page):
    """The CVEs by host view to the end of the CVE detail, the KB notice left out: the part the hosts print."""
    body = cve_detail(page)
    match = re.search(r"<h[1-6][^>]*>[^<]*CVEs by host", body, re.I)
    assert match, "the CVE detail has no CVEs by host section"
    tails = [i for i in (body.find(n, match.start()) for n in NOTICES) if i > match.start()]
    return body[match.start():min(tails)] if tails else body[match.start():]


def tiles(body):
    """The tier row's tiles on the main page, in the order printed."""
    return re.findall(r'<div><div class="big[^"]*">([^<]*)</div>(.*?)</div>', body, re.S)


def tile(body, label):
    """The one tile of the row whose own label (the bold word) is this tier's name: figure and what follows."""
    hits = [fig + " " + rest for fig, rest in tiles(body) if re.search(rf"<b>{label}</b>", rest)]
    assert len(hits) == 1, f"expected one tile labelled {label!r}, found {len(hits)}: {body[:400]}"
    return hits[0]


def strip_counts(fragment):
    """A tile's severity line as the counts it prints: band -> count ('1 critical · 1 medium'; v2 prints the
    counts as words where v1 drew a strip of shares)."""
    out = {}
    for n, band in re.findall(r"(\d+) (critical|high|medium|low|no score)\b", re.sub(r"<[^>]+>", " ", fragment)):
        out["unknown" if band == "no score" else band] = int(n)
    assert out, f"this tile prints no severity count: {fragment[:200]}"
    return out


def expected_counts(name):
    """The counts the context's own bands hold for one tier."""
    return {b: n for b, n in CTX["tiers"][name]["by_severity"].items() if n}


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


def appendix(page, letter):
    """One appendix of the annex: its own section."""
    return annex_section(page, f"annex-{letter.lower()}")


def css_of(page):
    return "\n".join(re.findall(r"<style>(.*?)</style>", page, re.S))


# --- the tile row -------------------------------------------------------------------------------

def test_the_section_prints_a_tile_for_every_tier_with_its_count(tier_page):
    """Checked big, then the four verdicts: 6 checked, 2 confirmed, 0 likely, 3 possible, 1 ruled
    out — the context's own counts, each printed as a figure on its own."""
    body = vulns_section(tier_page)
    assert len(tiles(body)) == 5, f"five tiles expected: {body[:600]}"
    for label, count in (("Checked", 6), ("Confirmed", 2), ("Likely", 0), ("Possible", 3),
                         ("Ruled out", 1)):
        t = tile(body, label)
        assert re.match(rf"{count} <p", t), f"{label} does not print {count} as its figure: {plain(t)}"


def test_each_tile_carries_the_severities_that_tier_counted(tier_page):
    """The bands come from the same count as the tile's own figure: a possible 3.1 is a low count of
    the possible tile and of no other. (v2 prints the counts as words; v1 drew a strip.)"""
    body = vulns_section(tier_page)
    # VULN-ACCURACY-29N: the fixture's banner row is possible, so the Likely tile has no band to tie
    for name, label in (("confirmed", "Confirmed"), ("possible", "Possible"), ("ruled_out", "Ruled out")):
        # NEXT 168 R1 C: each printed count is the context's own band count for that tier (not only the same bands)
        assert strip_counts(tile(body, label)) == expected_counts(name), name
    assert expected_counts("possible").get("low") == 1                     # the possible 3.1, counted as low there only
    assert all("low" not in expected_counts(n) for n in ("confirmed", "ruled_out"))


def test_the_likely_tile_counts_are_the_contexts_own_likely_bands(tmp_path, site):
    """r1b (review 3368759f NIT-3): R1 reworded the Likely tile, and the tier fixture has no row that reaches likely, so the
    Likely tile's counts are tied here with two product-build (vmsa) rows, the one kind still likely (report_vulns.tier)."""
    build = [{**LIKELY, "confidence": "product-build", "source": "vmsa"},
             {**LIKELY, "cve": "CVE-2026-2007", "cvss": 5.0, "confidence": "product-build", "source": "vmsa"}]
    rows = [CONF, *build, POSS1, POSS2, CONF2]
    ctx = vulns_context(rows, DEVICES, stage=None, ruled_out=[RULED])
    want = {b: n for b, n in ctx["tiers"]["likely"]["by_severity"].items() if n}
    assert want == {"high": 1, "medium": 1}
    body = vulns_section(_page(tmp_path, site, rows, [RULED]))
    assert strip_counts(tile(body, "Likely")) == want


def test_a_tile_shows_the_count_of_each_severity_the_tier_counted(tier_page):
    """One critical and one medium CVE is one of each, a tier of one CVE is one band, and the Checked
    tile adds up every CVE of both files (v1 printed these as shares of a strip: 50/50, 100, ...)."""
    body = vulns_section(tier_page)
    assert strip_counts(tile(body, "Confirmed")) == {"critical": 1, "medium": 1}
    assert strip_counts(tile(body, "Possible")) == {"high": 1, "medium": 1, "low": 1}
    assert strip_counts(tile(body, "Ruled out")) == {"critical": 1}
    checked = strip_counts(tile(body, "Checked"))
    assert sum(checked.values()) == 6, checked
    assert checked["critical"] == 2


def test_the_tier_row_is_at_the_top_of_the_section_and_the_host_view_after_the_tables(tier_page):
    """The tiles announce page 4 of the main report, above its table; in the annex the per-host view
    comes after the tables it lays out per host."""
    body = vulns_section(tier_page)
    assert body.index('class="tiles5"') < body.index("<table"), "the tier row is not above the table"
    detail = cve_detail(tier_page)
    hosts = re.search(r"<h[1-6][^>]*>[^<]*CVEs by host", detail)
    assert hosts, "the CVE detail has no CVEs by host section"
    assert detail.index("By device") < detail.index("By CVE") < hosts.start(), \
        "the host view is not after the existing tables"


def test_the_two_verdicts_the_tables_leave_out_are_explained_once(tier_page):
    """A possible and a ruled-out CVE are in no table above, so the sentence has to be there — once
    on each of the two pages that show the verdicts (the tiles, and the per-host view)."""
    for name, page in (("main", plain(tier_page.main)), ("annex", plain(tier_page.annex))):
        for sentence in (POSSIBLE_SENTENCE, RULED_SENTENCE):
            assert page.count(sentence) == 1, f"{sentence!r} is not printed once in the {name}"
    assert POSSIBLE_SENTENCE in plain(vulns_section(tier_page))
    assert POSSIBLE_SENTENCE in plain(cve_detail(tier_page))


def test_the_new_words_never_read_as_a_confidence_label(tier_page):
    """Everything the tiers add is a label or a heading, never the word a confidence label owns: the
    only lowercase "confirmed" in the CVE detail is the one inside "banner (not confirmed)", which is
    what tests/test_m5b_integration.py counts over a real run to the same rule. (The annex section only:
    page 4 of the main report opens with a lede that says "a match is confirmed when ...".)"""
    body = cve_detail(tier_page)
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
    assert len(rows_of(table[0])) - 1 == 1, "one row per confirmed or likely CVE; 2002 is possible now"
    row = row_holding(table[0], "CVE-2026-2001")
    assert "9.8" in row and "0.91" in row
    marks_the_tier(row, "Confirmed")
    assert re.search(r"\byes\b|KEV", row), "the known-exploited hit is not marked"
    assert "CVE-2026-2002" not in table[0]


def test_a_possible_or_ruled_out_cve_never_sits_in_a_confirmed_table(tier_page):
    """Neither of them is a vulnerability, so neither rides in a table of them, and neither turns up
    anywhere in 2b above the per-host view."""
    body = cve_detail(tier_page)
    tables = service_tables(hosts_body(tier_page))
    assert tables, "the view prints no service table"
    for cve in ("CVE-2026-2003", "CVE-2026-2004", "CVE-2026-2006"):
        for table in tables:
            assert cve not in table, f"{cve} is a row of a confirmed table"
        assert cve not in body[:body.index("CVEs by host")], f"{cve} is in the tables above"
        assert cve not in vulns_section(tier_page), f"{cve} is on the main report's CVE page"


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
    assert f"1 CVE matches {APACHE} upstream — possible (the distribution has most likely patched it; not confirmed), see list" in body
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
    two = f"2 CVEs match {APACHE} upstream — possible (the distribution has most likely patched it; not confirmed), see list"
    assert two in plain(body) and RULED_LINE in plain(body)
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
    assert 'id="annex-i"' in groups_page.annex                      # one group, so the appendix stands
    assert 'id="annex-i"' not in unrecorded_page.annex               # nothing recorded, nothing listed


# --- Appendix I over the uncapped walk of the hosts (review #1) -----------------------------------

def _confirmed(device, cve):
    """One confirmed row of the 30-host fixture below: same service, no KEV, no fan-out."""
    return {"device": device, "port": 22, "cve": cve, "cvss": 7.5, "kev": False, "epss": None,
            "confidence": "distro", "status": "vulnerable", "source": "oval"}


def _ruled_on(device, cve, fixed):
    """One ruled-out row of that fixture, on the same ssh service, this CVE's own fix."""
    return {"device": device, "port": 22, "cve": cve, "release": RELEASE,
            "fixed_version": fixed, "cvss": 9.1, "kev": False, "epss": None, "cvss_version": "3.1",
            "status": RULED_OUT, "source": "oval"}


def _thirty_hosts():
    """30 hosts, one ssh service each: 25 with a confirmed CVE and the last 5 — the addresses
    192.0.2.26 … 192.0.2.30 — carrying nothing but the group the distro rules out. The host table
    sorts those five last and then caps at TABLE_CAP, so a capped appendix loses them."""
    rows, devices, ruled = [], [], []
    for n in range(1, 31):
        ip = f"192.0.2.{n}"
        devices.append(trc.device(ip, netbios=f"NODE{n:02d}", role="server",
                                  ports=[trc.port(22, service="ssh", product=SSH)]))
        if n <= TABLE_CAP:
            rows.append(_confirmed(ip, f"CVE-2026-30{n:02d}"))
        else:
            ruled.append(_ruled_on(ip, f"CVE-2026-31{n:02d}", FIXED))
    return rows, devices, ruled


def test_the_appendix_context_walks_every_host_the_table_caps(tmp_path, site):
    """30 hosts, the last 5 nothing but a decided negative: the table holds 25 and says 5 more, and
    `appendix_ruled` holds all 5 of those groups, in the host table's own order, uncapped."""
    rows, devices, ruled = _thirty_hosts()
    ctx = vulns_context(rows, devices, stage=None, ruled_out=ruled)
    assert len(ctx["hosts"]["rows"]) == TABLE_CAP and ctx["hosts"]["more"] == 5
    assert [r["id"] for r in ctx["appendix_ruled"]["rows"]] == [f"192.0.2.{n}"
                                                               for n in range(26, 31)]
    assert ctx["appendix_ruled"]["more"] == 0
    assert set(ctx["appendix_ruled"]["rows"][0]) == {"id", "name", "port", "product", "ruled_out"}


def test_appendix_i_lists_all_30_hosts_ruled_out_groups_however_short_the_table_is(
        tmp_path, site):
    """The appendix's own words are "one row per device and service, every CVE id listed", so a run
    of 30 devices with 5 nothing-but-ruled-out hosts prints all 5 — the five the capped table above
    has just stopped printing."""
    rows, devices, ruled = _thirty_hosts()
    page = _page(tmp_path / "thirty", site, rows, ruled)
    body = appendix(page, "I")
    for n in range(26, 31):
        row_holding(body, f"CVE-2026-31{n:02d}")           # one row each, and no truncation note
    assert "more device and service rows" not in body


def test_appendix_i_states_every_fixed_version_of_a_group_and_its_own_cves(tmp_path, site):
    """Two CVEs the distro backported at two different versions of one package (review #2): the
    group's line and the appendix both say both versions, each with the CVE ids it decided, and
    neither claims the first one fixed the pair."""
    rows = [_confirmed(FILE, "CVE-2026-4001")]
    ruled = [_ruled_on(FILE, "CVE-2026-4002", FIXED), _ruled_on(FILE, "CVE-2026-4003", FIXED_B)]
    page = _page(tmp_path / "two-fixes", site, rows, ruled)
    body = plain(hosts_body(page))
    assert ("2 ruled out: fixed in "
            f"{RELEASE} {FIXED} (CVE-2026-4002), {RELEASE} {FIXED_B} (CVE-2026-4003)" in body)
    a = appendix(page, "I")
    row = row_holding(a, "CVE-2026-4002")
    assert row.count("192.0.2.21") == 1, "one row per device and service, not one per fix"
    cells = [plain(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
    assert sum(1 for c in cells if RELEASE in c) == 1, f"the release is printed per row: {cells}"
    assert any(FIXED in c and FIXED_B in c for c in cells), f"one Fixed-in cell, both lines: {cells}"
    assert "CVE-2026-4002, CVE-2026-4003" in cells[-1], cells


# --- a run that recorded nothing about its ruled-out CVEs ----------------------------------------

def test_a_run_that_wrote_no_ruled_out_key_reads_as_not_recorded(unrecorded_page):
    """Not recorded is not none ruled out: the tile has no figure, and no zero stands in for one."""
    body = vulns_section(unrecorded_page)
    t = tile(body, "Ruled out")
    assert NOT_RECORDED in plain(t), plain(t)
    assert re.search(r">\s*0\s*<", t) is None and not t.startswith("0"), "a nought was printed for a count nobody took"
    assert len(tiles(body)) == 5, "the row keeps its five tiles"
    # the big-figure slot is a number's place: a dash there, the sentence beside the label
    assert t.startswith("–"), t
    assert re.search(r"<b>Ruled out</b>: " + re.escape(NOT_RECORDED), t), t


# --- how the new page has to print --------------------------------------------------------------

def test_the_new_markup_has_no_preformatted_block(tier_page):
    """A long CVE id list is a paragraph, never a `pre` (on either page)."""
    assert "<pre" not in tier_page.main and "<pre" not in tier_page.annex


def test_each_host_block_is_kept_whole_on_a_printed_page(tier_page):
    css = css_of(tier_page.annex)
    assert re.search(r"\.cve-host\b[^{]*\{[^}]*(break-inside|page-break-inside):\s*avoid", css), \
        "a host block may be split across a page"


# --- ONE-LIST #11: the per-host view caps its rows -------------------

from scanengine.report_vulns import HOST_ROW_CAP          # noqa: E402  (the cap the brief pins: 10)
from scanengine.vulnkb.model import NOFIX                  # noqa: E402
from test_report_context import checked_vulns  # noqa: E402

LOW_NOFIX = {"device": WEB, "port": 80, "cve": "CVE-2026-2099", "cvss": 5.3, "kev": False, "epss": None,
             "confidence": "distro", "status": NOFIX, "source": "oval"}


def _many(n, start=3000):
    """n confirmed rows on the web host's Apache, CVSS rising with the id, so the cap's order is
    checkable (distro rows: a banner row is possible now, VULN-ACCURACY-29N)."""
    return [{"device": WEB, "port": 80, "cve": f"CVE-2026-{start + i}", "cvss": round(1.0 + i * 0.5, 1),
             "kev": False, "epss": None, "confidence": "distro", "status": "vulnerable", "source": "oval"}
            for i in range(n)]


def _host(ctx, ip):
    return next(h for h in ctx["hosts"]["rows"] if h["id"] == ip)


def test_a_low_no_fix_cve_is_in_the_per_host_view():
    ctx = vulns_context(ROWS + [LOW_NOFIX], DEVICES, stage=None, ruled_out=[RULED])
    web = _host(ctx, WEB)
    assert "CVE-2026-2099" in [r["cve"] for s in web["services"] for r in s["rows"]]
    assert "hidden_low_nofix" not in web


def test_a_host_shows_at_most_the_cap_highest_first_and_counts_the_rest():
    ctx = vulns_context(_many(HOST_ROW_CAP + 4), DEVICES, stage=None, ruled_out=[])
    web = _host(ctx, WEB)
    shown = [r for s in web["services"] for r in s["rows"]]
    assert HOST_ROW_CAP == 10 and len(shown) == HOST_ROW_CAP and web["more"] == 4
    assert [r["cvss"] for r in shown] == sorted((r["cvss"] for r in shown), reverse=True)
    assert min(r["cvss"] for r in shown) > max(r["cvss"] for r in _many(4))     # the four lowest went


def test_the_page_says_what_the_cap_left_out(tmp_path, site):
    """NEXT 469: the annex lists every per-host row. The raw-context cap is pinned by
    test_a_host_shows_at_most_the_cap_highest_first_and_counts_the_rest."""
    body = plain(hosts_body(_page(tmp_path, site, _many(HOST_ROW_CAP + 4) + [LOW_NOFIX], [])))
    assert "more for this host" not in body
    assert "see Appendix G" not in body
    # all 15 rows print, including the five lowest CVSS ids the main-page cap used to cut
    assert "CVE-2026-2099" in body and "CVE-2026-3000" in body
    for i in range(HOST_ROW_CAP + 4):
        assert f"CVE-2026-{3000 + i}" in body


NGINX = "nginx 1.0"
WEB01_TWO = trc.device(WEB, netbios="WEB01", role="server",
                       ports=[trc.port(80, service="http", product=APACHE),
                              trc.port(443, service="https", product=NGINX)])


def _row(port, cve, cvss, kev=False, status="vulnerable", confidence="distro"):
    return {"device": WEB, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": None,
            "confidence": confidence, "status": status, "source": "nvd"}


def _two_service_rows():
    """Port 80: 12 likely rows at CVSS 9; port 443: 2 low rows (one of them a KEV) and one possible."""
    return ([_row(80, f"CVE-2026-{3100 + i}", 9.0) for i in range(12)]
            + [_row(443, "CVE-2026-4001", 2.0), _row(443, "CVE-2026-4002", 2.0, kev=True),
               _row(443, "CVE-2026-4999", 4.0, status=UNVERIFIED)])


def _two_service_page(tmp_path, site, rows):
    ctx = trc.build_ctx(tmp_path, site)
    checked_vulns(ctx)        # r7d: page 2 says the lookup ran, as a run with a done vulns step does
    ctx["vulns"] = vulns_context(rows, [WEB01_TWO, FILE02], stage=None, ruled_out=[])
    return Pages(render_main(ctx), render_annex(ctx))


def test_the_cap_cuts_across_services_and_a_kev_survives_it():
    ctx = vulns_context(_two_service_rows(), [WEB01_TWO, FILE02], stage=None, ruled_out=[])
    web = _host(ctx, WEB)
    shown = [(s["port"], r["cve"]) for s in web["services"] for r in s["rows"]]
    assert len(shown) == HOST_ROW_CAP and (443, "CVE-2026-4002") in shown          # the KEV outranks every CVSS 9
    assert (443, "CVE-2026-4001") not in shown and web["more"] == 4      # 14 table rows; the possible one is a group line


def test_a_service_the_cap_emptied_still_names_its_port_above_its_group_lines(tmp_path, site):
    rows = [r for r in _two_service_rows() if r["cve"] != "CVE-2026-4002"]   # no KEV: both 443 rows go
    body = plain(hosts_body(_two_service_page(tmp_path, site, rows)))
    head = f"Port 443 — {NGINX}"
    assert head in body
    assert body.index(head) < body.index(f"1 CVE matches {NGINX} upstream — possible (the distribution has most likely patched it; not confirmed), see list")


def test_the_host_counts_agree_with_the_tiles_for_a_low_no_fix_kev_row():
    hidden_kev = _row(80, "CVE-2026-2098", 6.9, kev=True, status=NOFIX, confidence="distro")
    ctx = vulns_context([hidden_kev], DEVICES, stage=None, ruled_out=[])
    web = _host(ctx, WEB)
    assert web["counts"]["confirmed"] == 1 and web["kev"] == 1
    assert len([r for s in web["services"] for r in s["rows"]]) == 1


_LIKELY_RE = re.compile(r"likely\s+(?:patched|backported)", re.IGNORECASE)


def unmodified_likely(text):
    r"""Every `likely patched|backported` not directly preceded by `most` (any case, any whitespace).

    NEXT 614: search for the phrase itself and read the one word before it; do not regex a
    `(?:(\w+)\s+)?` prefix. On the rendered page that prefix made the engine try every start
    position of every word run, and the report carries an 11,899-char unbroken run: 14 s on the
    main page and 13 s on the annex, versus 0.012 s here. Whether anything matches is the same
    either way (differential fuzz over 300,000 random token strings: 0 differences in emptiness),
    and every caller compares to [] or tests truthiness, so the asserts are no weaker. What comes
    back can differ: this helper returns the phrase without a preceding word, and its boundary
    check is stricter, so a word glued to a preceding one no longer counts as `most` ("likely
    backportedmost likely patched": 2 hits here, 1 with the old pattern)."""
    out = []
    for m in _LIKELY_RE.finditer(text):
        i = m.start()
        j = i
        while j > 0 and text[j - 1].isspace():        # the whitespace between the phrase and a preceding word
            j -= 1
        most = (j < i and j >= 4 and text[j - 4:j].lower() == "most"
                and (j == 4 or not (text[j - 5].isalnum() or text[j - 5] == "_")))
        if not most:
            out.append(m.group(0))
    return out


def test_next95_c1_the_most_likely_pin_is_case_insensitive_and_allows_any_whitespace():
    assert unmodified_likely("most likely patched") == []
    assert unmodified_likely("Most  likely\npatched") == []
    assert unmodified_likely("Likely patched") and unmodified_likely("the distro has likely\nbackported it")
    assert unmodified_likely("LIKELY PATCHED") and unmodified_likely("most\n\nLIKELY patched") == []


def test_next95_internal_wording_also_says_most_likely():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "scanengine"
    for name in ("report_vulns.py", "rules.py"):
        assert unmodified_likely((root / name).read_text()) == [], name


def test_next94_mc_the_report_says_most_likely_beside_the_likely_tier(tier_page):
    from scanengine.report_vulns import POSSIBLE_REASONS
    # NEXT 94 m-c (client text): "likely patched" next to the Likely tier tile read as that tier; the report says "most likely"
    # everywhere it means the distro's own fix, in both v2 templates and in what they print
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "scanengine" / "templates"
    for name in ("report-main.html", "report-annex.html"):
        assert unmodified_likely((root / name).read_text()) == [], name
    assert unmodified_likely(plain(tier_page.main)) == [] and unmodified_likely(plain(tier_page.annex)) == []
    h = plain(annex_section(tier_page, "annex-h"))      # v2 sets the letter and the title as a kicker and a heading
    assert "Appendix H Possible CVE matches, listed apart and not counted (with the reason)" in h
    assert unmodified_likely(POSSIBLE_REASONS["unverified"]) == []
