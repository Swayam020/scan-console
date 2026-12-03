"""NEXT 168 step 4: the technical annex (annex.html / annex.pdf), the report's second file. Its order is SPEC "Annex" (plan
section 7: "the annex's table of contents follows SPEC"): A inventory, B service versions, C web results, D SMB, E TLS/SSH, F
SIEM agents not reporting, then the CVE detail (today's 2b) and G-I. Every title is today's appendix heading and every table
and empty-state word is today's report section, moved, never reworded. generate() writes both pages, then both PDFs, from one
context, and still returns (report.html, report.pdf); the annex is at annex_paths() (plan C3)."""
import re
from pathlib import Path

import pytest

from scanengine import report
from scanengine.report import ReportError, annex_index, annex_paths, build_context, generate, render_annex, render_main
from test_report_context import NOW, plant
from test_report_render import fake_print, run_dir, site  # noqa: F401  (fixtures)

TEMPLATES = Path(report.__file__).resolve().parent / "templates"
MAIN = (Path(__file__).resolve().parent / "fixtures" / "report-v1.html").read_text(encoding="utf-8")   # the "moved verbatim" reference: a frozen v1 fixture only, never rendered or served
ANNEX = (TEMPLATES / "report-annex.html").read_text(encoding="utf-8")
LETTERS = ["A", "B", "C", "D", "E", "F", "CVE", "G", "H", "I", "J"]


def paragraphs(src, cls):
    return set(re.findall(rf'<p class="{cls}">(.*?)</p>', src, re.S))


def _moved_part():
    i, j = MAIN.index("<h2>3 Exposed services</h2>"), MAIN.index("<h2>4 Monitoring coverage</h2>")
    k = MAIN.index('<h2 class="pb">Appendix A — Inventory</h2>')
    v = MAIN.index('<h2 id="cves">2b Known vulnerabilities (CVEs)</h2>')
    return MAIN[v:i] + MAIN[i:j] + MAIN[k:]


@pytest.mark.parametrize("cls", ["empty", "quiet", "note"])
def test_every_sentence_of_the_appendices_is_moved_verbatim(cls):
    """Appendix A-I's, section 2b's and section 3's empty-state, quiet and note sentences in today's report: each one is in the
    annex, character for character (the closing "Generated ..." line included)."""
    # the ruled changes: (pen 30 Nov, PLAN §9b (b) + r1b SHOULD-4 (a)) v1's "(named in the summary)" reads, in the annex
    # (a file of its own), "(named on page 2 of report.pdf)"; (pen 30 Nov, R3 review 311409ed NIT-B (a)) Annex B lists
    # CPE-only ports too (R3 r3b SHOULD-1), so "(those with a product are listed)" reads "(… a product or a CPE …)"
    ruled = {"(named in the summary)": "(named on page 2 of report.pdf)",
             "(those with a product are listed)": "(those with a product or a CPE are listed)",
             # NEXT 317 (DECIDE-NIGHT-30N item 22): one Confirmed wording; the vendor, not "distro", and the exact build
             "the distribution's own security data shows this build is fixed":
                 "the operating system vendor's own security data shows this exact build is fixed",
             "this distro's security data shows the installed package already carries the fix":
                 "the operating system vendor's own security data shows the exact package build each service reports already carries the fix",
             "<b>distro</b> is a match on the exact Ubuntu package version":
                 "<b>distro</b> (Ubuntu) means Confirmed (see below)",
             "its distro has not shipped a fix yet": "its vendor has not shipped a fix yet",
             # NEXT 461 (review 461-R1-3D MUST-2): the fifth possible reason joins both legends
             "(a known-exploited one is listed first); <b>distro-patched, unverified</b>":
                 "(a known-exploited one is listed first); <b>version seen in the web server's response</b>, "
                 "a match on a product version the web server announced in its response (a header, or a "
                 "page it served) with no package data, which a vendor may have patched without changing "
                 "it, so it needs a check (a known-exploited one is listed first); <b>distro-patched, unverified</b>",
             "(version banner only, distro-patched unverified, SSH client-side, disputed in NVD)":
                 "(version banner only, version seen in the web server's response, distro-patched "
                 "unverified, SSH client-side, disputed in NVD)"}

    def as_ruled(t):
        for old, new in ruled.items():
            t = t.replace(old, new)
        return t
    moved = {as_ruled(t) for t in paragraphs(_moved_part(), cls)}
    assert moved, cls
    assert moved <= paragraphs(ANNEX, cls), moved - paragraphs(ANNEX, cls)


def test_every_title_is_today_s_appendix_heading():
    for letter, title in report.ANNEX_SECTIONS:
        if letter == "J":       # r7c: new with v2, each step's own reason (main says page 2's plain sentence): no v1 heading
            assert title == "Stage record, in each step's own words"
        elif letter == "I":     # NEXT 317 (DECIDE-NIGHT-30N 22): "the distro's own" becomes "the operating system vendor's own"
            assert "Appendix I — CVEs the distro's own security data rules out</h2>" in MAIN
            assert title == "CVEs the operating system vendor's own security data rules out"
        elif letter == "F":     # NEXT 432 r1 critical SHOULD-A: the count holds unknown-status agents too: "not active"
            assert "Appendix F — SIEM agents not reporting</h2>" in MAIN
            assert title == "SIEM agents not active"
        elif letter == "CVE":
            assert "2b Known vulnerabilities (CVEs)</h2>" in MAIN and title == "Known vulnerabilities (CVEs)"
        else:
            assert f"Appendix {letter} — {title}</h2>" in MAIN, letter
    assert [k for k, _ in report.ANNEX_SECTIONS] == LETTERS


def test_the_annex_names_no_tool_or_machine_path(tmp_path, site):
    page = render_annex(build_context(plant(tmp_path), site, NOW))
    text = re.sub(r"data:[a-z0-9/+.-]+;base64,[A-Za-z0-9+/=]+", "", page)
    for path in ("/usr/bin", "/usr/local", "/opt/", "/data/", "/root/", "/home/", "/tmp/", "report-design"):
        assert path not in text, path


def test_the_client_words_guard_holds_for_the_annex(tmp_path, site):
    """A copy of tests/test_static_ui.py's I-A guard (plan S6): the annex never says the scan stopped or ended before."""
    page = render_annex(build_context(plant(tmp_path), site, NOW))
    for src in (ANNEX, page):
        # R0 carry: NEXT 230's Appendix B line, moved verbatim, is true where it prints (the version step's state is not done);
        # allowed by its exact words, as test_static_ui allows model.js VERSIONS_UNFINISHED_WHY ("the version check did not finish")
        src = src.replace("Service versions were not checked in this run: the version step did not finish (see the methodology).", "")
        assert not re.search(r"stopped before|ended before|did not finish", src, re.I)


def _idx(ctx):
    return {r["letter"]: r for r in annex_index(ctx)}


def test_the_index_lists_every_section_with_a_count_or_a_word(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    idx = annex_index(ctx)
    assert [r["letter"] for r in idx] == LETTERS
    for r in idx:
        assert (r["count"] is None) != (r["word"] is None), r
    assert idx[0]["count"] == len(ctx["appendix_inventory"])
    page = render_annex(ctx)
    for r in idx:
        assert f'data-letter="{r["letter"]}"' in page


def test_a_site_with_no_siem_says_not_set_up_never_a_zero(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ctx = dict(ctx, coverage=dict(ctx["coverage"], siem_configured=False), fleet=None)
    assert {k: v for k, v in _idx(ctx)["F"].items() if k in ("count", "word")} == {"count": None, "word": "not set up"}
    assert "Not set up: this site has no SIEM connected" in render_annex(ctx)


def test_an_empty_siem_register_is_said_and_never_reads_every_agent_reporting(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ctx = dict(ctx, coverage=dict(ctx["coverage"], siem_configured=True),
               fleet={"registered": 0, "active": 0, "agents": [], "line": "0 agents registered"})
    assert _idx(ctx)["F"]["word"] == "no agents registered"
    f = _section(render_annex(ctx), "F")
    assert "the SIEM has no registered agent" in f and "every registered agent is active" not in f


def test_a_web_stage_that_did_not_finish_reads_not_checked_never_zero(tmp_path, site):
    """Review M2: appendix_web has no checked flag; an empty C from a web stage that failed, or a profile without one, is "not
    checked" in the index. C's own sentence is today's, moved."""
    ctx = build_context(plant(tmp_path), site, NOW)
    stages = [s for s in ctx["method"]["stages"] if s["name"] != "web"] + [{"name": "web", "state": "failed", "reason": "x",
                                                                            "counts": {}}]
    assert _idx(dict(ctx, appendix_web=[], method=dict(ctx["method"], stages=stages)))["C"]["word"] == "not checked"
    without = [s for s in ctx["method"]["stages"] if s["name"] != "web"]
    assert _idx(dict(ctx, appendix_web=[], method=dict(ctx["method"], stages=without)))["C"]["word"] == "not checked"
    done = [dict(s, state="done") if s["name"] == "web" else s for s in stages]
    c = _idx(dict(ctx, appendix_web=[], method=dict(ctx["method"], stages=done)))["C"]
    assert (c["count"], c["word"]) == (0, None)
    page = render_annex(dict(ctx, appendix_web=[], method=dict(ctx["method"], stages=done)))
    assert 'data-letter="C"' in page and ">none found<" in page           # the pen 29 Nov (NIT-4): a 0 from a finished step


def test_a_zero_reads_none_found_only_when_its_step_finished(tmp_path, site):
    """The pen 29 Nov (re-read NIT-4): "none found" in plain words, never "0 rows"; a step that did not finish keeps
    "not checked". The inventory follows the same rule: no devices from a discover step that did not finish is not a 0."""
    ctx = build_context(plant(tmp_path), site, NOW)
    page = render_annex(ctx)
    assert ">0 rows" not in page and ">0 hosts" not in page
    failed = [dict(s, state="failed") if s["name"] == "discover" else s for s in ctx["method"]["stages"]]
    a = _idx(dict(ctx, appendix_inventory=[], method=dict(ctx["method"], stages=failed)))["A"]
    assert (a["count"], a["word"]) == (None, "not checked")
    done = [dict(s, state="done") if s["name"] == "discover" else s for s in ctx["method"]["stages"]]
    a = _idx(dict(ctx, appendix_inventory=[], method=dict(ctx["method"], stages=done)))["A"]
    assert (a["count"], a["word"]) == (0, None)


def test_one_of_tls_and_ssh_alone_says_which_was_not_checked(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    ts = dict(ctx["appendix_tls_ssh"], tls=[], ssh=[], tls_checked=True, ssh_checked=False)
    e = _idx(dict(ctx, appendix_tls_ssh=ts))["E"]
    assert (e["count"], e["note"]) == (0, "SSH not checked")
    assert ">none found, SSH not checked<" in render_annex(dict(ctx, appendix_tls_ssh=ts))


def test_the_annex_carries_what_the_main_report_used_to_and_its_generated_stamp(tmp_path, site):
    ctx = build_context(plant(tmp_path), site, NOW)
    page = render_annex(ctx)
    for text in ("192.0.2.9", "file01.lab", "Technical annex", "SMB", "counter(pages)",
                 f"Generated {ctx['meta']['generated']} from the files of run {ctx['meta']['run_id']}."):
        assert text in page, text
    assert "Appendix A" in page and "Appendix A" not in render_main(ctx)       # the appendices left the main report (C4b)


def test_generate_returns_the_main_pair_and_writes_the_annex_beside_it(tmp_path, site, run_dir, fake_print):
    out = generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    assert out == (run_dir / "report.html", run_dir / "report.pdf")            # plan C3: the same 2-tuple
    assert annex_paths(run_dir) == (run_dir / "annex.html", run_dir / "annex.pdf")
    assert [(a.name, b.name) for a, b, _ in fake_print] == [("report.html", "report.pdf"), ("annex.html", "annex.pdf")]
    main, annex = (run_dir / "report.html").read_text(), (run_dir / "annex.html").read_text()
    stamp = re.search(r"Generated (.*?) from the files of run", annex).group(1)
    assert "Technical annex" in annex and stamp in main                          # one context: one generated stamp


def test_both_pages_are_written_before_any_print(tmp_path, site, run_dir, monkeypatch):
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    with pytest.raises(ReportError):
        generate(run_dir, site, NOW)
    assert (run_dir / "report.html").is_file() and (run_dir / "annex.html").is_file()
    assert not (run_dir / "annex.pdf").exists()


def test_a_failed_annex_render_leaves_the_old_pair_untouched(tmp_path, site, run_dir, fake_print, monkeypatch):
    """Review S4: both pages render before either is written, so a new report.html never sits beside an old annex.html."""
    (run_dir / "report.html").write_text("old report")
    (run_dir / "annex.html").write_text("old annex")

    def broken(*a, **k):
        raise KeyError("an unexpected context shape")
    monkeypatch.setattr(report, "render_annex", broken)
    with pytest.raises(KeyError):
        generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    assert (run_dir / "report.html").read_text() == "old report" and (run_dir / "annex.html").read_text() == "old annex"
    assert fake_print == []


@pytest.mark.parametrize("name", ["annex.html", "annex.pdf"])
def test_a_planted_link_at_an_annex_name_is_refused_and_left_alone(tmp_path, site, run_dir, fake_print, name):
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    (run_dir / name).symlink_to(target)
    with pytest.raises(ReportError, match="not a plain file"):
        generate(run_dir, site, NOW, chrome="/usr/bin/chromium")
    assert (run_dir / name).is_symlink() and target.read_text() == "keep"


def test_an_old_annex_pdf_never_outlives_a_failed_print(tmp_path, site, run_dir, monkeypatch):
    (run_dir / "annex.pdf").write_bytes(b"%PDF old")
    monkeypatch.setattr(report, "find_chrome", lambda: None)
    with pytest.raises(ReportError):
        generate(run_dir, site, NOW)
    assert not (run_dir / "annex.pdf").exists()


def _section(page, letter):
    i = page.index(f'<section id="annex-{letter.lower()}"')
    return page[i:page.index("</section>", i)]


@pytest.mark.parametrize("vulns, says, word", [
    ({"unreadable": True, "note": "vulns.json is not JSON"}, "CVE results unreadable: vulns.json is not JSON.", "unreadable"),
    ({"status": "skipped", "note": "no knowledge base", "notices": []},
     "CVEs were not looked up in this run (skipped): no knowledge base.", "not checked"),
    (None, "Not checked: this run has no vulnerability step.", "not checked"),
])
def test_the_cve_detail_says_why_it_has_no_rows_and_the_index_agrees(tmp_path, site, vulns, says, word):
    ctx = dict(build_context(plant(tmp_path), site, NOW), vulns=vulns)
    b = _section(render_annex(ctx), "CVE")
    assert says in b, b
    assert "<table" not in b
    assert [r["word"] for r in annex_index(ctx) if r["letter"] in ("CVE", "G", "H", "I")] == [word] * 4


def test_each_section_is_headed_once_by_its_letter_and_title(tmp_path, site):
    """ui-3's report-parts.html head(): the letter tab, "Appendix X" (the CVE detail: "CVE detail"), the title as headline."""
    page = render_annex(build_context(plant(tmp_path), site, NOW))
    for letter, title in report.ANNEX_SECTIONS[:7]:                     # A-F and the CVE detail always print; G-I with rows
        kick = "CVE detail" if letter == "CVE" else f"Appendix {letter}"
        assert page.count(f'<span class="tab">{letter}</span>{kick}</div><h1>{title}</h1>') == 1, letter


def test_the_annex_is_in_the_v2_look_with_its_fonts_inlined_and_nothing_fetched(tmp_path, site):
    page = render_annex(build_context(plant(tmp_path), site, NOW))
    assert 'class="page cover"' in page and "TECHNICAL ANNEX" in page and "Page \" counter(page) \" of \" counter(pages)" in page
    assert re.search(r"url\(data:font/(?:woff2|ttf);base64,", page) and "url(fonts/" not in page   # report-v2's upstream .ttf
    assert not re.search(r'(?:src|href)="(?!data:)[^"#]', page)          # no external asset, no link, no script
    assert "<script" not in page
    assert '<td class="mono">192.0.2.5</td>' in page                     # addresses in mono (the design's copy-exactly rule)


def _cve_ctx(tmp_path, site, rows=None, ruled_out="default"):
    import test_report_context as trc
    import test_report_tiers_html as tt
    from scanengine.report_vulns import vulns_context
    ctx = trc.build_ctx(tmp_path, site)
    ctx["vulns"] = vulns_context(tt.ROWS if rows is None else rows, tt.DEVICES, stage=None,
                                 ruled_out=[tt.RULED] if ruled_out == "default" else ruled_out)
    return ctx, tt


def test_a_run_with_cves_fills_the_cve_detail_and_its_groups_and_the_index_counts_them(tmp_path, site):
    """test_report_tiers_html's fixture (every tier, one ruled-out group): the CVE detail carries 2b's tables, its tier
    sentence and the per-host view, H and I their groups, and each index count is what its section holds."""
    ctx, tt = _cve_ctx(tmp_path, site)
    page, idx, v = render_annex(ctx), _idx(ctx), ctx["vulns"]
    b = _section(page, "CVE")
    assert 'id="annex-cve" class="page"' in page and "<h3>By device</h3>" in b and "<h3>CVEs by host</h3>" in b
    assert tt.POSSIBLE_LINE in b and tt.RULED_LINE in b and '<td class="mono">CVE-2026-2001</td>' in b
    assert tt.POSSIBLE_SENTENCE in b and tt.RULED_SENTENCE in b                  # review S5: the tier words are defined here
    assert idx["CVE"]["count"] == len(v["hosts"]["rows"]) + v["hosts"]["more"] and idx["CVE"]["unit"] == "host"
    assert idx["I"]["count"] == len(v["appendix_ruled"]["rows"]) + v["appendix_ruled"]["more"] == 1
    assert "CVE-2026-2006" in _section(page, "I")
    # R0 carry (VULN-ACCURACY-29N on the base): H lists every possible row apart, one per device, product and reason, so the
    # fixture's Apache banner gives two rows (distro-patched unverified + version banner only)
    assert idx["H"]["count"] == len(v["appendix_unverified"]["rows"]) + v["appendix_unverified"]["more"] == 2
    assert "CVE-2026-2003" in _section(page, "H")         # the two possible CVEs, one device and product row
    assert idx["G"]["count"] == 0 and idx["G"]["word"] is None and 'id="annex-g"' not in page   # no row: 0, no section


def test_a_run_whose_matches_are_all_possible_counts_its_hosts_not_zero(tmp_path, site):
    """Review S1: confirmed and likely rows are none, the per-host view still lists the possible group: the index counts it."""
    ctx, tt = _cve_ctx(tmp_path, site, rows=[tt_row for tt_row in __import__("test_report_tiers_html").ROWS
                                             if tt_row["status"] != "vulnerable"], ruled_out=[])
    assert not ctx["vulns"]["by_device"]["rows"]                           # the premise: no confirmed or likely row is left
    idx = _idx(ctx)
    assert idx["CVE"]["count"] == len(ctx["vulns"]["hosts"]["rows"]) >= 1
    assert "<h3>CVEs by host</h3>" in _section(render_annex(ctx), "CVE")


def test_a_run_that_never_recorded_ruled_out_cves_reads_not_recorded_never_zero(tmp_path, site):
    """Review M1: an older vulns.json has no ruled_out key; I says "not recorded", as 2b's tile does."""
    ctx, _ = _cve_ctx(tmp_path, site, ruled_out=None)
    assert not ctx["vulns"]["ruled_out_recorded"]
    assert _idx(ctx)["I"] == {**_idx(ctx)["I"], "count": None, "word": "not recorded"}
    assert ">not recorded<" in render_annex(ctx)


def test_nothing_to_match_is_a_word_never_a_zero(tmp_path, site):
    ctx, _ = _cve_ctx(tmp_path, site, rows=[], ruled_out=[])
    ctx["vulns"] = dict(ctx["vulns"], shown=False, nothing_to_match=True, hosts={"rows": [], "more": 0})
    assert _idx(ctx)["CVE"]["word"] == "nothing to match"
    assert "Nothing to match: no service in this run has a product string or CPE." in _section(render_annex(ctx), "CVE")


# --- fix-reader c07bce65 test gaps (pen 29 Nov: "add the fix-reader's 2 test gaps on top") -----------------------------

def test_device_addresses_print_in_the_code_font_in_by_device_the_host_headings_and_port_lines(tmp_path, site):
    """NIT-1 of 550b350f: an address beside a device name, and the port and product under a host heading, are in the code
    font (IBM Plex Mono, Swayam's pick), so a reader tells an address from a name."""
    ctx, tt = _cve_ctx(tmp_path, site)
    b = _section(render_annex(ctx), "CVE")
    by_device = b[b.index("<h3>By device</h3>"):b.index("<h3>CVEs by host</h3>")]
    assert f'WEB01 (<span class="mono">{tt.WEB}</span>)</td>' in by_device
    assert f'<h4>WEB01 (<span class="mono">{tt.WEB}</span>)' in b
    assert '<p class="svc">Port <span class="mono">80</span> — <span class="mono">' in b


def test_an_imported_run_with_no_devices_reads_not_checked_never_none_found(tmp_path, site):
    """`harness import` writes no stages (cli.py), so no discover step ran in this run: an empty inventory is not a
    finished look and reads "not checked" (the fix-reader of c07bce65: the conservative word, now pinned)."""
    ctx = build_context(plant(tmp_path, stages={}), site, NOW)
    assert not ctx["method"]["stages"]
    a = _idx(dict(ctx, appendix_inventory=[]))["A"]
    assert (a["count"], a["word"]) == (None, "not checked")
