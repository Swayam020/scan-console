"""NEXT 168 step 3: the main report v2 (scanengine/templates/report-main.html, report.render_main), the approved design's
eight pages over the context build_context returns. The figures are report_main's (tests/test_report_plan_parity_node.py
holds the plan against the console's); here: the page's parts, that it prints with nothing fetched, that what a run read
off the wire arrives as text, the plain words each finding and device carries, and the S3 client words."""
import re
from pathlib import Path

from scanengine import report_main
from scanengine.report_main import role_word
from scanengine.client_words import client_text
from scanengine.report import render_main
from test_report_context import F_AGENT, NOW, build_ctx, device, make_site, plant, port, SITE  # noqa: F401
from scanengine.report import build_context
from scanengine.site import load_site

import pytest

TEMPLATE = Path(__file__).resolve().parents[1] / "scanengine" / "templates" / "report-main.html"
HOSTILE = "<script>hostile</script>"
PARTS = ("cover", "glance", "fix-first", "findings", "cves", "network", "changes", "method")


@pytest.fixture
def site(tmp_path):
    make_site(tmp_path)
    return load_site(SITE, root=tmp_path)


@pytest.fixture
def ctx(tmp_path, site):
    return build_context(plant(tmp_path), site, NOW)


@pytest.fixture
def page(ctx):
    return render_main(ctx)


def _section(page, sid):
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return m.group(1)


def test_the_eight_parts_in_the_designs_order(page):
    at = [page.index(f'id="{sid}"') for sid in PARTS]
    assert at == sorted(at)
    assert page.count('<section class="page') == len(PARTS)          # no analyst notes in the standard run: no section 8


def test_it_prints_with_nothing_fetched(page):
    assert "<script" not in page and not re.search(r'(src|href)="(https?:)?//', page) and "url(http" not in page
    assert page.count("data:font/ttf;base64,") == 5


def test_only_the_stylesheet_and_the_shapes_go_in_unescaped():
    """Every value a run supplies is autoescaped: the template marks one thing safe, the package's own stylesheet."""
    src = TEMPLATE.read_text(encoding="utf-8")
    assert re.findall(r"\|\s*safe", src) == ["| safe"] and "{{ v2_css | safe }}" in src


def test_a_hostile_device_name_is_text_on_every_page(tmp_path, site):
    ctx = build_ctx(tmp_path, site, over={
        "inventory.json": [device("192.0.2.7", netbios=HOSTILE, role="camera", ports=[port(80, service="http")])],
        "findings.json": {"findings": [dict(F_AGENT, devices=[{"id": "192.0.2.7", "name": HOSTILE}])], "rule_errors": []},
        "diff.json": None, "wazuh.json": None})
    page = render_main(ctx)
    assert HOSTILE not in page and "&lt;script&gt;hostile&lt;/script&gt;" in page and "<script" not in page


def test_every_fix_says_what_it_means_and_what_to_do(ctx, page):
    fix = _section(page, "fix-first")
    assert ctx["plan"]["items"]
    for it in ctx["plan"]["items"]:
        assert it["means"] and it["means"] in fix.replace("&#39;", "'")
        assert f"<b>What to do:</b> {it['text']}" in fix


def test_every_finding_row_says_what_its_level_means(ctx, page):
    body = _section(page, "findings")
    for f in ctx["findings"]:
        assert report_main.LEVEL_MEANS[f["severity"]] in body


def test_titles_and_actions_print_in_client_words(ctx, page):
    """S3 (the pen, 29 Nov): the main report prints finding titles and actions as the LAN console does; the annex keeps the
    verbatim technical title. The plan's raw title stays in the context (title_raw) for the annex."""
    body = _section(page, "findings")
    for f in ctx["findings"]:
        assert client_text(f["title"]) in body.replace("&#39;", "'")
        assert f'Action: {client_text(f["action"])}' in body.replace("&#39;", "'")
    for it in ctx["plan"]["items"]:
        assert it["title"] == client_text(it["title_raw"])


def test_each_device_once_with_name_address_type_and_worst_problem(ctx, page):
    body = _section(page, "network")
    listed = [d for a in ctx["network"]["areas"] for d in a["devices"]]
    assert sorted(d["id"] for d in listed) == sorted(d["id"] for d in ctx["appendix_inventory"])
    for d in listed:
        row = re.search(rf"<tr><td><b>{re.escape(d['name'])}</b></td><td class=\"mono\">{re.escape(', '.join(d['ips']))}</td>"
                        rf"<td>{re.escape(role_word(d['role']))}</td><td>(.*?)</td></tr>", body, re.S)   # r9: console words
        assert row, d
        assert d["worst_word"] in row.group(1)


def test_a_fragile_device_says_why_it_was_left_alone(ctx, page):
    body = _section(page, "network")
    assert ctx["network"]["fragile"]
    for d in ctx["network"]["fragile"]:
        assert d["why"] and d["why"] in body.replace("&#39;", "'")
    assert report_main.FRAGILE_MEANS in body


def test_a_figure_the_run_did_not_count_is_a_word_never_a_nought(ctx, page):
    """The standard run has no vulns step: "already used by attackers" is not checked, never 0."""
    kev = next(g for g in ctx["glance"] if g["key"] == "kev")
    assert kev["value"] is None and kev["word"]
    cover = _section(page, "cover")
    assert f'<b class="word">{kev["word"]}</b><span>known-exploited CVEs, counted per device</span>' in cover


def test_the_partial_run_sentence_is_v1s_word_for_word(tmp_path, site):
    ctx = build_context(plant(tmp_path, state="partial", stages={
        "discover": {"state": "failed", "reason": "boom"}}), site, NOW)
    page = render_main(ctx)
    assert ctx["meta"]["failed_stages"] == ["discover"]
    sentence = ("— these\n    stages failed, so what they would have looked at was never looked at, and everything in this\n"
                "    report is what the rest of the run saw.")
    assert page.count(sentence) == 2                                       # the cover and page 8 (method)
    assert sentence in _section(page, "cover") and sentence in _section(page, "method")


# --- review 9c37341d items 1, 2, 10: a run whose vulnerability step ran, with the values pinned ---------------------------

import json  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import ui_fixture  # noqa: E402

UI_NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
FULL_WORST = {"192.0.2.20": "critical", "192.0.2.10": "high", "192.0.2.110": "medium", "192.0.2.21": "low",
              "192.0.2.1": "nothing", "192.0.2.200": "fragile"}


def _edit(run_dir, name, fn):
    data = json.loads((run_dir / name).read_text())
    fn(data)
    (run_dir / name).write_text(json.dumps(data))


def _full(tmp_path, *edits):
    run_dir, site = ui_fixture.plant(tmp_path, "full")
    for name, fn in edits:
        _edit(run_dir, name, fn)
    return build_context(run_dir, site, UI_NOW)


def _worst(ctx):
    return {d["id"]: d["worst"] for a in ctx["network"]["areas"] for d in a["devices"]}


def test_a_full_run_reads_each_devices_worst_problem(tmp_path):
    ctx = _full(tmp_path)
    assert ctx["plan"]["ran"] and _worst(ctx) == FULL_WORST
    page = render_main(ctx)
    assert '<td><span class="n">Nothing found</span></td>' in _section(page, "network")


def test_a_device_a_later_check_did_not_reach_reads_not_checked_never_nothing_found(tmp_path):
    """Item 2: version detection failed on 192.0.2.1 (no product, nothing to match): not checked, not "nothing found"."""
    def failed(run):
        run["stages"]["versions"]["counts"] = {**(run["stages"]["versions"].get("counts") or {}),
                                               "failed": [{"ip": "192.0.2.1", "reason": "timed out"}]}
    ctx = _full(tmp_path, ("run.json", failed))
    assert _worst(ctx) == {**FULL_WORST, "192.0.2.1": "unchecked"}


def test_a_device_in_a_failed_port_group_reads_not_checked(tmp_path):
    def failed(run):
        run["stages"]["ports"]["counts"] = {**(run["stages"]["ports"].get("counts") or {}),
                                            "failed_groups": [{"group": 1, "hosts": ["192.0.2.1"], "reason": "rc 1"}]}
    ctx = _full(tmp_path, ("run.json", failed))
    assert _worst(ctx)["192.0.2.1"] == "unchecked"


def test_a_partly_checked_vulnerability_step_says_nothing_found_in_what_was_checked(tmp_path):
    def partial(run):
        run["stages"]["vulns"]["state"] = "partial"
    ctx = _full(tmp_path, ("run.json", partial))
    assert _worst(ctx)["192.0.2.1"] == "nothing_partly"
    assert "Nothing found in what was checked" in _section(render_main(ctx), "network")


def test_a_fragile_device_with_a_finding_reads_that_level_and_why_it_was_left_alone(tmp_path):
    """Item 1: a rule can match a fragile device (camera-on-lan, printer-on-lan, the agent rules): its level shows, with the
    fragile mark and the reason beside it, and the page never says there is no result for it."""
    def finding(data):
        data["findings"].append({"rule": "camera-on-lan", "severity": "medium", "title": "Camera on the office LAN",
                                 "action": "Move cameras to their own network.", "devices": [{"id": "192.0.2.200"}]})
    ctx = _full(tmp_path, ("findings.json", finding))
    assert _worst(ctx)["192.0.2.200"] == "medium"
    row = next(d for a in ctx["network"]["areas"] for d in a["devices"] if d["id"] == "192.0.2.200")
    assert row["fragile"] and row["why"] == "listed fragile by this site (scope.fragile)"
    body = _section(render_main(ctx), "network")
    cell = re.search(r'<td class="mono">192\.0\.2\.200</td><td>[^<]*</td><td>(.*?)</td></tr>', body, re.S).group(1)
    assert "Medium" in cell and "Not probed, on purpose" in cell and "listed fragile by this site" in cell
    assert "no result" not in body                         # nowhere on the page: the lede neither (round 2)


def _nginx_product_build(data):
    """R0 carry (VULN-ACCURACY-29N on the base): a banner row is possible and gets no fix, so the fixture's known-exploited
    nginx match is made the one kind still likely today (vmsa product-build), as the plan parity fixture does."""
    for r in data["vulns"]:
        if r["cve"] == "CVE-2026-2002":
            r.update(source="vmsa", confidence="product-build")


def test_each_fix_carries_its_confirmed_likely_and_known_exploited_words(tmp_path):
    items = {i["key"]: i for i in _full(tmp_path, ("vulns.json", _nginx_product_build))["plan"]["items"]}
    old = items["v:OpenSSH 8.9p1 Ubuntu 3ubuntu0.1"]
    assert old["means"] == f'{report_main.LEVEL_MEANS["critical"]} {report_main.SURE_MEANS}'
    kev = items["v:nginx 1.18.0"]
    # NEXT 641a r4/r6: product-build KEV is likely-tier, not confirmed; no KEV_MEANS ("Attackers are already using"),
    # but the per-fix line says it may be one (review 3166e8a4 minor 2)
    assert kev["means"] == f'{report_main.LEVEL_MEANS["high"]} {report_main.POSSIBLE_KEV_MEANS} {report_main.LIKELY_MEANS}'


def test_a_confirmed_kev_fix_keeps_the_already_using_sentence(tmp_path):
    """NEXT 641a r6 (review minor 2, pen): a confirmed-tier KEV fix keeps "Attackers are already using this flaw"."""
    def kev(row):
        for r in row["vulns"]:
            if r["cve"] == "CVE-2026-2001":
                r["kev"] = True
    items = {i["key"]: i for i in _full(tmp_path, ("vulns.json", kev))["plan"]["items"]}
    item = items["v:OpenSSH 8.9p1 Ubuntu 3ubuntu0.1"]
    assert item["means"] == f'{report_main.LEVEL_MEANS["critical"]} {report_main.KEV_MEANS} {report_main.SURE_MEANS}'


def test_a_possible_kev_fix_says_it_may_be_a_known_exploited_flaw(tmp_path):
    """NEXT 641a r6 (review minor 2, pen): a possible-KEV fix (not confirmedKev) says it may be one, in the KEV sentence's
    place; the exact pen wording, "(not confirmed)"."""
    items = {i["key"]: i for i in _full(tmp_path, ("vulns.json", _nginx_product_build))["plan"]["items"]}
    assert items["v:nginx 1.18.0"]["means"] == (f'{report_main.LEVEL_MEANS["high"]} '
                                                f'It may be a flaw attackers already use (not confirmed). '
                                                f'{report_main.LIKELY_MEANS}')


def test_a_fix_in_no_kev_bucket_says_neither_kev_sentence(tmp_path):
    """NEXT 641a r6 (review minor 2, pen): neither a confirmed-KEV nor a possible-KEV fix says nothing about known
    exploitation."""
    items = {i["key"]: i for i in _full(tmp_path)["plan"]["items"]}
    means = items["v:OpenSSH 8.9p1 Ubuntu 3ubuntu0.1"]["means"]
    assert means == f'{report_main.LEVEL_MEANS["critical"]} {report_main.SURE_MEANS}'
    assert "attackers already use" not in means and "Attackers are already using" not in means


def test_a_full_runs_headline_reach_and_figures(tmp_path):
    ctx = _full(tmp_path)
    # R0 carry (VULN-ACCURACY-29N): the fixture's known-exploited matches are banner rows, so possible and no plan item.
    # NEXT 366: the per-device known-exploited figure is CVEs once per device, so the one banner-only KEV CVE is 1,
    # not 0 (354 review case D); the open-problems count still does not include it
    assert ctx["plan"]["headline"] == {"lead": "", "hl": "Four fixes from this scan.", "rest": ""}
    assert ctx["plan"]["reach"]["line"] == "The first 4 fixes reach 4 of the 4 devices with an open problem"
    assert [(g["key"], g["value"]) for g in ctx["glance"]] == [("devices", 6), ("open", 4), ("kev", 1), ("internet", None),
                                                               ("fragile", 1)]
    ctx = _full(tmp_path / "pb", ("vulns.json", _nginx_product_build))
    # NEXT 641a: the fixture's KEV (CVE-2026-2002, transformed from banner to product-build/likely) is not confirmed,
    # so only the possible clause appears (counted once per distinct KEV flaw via kev_pair_set)
    assert ctx["plan"]["headline"] == {"lead": "", "hl": "Five fixes from this scan.",
                                       "rest": " One may be for a flaw attackers already use (not confirmed)."}
    assert ctx["plan"]["reach"]["line"] == "The first 5 fixes reach 4 of the 4 devices with an open problem"
    assert [(g["key"], g["value"]) for g in ctx["glance"]] == [("devices", 6), ("open", 5), ("kev", 1), ("internet", None),
                                                               ("fragile", 1)]
    cover = _section(render_main(ctx), "cover")
    assert '<b class="c">1</b><span>known-exploited CVEs, counted per device</span>' in cover


def test_the_standard_runs_devices_pinned(ctx):
    """The standard run (no vulnerability step): CAM01 is fragile and in the SIEM-agent fix, so it reads High with its
    reason; nothing reads "nothing found" because the vulnerability check did not run."""
    worst = _worst(ctx)
    assert worst == {"192.0.2.5": "critical", "192.0.2.9": "high", "192.0.2.7": "high"}


# --- review 9c37341d item 12: every v1 element that carries a fact is back (the pen, 29 Nov) ------------------------------

def test_page_5_keeps_v1s_five_tiles_and_three_cards(tmp_path):
    ctx = _full(tmp_path)
    body = _section(render_main(ctx), "cves")
    for label in ("<b>Checked</b>", "<b>Confirmed</b>", "<b>Likely</b>", "<b>Possible</b>", "<b>Ruled out</b>"):
        assert label in body
    assert f'<div class="big">{ctx["vulns"]["checked"]}</div><p class="note"><b>Checked</b></p>' in body
    for card in ("Worst device", "Most-affected product", "Worst CVE"):
        assert f'<h3 style="margin-top:0">{card}</h3>' in body
    assert ctx["vulns"]["cards"]["worst_cve"]["cve"] in body


def test_page_7_lists_the_active_agents_only_where_a_siem_is_configured(tmp_path, ctx):
    body = _section(render_main(ctx), "changes")
    assert ctx["coverage"]["with_agent"] and "<h3>Active agent</h3>" in body
    for a in ctx["coverage"]["with_agent"]:
        assert f'<td class="mono">{a["id"]}</td>' in body
    none_root = tmp_path / "no-siem"
    make_site(none_root, name="none-site", siem={"type": "none"})
    none = build_ctx(tmp_path / "run-none", load_site("none-site", root=none_root))
    body = _section(render_main(none), "changes")
    assert "Active agent" not in body and "<table" not in body and "No SIEM is configured for this site." in body


def test_a_device_less_agent_finding_keeps_v1s_table(tmp_path, site):
    agent = {"id": "007", "name": "old-laptop", "ip": "192.0.2.77", "status": "disconnected", "last_seen": "2026-11-01",
             "age_days": 11, "scope": "in"}
    ctx = build_ctx(tmp_path, site, over={"findings.json": {"findings": [dict(F_AGENT, devices=[], agents=[agent])],
                                                            "rule_errors": []}})
    body = _section(render_main(ctx), "findings")
    # NEXT 432 r1 SHOULD-1: the table's words say "not active" (v1 said "not reporting"; an unknown status counts too)
    assert "1 registered agent, not active, whose last address did not answer this scan:" in body
    seen = ctx["findings"][0]["agents"][0]["last_seen"]                  # the context's stamp (v1's), not the raw field
    assert (f'<tr><td>old-laptop</td><td class="mono">192.0.2.77</td><td>disconnected</td><td>{seen}</td>'
            '<td>11 days</td><td>in scope</td></tr>') in body


# --- plan section 7 S6 (review 9c37341d item 9): a copy of test_i_a's client-words guard over the main report's files ------

ENGINE = Path(__file__).resolve().parents[1] / "scanengine"
GUARDED = ("templates/report-main.html", "templates/report-parts.html", "templates/report-v2.css", "report_main.py",
           "area_words.py", "templates/report-annex.html")             # step 4: the annex joins (plan 9b)
# (file, a substring of the exact line, why); every other line of a guarded file is free of the three phrases
REPORT_PHRASE_EXEMPT = (
    ("report_main.py", 'STOP_NOTE = {"stopped": "The scan was stopped before it finished.',
     "feed.js's note of a run that really was stopped: Home's headline (plan section 9), gated on run state"),
    ("report_main.py", 'branch ("ended before ...") is stop wording', "unchecked_why's docstring"),
    ("report_main.py", 'return "this scan ended before the check for known vulnerabilities ran"',
     "model.js uncheckedWhy's last branch: page 2 only (the pen, 29 Nov); stop_words=False everywhere else"),
    ("area_words.py", '"stopped": "The scan was stopped before this step finished."',
     "the LAN console's PLAIN_REASON (moved unchanged): page 2's area reason, said only for a stopped step"),
    ("report-annex.html", "Service versions were not checked in this run: the version step did not finish (see the methodology).",
     "NEXT 230's Appendix B line, moved verbatim (R0 carry): said only when the version step's state is not done"),
)


def test_s6_no_main_report_file_says_the_scan_stopped_or_ended_before_unless_exempt():
    for rel in GUARDED:
        for no, line in enumerate((ENGINE / rel).read_text().splitlines(), 1):
            name = rel.rsplit("/", 1)[-1]
            # an exemption covers its own words only (R0 review NIT-6): they are taken off the line before the search, so a
            # second stop phrase on the same line is still caught
            rest = line
            for r, sub, _why in REPORT_PHRASE_EXEMPT:
                if name == r:
                    rest = rest.replace(sub, "")
            assert not re.search(r"stopped before|ended before|did not finish", rest, re.I), (rel, no, line.strip()[:120])


def test_a_stopped_runs_cover_says_only_homes_stop_note(tmp_path, site):
    """M6 (the pen, 29 Nov): the cover keeps today's words; the stop clause of uncheckedWhy and the stopped-step reason
    print on page 2 only."""
    ctx = build_context(plant(tmp_path, state="stopped", stages={"vulns": {"state": "stopped"}}), site, NOW)
    page = render_main(ctx)
    cover = _section(page, "cover")
    assert "ended before" not in cover and "before this step finished" not in cover
    assert "This scan ended before the check for known vulnerabilities ran." in _section(page, "glance")
    assert "ended before" not in _section(page, "fix-first")


# --- review 9c37341d item 10: the branches the first round left untested -----------------------------------------------

@pytest.mark.parametrize("state,ran,findings,n,k,want", [
    ("stopped", True, [1], 3, 0, {"lead": "The scan was ", "hl": "stopped before it finished.", "rest": ""}),
    ("done", False, [], 0, 0, {"lead": "This scan did not check for problems.", "hl": "", "rest": ""}),
    ("done", True, [], 0, 0, {"lead": "Nothing to fix was found.", "hl": "", "rest": ""}),
    ("partial", True, [], 0, 0, {"lead": "Nothing to fix was found in what was checked.", "hl": "", "rest": ""}),
    ("done", True, [1], 1, 1, {"lead": "", "hl": "One fix from this scan.", "rest": " It is for a flaw attackers already use."}),
    ("done", True, [1], 2, 2, {"lead": "", "hl": "Two fixes from this scan.", "rest": " Both are for flaws attackers already use."}),
    ("done", True, [1], 3, 1, {"lead": "", "hl": "Three fixes from this scan.", "rest": " One is for a flaw attackers already use."}),
    ("done", True, [1], 13, 0, {"lead": "", "hl": "13 fixes from this scan.", "rest": ""}),
])
def test_the_headline_is_homes(state, ran, findings, n, k, want):
    assert report_main._headline(state, ran, findings, n, k) == want


def test_one_fix_reads_the_first_fix_reaches(tmp_path, site):
    ctx = build_ctx(tmp_path, site, over={"findings.json": {"findings": [F_AGENT], "rule_errors": []}})
    assert ctx["plan"]["count"] == 1
    assert ctx["plan"]["reach"]["line"].startswith("The first fix reaches ")


def test_page_2_reads_a_missing_vulnerability_file_in_the_consoles_words(tmp_path):
    run_dir, site = ui_fixture.plant(tmp_path, "full")
    (run_dir / "vulns.json").unlink()
    ctx = build_context(run_dir, site, UI_NOW)
    row = next(a for a in ctx["areas"]["not_checked"] if a["key"] == "vulns")
    assert row["why"] == "This step's results could not be read."
    assert not ctx["plan"]["ran"] and ctx["plan"]["unchecked_why"] == "the check for known vulnerabilities left no result"
    glance = _section(render_main(ctx), "glance")
    assert "Known vulnerabilities: <span class=\"mut\">This step&#39;s results could not be read.</span>" in glance


def test_a_device_outside_every_allow_range_is_under_other_addresses(ctx):
    """The standard site allows 192.0.2.0/29: ADMIN (192.0.2.9) is outside it, so it is listed apart, never dropped."""
    areas = {a["range"]: [d["id"] for d in a["devices"]] for a in ctx["network"]["areas"]}
    assert areas == {"192.0.2.0/29": ["192.0.2.5", "192.0.2.7"], "Other addresses": ["192.0.2.9"]}


# --- review 73d3e62e NITs A, F -------------------------------------------------------------------------------------------

def test_a_banner_finding_on_page_4_says_possible_not_confirmed(tmp_path):
    """A: vuln-kev-banner rests on a banner (plan.js `sure` false); its CVE matches cover it on page 3, so page 4 is where
    a reader meets it, and it must say the match is not confirmed. NEXT 168 R1 (a): a banner is possible (VULN-ACCURACY),
    so it says BANNER_MEANS, never the Likely words."""
    ctx = _full(tmp_path)
    assert any(f["rule"] == "vuln-kev-banner" for f in ctx["findings"])
    body = _section(render_main(ctx), "findings").replace("&#39;", "'")
    assert f'{report_main.LEVEL_MEANS["high"]} {report_main.BANNER_MEANS}' in body
    assert report_main.LIKELY_MEANS not in body
    assert report_main.finding_means("smb-signing-not-required", "high") == report_main.LEVEL_MEANS["high"]


def test_a_device_the_port_check_gave_up_on_reads_nothing_found_in_what_was_checked(tmp_path):
    """F: section 7 says some of its ports may be missing, so page 6 never says a plain "nothing found"."""
    def gave_up(run):
        run["stages"]["ports"]["counts"] = {**(run["stages"]["ports"].get("counts") or {}),
                                            "gave_up_hosts": [{"ip": "192.0.2.1"}]}
    ctx = _full(tmp_path, ("run.json", gave_up))
    assert ctx["scan_gaps"]["give_up_devices"] == ["192.0.2.1"]
    assert _worst(ctx)["192.0.2.1"] == "nothing_partly"


# --- review afb3447c: items 1 and 6, the pen's annex-line ruling (29 Nov) ---------------------------------------------

def test_a_title_client_words_changed_keeps_its_verbatim_title_beside_the_rule_id(page):
    """S3, the pen 29 Nov: the annex has no findings list, so page 4 prints the verbatim technical title in mono beside
    the rule id, only where client words changed it."""
    body = _section(page, "findings")
    assert "<b class=\"ftitle\">No SIEM agent</b>" in body
    assert '<span class="mono mut rule">no-agent · No Wazuh agent</span>' in body
    assert '<span class="mono mut rule">smb-unsigned</span>' in body      # unchanged title: the rule id alone


def test_v1_s_siem_alert_total_is_on_page_7(ctx, page):
    """Review afb3447c item 6: v1's KPI "N SIEM alerts about this scan", word for word."""
    assert ctx["kpis"]["alerts_from_scan"] == 7
    assert "<p><b>7</b> SIEM alerts about this scan</p>" in _section(page, "changes")


def test_the_contents_list_names_the_annex_but_no_file_the_reader_may_not_open(page):
    """The pen 29 Nov: one wording for every reader (the LAN view serves this same file and never the annex), so the
    main report names no annex file and links none; the console's Reports page keeps the annex.pdf link (loopback)."""
    assert '<li id="toc-annex">Technical annex (A–J): held by the team that ran the scan</li>' in page
    assert "annex.pdf" not in page and "annex.html" not in page
    assert not re.search(r'href="[^"#]*annex', page)


@pytest.mark.parametrize("count, rows, line, not_checked", [
    (0, [], "<p><b>0</b> SIEM alerts about this scan</p>", False),     # the search ran and the SIEM saw nothing
    (7, None, "<p><b>7</b> SIEM alerts about this scan</p>", False),   # a count with no rows kept
    (None, [], None, True),                                            # never searched
])
def test_page_7_never_says_a_count_and_not_checked_together(ctx, count, rows, line, not_checked):
    """Review 721b5e57 MUST: "not checked" only when there is no count (stages/wazuh.py writes 0 and [] when the alert
    search ran and found nothing)."""
    page = _section(render_main(dict(ctx, kpis=dict(ctx["kpis"], alerts_from_scan=count),
                                     coverage=dict(ctx["coverage"], alerts=rows))), "changes")
    assert ("SIEM alerts were not checked" in page) is not_checked
    assert (line in page) if line else ("SIEM alerts about this scan" not in page)
    assert "<th>Events</th>" not in page
