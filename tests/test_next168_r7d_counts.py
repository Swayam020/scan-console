"""NEXT 168 r7d (safety review ab12f846 MUST-1, MUST-2, SHOULD-1, SHOULD-2, NITs; pen 1 Dec): engine-written text never reaches the
LAN-served main report. Section 7's counts fail closed (report.count_word), an auto-fragile fallback prints the fixed cause words,
the pre-run check and unreadable rules are counted, and the main template never reads Appendix J's raw fields. Every raw value is
in the loopback annex's Appendix J. Fixture addresses are RFC 5737 only."""
import re
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                       # noqa: E402

from scanengine import report                                          # noqa: E402
from scanengine.nuclei_pass_a import PASS_A_RULE                       # noqa: E402
from scanengine.nuclei_pass_b import PASS_B_AS_RULE, PASS_B_FALLBACK_RULE, PASS_B_RULE  # noqa: E402
from scanengine.report import COUNT_RECORDED, build_context, count_word, render_annex, render_main  # noqa: E402
from scanengine.run import RunState, StageState                        # noqa: E402
from scanengine.site import load_site                                  # noqa: E402
from scanengine.stages.ports import CAPPED                             # noqa: E402
from scanengine.pipeline import HV_OFF                                 # noqa: E402
from scanengine.webcarry import PASS_A_SPLIT_RULE                      # noqa: E402
from scanengine.stages import timeout_reason                           # noqa: E402
from scanengine.stages.web import PROBE_TIMEOUT                        # noqa: E402


def _writer_words(path: str, pattern: str) -> list[str]:
    """The fixed words a writer assigns, read from its source, so a new one fails here until COUNT_WORDS names it."""
    src = (Path(report.__file__).parent / path).read_text(encoding="utf-8")
    return re.findall(pattern, src)


def _body(path: str, func: str) -> str:
    """One function's source, read from its writer (r7f, review a38f1a11 NIT-2: the pins read the writer, never restate it)."""
    src = (Path(report.__file__).parent / path).read_text(encoding="utf-8")
    m = re.search(rf"^def {func}\(.*?(?=^\S)", src, re.S | re.M)
    assert m, func
    return m.group(0)


# r7f (SHOULD-1): web.py's carry_note is webcarry.load_baseline's reason, or web.py's own "run start time unreadable"
_LOAD = _body("webcarry.py", "load_baseline")
CARRY_PLAIN = re.findall(r'return None, "([^"]+)"', _LOAD) + _writer_words("stages/web.py", r'baseline, why = None, "([^"]+)"')
CARRY_RUN = [w.replace("{prev.name}", "{run}").replace("{SERVICES_JSON}", "web-services.json")
             for w in re.findall(r'return None, f"([^"]+)"', _LOAD)]
PARALLEL_SOURCES = [w for line in re.findall(r"^\s*return (.*)$", _body("intensity.py", "tls_parallel_source"), re.M)
                    for w in re.findall(r'"([^"]+)"', line) if w != "today"]
HV_SKIPPED = _writer_words("pipeline.py", r'hv\["hv_skipped"\] = "([^"]+)"')

SENT = "SENTINELCOUNT"
TEMPLATE = (Path(report.__file__).parent / "templates" / "report-main.html").read_text(encoding="utf-8")


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


# ---- the counts rule (MUST-1, SHOULD-2) -------------------------------------------------------------------------------

# The pen (1 Dec): every plain word a stage records today keeps printing; each is named here from the engine's own writer.
TODAY = [("arp_scan", w, w) for w in ("missing", "rejected", "not privileged", "off-link", "used")] \
    + [("arp_scan", "failed: arp-scan exited 1", "failed")] \
    + [("ping", w, w) for w in ("missing", "rejected", "no live hosts", "names only", "used", "no reply")] \
    + [("scanner", "nmap", "nmap"), ("scanner", "naabu+nmap", "naabu+nmap"), ("naabu_mode", "syn", "syn"),
       ("naabu_mode", "connect", "connect"), ("capped", CAPPED, CAPPED), ("alerts_from_scan", "not checked", "not checked"),
       ("give_up_check", "not checked: no readable list of the web targets", "not checked: no readable list of the web targets"),
       ("give_up_check", "not checked: no readable list of the scanned devices",
        "not checked: no readable list of the scanned devices"),
       ("give_up_check", "not checked for this version (nuclei 3.9.9)", "not checked"),
       ("pass_a_rule", PASS_A_RULE, PASS_A_RULE), ("pass_b_rule", PASS_B_RULE, PASS_B_RULE),
       ("pass_b_rule", PASS_B_AS_RULE, PASS_B_AS_RULE), ("pass_b_rule", PASS_B_FALLBACK_RULE, PASS_B_FALLBACK_RULE),
       ("pass_b_total_requests", "not available", "not available"), ("pass_b_services_without_tags", "not run", "not run"),
       ("pass_b_unmapped_tech", "not run (all carried)", "not run (all carried)"),
       ("templates_sha256", "a" * 64, "a" * 64), ("signature_ports", "failed: AutoFragileError: x", "failed"),
       ("open", 6, 6), ("pass_b_timed_out", True, True), ("probed", None, None)] \
    + [("pass_a_rule", PASS_A_SPLIT_RULE, PASS_A_SPLIT_RULE), ("mode", "parallel", "parallel"),          # r7e MINOR-1
       ("httpx_give_ups", "not visible", "not visible"), ("hv_skipped", HV_OFF, HV_OFF),
       ("carried_from", "20261110_100000", "20261110_100000"), ("carried_from", "20261110_100000-2", "20261110_100000-2")] \
    + [("probe_only_failed", timeout_reason(PROBE_TIMEOUT), "timed out after 20 min")] \
    + [("parallel_source", w, w) for w in PARALLEL_SOURCES] \
    + [("hv_skipped", w, w) for w in HV_SKIPPED] \
    + [("carry_note", w, w) for w in CARRY_PLAIN] \
    + [("carry_note", w.format(run="20261117_153652"), w.format(run="20261117_153652")) for w in CARRY_RUN]


def test_the_writers_words_are_all_read():
    """The source reads above found the writers' words (an empty read would pin nothing)."""
    assert len(CARRY_PLAIN) == 4 and "no previous same-profile, same-range run" in CARRY_PLAIN
    assert set(CARRY_RUN) == set(report.CARRY_NOTE_RUN) and all("{run}" in w for w in CARRY_RUN)
    assert sorted(PARALLEL_SOURCES) == ["default", "engagement cap", "scale preset", "site"]
    assert sorted(HV_SKIPPED) == sorted(report.HV_SKIPPED_WORDS)


@pytest.mark.parametrize("key,value,shown", TODAY)
def test_every_word_a_stage_records_today_still_prints(key, value, shown):
    assert count_word(key, value) == shown


RAW = [("hv_error", f"OSError: [Errno 28] No space left on device: '/data/runs/lab/x/hypervisor/192.0.2.5.json' {SENT}"),
       ("signature_ports", f"AutoFragileError: '/data/sites/lab/rules.yml' {SENT}"),
       ("derive_failed", f"versions.json not written: PermissionError {SENT}"),
       ("cleanup_failed", f"the Stop's results could not be sorted: OSError {SENT}"),
       ("carry_note", f"/data/runs/lab/earlier/web.json unreadable {SENT}"),
       ("carry_note", f"run 20261110_100000 {SENT}"), ("carry_note", f"run {SENT} used another Pass A rule"),
       ("carry_note", "run 20261110_100000 used another Pass A rule " + SENT),
       ("carry_note", "run ２０２６１１１０_１０００００ used another Pass A rule"), ("carried_from", "1" * 8 + "_" + "1" * 6 + "-" + "9" * 200),
       ("carried_from", "２０２６１１１０_１０００００"),
       ("pass_b_fallback", f"tag map unreadable {SENT}"), ("parallel_fallback", f"pool died {SENT}"),
       ("arp_scan", f"used {SENT}"), ("scanner", f"nmap {SENT}"), ("templates_sha256", f"{SENT}"),
       ("pass_b_total_requests", f"not available {SENT}"), ("brand_new_key", f"{SENT}"),
       ("carried_from", f"20261110_100000 {SENT}"), ("carried_from", "20261110_100000\n"), ("mode", f"parallel {SENT}")]


@pytest.mark.parametrize("key,value", RAW)
def test_any_other_string_prints_one_fixed_word(key, value):
    assert count_word(key, value) == COUNT_RECORDED


def test_a_map_of_counts_prints_its_sum_and_any_other_collection_how_many():
    assert count_word("errors", {"ERR_FCREATE": 3, "mass-mode: timeout": 5}) == 8          # SHOULD-2: 8 errors, not 2
    # r7e (MINOR-2): a map of names to services, templates or devices prints how many names, not the sum of what they hold
    for key in ("pass_b_unmapped_tech", "pass_b_unmapped_templates", "pass_b_dropped_tags", "pass_b_as_fallback"):
        assert count_word(key, {"Acme CMS": 5, "Zope": 2, "odd": 3}) == 3, key
    assert count_word("failed", [{"ip": "192.0.2.5", "reason": SENT}]) == 1
    assert count_word("pass_b_dropped_tags", {"a": ["x"], "b": SENT}) == 2
    assert count_word("x", {}) == 0 and count_word("x", []) == 0
    assert count_word("x", {"a": True}) == 1                                                  # a bool is not a count


# ---- the whole page: a sentinel in every stage's string counts, the auto-fragile fallback, the pre-run check, the rules ---

def sentinel_run(tmp_path: Path, *, tools: dict | None = None):
    why = (f"classification failed: AutoFragileError: fragile signatures unreadable: site: rules.yml: unreadable: "
           f"PermissionError: [Errno 13] Permission denied: '{tmp_path}/lab/rules.yml' {SENT}-af")
    stages = {n: StageState(state="done", counts={"open": 1, "brand_new_key": f"{SENT}-{n}", "hv_error": f"{SENT}-hv-{n}",
                                                  "timed_out": ["192.0.2.4/www.example.com"],
                                                  "errors": {"ERR_FCREATE": 3, "mass-mode: timeout": 5}})
              for n in ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse")}
    stages["ports"] = StageState(state="partial", reason=f"{why}: 1 address(es) with an open port are treated as fragile",
                                 counts={"open": 6, "signature_ports": f"failed: {SENT}-sig '{tmp_path}/lab/rules.yml'"})
    t.make_site(tmp_path)
    art = dict(t.FULL)
    art["findings.json"] = {"findings": t.FINDINGS,
                            "rule_errors": [f"site: rules.yml: unreadable: PermissionError: '{tmp_path}/lab/rules.yml' {SENT}-rule"],
                            # R2 (review e173e520 NIT-1): refused likely-roles entries are a count on main too
                            "likely_role_errors": [f"likely-roles.yml entry 2: '{tmp_path}/x' {SENT}-likely"]}
    run = t.plant(tmp_path, stages=stages, artefacts=art, gaps=[f"no templates at {tmp_path}/templates: {SENT}-gap"],
                  tools=tools)
    st = RunState.load(run)
    st.auto_fragile = {"192.0.2.3": {"signature": "classification-failed", "why": why}}
    # NEXT 467 r1 (safety r0 MF-1): a refused name target's reason, and a name no engine wrote, are engine/run-file text too
    st.targets_refused = [{"name": "gone.example.com", "reason": f"OSError: '{tmp_path}/lab/x' {SENT}-refused"},
                          {"name": f"{SENT}-name '{tmp_path}/lab/y'", "reason": "no IPv4 A record"}]
    st.save(run)
    return run, build_context(run, load_site(t.SITE, root=tmp_path), t.NOW)


def test_no_engine_text_reaches_the_main_report(tmp_path):
    _, ctx = sentinel_run(tmp_path)
    page = render_main(ctx)
    assert SENT not in page and str(tmp_path) not in page
    for root in ("/root/", "/data/", "/home/"):
        assert root not in text(page), root


def test_the_main_report_still_says_each_fact_in_fixed_words(tmp_path):
    _, ctx = sentinel_run(tmp_path)
    page = text(render_main(ctx))
    # NEXT 581 (defect 6b, pen Q2): the scanner-judged table moved into the one "Left alone on
    # purpose" table, which is device-based; this fixture's fallback address is not an inventory
    # device, so its fact is the section-7 fixed-words cause line (MUST-2), not a table row.
    assert "1 address(es) were treated as fragile because the check that judges hosts could not run" in page              # MUST-2
    assert ("Before the run, the check of the scanning computer found 1 gap; Appendix J of the technical annex lists it, "
            "and scan doctor --site lab prints the fix for each.") in page                                      # SHOULD-1
    assert ("1 rule could not be read, so what it would have caught is unknown; Appendix J of the technical annex lists it."
            in page)
    assert f"hypervisor check problem: {COUNT_RECORDED}" in page and "signature port check: failed" in page   # MUST-1
    assert "8 encryption check errors" in page                                                                 # SHOULD-2


def test_the_annex_keeps_every_raw_line(tmp_path):
    _, ctx = sentinel_run(tmp_path)
    annex = text(render_annex(ctx))
    for tag in ("-af", "-sig", "-gap", "-rule", "-hv-discover", "-web", "-likely", "-refused", "-name"):
        assert f"{SENT}{tag}" in annex, tag
    assert "192.0.2.4/www.example.com" in annex
    # the auto-fragile row's own words, on their own line (not only inside the ports stage's reason, which also holds them)
    assert "Treated as fragile automatically, the check's own words: 192.0.2.3 (classification failed: AutoFragileError" in annex


def test_no_tool_path_on_the_main_report(tmp_path):
    """The pen (1 Dec): tonight's v1 report printed each binary's full path; v2 main prints the name and version only (M8)."""
    tools = {"nmap": {"path": "/root/.local/bin/nmap", "version": "7.95", "privileged": False},
             "naabu": {"path": "/home/scan/go/bin/naabu", "version": "2.3.0", "privileged": True}}
    _, ctx = sentinel_run(tmp_path, tools=tools)
    page = text(render_main(ctx))
    assert "7.95" in page and "2.3.0" in page
    assert "/root/" not in page and "/home/" not in page and ".local/bin" not in page


def test_appendix_j_cuts_a_long_list():
    from scanengine.report import ANNEX_COUNT_CAP, annex_count
    got = annex_count(list(range(ANNEX_COUNT_CAP + 5)))
    assert got.endswith("… and 5 more") and str(ANNEX_COUNT_CAP) not in got.split("]")[0].split(", ")[-1:]
    assert annex_count({str(i): i for i in range(ANNEX_COUNT_CAP + 1)}).endswith("… and 1 more")
    assert annex_count([1, 2]) == [1, 2]


# ---- the main template never reads Appendix J's raw fields (the pen: a later edit cannot pull them back) ------------------

def test_the_main_template_reads_no_raw_field():
    src = re.sub(r"\{#.*?#\}", "", TEMPLATE, flags=re.S)                        # comments may name them
    assert "raw_why" not in src and "why_not }}" not in src and "why_not|" not in src
    assert not re.search(r"\bst\.reason\b|\bh\.reason\b|\bg\.reason\b|vulns\.note\b|\.counts\.", src)
    # A lint for the common shapes only (r7f, review a38f1a11 NIT-1: Jinja has more ways back than a pattern can list). The real
    # guard is behavioural: r7c's test_no_stage_reason_reaches_the_main_report and test_no_engine_text_reaches_the_main_report.
    # pre_run_gaps and rule_errors: tested or counted, in the usual spellings
    for field in ("pre_run_gaps", "rule_errors", "likely_role_errors"):
        uses = re.findall(rf"\b{field}\b[^%}}]*(?:\}}\}}|%\}})?", src)
        assert uses, field
        for use in uses:
            assert re.fullmatch(rf"{field}( is none)?\s*%\}}|{field}\s*\|\s*length\b[^}}%]*(\}}\}}|%\}})|{field} or exception_problems\s*%\}}", use), use
        assert not re.search(rf"\bin\s+(method\.)?{field}\b|=\s*(method\.)?{field}\b|\b(method\.)?{field}\s*\[", src), field
    assert not re.search(r"\[\s*['\"](reason|note|raw_why|why_not|counts)['\"]\s*\]", src)        # item syntax
    assert "tojson" not in src and "pprint" not in src
    # counts reach the page only through count_word via NEXT 507's count_cell (client words, never the raw key)
    cell = re.search(r"\{% macro counts_cell\(counts(?:, stage=none)?\) -%\}(.*?)\{%- endmacro %\}", src, re.S).group(1)
    # NEXT 581 (defect 9): six short lines then a pointer; still only count_cell's words, never raws
    assert re.findall(r"\{\{.*?\}\}", cell) == ["{{ c }}", "{{ cells | length - 6 }}"]
    assert "(k, v, stage) | count_cell" in cell
    assert src.count("counts_cell(") == 2 and "counts_cell(st.counts, st.name)" in src   # its definition and its one use
    # NEXT 467 r1: the refused names reach main only as report._refused_targets_line's prepared sentence; the raw rows
    # (method.targets_refused) are Appendix J's
    assert re.findall(r"\btargets_refused\w*", src) == ["targets_refused_line", "targets_refused_line"]
    # the only `.reason` left is an exception's approver's own words (the site's accepted-risk line)
    assert re.findall(r"\w+\.reason\b", src) == ["accepted.reason"]


# ---- page 4 branches on page 2's bucket (NIT-1, NIT-2); a running analyst (NIT-3) ----------------------------------------

VROW = {"device": "192.0.2.10", "port": 22, "cve": "CVE-2024-6387", "cvss": 8.1, "severity": "high", "confidence": "distro",
        "product": "OpenSSH", "version": "8.9p1", "kev": False, "epss": 0.5}


def _p4(tmp_path, stages, vulns_json, state="done"):
    t.make_site(tmp_path)
    art = dict(t.FULL)
    art["vulns.json"] = vulns_json
    ctx = build_context(t.plant(tmp_path, stages=stages, artefacts=art, state=state), load_site(t.SITE, root=tmp_path), t.NOW)
    page = render_main(ctx)
    p4 = text(re.search(r'<section class="page" id="cves">(.*?)</section>', page, re.S).group(1))
    word = next(r["word"] for b in ("checked", "partly", "recorded", "not_checked") for r in ctx["areas"][b] if r["key"] == "vulns")
    return word, p4


def test_results_with_no_vulns_step_read_not_checked_on_both_pages(tmp_path):
    word, p4 = _p4(tmp_path, dict(t.STAGES), {"vulns": [VROW], "ruled_out": []})          # NIT-1: no vulns stage in run.json
    assert word == "not checked in this scan"
    assert "Not checked in this run." in p4 and "CVE-2024-6387" not in p4


def test_a_partial_step_whose_file_holds_no_results_reads_not_checked_on_both_pages(tmp_path):
    stages = {**t.STAGES, "vulns": StageState(state="partial", reason=f"{SENT}")}
    word, p4 = _p4(tmp_path, stages, {"something": "else"})                                 # NIT-2: parses, no rows list
    assert word == "not checked in this scan"
    assert "Not checked in this run." in p4 and "Partly checked" not in p4 and "No CVE in the knowledge base" not in p4


def test_an_analyst_still_running_is_not_called_stopped(tmp_path):
    stages = {**t.STAGES, "analyst": StageState(state="running")}
    t.make_site(tmp_path)
    page = text(render_main(build_context(t.plant(tmp_path, stages=stages, state="running"), load_site(t.SITE, root=tmp_path),
                                          t.NOW)))
    assert "No analyst notes in this report: the analyst had not finished when this report was made." in page


def test_appendix_j_prints_no_key_no_reader_prints(tmp_path):
    """r7e (safety delta b718a1f9 NIT-9): run.py's COUNTS_NOT_SHOWN (finished / not_finished address lists, estimate_basis, …) is
    printed by no reader, Appendix J included."""
    from scanengine.run import COUNTS_NOT_SHOWN
    t.make_site(tmp_path)
    stages = {**t.STAGES, "versions": StageState(state="stopped", counts={"probed": 2, "finished": ["192.0.2.30"],
                                                                         "not_finished": [{"ip": "192.0.2.31", "reason": "x"}],
                                                                         "estimate_basis": {"hosts": 2}})}
    annex = render_annex(build_context(t.plant(tmp_path, stages=stages), load_site(t.SITE, root=tmp_path), t.NOW))
    j = text(re.search(r'<section id="annex-j".*?</section>', annex, re.S).group(0))
    assert "probed=2" in j
    for key in COUNTS_NOT_SHOWN:
        assert f"{key}=" not in j, key
    assert "192.0.2.30" not in j and "192.0.2.31" not in j
