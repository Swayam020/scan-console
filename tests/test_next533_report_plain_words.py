"""NEXT 533 (4 Dec, from the NEXT 507 product review nits): the client report's fixed-word
values must not name the engine's own files, keys or modules, and must read as plain English.

The four the review named, all with the SAME facts:
  hv_skipped "read once already (run.json hypervisor)"
  carry_note "... (a template safety list is unreadable)"
  give-up version line "(the web check 3.12.0)"
  hv_estimate_s "1 estimated hypervisor check second"

Every writer of these fixed words is read from the engine source (as test_next168_r7d_counts
does), so a new internal word cannot reach the main report by being added to a writer alone.
Fixtures use RFC 5737 addresses only.
"""
import re
import sys
from html import unescape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                            # noqa: E402

from scanengine import report                                              # noqa: E402
from scanengine.pipeline import HV_OFF                                     # noqa: E402
from scanengine.report import build_context, count_cell, render_main       # noqa: E402
from scanengine.run import StageState                                      # noqa: E402
from scanengine.site import load_site                                      # noqa: E402


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def method(tmp_path, **stages) -> str:
    t.make_site(tmp_path)
    run = t.plant(tmp_path, stages={"discover": StageState("done"), **stages,
                                    "analyse": StageState("done")})
    page = render_main(build_context(run, load_site(t.SITE, root=tmp_path), t.NOW))
    return text(page.split('<section class="page" id="method">', 1)[1].split("</section>", 1)[0])


def _writer_words(path: str, pattern: str) -> list[str]:
    src = (Path(report.__file__).parent / path).read_text(encoding="utf-8")
    return re.findall(pattern, src)


# ---- the four the review named ---------------------------------------------------------------

def test_hv_skipped_reads_once_does_not_name_run_json():
    shown = count_cell("hv_skipped", "read once already (run.json hypervisor)", "ports")
    assert shown == "hypervisor check skipped: read once already (this run's hypervisor record)"
    assert "run.json" not in shown


def test_hv_skipped_off_does_not_name_the_site_file_or_key():
    shown = count_cell("hv_skipped", HV_OFF, "ports")
    assert shown == "hypervisor check skipped: the hypervisor check is off for this site"
    assert "site.yml" not in shown and "hypervisor_read" not in shown


def test_carry_note_does_not_name_the_template_safety_list():
    note = "nuclei template filter not recorded for this run (a template safety list is unreadable)"
    shown = count_cell("carry_note", note, "web")
    assert shown == ("earlier web results not reused: web check filter not recorded for this run "
                     "(the web check's exclusion list is unreadable)")
    assert "template" not in shown


def test_give_up_version_sentence_is_not_clumsy(tmp_path):
    body = method(tmp_path, web=StageState(
        "done", counts={"give_up_check": "not checked for this version (nuclei 3.12.0)"}))
    assert "whether it gave up on anything was not checked for version 3.12.0 of the web check" in body
    assert "(the web check 3.12.0)" not in body and "nuclei" not in body


def test_hv_estimate_seconds_read_as_a_time_not_a_count_of_seconds():
    assert count_cell("hv_estimate_s", 1, "ports") == "1 second estimated for the hypervisor check"
    assert count_cell("hv_estimate_s", 0, "ports") == "0 seconds estimated for the hypervisor check"
    assert count_cell("hv_estimate_s", 2, "ports") == "2 seconds estimated for the hypervisor check"
    assert count_cell("hv_estimate_s", 1.5, "ports") == "1.5 seconds estimated for the hypervisor check"


# ---- every fixed-word value, read from its writer ----------------------------------------------

def test_every_hv_skipped_writer_word_is_plain_client_words():
    words = _writer_words("pipeline.py", r'hv\["hv_skipped"\] = "([^"]+)"') + [HV_OFF]
    assert len(words) == 4
    for word in words:
        shown = count_cell("hv_skipped", word, "ports")
        assert shown.startswith("hypervisor check skipped: "), word
        for internal in ("run.json", "site.yml", "hypervisor_read"):
            assert internal not in shown, (word, shown)


def test_every_carry_note_writer_word_is_plain_client_words():
    load = (Path(report.__file__).parent / "webcarry.py").read_text(encoding="utf-8")
    body = re.search(r"^def load_baseline\(.*?(?=^\S)", load, re.S | re.M).group(0)
    plain = re.findall(r'return None, "([^"]+)"', body) + _writer_words(
        "stages/web.py", r'baseline, why = None, "([^"]+)"')
    runs = [w.replace("{prev.name}", "{run}").replace("{SERVICES_JSON}", "web-services.json")
            for w in re.findall(r'return None, f"([^"]+)"', body)]
    assert len(plain) == 4 and runs
    for word in plain + [w.format(run="20261117_153652") for w in runs] + list(report.CARRY_NOTE_RUN_BEFORE):
        shown = count_cell("carry_note", word, "web")
        assert shown.startswith("earlier web results not reused: "), word
        for internal in ("run.json", ".yml", "nuclei", "Pass A", "Pass B"):
            assert internal not in shown, (word, shown)


def test_give_up_unknown_version_reads_as_unrecorded():
    from scanengine.report import client_give_up_words
    assert client_give_up_words("not checked for this version (nuclei unknown)") == \
        "not checked for an unrecorded version of the web check"


def test_changes_gap_reads_the_same_client_words_as_the_stage_value(tmp_path):
    from scanengine.report import _changes_gap
    why = "previous run not comparable: its run.json is unreadable"
    assert _changes_gap({"previous_why": why}) == \
        "previous run not comparable: its run record is unreadable"
    assert _changes_gap({"previous_why": "previous run not comparable: 192.0.2.5 secret"}) is None


def test_carry_note_previous_run_gap_does_not_name_run_json():
    shown = count_cell("carry_note", "previous run not comparable: its run.json is unreadable", "web")
    assert shown == ("earlier web results not reused: previous run not comparable: "
                     "its run record is unreadable")
    assert "run.json" not in shown


def test_unknown_fixed_words_still_fail_closed_to_appendix_j():
    assert count_cell("hv_skipped", "a future internal sentence", "ports") == \
        "hypervisor check skipped: recorded (Appendix J)"
    assert count_cell("carry_note", "a future internal sentence", "web") == \
        "earlier web results not reused: recorded (Appendix J)"


def test_other_client_fixed_words_name_no_file_key_or_module():
    """The brief's extra sweep: every fixed-word value the main report renders. Only the
    deliberate technical lists (tools table, file names in Appendix J/annex) keep such names."""
    for key, value, stage in [
        ("hv_skipped", "the deep stages were already blocked", "ports"),
        ("hv_skipped", "no versions stage in this run to back a clear up", "ports"),
        ("carry_note", "run 20261117_153652: unreadable run.json", "web"),
        ("carry_note", "run 20261117_153652 has unreadable nuclei lines", "web"),
        ("carry_note", "run 20261117_153652 has no nuclei.jsonl", "web"),
        ("carry_note", "run 20261117_153652: unreadable web-services.json", "web"),
        ("carry_note", "run 20261117_153652 has no httpx.json", "web"),
        ("carry_note", "nuclei version not recorded for run 20261117_153652 or this run", "web"),
        ("carry_note", "nuclei template set not recorded for run 20261117_153652 or this run", "web"),
        ("carry_note", "nuclei template filter not recorded for run 20261117_153652 or this run", "web"),
        ("carry_note", "run 20261117_153652 used another Pass A rule", "web"),
        ("carry_note", "run 20261117_153652 used another Pass B tag map", "web"),
        ("carry_note", "no profile name for this run", "web"),
        ("carry_note", "no previous same-profile, same-range run", "web"),
        ("carry_note", "run start time unreadable", "web"),
        ("carry_note", "approved scope not recorded for run 20261117_153652 or this run", "web"),
        ("scanner", "naabu+nmap", "ports"),
        ("naabu_mode", "syn", "ports"),
        ("capped", "full range needs naabu; nmap scanned the top 1000", "ports"),
    ]:
        shown = count_cell(key, value, stage)
        for internal in ("run.json", ".yml", "_s ", "nuclei", "Pass A", "Pass B", "nmap", "naabu"):
            assert internal not in shown, (key, value, shown)


def test_no_internal_names_in_the_rendered_method_section(tmp_path):
    web = StageState("done", counts={
        "carry_note": "nuclei template filter not recorded for this run (a template safety list is unreadable)",
        "give_up_check": "not checked for this version (nuclei 3.12.0)"})
    ports = StageState("partial", counts={
        "hv_skipped": "read once already (run.json hypervisor)", "hv_estimate_s": 1})
    body = method(tmp_path, web=web, ports=ports)
    # only the stage rows: the tool table's deliberate "taken from run.json" line is not a fixed-word value
    rows = body.split("What it recorded", 1)[1].split("What each step recorded", 1)[0]
    assert "run.json" not in rows and "template safety" not in rows
    assert "estimated hypervisor check seconds" not in rows
    assert "1 second estimated for the hypervisor check" in rows
    assert "version 3.12.0 of the web check" in body
    assert "this run's hypervisor record" in rows
    assert "the web check's exclusion list is unreadable" in rows


def test_other_client_fixed_words_do_not_name_the_site_config_key():
    """The brief's extra sweep found two more client-visible fixed words naming a config key:
    the fragile reason (report + console host page) and the hypervisor limits line."""
    from scanengine import hvwords
    from scanengine.scope import Net
    nets = (Net("192.0.2.50/32"),)
    assert report.fragile_reason({}, nets, ["192.0.2.50"]) == "listed fragile by this site"
    assert "scope.fragile" not in hvwords.MISSED_TAIL
    assert "fragile list" in hvwords.MISSED_TAIL


def test_writer_source_is_the_report_tree():
    """The writer reads above must come from this checkout, not an installed copy."""
    assert Path(report.__file__).resolve().is_relative_to(Path(__file__).resolve().parents[1])
