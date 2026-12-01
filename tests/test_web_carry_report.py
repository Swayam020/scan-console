"""Incremental web in the record: inventory marks carried templates, the report says how many
services were carried and marks each carried match, the analyst is told, the host page shows it,
and the diff ("changes since last run") never counts a carried finding. RFC 5737 addresses."""
import json

from scanengine import analyst, inventory, report
from scanengine.diff import diff
from scanengine.run import RunState, StageState
from test_report_context import DEVICES, NOW, build_ctx, plant, run_files, site  # noqa: F401

BASE = "20261112_100000"
TAG = {"carried_from": BASE, "checked_in": "20261111_100000"}


def line(template, ip, **extra):
    return json.dumps({"template-id": template, "info": {"severity": "info", "name": template},
                       "ip": ip, "port": "80", "host": f"http://{ip}:80",
                       "matched-at": f"http://{ip}:80/"} | extra) + "\n"


def test_inventory_marks_templates_whose_every_match_was_carried(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.2", "mac": ""},
                                                     {"ip": "192.0.2.3", "mac": ""}]))
    (tmp_path / "nuclei.jsonl").write_text(
        line("old", "192.0.2.2", **TAG) + line("both", "192.0.2.2", **TAG)
        + line("both", "192.0.2.2") + line("new", "192.0.2.3"))
    from helpers import make_scope
    devs = {d["id"]: d for d in inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))}
    assert devs["192.0.2.2"]["web"] == ["both", "old"]
    assert devs["192.0.2.2"]["web_carried"] == {"old": TAG}     # "both" was found afresh too
    assert devs["192.0.2.3"]["web_carried"] == {}


def test_diff_ignores_carried_templates():
    before = [dict(d, web_carried={}) for d in DEVICES]
    after = [dict(d, web_carried={"x": TAG}, web=["x"]) for d in DEVICES]
    assert diff(before, after) == diff(before, before)


def _carried_run(tmp_path, carried_from=BASE, split=None):
    devices = [dict(d) for d in DEVICES]
    devices[0]["web"] = ["apache-verify", "fresh-one"]
    devices[0]["web_carried"] = {"apache-verify": dict(TAG, carried_from=carried_from)}
    run_dir = plant(tmp_path, artefacts=run_files({"inventory.json": devices}))
    state = RunState.load(run_dir)
    state.stages["web"] = StageState(state="done", counts={
        "carried": 3, "scanned": 1, "carried_from": carried_from, "carried_findings": 5,
        "findings": 6} | (split or {}))
    state.save(run_dir)
    return run_dir


def test_report_line_and_marks(tmp_path, site):  # noqa: F811
    run_dir = _carried_run(tmp_path)
    ctx = report.build_context(run_dir, site, NOW)
    assert ctx["web_carry"] == {"carried": 3, "total": 4, "from": BASE, "findings": 5,
                                "web_findings": None, "other_findings": None}
    annex, main = report.render_annex(ctx), report.render_main(ctx)
    assert (f"3 of 4 web services unchanged since run {BASE}; their check results were reused, and a check is marked "
            "carried where only that run found it.") in annex                     # NEXT 336 r3: the main report's words
    assert f"apache-verify (carried from run {BASE}, last checked in run 20261111_100000)" in annex
    assert "fresh-one (carried" not in annex
    assert "nothing carried over from an" not in main and "One thing is" in main      # the method page says it too


def test_report_without_carry_has_no_line(tmp_path, site):  # noqa: F811
    ctx = build_ctx(tmp_path, site)
    main, annex = report.render_main(ctx), report.render_annex(ctx)
    assert "check results were reused" not in main + annex and "carried from run" not in main + annex
    assert "nothing carried over from an" in main


def test_report_escapes_a_hand_edited_tag(tmp_path, site):  # noqa: F811
    ctx = report.build_context(_carried_run(tmp_path, "<b>x</b>"), site, NOW)
    html = report.render_main(ctx) + report.render_annex(ctx)
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_analyst_gap_says_what_was_carried(tmp_path, site):  # noqa: F811
    facts = analyst.build_facts(_carried_run(tmp_path), site, NOW)["facts"]
    gaps = [f["data"] for f in facts if f["kind"] == "gap"]
    text = json.dumps(gaps)
    assert f"3 of 4 web services were unchanged since run {BASE}" in text
    assert "5 finding(s) were carried forward" in text


def test_host_page_detail_marks_carried(tmp_path):
    from app.web_hosts import _detail
    dev = dict(DEVICES[0], web=["apache-verify"], web_carried={"apache-verify": TAG,
                                                              "bad": "x", 5: TAG})
    assert _detail(dev)["web_carried"] == {"apache-verify": TAG}
    assert _detail(dict(DEVICES[0]))["web_carried"] == {}


def test_item8_analyst_gap_counts_web_and_non_web_carried_findings_apart(tmp_path, site):  # noqa: F811
    """A port-22 line carried by the Pass B host rule is not a 'web finding'."""
    run_dir = _carried_run(tmp_path, split={"carried_web_findings": 3, "carried_other_findings": 2})
    text = json.dumps([f["data"] for f in analyst.build_facts(run_dir, site, NOW)["facts"]
                       if f["kind"] == "gap"])
    assert "3 web finding(s)" in text and "5 web finding(s)" not in text
    assert "2 finding(s) on other ports of those hosts" in text
    ctx = report.build_context(run_dir, site, NOW)
    assert ctx["web_carry"]["web_findings"] == 3 and ctx["web_carry"]["other_findings"] == 2


def test_item8_an_older_run_without_the_split_never_says_web(tmp_path, site):  # noqa: F811
    text = json.dumps([f["data"] for f in analyst.build_facts(_carried_run(tmp_path), site, NOW)
                       ["facts"] if f["kind"] == "gap"])
    assert "5 finding(s) were carried forward" in text and "web finding(s)" not in text
