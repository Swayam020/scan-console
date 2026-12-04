"""NEXT 335 (1 Dec, laptop scan QA gap #6): 80 of 101 web results were http-missing-security-headers (info), one nuclei line
per missing header per URL. Every check's lines on one service fold into one entry, generic for any check (UNKNOWN-ENV-30N):
inventory's additive `web_services` ({check: [{ip, port, results}]}; `web` unchanged), Appendix C and the console host page say
where each check matched ("on port 443 (3 results)"), and the web stage gains a `checks` count (one per device, port and check)
that the client report's section 7 and the run page show in place of the raw `findings` lines; the annex method table keeps
both, `findings` labelled as result lines (pen rulings (a)-(c), 3 Dec). No matcher name, URL or extracted value is read or
kept (raw-data rule 361/388). RFC 5737 addresses only."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                                    # noqa: E402
from test_report_context import site                                               # noqa: E402,F401
from helpers import make_scope                                                      # noqa: E402
from test_web_runs import DONE_ID, SEVEN, SITE, build, plant_run                    # noqa: E402

import scanengine.run as runmod                                                     # noqa: E402
from scanengine import inventory, report, samehost                                  # noqa: E402
from scanengine.run import RunState, StageState                                     # noqa: E402

try:                                                                                # RED: one failure per test, not a collection error
    from scanengine import webgroup
except ImportError:
    webgroup = None
from scanengine.site import load_site                                               # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
HDR = "http-missing-security-headers"
A, B = "192.0.2.10", "192.0.2.11"


def line(template, ip, port, matcher="m", **extra):
    return json.dumps({"template-id": template, "info": {"severity": "info", "name": template},
                       "ip": ip, "port": str(port), "host": f"http://{ip}:{port}", "matcher-name": matcher,
                       "matched-at": f"http://{ip}:{port}/"} | extra) + "\n"


def nuclei(run_dir: Path) -> None:
    (run_dir / "nuclei.jsonl").write_text(
        line(HDR, A, 443, "x-frame-options") + line(HDR, A, 443, "content-security-policy")
        + line(HDR, A, 443, "strict-transport-security") + line(HDR, A, 80, "x-frame-options")
        + line(HDR, A, 80, "permissions-policy") + line("tech-detect", A, 443) + line(HDR, B, 8080))


def test_checks_counts_one_per_device_port_and_check(tmp_path):
    nuclei(tmp_path)
    from scanengine.parsers import nuclei_lines
    lines, _ = nuclei_lines(tmp_path / "nuclei.jsonl")
    assert len(lines) == 7 and webgroup.checks(lines) == 4
    assert webgroup.checks([]) == 0


def test_inventory_folds_each_checks_lines_per_service(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}, {"ip": B, "mac": ""}]))
    nuclei(tmp_path)
    devs = {d["id"]: d for d in inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))}
    assert devs[A]["web"] == [HDR, "tech-detect"]                                  # unchanged
    assert devs[A]["web_services"] == {HDR: [{"ip": A, "port": 80, "results": 2}, {"ip": A, "port": 443, "results": 3}],
                                       "tech-detect": [{"ip": A, "port": 443, "results": 1}]}
    assert devs[B]["web_services"] == {HDR: [{"ip": B, "port": 8080, "results": 1}]}
    assert "x-frame-options" not in json.dumps(devs)                               # no matcher name kept


def test_a_device_with_no_web_result_has_an_empty_map(tmp_path):
    (tmp_path / "hosts.json").write_text(json.dumps([{"ip": A, "mac": ""}]))
    dev, = inventory.build(tmp_path, {}, make_scope(["192.0.2.0/24"]))
    assert dev["web_services"] == {}


def test_same_host_merge_joins_both_addresses():
    assert "web_services" in samehost.MERGE_RULES
    got = samehost.MERGE_RULES["web_services"]([{HDR: [{"ip": B, "port": 443, "results": 2}]},
                                                {HDR: [{"ip": A, "port": 80, "results": 1}], "x": [{"ip": A, "port": 1, "results": 1}]}])
    assert got == {HDR: [{"ip": A, "port": 80, "results": 1}, {"ip": B, "port": 443, "results": 2}],
                   "x": [{"ip": A, "port": 1, "results": 1}]}


def test_where_words():
    entries = [{"ip": A, "port": 80, "results": 2}, {"ip": A, "port": 443, "results": 3}, {"ip": B, "port": 8080, "results": 1}]
    assert webgroup.where(entries, A) == f"port 80 (2 results), port 443 (3 results), {B} port 8080"
    assert webgroup.where([{"ip": A, "port": None, "results": 1}], A) == "no port recorded"
    # a hand-edited inventory: anything not of the shape is left out, never shown raw
    assert webgroup.where([{"ip": "<b>", "port": "x", "results": 1}, "junk", {"ip": A, "port": 22, "results": True}], A) == ""
    assert webgroup.where("junk", A) == "" and webgroup.where(None, A) == ""
    many = [{"ip": A, "port": p, "results": 1} for p in range(1, 10)]
    assert webgroup.where(many, A).endswith(", and 3 more")


# ---- the report: Appendix C, section 7 and the annex method table ----

def _run(tmp_path, counts=None, web_services=None):
    devices = [dict(d) for d in t.DEVICES]
    devices[0]["web"] = [HDR, "tech-detect"]
    if web_services is not None:
        devices[0]["web_services"] = web_services
    run_dir = t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices}))
    state = RunState.load(run_dir)
    state.stages["web"] = StageState(state="done", counts=counts or {"findings": 7, "checks": 4, "nuclei_lines_dropped": 0})
    state.save(run_dir)
    return run_dir, devices[0]["id"]


def _text(html):
    from html import unescape
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def test_appendix_c_says_where_each_check_matched(tmp_path, site):  # noqa: F811
    run_dir, dev = _run(tmp_path, web_services={HDR: [{"ip": t.DEVICES[0]["id"], "port": 80, "results": 2},
                                                      {"ip": t.DEVICES[0]["id"], "port": 443, "results": 3}]})
    annex = _text(report.render_annex(report.build_context(run_dir, site, t.NOW)))
    assert f"{HDR} on port 80 (2 results), port 443 (3 results)" in annex
    assert "tech-detect" in annex and "tech-detect on" not in annex                  # a check with no entry reads as before


def test_an_inventory_from_before_reads_as_before(tmp_path, site):  # noqa: F811
    run_dir, _ = _run(tmp_path)
    annex = _text(report.render_annex(report.build_context(run_dir, site, t.NOW)))
    assert f"{HDR}, tech-detect" in annex and " on port" not in annex


def test_section_7_shows_checks_not_raw_lines(tmp_path, site):  # noqa: F811
    run_dir, _ = _run(tmp_path)
    ctx = report.build_context(run_dir, site, t.NOW)
    main = report.render_main(ctx)
    row = re.search(r"<tr><td>web</td>(.*?)</tr>", main, re.S).group(1)
    assert "4 web checks" in row and "web check match" not in row
    annex = report.render_annex(ctx)
    arow = re.search(r"<tr><td>web</td>(.*?)</tr>", annex, re.S).group(1)
    assert "checks=4" in arow and "findings (result lines)=7" in arow


def test_a_run_from_before_checks_keeps_findings(tmp_path, site):  # noqa: F811
    run_dir, _ = _run(tmp_path, counts={"findings": 7})
    ctx = report.build_context(run_dir, site, t.NOW)
    row = re.search(r"<tr><td>web</td>(.*?)</tr>", report.render_main(ctx), re.S).group(1)
    assert "7 web check matches" in row
    arow = re.search(r"<tr><td>web</td>(.*?)</tr>", report.render_annex(ctx), re.S).group(1)
    assert "findings=7" in arow and "result lines" not in arow


def test_client_counts():
    assert runmod.GROUPED_COUNTS == {"findings": "checks"}
    assert runmod.client_counts({"findings": 7, "checks": 4, "x": 1}) == {"checks": 4, "x": 1}
    assert runmod.client_counts({"findings": 7}) == {"findings": 7}
    assert runmod.client_counts(None) == {} and runmod.client_counts("junk") == {}


# ---- the web stage records it ----

def test_the_web_stage_counts_checks(tmp_path):
    from scanengine.stages import web
    (tmp_path / "nuclei-pass-a.jsonl").write_text(line(HDR, A, 443, "a") + line(HDR, A, 443, "b") + line(HDR, A, 80, "a"))
    counts = {}
    web._publish_findings(counts, tmp_path)
    assert counts["findings"] == 3 and counts["checks"] == 2


# ---- the console: run page and host page ----

def test_the_run_page_counts_cell(tmp_path, monkeypatch):
    from app import views
    assert views.counts_text({"findings": 7, "checks": 4}) == "checks 4"
    assert views.counts_text({"findings": 7}) == "findings 7"
    _app, _launcher, client = build(tmp_path, monkeypatch)
    stages = {n: StageState(state="done") for n in SEVEN}
    stages["web"] = StageState(state="done", counts={"findings": 7, "checks": 4})
    plant_run(tmp_path / "runs", DONE_ID, stages=stages)
    body = client.get(f"/runs/{SITE}/{DONE_ID}").text
    row = re.search(r'<tr data-stage="web">(.*?)</tr>', body, re.S).group(1)
    assert "checks 4" in row and "findings 7" not in row


def test_app_js_twin_of_grouped_counts():
    js = (ROOT / "app/static/app.js").read_text()
    m = re.search(r"const GROUPED_COUNTS = \{([^}]*)\};", js)
    assert m and dict(re.findall(r'(\w+): "(\w+)"', m.group(1))) == runmod.GROUPED_COUNTS
    assert "!(key in GROUPED_COUNTS && GROUPED_COUNTS[key] in (counts || {}))" in js


def test_the_host_page_says_where(tmp_path):
    from app.web_hosts import _detail
    dev = dict(t.DEVICES[0], web=[HDR, "tech-detect"],
               web_services={HDR: [{"ip": t.DEVICES[0]["id"], "port": 443, "results": 3}]})
    got = _detail(dev)
    assert got["web_where"] == {HDR: "port 443 (3 results)"}
    assert _detail(dict(t.DEVICES[0]))["web_where"] == {}
    html = (ROOT / "app/templates/host.html").read_text()
    assert "{% if device.web_where[template] %} on {{ device.web_where[template] }}{% endif %}" in html


def test_the_role_pass_strips_it_until_web_is_done():
    """likely_roles.strip: every not-done stage's fields read empty (spec §1), so nuclei lines streaming in during the web
    stage never change the as-of device (the feed's memo stays a hit, test_next275 r3); a device without the key gets none."""
    from scanengine import likely_roles
    d = dict(t.DEVICES[0], web=[HDR], web_services={HDR: [{"ip": t.DEVICES[0]["id"], "port": 80, "results": 2}]})
    assert likely_roles.strip(d, {"discover", "ports"})["web_services"] == {}
    assert likely_roles.strip(d, {"discover", "ports", "web"})["web_services"] == d["web_services"]
    assert "web_services" not in likely_roles.strip(dict(t.DEVICES[0]), {"discover"})


# ---- r1 (pen 3 Dec, C6: what a client view may show) ----

PLANT = {"x-check": [{"ip": "192.0.2.99", "port": 4433, "results": 7}]}   # values no other fixture field holds


def test_r1_the_lan_view_never_carries_web_services(tmp_path):
    """The feed builds its device records from named fields (feedview: the web area sends `http` and `web`); lan_view copies
    only its allow-lists. A planted `web_services` on every device reaches neither the owner's feed nor the LAN view."""
    import ui_fixture
    from app.feedview import FileMemo, lan_view, snapshot
    from app.manager import ScanManager
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    inv = run_dir / "inventory.json"
    devices = json.loads(inv.read_text())
    for d in devices:
        d["web_services"] = PLANT
    inv.write_text(json.dumps(devices))
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    snap = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=runs_root.parent / "sites")
    for shape in (snap, lan_view(snap)):
        text = json.dumps(shape, default=str)
        assert "web_services" not in text and "x-check" not in text and "4433" not in text


def test_r1_where_range_checks_port_and_results():
    dev = "192.0.2.10"
    assert webgroup.where([{"ip": dev, "port": 0, "results": 1}, {"ip": dev, "port": 65536, "results": 1},
                           {"ip": dev, "port": -1, "results": 1}, {"ip": dev, "port": 22, "results": 0}], dev) == ""
    assert webgroup.where([{"ip": dev, "port": 1, "results": 1}, {"ip": dev, "port": 65535, "results": 2}], dev) \
        == "port 1, port 65535 (2 results)"


def test_r1_the_analyst_stage_facts_carry_checks_not_raw_lines(tmp_path, site):  # noqa: F811
    from scanengine import analyst
    run_dir, _ = _run(tmp_path)
    facts = {f["id"]: f["data"] for f in analyst.build_facts(run_dir, site, t.NOW)["facts"]}
    assert facts["S:web"]["counts"] == {"checks": 4, "nuclei_lines_dropped": 0}
    old, _ = _run(Path(str(tmp_path) + "-old"), counts={"findings": 7})
    facts = {f["id"]: f["data"] for f in analyst.build_facts(old, site, t.NOW)["facts"]}
    assert facts["S:web"]["counts"] == {"findings": 7}
