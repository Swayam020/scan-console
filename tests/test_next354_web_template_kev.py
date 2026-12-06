"""NEXT 354: a confirmed web-check hit for a CVE the knowledge base lists as known-exploited becomes a finding that counts
in the per-device known-exploited figure and in Fix first. The KB is the authority, never the template's own tag; no KEV list in the
run's KB means no finding and a visible "not done" line. Synthetic only: RFC 5737 addresses, made-up CVE ids."""
import json
import shutil
import sys
from pathlib import Path

import pytest
from helpers import make_scope
from vuln_fixture import build_store, plant_run, vport

from scanengine import inventory, parsers, report_main, report_plan, vulns, webkev
from scanengine.analyse import analyse
from scanengine.vulnkb.store import CveRecord, KevRecord, VulnStore

REPO = Path(__file__).resolve().parents[1]
KEV_CVE, PLAIN_CVE, KEV_CVE2 = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"
NOT_DONE = ("Known-exploited check of the web checks' CVE matches: not done, no CISA known-exploited list in this scan's "
            "vulnerability data.")
HOSTS = {"192.0.2.10": [vport(80, "http", "", "", [])], "192.0.2.21": [vport(80, "http", "", "", [])],
         "192.0.2.40": [vport(9100, "jetdirect", "", "", [])]}


def hit(ip, cve, severity="high", tags=("cve", "kev"), **extra):
    return json.dumps({"template-id": f"t-{cve.lower()}", "ip": ip, "port": "80", "matched-at": f"http://{ip}/",
                       "info": {"name": "A check", "severity": severity, "tags": list(tags),
                                "classification": {"cve-id": [cve]}}, **extra})


def carried(ip, cve, **kw):
    return hit(ip, cve, carried_from="20261101_010000", checked_in="20261101_010000", **kw)


def kb_with(path, *, kev=(KEV_CVE, KEV_CVE2), cvss=9.8, drop_kev_feed=False):
    build_store(path)
    s = VulnStore(path)
    s.initialize()
    for cve in (KEV_CVE, PLAIN_CVE, KEV_CVE2):
        s.upsert_cve(CveRecord(cve, None, None, "synthetic", cvss, "3.1", None))
    for cve in kev:
        s.upsert_kev(KevRecord(cve, None, None, None, None))
    if drop_kev_feed:
        s.delete_meta("kev")
    s.close()
    return path


def run_all(tmp_path, lines, *, kb=True, **kbkw):
    run = plant_run(tmp_path / "run", HOSTS)
    (run / "nuclei.jsonl").write_text("\n".join(lines) + "\n")
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40"])
    if kb:
        res = vulns.run_vulns(run, inventory.build(run, {}, scope), kb_with(tmp_path / "kb.sqlite", **kbkw))
        assert res.state == "done", res
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse(run, cfg, scope, {}, "192.0.2.0/24", "standard")
    return run, json.loads((run / "findings.json").read_text())


def mine(data):
    return [f for f in data["findings"] if f["rule"] == webkev.RULE]


def plan_of(run, data):
    return report_plan.build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], [])


def test_a_kev_template_hit_is_a_kev_plan_item_counted_in_fix_first(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE)])
    [f] = mine(data)
    assert f["severity"] == "critical" and [d["id"] for d in f["devices"]] == ["192.0.2.10"] and KEV_CVE in f["title"]
    plan = plan_of(run, data)
    item = next(i for i in plan.items if i.key == f"f:{webkev.RULE}:{KEV_CVE}")
    assert item.kev is True and item.sure is True
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 1     # report_main's "already used" count


def test_a_template_tagged_kev_whose_cve_the_kb_does_not_list_adds_nothing(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", PLAIN_CVE, tags=("cve", "kev"))])
    assert mine(data) == [] and NOT_DONE not in data["warnings"]


def test_a_kb_with_no_kev_list_gives_no_finding_and_says_so(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE)], drop_kev_feed=True)
    assert mine(data) == [] and NOT_DONE in data["warnings"]


def test_no_kb_at_all_gives_no_finding_and_says_so(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE)], kb=False)
    assert mine(data) == [] and NOT_DONE in data["warnings"]


def test_no_cve_hits_no_line(tmp_path):
    line = json.dumps({"template-id": "tech-detect", "ip": "192.0.2.10", "port": "80", "info": {"severity": "info"}})
    run, data = run_all(tmp_path, [line], kb=False)
    assert mine(data) == [] and NOT_DONE not in data["warnings"]


def test_two_devices_one_cve_is_one_finding_with_both(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE), hit("192.0.2.21", KEV_CVE)])
    [f] = mine(data)
    assert sorted(d["id"] for d in f["devices"]) == ["192.0.2.10", "192.0.2.21"]
    assert "each device named here" in f["action"]       # NEXT 379: the plan may list fewer (S1)


def test_a_hit_off_inventory_is_dropped_and_a_hit_on_a_fragile_address_is_the_inventorys_call(tmp_path):
    """Fragile hosts get no web probe, so no hit names one; a stray line for a fragile address is listed like any inventory
    device (this step adds no fragile logic and no probe); an address no device owns is dropped."""
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE), hit("192.0.2.77", KEV_CVE)])
    [f] = mine(data)
    assert [d["id"] for d in f["devices"]] == ["192.0.2.10"]
    run, data = run_all(tmp_path / "f", [hit("192.0.2.40", KEV_CVE)])
    assert [d["id"] for d in mine(data)[0]["devices"]] == ["192.0.2.40"]


def test_a_carried_hit_counts_and_says_it_was_carried_forward(tmp_path):
    run, data = run_all(tmp_path, [carried("192.0.2.21", KEV_CVE), hit("192.0.2.10", KEV_CVE)])
    [f] = mine(data)
    assert sorted(d["id"] for d in f["devices"]) == ["192.0.2.10", "192.0.2.21"]
    assert "found in an earlier scan, carried forward" in f["action"] and "192.0.2.21" in f["action"].split("carried forward")[0]
    run2, data2 = run_all(tmp_path / "b", [hit("192.0.2.10", KEV_CVE)])
    assert "carried forward" not in mine(data2)[0]["action"]


def test_the_words_never_overclaim_and_name_the_nvd_rating(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE)])
    [f] = mine(data)
    text = f["title"] + " " + f["action"]
    assert "exploitable" not in text.lower() and "exploited" not in text.lower()
    assert "NVD rating 9.8" in text and "attackers already use" in text and "answered the way an affected device does" in text


def test_severity_falls_back_to_the_template_and_says_which(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE, severity="medium")], cvss=None)
    [f] = mine(data)
    assert f["severity"] == "medium" and "NVD" in f["action"] and "No NVD rating" in f["action"]
    run, data = run_all(tmp_path / "c", [hit("192.0.2.10", KEV_CVE, severity="info")], cvss=None)
    assert mine(data)[0]["severity"] == "medium"          # on the list: never hidden among the info items


def test_nuclei_lines_keeps_tags_and_cve_ids_bounded(tmp_path):
    path = tmp_path / "n.jsonl"
    path.write_text(hit("192.0.2.10", "cve-2099-0001", tags=("a" * 500, "ok", "bad tag\n") + tuple(f"t{i}" for i in range(99)))
                    + "\n" + hit("192.0.2.10", "not-a-cve") + "\n")
    got, _ = parsers.nuclei_lines(path)
    assert got[0]["cve_ids"] == ["CVE-2099-0001"] and got[1]["cve_ids"] == []
    assert "ok" in got[0]["tags"] and len(got[0]["tags"]) <= webkev.TAG_MAX and all(len(t) <= 40 for t in got[0]["tags"])
    assert {"template", "severity", "name", "ip", "port", "matched", "extracted"} <= set(got[0])


def test_kb_part_marks_a_kev_cve_only_when_the_kev_list_is_loaded(tmp_path):
    class Store:
        def is_kev(self, c):
            return c == KEV_CVE

        def get_cve(self, c):
            return CveRecord(c, None, None, None, 7.5, "3.1", None)
    run = tmp_path / "r"
    run.mkdir()
    (run / "nuclei.jsonl").write_text(hit("192.0.2.10", KEV_CVE) + "\n")
    assert webkev.kb_part(Store(), {"kev": None}, run) == {}
    assert webkev.kb_part(Store(), {"kev": "2026-11-10"}, run) == {"web_kev": {KEV_CVE: {"kev": True, "cvss": 7.5}}}


def test_a_cve_missing_from_the_web_kev_record_is_not_done(tmp_path):
    run = tmp_path / "r"
    run.mkdir()
    (run / "nuclei.jsonl").write_text(hit("192.0.2.10", KEV_CVE) + "\n")
    devs = [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}}]
    got, notes = webkev.apply([], devs, run, {"kev": "2026-11-10", "web_kev": {PLAIN_CVE: {"kev": True, "cvss": 5.0}}})
    assert got == [] and notes == [webkev.NOT_DONE_SOME] and "no CISA" not in webkev.NOT_DONE_SOME


def test_a_device_with_a_fresh_and_a_carried_hit_is_not_called_carried(tmp_path):
    run, data = run_all(tmp_path, [carried("192.0.2.10", KEV_CVE), hit("192.0.2.10", KEV_CVE), carried("192.0.2.21", KEV_CVE)])
    [f] = mine(data)
    assert "192.0.2.21" in f["action"].split("carried forward")[0] and "192.0.2.10" not in f["action"].split("carried forward")[0].split("On ")[-1]


def test_two_kev_cves_on_two_devices_are_two_plan_items_each_with_its_own_device(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE), hit("192.0.2.21", KEV_CVE2)])
    assert sorted(f["cve"] for f in mine(data)) == [KEV_CVE, KEV_CVE2]
    plan = plan_of(run, data)
    items = [i for i in plan.items if i.key.startswith(f"f:{webkev.RULE}")]
    assert sorted(i.key for i in items) == [f"f:{webkev.RULE}:{KEV_CVE}", f"f:{webkev.RULE}:{KEV_CVE2}"]
    assert sorted(list(i.devs) for i in items) == [["192.0.2.10"], ["192.0.2.21"]]
    assert all(KEV_CVE in i.title if "0001" in i.key else KEV_CVE2 in i.title for i in items)
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 2
    assert plan.kev_pairs == 2                                        # NEXT 366: two CVEs on two devices


def test_the_template_severity_is_read_lower_case(tmp_path):
    run, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE, severity="HIGH")], cvss=None)
    assert mine(data)[0]["severity"] == "high"


@pytest.mark.parametrize("kb, missing", [(None, False), ("junk", False), ({}, True), ({"kev": None}, True), ({"kev": ""}, True),
                                        ({"kev": "2026-11-10"}, False)])
def test_kev_list_missing_is_a_loaded_kb_without_a_kev_date(kb, missing):
    assert report_plan.kev_list_missing(kb) is missing


def test_the_glance_figure_reads_not_checked_never_zero_when_the_kev_list_is_missing():
    plan = {"ran": True, "kev": 0, "kev_unlisted": True, "count": 3, "unchecked_why": None}
    g = next(x for x in report_main.glance_of({"devices": 1, "unknown_role": 0}, plan, {"fragile": []}) if x["key"] == "kev")
    assert g["value"] is None and g["word"] == "Not checked" and "no CISA known-exploited list loaded" in g["means"]
    plan["kev_unlisted"] = False
    g = next(x for x in report_main.glance_of({"devices": 1, "unknown_role": 0}, plan, {"fragile": []}) if x["key"] == "kev")
    assert g["value"] == 0


def _kev_item(dev_ids, cve="CVE-2099-0001"):
    return {"rule": webkev.RULE, "cve": cve, "severity": "high", "title": cve, "action": "x",
            "devices": [{"id": i, "name": i} for i in dev_ids]}


def _row(dev, cve, kev=True):
    return {"device": dev, "port": 80, "cve": cve, "cvss": 9.8, "kev": kev, "confidence": "distro", "status": "vulnerable",
            "source": "oval"}


def _plan(findings, rows, devs=("192.0.2.10", "192.0.2.21")):
    view = [{"id": d, "ips": [d], "names": {}, "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": ""}]}
            for d in devs]
    return report_plan.build_plan(view, findings, rows)


def test_a_device_whose_kev_row_lists_the_same_cve_is_not_counted_twice():
    plan = _plan([_kev_item(["192.0.2.10", "192.0.2.21"])], [_row("192.0.2.10", "CVE-2099-0001")])
    item = next(i for i in plan.items if i.key.startswith("f:web-template-kev"))
    assert list(item.devs) == ["192.0.2.21"]                       # the row's device is already in the vuln item


def test_when_every_device_is_covered_the_web_item_disappears():
    plan = _plan([_kev_item(["192.0.2.10"])], [_row("192.0.2.10", "CVE-2099-0001")])
    assert not [i for i in plan.items if i.key.startswith("f:web-template-kev")]


def test_a_non_kev_row_or_another_cve_does_not_skip_the_device():
    for rows in ([_row("192.0.2.10", "CVE-2099-0001", kev=False)], [_row("192.0.2.10", "CVE-2099-0009")]):
        plan = _plan([_kev_item(["192.0.2.10"])], rows)
        assert [list(i.devs) for i in plan.items if i.key.startswith("f:web-template-kev")] == [["192.0.2.10"]]


def test_the_console_pages_carry_the_same_not_checked_words_as_the_report():
    ui = REPO / "app" / "static" / "ui"
    words = report_main.KEV_MISSING_WORDS
    assert f"KEV_MISSING_WORDS = '{words}'" in (ui / "model.js").read_text()
    for page in ("fix.js", "home.js"):
        src = (ui / "pages" / page).read_text()      # NEXT 379: the lower-case form is model.js KEV_MISSING_LOWER, built from the words
        assert "KEV_MISSING_WORDS" in src or "KEV_MISSING_LOWER" in src


def test_the_report_note_uses_the_one_words_constant(tmp_path):
    src = (REPO / "scanengine" / "templates" / "report-main.html").read_text()
    assert "Not checked: no CISA known-exploited list loaded" not in src and "plan.kev_words" in src
    assert report_main.plan_of.__defaults__ is not None            # kb is a keyword the report passes


def test_a_banner_only_kev_row_and_a_web_hit_on_the_same_cve_count_once(tmp_path):
    """Safety final MF2 (probe P6): vuln_fixture's KB lists CVE-0000-0101 as KEV and matches it by banner only on 192.0.2.10; the
    nuclei hit for the same CVE on that device must not make a second kev plan item (figure 1, not 2)."""
    from vuln_fixture import HOSTS as VHOSTS
    run = plant_run(tmp_path / "run", VHOSTS)
    (run / "nuclei.jsonl").write_text(hit("192.0.2.10", "CVE-0000-0101", severity="critical") + "\n")
    scope = make_scope(["192.0.2.0/24"])
    res = vulns.run_vulns(run, inventory.build(run, {}, scope), build_store(tmp_path / "kb.sqlite"))
    assert res.state == "done", res
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse(run, cfg, scope, {}, "192.0.2.0/24", "standard")
    data = json.loads((run / "findings.json").read_text())
    rows = json.loads((run / "vulns.json").read_text())["vulns"]
    assert any(r["cve"] == "CVE-0000-0101" and r["device"] == "192.0.2.10" and r["kev"] for r in rows)
    plan = report_plan.build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], rows)
    kev_items = [i.key for i in plan.items if i.kev and "192.0.2.10" in i.devs]
    assert len(kev_items) == 1, kev_items
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 1
    assert plan.kev_pairs == 1                                        # NEXT 366: one KEV CVE on one device


class _Counting(dict):
    n = 0

    def get(self, *a):
        _Counting.n += 1
        return super().get(*a)


def test_the_carried_check_is_one_pass_over_the_hits():
    """Safety final minor 5: 500 devices x one CVE was rows x devices lookups; now the lookups follow the rows (work, not time)."""
    n = 500
    devices = _Counting({f"10.0.{i // 250}.{i % 250}": {f"d{i}"} for i in range(n)})
    rows = [{"ip": ip, "severity": "high", "carried_from": "x" if i % 2 else None} for i, ip in enumerate(devices)]
    _Counting.n = 0
    f = webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, rows, devices, {})
    assert len(f["devices"]) == n
    assert _Counting.n <= 2 * n, _Counting.n


def test_the_carried_sentence_is_bounded_and_counts_the_rest():
    ips = {f"192.0.2.{i}": {f"192.0.2.{i}"} for i in range(1, 22)}
    rows = [{"ip": ip, "severity": "high", "carried_from": "x"} for ip in list(ips)[:20]]
    fresh = [{"ip": "192.0.2.21", "severity": "high"}]          # NEXT 379: all carried reads "every device named here"
    a = webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, rows + fresh, ips, {})["action"]
    assert "On 20 of the devices this check matched on (" in a and ", and 14 more) this was found in an earlier scan" in a
    assert a.count("192.0.2.") == 6, a
    few = webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, rows[:2] + fresh, ips, {})["action"]
    assert "On 2 of the devices this check matched on (192.0.2.1, 192.0.2.2) this was" in few and "more" not in few


def test_a_hit_on_an_address_no_device_owns_alone_gives_no_finding_and_no_notes(tmp_path):
    """Safety final minor 7 (mutant W3): the by_ip filter. With only an off-inventory hit and no KEV list there is nothing to
    say (not NOT_DONE), and with a KEV list there is no finding."""
    (tmp_path / "nuclei.jsonl").write_text(hit("198.51.100.9", KEV_CVE) + "\n")
    devices = [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}}]
    assert webkev.apply([], devices, tmp_path, {"kev": None}) == ([], [])
    assert webkev.apply([], devices, tmp_path, {"kev": "2026-11-10", "web_kev": {KEV_CVE: {"kev": True, "cvss": 9.8}}}) == ([], [])


def test_the_cve_list_is_capped_and_only_ascii_digits_pass(tmp_path):
    """Minor 7 (mutants P1, P2): CVES_MAX keeps 10 of 15 valid ids; an Arabic-Indic digit id is no CVE id."""
    path = tmp_path / "n.jsonl"
    ids = [f"CVE-2099-{i:04d}" for i in range(1, 16)]
    line = json.loads(hit("192.0.2.10", ids[0]))
    line["info"]["classification"]["cve-id"] = ids + ["CVE-2099-١٢٣٤"]
    path.write_text(json.dumps(line) + "\n")
    got, _ = parsers.nuclei_lines(path)
    assert got[0]["cve_ids"] == ids[:10] and parsers.CVES_MAX == 10
    line["info"]["classification"]["cve-id"] = ["CVE-2099-١٢٣٤"]
    path.write_text(json.dumps(line) + "\n")
    assert parsers.nuclei_lines(path)[0][0]["cve_ids"] == []


def test_an_nvd_score_of_zero_is_worded_as_no_score_not_as_missing():
    """Safety final nit 8."""
    sev, why = webkev._rating(0.0, ["high"])
    assert sev == "high" and "NVD gives it no severity score (0.0)" in why and "No NVD rating is held" not in why
    assert "No NVD rating is held for it" in webkev._rating(None, ["high"])[1]


def test_the_fix_first_headline_drops_its_kev_clause_when_the_list_is_missing():
    """Nit 10: the h1 says a count of flaws attackers use only when the KEV list was there to check against."""
    src = (REPO / "scanengine" / "templates" / "report-main.html").read_text()
    assert "{% if plan.kev_fixes and not plan.kev_unlisted %}" in src


def test_the_carried_sentence_for_one_device_says_this_device():
    """Critical r2 nit 5."""
    one = {"192.0.2.1": {"192.0.2.1"}}
    row = [{"ip": "192.0.2.1", "severity": "high", "carried_from": "x"}]
    a = webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, row, one, {})["action"]
    assert " On this device this was found in an earlier scan" in a and "1 of the devices" not in a
    two = {**one, "192.0.2.2": {"192.0.2.2"}}
    b = webkev._finding("CVE-2099-0001", {"kev": True, "cvss": 9.8}, row + [{"ip": "192.0.2.2", "severity": "high"}], two, {})["action"]
    assert " On 192.0.2.1 this was found in an earlier scan" in b
