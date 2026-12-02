"""NEXT 402 (pen check of a 1 Dec office run): nuclei web-check matches of low, medium, high or critical severity
(prometheus-metrics medium, go-pprof-debug low) were only in Appendix C, never findings or Fix-first items. Spec line
(pen ruling 402-Q, 2 Dec): every non-info match becomes a finding at the check's own severity, one per check id, listing the
devices it matched on; info and unknown stay annex-only. The finding carries the check's id, name and severity, the device
and the port: never a matcher name, an extracted value, a matched URL, a request or a response (the raw-data rule, 361/388),
so none reaches findings.json (the console reads that file), the plan, the management points or the main report.
Addresses RFC 5737."""
import json

from test_next354_web_template_kev import KEV_CVE, PLAIN_CVE, carried, hit, plan_of, run_all

try:
    from scanengine import webfind
except ImportError:        # RED before the module exists: each test fails on its own
    webfind = None
from scanengine.report_plan import build_plan

PLANTED = "PLANTED-402-RAW-VALUE"
RAW = {"extracted-results": [PLANTED, f"password={PLANTED}"], "matcher-name": f"m-{PLANTED}",
       "curl-command": f"curl -H 'Cookie: s={PLANTED}' http://192.0.2.10/", "request": f"GET /{PLANTED}",
       "response": f"HTTP/1.1 200 OK\r\n\r\n{PLANTED}", "meta": {"k": PLANTED}}


def web(ip, template, severity, name="", port="9090", **extra):
    return json.dumps({"template-id": template, "ip": ip, "port": port, "host": f"http://{ip}:{port}",
                       "matched-at": f"http://{ip}:{port}/debug/{PLANTED}",
                       "info": {"name": name or f"{template} check", "severity": severity, "tags": ["exposure"]},
                       **extra})


def checks(data):
    return {f["rule"]: f for f in data["findings"] if f["rule"].startswith(webfind.RULE_PREFIX)}


def test_non_info_matches_become_findings_at_their_own_severity_info_and_unknown_do_not(tmp_path):
    _, data = run_all(tmp_path, [
        web("192.0.2.10", "prometheus-metrics", "medium", "Prometheus Metrics - Detect"),
        web("192.0.2.21", "prometheus-metrics", "medium", "Prometheus Metrics - Detect"),
        web("192.0.2.10", "go-pprof-debug", "low", "Go pprof Debug Page"),
        web("192.0.2.21", "exposed-admin", "high"), web("192.0.2.21", "bad-auth", "critical"),
        web("192.0.2.10", "nginx-eol", "info"), web("192.0.2.10", "odd-sev", "whatever"),
        web("192.0.2.10", "no-sev", "")], kb=False)
    got = checks(data)
    assert set(got) == {"web-check:prometheus-metrics", "web-check:go-pprof-debug", "web-check:exposed-admin",
                        "web-check:bad-auth"}
    prom = got["web-check:prometheus-metrics"]
    assert prom["severity"] == "medium" and prom["title"] == "Web check: Prometheus Metrics - Detect"
    assert [d["id"] for d in prom["devices"]] == ["192.0.2.10", "192.0.2.21"]
    assert "192.0.2.10:9090" in prom["action"] and "Appendix C" in prom["action"]
    assert got["web-check:go-pprof-debug"]["severity"] == "low"
    assert got["web-check:exposed-admin"]["severity"] == "high" and got["web-check:bad-auth"]["severity"] == "critical"


def test_each_check_is_its_own_fix_first_item(tmp_path):
    run, data = run_all(tmp_path, [web("192.0.2.10", "prometheus-metrics", "medium"),
                                   web("192.0.2.10", "go-pprof-debug", "low")], kb=False)
    items = {it.key: it for it in plan_of(run, data).items}
    assert {"f:web-check:prometheus-metrics", "f:web-check:go-pprof-debug"} <= set(items)
    assert items["f:web-check:prometheus-metrics"].level == "medium" and not items["f:web-check:go-pprof-debug"].kev


def test_no_raw_value_reaches_findings_the_plan_or_the_words(tmp_path):
    run, data = run_all(tmp_path, [web("192.0.2.10", "prometheus-metrics", "medium", **RAW),
                                   web("192.0.2.21", "go-pprof-debug", "high", **RAW)], kb=False)
    assert checks(data)
    assert PLANTED not in (run / "findings.json").read_text()          # the console's findings come from this file
    plan = plan_of(run, data)
    assert PLANTED not in json.dumps([vars(it) for it in plan.items], default=str)
    from scanengine.report import _summary_points
    kpis = {"findings_by_severity": {"medium": 1, "low": 0, "info": 0}, "agents": {"checked": False}, "devices": 2,
            "alerts_from_scan": None}
    assert PLANTED not in json.dumps(_summary_points(data["findings"], kpis, False))
    assert all(set(f) == {"rule", "severity", "title", "action", "devices"} for f in checks(data).values())


def test_a_check_already_reported_as_known_exploited_is_not_reported_twice(tmp_path):
    _, data = run_all(tmp_path, [hit("192.0.2.10", KEV_CVE), hit("192.0.2.21", PLAIN_CVE)])
    kev = [f for f in data["findings"] if f["rule"] == "web-template-kev"]
    assert [d["id"] for d in kev[0]["devices"]] == ["192.0.2.10"]
    got = checks(data)
    assert f"web-check:t-{KEV_CVE.lower()}" not in got                 # the KEV finding covers it
    assert [d["id"] for d in got[f"web-check:t-{PLAIN_CVE.lower()}"]["devices"]] == ["192.0.2.21"]


def test_a_hit_on_no_device_is_dropped_and_a_carried_hit_says_so(tmp_path):
    _, data = run_all(tmp_path, [web("192.0.2.99", "prometheus-metrics", "medium"),
                                 carried("192.0.2.21", PLAIN_CVE, severity="medium")], kb=False)
    got = checks(data)
    assert "web-check:prometheus-metrics" not in got
    assert "found in an earlier scan, carried forward" in got[f"web-check:t-{PLAIN_CVE.lower()}"]["action"]


def test_a_check_id_the_console_would_misread_gets_a_neutral_rule_id():
    """plan.js / report_plan mark an item known-exploited on /kev/ and possible on /banner/ in the rule id; services.js
    files /smb/ and /^tls-/ rules under those checks. A check id with such a word gets a neutral id; one that is not a
    plain id is skipped (it stays in Appendix C)."""
    for template in ("kevlar-panel", "apache-banner-leak", "smbghost-web", "x"):
        rule = webfind.rule_of(template)
        if template == "x":
            assert rule == "web-check:x"
            continue
        assert rule.startswith(webfind.RULE_PREFIX) and not any(w in rule.lower() for w in ("kev", "banner", "smb"))
    assert webfind.rule_of("../../etc") is None and webfind.rule_of("a b") is None and webfind.rule_of("") is None
    plan = build_plan([{"id": "192.0.2.10", "ports": []}],
                      [{"rule": webfind.rule_of("kevlar-panel"), "severity": "medium", "title": "Web check: K",
                        "action": "a", "devices": [{"id": "192.0.2.10", "name": ""}]}], [])
    assert not plan.items[0].kev and plan.items[0].sure


def test_the_title_and_ids_are_bounded_and_have_no_control_characters(tmp_path):
    _, data = run_all(tmp_path, [web("192.0.2.10", "long-name", "medium", "N‮ame\x1b[31m" + "x" * 500)], kb=False)
    f = checks(data)["web-check:long-name"]
    assert len(f["title"]) <= len("Web check: ") + webfind.NAME_MAX and "‮" not in f["title"] and "\x1b" not in f["title"]



def test_a_misread_word_in_any_case_gets_a_neutral_id_and_the_worst_severity_of_a_check_wins(tmp_path):
    """Product r0 nits: the misread words in any letter case; one check matched at two severities is one finding at the
    higher."""
    for template in ("KEVlar-panel", "Apache-BANNER", "SMBghost"):
        assert not any(w in webfind.rule_of(template).lower() for w in ("kev", "banner", "smb"))
    _, data = run_all(tmp_path, [web("192.0.2.10", "two-sev", "low"), web("192.0.2.21", "two-sev", "high")], kb=False)
    assert checks(data)["web-check:two-sev"]["severity"] == "high"
