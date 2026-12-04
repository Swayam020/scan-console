"""NEXT 353 step 1: TLS certificate findings from data the scan already collects (httpx -tls-grab on https web services).
No probe, no argv change. Pen rulings (1 Dec): one finding per kind per (device + URL); `expired` = low, in the plan, never a
known-exploited item; `expiring in < 30 days`, `self-signed`, `name mismatch` = info, annex only (never a finding, never counted);
dates compared with the RUN START (run.json), never the wall clock; an unreadable date is "not checked", never fine, never
expired; hedged words; not-checked lines. Synthetic only: RFC 5737 addresses, example.com names."""
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
from helpers import make_scope
from vuln_fixture import plant_run, vport

from scanengine import certs, inventory, parsers, report_plan
from scanengine.analyse import analyse

REPO = Path(__file__).resolve().parents[1]
START = "2026-11-20T10:00:00+00:00"
HOSTS = {"192.0.2.10": [vport(443, "https", "", "", [])], "192.0.2.21": [vport(8443, "https", "", "", [])],
         "192.0.2.40": [vport(9100, "jetdirect", "", "", [])]}
NOT_KEY = "Certificate key size: not checked"
NOT_NONWEB = "Certificates on non-web TLS ports (e.g. RDP, mail, databases): not checked"


def tls(not_after="2025-01-01T00:00:00Z", **kw):
    return {"not_before": "2024-01-01T00:00:00Z", "not_after": not_after, "subject_cn": "a.example.com",
            "issuer_cn": "Test CA", "mismatched": False, "self_signed": False, **kw}


def row(ip, port=443, t=None, scheme="https", **extra):
    o = {"url": f"{scheme}://{ip}:{port}", "host": ip, "port": str(port), "scheme": scheme, "status_code": 200,
         "title": "t", "webserver": "w", "tech": []}
    if t is not None:
        o["tls"] = t
    return o | extra


def run_all(tmp_path, rows, *, started=START, hosts=HOSTS):
    run = plant_run(tmp_path / "run", hosts)
    (run / "httpx.json").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    if started is not None:
        (run / "run.json").write_text(json.dumps({"started": started}))
    scope = make_scope(["192.0.2.0/24"], fragile=["192.0.2.40"])
    cfg = tmp_path / "config"
    cfg.mkdir()
    shutil.copy(REPO / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns: []\n", encoding="utf-8")
    analyse(run, cfg, scope, {}, "192.0.2.0/24", "standard")
    return run, json.loads((run / "findings.json").read_text())


def lines(data):
    return certs.annex_block(data["cert_notes"])["not_checked"]


def mine(data):
    return [f for f in data["findings"] if f["rule"].startswith("tls-cert-")]


def kinds(data):
    return [k for r in data["cert_notes"]["rows"] for k in r["kinds"]]


# ---- the data is kept (it was dropped before) ----------------------------------------------------------------------------

def test_the_tls_object_is_kept_bounded_on_the_parsed_row_and_the_inventory(tmp_path):
    big = "x" * 5000
    t = tls(subject_cn=big, unrelated="secret", fingerprint_hash={"sha256": "ab"}, mismatched=True)
    p = tmp_path / "h.json"
    p.write_text(json.dumps(row("192.0.2.10", t=t)) + "\n")
    [r] = parsers.parse_httpx(p)
    assert set(r["tls"]) <= {"not_before", "not_after", "subject_dn", "subject_cn", "issuer_dn", "issuer_cn", "mismatched", "self_signed"}
    assert len(r["tls"]["subject_cn"]) <= parsers.SCANNED_TEXT_MAX and r["tls"]["mismatched"] is True and "unrelated" not in r["tls"]
    run, _ = run_all(tmp_path, [row("192.0.2.10", t=t)])
    inv = json.loads((run / "inventory.json").read_text())
    assert inv[0]["http"][0]["tls"]["not_after"] == "2025-01-01T00:00:00Z" and "unrelated" not in inv[0]["http"][0]["tls"]


def test_a_row_without_a_usable_tls_object_has_no_tls_key(tmp_path):
    p = tmp_path / "h.json"
    p.write_text("\n".join(json.dumps(row("192.0.2.10", t=t)) for t in ({}, "x", [1], {"junk": 1})) + "\n"
                 + json.dumps(row("192.0.2.21")) + "\n")
    assert all("tls" not in r for r in parsers.parse_httpx(p))


def test_non_bool_flags_and_non_string_dates_are_dropped(tmp_path):
    p = tmp_path / "h.json"
    p.write_text(json.dumps(row("192.0.2.10", t={"not_after": 5, "mismatched": "yes", "self_signed": 1, "subject_cn": "ok"})) + "\n")
    [r] = parsers.parse_httpx(p)
    assert r["tls"] == {"subject_cn": "ok"}


# ---- kinds ------------------------------------------------------------------------------------------------------------------

def test_expired_is_a_low_finding_per_device_and_url_and_never_known_exploited(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z")), row("192.0.2.10", 8443, t=tls("2025-02-01T00:00:00Z")),
                                   row("192.0.2.21", 8443, t=tls("2025-03-01T00:00:00Z"))])
    got = mine(data)
    assert len(got) == 3 and {f["rule"] for f in got} == {"tls-cert-expired"} and {f["severity"] for f in got} == {"low"}
    assert sorted((f["devices"][0]["id"], f["url"]) for f in got) == [
        ("192.0.2.10", "https://192.0.2.10:443"), ("192.0.2.10", "https://192.0.2.10:8443"), ("192.0.2.21", "https://192.0.2.21:8443")]
    plan = report_plan.build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], [])
    item = next(i for i in plan.items if i.key == "f:tls-cert-expired")
    assert item.kev is False and len(item.devs) == 2
    assert report_plan.kev_fixes(plan.items) + report_plan.kev_held(plan.items) == 0     # not in the "already used" count, not Fix first
    assert plan.kev_pairs == 0                                              # NEXT 366: not in the per-CVE figure either


def test_the_same_url_twice_is_one_finding(tmp_path):
    r = row("192.0.2.10", t=tls("2025-01-01T00:00:00Z"))
    run, data = run_all(tmp_path, [r, r | {"name": "a.example.com"}])
    assert len(mine(data)) == 1


def test_expiring_self_signed_and_mismatch_are_annex_notes_never_findings(tmp_path):
    run, data = run_all(tmp_path, [
        row("192.0.2.10", t=tls("2026-12-01T00:00:00Z")),                                   # 11 days after run start
        row("192.0.2.10", 8443, t=tls("2030-01-01T00:00:00Z", self_signed=True)),
        row("192.0.2.21", 8443, t=tls("2030-01-01T00:00:00Z", mismatched=True, subject_cn="other.example.com"))])
    assert mine(data) == [] and [f for f in data["findings"] if "cert" in f["rule"]] == []
    assert sorted(kinds(data)) == ["expiring", "name mismatch", "self-signed"]
    mm = next(r for r in data["cert_notes"]["rows"] if "name mismatch" in r["kinds"])
    assert "other.example.com" not in json.dumps(data["cert_notes"])        # m1: no certificate name reaches the notes
    assert certs.annex_block({"rows": [mm]})["rows"][0]["text"] == ["the certificate names a different host, not the address the scan used"]
    assert data["cert_notes"]["read"] == 3 and data["cert_notes"]["https"] == 3


def test_a_healthy_certificate_makes_no_note(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2030-01-01T00:00:00Z"))])
    assert mine(data) == [] and kinds(data) == [] and data["cert_notes"]["read"] == 1


def test_the_thirty_day_edge(tmp_path):
    ok = tls("2026-12-20T10:00:00Z")           # exactly 30 days after the run start: not "< 30"
    soon = tls("2026-12-20T09:59:59Z")
    run, data = run_all(tmp_path, [row("192.0.2.10", t=ok), row("192.0.2.21", 8443, t=soon)])
    assert kinds(data) == ["expiring"]


def test_dates_are_compared_with_the_run_start_not_the_wall_clock(tmp_path):
    """Valid at the run's start, but long gone by the real clock: not expired. Expired at the run start: expired."""
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2026-11-25T00:00:00Z"))], started="2026-11-20T10:00:00+00:00")
    assert mine(data) == [] and kinds(data) == ["expiring"]
    run2, data2 = run_all(tmp_path / "b", [row("192.0.2.10", t=tls("2026-11-25T00:00:00Z"))], started="2026-12-01T10:00:00+00:00")
    assert [f["rule"] for f in mine(data2)] == ["tls-cert-expired"]


@pytest.mark.parametrize("bad", ["", "not a date", "2026-13-45T00:00:00Z", 5, None, "0000-00-00"])
def test_an_unreadable_or_missing_date_is_not_checked_never_fine_never_expired(tmp_path, bad):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls(bad, self_signed=True))])
    assert mine(data) == [] and kinds(data) == ["self-signed"]
    assert data["cert_notes"]["dates_unread"] == 1
    assert any(w.startswith("Certificate dates on 1 TLS service") and "not checked" in w for w in lines(data))   # 353 step 2 words


def test_no_run_start_means_no_date_verdict(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2020-01-01T00:00:00Z"))], started=None)
    assert mine(data) == [] and data["cert_notes"]["dates_unread"] == 1
    run, data = run_all(tmp_path / "b", [row("192.0.2.10", t=tls("2020-01-01T00:00:00Z"))], started="garbage")
    assert mine(data) == []


def test_a_naive_date_is_read_as_utc(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00"))])
    assert [f["rule"] for f in mine(data)] == ["tls-cert-expired"]


def test_an_https_row_with_no_tls_data_is_said_not_a_clean_pass(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10"), row("192.0.2.21", 8443, t=tls("2030-01-01T00:00:00Z"))])
    assert data["cert_notes"]["read"] == 1 and data["cert_notes"]["https"] == 2
    assert any(w.startswith("Certificates on 1 TLS service") and "not checked" in w for w in lines(data))        # 353 step 2 words


def test_an_http_service_is_not_an_https_service_with_no_data(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", 80, scheme="http")])
    assert data["cert_notes"]["https"] == 0 and not any(w.startswith("Certificates on") and "web service" in w for w in lines(data))


def test_nothing_read_is_never_zero_expired(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10")])
    assert data["cert_notes"]["read"] == 0 and mine(data) == [] and any("not checked" in w for w in lines(data))


def test_the_always_on_not_checked_lines(tmp_path):
    """353 step 2: a new run counts what it could not read (httpx gives no key size: every https port is counted there) and
    always says fragile devices are not checked; the two step-1 constants stay for an older findings.json only."""
    for d in (run_all(tmp_path, [])[1], run_all(tmp_path / "b", [row("192.0.2.10", t=tls("2030-01-01T00:00:00Z"))])[1]):
        got = lines(d)
        assert certs.NOT_DONE_FRAGILE in got and NOT_KEY not in " ".join(got) and NOT_NONWEB not in " ".join(got)
        assert "Certificate key size on 2 TLS services: not checked, the scan returned no key size for them." in got
        assert not [w for w in d["warnings"] if "ertificate" in w]          # m3: never in findings.json warnings


def test_a_fragile_device_is_untouched_even_when_data_names_it(tmp_path):
    """Fragile hosts get no web or TLS probe, so no row exists; a stray row for one adds no finding, no note, no line."""
    run, data = run_all(tmp_path, [row("192.0.2.40", t=tls("2025-01-01T00:00:00Z", self_signed=True)), row("192.0.2.40", 8443)])
    assert mine(data) == [] and kinds(data) == [] and data["cert_notes"]["https"] == 0
    assert not any("web service" in w for w in lines(data))


def test_hostile_strings_stay_text_and_bounded(tmp_path):
    evil = "<script>alert(1)</script>" + "A" * 3000
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2030-01-01T00:00:00Z", mismatched=True, subject_cn=evil, issuer_cn=evil)),
                                   row("192.0.2.21", 8443, t=tls("2025-01-01T00:00:00Z", subject_cn=evil))])
    blob = json.dumps(data["findings"])
    assert "script" not in blob                                   # finding words carry no certificate string at all
    assert "script" not in json.dumps(data["cert_notes"]) and "script" not in json.dumps(data["warnings"])


def test_control_characters_are_stripped_from_names(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2030-01-01T00:00:00Z", mismatched=True, subject_cn="a\r\nb\x00c"))])
    assert "b\\u0000c" not in json.dumps(data["cert_notes"]) and "\\r" not in json.dumps(data["cert_notes"])


def test_words_hedge_and_never_claim_the_devices_real_state(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z"))])
    [f] = mine(data)
    text = f["title"] + " " + f["action"]
    assert "the scanner was shown" in text.lower() and "kev" not in f["rule"]
    assert not re.search(r"\b(is expired|has expired|insecure|compromised|vulnerable)\b", text.lower())


def test_pure_apply_matches_analyse(tmp_path):
    devs = [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}, "http": [{"url": "https://192.0.2.10", "tls": {"not_after": "2025-01-01T00:00:00Z"}}]}]
    f, notes = certs.apply([], devs, START)
    assert [x["rule"] for x in f] == ["tls-cert-expired"] and notes["https"] == 1
    assert certs.apply("junk", devs, START) == ("junk", None)        # a non-list findings value is left alone


# ---- the annex block (annex C) ----------------------------------------------------------------------------------------------

def test_annex_block_of_a_run_with_no_tls_data_has_the_not_checked_lines_and_no_rows():
    b = certs.annex_block({"https": 2, "read": 0, "dates_unread": 0, "rows": []})
    assert b["rows"] == [] and NOT_KEY in " ".join(b["not_checked"]) and NOT_NONWEB in " ".join(b["not_checked"])
    assert any(l.startswith("Certificates on 2 web services") for l in b["not_checked"])


def test_annex_block_of_an_older_run_has_the_standing_lines_only():
    b = certs.annex_block(None)
    assert b["rows"] == [] and b["not_checked"] == [certs.NOT_DONE_KEY, certs.NOT_DONE_NONWEB]
    assert certs.annex_block("junk")["rows"] == [] and certs.annex_block({"rows": "x"})["rows"] == []


def test_annex_block_rows_are_bounded_and_clean():
    rows = [{"device": f"192.0.2.{i % 250}", "name": "n" * 900, "url": "https://192.0.2.1", "kinds": ["self-signed", 5],
             "end": None, "days": None} for i in range(certs.NOTES_ROWS_MAX + 20)]
    b = certs.annex_block({"https": 1, "read": 1, "dates_unread": 0, "rows": rows + ["junk"]})
    assert len(b["rows"]) == certs.NOTES_ROWS_MAX and all("\x00" not in r["name"] for r in b["rows"])
    assert all(r["kinds"] == ["self-signed"] and len(r["name"]) <= certs.NAME_MAX for r in b["rows"])


def _annex(tmp_path, notes):
    from test_report_context import SITE, build_ctx, make_site
    from scanengine.report import render_annex
    from scanengine.site import load_site
    make_site(tmp_path)
    site = load_site(SITE, root=tmp_path)
    over = {"findings.json": {"findings": [], "rule_errors": [], **({"cert_notes": notes} if notes is not None else {})}}
    return render_annex(build_ctx(tmp_path, site, over=over))


def _c(page):
    i = page.index('id="annex-c"')
    return page[i:page.index('id="annex-d"')]


def test_annex_c_prints_notes_escaped_and_never_as_a_finding(tmp_path):
    evil = "<script>alert(1)</script>"
    notes = {"https": 1, "read": 1, "dates_unread": 0, "rows": [
        {"device": "192.0.2.10", "name": "", "url": "https://192.0.2.10", "kinds": ["name mismatch"],
         "end": None, "days": None}]}
    notes["rows"][0]["name"] = evil
    c = _c(_annex(tmp_path, notes))
    assert "<script>" not in c and "&lt;script&gt;" in c and "192.0.2.10" in c and "name mismatch" in c
    assert NOT_KEY in c and NOT_NONWEB in c


def test_annex_c_without_tls_data_prints_the_lines_and_no_certificate_table(tmp_path):
    c = _c(_annex(tmp_path, {"https": 1, "read": 0, "dates_unread": 0, "rows": []}))
    assert NOT_KEY in c and NOT_NONWEB in c and "Certificates on 1 web service: not checked" in c
    assert "cert-notes" not in c
    c2 = _c(_annex(tmp_path / "b", None))
    assert NOT_KEY in c2 and "cert-notes" not in c2


# ---- fix round 1 (product review of dae2e894) -------------------------------------------------------------------------------

HOSTILE = "ex\u202eample\u2066.com\u200b\ufeff\u0085x"
BAD = ("\u202e", "\u2066", "\u200b", "\ufeff", "\u0085")


def test_m1_invisible_and_direction_characters_never_reach_the_annex(tmp_path):
    """MUST-1: the 363 scrub (bidi override and isolate, zero-width, BOM, C1) is the one scrub for certificate text too."""
    row_ = {"device": "192.0.2.10", "name": HOSTILE, "url": "https://192.0.2." + HOSTILE, "kinds": [HOSTILE, "self-signed"], "end": None, "days": None}
    notes = {"https": 1, "read": 1, "dates_unread": 0, "rows": [row_]}
    assert not any(ch in json.dumps(certs.annex_block(notes), ensure_ascii=False) for ch in BAD)
    c = _c(_annex(tmp_path, notes))
    assert not any(ch in c for ch in BAD)
    t = parsers._tls_object({"subject_cn": HOSTILE, "issuer_cn": HOSTILE})
    assert not any(ch in json.dumps(t, ensure_ascii=False) for ch in BAD)
    assert not any(ch in certs._name(HOSTILE) for ch in BAD)


def test_m1_one_shared_scrub():
    from scanengine import report, textscrub
    assert report._CTRL is textscrub.CTRL and not hasattr(certs, "_CONTROL") and not hasattr(parsers, "_CONTROL")


def test_m2_expired_is_a_finding_only_never_a_notes_row(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z", self_signed=True)),
                                   row("192.0.2.21", 8443, t=tls("2025-01-01T00:00:00Z"))])
    assert [f["rule"] for f in mine(data)] == ["tls-cert-expired"] * 2
    assert kinds(data) == ["self-signed"]                              # the expired-only service has no row at all
    assert "expired" not in json.dumps(data["cert_notes"])


def test_m2_expired_findings_read_as_distinct_lines_and_the_plan_count_matches(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z")), row("192.0.2.10", 8443, t=tls("2025-01-01T00:00:00Z")),
                                   row("192.0.2.21", 8443, t=tls("2025-01-01T00:00:00Z"))])
    titles = [f["title"] for f in mine(data)]
    assert len(set(titles)) == 1 and not any(ch.isdigit() for ch in titles[0])                  # generic title, no address
    assert sorted(f["where"] for f in mine(data)) == ["192.0.2.10:443", "192.0.2.10:8443", "192.0.2.21:8443"]
    assert not any("192.0.2." in f["action"] for f in mine(data))
    plan = report_plan.build_plan(json.loads((run / "inventory.json").read_text()), data["findings"], [])
    item = next(i for i in plan.items if i.key == "f:tls-cert-expired")
    assert len(item.devs) == 2 and len(titles) == 3
    assert "192.0.2." not in item.title and "192.0.2." not in item.text   # one item for 2+ services: no single address
    from test_report_context import SITE, build_ctx, make_site
    from scanengine.site import load_site
    make_site(tmp_path / "s")
    ctx = build_ctx(tmp_path / "s", load_site(SITE, root=tmp_path / "s"), over={"findings.json": {"findings": data["findings"], "rule_errors": []}})
    from scanengine.report import render_main
    page = render_main(ctx)
    for w in ("192.0.2.10:443", "192.0.2.10:8443", "192.0.2.21:8443"):       # the findings page names each service
        assert w in page, w
    assert ctx["kpis"]["findings_by_severity"]["low"] == sum(1 for f in data["findings"] if f["severity"] == "low") == len([f for f in ctx["findings"] if f["severity"] == "low"])


def test_m4_the_run_start_day_is_said_in_words_never_zero_days():
    n = {"https": 1, "read": 1, "dates_unread": 0, "rows": [
        {"device": "192.0.2.10", "name": "", "url": "https://192.0.2.10", "kinds": ["expiring"], "end": 1795000000, "days": 0}]}
    t = certs.annex_block(n)["rows"][0]["text"][0]
    assert "within a day of the scan start" in t and "on the day of this run" not in t and "0 day" not in t


def test_m4_edge_end_equals_start_is_expiring_today_not_expired(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2026-11-20T10:00:00Z"))])
    assert mine(data) == [] and kinds(data) == ["expiring"] and data["cert_notes"]["rows"][0]["days"] == 0
    assert "0 day" not in certs.annex_block(data["cert_notes"])["rows"][0]["text"][0]


def test_m6_dates_print_in_the_sites_zone(tmp_path):
    notes = {"https": 1, "read": 1, "dates_unread": 0, "rows": [
        {"device": "192.0.2.10", "name": "", "url": "https://192.0.2.10", "kinds": ["expiring"], "end": 1795000000, "days": 5}]}
    c = _c(_annex(tmp_path, notes))
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo
    want = datetime.fromtimestamp(1795000000, timezone.utc).astimezone(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%d %H:%M") + " IST"
    assert f"ends on {want}, in 5 days" in c


def test_nit_heading_only_when_https_services_or_rows(tmp_path):
    c = _c(_annex(tmp_path, {"https": 0, "read": 0, "dates_unread": 0, "rows": []}))
    assert "was shown</h3>" not in c and NOT_KEY in c
    c = _c(_annex(tmp_path / "b", {"https": 1, "read": 0, "dates_unread": 0, "rows": []}))
    assert "Certificates the web check was shown" in c          # an older findings.json keeps its heading (353 r1 NIT)
    c = _c(_annex(tmp_path / "c", {"https": 0, "read": 0, "dates_unread": 0, "rows": [], "tls": 1, "nocert": 1, "nokey": 1}))
    assert "Certificates the scan was shown" in c                    # 353 step 2: a non-web TLS port alone shows the heading


def test_m5_a_row_shaped_like_httpx_tls_grab_output(tmp_path):
    """The key names httpx -tls-grab writes (synthetic values; not a recorded real sample)."""
    t = {"host": "192.0.2.10", "port": "443", "probe_status": True, "tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256",
         "not_before": "2025-01-01T00:00:00Z", "not_after": "2025-06-01T00:00:00Z", "subject_dn": "CN=a.example.com, O=Example",
         "subject_cn": "a.example.com", "subject_an": ["a.example.com"], "serial": "01", "issuer_dn": "CN=Test CA", "issuer_cn": "Test CA",
         "issuer_org": ["Example"], "fingerprint_hash": {"sha256": "ab"}, "self_signed": False, "mismatched": False, "expired": True}
    run, data = run_all(tmp_path, [row("192.0.2.10", t=t)])
    assert [f["rule"] for f in mine(data)] == ["tls-cert-expired"]


def test_where_is_host_and_port_only():
    devs = [{"id": "192.0.2.10", "ips": ["192.0.2.10"], "names": {}, "http": [
        {"url": "https://user:pw@192.0.2.10:8443/a/b?x=<script>", "tls": {"not_after": "2025-01-01T00:00:00Z"}}]}]
    [f] = certs.apply([], devs, START)[0]
    assert f["where"] == "192.0.2.10:8443" and "pw" not in json.dumps(f) and "script" not in f["where"]


def test_under_a_day_after_a_1530_start_reads_within_a_day_with_the_site_zone_time(tmp_path):
    """Run start 15:30 IST (10:00 UTC). Ends 10 h later = next calendar day 01:30 IST; and ends exactly at the start."""
    for end, stamp in (("2026-11-20T20:00:00Z", "2026-11-21 01:30 IST"), ("2026-11-20T10:00:00Z", "2026-11-20 15:30 IST")):
        run, data = run_all(tmp_path / end[:13], [row("192.0.2.10", t=tls(end))])
        c = _c(_annex(tmp_path / ("a" + end[:13]), data["cert_notes"]))
        assert f"expires within a day of the scan start ({stamp})" in c and "on the day of this run" not in c


def test_the_annex_lists_each_past_end_certificate_as_a_service_line(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z")), row("192.0.2.10", 8443, t=tls("2025-01-01T00:00:00Z"))])
    c = _c(_annex(tmp_path / "x", data["cert_notes"]))
    assert "192.0.2.10:443" in c and "192.0.2.10:8443" in c and "findings page" in c
