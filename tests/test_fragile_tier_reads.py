"""NEXT 343 T10 (FRAGILE-TIERS-1N, spec v6 section 6 and T10): the `fragile` stage's time estimate, the finding rules over the
tier reads (management interface reachable, outdated embedded server, certificate expired or ending within 30 days, key under
2048 bits), and the report's words for tier reads, including a run that has no tier data (every run before the stage is switched
on). The run.json shape read here is `fragile.devices[]` (spec 5.3: tier, why, steps run, steps skipped with reason) plus
`reads[]`, the light-read facts the finding rules need. Fixtures: several makers, 192.0.2.x and example.com only."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                       # noqa: E402

from scanengine import estimate as est, tierfind, tierwords           # noqa: E402
from scanengine.intensity import SCALE, TODAY                          # noqa: E402
from scanengine.report import build_context, render_main               # noqa: E402

START = "2026-12-01T10:00:00+00:00"


# ---- estimate --------------------------------------------------------------------------------------------------------

def test_estimate_has_a_fragile_model_and_no_tier_device_costs_nothing():
    assert est.estimate("fragile", {"infrastructure": 0, "embedded": 0, "truly_fragile": 0}, SCALE) == 0


def test_estimate_is_none_when_a_tier_count_is_missing_or_not_a_count():
    assert est.estimate("fragile", {"infrastructure": 1, "embedded": 0}, SCALE) is None
    assert est.estimate("fragile", {"infrastructure": True, "embedded": 0, "truly_fragile": 0}, SCALE) is None
    assert est.estimate("fragile", {"infrastructure": -1, "embedded": 0, "truly_fragile": 0}, SCALE) is None


def test_estimate_grows_with_devices_and_stays_under_the_phase_bound():
    c = lambda n: {"infrastructure": n, "embedded": n, "truly_fragile": n, "probed_ports": 3 * n}
    small, mid = est.estimate("fragile", c(1), SCALE), est.estimate("fragile", c(8), SCALE)
    assert 0 < small < mid
    for n in (50, 5000):
        assert est.estimate("fragile", c(n), SCALE) <= est.fragile_bound_s() == 411


def test_estimate_a_few_infrastructure_devices_is_minutes_not_hours():
    got = est.estimate("fragile", {"infrastructure": 6, "embedded": 4, "truly_fragile": 3, "probed_ports": 30, "tls_ports": 8}, TODAY)
    assert 15 <= got <= est.fragile_bound_s()


def test_estimate_one_device_is_its_own_reads_batch_and_sweep_in_turn():
    got = est.estimate("fragile", {"infrastructure": 1, "embedded": 0, "truly_fragile": 0, "probed_ports": 2, "tls_ports": 2,
                                   "batch_templates": 6}, SCALE)
    assert got == (6 + 2 * 2) / 2 + (3 + 6 / 2 + 2) + 2 * 2        # reads 5 s + batch 8 s + sweep 4 s


def test_estimate_workers_default_8_and_have_a_ceiling_of_16():
    c = {"infrastructure": 0, "embedded": 0, "truly_fragile": 64}
    assert est.estimate("fragile", {**c, "parallel": 16}, SCALE) < est.estimate("fragile", c, SCALE)
    assert est.estimate("fragile", {**c, "parallel": 999}, SCALE) == est.estimate("fragile", {**c, "parallel": 16}, SCALE)
    assert est.estimate("fragile", {**c, "parallel": 0}, SCALE) == est.estimate("fragile", c, SCALE)


def test_the_phase_bound_follows_the_site_budget_and_defaults_on_junk():
    assert est.fragile_bound_s(5) == 411 and est.fragile_bound_s(10) == 711
    assert est.fragile_bound_s("x") == est.fragile_bound_s(0) == est.fragile_bound_s(True) == est.fragile_bound_s(None) == 411
    assert est.estimate("fragile", {"infrastructure": 5000, "embedded": 0, "truly_fragile": 0, "budget_minutes": 10}, SCALE) == 711


def test_the_phase_bound_in_words_is_six_minutes_fifty_one():
    assert est.duration_text(est.fragile_bound_s()) == "7 min"          # rounded as the run page rounds
    assert tierwords.bound_words(5) == "6 min 51 s"


def test_the_phase_bound_rounds_up_because_it_is_a_stated_maximum():
    """A stated maximum must never understate the worst case: ceil(m*60 + overhead)."""
    from scanengine import guard
    overhead = guard.TIER_PHASE_OVERHEAD_S
    for m in range(1, 61):
        assert est.fragile_bound_s(m) >= m * 60 + overhead


# ---- finding rules ---------------------------------------------------------------------------------------------------

def cert(not_after="2030-01-01T00:00:00Z", key_type="rsa", key_bits=2048):
    return {"not_after": not_after, "key_type": key_type, "key_bits": key_bits}


def read(ip, port, kind, ok=True, **kw):
    return {"ip": ip, "port": port, "kind": kind, "ok": ok, **kw}


def dev(ip, tier, reads=(), **kw):
    return {"ips": [ip], "tier": tier, "why": "a signature matched", "steps_run": ["light reads"], "steps_skipped": [],
            "reads": list(reads), **kw}


def record(*devices, **kw):
    return {"fragile": {"devices": list(devices), **kw}}


INV = [{"id": "fw1", "ips": ["192.0.2.10"], "names": {}}, {"id": "cam1", "ips": ["192.0.2.20"], "names": {}},
       {"id": "sw1", "ips": ["192.0.2.30"], "names": {}}, {"id": "prn1", "ips": ["192.0.2.40"], "names": {}}]


def run(rec, inv=INV, notes=None):
    notes = notes if notes is not None else {"https": 0, "read": 0, "dates_unread": 0, "rows": [], "past_end": [],
                                             "past_end_total": 0, "tls": 0, "nocert": 0, "nokey": 0}
    return tierfind.apply([], inv, rec, notes, START)


def rules_of(findings):
    return sorted({f["rule"] for f in findings})


def test_management_interface_reachable_on_an_infrastructure_device():
    f, _ = run(record(dev("192.0.2.10", "infrastructure", [read("192.0.2.10", 443, "tls", cert=cert())])))
    got = [x for x in f if x["rule"] == tierfind.RULE_MGMT]
    assert len(got) == 1 and got[0]["severity"] == "low" and got[0]["devices"] == [{"id": "fw1", "name": "fw1"}]
    assert got[0]["where"] == "192.0.2.10:443"
    assert "scanner" in got[0]["title"] + got[0]["action"]


@pytest.mark.parametrize("kind,port", [("ssh", 22), ("http", 80)])
def test_management_interface_covers_ssh_and_web_reads(kind, port):
    f, _ = run(record(dev("192.0.2.30", "infrastructure", [read("192.0.2.30", port, kind, banner="SSH-2.0-OpenSSH_9.6")])))
    assert rules_of(f) == [tierfind.RULE_MGMT]


@pytest.mark.parametrize("tier", ["embedded", "truly_fragile", "leave_alone"])
def test_no_management_finding_off_the_infrastructure_tier(tier):
    f, _ = run(record(dev("192.0.2.20", tier, [read("192.0.2.20", 80, "http", status=200)])))
    assert tierfind.RULE_MGMT not in rules_of(f)


def test_no_management_finding_when_the_read_failed():
    f, _ = run(record(dev("192.0.2.10", "infrastructure", [read("192.0.2.10", 443, "tls", ok=False, error="timeout")])))
    assert f == []


@pytest.mark.parametrize("kind,field,text", [
    ("http", "server", "Boa/0.94.14rc21"), ("http", "server", "RomPager/4.07 UPnP/1.0"),
    ("ssh", "banner", "SSH-2.0-dropbear_2014.65")])
def test_old_embedded_server_from_server_header_or_ssh_banner(kind, field, text):
    f, _ = run(record(dev("192.0.2.20", "truly_fragile", [read("192.0.2.20", 80 if kind == "http" else 22, kind, **{field: text})])))
    got = [x for x in f if x["rule"] == tierfind.RULE_OLD_SERVER]
    assert len(got) == 1 and got[0]["severity"] == "medium" and got[0]["devices"][0]["id"] == "cam1"
    assert text.split("/")[0].split("_")[0].lower().replace("ssh-2.0-", "") in got[0]["where"].lower()


@pytest.mark.parametrize("kind,field,text", [
    ("http", "server", "lighttpd/1.4.45"), ("http", "server", "nginx/1.25.3"), ("http", "server", "RomPager/5.40"),
    ("ssh", "banner", "SSH-2.0-dropbear_2022.83"), ("ssh", "banner", "SSH-2.0-OpenSSH_9.6"), ("http", "server", "")])
def test_not_old_or_not_in_the_settled_table_is_no_finding(kind, field, text):
    f, _ = run(record(dev("192.0.2.20", "truly_fragile", [read("192.0.2.20", 80, kind, **{field: text})])))
    assert tierfind.RULE_OLD_SERVER not in rules_of(f)


def test_old_server_age_is_read_against_the_run_start_not_the_wall_clock():
    rec = record(dev("192.0.2.20", "truly_fragile", [read("192.0.2.20", 22, "ssh", banner="SSH-2.0-dropbear_2016.74")]))
    old, _ = tierfind.apply([], INV, rec, None, "2026-12-01T10:00:00+00:00")
    new, _ = tierfind.apply([], INV, rec, None, "2020-12-01T10:00:00+00:00")
    assert tierfind.RULE_OLD_SERVER in rules_of(old) and tierfind.RULE_OLD_SERVER not in rules_of(new)
    none, _ = tierfind.apply([], INV, rec, None, None)
    assert tierfind.RULE_OLD_SERVER not in rules_of(none)


def test_expired_certificate_is_the_existing_low_expired_finding():
    f, n = run(record(dev("192.0.2.20", "embedded", [read("192.0.2.20", 443, "tls", cert=cert("2025-06-01T00:00:00Z"))])))
    got = [x for x in f if x["rule"] == "tls-cert-expired"]
    assert len(got) == 1 and got[0]["severity"] == "low" and got[0]["where"] == "192.0.2.20:443"
    assert n["past_end_total"] == 1 and n["past_end"] == [{"device": "cam1", "where": "192.0.2.20:443"}]


def test_certificate_ending_within_30_days_is_an_annex_note_never_a_finding():
    f, n = run(record(dev("192.0.2.30", "infrastructure", [read("192.0.2.30", 8443, "tls", cert=cert("2026-12-21T00:00:00Z"))])))
    assert "tls-cert-expired" not in rules_of(f)
    assert [r["kinds"] for r in n["rows"]] == [["expiring"]] and n["rows"][0]["where"] == "192.0.2.30:8443"
    assert n["rows"][0]["days"] == 20 and n["rows"][0]["device"] == "sw1"


def test_the_thirty_day_edge_and_a_healthy_certificate():
    soon, n1 = run(record(dev("192.0.2.30", "infrastructure", [read("192.0.2.30", 443, "tls", cert=cert("2026-12-31T10:00:00Z"))])))
    ok, n2 = run(record(dev("192.0.2.30", "infrastructure", [read("192.0.2.30", 443, "tls", cert=cert("2026-12-31T10:00:01Z"))])))
    assert n1["rows"] == [] or n1["rows"][0]["kinds"] == ["expiring"]
    assert n2["rows"] == [] and "tls-cert-expired" not in rules_of(ok)


@pytest.mark.parametrize("bad", [None, "", "not a date", 5, "2026-13-45T00:00:00Z"])
def test_an_unreadable_date_is_not_checked_never_expired_never_fine(bad):
    f, n = run(record(dev("192.0.2.20", "embedded", [read("192.0.2.20", 443, "tls", cert=cert(bad))])))
    assert "tls-cert-expired" not in rules_of(f) and n["dates_unread"] == 1 and n["rows"] == []


def test_no_run_start_means_no_date_verdict():
    f, n = tierfind.apply([], INV, record(dev("192.0.2.20", "embedded", [read("192.0.2.20", 443, "tls", cert=cert("2001-01-01T00:00:00Z"))])),
                          {"rows": [], "past_end": [], "past_end_total": 0, "dates_unread": 0}, None)
    assert f == [] and n["dates_unread"] == 1


@pytest.mark.parametrize("ktype,bits,weak", [("rsa", 1024, True), ("rsa", 2047, True), ("rsa", 2048, False), ("rsa", 4096, False),
                                             ("ec", 192, True), ("ec", 256, False), ("dsa", 2048, True), ("rsa", None, False),
                                             ("other", None, False)])
def test_key_under_2048_bits(ktype, bits, weak):
    f, _ = run(record(dev("192.0.2.40", "truly_fragile", [read("192.0.2.40", 443, "tls", cert=cert(key_type=ktype, key_bits=bits))])))
    got = [x for x in f if x["rule"] == "tls-cert-weak-key"]
    assert bool(got) is weak
    if got:
        assert got[0]["severity"] == "low" and got[0]["where"] == "192.0.2.40:443" and got[0]["key_note"]


def test_one_finding_per_rule_per_device_and_port_even_if_a_read_repeats():
    r = read("192.0.2.40", 443, "tls", cert=cert("2025-01-01T00:00:00Z", key_bits=1024))
    f, _ = run(record(dev("192.0.2.40", "truly_fragile", [r, dict(r)])))
    assert sorted(x["rule"] for x in f) == ["tls-cert-expired", "tls-cert-weak-key"]


def test_findings_are_added_after_the_ones_given_and_the_input_is_not_changed():
    given = [{"rule": "x", "severity": "high", "title": "t", "action": "a", "devices": []}]
    f, _ = tierfind.apply(given, INV, record(dev("192.0.2.10", "infrastructure", [read("192.0.2.10", 22, "ssh", banner="SSH-2.0-OpenSSH_9.6")])),
                          None, START)
    assert f[0] == given[0] and len(f) == 2 and len(given) == 1


@pytest.mark.parametrize("rec", [{}, {"fragile": None}, {"fragile": []}, {"fragile": {"error": "no tier plan"}},
                                 {"fragile": {"devices": "x"}}, {"fragile": {"devices": [None, 5, "x", {}]}}, None, "junk"])
def test_no_tier_data_changes_nothing_and_never_raises(rec):
    notes = {"rows": [], "past_end": [], "past_end_total": 0, "dates_unread": 0}
    f, n = tierfind.apply([{"rule": "x"}], INV, rec, notes, START)
    assert f == [{"rule": "x"}] and n == {"rows": [], "past_end": [], "past_end_total": 0, "dates_unread": 0}
    assert "tier_read" not in n


def test_hostile_reads_are_dropped_or_scrubbed_never_raised():
    bad = [read(None, 443, "tls"), read("192.0.2.10", "443", "tls"), read("192.0.2.10", 443, "tls", cert="x"),
           read("192.0.2.10", 443, "tls", cert=cert(key_bits="1024")), read("192.0.2.10", 80, "http", server=["Boa"]),
           read("192.0.2.10", 80, "http", server="Boa/0.94‮\x00evil"), read("192.0.2.99", 80, "http", server="Boa/0.94"),
           "junk", None, read("192.0.2.10", 99999, "http", server="Boa/0.94")]
    f, _ = run(record(dev("192.0.2.10", "truly_fragile", bad)))
    text = json.dumps(f, ensure_ascii=False)
    assert "‮" not in text and "\x00" not in text
    assert all(w["where"].startswith("192.0.2.10:") for w in f if "where" in w)


def test_a_read_for_an_address_the_device_does_not_hold_is_ignored():
    f, _ = run(record(dev("192.0.2.40", "infrastructure", [read("192.0.2.77", 22, "ssh", banner="SSH-2.0-OpenSSH_9.6")])))
    assert f == []


def test_a_device_not_in_the_inventory_is_named_by_its_address():
    f, _ = run(record(dev("192.0.2.50", "infrastructure", [read("192.0.2.50", 22, "ssh", banner="SSH-2.0-OpenSSH_9.6")])), inv=[])
    assert f[0]["devices"] == [{"id": "192.0.2.50", "name": "192.0.2.50"}]


def test_tier_read_data_marks_the_cert_notes_so_the_annex_line_stays_true():
    _, n = run(record(dev("192.0.2.10", "infrastructure", [read("192.0.2.10", 22, "ssh", banner="SSH-2.0-OpenSSH_9.6")])))
    assert n["tier_read"] is True


def test_every_finding_rule_cites_a_source_and_has_generic_words():
    assert set(tierfind.SOURCES) >= {tierfind.RULE_MGMT, tierfind.RULE_OLD_SERVER, "tls-cert-expired", "tls-cert-weak-key"}
    for rule, src in tierfind.SOURCES.items():
        assert isinstance(src, str) and len(src) > 20, rule
    text = Path(tierfind.__file__).read_text()
    for banned in ("10.", "172.16", "192.168"):
        assert f'"{banned}' not in text


# ---- report words ----------------------------------------------------------------------------------------------------

def test_words_no_tier_record_gives_no_block_even_with_devices_left_alone():
    """Pen ruling (fix 2): until T11 the words show only when a tier record exists; none for a run with fragile hosts and no record."""
    for rec in ({}, {"fragile": None}, {"fragile": {"error": "no tier plan: x"}}, {"fragile": {"devices": []}}):
        assert tierwords.block(rec) is None
    assert tierwords.block({}) is None


def test_words_with_tier_data_count_lightly_looked_at_devices_with_the_spec_sentence():
    d1 = dev("192.0.2.20", "truly_fragile")
    d2 = dev("192.0.2.30", "infrastructure", steps_run=["light reads", "templates"])
    d3 = dev("192.0.2.40", "leave_alone", steps_run=[], steps_skipped=[{"step": "light reads", "reason": "setting"}], why="ot")
    b = tierwords.block(record(d1, d2, d3, budget_minutes=5))
    assert b["state"] == "data" and len(b["rows"]) == 3
    assert b["sentence"] == ("1 device was only looked at lightly because it could be sensitive; switch on deeper checks if you "
                             "want them.")
    assert b["phase"] == "This phase is capped: it can add up to 6 min 51 s to a scan."
    r = {tuple(x["ips"]): x for x in b["rows"]}
    assert "light read only" in r[("192.0.2.20",)]["tier"] and "light reads, templates" in r[("192.0.2.30",)]["ran"]
    assert r[("192.0.2.40",)]["skipped"] == "light reads (setting)"


def test_words_plural_and_budget_follow_the_record():
    ds = [dev(f"192.0.2.{n}", "embedded") for n in (21, 22)]
    b = tierwords.block(record(*ds, budget_minutes=10))
    assert b["sentence"].startswith("2 devices were only looked at lightly") and "11 min 51 s" in b["phase"]
    assert "6 min 51 s" in tierwords.block(record(*ds, budget_minutes="x"))["phase"]


def test_words_every_device_deeper_checked_makes_no_lightly_sentence():
    b = tierwords.block(record(dev("192.0.2.30", "infrastructure", steps_run=["light reads", "templates"])))
    assert b["sentence"] is None and b["state"] == "data"


def test_words_scrub_engine_and_device_text():
    b = tierwords.block(record(dev("192.0.2.20", "embedded", why="a‮b\x00c", steps_run=["x‮"], steps_skipped=[{"step": "y", "reason": "z\x00"}])))
    assert "‮" not in json.dumps(b, ensure_ascii=False) and "\x00" not in json.dumps(b, ensure_ascii=False)


def test_words_hostile_record_never_raises():
    for rec in ({"fragile": {"devices": [None, "x", {"ips": "no", "tier": 5}, {"ips": ["192.0.2.1"], "tier": "weird"}]}},
                {"fragile": {"devices": [{"ips": ["192.0.2.1"], "tier": "embedded", "steps_run": "x", "steps_skipped": [None, 5]}]}}):
        tierwords.block(rec)


def plant_with(tmp_path, fragile):
    run_dir = t.plant(tmp_path)
    raw = json.loads((run_dir / "run.json").read_text())
    if fragile is not None:
        raw["fragile"] = fragile
    (run_dir / "run.json").write_text(json.dumps(raw))
    return run_dir


def test_report_of_a_run_with_fragile_hosts_and_no_tier_record_prints_none_of_the_tier_text(tmp_path):
    ctx = build_context(plant_with(tmp_path, None), None, t.NOW)
    assert ctx["kpis"]["fragile"]
    assert ctx["method"]["tier_reads"] is None
    html = render_main(ctx)
    for text in ("Sensitive devices: what was read", "light reads", "only looked at lightly", "made no light reads"):
        assert text not in html, text


def test_report_of_a_run_with_tier_data_prints_the_rows_and_the_phase_bound(tmp_path):
    fr = {"budget_minutes": 5, "devices": [dev("192.0.2.7", "truly_fragile")]}
    ctx = build_context(plant_with(tmp_path, fr), None, t.NOW)
    html = render_main(ctx)
    assert ctx["method"]["tier_reads"]["state"] == "data"
    assert "only looked at lightly" in html and "6 min 51 s" in html and "192.0.2.7" in html
    assert "Sensitive devices: what was read" in html and "This run made no light reads" not in html


def test_report_with_no_left_alone_device_and_no_tier_data_prints_no_tier_block(tmp_path):
    run_dir = t.plant(tmp_path, artefacts=t.run_files({"inventory.json": [t.WORKSTATION]}))
    ctx = build_context(run_dir, None, t.NOW)
    assert ctx["method"]["tier_reads"] is None
    assert "light reads of sensitive devices" not in render_main(ctx)


def test_the_certificate_annex_line_for_fragile_devices_stays_true_with_tier_reads():
    from scanengine import certs
    base = {"tls": 1, "nocert": 0, "nokey": 0, "dates_unread": 0, "rows": [], "past_end": [], "past_end_total": 0, "https": 0, "read": 0}
    plain = certs.annex_block(base)
    tiered = certs.annex_block({**base, "tier_read": True})
    assert certs.NOT_DONE_FRAGILE in plain["not_checked"] and certs.NOT_DONE_FRAGILE not in tiered["not_checked"]
    assert any("light read" in line for line in tiered["not_checked"])


# ---- fix round 1 -----------------------------------------------------------------------------------------------------

def test_a_tiered_device_with_no_step_run_is_not_called_lightly_looked_at():
    for d in (dev("192.0.2.20", "infrastructure", steps_run=[], steps_skipped=[{"step": "light reads", "reason": "run stopped"}]),
              dev("192.0.2.21", "embedded", steps_run=["templates"], steps_skipped=[{"step": "light reads", "reason": "time"}]),
              dev("192.0.2.22", "embedded", steps_run=None)):
        b = tierwords.block(record(d))
        assert b["state"] == "data" and b["sentence"] is None


def test_the_light_read_step_name_and_run_json_shape_are_pinned_for_t8():
    assert tierfind.LIGHT_READS_STEP == "light reads" and tierwords.LIGHT_STEPS == ("light reads",)
    for key in ("why", "steps_run", "steps_skipped", "budget_minutes", "light reads"):
        assert key in tierfind.FRAGILE_SHAPE
    d = dev("192.0.2.20", "embedded")
    assert d["steps_run"] == [tierfind.LIGHT_READS_STEP]


def test_a_raise_midway_leaves_the_callers_cert_notes_untouched(monkeypatch):
    notes = {"rows": [], "past_end": [], "past_end_total": 0, "dates_unread": 0}
    before = json.dumps(notes)
    monkeypatch.setattr(tierfind.certs, "_date_verdict", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    rec = record(dev("192.0.2.20", "embedded", [read("192.0.2.20", 443, "tls", cert=cert())]))
    with pytest.raises(RuntimeError):
        tierfind.apply([], INV, rec, notes, START)
    assert json.dumps(notes) == before and "tier_read" not in notes


def test_citations_are_exact_and_unverified_ones_say_so():
    s = tierfind.SOURCES
    assert "Mitigating the Risk from Internet-Exposed Management Interfaces" in s[tierfind.RULE_MGMT]
    assert "principle only" in s[tierfind.RULE_MGMT] and "pen to verify" in s[tierfind.RULE_MGMT]
    assert "disallowed for new use" in s[tierfind.certs.RULE_WEAK_KEY]


def test_tierwords_tier_names_match_the_tiers_module():
    """T10-PIN-4D option B: tierwords keeps the four tier names as plain text (it may not import tiers); they must stay
    equal to tiers.py's, and TIER_WORDS must word every tier exactly once, in tiers.TIERS order."""
    from scanengine import tiers, tierwords
    assert (tierwords.INFRASTRUCTURE, tierwords.EMBEDDED, tierwords.TRULY_FRAGILE, tierwords.LEAVE_ALONE) == (
        tiers.INFRASTRUCTURE, tiers.EMBEDDED, tiers.TRULY_FRAGILE, tiers.LEAVE_ALONE)
    assert tuple(tierwords.TIER_WORDS) == tiers.TIERS
