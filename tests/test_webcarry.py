"""Incremental web (speed option A): fingerprints, the baseline, the carry plan. Synthetic run
folders with documentation addresses only; nothing runs a tool."""
import hashlib
import json
from datetime import datetime, timedelta

import pytest

from scanengine import outside_fetch, webcarry
from scanengine.nuclei_pass_b import PASS_B_AS_RULE, PASS_B_RULE
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.run import RunState, StageState

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")
NUCLEI = "3.11.1"
TPL_TEXT = "http/exposures/a.yaml:0123abcd\n"      # a release's templates-checksum.txt
TPL = {"pass_a_templates_selected": 0,
       "templates_sha256": hashlib.sha256(TPL_TEXT.encode()).hexdigest(),
       "template_filter": outside_fetch.filter_id()}        # NEXT 352: which exclusion list's filter the run used
SCOPE = "5" * 64                                      # the approved scope's sha256
MACS = {"192.0.2.2": "02:00:5e:00:00:02", "192.0.2.3": "02:00:5e:00:00:03"}


def hx(ip="192.0.2.2", port=80, scheme="http", **over):
    row = {"url": f"{scheme}://{ip}:{port}", "host": ip, "port": str(port), "scheme": scheme,
           "status_code": 200, "title": "Login", "webserver": "nginx", "tech": ["Nginx", "PHP"],
           "location": "", "content_length": 1200, "words": 80, "lines": 20,
           "hash": {"body_sha256": "a" * 64, "header_sha256": "b" * 64},
           "header": {"content_type": "text/html", "server": "nginx",
                      "date": "Fri, 13 Nov 2026 06:00:00 GMT"}}
    if scheme == "https":
        row["tls"] = {"fingerprint_hash": {"sha256": "c" * 64}}
    row.update(over)
    return row


def nl(template, ip="192.0.2.2", port=80, **extra):
    return {"template-id": template, "info": {"severity": "info", "name": template},
            "host": f"http://{ip}:{port}", "ip": ip, "port": str(port),
            "matched-at": f"http://{ip}:{port}/{template}"} | extra


def write_jsonl(path, objs):
    path.write_text("".join(json.dumps(o) + "\n" for o in objs))


def write_hosts(run_dir, macs):
    """hosts.json as the discover stage writes it: [{ip, mac, seen_by}]."""
    (run_dir / "hosts.json").write_text(json.dumps(
        [{"ip": ip, "mac": mac, "seen_by": "tcp+arp"} for ip, mac in macs.items()]))


def make_run(root, run_id, *, httpx=(), nuclei=(), profile="standard", rng="192.0.2.0/29",
             web_state="done", web_counts=None, nuclei_version=NUCLEI, ports=None,
             versions=None, services=None, started=None, state="done", macs=None,
             scope=SCOPE):
    d = root / run_id
    d.mkdir(parents=True)
    counts = {"findings": len(nuclei), "pass_a_rule": PASS_A_RULE,
              "pass_b_rule": PASS_B_AS_RULE} | TPL if web_counts is None \
        else web_counts
    RunState(id=run_id, range=rng, profile=profile,
             started=started or f"{run_id[:4]}-{run_id[4:6]}-{run_id[6:8]}T"
                                f"{run_id[9:11]}:{run_id[11:13]}:{run_id[13:15]}+05:30",
             scanner_ip="192.0.2.6", privileged=False,
             stages={"ports": StageState(state="done"),
                     "web": StageState(state=web_state, counts=counts)},
             state=state, scope_sha256=scope,
             tools={"nuclei": {"path": "/opt/nuclei", "version": nuclei_version,
                               "privileged": False}} if nuclei_version else {}).save(d)
    (d / "inventory.json").write_text("[]")
    write_hosts(d, MACS if macs is None else macs)
    write_jsonl(d / "httpx.json", httpx)
    write_jsonl(d / "nuclei.jsonl", nuclei)
    (d / "ports.json").write_text(json.dumps(ports if ports is not None
                                             else {"192.0.2.2": [{"port": 22}, {"port": 80}]}))
    if versions is not None:
        (d / "versions.json").write_text(json.dumps(versions))
    if services is not None:
        (d / webcarry.SERVICES_JSON).write_text(json.dumps(services))
    return d


def current(root, run_id="20261113_120000"):
    d = root / run_id
    d.mkdir(parents=True)
    return d


# --- fingerprint ------------------------------------------------------------------------------

def test_same_row_same_fingerprint_and_tech_order_does_not_matter():
    assert webcarry.fingerprint(hx()) == webcarry.fingerprint(hx(tech=["PHP", "Nginx"]))


@pytest.mark.parametrize("field,value", [
    ("status_code", 302), ("title", "Login v2"), ("webserver", "Apache"), ("tech", ["Nginx"]),
    ("location", "/login"), ("content_length", 1201), ("words", 81), ("lines", 21),
    ("hash", {"body_sha256": "d" * 64})])
def test_any_one_field_changing_changes_the_fingerprint(field, value):
    assert webcarry.fingerprint(hx()) != webcarry.fingerprint(hx(**{field: value}))


def test_same_length_body_change_is_caught_by_the_body_hash():
    """the reviewer 19:20: 1.2.3 -> 1.2.4 at the same length; the counts alone would miss it."""
    a = hx(hash={"body_sha256": "1" * 64, "header_sha256": "b" * 64})
    b = hx(hash={"body_sha256": "2" * 64, "header_sha256": "b" * 64})
    assert webcarry.fingerprint(a) != webcarry.fingerprint(b)


def test_tls_cert_and_tls_presence_change_the_fingerprint():
    base = hx(scheme="https", port=443)
    assert webcarry.fingerprint(base) != webcarry.fingerprint(
        hx(scheme="https", port=443, tls={"fingerprint_hash": {"sha256": "e" * 64}}))
    no_tls = dict(base)
    no_tls.pop("tls")
    assert webcarry.fingerprint(base) != webcarry.fingerprint(no_tls)


@pytest.mark.parametrize("hash_value", [None, {}, {"body_sha256": ""}, {"body_sha256": 5}, "x"])
def test_no_body_hash_means_no_fingerprint(hash_value):
    row = hx()
    if hash_value is None:
        row.pop("hash")
    else:
        row["hash"] = hash_value
    assert webcarry.fingerprint(row) is None


def test_current_fingerprints_keys_are_the_urls_parse_httpx_keeps(tmp_path):
    write_jsonl(tmp_path / "httpx.json", [hx(), hx(port=8080, failed=True), {"junk": 1}])
    fps = webcarry.current_fingerprints(tmp_path / "httpx.json")
    assert list(fps) == ["http://192.0.2.2:80"] and fps["http://192.0.2.2:80"]


# --- baseline ---------------------------------------------------------------------------------

def test_no_previous_run_is_no_baseline(tmp_path):
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and "no previous" in why


def test_baseline_from_httpx_json_when_it_predates_web_services(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert why is None and base.run_id == "20261113_100000"
    rec = base.services["http://192.0.2.2:80"]
    assert rec["checked_in"] == "20261113_100000"
    assert rec["checked_at"] == "2026-11-13T10:00:00+05:30"
    assert rec["fingerprint"] == webcarry.fingerprint(hx())
    assert [o["template-id"] for o in base.lines] == ["a"]


@pytest.mark.parametrize("kw,reason", [
    ({"profile": "quick"}, "previous run not comparable"),
    ({"rng": "192.0.2.8/29"}, "previous run not comparable"),
    ({"profile": "imported"}, "previous run not comparable"),
    ({"state": "stopped"}, "previous run not comparable"),
    ({"web_state": "failed"}, "previous run not comparable"),          # a failed stage is never a baseline
    ({"web_state": "skipped", "web_counts": {}}, "did not run nuclei"),
    ({"web_counts": {"urls": 1, "confirmed": 1}}, "did not run nuclei"),   # httpx only
    ({"web_counts": {"findings": 0, "pass_a_rule": "A-recommended/v0"}}, "Pass A rule"),
    ({"web_counts": {"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": "B-tech/v1",
                     "pass_b_map_sha256": "x"} | TPL}, "Pass B rule"),
    ({"web_counts": {"findings": 0, "pass_a_rule": PASS_A_RULE} | TPL}, "Pass B rule"),
    ({"nuclei_version": "3.12.0"}, "nuclei version"),
    ({"nuclei_version": None}, "nuclei version not recorded"),
])
def test_runs_that_are_never_a_baseline(tmp_path, kw, reason):
    make_run(tmp_path, "20261113_100000", httpx=[hx()], **kw)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and reason in why


def test_missing_or_corrupt_baseline_files_mean_full_scan(tmp_path):
    d = make_run(tmp_path, "20261113_100000", httpx=[hx()])
    (d / "nuclei.jsonl").unlink()
    cur = current(tmp_path)
    assert "no nuclei.jsonl" in webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)[1]
    write_jsonl(d / "nuclei.jsonl", [])
    (d / "httpx.json").unlink()
    assert "no httpx.json" in webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)[1]
    (d / webcarry.SERVICES_JSON).write_text("{torn")
    assert "unreadable" in webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)[1]


def test_no_profile_name_is_no_baseline(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()])
    assert webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", None, NUCLEI, TPL, scope_sha256=SCOPE)[0] is None


def _tech_run(tmp_path, rule, sha):
    make_run(tmp_path, "20261113_100000", httpx=[hx()],
             web_counts={"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": rule,
                         "pass_b_map_sha256": sha} | TPL)
    return current(tmp_path)


def test_another_pass_b_tag_map_is_no_baseline(tmp_path):
    cur = _tech_run(tmp_path, PASS_B_RULE, "old-map")
    base, why = webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE, pass_b_rule=PASS_B_RULE,
                                       pass_b_map_sha256="new-map")
    assert base is None and "another Pass B tag map" in why
    base, why = webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE, pass_b_rule=PASS_B_RULE,
                                       pass_b_map_sha256="old-map")
    assert base is not None


def test_a_v1_pass_b_baseline_is_no_baseline_for_a_v2_run(tmp_path):
    # PASSB-2: v2 also tries unmapped tech as tags, so a v1 selection never counts as covered
    cur = _tech_run(tmp_path, "B-tech/v1", "m")
    base, why = webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE, pass_b_rule=PASS_B_RULE,
                                       pass_b_map_sha256="m")
    assert base is None and "Pass B rule" in why


def test_a_v2_pass_b_baseline_is_no_baseline_for_a_v3_run(tmp_path):
    # PASSB-3: under v2 a device with a broad unrecognised tag got no Pass B at all, under v3 it runs
    # -as; carrying the v2 verdict would call that device covered
    assert PASS_B_RULE == "B-tech/v3"
    cur = _tech_run(tmp_path, "B-tech/v2", "m")
    base, why = webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE, pass_b_rule=PASS_B_RULE,
                                       pass_b_map_sha256="m")
    assert base is None and "Pass B rule" in why


def test_a_v3_baseline_with_an_as_device_is_a_baseline_for_a_v3_run(tmp_path):
    # same fingerprint (tech included), same templates, same map: the -as decision is the same
    make_run(tmp_path, "20261113_100000", httpx=[hx()],
             web_counts={"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_RULE,
                         "pass_b_map_sha256": "m", "pass_b_as_fallback": {"zebra": 1}} | TPL)
    base, _ = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                     scope_sha256=SCOPE, pass_b_rule=PASS_B_RULE,
                                     pass_b_map_sha256="m")
    assert base is not None


def test_a_fallback_pass_b_baseline_only_serves_a_fallback_run(tmp_path):
    from scanengine.nuclei_pass_b import PASS_B_FALLBACK_RULE
    cur = _tech_run(tmp_path, PASS_B_FALLBACK_RULE, None)
    ask = dict(scope_sha256=SCOPE)
    assert webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL, **ask,
                                  pass_b_rule=PASS_B_FALLBACK_RULE)[0] is not None
    for rule in ("B-tech/v1", PASS_B_AS_RULE):
        base, why = webcarry.load_baseline(cur, "192.0.2.0/29", "standard", NUCLEI, TPL, **ask,
                                           pass_b_rule=rule)
        assert base is None and "Pass B rule" in why


# --- plan -------------------------------------------------------------------------------------

def _base(tmp_path, checked_at="2026-11-13T10:00:00+05:30", rows=None, **kw):
    services = {webcarry.service_url({"scheme": r["scheme"], "ip": r["host"], "port": r["port"]}):
                {"fingerprint": webcarry.fingerprint(r), "checked_in": "20261113_100000",
                 "checked_at": checked_at, "carried_from": None,
                 "gave_up": False} for r in (rows or [hx()])}   # GIVEUP-1: this run checked it clean
    make_run(tmp_path, "20261113_100000", httpx=rows or [hx()], services=services, **kw)
    return webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)[0]


U80, U8080 = "http://192.0.2.2:80", "http://192.0.2.2:8080"


def test_unchanged_is_carried_changed_and_new_are_scanned(tmp_path):
    base = _base(tmp_path)
    fps = {U80: webcarry.fingerprint(hx()), U8080: webcarry.fingerprint(hx(port=8080))}
    plan = webcarry.plan_carry([U80, U8080], fps, base, NOW, current_macs=MACS)
    assert plan.carried == [U80] and plan.scan == [U8080]
    assert plan.reasons == {U8080: "new service"}
    changed = {U80: webcarry.fingerprint(hx(title="new"))}
    plan = webcarry.plan_carry([U80], changed, base, NOW, current_macs=MACS)
    assert plan.scan == [U80] and plan.reasons[U80] == "changed"


def test_no_baseline_or_forced_scans_everything(tmp_path):
    fps = {U80: webcarry.fingerprint(hx())}
    assert webcarry.plan_carry([U80], fps, None, NOW, current_macs=MACS).scan == [U80]
    base = _base(tmp_path)
    plan = webcarry.plan_carry([U80], fps, base, NOW, full=True, current_macs=MACS)
    assert plan.scan == [U80] and plan.carried == []
    assert plan.reasons[U80] == "full web check forced"


def test_a_baseline_without_body_hash_is_rescanned(tmp_path):
    old = hx()
    old.pop("hash")
    base = _base(tmp_path, rows=[old])
    plan = webcarry.plan_carry([U80], {U80: webcarry.fingerprint(hx())}, base, NOW, current_macs=MACS)
    assert plan.scan == [U80] and plan.reasons[U80] == "no body hash to compare"
    # and a current row without one is never carried either
    plan = webcarry.plan_carry([U80], {U80: None}, base, NOW, current_macs=MACS)
    assert plan.scan == [U80]


def test_seven_day_limit(tmp_path):
    week = NOW - timedelta(days=7)
    fps = {U80: webcarry.fingerprint(hx())}
    inside = _base(tmp_path / "a", checked_at=(week + timedelta(seconds=1)).isoformat())
    assert webcarry.plan_carry([U80], fps, inside, NOW, current_macs=MACS).carried == [U80]
    outside = _base(tmp_path / "b", checked_at=(week - timedelta(seconds=1)).isoformat())
    plan = webcarry.plan_carry([U80], fps, outside, NOW, current_macs=MACS)
    assert plan.scan == [U80] and "7 days" in plan.reasons[U80]
    broken = _base(tmp_path / "c", checked_at="not a time")
    assert webcarry.plan_carry([U80], fps, broken, NOW, current_macs=MACS).scan == [U80]
    future = _base(tmp_path / "d", checked_at=(NOW + timedelta(hours=1)).isoformat())
    assert webcarry.plan_carry([U80], fps, future, NOW, current_macs=MACS).scan == [U80]


def test_chained_carry_keeps_the_original_check(tmp_path):
    rows = [hx()]
    services = {U80: {"fingerprint": webcarry.fingerprint(hx()), "checked_in": "20261110_090000",
                      "checked_at": "2026-11-10T09:00:00+05:30", "carried_from": "20261110_090000",
                      "gave_up": False}}
    make_run(tmp_path, "20261113_100000", httpx=rows, services=services)
    base = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)[0]
    fps = {U80: webcarry.fingerprint(hx())}
    plan = webcarry.plan_carry([U80], fps, base, NOW, current_macs=MACS)
    recs = webcarry.service_records("20261113_120000", NOW.isoformat(), fps, plan, base)
    assert recs[U80] == {"fingerprint": fps[U80], "checked_in": "20261110_090000",
                         "checked_at": "2026-11-10T09:00:00+05:30",
                         "carried_from": "20261113_100000", "gave_up": False}
    # three days later than that first check it is still carried; after 7 it is not
    assert webcarry.plan_carry([U80], fps, base,
                               datetime.fromisoformat("2026-11-17T10:00:00+05:30"),
                               current_macs=MACS).scan == [U80]


def test_scanned_service_records_this_run(tmp_path):
    fps = {U80: "f"}
    plan = webcarry.plan_carry([U80], fps, None, NOW, current_macs=MACS)
    assert webcarry.service_records("20261113_120000", NOW.isoformat(), fps, plan, None) == {
        U80: {"fingerprint": "f", "checked_in": "20261113_120000",
              "checked_at": NOW.isoformat(), "carried_from": None, "gave_up": None}}


# --- a name service: keyed by its name url, carried on its address's MAC (domain targets Task 6) -

NAME = "app.example.com"                    # RFC 2606, as everywhere here
NAME_IP, CDN_IP = "192.0.2.3", "198.51.100.9"       # RFC 5737; CDN_IP has no MAC in either run
UNAME = f"https://{NAME}:443"


def _name_row():
    """One merged httpx row of a name's own probe: the name url, the pinned address in `host`."""
    return hx(scheme="https", port=443, host=NAME_IP, url=UNAME, name=NAME)


def _name_base(tmp_path):
    """A baseline whose one service is that name url, last fully checked two hours before NOW."""
    row = _name_row()
    services = {UNAME: {"fingerprint": webcarry.fingerprint(row), "checked_in": "20261113_100000",
                        "checked_at": "2026-11-13T10:00:00+05:30", "carried_from": None,
                        "gave_up": False}}
    make_run(tmp_path, "20261113_100000", httpx=[row], services=services)
    return webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                  scope_sha256=SCOPE)[0]


def test_service_url_uses_the_name_when_the_row_has_one():
    """A probe made as a name is that service: the bare address of a CDN is a different answer, so
    the name url is the key — and a row that names nobody keeps today's key."""
    row = {"scheme": "https", "ip": NAME_IP, "port": 443}
    assert webcarry.service_url(row) == f"https://{NAME_IP}:443"
    assert webcarry.service_url(dict(row, name=None)) == f"https://{NAME_IP}:443"
    assert webcarry.service_url(dict(row, name=NAME)) == UNAME


def test_current_fingerprints_key_a_name_service_by_its_name_url(tmp_path):
    """So a repeat run of the same names lines up: the fingerprint map is keyed the way the service
    is keyed, one entry for the one name service the run confirmed."""
    row = _name_row()
    write_jsonl(tmp_path / "httpx.json", [row])
    fps = webcarry.current_fingerprints(tmp_path / "httpx.json")
    assert list(fps) == [UNAME] and fps[UNAME] == webcarry.fingerprint(row)


def test_a_name_service_on_an_address_with_a_mac_carries(tmp_path):
    """url_ips names the device behind the name: 192.0.2.3 has the same MAC in both runs, so this
    name's unchanged page is carried like any other unchanged service."""
    base = _name_base(tmp_path)
    fps = {UNAME: webcarry.fingerprint(_name_row())}
    plan = webcarry.plan_carry([UNAME], fps, base, NOW, current_macs=MACS,
                               url_ips={UNAME: NAME_IP})
    assert plan.carried == [UNAME] and plan.reasons == {}


def test_a_name_service_on_an_address_without_a_mac_is_scanned(tmp_path):
    """No MAC for the address behind the name — a CDN the run can only reach through a router — is
    today's doubt and today's reason, however unchanged the page looks."""
    base = _name_base(tmp_path)
    fps = {UNAME: webcarry.fingerprint(_name_row())}
    for kw in ({"url_ips": {UNAME: CDN_IP}}, {}):     # mapped to a MAC-less address, or unmapped
        plan = webcarry.plan_carry([UNAME], fps, base, NOW, current_macs=MACS, **kw)
        assert plan.scan == [UNAME] and plan.reasons == {UNAME: "device identity unknown (no MAC)"}


# --- which findings come forward --------------------------------------------------------------

HOST = {"192.0.2.2": {"ports": [22, 80], "products": {}}}


def test_findings_on_a_carried_service_come_forward_tagged(tmp_path):
    base = _base(tmp_path)
    base.lines = [nl("a"), nl("b", port=8080), nl("c", ip="192.0.2.3")]
    plan = webcarry.Plan(scan=[], carried=[U80])
    out = webcarry.carry_findings(base, plan, HOST | webcarry.host_ports(base.run_dir))
    # b sits on another port of the same, unchanged host: carried by the non-web rule;
    # c is on a host with no web service this run: never carried
    assert [o["template-id"] for o in out] == ["a", "b"]
    assert out[0]["carried_from"] == "20261113_100000" and out[0]["checked_in"] == "20261113_100000"


def test_chained_line_keeps_its_checked_in(tmp_path):
    base = _base(tmp_path)
    base.lines = [nl("a", carried_from="20261112_100000", checked_in="20261111_100000")]
    out = webcarry.carry_findings(base, webcarry.Plan([], [U80]), webcarry.host_ports(base.run_dir))
    assert out[0]["carried_from"] == "20261113_100000" and out[0]["checked_in"] == "20261111_100000"


def test_rescanned_service_findings_are_not_carried(tmp_path):
    base = _base(tmp_path)
    base.lines = [nl("a")]
    assert webcarry.carry_findings(base, webcarry.Plan([U80], []), {}) == []


def test_a_gone_web_service_findings_are_not_carried(tmp_path):
    base = _base(tmp_path, rows=[hx(), hx(port=8080)])
    base.lines = [nl("gone", port=8080)]
    out = webcarry.carry_findings(base, webcarry.Plan([], [U80]), webcarry.host_ports(base.run_dir))
    assert out == []


def test_non_web_findings_need_every_web_service_carried_and_the_host_unchanged(tmp_path):
    versions = {"192.0.2.2": {"ports": [{"port": 22, "product": "OpenSSH 9.6"},
                                         {"port": 80, "product": "nginx 1.24"}]}}
    base = _base(tmp_path, rows=[hx(), hx(port=8080)], versions=versions)
    base.lines = [nl("ssh-weak", port=22), nl("no-port", port="")]
    same = webcarry.host_ports(base.run_dir)
    both = webcarry.Plan([], [U80, U8080])
    assert [o["template-id"] for o in webcarry.carry_findings(base, both, same)] == \
        ["ssh-weak", "no-port"]
    # one web service of the host rescanned: its -as pass produces them again
    assert webcarry.carry_findings(base, webcarry.Plan([U8080], [U80]), same) == []
    # a port opened, or an nmap product changed: rescan
    opened = {"192.0.2.2": same["192.0.2.2"] | {"ports": [22, 80, 443]}}
    assert webcarry.carry_findings(base, both, opened) == []
    changed = {"192.0.2.2": {"ports": same["192.0.2.2"]["ports"],
                             "products": {"22": "OpenSSH 9.7", "80": "nginx 1.24"}}}
    assert webcarry.carry_findings(base, both, changed) == []
    assert webcarry.carry_findings(base, both, {}) == []


def test_host_ports_ignore_the_kdc_clock(tmp_path):
    for name, clock in (("a", "10:00:00"), ("b", "11:00:00")):
        d = tmp_path / name
        d.mkdir()
        (d / "ports.json").write_text(json.dumps({"192.0.2.2": [{"port": 88}]}))
        (d / "versions.json").write_text(json.dumps({"192.0.2.2": {"ports": [
            {"port": 88, "product": f"Microsoft Windows Kerberos (server time: 2026-11-13 {clock}Z)"}]}}))
    assert webcarry.host_ports(tmp_path / "a") == webcarry.host_ports(tmp_path / "b")


def test_parse_nuclei_keeps_carried_tags_only_when_they_are_run_ids(tmp_path):
    from scanengine.parsers import parse_nuclei
    write_jsonl(tmp_path / "n.jsonl", [
        nl("a", carried_from="20261113_100000", checked_in="20261112_100000-2"),
        nl("b", carried_from="<script>", checked_in=5), nl("c")])
    got = {f["template"]: f for f in parse_nuclei(tmp_path / "n.jsonl")}
    assert got["a"]["carried_from"] == "20261113_100000"
    assert got["a"]["checked_in"] == "20261112_100000-2"
    assert "carried_from" not in got["b"] and "checked_in" not in got["b"]
    assert "carried_from" not in got["c"]


# --- fix wave (the reviewer 20:53) --------------------------------------------------------------------

def test_item1_header_only_change_changes_the_fingerprint():
    """A proxy adds Set-Cookie / CSP / HSTS with a byte-identical body: Pass A's header templates
    could now match, so the service must be rescanned, not carried."""
    # Q1: the header object (httpx -irh), not hash.header_sha256, carries the header change
    changed = hx(header=hx()["header"] | {"set_cookie": "SESS=1; Path=/",
                                          "x_backend_server": "api-3"})
    assert webcarry.fingerprint(changed) != webcarry.fingerprint(hx())


@pytest.mark.parametrize("header", [None, "x", [], 5])
def test_item1_no_header_object_means_no_fingerprint(header):
    """Q1 replaced the header hash rule: a row without -irh's header object is never carried."""
    row = hx()
    if header is None:
        row.pop("header")
    else:
        row["header"] = header
    assert webcarry.fingerprint(row) is None


def test_item2_http_and_https_on_one_port_are_two_services(tmp_path):
    """Spark item 2: http:// and https:// on 443 must not share a bucket. The cleartext service
    is carried (unchanged) while the TLS one is rescanned: its line must come forward."""
    base = _base(tmp_path)
    base.lines = [nl("a", port=443)]                     # matched-at http://192.0.2.2:443/a
    plan = webcarry.Plan(scan=["https://192.0.2.2:443"], carried=["http://192.0.2.2:443"])
    out = webcarry.carry_findings(base, plan, {})
    assert [o["template-id"] for o in out] == ["a"]


def test_item2_a_line_on_the_rescanned_scheme_is_not_carried(tmp_path):
    base = _base(tmp_path)
    tls_line = nl("t", port=443) | {"host": "https://192.0.2.2:443",
                                    "matched-at": "https://192.0.2.2:443/t"}
    base.lines = [tls_line, nl("a", port=443)]
    plan = webcarry.Plan(scan=["https://192.0.2.2:443"], carried=["http://192.0.2.2:443"])
    assert [o["template-id"] for o in webcarry.carry_findings(base, plan, {})] == ["a"]
    flipped = webcarry.Plan(scan=["http://192.0.2.2:443"], carried=["https://192.0.2.2:443"])
    assert [o["template-id"] for o in webcarry.carry_findings(base, flipped, {})] == ["t"]


def test_item2_line_service_url_reads_the_scheme_it_matched_on():
    assert webcarry.line_service_url(nl("a", port=443)) == "http://192.0.2.2:443"
    assert webcarry.line_service_url({"template-id": "x", "info": {}, "ip": "192.0.2.2",
                                      "port": "443", "host": "192.0.2.2:443",
                                      "matched-at": "192.0.2.2:443"}) is None   # network template
    assert webcarry.line_service_url({"template-id": "x", "info": {}, "host":
                                      "https://192.0.2.2", "matched-at": "https://192.0.2.2/x"}) \
        == "https://192.0.2.2:443"


def test_item3_a_replaced_device_at_the_same_ip_is_scanned(tmp_path):
    """Spark item 3: same IP, identical root page, different MAC = a different device."""
    base = _base(tmp_path)
    fps = {U80: webcarry.fingerprint(hx())}
    assert webcarry.plan_carry([U80], fps, base, NOW, current_macs=MACS).carried == [U80]
    swapped = MACS | {"192.0.2.2": "02:00:5e:00:00:99"}
    plan = webcarry.plan_carry([U80], fps, base, NOW, current_macs=swapped)
    assert plan.scan == [U80] and plan.reasons[U80] == "different device at this IP (MAC changed)"


@pytest.mark.parametrize("now_macs,base_macs", [
    ({}, MACS), ({"192.0.2.2": ""}, MACS), (MACS, {}), (MACS, {"192.0.2.2": ""})])
def test_item3_an_unknown_mac_on_either_side_is_scanned(tmp_path, now_macs, base_macs):
    base = _base(tmp_path, macs=base_macs)
    plan = webcarry.plan_carry([U80], {U80: webcarry.fingerprint(hx())}, base, NOW,
                               current_macs=now_macs)
    assert plan.scan == [U80] and plan.reasons[U80] == "device identity unknown (no MAC)"


@pytest.mark.parametrize("text", ["{torn", "{}", "[1, \"x\", {\"ip\": 5}]"])
def test_item3_host_macs_tolerates_a_bad_hosts_json(tmp_path, text):
    (tmp_path / "hosts.json").write_text(text)
    assert webcarry.host_macs(tmp_path) == {}


@pytest.mark.parametrize("now,reason", [
    (TPL | {"templates_sha256": "f" * 64}, "another nuclei template set"),     # nuclei -ut, same binary
    (TPL | {"pass_a_templates_selected": 40}, "another nuclei template set"),  # 0 -> 40 selected
    (TPL | {"templates_sha256": None}, "template set not recorded"),
    (None, "template set not recorded")])
def test_item4_a_template_update_means_no_baseline(tmp_path, now, reason):
    make_run(tmp_path, "20261113_100000", httpx=[hx()])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       templates=now, scope_sha256=SCOPE)
    assert base is None and reason in why


def test_item4_a_baseline_without_a_recorded_template_set_is_not_used(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()],
             web_counts={"findings": 0, "pass_a_rule": PASS_A_RULE,
                         "pass_b_rule": PASS_B_AS_RULE})   # a run from before this fix
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       templates=TPL, scope_sha256=SCOPE)
    assert base is None and "template set not recorded" in why


def test_item4_templates_identity(tmp_path):
    assert webcarry.templates_identity(None, 0) == {"pass_a_templates_selected": 0,
                                                    "templates_sha256": None,
                                                    "template_filter": outside_fetch.filter_id()}
    (tmp_path / "templates-checksum.txt").write_text(TPL_TEXT)
    assert webcarry.templates_identity(tmp_path, 0) == TPL


@pytest.mark.parametrize("base_scope,now_scope,reason", [
    ("6" * 64, SCOPE, "another approved scope"),     # scope edited / another engagement's scope
    (None, SCOPE, "scope not recorded"),              # a run from before scope_sha256
    (SCOPE, None, "scope not recorded")])
def test_item5_the_baseline_must_have_the_same_approved_scope(tmp_path, base_scope, now_scope,
                                                              reason):
    make_run(tmp_path, "20261113_100000", httpx=[hx()], scope=base_scope)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       TPL, scope_sha256=now_scope)
    assert base is None and reason in why


def test_item5_same_scope_is_a_baseline(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       TPL, scope_sha256=SCOPE)
    assert why is None and base is not None


def test_item6_carried_nuclei_strings_are_bounded(tmp_path):
    """A 200 KB extracted-results line in the baseline must not ride the carry chain run after run."""
    from scanengine.parsers import SCANNED_TEXT_MAX
    big = nl("a", **{"extracted-results": ["x" * 200_000] * 500, "curl-command": "c" * 50_000,
                     "meta": {"deep": {"deeper": {"deepest": {"x": "y" * 10_000}}}}})
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[big])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert why is None
    line = base.lines[0]
    texts = []

    def walk(v):
        if isinstance(v, str):
            texts.append(v)
        elif isinstance(v, list):
            assert len(v) <= webcarry.CARRIED_LIST_MAX
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for k, x in v.items():
                texts.append(k)
                walk(x)
    walk(line)
    assert max(len(t) for t in texts) <= SCANNED_TEXT_MAX
    assert len(json.dumps(line)) < 20_000
    assert line["template-id"] == "a" and line["matched-at"] == "http://192.0.2.2:80/a"


RAW = {"request": "GET /config.txt HTTP/1.1\r\nCookie: SECRET-SESSION\r\n\r\n",
       "response": "HTTP/1.1 200 OK\r\n\r\nadmin_password=SECRET-PASSWORD",
       "curl-command": "curl -X 'GET' -H 'Cookie: SECRET-SESSION' 'http://192.0.2.2:80/config.txt'"}


def test_next361_a_carried_line_drops_the_raw_request_and_response(tmp_path):
    """NEXT 361: a run from before -omit-raw holds each hit's raw request, response and curl command; the carry copies
    a baseline line run after run, so those keys go, and the proof stays (template, matcher, extracted, matched-at)."""
    line = nl("a", **RAW, **{"matcher-name": "pw-line", "extracted-results": ["v2.1"], "matcher-status": True})
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[line])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert why is None
    got = base.lines[0]
    assert not set(RAW) & set(got) and "SECRET" not in json.dumps(base.lines)
    assert got == {k: v for k, v in line.items() if k not in RAW}
    plan = webcarry.Plan(scan=[], carried=["http://192.0.2.2:80"])
    carried = webcarry.carry_findings(base, plan, webcarry.host_ports(tmp_path / "20261113_100000"))
    assert carried and "SECRET" not in json.dumps(carried)
    assert carried[0]["matcher-name"] == "pw-line" and carried[0]["extracted-results"] == ["v2.1"]


@pytest.mark.parametrize("name", ["ports.json", "versions.json"])
@pytest.mark.parametrize("text", ["[]", "null", "\"x\"", "5", "{\"192.0.2.2\": 7}",
                                  "{\"192.0.2.2\": {\"ports\": 3}}", "{\"192.0.2.2\": [\"x\"]}"])
def test_item7_host_ports_of_a_valid_but_wrong_shaped_json_never_raises(tmp_path, name, text):
    """Spark item 7: a truncated or hand-edited baseline file loses the carry, never the web stage."""
    (tmp_path / "ports.json").write_text(json.dumps({"192.0.2.2": [{"port": 80}]}))
    (tmp_path / name).write_text(text)
    got = webcarry.host_ports(tmp_path)
    assert isinstance(got, dict)
    if text in ("[]", "null", "\"x\"", "5"):
        assert got == {}


# --- Q1 (the reviewer 21:23): a canonical header map instead of hash.header_sha256 --------------------

def hdr(**over):
    """httpx -irh's "header" object: lower-case, underscore names."""
    h = {"content_type": "text/html", "server": "nginx", "date": "Fri, 13 Nov 2026 06:00:00 GMT",
         "etag": "\"abc\"", "content_length": "1200",
         "set_cookie": "SESS=v1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"}
    h.update(over)
    return {k: v for k, v in h.items() if v is not None}


def hxh(**over):
    """A row with -irh's header object and no header_sha256 (that is no longer used)."""
    return hx(hash={"body_sha256": "a" * 64}, header=hdr(**over))


def test_q1_date_and_etag_only_differences_give_the_same_fingerprint():
    a = hxh()
    b = hxh(date="Fri, 13 Nov 2026 06:00:07 GMT", etag="\"def\"", age="12", x_request_id="r-2",
            cf_ray="8f-BOM", server_timing="app;dur=3", content_length="1201")
    assert webcarry.fingerprint(a) is not None
    assert webcarry.fingerprint(a) == webcarry.fingerprint(b)
    # a different raw header hash no longer matters
    c = dict(a, hash={"body_sha256": "a" * 64, "header_sha256": "z" * 64})
    assert webcarry.fingerprint(c) == webcarry.fingerprint(a)


def test_q1_set_cookie_value_and_expiry_do_not_matter_but_losing_secure_does():
    base = webcarry.fingerprint(hxh())
    same = hxh(set_cookie="SESS=v2; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60; "
                          "Expires=Sat, 14 Nov 2026 06:00:00 GMT")
    assert webcarry.fingerprint(same) == base
    assert webcarry.fingerprint(hxh(set_cookie="SESS=v1; Path=/; HttpOnly; SameSite=Lax")) != base
    assert webcarry.fingerprint(hxh(set_cookie=["SESS=v1; Path=/; Secure; HttpOnly; SameSite=Lax",
                                                "TRACK=1; Path=/"])) != base   # a new cookie


def test_q1_a_new_csp_header_changes_the_fingerprint():
    assert webcarry.fingerprint(hxh(content_security_policy="default-src 'self'")) != \
        webcarry.fingerprint(hxh())


def test_q1_no_header_object_or_more_than_64_headers_means_no_fingerprint():
    row = hx(hash={"body_sha256": "a" * 64})
    row.pop("header", None)
    assert webcarry.fingerprint(row) is None
    assert webcarry.fingerprint(dict(row, header="x")) is None
    many = {f"x_h{i}": "v" for i in range(65)}
    assert webcarry.fingerprint(hxh(**many)) is None
    assert webcarry.fingerprint(hxh(**{f"x_h{i}": "v" for i in range(58)})) is not None  # 64 kept


def test_q1_header_map_rules():
    m = webcarry.header_map({"Server": "nginx", "x_multi": ["b", "a"], "date": "x",
                             "x_long": "y" * 500,
                             "set_cookie": ["b=2; secure", "A=1; Domain=Example.org; path=/x; "
                                            "samesite=Strict; httponly; max-age=5"]})
    assert list(m) == sorted(m) and "date" not in m
    assert m["server"] == ["nginx"] and m["x_multi"] == ["a", "b"]
    assert len(m["x_long"][0]) == 200
    assert m["set_cookie"] == sorted(["A=; domain=example.org; httponly; path=/x; samesite=strict",
                                      "b=; secure"])


def test_q1_httpx_joins_several_set_cookies_with_a_comma():
    """Seen on 127.0.0.1 (httpx v1.12.0 -irh): two Set-Cookie headers arrive as ONE string joined
    by ", ". Each cookie must keep its own name; an Expires date's comma is not a separator."""
    joined = ("SESS=44af; Path=/; Secure; HttpOnly; Max-Age=60, "
              "TRACK=17945; Path=/; SameSite=Lax; Expires=Sat, 14 Nov 2026 06:00:00 GMT")
    m = webcarry.header_map({"set_cookie": joined})
    assert m["set_cookie"] == ["SESS=; httponly; path=/; secure", "TRACK=; path=/; samesite=lax"]
    one = webcarry.fingerprint(hxh(set_cookie="SESS=1; Path=/; Secure; HttpOnly; Max-Age=60"))
    two = webcarry.fingerprint(hxh(set_cookie="SESS=1; Path=/; Secure; HttpOnly; Max-Age=60, "
                                              "TRACK=2; Path=/"))
    assert one != two                       # a new cookie behind a comma is a change


def test_v2_baseline_not_carried_into_v3_run_nor_the_reverse(tmp_path):
    """Pass A's rule (and its tag-map digest) must equal this run's, not the module constant."""
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE as B
    v2 = {"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": B} | TPL
    v3 = v2 | {"pass_a_rule": webcarry.PASS_A_SPLIT_RULE, "pass_a_map_sha256": "m1"}
    for counts, rule, sha, why in (
            (v2, webcarry.PASS_A_SPLIT_RULE, "m1", "another Pass A rule"),
            (v3, PASS_A_RULE, None, "another Pass A rule"),
            (v3, webcarry.PASS_A_SPLIT_RULE, "m2", "another Pass A tag map")):
        root = tmp_path / why.replace(" ", "-") / rule.replace("/", "-")
        make_run(root, "20261113_100000", httpx=[hx()], web_counts=counts)
        got, reason = webcarry.load_baseline(
            root / "20261113_110000", "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE,
            pass_a_rule=rule, pass_a_map_sha256=sha)
        assert got is None and why in reason, (rule, sha, reason)


@pytest.mark.parametrize("old", ["A-recommended/v5", "A-recommended/v6"])
def test_a_next93_era_baseline_is_not_carried_into_a_next110_run(tmp_path, old):
    """NEXT 110 F10: a baseline from before the outside-fetch list (NEXT 93's v5, its split v6) may
    hold findings of templates every call now excludes, so no run of either rule carries from it."""
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE as B
    counts = {"findings": 0, "pass_a_rule": old, "pass_b_rule": B, "pass_a_map_sha256": "m1"} | TPL
    for rule, sha in ((PASS_A_RULE, None), (webcarry.PASS_A_SPLIT_RULE, "m1")):
        root = tmp_path / rule.replace("/", "-")
        make_run(root, "20261113_100000", httpx=[hx()], web_counts=counts)
        got, reason = webcarry.load_baseline(
            root / "20261113_110000", "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE,
            pass_a_rule=rule, pass_a_map_sha256=sha)
        assert got is None and "another Pass A rule" in reason, (rule, reason)


def test_v3_baseline_carries_into_a_v3_run_by_tree_count(tmp_path):
    """Under v3 pass_a_templates_selected is the union of the run's per-job picks (it moves with
    the tech seen); the template-set test uses the tree's own count, kept beside it."""
    from scanengine.nuclei_pass_b import PASS_B_AS_RULE as B
    counts = {"findings": 0, "pass_a_rule": webcarry.PASS_A_SPLIT_RULE, "pass_b_rule": B,
              "pass_a_map_sha256": "m1", "pass_a_tree_selected": 0, "templates_sha256": TPL["templates_sha256"],
              "pass_a_templates_selected": 7, "template_filter": TPL["template_filter"]}
    root = tmp_path / "site"
    make_run(root, "20261113_100000", httpx=[hx()], web_counts=counts)
    (root / "20261113_100000" / "nuclei.jsonl").write_text("")
    got, reason = webcarry.load_baseline(
        root / "20261113_110000", "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE,
        pass_a_rule=webcarry.PASS_A_SPLIT_RULE, pass_a_map_sha256="m1")
    assert got is not None, reason


# NEXT 352 (pen-accepted, notes "web carry"): a baseline is carried only under this run's own template filter. A baseline
# from before 352 (no filter recorded) or under another filter may hold matches of a template this run's list removes.
@pytest.mark.parametrize("base_filter,now_filter,reason", [
    (None, TPL["template_filter"], "template filter not recorded"),              # a run from before 352
    ("outside-hosts/11+safety/0@000000000000", TPL["template_filter"], "another nuclei template filter"),
    (TPL["template_filter"], None, "template filter not recorded")])          # this engine's lists cannot be read
def test_352_the_baseline_must_have_this_runs_template_filter(tmp_path, base_filter, now_filter, reason):
    counts = {"findings": 0, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_AS_RULE} | TPL
    counts = {k: v for k, v in (counts | {"template_filter": base_filter}).items() if v is not None}
    make_run(tmp_path, "20261113_100000", httpx=[hx()], web_counts=counts)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       templates=TPL | {"template_filter": now_filter}, scope_sha256=SCOPE)
    assert base is None and reason in why


def test_352_the_same_filter_is_a_baseline(tmp_path):
    make_run(tmp_path, "20261113_100000", httpx=[hx()])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI,
                                       templates=TPL, scope_sha256=SCOPE)
    assert base is not None, why


def test_352_identity_says_none_when_the_safety_lists_cannot_be_read(tmp_path, monkeypatch):
    monkeypatch.setattr(outside_fetch.template_safety, "DENY_FILE", tmp_path / "gone.yml")
    assert webcarry.templates_identity(None, 0)["template_filter"] is None
