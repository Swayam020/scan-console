"""NEXT 457 (C6): the web carry never brings forward a service the baseline run did not test to the
end. A service the baseline's nuclei gave up on (`gave_up`: GIVEUP-1) or its give-up budget struck
(NEXT 440's `give_up_stopped` rows) is scanned again, whatever its fingerprint: carrying it would
report an untested service as tested for up to 7 days (457-DQ1-3D: on every run, not report-only).
A record that does not say the tool finished the service (`gave_up` None) is scanned too, unless
the baseline's give-ups were not checked at all for its nuclei version (`give_up_check`): then None
is what every scanned service looks like. Synthetic run folders, documentation addresses only;
nothing runs a tool."""
import json
from datetime import datetime

import pytest

from test_stages import NAME
from test_web_parallel import TABLE
from test_webcarry import MACS, NUCLEI, SCOPE, TPL, current, hx, make_run, nl
from scanengine import giveups, webcarry
from scanengine.intensity import SCALE, TODAY
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.nuclei_pass_b import PASS_B_AS_RULE

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")
URL = "http://192.0.2.2:80"
FPS = {URL: webcarry.fingerprint(hx())}
GAVE_UP_WHY = "nuclei gave up on it in the baseline run"
BUDGET_WHY = "nuclei's give-up budget stopped it in the baseline run"
UNKNOWN_WHY = "not known whether nuclei finished it in the baseline run"
UNCHECKED = "not checked for this version (nuclei 3.12.0)"     # giveups.version_check's words
NOT_READABLE = "not checked: no readable list of the web targets"


def _counts(**extra):
    """The web stage's own counts for a done run (the keys load_baseline checks) plus NEXT 440 marks."""
    return {"findings": 1, "pass_a_rule": PASS_A_RULE, "pass_b_rule": PASS_B_AS_RULE,
            **TPL, **extra}


def _record(**extra):
    """One web-services.json row, checked clean two hours before NOW."""
    rec = {"fingerprint": webcarry.fingerprint(hx()), "checked_in": "20261113_100000",
           "checked_at": "2026-11-13T10:00:00+05:30", "carried_from": None, "gave_up": False}
    return rec | extra


def _base(tmp_path, *, services=None, counts=None, httpx=None):
    make_run(tmp_path, "20261113_100000", httpx=httpx if httpx is not None else [hx()],
             nuclei=[nl("a")], services={URL: _record()} if services is None else services,
             web_counts=_counts() if counts is None else counts)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard",
                                       NUCLEI, TPL, scope_sha256=SCOPE)
    assert why is None
    return base


def _plan(base, urls=None, fps=None, **kw):
    return webcarry.plan_carry(urls or [URL], fps or FPS, base, NOW,
                               current_macs=MACS, **kw)


# --- gave_up (GIVEUP-1) -------------------------------------------------------------------------

def test_a_service_the_baseline_gave_up_on_is_scanned_not_carried(tmp_path):
    base = _base(tmp_path, services={URL: _record(gave_up=True)})
    plan = _plan(base)
    assert plan.carried == [] and plan.scan == [URL]
    assert plan.reasons == {URL: GAVE_UP_WHY}


def test_a_service_the_baseline_checked_clean_is_still_carried(tmp_path):
    base = _base(tmp_path, services={URL: _record(gave_up=False)})
    plan = _plan(base)
    assert plan.carried == [URL] and plan.reasons == {}


def test_a_gave_up_record_already_carried_from_an_earlier_run_is_scanned_too(tmp_path):
    """A chain made before this fix copied gave_up=True forward: the gap still stops the next carry,
    and the scan is what clears it."""
    base = _base(tmp_path, services={URL: _record(
        gave_up=True, checked_in="20261110_090000",
        checked_at="2026-11-10T09:00:00+05:30", carried_from="20261110_090000")})
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: GAVE_UP_WHY}


def _base_unchecked(tmp_path):
    """A baseline run whose nuclei version the giveups pass did not check (give_up_check), the only
    None the carry may treat as 'the tool's answer is missing, not the check' (MUST-FIX-1 A')."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
             services={URL: _record(gave_up=None)},
             web_counts=_counts(give_up_check=UNCHECKED), nuclei_version="3.12.0")
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard",
                                       "3.12.0", TPL, scope_sha256=SCOPE)
    assert why is None
    return base


def test_not_known_is_carried_only_when_the_baseline_did_not_check_give_ups(tmp_path):
    """MUST-FIX-1 option A': `gave_up` None is carryable when the baseline's giveups pass did not
    check that nuclei version (give_up_check), so None is what every scanned service looks like.
    GIVEUP-1 still reports the carried service as a gap."""
    base = _base_unchecked(tmp_path)
    plan = _plan(base)
    assert plan.carried == [URL] and plan.reasons == {}
    recs = webcarry.service_records("20261113_120000", NOW.isoformat(), FPS, plan, base)
    assert recs[URL]["carried_from"] == "20261113_100000" and recs[URL]["gave_up"] is None
    here = tmp_path / "20261113_120000"      # _base_unchecked's load_baseline made this run's folder
    (here / webcarry.SERVICES_JSON).write_text(json.dumps(recs))
    counts, rows = giveups._carried_counts(here)
    assert counts == {"gave_up_carried": 0, "gave_up_unknown_carried": 1} and rows == []


def test_not_known_without_an_unchecked_version_is_scanned(tmp_path):
    """Any other None means the writer did not answer (a failed write, a pre-GIVEUP-1 record, a B3
    shared copy whose representative got no answer): a scan, with its own reason, never a carry."""
    base = _base(tmp_path, services={URL: _record(gave_up=None)})
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: UNKNOWN_WHY}


def test_an_unreadable_target_list_is_not_an_unchecked_version(tmp_path):
    """`give_up_check` also says 'not checked: no readable list of the web targets', where the pass
    could not attribute any give-up: a None may hide one there, so it is scanned (457 r1 choice)."""
    base = _base(tmp_path, services={URL: _record(gave_up=None)},
                 counts=_counts(give_up_check=NOT_READABLE))
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: UNKNOWN_WHY}


# --- give_up_stopped (NEXT 440's budget) --------------------------------------------------------

def _budget_row(urls=(URL,), ip="192.0.2.2", port=80):
    return {"ip": ip, "port": port, "after": "192.0.2.2 pass A", "skipped": list(urls)}


def test_a_service_the_budget_struck_is_scanned_even_when_its_record_says_not_known(tmp_path):
    """440 also marks the service in web-services.json, but that write is atomic and may fail: the
    run's own counts are the record the carry must obey (gave_up here is the pre-440 None)."""
    base = _base(tmp_path, services={URL: _record(gave_up=None)},
                 counts=_counts(give_up_stopped=[_budget_row()]))
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: BUDGET_WHY}


def test_a_budget_row_for_another_service_does_not_block_this_one(tmp_path):
    base = _base(tmp_path, counts=_counts(
        give_up_stopped=[_budget_row(["http://192.0.2.9:8080"], ip="192.0.2.9", port=8080)]))
    plan = _plan(base)
    assert plan.carried == [URL] and plan.reasons == {}


@pytest.mark.parametrize("bad", [
    "nonsense",                                     # not a list
    5, True, 1.5,                                   # not iterable at all (NIT-1)
    {"skipped": [URL]},                             # a dict, not a row list
    [None, 5, "x"],                                 # rows that are no rows
    [{"ip": "192.0.2.9", "port": 8080, "skipped": URL}],      # skipped not a list (another socket)
    [{"ip": "192.0.2.9", "port": 8080, "skipped": [5, None, ["x"]]}],   # not URL strings (another socket)
    [{"skipped": None}],
    [{"ip": "192.0.2.2", "port": "80", "skipped": ["no"]}],   # a port that is not an int: no socket mark
    [{"ip": "192.0.2.2", "port": True, "skipped": ["no"]}],   # bool is no port either
])
def test_malformed_budget_rows_never_raise_and_never_block_an_unrelated_service(tmp_path, bad):
    """run.json is data: an odd give_up_stopped reads as no mark, never an error. A row marks only
    its own socket, so none of these shapes marks this service: a malformed URL matches no service
    by string, a port that is not an int names no socket, and a row for another socket is another
    service."""
    base = _base(tmp_path, counts=_counts(give_up_stopped=bad))
    plan = _plan(base)
    assert plan.carried == [URL] and plan.reasons == {}


def test_a_name_service_the_budget_struck_is_scanned(tmp_path):
    name, name_ip = "app.example.com", "192.0.2.3"
    url = f"https://{name}:443"
    row = hx(scheme="https", port=443, host=name_ip, url=url, name=name)
    services = {url: _record(fingerprint=webcarry.fingerprint(row), gave_up=None)}
    base = _base(tmp_path, services=services, httpx=[row],
                 counts=_counts(give_up_stopped=[_budget_row([url], ip=name_ip, port=443)]))
    plan = webcarry.plan_carry([url], {url: webcarry.fingerprint(row)}, base, NOW,
                               current_macs=MACS, url_ips={url: name_ip})
    assert plan.scan == [url] and plan.reasons == {url: BUDGET_WHY}


def test_the_budget_mark_follows_a_carried_service_into_this_runs_own_record(tmp_path):
    """A struck service is scanned here, so this run starts it as not known; the web stage's reader
    fills it after nuclei ran (GIVEUP-1), exactly as for any scanned service."""
    base = _base(tmp_path, services={URL: _record(gave_up=None)},
                 counts=_counts(give_up_stopped=[_budget_row()]))
    plan = _plan(base)
    recs = webcarry.service_records("20261113_120000", NOW.isoformat(), FPS, plan, base)
    assert recs[URL]["carried_from"] is None and recs[URL]["gave_up"] is None


# --- the row's whole socket (457 r1 MINOR-1) -------------------------------------------------------
# The reviewer's six P2 variants: the same service written into `skipped` in another URL form. The
# exact string no longer decides: the row's own (address, port) is stopped as a whole, so a format
# drift between the two writers fails towards scanning (never a silent carry).

P2_VARIANTS = ["HTTP://192.0.2.2:80", "http://192.0.2.2:80/", "http://192.0.2.2",
               "http://192.0.2.2:080", " http://192.0.2.2:80", "http://192.0.2.2:80 "]


@pytest.mark.parametrize("variant", P2_VARIANTS)
def test_a_struck_rows_socket_is_stopped_whatever_form_the_skipped_url_has(tmp_path, variant):
    row = {"ip": "192.0.2.2", "port": 80, "after": "x pass A", "skipped": [variant]}
    base = _base(tmp_path, services={URL: _record(gave_up=False)},
                 counts=_counts(give_up_stopped=[row]))
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: BUDGET_WHY}


def test_a_struck_socket_stops_a_name_service_pinned_to_it(tmp_path):
    """A name URL is keyed by its name, so the row's address socket only finds it through url_ips;
    the whole socket is stopped, so the name is scanned too."""
    name_ip = "192.0.2.3"
    url = f"https://{NAME}:443"
    row = hx(scheme="https", port=443, host=name_ip, url=url, name=NAME)
    services = {url: _record(fingerprint=webcarry.fingerprint(row), gave_up=False)}
    base = _base(tmp_path, services=services, httpx=[row],
                 counts=_counts(give_up_stopped=[_budget_row(["https://192.0.2.3:443"],
                                                              ip=name_ip, port=443)]))
    plan = webcarry.plan_carry([url], {url: webcarry.fingerprint(row)}, base, NOW,
                               current_macs=MACS, url_ips={url: name_ip})
    assert plan.scan == [url] and plan.reasons == {url: BUDGET_WHY}


# --- the real writer, end to end ------------------------------------------------------------------

def test_the_real_web_stage_budget_output_loads_as_stopped(tmp_path):
    """One test through the real writer: the web stage (NEXT 440's run, FakeGuard, no tool runs)
    publishes its `give_up_stopped` rows into the run's counts, and load_baseline must read those
    exact rows: the struck service is scanned again, not carried."""
    from test_next440_giveup_budget import on, run_web      # the real stage harness
    scan = tmp_path / "scan"
    (scan / "tpl").mkdir(parents=True)      # pass_tree keeps this file: templates_identity hashes it
    (scan / "tpl" / webcarry.TEMPLATES_CHECKSUM).write_text("http/exposures/a.yaml:0123abcd\n")
    _play, _guard, result = run_web(scan, on("nuclei/192.0.2.7-a.log", "192.0.2.7:8080"))
    counts = result.counts
    url = "http://192.0.2.7:8080"
    assert counts["give_up_stopped"] == [{"ip": "192.0.2.7", "port": 8080,
                                          "after": "192.0.2.7 pass A", "times": 30,
                                          "skipped": [url]}]
    row = hx(ip="192.0.2.7", port=8080)
    make_run(tmp_path, "20261113_100000", httpx=[row], services={url: _record(gave_up=None)},
             web_counts=counts)
    # the same identity load_baseline computes for itself, taken from the run it is loading
    templates = {"pass_a_templates_selected": counts.get("pass_a_tree_selected",
                                                          counts.get("pass_a_templates_selected")),
                 "templates_sha256": counts["templates_sha256"],
                 "template_filter": counts["template_filter"]}
    base, why = webcarry.load_baseline(
        current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, templates=templates,
        scope_sha256=SCOPE, pass_a_rule=counts["pass_a_rule"], pass_b_rule=counts["pass_b_rule"],
        pass_a_map_sha256=counts.get("pass_a_map_sha256"),
        pass_b_map_sha256=counts.get("pass_b_map_sha256"))
    assert why is None
    assert base.stopped == frozenset({url})
    plan = webcarry.plan_carry([url], {url: webcarry.fingerprint(row)}, base, NOW,
                               current_macs=MACS)
    assert plan.scan == [url] and plan.reasons == {url: BUDGET_WHY}


ONE_ADDRESS = ((NAME, ("192.0.2.4",)),)      # a name pinned to one address: B3 may share its page
TABLE4 = {k: v for k, v in TABLE.items() if k != "192.0.2.3"}
MACS4 = {"192.0.2.4": "02:00:5e:00:00:04", "192.0.2.7": "02:00:5e:00:00:07"}


def _plant_tree(scan):
    """The template tree pass_tree plants, with the checksum file templates_identity hashes."""
    (scan / "tpl").mkdir(parents=True)
    (scan / "tpl" / webcarry.TEMPLATES_CHECKSUM).write_text("http/exposures/a.yaml:0123abcd\n")


def _templates(counts):
    return {"pass_a_templates_selected": counts.get("pass_a_tree_selected",
                                                    counts.get("pass_a_templates_selected")),
            "templates_sha256": counts["templates_sha256"],
            "template_filter": counts["template_filter"]}


def test_a_b3_shared_copy_of_a_page_nuclei_gave_up_on_is_scanned(tmp_path):
    """MUST-FIX-1 option A', the reviewer's P1 end to end (RED on 44c05667): under scale, B3 gives
    one URL of a shared page the nuclei call; the others (a name pinned to the same address and
    port) receive copies of its lines. NEXT 476: each copy records its representative as
    `shared_from` and takes its representative's give-up answer. When the representative's page
    was given up on, the copy is True and scanned as a give-up, never carried; the copy of the
    clean :80 page is False and carried."""
    from test_next440_giveup_budget import on, run_web      # the real stage harness
    scan = tmp_path / "scan"
    _plant_tree(scan)
    _play, _guard, result = run_web(scan, on("nuclei/192.0.2.4-a.log", "192.0.2.4:443"),
                                    names=ONE_ADDRESS, same_page=True, intensity=SCALE, table=TABLE4)
    counts = dict(result.counts)
    assert counts["shared"] == 2                       # both ports' pages have a name copy
    giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}},
                         stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    ip_url, name_url = "https://192.0.2.4:443", f"https://{NAME}:443"
    assert services[ip_url]["gave_up"] is True
    assert services[name_url]["shared_from"] == ip_url  # the B3 copy: no call of its own (NEXT 476)
    assert services[name_url]["gave_up"] is True        # its representative's answer
    rows = [json.loads(line) for line in (scan / "httpx.json").read_text().splitlines() if line.strip()]
    lines = [json.loads(line) for line in (scan / "nuclei.jsonl").read_text().splitlines() if line.strip()]
    make_run(tmp_path, "20261113_100000", httpx=rows, nuclei=lines, services=services,
             web_counts=counts, macs=MACS4,
             ports={"192.0.2.4": [{"port": 443}, {"port": 80}], "192.0.2.7": [{"port": 8080}]})
    base, why = webcarry.load_baseline(
        current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, templates=_templates(counts),
        scope_sha256=SCOPE, pass_a_rule=counts["pass_a_rule"], pass_b_rule=counts["pass_b_rule"],
        pass_a_map_sha256=counts.get("pass_a_map_sha256"),
        pass_b_map_sha256=counts.get("pass_b_map_sha256"))
    assert why is None
    fps = webcarry.current_fingerprints(scan / "httpx.json")
    url_ips = {name_url: "192.0.2.4", f"http://{NAME}:80": "192.0.2.4"}
    plan = webcarry.plan_carry(sorted(services), fps, base, NOW, current_macs=MACS4,
                               url_ips=url_ips)
    # NEXT 476: the copy of the given-up page carries its representative's True and scans as a
    # give-up; the copy of the clean :80 page carries its representative's False and is carried.
    assert plan.reasons == {ip_url: GAVE_UP_WHY, name_url: GAVE_UP_WHY}
    assert set(plan.carried) == {"http://192.0.2.4:80", "http://192.0.2.7:8080", f"http://{NAME}:80"}


@pytest.mark.parametrize("fill", [True, False], ids=["giveups-filled", "giveups-not-run"])
def test_the_real_today_stage_s_struck_name_service_is_scanned(tmp_path, fill):
    """NIT-3 (safety r0): today, the plain call gives up on 192.0.2.4:80 and the later name call is
    struck (`skipped` holds the name service's own key). fill=False is the failed/late giveups
    write: the record is None, and the stopped row alone must scan the name service."""
    from test_next440_giveup_budget import on, run_web      # the real stage harness
    scan = tmp_path / "scan"
    _plant_tree(scan)
    _play, _guard, result = run_web(scan, on("web-pass-a.log", "192.0.2.4:80"),
                                    names=ONE_ADDRESS, intensity=TODAY, table=TABLE4)
    counts = dict(result.counts)
    plain_url, name_url = "http://192.0.2.4:80", f"http://{NAME}:80"
    assert counts["give_up_stopped"] == [{"ip": "192.0.2.4", "port": 80,
                                          "after": "addresses pass A", "times": 30,
                                          "skipped": sorted([plain_url, name_url])}]
    if fill:
        giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}},
                             stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    assert name_url in services and services[name_url]["gave_up"] is (True if fill else None)
    rows = [json.loads(line) for line in (scan / "httpx.json").read_text().splitlines() if line.strip()]
    make_run(tmp_path, "20261113_100000", httpx=rows, nuclei=[], services=services,
             web_counts=counts, macs=MACS4,
             ports={"192.0.2.4": [{"port": 443}, {"port": 80}], "192.0.2.7": [{"port": 8080}]})
    base, why = webcarry.load_baseline(
        current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, templates=_templates(counts),
        scope_sha256=SCOPE, pass_a_rule=counts["pass_a_rule"], pass_b_rule=counts["pass_b_rule"],
        pass_a_map_sha256=counts.get("pass_a_map_sha256"),
        pass_b_map_sha256=counts.get("pass_b_map_sha256"))
    assert why is None
    assert name_url in base.stopped                      # the writer's skipped string is the service key
    fps = webcarry.current_fingerprints(scan / "httpx.json")
    plan = webcarry.plan_carry(sorted(services), fps, base, NOW, current_macs=MACS4,
                               url_ips={name_url: "192.0.2.4"})
    assert (plain_url in plan.scan) and (name_url in plan.scan)
    why_expected = GAVE_UP_WHY if fill else BUDGET_WHY
    assert plan.reasons[plain_url] == why_expected and plan.reasons[name_url] == why_expected


# --- NEXT 477: malformed web counts are no baseline, never a crash ---------------------------------

@pytest.mark.parametrize("bad", [["findings"], "findings", 5, True, [URL]])
def test_web_counts_that_are_not_a_mapping_read_as_no_baseline(tmp_path, bad):
    """NEXT 477: run.json's web counts of another type (a list, a string, a number) read as no
    baseline, never as an AttributeError that fails this run's web stage before nuclei."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
             services={URL: _record()}, web_counts=bad)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert base is None and why == "run 20261113_100000: unreadable run.json"


# --- N4 (457 critical r1): malformed run.json tools or stages are no baseline, never a crash ------

def _rewrite_run_json(root, run_id, key, value):
    path = root / run_id / "run.json"
    data = json.loads(path.read_text())
    data[key] = value
    path.write_text(json.dumps(data))


@pytest.mark.parametrize("tools", [["nuclei"], "nuclei", {"nuclei": NUCLEI}],
                         ids=["list", "text", "nuclei-text"])
def test_tools_that_are_not_a_mapping_read_as_no_baseline(tmp_path, tools):
    """N4: run.json `tools` of another type (a list, a string), or a `nuclei` entry that is not a
    mapping, reads as no baseline, never as an AttributeError that fails this run's web stage."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
             services={URL: _record()}, web_counts=_counts())
    _rewrite_run_json(tmp_path, "20261113_100000", "tools", tools)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert base is None and why == "run 20261113_100000: unreadable run.json"


def test_stages_that_are_not_a_mapping_read_as_no_baseline(tmp_path):
    """N4: run.json `stages` as a list raises AttributeError inside RunState.load (run.py:218)
    while previous_run looks for the baseline. That is a corrupt run.json, which previous_run
    already skips (test_diff.py's corrupt-run test), so the carry reads it as no baseline, naming the unreadable run.json (never
    a crash that fails this run's web stage)."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
             services={URL: _record()}, web_counts=_counts())
    _rewrite_run_json(tmp_path, "20261113_100000", "stages", ["web"])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert base is None and why == "previous run not comparable: its run.json is unreadable"


def test_a_stages_list_at_the_second_read_is_unreadable_run_json(tmp_path, monkeypatch):
    """N4 (the review's :343): the run.json selected from previous_run's first read is read again,
    and a `stages` that is not a mapping there (a file changed between the two reads) is no
    baseline under NEXT 477's wording."""
    bad = make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
                   services={URL: _record()}, web_counts=_counts())
    _rewrite_run_json(tmp_path, "20261113_100000", "stages", ["web"])
    monkeypatch.setattr(webcarry, "previous_run", lambda *a, **k: bad)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL,
                                       scope_sha256=SCOPE)
    assert base is None and why == "run 20261113_100000: unreadable run.json"
