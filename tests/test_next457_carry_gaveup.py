"""NEXT 457 (C6): the web carry never brings forward a service the baseline run did not test to the
end. A service the baseline's nuclei gave up on (`gave_up`: GIVEUP-1) or its give-up budget struck
(NEXT 440's `give_up_stopped` rows) is scanned again, whatever its fingerprint: carrying it would
report an untested service as tested for up to 7 days. Synthetic run folders, documentation
addresses only; nothing runs a tool."""
from datetime import datetime

import pytest

from test_webcarry import MACS, NUCLEI, SCOPE, TPL, current, hx, make_run, nl
from scanengine import webcarry
from scanengine.nuclei_pass_a import PASS_A_RULE
from scanengine.nuclei_pass_b import PASS_B_AS_RULE

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")
URL = "http://192.0.2.2:80"
FPS = {URL: webcarry.fingerprint(hx())}
GAVE_UP_WHY = "nuclei gave up on it in the baseline run"
BUDGET_WHY = "nuclei's give-up budget stopped it in the baseline run"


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
    {"skipped": [URL]},                             # a dict, not a row list
    [None, 5, "x"],                                 # rows that are no rows
    [{"ip": "192.0.2.2", "port": 80, "skipped": URL}],        # skipped not a list
    [{"ip": "192.0.2.2", "port": 80, "skipped": [5, None, ["x"]]}],   # not URL strings
    [{"skipped": None}],
])
def test_malformed_budget_rows_never_raise_and_never_block_an_unrelated_service(tmp_path, bad):
    """run.json is data: an odd give_up_stopped reads as no mark, never an error and never a false
    hit (a malformed URL cannot equal a service URL)."""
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
