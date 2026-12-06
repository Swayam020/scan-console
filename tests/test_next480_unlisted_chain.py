"""NEXT 480 (457 critical r1 N3): the unlisted-version carry must work on every run, not alternate runs.

Under a nuclei version giveups does not check (`give_up_check`), 457-R0-3D option A' carries a
`gave_up` None forward. But a run whose every service is carried makes no nuclei call, so it has no
logs and its counts have no `give_up_check`: the next run then rescans everything, and the carry held
only on alternate runs. Fix (N3's cheap fix, its exact wording): when the baseline's own nuclei
version is unchecked, also carry a None whose record was itself carried into the baseline
(`carried_from` set): under the same version, such a None can only come down from an
unchecked-version baseline. Synthetic run folders, documentation addresses only; nothing runs a tool.
"""
import json
from datetime import datetime

import pytest

from test_next457_carry_gaveup import (FPS, GAVE_UP_WHY, UNCHECKED, UNKNOWN_WHY, URL,
                                       _counts, _record)
from test_webcarry import MACS, NUCLEI, SCOPE, TPL, current, hx, make_run, nl
from scanengine import giveups, webcarry

NOW = datetime.fromisoformat("2026-11-13T12:00:00+05:30")
V = "3.12.0"          # not in giveups.REGEX_VERSIONS["nuclei"]: the version UNCHECKED's words name


def _baseline(tmp_path, services, counts, version=V):
    """One baseline run with the given web-services records and published web counts."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")], services=services,
             web_counts=counts, nuclei_version=version)
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", version, TPL,
                                       scope_sha256=SCOPE)
    assert why is None
    return base


def _plan(base, fps=FPS, macs=MACS):
    return webcarry.plan_carry([URL], fps, base, NOW, current_macs=macs)


# --- the chain: a run that carried everything leaves no give_up_check ------------------------------

def test_a_run_that_carried_everything_under_an_unlisted_version_keeps_carrying_every_run(tmp_path):
    """The reviewer's chain probe (scratchpad next457-r1/test_r1_chain.py), as assertions. Run 1
    scanned under an unchecked version (give_up_check); run 2 carried it all and, having made no
    nuclei call, has no give_up_check. Run 3 must carry too (RED on 68383aad: run 3 scans "not
    known whether nuclei finished it"), and its own record keeps the chain going."""
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a")],
             services={URL: _record(gave_up=None)},
             web_counts=_counts(give_up_check=UNCHECKED), nuclei_version=V)
    # run 2's plan reads run 1 (the folder named for "this run" need not exist yet)
    run2_dir = tmp_path / "20261113_120000"
    base1, why = webcarry.load_baseline(tmp_path / "20261113_130000", "192.0.2.0/29", "standard",
                                        V, TPL, scope_sha256=SCOPE)
    assert why is None and base1.gave_up_unchecked is True
    plan = _plan(base1)
    assert plan.carried == [URL] and plan.reasons == {}
    recs = webcarry.service_records(run2_dir.name, NOW.isoformat(), FPS, plan, base1)
    assert recs[URL]["carried_from"] == "20261113_100000" and recs[URL]["gave_up"] is None
    # run 2 made no nuclei call: giveups reads its carried records and, with no log, writes no
    # give_up_check (the carried counts stand alone)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / webcarry.SERVICES_JSON).write_text(json.dumps(recs))
    counts2 = giveups.stage_counts(scratch, "web", {"nuclei": {"version": V}})
    assert counts2 == {"gave_up_carried": 0, "gave_up_unknown_carried": 1, "gave_up_hosts": []}
    make_run(tmp_path, "20261113_120000", httpx=[hx()], nuclei=[], services=recs,
             web_counts=_counts(**counts2, carried=1, scanned=0), nuclei_version=V)
    # run 3 baselines on run 2 and must still carry
    base3, why = webcarry.load_baseline(tmp_path / "20261113_140000", "192.0.2.0/29", "standard",
                                        V, TPL, scope_sha256=SCOPE)
    assert why is None and base3.run_id == "20261113_120000"
    assert base3.gave_up_unchecked is False        # no give_up_check in run 2's counts
    plan3 = _plan(base3)
    assert plan3.carried == [URL] and plan3.reasons == {}
    recs3 = webcarry.service_records("20261113_140000", NOW.isoformat(), FPS, plan3, base3)
    assert recs3[URL]["carried_from"] == "20261113_120000" and recs3[URL]["gave_up"] is None


# --- refuse cases: the new gate is exactly N3's ----------------------------------------------------

def test_a_none_the_baseline_scanned_still_scans_without_a_give_up_check(tmp_path):
    """The unlisted version alone is not enough: a record the baseline scanned (carried_from None)
    with no give_up_check has no carry chain behind its None, so it scans (N3's wording)."""
    base = _baseline(tmp_path, {URL: _record(gave_up=None)},
                     _counts(gave_up_carried=0, gave_up_unknown_carried=0, carried=0, scanned=1))
    assert base.version_unchecked is True
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: UNKNOWN_WHY}


def test_a_carried_none_under_a_checked_version_still_scans(tmp_path):
    """A carried record with a None gave_up is no carry mark under a checked version (3.11.1): the
    new gate needs the version itself to be unchecked."""
    base = _baseline(tmp_path, {URL: _record(gave_up=None, carried_from="20261113_090000")},
                     _counts(gave_up_carried=0, gave_up_unknown_carried=1, carried=1, scanned=0),
                     version=NUCLEI)
    assert base.version_unchecked is False
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: UNKNOWN_WHY}


def test_a_carried_gave_up_true_still_scans_under_an_unlisted_version(tmp_path):
    """True keeps its own reason and the first gate: the chain carry never brings it forward."""
    base = _baseline(tmp_path, {URL: _record(gave_up=True, carried_from="20261113_090000")},
                     _counts(gave_up_carried=1, gave_up_unknown_carried=0, carried=1, scanned=0))
    assert base.version_unchecked is True
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: GAVE_UP_WHY}


@pytest.mark.parametrize("bad", [5, True, "", ["20261113_090000"], 0])
def test_a_carried_from_that_is_not_a_run_id_is_no_carry_mark(tmp_path, bad):
    """web-services.json is data: only a non-empty run-id string says 'carried into the baseline';
    any other value reads as not carried, so the None scans (PEN: CHOICE 480)."""
    base = _baseline(tmp_path, {URL: _record(gave_up=None, carried_from=bad)},
                     _counts(gave_up_carried=0, gave_up_unknown_carried=1, carried=1, scanned=0))
    plan = _plan(base)
    assert plan.scan == [URL] and plan.reasons == {URL: UNKNOWN_WHY}


@pytest.mark.parametrize("why_expected,fps,macs", [
    ("changed", {URL: webcarry.fingerprint(hx(title="Login v2"))}, MACS),
    ("device identity unknown (no MAC)", FPS, {}),
    ("last full check over 7 days ago", FPS, MACS),
], ids=["fingerprint", "mac", "age"])
def test_the_chain_carry_still_obeys_every_other_gate(tmp_path, why_expected, fps, macs):
    """The new gate only answers 'may this None carry at all'; the fingerprint, MAC and 7-day gates
    still run after it, unchanged."""
    record = _record(gave_up=None, carried_from="20261113_090000")
    if why_expected == "last full check over 7 days ago":
        record["checked_at"] = "2026-11-01T10:00:00+05:30"     # 12 days before NOW
    base = _baseline(tmp_path, {URL: record},
                     _counts(gave_up_carried=0, gave_up_unknown_carried=1, carried=1, scanned=0))
    plan = _plan(base, fps=fps, macs=macs)
    assert plan.scan == [URL] and plan.reasons == {URL: why_expected}
