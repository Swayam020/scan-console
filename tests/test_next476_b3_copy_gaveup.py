"""NEXT 476 (C6, 457 safety r0 MUST-FIX-1 option C): a B3 shared copy carries its representative's give-up record.

The reviewer's probe P1, at the writer: the real web stage (FakeGuard, Play same_page, scale) makes
https://app.example.com:443 (pinned to 192.0.2.4) a copy of https://192.0.2.4:443, so only the IP URL gets a
nuclei call of its own. The real giveups writer then fills web-services.json: the copy must get its
representative's `gave_up` — True when nuclei gave up on the page, False when the call finished — and never stay
None; when the representative has no record the copy stays None. RFC 5737 / 2606 data only; no tool runs.
"""
import json

from scanengine import giveups, webcarry
from scanengine.intensity import SCALE
from test_next440_giveup_budget import on, run_web
from test_stages import NAME
from test_webcarry import NUCLEI
from test_web_parallel import TABLE, urls_of

TABLE4 = {k: v for k, v in TABLE.items() if k != "192.0.2.3"}   # P1: the name is pinned to 192.0.2.4 only
ONE = ((NAME, ("192.0.2.4",)),)
REP = "https://192.0.2.4:443"
COPY = f"https://{NAME}:443"


def _run(tmp_path, say):
    scan = tmp_path / "scan"
    play, _guard, result = run_web(scan, say, names=ONE, same_page=True, intensity=SCALE, table=TABLE4)
    counts = dict(result.counts)
    giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}},
                         stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    return play, counts, services


def test_shared_copy_of_a_gave_up_service_is_gave_up_true(tmp_path):
    play, counts, services = _run(tmp_path, on("nuclei/192.0.2.4-a.log", "192.0.2.4:443"))
    assert counts.get("shared"), "the name's pages are copies of the address's: nothing to test otherwise"
    assert not any(COPY in urls_of(a) for a, _log in play.nuclei), "the copy gets no nuclei call of its own"
    assert services[REP]["gave_up"] is True
    assert services[COPY]["shared_from"] == REP
    assert services[COPY]["gave_up"] is True


def test_shared_copy_of_a_finished_service_is_gave_up_false(tmp_path):
    play, _counts, services = _run(tmp_path, lambda args, log: "")
    assert not any(COPY in urls_of(a) for a, _log in play.nuclei), "the copy gets no nuclei call of its own"
    assert services[REP]["gave_up"] is False
    assert services[COPY]["shared_from"] == REP
    assert services[COPY]["gave_up"] is False


def test_shared_copy_without_a_representative_record_stays_none(tmp_path):
    """The cautious direction the NEXT line asks for: no representative record, no claim."""
    scan = tmp_path / "scan"
    play, _guard, result = run_web(scan, lambda args, log: "", names=ONE, same_page=True,
                                   intensity=SCALE, table=TABLE4)
    counts = dict(result.counts)
    table = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    del table[REP]                                  # the representative's record is gone
    (scan / webcarry.SERVICES_JSON).write_text(json.dumps(table))
    giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}},
                         stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    assert services[COPY]["gave_up"] is None
