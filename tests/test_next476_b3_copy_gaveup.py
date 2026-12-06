"""NEXT 476 (C6, 457 safety r0 MUST-FIX-1 option C): a B3 shared copy carries its representative's give-up record.

The reviewer's probe P1, at the writer: the real web stage (FakeGuard, Play same_page, scale) makes
https://app.example.com:443 (pinned to 192.0.2.4) a copy of https://192.0.2.4:443, so only the IP URL gets a
nuclei call of its own. The real giveups writer then fills web-services.json: the copy must get its
representative's `gave_up` — True when nuclei gave up on the page, False when the call finished — and never stay
None; when the representative has no record the copy stays None. r1: a copy whose own socket is in the give-up
set is True; a copy is filled only from answers this pass computed, never False from an odd table.
RFC 5737 / 2606 data only; no tool runs.
"""
import json

import pytest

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


def name_urls(play):
    """The URLs of every nuclei call pinned to NAME: a name call names the address URL plus `-H "Host: NAME"`."""
    return [u for a, _log in play.nuclei if f"Host: {NAME}" in a for u in urls_of(a)]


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
    assert REP not in name_urls(play), "the copy gets no nuclei call of its own"
    assert services[REP]["gave_up"] is True
    assert services[COPY]["shared_from"] == REP
    assert services[COPY]["gave_up"] is True


def test_shared_copy_of_a_finished_service_is_gave_up_false(tmp_path):
    play, _counts, services = _run(tmp_path, lambda args, log: "")
    assert REP not in name_urls(play), "the copy gets no nuclei call of its own"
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


# --- r1 (safety r0 MUST-FIX-2, MINOR-1, NIT-1, NIT-2) ---------------------------------------------------------------

def test_a_copy_whose_name_has_its_own_call_takes_its_representative_s_give_up(tmp_path):
    """MUST-FIX-2 (probe F): the name is on two addresses, so it has nuclei calls of its own (it is "covered"),
    but its :80 page on 192.0.2.4 is a B3 copy and gets no call. Before 476 the copy read False although the
    page it shares was given up on; it must read True, from its representative."""
    from test_next440_giveup_budget import NAMES
    scan = tmp_path / "scan"
    play, guard, result = run_web(scan, on("nuclei/192.0.2.4-a.log", "192.0.2.4:80"), names=NAMES,
                                  same_page=True, intensity=SCALE)
    counts = dict(result.counts)
    assert guard.grammar_refusals == []
    giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}}, stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    copy, rep = f"http://{NAME}:80", "http://192.0.2.4:80"
    assert name_urls(play), "the name has a nuclei call of its own: it is covered"
    assert rep not in name_urls(play), "the copy itself gets no call"
    assert services[rep]["gave_up"] is True
    assert services[copy]["gave_up"] is True          # False before 476: "covered" by the name's other call
    assert services[copy]["shared_from"] == rep


def test_a_copy_whose_own_socket_was_given_up_on_is_true(tmp_path, monkeypatch):
    """MINOR-1 (probe W3): both schemes on 192.0.2.4:443. The address's calls finish (the representative is
    False), but the name's own Pass B call, for its other-scheme URL on the same socket, gives up on
    192.0.2.4:443. The copy's own (host, port) key is in the give-up set: it is True, never its
    representative's False."""
    import test_next440_giveup_budget as harness

    class SchemePlay(harness.GiveUpPlay):
        def __call__(self, tool, args, log):
            rc = super().__call__(tool, args, log)
            if tool == "httpx" and "-sni" in args:
                out = self.run_dir / args[args.index("-o") + 1]
                rows = [json.loads(line) for line in out.read_text().splitlines() if line.strip()]
                for row in rows:
                    if str(row.get("port")) == "443" and row.get("scheme") == "http":
                        row["title"] = "other page"
                out.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return rc

    monkeypatch.setattr(harness, "GiveUpPlay", SchemePlay)
    table = {"192.0.2.4": [(443, "https", True), (443, "http", False)], "192.0.2.7": [(8080, "http", False)]}
    scan = tmp_path / "scan"
    play, guard, result = run_web(scan, on(f"nuclei/192.0.2.4-{NAME}-b.log", "192.0.2.4:443"), names=ONE,
                                  same_page=True, intensity=SCALE, table=table)
    counts = dict(result.counts)
    assert guard.grammar_refusals == []
    giveups.stage_counts(scan, "web", {"nuclei": {"version": NUCLEI}}, stopped=counts.get("give_up_stopped"))
    services = json.loads((scan / webcarry.SERVICES_JSON).read_text())
    assert "http://192.0.2.4:443" in name_urls(play), "the name's other-scheme URL has its own call"
    assert REP not in name_urls(play), "the copy gets no nuclei call of its own"
    assert services[REP]["gave_up"] is False
    assert services[COPY]["shared_from"] == REP
    assert services[COPY]["gave_up"] is True


def _record(**kw):
    return {"fingerprint": "f", "checked_in": "r", "checked_at": "t", "carried_from": None, "gave_up": None} | kw


def _fill(tmp_path, table, gave_up=frozenset()):
    """The real writer on a hand-made table, with one empty log of the address's call."""
    (tmp_path / "nuclei").mkdir(exist_ok=True)
    log = tmp_path / "nuclei" / "192.0.2.4-a.log"
    log.write_text("")
    (tmp_path / webcarry.SERVICES_JSON).write_text(json.dumps(table))
    giveups._record_scanned(tmp_path, set(gave_up), [log], tmp_path)
    return json.loads((tmp_path / webcarry.SERVICES_JSON).read_text())


ODD = {
    # NIT-1: a copy is filled only from an answer this pass computed; these hold a preset False it never computed
    "representative-carried-with-false": {REP: _record(carried_from="20261113_100000", gave_up=False),
                                         COPY: _record(shared_from=REP)},
    "copy-names-itself-preset-false": {REP: _record(), COPY: _record(shared_from=COPY, gave_up=False)},
    "representative-key-unparseable-preset-false": {"https://192.0.2.4:x": _record(gave_up=False),
                                                    COPY: _record(shared_from="https://192.0.2.4:x")},
}


@pytest.mark.parametrize("shape", sorted(ODD))
def test_an_odd_representative_gives_none_never_false(tmp_path, shape):
    services = _fill(tmp_path, ODD[shape])
    assert services[COPY]["gave_up"] is None


def test_a_copy_listed_before_its_representative_still_takes_its_answer(tmp_path):
    """NIT-2: copies are filled after every representative, whatever the table order."""
    table = {COPY: _record(shared_from=REP), REP: _record()}
    services = _fill(tmp_path, table, {("192.0.2.4", 443)})
    assert list(services) == [COPY, REP]
    assert services[REP]["gave_up"] is True and services[COPY]["gave_up"] is True


def test_a_copy_whose_own_url_does_not_parse_gives_none_never_false(tmp_path):
    """Its own socket cannot be checked against the give-up set, so the representative's False is no claim."""
    odd = f"https://{NAME}:x"
    services = _fill(tmp_path, {REP: _record(), odd: _record(shared_from=REP)})
    assert services[REP]["gave_up"] is False
    assert services[odd]["gave_up"] is None
