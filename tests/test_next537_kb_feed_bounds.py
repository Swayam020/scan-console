"""NEXT 537 (C6): the EPSS distinct-id set is bounded at the acceptance floor, the returned
count stays the true number of usable rows written, and CVE sequences up to 8 digits are
canonical in EPSS and OVAL.

Synthetic data only (CVE-0000-*/CVE-2031-* ids), no sockets, no feeds.
"""
from __future__ import annotations

import io
import sys

import pytest

from scanengine.vulnkb import epss
from scanengine.vulnkb.oval import OvalFormatError, stream_import_oval_xml
from scanengine.vulnkb.store import VulnStore

NS = ('xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
      'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"')


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch):
    def blocked(*_a, **_k):
        raise AssertionError("tests must not open a real socket")

    monkeypatch.setattr("socket.socket", blocked)


def _store(tmp_path) -> VulnStore:
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    return s


def _epss_csv(rows: list[str]) -> bytes:
    return ("#model_version:v9,score_date:9999-01-01T00:00:00Z\ncve,epss,percentile\n"
            + "".join(r + "\n" for r in rows)).encode()


def _ids(n: int, start: int = 0, *, score: str = "0.5") -> list[str]:
    return [f"CVE-0000-{i:04d},{score},{score}" for i in range(start, start + n)]


def _count(store) -> int:
    return store._db.execute("SELECT COUNT(*) FROM epss").fetchone()[0]


def _doc(definitions, tests, objects, states) -> bytes:
    return (f'<?xml version="1.0"?><oval_definitions {NS}>'
            f"<definitions>{definitions}</definitions><tests>{tests}</tests>"
            f"<objects>{objects}</objects><states>{states}</states>"
            "</oval_definitions>").encode()


def _oval(cve_ids: list[str]) -> bytes:
    defs, tests, objects, states = [], [], [], []
    for n, cve in enumerate(cve_ids):
        defs.append(f'<definition id="oval:t:def:{n}" class="vulnerability" version="1">'
                    f'<metadata><title>t{n}</title><reference source="CVE" ref_id="{cve}"/>'
                    f'</metadata><criteria><criterion test_ref="oval:t:tst:{n}"/>'
                    "</criteria></definition>")
        tests.append(f'<linux:dpkginfo_test id="oval:t:tst:{n}" version="1" check="at least one">'
                     f'<linux:object object_ref="oval:t:obj:{n}"/>'
                     f'<linux:state state_ref="oval:t:ste:{n}"/></linux:dpkginfo_test>')
        objects.append(f'<linux:dpkginfo_object id="oval:t:obj:{n}" version="1">'
                       f"<linux:name>pkg{n}</linux:name></linux:dpkginfo_object>")
        states.append(f'<linux:dpkginfo_state id="oval:t:ste:{n}" version="1">'
                      '<linux:evr datatype="debian_evr_string" operation="less than">'
                      "1.0-1</linux:evr></linux:dpkginfo_state>")
    return _doc("".join(defs), "".join(tests), "".join(objects), "".join(states))


def _load(store, xml, **kw):
    return stream_import_oval_xml(io.BytesIO(xml), store, release="jammy", kind="cve", **kw)


def _oval_cves(store) -> set[str]:
    return {r[0] for r in store._db.execute(
        "SELECT cve_id FROM oval_package_states WHERE release='jammy'")}


def _profile_container(monkeypatch, held: int, body: bytes, store) -> tuple[int, int, int]:
    """(rows_returned, largest_str_container_in_locals, rows_in_store)."""
    target = epss.stream_import_epss_csv.__code__
    peak = [0]

    def prof(frame, event, _arg):
        if event == "return" and frame.f_code is target:
            for value in list(frame.f_locals.values()):
                # count only sets of CVE ids: the csv `record` list starts with a CVE id too,
                # and the `header` dict holds strings; neither is the tracking container.
                if isinstance(value, (set, frozenset)):
                    items = list(value)
                    if items and isinstance(items[0], str) and items[0].startswith("CVE-"):
                        peak[0] = max(peak[0], len(value))

    sys.setprofile(prof)
    try:
        rows, _model, _date = epss.stream_import_epss_csv(io.BytesIO(body), store)
    finally:
        sys.setprofile(None)
    return rows, peak[0], _count(store)


# --- R1: the returned row count stays exact above the floor -------------------

def test_epss_file_with_3x_floor_of_distinct_ids_returns_the_full_count(tmp_path):
    """PEN R1: a returned count stuck at the floor would halve the next run's floor.

    held=10 -> floor=5; the file carries 15 distinct ids (3x the floor) and must report 15,
    while the tracking set stays at the floor."""
    store = _store(tmp_path)
    try:
        epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_ids(10))), store)
        assert _count(store) == 10

        rows, peak, stored = _profile_container(
            None, 10, _epss_csv(_ids(15, start=100)), store)
        assert stored == 25                       # every row written (upsert-only)
        assert rows == 15                         # the true count, not the floor
        assert peak == 5                          # the set stopped at ceil(10/2)
    finally:
        store.close()


def test_epss_repeats_above_the_floor_are_counted_in_rows_written(tmp_path):
    """Once the set is full, repeats no longer grow it, but every usable row written counts."""
    store = _store(tmp_path)
    try:
        epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_ids(10))), store)
        body = _epss_csv(_ids(5, start=100) + ["CVE-0000-0100,0.5,0.5"] * 40)
        rows, peak, _stored = _profile_container(None, 10, body, store)
        assert rows == 45
        assert peak == 5
        # The floor for the next run comes from the store, so the returned count is what an
        # upsert-only import can honestly report: 45 rows were written.
        assert store.feed_row_count("epss") == 15
    finally:
        store.close()


# --- the set is bounded in the cases the floor does not cover -------------------

def test_epss_first_import_set_holds_one_id_and_accepts_one_row(tmp_path):
    """held=0 -> floor=0: the set stays empty, the int counter is what makes the row count."""
    store = _store(tmp_path)
    try:
        rows, peak, stored = _profile_container(
            None, 0, _epss_csv(["CVE-0000-0001,0.5,0.5"]), store)
        assert rows == 1 and stored == 1
        assert peak == 0                          # nothing tracked: the floor was 0
    finally:
        store.close()


def test_epss_one_held_row_needs_one_distinct_id_and_counts_all_rows(tmp_path):
    """held=1 -> floor=1: one id tracked; repeats of it still count as rows written."""
    store = _store(tmp_path)
    try:
        epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_ids(1))), store)
        rows, peak, stored = _profile_container(
            None, 1, _epss_csv(["CVE-0000-0000,0.5,0.5"] * 7), store)
        assert rows == 7 and stored == 1          # upsert-only: the same row rewritten
        assert peak == 1
    finally:
        store.close()


def test_epss_chunk_commit_starts_only_once_the_floor_is_met(tmp_path, monkeypatch):
    """F2 stays true: below the floor nothing is committed, so a refusal rolls back all rows."""
    monkeypatch.setattr(epss, "_BATCH", 3)
    store = _store(tmp_path)
    try:
        epss.stream_import_epss_csv(io.BytesIO(_epss_csv(_ids(10))), store)
        with pytest.raises(ValueError, match="half"):
            epss.stream_import_epss_csv(
                io.BytesIO(_epss_csv(_ids(4, start=100, score="0.9"))), store)
        assert _count(store) == 10
        assert store.get_epss("CVE-0000-0000").score == pytest.approx(0.5)
        assert store.get_epss("CVE-0000-0100") is None
    finally:
        store.close()


# --- the 8-digit bound, in both modules ----------------------------------------

@pytest.mark.parametrize("cve", [
    "CVE-2031-1234",       # 4 digits
    "CVE-2031-1234567",    # 7 digits
    "CVE-2031-12345678",   # 8 digits: kept (NEXT 537)
])
def test_epss_keeps_sequences_of_four_to_eight_digits(tmp_path, cve):
    store = _store(tmp_path)
    try:
        rows, _, _ = epss.stream_import_epss_csv(
            io.BytesIO(_epss_csv([f"{cve},0.5,0.5"])), store)
        assert rows == 1
        assert store.get_epss(cve) is not None
    finally:
        store.close()


@pytest.mark.parametrize("cve", [
    "CVE-2031-" + "1" * 20,       # absurdly long: junk
    "CVE-2031-123456789",          # 9 digits: over the chosen bound
    "CVE-2031-123",                 # too short
    "cve-2031-1234",                # lower case
    " CVE-2031-1234",               # leading space
    "CVE-2031-1234567x",            # trailing junk
    "CVE-２０３１-１２３４",        # fullwidth digits
])
def test_epss_refuses_non_canonical_sequences(tmp_path, cve):
    store = _store(tmp_path)
    try:
        with pytest.raises(ValueError, match="usable score rows"):
            epss.stream_import_epss_csv(io.BytesIO(_epss_csv([f"{cve},0.5,0.5"])), store)
        assert _count(store) == 0
    finally:
        store.close()


def test_oval_keeps_eight_digits_and_drops_nine_and_junk(tmp_path):
    """Kills the surviving mutant {4,7} -> {4,} at oval.py:82 (review N1)."""
    store = _store(tmp_path)
    try:
        n = _load(store, _oval(["CVE-2031-12345678", "CVE-2031-123456789",
                               "CVE-2031-123", "CVE-2031-1234567x"]))
        assert n == 1
        assert _oval_cves(store) == {"CVE-2031-12345678"}
    finally:
        store.close()


def test_oval_all_eight_digit_ids_malformed_file_is_refused(tmp_path):
    store = _store(tmp_path)
    try:
        with pytest.raises(OvalFormatError, match="usable CVE ids"):
            _load(store, _oval(["CVE-2031-" + "1" * 20]))
        assert _oval_cves(store) == set()
    finally:
        store.close()