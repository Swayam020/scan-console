"""NEXT 537 (C6) acceptance tests: KB feed bounds (518 r1 review minor + nits).

Synthetic data only (RFC-style CVE-0000-nnnn ids, CVE-2031-nnnnnnnn), no sockets, no feeds.

Design decision pinned here for the builder: a CVE sequence of 4 to 8 digits is a canonical id
(8 digits are KEPT, no longer dropped); an absurdly long sequence (20 digits, or more) is junk and
is still refused. The exact upper bound is the builder's choice anywhere from 8 to 19 digits.
Tests marked "guard" pass on the 518 base and must stay green; the others are RED on the base.
"""
from __future__ import annotations

import io
import math
import sys

import pytest

from scanengine.vulnkb import epss
from scanengine.vulnkb.oval import OvalFormatError, OvalImportStats, stream_import_oval_xml
from scanengine.vulnkb.store import VulnStore

NS = ('xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
      'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"')

EIGHT = "CVE-2031-12345678"
SEVEN = "CVE-2031-1234567"
LONG = "CVE-2031-" + "1" * 20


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


def _epss_count(store) -> int:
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
                    f'</metadata><criteria><criterion test_ref="oval:t:tst:{n}"/></criteria>'
                    "</definition>")
        tests.append(f'<linux:dpkginfo_test id="oval:t:tst:{n}" version="1" check="at least one">'
                     f'<linux:object object_ref="oval:t:obj:{n}"/>'
                     f'<linux:state state_ref="oval:t:ste:{n}"/></linux:dpkginfo_test>')
        objects.append(f'<linux:dpkginfo_object id="oval:t:obj:{n}" version="1">'
                       f"<linux:name>pkg{n}</linux:name></linux:dpkginfo_object>")
        states.append(f'<linux:dpkginfo_state id="oval:t:ste:{n}" version="1">'
                      '<linux:evr datatype="debian_evr_string" operation="less than">'
                      "1.0-1</linux:evr></linux:dpkginfo_state>")
    return _doc("".join(defs), "".join(tests), "".join(objects), "".join(states))


def _load(store, xml, stats=None):
    kw = {} if stats is None else {"stats": stats}
    return stream_import_oval_xml(io.BytesIO(xml), store, release="jammy", kind="cve", **kw)


def _oval_cves(store) -> set[str]:
    return {r[0] for r in store._db.execute(
        "SELECT cve_id FROM oval_package_states WHERE release='jammy'")}


# --- (a) EPSS memory bound ----------------------------------------------------------------

def test_a_epss_distinct_id_tracking_stops_at_the_floor(tmp_path, monkeypatch):
    """RED today. SEAM: a sys.setprofile hook reads the locals of stream_import_epss_csv when it
    returns and takes the largest str-holding set/dict/list among them (no memory measurement, no
    name coupling: it finds whatever container the builder uses to track ids). Today that is
    `seen`, which grows to every distinct id in the file. With _BATCH patched to 5 the tracked
    container must stay within ceil(held/2) + _BATCH, while the import still accepts the file
    and every row lands in the store. The builder need add no seam, but must keep any id-tracking
    container in a local of stream_import_epss_csv (or bounded elsewhere)."""
    store = _store(tmp_path)
    try:
        held = 20
        seed = [f"CVE-0000-{i:04d},0.5,0.5" for i in range(held)]
        epss.stream_import_epss_csv(io.BytesIO(_epss_csv(seed)), store)
        assert _epss_count(store) == held

        monkeypatch.setattr(epss, "_BATCH", 5)
        total = 2000
        body = _epss_csv([f"CVE-0000-{i:04d},0.5,0.5" for i in range(total)])
        target = epss.stream_import_epss_csv.__code__
        peak = [0]

        def prof(frame, event, _arg):
            if event == "return" and frame.f_code is target:
                for value in list(frame.f_locals.values()):
                    if isinstance(value, (set, frozenset, dict, list)) and any(
                            isinstance(x, str) for x in list(value)[:1]):
                        peak[0] = max(peak[0], len(value))

        sys.setprofile(prof)
        try:
            rows, _model, _date = epss.stream_import_epss_csv(io.BytesIO(body), store)
        finally:
            sys.setprofile(None)

        floor = math.ceil(held / 2)
        assert _epss_count(store) == total            # accepted, every row written
        assert rows >= floor                          # exact distinct count past the floor is not required
        assert peak[0] > 0, "seam saw no id container: the hook must observe the tracking set"
        assert peak[0] <= floor + 5, f"tracked {peak[0]} ids, floor is {floor}"
    finally:
        store.close()


# --- (b) the id-length limit (oval.py:82, epss.py:33) --------------------------------------

def test_b_id_length_is_bounded_but_seven_digits_stay_usable(tmp_path):
    """GUARD (passes on base, kills the mutant {4,7} -> {4,} and a narrowing to {4,6}). A
    7-digit sequence is kept; a 20-digit sequence is junk and refused, in OVAL (all-malformed
    file) and in EPSS (no usable row). The limit must exist; it may only move within 8..19."""
    store = _store(tmp_path)
    try:
        assert _load(store, _oval([SEVEN])) == 1
        assert SEVEN in _oval_cves(store)
        with pytest.raises(OvalFormatError, match="usable CVE ids"):
            _load(store, _oval([LONG]))
        # the refused file kept the old rows
        assert _oval_cves(store) == {SEVEN}

        rows, _, _ = epss.stream_import_epss_csv(io.BytesIO(_epss_csv([f"{SEVEN},0.5,0.5"])), store)
        assert rows == 1 and store.get_epss(SEVEN) is not None
        with pytest.raises(ValueError, match="usable score rows"):
            epss.stream_import_epss_csv(io.BytesIO(_epss_csv([f"{LONG},0.5,0.5"])),
                                        store)
    finally:
        store.close()


# --- (c) the bad-id refusal note (oval.py:366) -----------------------------------------------

def test_c_bad_id_refusal_is_not_the_brand_new_release_case(tmp_path):
    """GUARD (passes on base, kills mutant N8: empty_feed=True on the bad-cve raise). A file whose
    CVE reference ids are all malformed is refused with the note "the file has no usable CVE
    ids", NOT as an empty feed (empty_feed False, so update.py does not treat it as a legitimately
    empty brand-new release), while a really empty file still is empty_feed with its own note."""
    store = _store(tmp_path)
    try:
        stats = OvalImportStats()
        with pytest.raises(OvalFormatError, match="usable CVE ids") as bad:
            _load(store, _oval(["CVE-0000-", "CVE-26-1234"]), stats)
        assert bad.value.empty_feed is False
        assert stats.refused == "the file has no usable CVE ids"

        stats2 = OvalImportStats()
        with pytest.raises(OvalFormatError) as empty:
            _load(store, _doc("", "", "", ""), stats2)
        assert empty.value.empty_feed is True
        assert stats2.refused == "the file has no definitions"
    finally:
        store.close()


# --- (d) 8-digit ids are kept, junk still refused --------------------------------------------

def test_d_epss_keeps_an_eight_digit_id_and_still_refuses_junk(tmp_path):
    """RED today ({4,7} drops CVE-2031-12345678 silently)."""
    store = _store(tmp_path)
    try:
        rows, _, _ = epss.stream_import_epss_csv(io.BytesIO(_epss_csv(
            [f"{EIGHT},0.5,0.5", "CVE-2031-123,0.5,0.5", f"{LONG},0.5,0.5",
             "CVE-2031-1234567x,0.5,0.5", "cve-2031-1234,0.5,0.5"])), store)
        assert rows == 1
        assert store.get_epss(EIGHT) is not None
        assert _epss_count(store) == 1               # none of the junk ids was stored
    finally:
        store.close()


def test_d_oval_keeps_an_eight_digit_id_and_still_refuses_junk(tmp_path):
    """RED today. The 8-digit definition is imported; the junk-id definitions add no row."""
    store = _store(tmp_path)
    try:
        n = _load(store, _oval([EIGHT, "CVE-2031-123", LONG, "CVE-2031-1234567x"]))
        assert n == 1
        assert _oval_cves(store) == {EIGHT}
    finally:
        store.close()
