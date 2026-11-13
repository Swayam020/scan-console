"""Priority join tests (KEV + EPSS). Local store only."""
from __future__ import annotations

import pytest

from scanengine.vulnkb.priority import join_priority
from scanengine.vulnkb.store import EpssRecord, KevRecord, VulnStore


@pytest.fixture
def store(tmp_path):
    s = VulnStore(tmp_path / "vulnkb.sqlite")
    s.initialize()
    s.upsert_kev(KevRecord("CVE-0000-3001", "0000-01-01", "Acme", "Widget", "Unknown"))
    s.upsert_epss(EpssRecord("CVE-0000-3001", 0.97, 0.999, "v0", "0000-01-01"))
    s.upsert_epss(EpssRecord("CVE-0000-3002", 0.01, 0.1, "v0", "0000-01-01"))
    yield s
    s.close()


def test_join_sets_kev_true_and_epss_score(store):
    p = join_priority("CVE-0000-3001", store)
    assert (p.kev, p.epss, p.epss_percentile) == (True, 0.97, 0.999)


def test_join_unknown_cve_is_kev_false_epss_none(store):
    p = join_priority("CVE-0000-9999", store)
    assert (p.kev, p.epss, p.epss_percentile) == (False, None, None)


def test_join_does_not_require_the_cve_to_exist_in_nvd(store):
    assert store.get_cve("CVE-0000-3002") is None
    p = join_priority("CVE-0000-3002", store)
    assert p.kev is False and p.epss == 0.01
