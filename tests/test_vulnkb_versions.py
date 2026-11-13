"""Version comparator tests (upstream NVD/CPE and Debian/Ubuntu)."""
from __future__ import annotations

import pytest

from scanengine.vulnkb.versions import debian_version_compare, upstream_compare, version_in_range


@pytest.mark.parametrize("a,b,expected", [
    ("1.2.3", "1.2.3", 0), ("1.2", "1.2.0", 0), ("1.10", "1.9", 1), ("1.2.3", "1.2.4", -1),
    ("9.9p9", "9.9", 1), ("9.9p9", "9.9p10", -1), ("9.9p1", "9.10", -1),
    ("2.0rc1", "2.0", -1), ("2.0", "2.0rc1", 1), ("1.0.1", "1.0a", 1), ("1.0b", "1.0a", 1),
])
def test_upstream_compare(a, b, expected):
    assert upstream_compare(a, b) == expected
    assert upstream_compare(b, a) == -expected


def _r(v, si=None, se=None, ei=None, ee=None):
    return version_in_range(v, start_including=si, start_excluding=se, end_including=ei,
                            end_excluding=ee)


def test_version_range_inclusive_and_exclusive_bounds():
    assert _r("1.2.3", si="1.2.3")
    assert not _r("1.2.3", se="1.2.3")
    assert _r("1.2.3", ei="1.2.3")
    assert not _r("1.2.3", ee="1.2.3")
    assert _r("1.2.3", si="1.0", ee="2.0")
    assert not _r("2.0.0", si="1.0", ee="2.0")
    assert not _r("0.9", si="1.0", ee="2.0")
    assert _r("5")


@pytest.mark.parametrize("a,b,expected", [
    ("1:9.9p9-1ubuntu0.5", "1:9.9p9-1ubuntu0.5", 0),
    ("9.9p9-1ubuntu0.5", "9.9p9-1ubuntu0.4", 1),
    ("9.9p9-1ubuntu0.5", "9.9p9-1ubuntu0.10", -1),
    ("2:1.0-1", "1:9.0-1", 1),
    ("1.0-1", "1:0.1-1", -1),
    ("1.0~rc1-1", "1.0-1", -1),
    ("1.0-1ubuntu1", "1.0-1", 1),
    ("1.0-1build1", "1.0-1ubuntu1", -1),
    ("1.0+dfsg-1", "1.0-1", 1),
    ("0:1.0-1", "1.0-1", 0),
    ("1.2.3-4ubuntu0.1+esm1", "1.2.3-4ubuntu0.1", 1),
])
def test_debian_version_compare_epoch_and_ubuntu_revision(a, b, expected):
    assert debian_version_compare(a, b) == expected
    assert debian_version_compare(b, a) == -expected
