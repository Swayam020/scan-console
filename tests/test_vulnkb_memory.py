"""scanengine/vulnkb/memory.py: ru_maxrss is kilobytes on Linux and bytes on macOS."""
import resource
import sys

from scanengine.vulnkb import memory


def test_the_high_water_mark_is_scaled_by_this_hosts_unit():
    assert memory.MAXRSS_UNIT == (1 if sys.platform == "darwin" else 1024)
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert memory.maxrss_bytes() >= raw * memory.MAXRSS_UNIT


def test_this_test_process_is_nowhere_near_the_import_limit():
    """The regression: a macOS figure scaled by 1024 read ~100 MiB as ~100 GiB, over every limit."""
    from scanengine.vulnkb.nvd import RSS_LIMIT_BYTES
    assert 0 < memory.rss_bytes() < RSS_LIMIT_BYTES
    assert 0 < memory.maxrss_bytes() < RSS_LIMIT_BYTES
