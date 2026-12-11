"""Scale benchmark tests - run with pytest -m slow tests/bench/"""
import pytest


@pytest.mark.slow
def test_psutil_available():
    """Verify psutil is available (or fallback exists)."""
    try:
        import psutil
        assert psutil.Process().memory_info().rss > 0
    except ImportError:
        # Fallback to resource module exists in bench_scale.py
        import resource
        assert resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss >= 0


@pytest.mark.slow
def test_bench_scale_module_importable():
    """Verify bench_scale module can be imported."""
    import tools.bench_scale as bench_scale
    assert hasattr(bench_scale, "generate_markdown_table")
    assert hasattr(bench_scale, "get_dir_size")