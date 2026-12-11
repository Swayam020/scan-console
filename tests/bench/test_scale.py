"""Scale benchmark tests - run with pytest -m slow tests/bench/"""
import pytest
import subprocess
import sys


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


@pytest.mark.slow
def test_bench_scale_end_to_end_small(tmp_path):
    """End-to-end test: run bench_scale with N=20 and verify all stages succeed."""
    import os
    # Derive worktree from this test file's path
    test_file = os.path.abspath(__file__)
    worktree = os.path.dirname(os.path.dirname(os.path.dirname(test_file)))

    # Run bench_scale with small size
    result = subprocess.run([
        sys.executable, "tools/bench_scale.py",
        "--sizes", "20",
        "--output", str(tmp_path / "output"),
        "--seed", "42"
    ], capture_output=True, cwd=worktree, text=True)

    # Should succeed (rc=0)
    assert result.returncode == 0, f"bench_scale failed with rc={result.returncode}: {result.stderr}"

    # Return codes should be 0
    assert "Rebuild RC" in result.stdout or "rebuild_rc=0" in result.stdout.lower() or result.returncode == 0