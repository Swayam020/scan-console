"""Tests for synth_run module."""
import pytest
import yaml
from pathlib import Path


def test_load_scale_mix():
    """Test that scale_mix.yml loads correctly and weights sum to 1."""
    mix_path = Path(__file__).parent.parent / "config" / "scale_mix.yml"
    assert mix_path.exists(), f"Mix file not found at {mix_path}"

    with open(mix_path) as f:
        mix = yaml.safe_load(f)

    assert "services" in mix, "Mix file must have 'services' key"
    weights = list(mix["services"].values())
    assert all(0 <= w <= 1 for w in weights), "All weights must be between 0 and 1"
    assert sum(weights) == pytest.approx(1.0), "Weights must sum to 1"


def test_synth_run_module_importable():
    """Test that synth_run module can be imported."""
    import tools.synth_run as synth_run
    assert hasattr(synth_run, "generate_addresses")
    assert hasattr(synth_run, "write_naabu")


def test_synth_run_cli_creates_folder(tmp_path):
    """Test that synth_run CLI creates the expected folder structure."""
    import subprocess

    result = subprocess.run([
        "python", "-m", "tools.synth_run",
        "--addresses", "10",
        "--mix", "config/scale_mix.yml",
        "--output", str(tmp_path / "run")
    ], capture_output=True, cwd="/data/agentic/worktrees/p11-scale-test")

    assert result.returncode == 0, f"CLI failed: {result.stderr.decode()}"

    # Output goes into subdirectories matching stage names
    assert (tmp_path / "run" / "naabu" / "naabu.json").exists()
    assert (tmp_path / "run" / "httpx" / "httpx.json").exists()
    assert (tmp_path / "run" / "nmap-discover" / "nmap.xml").exists()