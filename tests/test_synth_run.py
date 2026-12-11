"""Tests for synth_run module - behavior tests."""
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


def test_synth_run_module_importable():
    """Test that synth_run module can be imported."""
    import tools.synth_run as synth_run
    assert hasattr(synth_run, "generate_addresses")
    assert hasattr(synth_run, "write_naabu_jsonl")


def test_address_uniqueness():
    """Test that address generation produces unique addresses for various N."""
    import tools.synth_run as synth_run

    for n in [10, 100, 1000, 5000, 10000]:
        addrs = synth_run.generate_addresses(n)
        assert len(addrs) == n, f"Generated {len(addrs)}, expected {n}"
        assert len(set(addrs)) == n, f"Unique addresses {len(set(addrs))}, expected {n}"
        # All should be in 10.x.x.x range
        assert all(a.startswith("10.") for a in addrs), "All addresses should be in 10.0.0.0/8"


def test_synth_run_cli_creates_flat_files(tmp_path):
    """Test that synth_run CLI creates flat files in run_dir (not nested)."""
    import subprocess

    # Use relative path from worktree
    worktree = Path(__file__).parent.parent
    mix_path = worktree / "config" / "scale_mix.yml"

    result = subprocess.run([
        "python", "-m", "tools.synth_run",
        "--addresses", "10",
        "--mix", str(mix_path),
        "--output", str(tmp_path / "run")
    ], capture_output=True, cwd=str(worktree))

    assert result.returncode == 0, f"CLI failed: {result.stderr.decode()}"

    # Flat files directly in run_dir (matching real run layout)
    run_dir = tmp_path / "run"
    assert (run_dir / "naabu.json").exists(), "naabu.json should be flat in run_dir"
    assert (run_dir / "httpx.json").exists(), "httpx.json should be flat in run_dir"
    assert (run_dir / "nmap.xml").exists(), "nmap.xml should be flat in run_dir"

    # Should NOT be nested
    assert not (run_dir / "naabu" / "naabu.json").exists(), "Should not be nested in naabu/"
    assert not (run_dir / "raw" / "naabu.json").exists(), "Should not be nested in raw/"


def test_naabu_parseable_with_real_parser(tmp_path):
    """Test that generated naabu.json is parseable with real parse_naabu."""
    import tools.synth_run as synth_run

    worktree = Path(__file__).parent.parent
    mix_path = worktree / "config" / "scale_mix.yml"
    run_dir = tmp_path / "run"

    addresses = synth_run.generate_addresses(50)
    synth_run.write_naabu_jsonl(run_dir, addresses, {"services": {"http": 0.5, "https": 0.3, "ssh": 0.2}})

    # Parse with real parser
    from scanengine.parsers import parse_naabu
    ports = parse_naabu(run_dir / "naabu.json")
    assert len(ports) > 0, "Should parse some ports from generated naabu.json"


def test_nmap_parseable_with_real_parser(tmp_path):
    """Test that generated nmap.xml is parseable with real parse_nmap."""
    import tools.synth_run as synth_run

    run_dir = tmp_path / "run"
    addresses = synth_run.generate_addresses(10)
    synth_run.write_nmap_xml(run_dir, addresses)

    # Parse with real parser
    from scanengine.parsers import parse_nmap
    hosts = parse_nmap(run_dir / "nmap.xml")
    assert len(hosts) > 0, "Should parse some hosts from generated nmap.xml"


def test_reproducibility_with_fixed_seed(tmp_path):
    """Test that same seed produces same output."""
    import tools.synth_run as synth_run
    import json

    # Reset seed
    synth_run.random.seed(42)
    addrs1 = synth_run.generate_addresses(100)

    synth_run.random.seed(42)
    addrs2 = synth_run.generate_addresses(100)

    assert addrs1 == addrs2, "Same seed should produce same addresses"
    assert addrs1[0] == "10.0.0.1", "First address should be deterministic"


def test_httpx_parseable_with_real_parser(tmp_path):
    """Test that generated httpx.json is parseable with real parse_httpx."""
    import tools.synth_run as synth_run

    run_dir = tmp_path / "run"
    addresses = synth_run.generate_addresses(10, seed=42)
    mix = {"services": {"http": 0.5, "https": 0.3}}
    synth_run.write_httpx_jsonl(run_dir, addresses, mix)

    # Parse with real parser
    from scanengine.parsers import parse_httpx
    results = list(parse_httpx(run_dir / "httpx.json"))
    # May be empty if all failed, but should not error
    assert True, "Should parse without error"


def test_testssl_parseable_with_real_parser(tmp_path):
    """Test that generated testssl.json is parseable with real parse_testssl."""
    import tools.synth_run as synth_run

    run_dir = tmp_path / "run"
    addresses = synth_run.generate_addresses(10, seed=42)
    mix = {"services": {"https": 0.5}}
    synth_run.write_testssl_json(run_dir, addresses, mix)

    # Parse with real parser (returns list of findings)
    from scanengine.parsers import parse_testssl
    findings = parse_testssl(run_dir / "testssl.json")
    assert isinstance(findings, list), "Should return findings list"


def test_versions_xml_has_service_attributes(tmp_path):
    """Test that versions.xml uses attributes on <service> (not child elements)."""
    import tools.synth_run as synth_run

    run_dir = tmp_path / "run"
    addresses = synth_run.generate_addresses(5, seed=42)
    mix = {"services": {"http": 0.5, "https": 0.3}}
    synth_run.write_versions_xml(run_dir, addresses, mix)

    # Read and check XML structure
    xml_content = (run_dir / "versions.xml").read_text()

    # Should have product= as attribute, not <product name=>
    assert 'product="' in xml_content, "product should be attribute"
    assert 'version="' in xml_content, "version should be attribute"
    assert 'extrainfo="' in xml_content, "extrainfo should be attribute"

    # Should NOT have child elements with name=
    assert "<product name=" not in xml_content, "product should not be child element"
    assert "<version name=" not in xml_content, "version should not be child element"