"""Tests for P1 pilot install script (deploy/client/install.sh).

PILOT-TUNNEL-11D ruling: console listens on 127.0.0.1 ONLY, never a LAN address,
no published port. SSH tunnel required for remote access.
"""

import subprocess
import tempfile
from pathlib import Path

import pytest

# Path to the install script (relative to repo root)
INSTALL_SCRIPT = Path(__file__).parent.parent / "deploy" / "client" / "install.sh"


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    """Create a fake root directory for testing install.sh --root."""
    root = tmp_path / "fake_root"
    root.mkdir()
    (root / "var" / "lib").mkdir(parents=True)
    return root


class TestDryRunOutput:
    """Test that --dry-run prints correct docker run command."""

    def test_dry_run_prints_docker_run_without_privileged(self):
        """install.sh --dry-run prints docker run line, no --privileged."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        output = result.stdout
        # Safety-critical: never --privileged
        assert "--privileged" not in output
        # Safety-critical: no published ports (PILOT-TUNNEL-11D)
        # Check for port publishing: -p <port> or -p=<port> or --publish
        # Note: mkdir -p contains "-p " but that's not port publishing
        import re
        # Match -p followed by port number or host:port pattern
        assert not re.search(r"-p\s+\d+[:/]", output), "port publish flag found"
        assert not re.search(r"-p\s+\S+:\d+", output), "port publish flag found"
        assert "--publish" not in output
        # Required flags
        assert "--network host" in output
        assert "--cap-add NET_RAW" in output
        assert "--cap-add NET_ADMIN" in output
        assert "--restart unless-stopped" in output

    def test_console_bind_is_loopback(self):
        """Container starts bound to 127.0.0.1, no --lan flag."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        output = result.stdout
        # No --lan or --host overrides (PILOT-TUNNEL-11D)
        assert "--lan" not in output
        assert "--host 0.0.0.0" not in output
        assert "--host=0.0.0.0" not in output


class TestLanArgumentRefusal:
    """Test that --lan argument is refused per PILOT-TUNNEL-11D."""

    def test_refuses_lan_argument(self):
        """install.sh with --lan exits non-zero with error message."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--lan", "192.0.2.1"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode != 0
        # Must mention LAN or PILOT-TUNNEL in error
        stderr_lower = result.stderr.lower()
        assert "lan" in stderr_lower or "pilot-tunnel" in stderr_lower

    def test_refuses_lan_without_value(self):
        """install.sh with --lan (no value) still exits non-zero."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--lan"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        # Should either error on missing value or refuse the flag
        assert result.returncode != 0


class TestIdempotentRerun:
    """Test that re-running install.sh is idempotent."""

    def test_idempotent_rerun(self, fake_root: Path):
        """Running install.sh twice succeeds without creating duplicate containers."""
        # First run
        result1 = subprocess.run(
            [
                str(INSTALL_SCRIPT),
                "--root",
                str(fake_root),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        # Second run
        result2 = subprocess.run(
            [
                str(INSTALL_SCRIPT),
                "--root",
                str(fake_root),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result1.returncode == 0
        assert result2.returncode == 0


class TestUninstall:
    """Test uninstall behavior."""

    def test_uninstall_keeps_data_volume(self, fake_root: Path):
        """install.sh --uninstall leaves /var/lib/scan-console unless --purge."""
        # Setup: create fake data
        data_dir = fake_root / "var" / "lib" / "scan-console"
        sites_dir = data_dir / "sites"
        sites_dir.mkdir(parents=True)
        (sites_dir / "test.txt").write_text("data")

        result = subprocess.run(
            [
                str(INSTALL_SCRIPT),
                "--uninstall",
                "--root",
                str(fake_root),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Without --purge, the data directory should not be removed
        # (in dry-run, we check that rm -rf of data dir is not in output)
        output = result.stdout
        # Should not contain recursive remove of data dir
        assert "rm -rf" not in output or "scan-console" not in output

    def test_uninstall_purge_removes_data(self, fake_root: Path):
        """install.sh --uninstall --purge removes /var/lib/scan-console."""
        result = subprocess.run(
            [
                str(INSTALL_SCRIPT),
                "--uninstall",
                "--purge",
                "--root",
                str(fake_root),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # --purge should remove the data directory
        output = result.stdout
        # Should contain reference to removing the data dir
        assert "rm -rf" in output or "scan-console" in output


class TestTunnelOutput:
    """Test that install.sh prints SSH tunnel instructions."""

    def test_prints_ssh_tunnel_line(self):
        """install.sh prints ssh -L tunnel instructions."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        output = result.stdout
        # Must include ssh -L instruction
        assert "ssh -L" in output
        # Must include the local URL
        assert "127.0.0.1:" in output
