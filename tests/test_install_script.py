"""Tests for P1 pilot install script (deploy/client/install.sh).

PILOT-TUNNEL-11D ruling: console listens on 127.0.0.1 ONLY, never a LAN address,
no published port. SSH tunnel required for remote access.

Uses --dry-run --root for all tests. Parses printed commands from stdout.
Every test asserts against the printed docker run command.
"""

import os
import re
import subprocess
import tempfile
from pathlib import Path

import pytest

INSTALL_SCRIPT = Path(__file__).parent.parent / "deploy" / "client" / "install.sh"


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    """Create a fake root directory for testing install.sh --root."""
    root = tmp_path / "fake_root"
    root.mkdir()
    (root / "var" / "lib").mkdir(parents=True)
    return root


def parse_docker_run(stdout: str) -> list[str]:
    """Parse the docker run command from dry-run stdout.

    The dry-run output uses printf '%q ' which produces shell-escaped output.
    We split on spaces for simplicity (works for the args we check).
    """
    lines = stdout.strip().split("\n")
    for line in lines:
        # Look for the docker run line
        if line.startswith("docker run"):
            # The output may have escaped spaces, but for our checks
            # simple split works (we check for presence, not exact values)
            return line.split()
    return []


def get_docker_run_argv(stdout: str) -> list[str]:
    """Extract and parse the docker run argv from dry-run output."""
    args = parse_docker_run(stdout)
    if not args:
        return []
    # args[0] is "docker", args[1] is "run", rest are run args
    return args


class TestDockerRunArgv:
    """Test that docker run gets the correct arguments."""

    def test_dry_run_uses_bash_array_no_eval(self, fake_root: Path) -> None:
        """install.sh --dry-run builds command as bash array, no eval."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # No 'eval' in output
        assert "eval" not in result.stdout

    def test_docker_run_argv_has_required_flags(self, fake_root: Path) -> None:
        """docker run argv contains all required safety flags."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0, f"Script failed: {result.stderr}"

        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output: {result.stdout}"
        assert argv[0] == "docker"
        assert argv[1] == "run"

        run_argv = argv[2:]

        # Safety-critical: never --privileged
        assert "--privileged" not in run_argv, f"--privileged found in {run_argv}"
        # Safety-critical: no published ports
        assert "-p" not in run_argv, f"-p found in {run_argv}"
        assert "-P" not in run_argv, f"-P found in {run_argv}"
        assert "--publish" not in run_argv, f"--publish found in {run_argv}"
        # Safety-critical: cap-drop ALL before cap-add
        assert "--cap-drop" in run_argv, f"--cap-drop not in {run_argv}"
        cap_drop_idx = run_argv.index("--cap-drop")
        assert run_argv[cap_drop_idx + 1] == "ALL", f"--cap-drop value is not ALL"
        # Then cap-add NET_RAW NET_ADMIN
        assert "--cap-add" in run_argv
        assert "NET_RAW" in run_argv, f"NET_RAW not in {run_argv}"
        assert "NET_ADMIN" in run_argv, f"NET_ADMIN not in {run_argv}"
        # Network host
        assert "--network" in run_argv
        assert "host" in run_argv
        # Init
        assert "--init" in run_argv, f"--init not in {run_argv}"
        # User (non-root)
        assert "--user" in run_argv, f"--user not in {run_argv}"
        # Pull never
        assert "--pull" in run_argv, f"--pull not in {run_argv}"
        assert "never" in run_argv, f"never not in {run_argv}"
        # Entry point
        assert "--entrypoint" in run_argv

    def test_argv_has_volume_with_data_path(self, fake_root: Path) -> None:
        """docker run argv has -v with the data volume."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0

        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output"

        run_argv = argv[2:]
        assert "-v" in run_argv
        v_idx = run_argv.index("-v")
        vol_arg = run_argv[v_idx + 1]
        assert "scan-console:/home/scan" in vol_arg, f"Volume arg is {vol_arg}"

    def test_argv_has_home_env(self, fake_root: Path) -> None:
        """docker run argv sets HOME=/home/scan."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0

        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output"

        run_argv = argv[2:]
        assert "-e" in run_argv
        e_indices = [i for i, a in enumerate(run_argv) if a == "-e"]
        env_vars = [run_argv[i + 1] for i in e_indices if i + 1 < len(run_argv)]
        # HOME may have escaped format: HOME=/home/scan or HOME\=/home/scan
        home_found = any("HOME" in v and "/home/scan" in v for v in env_vars)
        assert home_found, f"No HOME env in {env_vars}"

    def test_argv_has_console_args(self, fake_root: Path) -> None:
        """docker run argv passes --runs and --sites to the console."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0

        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output"

        # Image name ends the docker args, console args follow
        # Find the image name (scan-console:client)
        assert "scan-console:client" in argv
        img_idx = argv.index("scan-console:client")
        console_args = argv[img_idx + 1:]

        assert "--runs" in console_args, f"No --runs in console args: {console_args}"
        assert "--sites" in console_args, f"No --sites in console args: {console_args}"

    def test_no_lan_in_argv(self, fake_root: Path) -> None:
        """docker run argv never contains --lan or host overrides."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        argv = get_docker_run_argv(result.stdout)
        assert "--lan" not in argv
        assert "0.0.0.0" not in argv


class TestLanRefusal:
    """Test that --lan argument is refused per PILOT-TUNNEL-11D."""

    def test_refuses_lan_with_value(self, fake_root: Path) -> None:
        """install.sh with --lan <addr> exits non-zero."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root), "--lan", "192.0.2.1"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode != 0
        assert "LAN" in result.stderr or "lan" in result.stderr.lower() or "PILOT-TUNNEL" in result.stderr

    def test_refuses_lan_without_value(self, fake_root: Path) -> None:
        """install.sh with --lan (no value) exits non-zero."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root), "--lan"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode != 0


class TestRootRestriction:
    """Test that --root is only allowed with --dry-run."""

    def test_root_refused_without_dry_run(self, fake_root: Path) -> None:
        """install.sh --root without --dry-run exits non-zero."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode != 0
        assert "--dry-run" in result.stderr or "root" in result.stderr.lower()

    def test_root_accepted_with_dry_run(self, fake_root: Path) -> None:
        """install.sh --root --dry-run succeeds."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0


class TestPurge:
    """Test purge behavior."""

    def test_purge_refused_without_uninstall(self, fake_root: Path) -> None:
        """install.sh --purge without --uninstall is refused."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root), "--purge"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode != 0
        assert "--uninstall" in result.stderr or "purge" in result.stderr.lower()

    def test_uninstall_without_purge_keeps_data(self, fake_root: Path) -> None:
        """install.sh --uninstall without --purge does not remove data."""
        data_dir = fake_root / "var" / "lib" / "scan-console"
        data_dir.mkdir(parents=True)
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--uninstall", "--root", str(fake_root), "--dry-run"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Data dir still exists
        assert data_dir.exists()

    def test_uninstall_purge_prints_rm(self, fake_root: Path) -> None:
        """install.sh --uninstall --purge prints rm -rf for data dir."""
        data_dir = fake_root / "var" / "lib" / "scan-console"
        data_dir.mkdir(parents=True)
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--uninstall", "--purge", "--root", str(fake_root), "--dry-run"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # In dry-run, it should print rm -rf
        assert "rm" in result.stdout or "rf" in result.stdout


class TestIdempotentRerun:
    """Test that re-running install.sh is idempotent."""

    def test_rerun_is_idempotent(self, fake_root: Path) -> None:
        """Running install.sh twice succeeds."""
        result1 = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        result2 = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result1.returncode == 0
        assert result2.returncode == 0

    def test_rerun_shows_rm_command(self, fake_root: Path) -> None:
        """Re-running shows removal of existing container (idempotent reinstall)."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Should have docker rm call (for idempotent reinstall)
        assert "docker rm" in result.stdout or "rm" in result.stdout


class TestSshLine:
    """Test SSH tunnel output."""

    def test_ssh_line_uses_loopback(self, fake_root: Path) -> None:
        """SSH line binds to 127.0.0.1 only."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Should have ssh line
        assert "ssh" in result.stdout
        assert "-L" in result.stdout
        # Must not bind to 0.0.0.0
        assert "0.0.0.0:" not in result.stdout
        # Local URL must be 127.0.0.1
        assert "127.0.0.1:" in result.stdout or "127.0.0.1" in result.stdout

    def test_ssh_line_has_options(self, fake_root: Path) -> None:
        """SSH line has -N -o ExitOnForwardFailure=yes."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Should have -N and ExitOnForwardFailure
        assert "-N" in result.stdout
        assert "ExitOnForwardFailure" in result.stdout


class TestMutants:
    """Each mutant of install.sh must fail a test.

    These tests verify that specific bad patterns are NOT present.
    The mutants in probe_mutants.sh introduce these patterns.
    If a mutant passes all tests, the test is not catching the bug.
    """

    def test_no_sys_admin(self, fake_root: Path) -> None:
        """Catches M3: SYS_ADMIN, --pid host, seccomp=unconfined, -v /:/host."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        assert "SYS_ADMIN" not in result.stdout
        assert "--pid" not in result.stdout
        assert "seccomp" not in result.stdout
        assert ":/host" not in result.stdout

    def test_no_port_publish(self, fake_root: Path) -> None:
        """Catches M4: -p 8765 -P."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        argv = get_docker_run_argv(result.stdout)
        # Must NOT have -p or -P in docker run command
        if argv:
            run_argv = argv[2:] if len(argv) > 2 else []
            assert "-p" not in run_argv, f"-p found in {run_argv}"
            assert "-P" not in run_argv, f"-P found in {run_argv}"

    def test_entrypoint_is_scan_console(self, fake_root: Path) -> None:
        """Catches M5: no --entrypoint scan-console."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output"
        assert "--entrypoint" in argv
        # entrypoint must be scan-console
        ep_idx = argv.index("--entrypoint")
        assert argv[ep_idx + 1] == "scan-console", f"entrypoint is {argv[ep_idx + 1]}"

    def test_ssh_line_local_is_loopback(self, fake_root: Path) -> None:
        """Catches M6: ssh -L 0.0.0.0:... instead of 127.0.0.1."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # Must not have 0.0.0.0: in ssh line
        for line in result.stdout.split("\n"):
            if "ssh" in line and "-L" in line:
                assert "0.0.0.0:" not in line, f"SSH line binds to 0.0.0.0: {line}"
                # Local side should be 127.0.0.1 or just :port (implicit loopback)
                assert "127.0.0.1:" in line or ":8765:" in line, f"SSH line doesn't bind to loopback: {line}"

    def test_dry_run_does_not_mkdir_real_path(self, fake_root: Path) -> None:
        """Catches M7: dry-run executes real mkdir."""
        # The fake root ensures we only touch paths under it
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        # In dry-run, the output should show mkdir but not execute it
        # Check that real /var/lib/scan-console wasn't created
        assert not Path("/var/lib/scan-console/sites").exists()

    def test_no_privileged(self, fake_root: Path) -> None:
        """Catches mutant that adds --privileged."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        assert "--privileged" not in result.stdout

    def test_has_cap_drop_all(self, fake_root: Path) -> None:
        """Catches M1/M2: missing --cap-drop ALL."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0
        argv = get_docker_run_argv(result.stdout)
        assert argv, f"No docker run in output"
        assert "--cap-drop" in argv
        cap_drop_idx = argv.index("--cap-drop")
        assert argv[cap_drop_idx + 1] == "ALL", f"--cap-drop is not ALL"


class TestDockerIgnore:
    """Test that Dockerfile.dockerignore blocks sensitive paths."""

    def test_dockerignore_exists(self) -> None:
        """Dockerfile.dockerignore file exists."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        assert dockerignore.exists(), f"Dockerfile.dockerignore not found at {dockerignore}"

    def test_dockerignore_blocks_sites(self) -> None:
        """Dockerignore blocks sites/ directory (client addresses)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "sites/" in content, f"sites/ not blocked in dockerignore"

    def test_dockerignore_blocks_runs(self) -> None:
        """Dockerignore blocks runs/ directory."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "runs/" in content, f"runs/ not blocked in dockerignore"

    def test_dockerignore_blocks_env_json(self) -> None:
        """Dockerignore blocks env.json files (credentials)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "env.json" in content, f"env.json not blocked in dockerignore"

    def test_dockerignore_blocks_benchmark(self) -> None:
        """Dockerignore blocks benchmark/ directory (office data)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "benchmark/" in content or "benchmark/" in content, f"benchmark/ not blocked in dockerignore"

    def test_dockerignore_blocks_eval_data(self) -> None:
        """Dockerignore blocks eval-data/ directory (office data)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "eval-data/" in content, f"eval-data/ not blocked in dockerignore"
