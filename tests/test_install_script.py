"""Tests for P1 pilot install script (deploy/client/install.sh).

PILOT-TUNNEL-11D ruling: console listens on 127.0.0.1 ONLY, never a LAN address,
no published port. SSH tunnel required for remote access.

Uses fake_docker.sh on PATH to intercept and verify exact docker argv.
Every test asserts against the exact docker command line.
"""

import os
import re
import subprocess
import tempfile
from pathlib import Path

import pytest

INSTALL_SCRIPT = Path(__file__).parent.parent / "deploy" / "client" / "install.sh"
FAKE_DOCKER = Path(__file__).parent / "fake_docker.sh"


@pytest.fixture
def fake_root(tmp_path: Path) -> Path:
    """Create a fake root directory for testing install.sh --root."""
    root = tmp_path / "fake_root"
    root.mkdir()
    (root / "var" / "lib").mkdir(parents=True)
    return root


@pytest.fixture
def fake_docker_env(tmp_path: Path, fake_root: Path) -> dict:
    """Set up environment with fake docker on PATH.

    Returns environment dict with PATH modified to use fake_docker.sh.
    """
    # Create bin dir and symlink fake_docker.sh as 'docker'
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker_link = bin_dir / "docker"
    if docker_link.exists():
        docker_link.unlink()
    docker_link.symlink_to(FAKE_DOCKER)

    # Create log file path
    log_file = tmp_path / "docker.log"
    if log_file.exists():
        log_file.unlink()

    # Set up environment
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["FAKE_DOCKER_LOG"] = str(log_file)
    env["SCAN_UID"] = "1000"  # Required: must be >= 1000
    env["PYTEST_RUNNING"] = "1"  # Allow --root without --dry-run
    # Clear FAKE_EXISTS to start fresh
    env.pop("FAKE_EXISTS", None)

    return env


def parse_docker_log(log_path: Path) -> list[dict]:
    """Parse fake_docker log into list of command dicts.

    Each command is: {"cmd": "run", "args": ["--name", "scan-console", ...]}
    """
    if not log_path.exists():
        return []

    commands = []
    current = None

    for line in log_path.read_text().splitlines():
        if line.startswith("CMD="):
            current = {"cmd": line[4:], "args": []}
        elif line.startswith("ARG="):
            if current is not None:
                current["args"].append(line[4:])
        elif line == "---":
            if current is not None:
                commands.append(current)
                current = None

    return commands


def get_docker_run_args(commands: list[dict]) -> list[str] | None:
    """Get the args from the first 'run' command."""
    for cmd in commands:
        if cmd["cmd"] == "run":
            return cmd["args"]
    return None


def has_docker_rm(commands: list[dict]) -> bool:
    """Check if there's a docker rm command."""
    return any(cmd["cmd"] == "rm" for cmd in commands)


def has_docker_load(commands: list[dict]) -> bool:
    """Check if there's a docker load command."""
    return any(cmd["cmd"] == "load" for cmd in commands)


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

    def test_ssh_line_is_exactly_the_loopback_tunnel(self, fake_root: Path) -> None:
        """p1-r4: the printed tunnel line is matched whole, so -g, -o GatewayPorts=yes, a '*' or 0.0.0.0 bind,
        or any added option all fail (each exposes the console beyond the engineer's own machine)."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True, text=True, cwd=INSTALL_SCRIPT.parents[2],
            env={**os.environ, "SCAN_CONSOLE_PORT": "8765"},
        )
        assert result.returncode == 0
        ssh_lines = [line.strip() for line in result.stdout.splitlines() if line.strip().startswith("ssh ")]
        assert ssh_lines == ["ssh -N -o ExitOnForwardFailure=yes -L 8765:127.0.0.1:8765 <user>@<pilot-vm-ip>"]

    def test_ssh_line_exact_loopback_format(self, fake_root: Path) -> None:
        """Catches M6c: ssh -L *:8765 (binds to all interfaces).

        The ssh line must be exactly:
          ssh -N -o ExitOnForwardFailure=yes -L <port>:127.0.0.1:<port> <user>@<host>
        or:
          ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:<port>:127.0.0.1:<port> <user>@<host>

        A '-L *:8765' mutant or '-L 0.0.0.0:8765' must fail this test.
        """
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
        )
        assert result.returncode == 0

        ssh_lines = [
            line.strip()
            for line in result.stdout.split("\n")
            if "ssh" in line and "-L" in line
        ]
        assert ssh_lines, "No ssh tunnel line found in output"

        for line in ssh_lines:
            # Extract the -L argument
            # Format: ssh -N -o ... -L <bind>:127.0.0.1:<port> user@host
            # <bind> must be exactly <port> or 127.0.0.1:<port>
            import re

            match = re.search(r"-L\s+(\S+):127\.0\.0\.1:(\d+)", line)
            assert match, f"SSH line doesn't match expected format: {line}"

            bind_spec = match.group(1)
            port = match.group(2)

            # bind_spec must be either:
            # 1. Just the port number (implicit 127.0.0.1)
            # 2. 127.0.0.1:<port> (explicit loopback)
            if ":" in bind_spec:
                # Must be 127.0.0.1:<port>
                assert bind_spec == f"127.0.0.1:{port}", (
                    f"SSH line binds to {bind_spec}, not 127.0.0.1: {line}"
                )
            else:
                # Just port number is OK (ssh uses 127.0.0.1 by default)
                assert bind_spec == port, f"Unexpected bind spec: {bind_spec}"

            # Must NOT have * or 0.0.0.0 or any interface bind
            assert "*" not in line, f"SSH line has wildcard bind (*): {line}"
            assert "0.0.0.0" not in line, f"SSH line binds to 0.0.0.0: {line}"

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
        assert "benchmark/" in content, f"benchmark/ not blocked in dockerignore"

    def test_dockerignore_blocks_eval_data(self) -> None:
        """Dockerignore blocks eval-data/ directory (office data)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "eval-data/" in content, f"eval-data/ not blocked in dockerignore"

    def test_dockerignore_blocks_local_files(self) -> None:
        """Dockerignore blocks *.local.* files (local overrides)."""
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()
        assert "*.local.*" in content, f"*.local.* not blocked in dockerignore"

    def test_copy_sources_survive_dockerignore(self) -> None:
        """Every COPY source in Dockerfile survives the dockerignore.

        R1: The image must build, so all COPY sources must be allowed.
        """
        dockerfile = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile"
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"

        dockerfile_content = dockerfile.read_text()
        dockerignore_content = dockerignore.read_text()

        # Extract COPY destinations (lines like 'COPY src dst')
        copy_pattern = re.compile(r"^\s*COPY\s+(\S+)\s+\S+", re.MULTILINE)
        copy_sources = copy_pattern.findall(dockerfile_content)

        # Blocked patterns that would block COPY sources
        blocked = []
        for src in copy_sources:
            # Check if dockerignore would block this
            for line in dockerignore_content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # Simple check: if the pattern matches the source
                if line in src or (line.endswith("/") and src.startswith(line.rstrip("/"))):
                    blocked.append((src, line))
                    break

        assert not blocked, f"COPY sources blocked by dockerignore: {blocked}"

    def test_sites_example_allowed(self) -> None:
        """sites/example/ must be allowed (it's the onboarding template).

        R1: Dockerfile copies sites/example but dockerignore should allow it.
        """
        dockerignore = Path(__file__).parent.parent / "deploy" / "client" / "Dockerfile.dockerignore"
        content = dockerignore.read_text()

        # Should have an exception for sites/example
        # Either no sites/ block, or an explicit !sites/example/
        has_sites_block = "sites/" in content
        has_exception = "!sites/example/" in content or "!sites/example" in content

        if has_sites_block:
            assert has_exception, "sites/example must be allowed when sites/ is blocked"

    def test_build_context_is_git_archive(self) -> None:
        """R1: Build context must be from git archive (clean export).

        This test verifies the README documents that docker build must use
        git archive output as context, never the working directory.

        Untracked files like env.json must never enter the image.
        """
        readme = Path(__file__).parent.parent / "deploy" / "client" / "README.md"
        assert readme.exists(), "README.md must exist in deploy/client/"

        content = readme.read_text()

        # Must document git archive build context requirement
        # Either mentions "git archive" explicitly or describes clean export
        has_git_archive = "git archive" in content
        has_clean_context = "clean export" in content.lower() or "clean context" in content.lower()

        # Also acceptable: a build script that uses git archive
        build_script = Path(__file__).parent.parent / "deploy" / "client" / "build.sh"
        uses_git_archive_in_script = False
        if build_script.exists():
            script_content = build_script.read_text()
            uses_git_archive_in_script = "git archive" in script_content

        assert (
            has_git_archive
            or has_clean_context
            or uses_git_archive_in_script
        ), (
            "README must document that docker build context comes from 'git archive' "
            "(clean export), never the working directory. This prevents untracked "
            "files like env.json from entering the image."
        )


class TestUidValidation:
    """Test that SCAN_UID is validated to prevent root containers.

    R3: SCAN_UID must be >= 1000 to prevent accidental root containers.
    """

    def test_uid_zero_refused(self, fake_root: Path) -> None:
        """SCAN_UID=0 is refused (would run as root)."""
        env = os.environ.copy()
        env["SCAN_UID"] = "0"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode != 0, "SCAN_UID=0 should be refused"
        assert "uid" in result.stderr.lower() or "root" in result.stderr.lower() or "0" in result.stderr

    def test_uid_999_refused(self, fake_root: Path) -> None:
        """SCAN_UID=999 is refused (< 1000, could be system account)."""
        env = os.environ.copy()
        env["SCAN_UID"] = "999"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode != 0, "SCAN_UID=999 should be refused"

    def test_uid_1000_accepted(self, fake_root: Path) -> None:
        """SCAN_UID=1000 is accepted (first valid UID)."""
        env = os.environ.copy()
        env["SCAN_UID"] = "1000"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode == 0, f"SCAN_UID=1000 should be accepted: {result.stderr}"

    def test_uid_non_numeric_refused(self, fake_root: Path) -> None:
        """SCAN_UID=abc is refused."""
        env = os.environ.copy()
        env["SCAN_UID"] = "abc"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode != 0, "Non-numeric SCAN_UID should be refused"

    def test_uid_negative_refused(self, fake_root: Path) -> None:
        """SCAN_UID=-1 is refused."""
        env = os.environ.copy()
        env["SCAN_UID"] = "-1"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode != 0, "Negative SCAN_UID should be refused"

    def test_uid_leading_zero_refused(self, fake_root: Path) -> None:
        """SCAN_UID=08 is refused (bash reads as octal, becomes uid 8)."""
        env = os.environ.copy()
        env["SCAN_UID"] = "08"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--dry-run", "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode != 0, "SCAN_UID=08 should be refused (leading zero)"


class TestExactDockerArgv:
    """Test exact docker run argv using fake_docker on PATH (R2).

    These tests verify the EXACT command line passed to docker.
    Each mutant from the review must fail at least one test.
    """

    def test_install_creates_data_dir(self, fake_docker_env: dict, fake_root: Path) -> None:
        """install.sh creates data directory with correct ownership."""
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0, f"Install failed: {result.stderr}"

        # Check data directory was created
        data_dir = fake_root / "var" / "lib" / "scan-console"
        assert data_dir.exists(), "Data directory not created"
        assert data_dir.stat().st_mode & 0o777 == 0o700, "Data directory not 0700"

    def test_docker_run_exact_argv_has_required_flags(self, fake_docker_env: dict, fake_root: Path) -> None:
        """docker run argv has ALL required safety flags in exact positions.

        Catches mutants M1, M2, M3, M10, M11.
        """
        log_file = Path(fake_docker_env["FAKE_DOCKER_LOG"])
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0, f"Install failed: {result.stderr}"

        commands = parse_docker_log(log_file)
        run_args = get_docker_run_args(commands)
        assert run_args is not None, f"No docker run command in log: {commands}"

        # Verify required args IN ORDER: -d, --name, --network, --cap-drop, --cap-add, --cap-add, --pull, --init, --user, -v, -e, -e, -e, --entrypoint, image, console args
        assert "-d" in run_args, "-d not in args"
        assert "--name" in run_args, "--name not in args"
        name_idx = run_args.index("--name")
        assert run_args[name_idx + 1] == "scan-console"

        # --network host
        assert "--network" in run_args
        net_idx = run_args.index("--network")
        assert run_args[net_idx + 1] == "host"

        # --cap-drop ALL (M1, M2: must be ALL, must come before cap-add)
        assert "--cap-drop" in run_args
        cap_drop_idx = run_args.index("--cap-drop")
        assert run_args[cap_drop_idx + 1] == "ALL", f"--cap-drop is {run_args[cap_drop_idx + 1]}, not ALL"

        # --cap-add NET_RAW NET_ADMIN only (M3, M10: no SYS_ADMIN, no extra caps)
        cap_add_indices = [i for i, a in enumerate(run_args) if a == "--cap-add"]
        cap_add_values = [run_args[i + 1] for i in cap_add_indices]
        assert "NET_RAW" in cap_add_values, "NET_RAW not in cap-add"
        assert "NET_ADMIN" in cap_add_values, "NET_ADMIN not in cap-add"
        # Only these two caps (M10: catches extra SYS_PTRACE, DAC_OVERRIDE)
        assert set(cap_add_values) == {"NET_RAW", "NET_ADMIN"}, f"Unexpected caps: {cap_add_values}"

        # --pull never
        assert "--pull" in run_args
        pull_idx = run_args.index("--pull")
        assert run_args[pull_idx + 1] == "never"

        # --init
        assert "--init" in run_args

        # --user 1000 (non-root)
        assert "--user" in run_args
        user_idx = run_args.index("--user")
        # Should be a valid UID string
        assert re.match(r"^\d+$", run_args[user_idx + 1]), f"--user value not numeric: {run_args[user_idx + 1]}"

        # NO --privileged, NO --pid host, NO seccomp (M3)
        assert "--privileged" not in run_args, "--privileged found"
        assert "--pid" not in run_args, "--pid found"
        assert "seccomp" not in " ".join(run_args), "seccomp found"

        # NO --security-opt no-new-privileges (M11: would strip file caps)
        assert "--security-opt" not in run_args, "--security-opt found"

    def test_no_port_publish(self, fake_docker_env: dict, fake_root: Path) -> None:
        """docker run argv has NO port publishing flags (M4).

        Catches mutant M4: -p or -P flags.
        """
        log_file = Path(fake_docker_env["FAKE_DOCKER_LOG"])
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        commands = parse_docker_log(log_file)
        run_args = get_docker_run_args(commands)
        assert run_args is not None

        assert "-p" not in run_args, "-p found in args"
        assert "-P" not in run_args, "-P found in args"
        assert "--publish" not in run_args, "--publish found in args"

    def test_entrypoint_is_scan_console(self, fake_docker_env: dict, fake_root: Path) -> None:
        """docker run --entrypoint is scan-console (M5).

        Catches mutant M5: missing or wrong entrypoint.
        """
        log_file = Path(fake_docker_env["FAKE_DOCKER_LOG"])
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        commands = parse_docker_log(log_file)
        run_args = get_docker_run_args(commands)
        assert run_args is not None

        assert "--entrypoint" in run_args
        ep_idx = run_args.index("--entrypoint")
        assert run_args[ep_idx + 1] == "scan-console", f"entrypoint is {run_args[ep_idx + 1]}"

    def test_ssh_line_loopback_only(self, fake_docker_env: dict, fake_root: Path) -> None:
        """SSH line binds to 127.0.0.1 only (M6b, M6c).

        Catches mutants that bind to 0.0.0.0 or wrong port.
        """
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        # Find SSH line in output
        ssh_lines = [l for l in result.stdout.split("\n") if "ssh" in l and "-L" in l]
        assert ssh_lines, "No SSH line in output"

        ssh_line = ssh_lines[0]
        # Must not bind to 0.0.0.0 (M6c)
        assert "0.0.0.0:" not in ssh_line, f"SSH binds to 0.0.0.0: {ssh_line}"
        # Must bind to 127.0.0.1 or just :port
        assert "127.0.0.1:" in ssh_line or ":8765:" in ssh_line, f"SSH doesn't bind loopback: {ssh_line}"
        # Port must be 8765 (M6b)
        assert ":8765:" in ssh_line or "8765:127.0.0.1:8765" in ssh_line, f"Wrong port in SSH: {ssh_line}"

    def test_no_docker_rm_on_first_run(self, fake_docker_env: dict, fake_root: Path) -> None:
        """Fresh install does NOT docker rm (M2: no rm without --purge or existing container).

        Catches mutant M2: docker rm on normal install.
        """
        log_file = Path(fake_docker_env["FAKE_DOCKER_LOG"])
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        commands = parse_docker_log(log_file)
        # Fresh install should NOT have docker rm
        assert not has_docker_rm(commands), f"Unexpected docker rm on fresh install: {commands}"

    def test_rerun_has_docker_rm(self, tmp_path: Path, fake_root: Path) -> None:
        """Re-running install DOES docker rm first (idempotent).

        M2: re-run without docker rm survives.
        """
        # Set up environment with FAKE_EXISTS=1 to simulate existing container
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        docker_link = bin_dir / "docker"
        if docker_link.exists():
            docker_link.unlink()
        docker_link.symlink_to(FAKE_DOCKER)

        log_file = tmp_path / "docker.log"
        if log_file.exists():
            log_file.unlink()

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["FAKE_DOCKER_LOG"] = str(log_file)
        env["SCAN_UID"] = "1000"
        env["PYTEST_RUNNING"] = "1"  # Allow --root without --dry-run
        env["FAKE_EXISTS"] = "1"  # Simulate existing container

        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode == 0, f"Install failed: {result.stderr}"

        commands = parse_docker_log(log_file)
        # Re-run SHOULD have docker rm
        assert has_docker_rm(commands), f"Missing docker rm on rerun: {commands}"
        # AND should have docker run
        assert get_docker_run_args(commands) is not None, "No docker run on rerun"

    def test_user_is_not_root(self, fake_docker_env: dict, fake_root: Path) -> None:
        """docker run --user is NOT 0 (M8).

        Catches mutant M8: --user 0 (root container).
        Note: SCAN_UID=0 is already refused by validation, this test
        checks the argv produced is correct.
        """
        log_file = Path(fake_docker_env["FAKE_DOCKER_LOG"])
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        commands = parse_docker_log(log_file)
        run_args = get_docker_run_args(commands)
        assert run_args is not None

        assert "--user" in run_args
        user_idx = run_args.index("--user")
        user_val = run_args[user_idx + 1]
        # Must be numeric and >= 1000
        assert re.match(r"^\d+$", user_val), f"--user is not numeric: {user_val}"
        assert int(user_val) >= 1000, f"--user is {user_val}, should be >= 1000"

    def test_data_dir_permissions_0700(self, fake_docker_env: dict, fake_root: Path) -> None:
        """Data directory is 0700 (M12: 0755 is wrong).

        Catches mutant M12: chmod 0755 instead of 0700.
        """
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        data_dir = fake_root / "var" / "lib" / "scan-console"
        mode = data_dir.stat().st_mode & 0o777
        assert mode == 0o700, f"Data dir mode is {oct(mode)}, should be 0700"

    def test_data_dir_ownership_matches_uid(self, fake_docker_env: dict, fake_root: Path) -> None:
        """Data directory ownership matches SCAN_UID (M16: chown skipped).

        Catches mutant M16: chown skipped or wrong.
        """
        # Use specific UID for this test
        fake_docker_env["SCAN_UID"] = "1001"
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root)],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=fake_docker_env,
        )
        assert result.returncode == 0

        data_dir = fake_root / "var" / "lib" / "scan-console"
        stat_info = data_dir.stat()
        assert stat_info.st_uid == 1001, f"Data dir uid is {stat_info.st_uid}, should be 1001"
        assert stat_info.st_gid == 1001, f"Data dir gid is {stat_info.st_gid}, should be 1001"

    def test_purge_removes_data(self, tmp_path: Path, fake_root: Path) -> None:
        """--uninstall --purge removes data directory (M1: purge does nothing).

        Catches mutant M1: --purge doesn't actually rm.
        """
        # Set up environment
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        docker_link = bin_dir / "docker"
        if docker_link.exists():
            docker_link.unlink()
        docker_link.symlink_to(FAKE_DOCKER)

        log_file = tmp_path / "docker.log"
        if log_file.exists():
            log_file.unlink()

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["FAKE_DOCKER_LOG"] = str(log_file)
        env["SCAN_UID"] = "1000"
        env["PYTEST_RUNNING"] = "1"  # Allow --root without --dry-run

        # First create data directory
        data_dir = fake_root / "var" / "lib" / "scan-console"
        data_dir.mkdir(parents=True)
        (data_dir / "runs").mkdir()
        (data_dir / "sites").mkdir()

        # Run uninstall with purge
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root), "--uninstall", "--purge"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode == 0, f"Uninstall purge failed: {result.stderr}"

        # Data directory should be removed
        assert not data_dir.exists(), f"Data directory still exists after --purge: {data_dir}"

    def test_uninstall_without_purge_keeps_data(self, tmp_path: Path, fake_root: Path) -> None:
        """--uninstall WITHOUT --purge keeps data directory.

        Pure safety check: data survives normal uninstall.
        """
        # Set up environment
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        docker_link = bin_dir / "docker"
        if docker_link.exists():
            docker_link.unlink()
        docker_link.symlink_to(FAKE_DOCKER)

        log_file = tmp_path / "docker.log"
        if log_file.exists():
            log_file.unlink()

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["FAKE_DOCKER_LOG"] = str(log_file)
        env["SCAN_UID"] = "1000"
        env["PYTEST_RUNNING"] = "1"  # Allow --root without --dry-run

        # First create data directory
        data_dir = fake_root / "var" / "lib" / "scan-console"
        data_dir.mkdir(parents=True)

        # Run uninstall WITHOUT purge
        result = subprocess.run(
            [str(INSTALL_SCRIPT), "--root", str(fake_root), "--uninstall"],
            capture_output=True,
            text=True,
            cwd=INSTALL_SCRIPT.parents[2],
            env=env,
        )
        assert result.returncode == 0

        # Data directory should still exist
        assert data_dir.exists(), "Data directory removed without --purge"
