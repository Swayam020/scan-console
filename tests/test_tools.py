import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanengine import tools


def make_exe(directory, name):
    path = directory / name
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def test_inventory_finds_binaries_in_search_path(tmp_path):
    make_exe(tmp_path, "nmap")
    make_exe(tmp_path, "testssl.sh")
    infos = tools.inventory(search=str(tmp_path))
    assert infos["nmap"].path == str(tmp_path / "nmap")
    assert infos["testssl"].path == str(tmp_path / "testssl.sh")   # alternate binary name
    assert infos["nuclei"].path is None


def test_only_raw_socket_tools_can_be_privileged(tmp_path):
    make_exe(tmp_path, "nuclei")
    assert tools.inventory(search=str(tmp_path))["nuclei"].privileged is False


def test_paths_drops_missing(tmp_path):
    make_exe(tmp_path, "nmap")
    assert tools.paths(tools.inventory(search=str(tmp_path))) == {"nmap": str(tmp_path / "nmap")}


# --- version probes (M4: the report says which tool built it) ---------------------
# Every argv here is fixed and local, and the ProjectDiscovery tools get -duc so a probe can
# never reach the update server; a fake run() stands in for subprocess.run throughout.

def recorder(stdout="", stderr=""):
    """A subprocess.run stand-in: returns the given output and records (argv, kwargs)."""
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(stdout=stdout, stderr=stderr)
    return run, calls


def test_version_argv_is_fixed_local_and_capped():
    run, calls = recorder("Nmap version 7.95 ( https://nmap.org )\n")
    assert tools.version("nmap", "/usr/bin/nmap", run=run) == "7.95"
    argv, kwargs = calls[0]
    assert argv == ["/usr/bin/nmap", "--version"]
    assert kwargs["capture_output"] is True and kwargs["text"] is True
    assert kwargs["timeout"] == 10 and kwargs["stdin"] is subprocess.DEVNULL


def test_version_reads_the_number_from_the_line_that_names_the_tool():
    run, calls = recorder("", "[INF] Nuclei Engine Version: v3.4.10\n")   # nuclei writes to stderr
    assert tools.version("nuclei", "/usr/bin/nuclei", run=run) == "3.4.10"   # the "v" is dropped
    assert calls[0][0][:2] == ["/usr/bin/nuclei", "-version"]
    assert "-duc" in calls[0][0]                 # no update check: a probe must not use the network


def test_version_falls_back_to_the_first_number_when_no_line_names_the_tool():
    run, _ = recorder("Go version: go1.23.4\n")
    assert tools.version("httpx", "/usr/bin/httpx", run=run) == "1.23.4"


def test_version_is_none_for_output_with_no_number_at_all():
    run, _ = recorder("complete garbage, no version in it\n")
    assert tools.version("httpx", "/usr/bin/httpx", run=run) is None


def test_version_is_none_when_the_probe_times_out():
    def run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 10)
    assert tools.version("nmap", "/usr/bin/nmap", run=run) is None


def test_version_is_none_when_the_tool_cannot_be_run():
    def run(cmd, **kwargs):
        raise OSError("Permission denied")
    assert tools.version("nmap", "/usr/bin/nmap", run=run) is None


def test_every_version_argv_names_a_binary_the_engine_knows():
    assert set(tools.VERSION_ARGS) <= set(tools.BINARIES)


def test_every_known_tool_has_a_version_argv():
    assert set(tools.VERSION_ARGS) == set(tools.BINARIES)


@pytest.mark.parametrize("name", ["nuclei", "naabu", "httpx"])
def test_projectdiscovery_version_probes_skip_the_update_check(name):
    assert "-duc" in tools.VERSION_ARGS[name]   # without it the probe reaches the update server


def test_inventory_runs_no_binary_unless_asked_to_probe(tmp_path, monkeypatch):
    # the console reads the inventory on every page view; it must never execute a scanning tool
    make_exe(tmp_path, "nmap")
    def boom(*a, **kw):
        raise AssertionError("version probed")
    monkeypatch.setattr(tools, "version", boom)
    infos = tools.inventory(search=str(tmp_path))
    assert infos["nmap"].path and infos["nmap"].version is None


def test_inventory_records_the_version_of_a_found_tool_only(tmp_path, monkeypatch):
    make_exe(tmp_path, "nmap")
    monkeypatch.setattr(tools, "version", lambda name, path, **kw: "7.95")
    infos = tools.inventory(search=str(tmp_path), probe=True)
    assert infos["nmap"].version == "7.95"
    assert infos["nuclei"].version is None       # not found: probed never, version never


def test_stage_tools_is_exactly_what_the_stages_call():
    # the dashboard warns only about these; a stage gaining a tool must update the set
    called = set()
    for f in Path(tools.__file__).parent.joinpath("stages").glob("*.py"):
        called |= set(re.findall(r'guard\.call\(\s*"([^"]+)"', f.read_text(encoding="utf-8")))
    assert called and set(tools.STAGE_TOOLS) == called
