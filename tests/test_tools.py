import os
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


# --- cap_net_raw (audit 10: getcap echoes the path, so only its capability field decides) ------

def getcap(out):
    """A getcap stand-in: a subprocess.run that prints exactly this and nothing else."""
    def run(cmd, **kwargs):
        assert cmd[0] == "getcap" and kwargs["timeout"] == 5
        return SimpleNamespace(stdout=out, stderr="")
    return run


@pytest.fixture
def not_root(monkeypatch):
    """The euid check is real code too: these tests are about what getcap said, not about who ran."""
    monkeypatch.setattr(tools.os, "geteuid", lambda: 1000)


@pytest.mark.parametrize("out", ["/usr/bin/nmap cap_net_raw=ep\n",                  # current
                                 "/usr/bin/nmap = cap_net_raw+ep\n",                 # older format
                                 "/usr/bin/nmap cap_net_raw,cap_net_bind_service=ep\n",
                                 "/usr/bin/nmap = cap_net_raw,cap_net_admin+eip\n"])
def test_getcap_granting_cap_net_raw_effective_and_permitted_is_privileged(out, not_root):
    assert tools.has_raw_caps("/usr/bin/nmap", run=getcap(out)) is True


@pytest.mark.parametrize("out", [
    "/opt/cap_net_raw/nmap\n",                            # the trap: the words are the path only
    "/opt/cap_net_raw/nmap cap_net_bind_service=ep\n",    # a real cap, but not that one
    "/opt/cap_net_raw/nmap cap_net_raw=i\n",        # inherited only: unusable once exec'd
    "/opt/cap_net_raw/nmap cap_net_raw=ei\n",       # effective and inheritable, but not permitted
    "",                                                     # getcap said nothing: nothing is capped
])
def test_a_path_holding_cap_net_raw_is_not_privilege(out, not_root):
    assert tools.has_raw_caps("/opt/cap_net_raw/nmap", run=getcap(out)) is False


def test_a_path_with_a_blank_cannot_grant_itself_the_capability(not_root):
    """The path is cut off by its length: "/opt/x cap_net_raw=ep/nmap" holds the words of a grant."""
    path = "/opt/x cap_net_raw=ep/nmap"
    assert tools.has_raw_caps(path, run=getcap(path + "\n")) is False
    assert tools.has_raw_caps(path, run=getcap(path + " cap_net_raw=ep\n")) is True


def test_root_is_privileged_without_asking_getcap(monkeypatch):
    monkeypatch.setattr(tools.os, "geteuid", lambda: 0)
    def never(cmd, **kwargs):
        raise AssertionError("getcap run as root")
    assert tools.has_raw_caps("/usr/bin/nmap", run=never) is True


@pytest.mark.parametrize("exc", [OSError("getcap: not found"),
                                 subprocess.TimeoutExpired(["getcap"], 5)])
def test_a_getcap_that_cannot_run_is_no_privilege(exc, not_root):
    def run(cmd, **kwargs):
        raise exc
    assert tools.has_raw_caps("/usr/bin/nmap", run=run) is False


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


@pytest.mark.parametrize("name", ["nuclei", "httpx", "naabu", "testssl", "nmap"])
def test_a_version_probe_starts_without_a_phone_home_variable(name, monkeypatch):
    """NEXT 91 N1 (env-strip review MAJOR-1): the version probes run on every scan, at the console's
    launch gate and in doctor, so they get the same scrubbed environment as a scan call."""
    for var in ("PDCP_API_KEY", "PDCP_SOMETHING_NEW", "ENABLE_CLOUD_UPLOAD", "PHONE_OUT",
                "GITHUB_TEMPLATE_REPO", "NUCLEI_CONFIG_DIR"):
        monkeypatch.setenv(var, "x")
    monkeypatch.setenv("KEEP_ME", "yes")
    run, calls = recorder("")
    tools.version(name, f"/usr/bin/{name}", run=run)
    env = calls[0][1]["env"]
    assert not [v for v in env if v.startswith("PDCP_") or v in tools.PHONE_HOME_NAMES], sorted(env)
    assert tools.PHONE_HOME_NAMES == {      # the whole list, so dropping any one name fails here
        "ENABLE_CLOUD_UPLOAD", "ENABLE_CLOUD_UPLOADS", "PHONE_OUT", "GITHUB_TEMPLATE_REPO", "GITLAB_SERVER_URL",
        "GITLAB_REPOSITORY_IDS", "AWS_TEMPLATE_BUCKET", "AZURE_CONTAINER_NAME", "NUCLEI_CONFIG_DIR"}
    assert tools.PHONE_HOME_PREFIXES == ("PDCP_",)
    assert env["KEEP_ME"] == "yes" and env["PATH"] == os.environ["PATH"]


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
    assert set(tools.VERSION_ARGS) <= set(tools.BINARIES) | set(tools.SCRIPT_TOOLS)


def test_every_known_tool_has_a_version_argv():
    assert set(tools.VERSION_ARGS) == set(tools.BINARIES) | set(tools.SCRIPT_TOOLS)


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
    monkeypatch.setattr(tools, "identity_check", lambda name, path, **kw: tools.Identity.CONFIRMED)
    infos = tools.inventory(search=str(tmp_path), probe=True)
    assert infos["nmap"].version == "7.95"
    assert infos["nuclei"].version is None       # not found: probed never, version never


def test_stage_tools_is_exactly_what_the_stages_call():
    # the dashboard warns only about these; a stage gaining a tool must update the set
    called = set()
    for f in Path(tools.__file__).parent.joinpath("stages").glob("*.py"):
        called |= set(re.findall(r'guard\.call\(\s*"([^"]+)"', f.read_text(encoding="utf-8")))
    called = {tools.TOOL_ALIASES.get(name, name) for name in called}   # testssl-mass is testssl
    assert called and set(tools.STAGE_TOOLS) == called


# --- the reader's interpreter (Task 6): no binary of its own, only the python that has impacket

def test_find_impacket_python_uses_the_deployments_override(monkeypatch, tmp_path):
    python = make_exe(tmp_path, "python")
    monkeypatch.setenv("SCAN_IMPACKET_PYTHON", str(python))
    assert tools.find_impacket_python(search=str(tmp_path / "nothing-here")) == str(python)


def test_find_impacket_python_refuses_a_shell_override(monkeypatch, tmp_path):
    """nit 3 holds for the deployment's override too: an executable named `bash` is never the
    reader's interpreter, whatever the environment says."""
    shell = make_exe(tmp_path, "bash")
    monkeypatch.setenv("SCAN_IMPACKET_PYTHON", str(shell))
    assert tools.find_impacket_python(search=str(tmp_path / "nothing-here")) is None


def test_find_impacket_python_reads_the_nxc_shebang(tmp_path):
    """NetExec's tool environment is the one that carries impacket: the reader runs under the exact
    interpreter its `nxc` names, with no argv after it."""
    python = make_exe(tmp_path, "python")
    nxc = make_exe(tmp_path, "nxc")
    nxc.write_text(f"#!{python}\n", encoding="utf-8")
    assert tools.find_impacket_python(search=str(tmp_path)) == str(python)


def test_find_impacket_python_refuses_a_shebang_with_arguments(tmp_path):
    """`#!/usr/bin/env python3` names a launcher and an argument, not one interpreter: refused."""
    nxc = make_exe(tmp_path, "nxc")
    nxc.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    assert tools.find_impacket_python(search=str(tmp_path)) is None


def test_find_impacket_python_is_none_without_nxc(tmp_path):
    assert tools.find_impacket_python(search=str(tmp_path)) is None


def test_find_impacket_python_accepts_only_a_python_interpreter(tmp_path):
    """nit 3 (P6): a launcher whose `#!` names a shell or perl must never be taken for the reader's
    interpreter — running the reader's source under /bin/sh would execute its first lines as shell
    (its docstring's backticks are command substitutions) before bash -n ever reports line 41."""
    for name, body in (("bash-wrapper", "#!/bin/bash\nexec /opt/x/bin/python -m nxc \"$@\"\n"),
                       ("perl", "#!/usr/bin/perl\n")):
        d = tmp_path / name
        d.mkdir()
        nxc = make_exe(d, "nxc")
        nxc.write_text(body, encoding="utf-8")
        assert tools.find_impacket_python(search=str(d)) is None


def test_find_impacket_python_accepts_a_versioned_python_basename(tmp_path):
    python = make_exe(tmp_path, "python3.13")
    nxc = make_exe(tmp_path, "nxc")
    nxc.write_text(f"#!{python}\n", encoding="utf-8")
    assert tools.find_impacket_python(search=str(tmp_path)) == str(python)


def test_find_impacket_python_reads_the_distlib_trampolines_python(tmp_path):
    """nit 3: pip/distlib's long-path launcher is `#!/bin/sh` plus `'''exec' <python> "$0" "$@"`
    (the python is double-quoted when its path holds a space). The second line names the real
    interpreter; a trampoline naming a shell is still refused."""
    d = tmp_path / "long path"
    d.mkdir()
    python = make_exe(d, "python3")
    nxc = make_exe(d, "nxc")
    nxc.write_text(f"#!/bin/sh\n'''exec' \"{python}\" \"$0\" \"$@\"\n' '''\n", encoding="utf-8")
    assert tools.find_impacket_python(search=str(d)) == str(python)
    nxc.write_text("#!/bin/sh\n'''exec' /bin/bash \"$0\" \"$@\"\n' '''\n", encoding="utf-8")
    assert tools.find_impacket_python(search=str(d)) is None


def test_the_inventory_carries_the_reader_under_its_interpreter(monkeypatch, tmp_path):
    python = make_exe(tmp_path, "python")
    monkeypatch.setenv("SCAN_IMPACKET_PYTHON", str(python))
    infos = tools.inventory(search=str(tmp_path))
    assert infos["winreg-inv"].path == str(python)
    assert "winreg-inv" not in tools.BINARIES          # a script, never a binary of its own
    assert tools.CREDENTIALED_TOOLS == ("winreg-inv",)


# --- binary identity (M5 Task 1: the wrong-binary risk parked in M1 Task 4) ---------------
# Recorded first lines of each tool's own version/help output (13 Nov, the installed builds).
GENUINE = {
    "nmap": "Nmap version 7.92 ( https://nmap.org )\nPlatform: x86_64-redhat-linux-gnu\n",
    "nuclei": "[INF] Nuclei Engine Version: v3.4.10\n",
    "naabu": "\n                  __\n  ___  ___  ___ _/ /  __ __\n\n\t\tprojectdiscovery.io\n\n"
             "[INF] Current Version: 2.7.0\n",
    "httpx": "\n    __    __  __       _  __\n\n\t\tprojectdiscovery.io\n\n"
             "[INF] Current Version: v1.12.0\n",
    "arp-scan": "arp-scan 1.10.0\n\nCopyright (C) 2005-2023 Roy Hills\n",
    "ssh-audit": "\x1b[0;36m# ssh-audit v3.9.0, https://github.com/jtesta/ssh-audit\x1b[0m\n"
                 "  --skip-rate-test      skip the connection rate test during standard audits\n",
    "testssl": "\x1b[1m\n###########################################################\n"
               "    testssl.sh version 3.2.5 from https://testssl.sh/\n",
    "nxc": "usage: nxc [-h] [--version] [-t THREADS] ...\n\n     .   .\n"
           "    Netexec: a network execution tool\n",
}
# What Fedora's /usr/bin/httpx (the Python HTTP client) and friends print instead.
IMPOSTOR = {
    "httpx": "Usage: httpx <URL> [OPTIONS]\n\nError: No such option: -version\n",
    "nmap": "complete garbage\n",
    "nuclei": "nuclei: command not found\n",
    "naabu": "naabu 2.7.0\n",                     # the right number but not the right program
    "arp-scan": "this is not arp-scan 1.10\n",     # the name, but not at the start of a line
    "ssh-audit": "usage: ssh-audit\n",
    "testssl": "testssl\n",
    "nxc": "1.5.1 - Yippie-Ki-Yay - 0000000\n",   # nxc --version names no program at all
}


@pytest.mark.parametrize("name", sorted(GENUINE))
def test_identify_accepts_the_genuine_tool(name):
    run, _ = recorder(GENUINE[name])
    assert tools.identify(name, f"/opt/{name}", run=run) is True


@pytest.mark.parametrize("name", sorted(IMPOSTOR))
def test_identify_rejects_a_binary_that_is_not_the_tool(name):
    run, _ = recorder(IMPOSTOR[name])
    assert tools.identify(name, f"/opt/{name}", run=run) is False


def test_identify_reads_stderr_too():
    run, _ = recorder("", GENUINE["nuclei"])
    assert tools.identify("nuclei", "/opt/nuclei", run=run) is True


def test_identify_uses_the_fixed_local_argv_and_caps_the_probe():
    run, calls = recorder(GENUINE["nxc"])
    tools.identify("nxc", "/opt/nxc", run=run)
    argv, kwargs = calls[0]
    assert argv == ["/opt/nxc", "--help"]                # nxc --version names no program
    assert kwargs["timeout"] == 10 and kwargs["stdin"] is subprocess.DEVNULL
    run, calls = recorder(GENUINE["httpx"])
    tools.identify("httpx", "/opt/httpx", run=run)
    assert calls[0][0] == ["/opt/httpx", *tools.VERSION_ARGS["httpx"]]   # None reuses VERSION_ARGS


@pytest.mark.parametrize("exc", [OSError("Permission denied"),
                                 subprocess.TimeoutExpired(["x"], 10)])
def test_identify_is_false_on_any_error(exc):
    def run(cmd, **kwargs):
        raise exc
    assert tools.identify("nmap", "/usr/bin/nmap", run=run) is False


def test_every_known_tool_has_an_identity():
    assert set(tools.IDENTITY) == set(tools.BINARIES) | set(tools.SCRIPT_TOOLS)


def test_a_found_impostor_is_rejected_and_left_out_of_paths(tmp_path, monkeypatch):
    make_exe(tmp_path, "httpx")
    make_exe(tmp_path, "nmap")
    monkeypatch.setattr(tools, "version", lambda name, path, **kw: "1.0")
    monkeypatch.setattr(tools, "identity_check", lambda name, path, **kw:
                        tools.Identity.WRONG if name == "httpx" else tools.Identity.CONFIRMED)
    infos = tools.inventory(search=str(tmp_path), probe=True)
    assert infos["httpx"].path == str(tmp_path / "httpx")          # found, but
    assert infos["httpx"].rejected == "not httpx: identity check failed"
    assert infos["nmap"].rejected is None
    assert tools.paths(infos) == {"nmap": str(tmp_path / "nmap")}   # its stage skips as missing


def test_a_missing_tool_is_not_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(tools, "identity_check", lambda name, path, **kw: tools.Identity.WRONG)
    infos = tools.inventory(search=str(tmp_path), probe=True)
    assert all(i.rejected is None for i in infos.values())


def test_inventory_checks_no_identity_unless_asked_to_probe(tmp_path, monkeypatch):
    make_exe(tmp_path, "httpx")
    def boom(*a, **kw):
        raise AssertionError("identity probed")
    monkeypatch.setattr(tools, "identify", boom)
    monkeypatch.setattr(tools, "identity_check", boom)
    infos = tools.inventory(search=str(tmp_path))
    assert infos["httpx"].rejected is None and tools.paths(infos) == {"httpx": str(tmp_path / "httpx")}


def test_every_known_tool_is_now_called_by_some_stage():
    # M5 staged all eight: a tool in BINARIES that no stage calls would be dead weight on the PATH
    assert set(tools.STAGE_TOOLS) == set(tools.BINARIES) | set(tools.SCRIPT_TOOLS)


def test_testssl_mass_runs_the_testssl_binary_only_when_testssl_is_usable(tmp_path):
    ok = {"testssl": tools.ToolInfo("testssl", "/opt/testssl.sh", False)}
    assert tools.paths(ok) == {"testssl": "/opt/testssl.sh", "testssl-mass": "/opt/testssl.sh"}
    bad = {"testssl": tools.ToolInfo("testssl", "/opt/testssl.sh", False, None, "not testssl")}
    assert tools.paths(bad) == {}
    assert set(tools.TOOL_ALIASES) == {"testssl-mass"}


def test_scrubbed_environ_drops_every_proxy_variable_in_either_case_and_keeps_the_rest(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
                 "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy", "Http_Proxy"):
        monkeypatch.setenv(name, "http://proxy.example.com:3128")
    monkeypatch.setenv("KEEP_ME", "yes")
    monkeypatch.setenv("PROXYLESS_NAME", "kept")                 # only the named variables, not a prefix match
    env = tools.scrubbed_environ()
    assert [n for n in env if n.upper() in tools.PROXY_NAMES] == []
    assert tools.PROXY_NAMES == frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"})
    assert env["KEEP_ME"] == "yes" and env["PROXYLESS_NAME"] == "kept"


@pytest.mark.parametrize("name", sorted(tools.VERSION_ARGS))
def test_a_version_probe_starts_without_a_proxy_variable(name, monkeypatch):
    monkeypatch.setenv("https_proxy", "http://proxy.example.com:3128")
    run, calls = recorder("")
    tools.version(name, f"/usr/bin/{name}", run=run)
    assert "https_proxy" not in calls[0][1]["env"]
