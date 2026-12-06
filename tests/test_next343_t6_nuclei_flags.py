"""NEXT 343 T6 (spec v6 §2.4, §8 T6; I11): the nuclei on this machine lists every flag the guard will inject on a tier
call. Local `-h` only (with -duc, as tools.VERSION_ARGS gives the version probe): no template, no target. Measured on
nuclei 3.11.1 (/data/agentic/briefs/next343-t6-nuclei-flags.md); skipped where no nuclei is installed.

r1 ruling 7 (S5): `nuclei -h -duc` runs only with tools.scrubbed_environ(), a temporary HOME (and XDG folders under it),
and inside `unshare -n` (a network namespace with no interface but loopback). If unshare cannot run here, the test
skips with the reason: it never falls back to running nuclei with the network. Each refusal has its own test below.

This test is no runtime check: a client appliance never runs the suite, so the guard (T7b) checks -omit-raw itself
(r1 ruling 9; the brief says how)."""
import shutil
import subprocess

import pytest

from scanengine import tools

# (the help line's start, exactly as nuclei 3.11.1 prints it after its indent)
FLAGS = {
    "omit-raw": "-or, -omit-raw ",
    "max-host-error": "-mhe, -max-host-error int ",
    "type": "-pt, -type value[] ",
    "disable-redirects": "-dr, -disable-redirects ",
    "timeout": "-timeout int ",
    "retries": "-retries int ",
    "disable-update-check": "-duc, -disable-update-check ",
}
NUCLEI = tools.find("nuclei")
UNSHARE = shutil.which("unshare")
LIMIT = 60
# NEXT 625: the one help call is slower than a bound picked for an idle VM (normally 4 s, but a loaded VM ran past 60 s
# and errored all 9 tests). It runs once per session (the fixture below) and has its own bound, with a clear skip.
HELP_LIMIT = 300
_HELP_CACHE: dict = {}


class NoIsolation(Exception):
    """unshare -n is missing or cannot run here: the help is not read at all."""


def isolated_env(home) -> dict:
    env = tools.scrubbed_environ()
    env["HOME"] = str(home)
    for name in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        env[name] = str(home / name.lower())
    return env


def read_help(nuclei, unshare, home, run=subprocess.run) -> list[str]:
    """The help lines of `nuclei -h -duc`, run in a fresh network namespace with the scrubbed environment and HOME. Raises
    NoIsolation (never runs nuclei) when unshare is missing or `unshare -n true` fails."""
    if not unshare:
        raise NoIsolation("no unshare binary on this machine")
    env = isolated_env(home)
    try:
        probe = run([unshare, "-n", "true"], capture_output=True, text=True, timeout=LIMIT, stdin=subprocess.DEVNULL,
                    env=env)
    except (OSError, subprocess.SubprocessError) as err:
        raise NoIsolation(f"unshare -n cannot start here: {type(err).__name__}") from None
    if probe.returncode != 0:
        raise NoIsolation(f"unshare -n cannot run here (rc {probe.returncode}): {(probe.stderr or '').strip()[:200]}")
    try:
        out = run([unshare, "-n", nuclei, "-h", "-duc"], capture_output=True, text=True, timeout=HELP_LIMIT,
                  stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        raise NoIsolation(f"nuclei -h did not finish in {HELP_LIMIT} s (a loaded VM); the help was not read") from None
    assert out.returncode == 0, (out.stderr or "")[-2000:]
    return [line.strip() + " " for line in ((out.stdout or "") + (out.stderr or "")).splitlines()]


@pytest.fixture(scope="session")
def help_lines(tmp_path_factory):
    """The one real help read for the session (NEXT 625): a loaded VM ran the old 60 s bound past and errored every
    test in the module. `read_help` is called once and its lines cached; the call has its own longer bound and a
    timeout is a clear skip, like every other reason the help cannot be read (it is never run with the network)."""
    if NUCLEI is None:
        pytest.skip("no nuclei binary on this machine")
    key = (NUCLEI, UNSHARE)
    if key not in _HELP_CACHE:
        try:
            _HELP_CACHE[key] = read_help(NUCLEI, UNSHARE, tmp_path_factory.mktemp("nuclei-home"))
        except NoIsolation as why:
            pytest.skip(f"nuclei -h not run: {why} (never run with the network)")
    return _HELP_CACHE[key]


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
@pytest.mark.parametrize("flag", sorted(FLAGS))
def test_nuclei_help_lists_the_tier_flag(flag, help_lines):
    want = FLAGS[flag]
    assert any(line.startswith(want) for line in help_lines), (flag, want)


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
def test_the_omit_raw_line_is_its_own_flag_not_the_deprecated_include_rr(help_lines):
    """-irr's help line names -omit-raw too ("[DEPRECATED use -omit-raw]"); only the -or line proves the flag."""
    hits = [line for line in help_lines if "-omit-raw" in line]
    assert any(line.startswith("-or, -omit-raw ") for line in hits), hits


@pytest.mark.skipif(NUCLEI is None, reason="no nuclei binary on this machine")
def test_the_protocol_type_flag_accepts_http(help_lines):
    line = next(line for line in help_lines if line.startswith(FLAGS["type"]))
    assert "http" in line.split("Possible values:", 1)[1].replace(",", " ").split()


# --- how nuclei is started (fake runner: nothing is executed here) --------------------------------------------------

class Rec:
    def __init__(self, probe_rc=0, probe_raises=None):
        self.calls, self.probe_rc, self.probe_raises = [], probe_rc, probe_raises

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        if argv[-1] == "true" and self.probe_raises:
            raise self.probe_raises
        rc = self.probe_rc if argv[-1] == "true" else 0
        return subprocess.CompletedProcess(argv, rc, stdout="   -or, -omit-raw   x\n", stderr="unshare: denied")


def test_nuclei_runs_only_inside_unshare_n_with_the_scrubbed_env_and_a_temporary_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PDCP_API_KEY", "x")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
    monkeypatch.setenv("NUCLEI_CONFIG_DIR", "/nonexistent")
    rec = Rec()
    lines = read_help("/opt/example/nuclei", "/usr/bin/unshare", tmp_path, run=rec)
    assert lines == ["-or, -omit-raw   x ", "unshare: denied "]
    assert [c[0] for c in rec.calls] == [["/usr/bin/unshare", "-n", "true"],
                                         ["/usr/bin/unshare", "-n", "/opt/example/nuclei", "-h", "-duc"]]
    # NEXT 625: the one help call has its own, longer bound; the namespace probe keeps the short one
    assert [kw["timeout"] for _argv, kw in rec.calls] == [LIMIT, HELP_LIMIT]
    for _argv, kw in rec.calls:
        env = kw["env"]
        assert env["HOME"] == str(tmp_path)
        assert all(env[n].startswith(str(tmp_path)) for n in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME"))
        assert not {"PDCP_API_KEY", "HTTPS_PROXY", "NUCLEI_CONFIG_DIR"} & set(env)
        assert kw["stdin"] is subprocess.DEVNULL


def test_refuses_with_no_unshare_and_runs_nothing(tmp_path):
    rec = Rec()
    with pytest.raises(NoIsolation, match="no unshare"):
        read_help("/opt/example/nuclei", None, tmp_path, run=rec)
    assert rec.calls == []


def test_refuses_when_unshare_n_fails_and_never_runs_nuclei(tmp_path):
    rec = Rec(probe_rc=1)
    with pytest.raises(NoIsolation, match="rc 1"):
        read_help("/opt/example/nuclei", "/usr/bin/unshare", tmp_path, run=rec)
    assert [c[0][-1] for c in rec.calls] == ["true"]


@pytest.mark.parametrize("err", (OSError("exec format error"), subprocess.TimeoutExpired("unshare", LIMIT)),
                         ids=("oserror", "timeout"))
def test_refuses_when_unshare_cannot_start_and_never_runs_nuclei(tmp_path, err):
    rec = Rec(probe_raises=err)
    with pytest.raises(NoIsolation, match="cannot start"):
        read_help("/opt/example/nuclei", "/usr/bin/unshare", tmp_path, run=rec)
    assert len(rec.calls) == 1
