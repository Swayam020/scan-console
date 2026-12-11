"""app/quickstart_launch.py (P3 Task 1): the argv the console builds for `scan quickstart
--site-per-network`, the launch (stdout to the answer file, stderr to the log), the engine-identity
check, the fakes-only guard of tests/conftest.py (P3-C2-25N), and tests/fake_quickstart.py held to
the quickstart JSON contract (docs/superpowers/specs/2026-11-24-quickstart-json.md, R's 65ec382
§4.3, §4.4, §6.3). No test here starts the real engine: every launch is the fake."""
import ast
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from app.manager import REPO_ROOT
from app.quickstart_launch import (QUICKSTART_DIR, CallPaths, build_argv, call_paths, is_engine_argv,
                                   is_test_fake_argv, launch)
from scanengine import pipeline
from scanengine.site import load_site

# the stages a real run plans, in the engine's order (test_manager_quickstart derives its pins the
# same way): the fake's plan is held to this, never to a hand-written count
# NEXT 343 T8 MF-2: while the fragile tiers are off (the default) the engine plans no `fragile` row (cli drops it),
# so the stages a run really plans are STAGE_ORDER without it
REAL_STAGES = (*(s for s in pipeline.STAGE_ORDER if s != "fragile"), "vulns", "analyse", *pipeline.POST_STAGES)

FAKE = "tests/fake_quickstart.py"
RUN_ID = "20261125_150000"
NET = {"cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "mac": "02:00:5e:00:00:01"}
OTHER = "198.51.100.0/24"           # the fake's second network under FAKE_QS=choose
STALE = "deadbeef"                  # a well-formed token no screen ever showed
GUARD_MSG = "tests never launch the real engine (P3-C2-25N)"
CONTRACT_KEYS = {"status", "rc", "site", "profile", "site_created", "proposal", "choices", "asked_again",
                 "screen", "again", "acknowledged", "widened", "run_id", "run_dir", "report", "refusals",
                 "cover", "cover_new"}
SCREEN_KEYS = {"lines", "binds", "preset", "token"}
COVER_KEYS = {"site", "display_name", "created", "created_kind", "last_scan", "why", "scope", "use"}
TOKEN_RE = re.compile(r"^[0-9a-f]{8}$")
SITE_RE = re.compile(r"^net-[0-9a-f]{10}$")
BINDS_KEYS = {"cidr", "site", "gateway_mac", "no_gateway_reason", "deny", "fragile", "intensity",
              "statement_sha256", "version"}                       # R's Snapshot.hashed()
STATUSES = {"ask", "choose", "ran", "refused"}                      # never widened under the flag
REACK = "acknowledge again (scan site authorise)"


# --- build_argv ------------------------------------------------------------------------------

def test_build_argv_start():
    assert build_argv("/py", "20261125_150000") == ["/py", "-m", "scanengine.cli", "quickstart", "--json",
        "--site-per-network", "--run-id", "20261125_150000"]


def test_build_argv_confirm_and_choose():
    assert build_argv("/py", "20261125_150000", remove=("192.0.2.0/24",), token="ab12")[-4:] == [
        "--remove", "192.0.2.0/24", "--i-am-authorised", "ab12"]


def test_build_argv_cover_actions():
    assert build_argv("/py", "20261125_150000", use_site="acme", token="ab12")[-4:] == [
        "--use-site", "acme", "--i-am-authorised", "ab12"]
    assert build_argv("/py", "20261125_150000", new_site=True)[-1] == "--new-site"
    assert build_argv("/py", "20261125_150000", new_site=True, token="cd34")[-3:] == ["--new-site", "--i-am-authorised", "cd34"]


def test_build_argv_keeps_the_remove_order_and_never_a_profile():
    argv = build_argv("/py", RUN_ID, remove=("198.51.100.0/24", "192.0.2.0/24"), new_site=True)
    assert argv[8:] == ["--remove", "198.51.100.0/24", "--remove", "192.0.2.0/24", "--new-site"]
    assert "--profile" not in argv and "--site" not in argv


@pytest.mark.parametrize("bad", [{"run_id": "../x"}, {"remove": ("198.51.100.1/24",)}, {"remove": ("192.0.2.0/24 --x",)},
                                 {"token": ""}, {"token": "a b"}, {"use_site": "Acme Ltd", "token": "ab12"},
                                 {"use_site": "acme"}, {"use_site": "acme", "new_site": True, "token": "ab12"},
                                 # parsed, but not as written: only the canonical CIDR text is sent
                                 {"remove": ("192.0.2.0",)}, {"remove": ("192.0.2.0/255.255.255.0",)},
                                 {"remove": ("2001:DB8::/32",)}])
def test_build_argv_refuses(bad, monkeypatch):
    launched = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: launched.append(a))
    kwargs = dict(bad)
    run_id = kwargs.pop("run_id", RUN_ID)
    with pytest.raises(ValueError):
        build_argv("/py", run_id, **kwargs)
    assert launched == []


@pytest.mark.parametrize("token", ["-x", "--use-site", "-", "-ab12", "abc-1", "ab12g", "AB12", "ab12\n", "٣٣٣٣",
                                   "tok-one"])
def test_a_token_that_is_not_lower_case_hex_is_refused(token):
    """NEXT 120: the engine's token is lower-case hex; a value that starts with '-' would read as a flag."""
    with pytest.raises(ValueError):
        build_argv("/py", "20261125_150000", use_site="acme", token=token)


@pytest.mark.parametrize("bad", [{"remove": "192.0.2.0/24"}, {"remove": (3221225984,)}, {"token": 1234},
                                 {"use_site": 7, "token": "ab12"}, {"new_site": "yes"}])
def test_build_argv_refuses_wrong_types(bad):
    with pytest.raises(ValueError):
        build_argv("/py", RUN_ID, **bad)


# --- call_paths and launch --------------------------------------------------------------------

def test_call_paths(tmp_path):
    paths = call_paths(tmp_path, RUN_ID)
    assert paths == CallPaths(answer=tmp_path / ".quickstart" / f"{RUN_ID}.json",
                              log=tmp_path / ".quickstart" / f"{RUN_ID}.engine.log",
                              pid=tmp_path / ".quickstart" / f"{RUN_ID}.pid",
                              start=tmp_path / ".quickstart" / f"{RUN_ID}.start")   # csec F8
    assert QUICKSTART_DIR == ".quickstart"
    with pytest.raises(AttributeError):
        paths.answer = tmp_path                                   # frozen
    with pytest.raises(ValueError):
        call_paths(tmp_path, "../x")


def test_launch_files_not_pipes(tmp_path, monkeypatch):
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            seen["argv"], seen["kwargs"] = argv, kwargs

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    paths = call_paths(tmp_path / "runs", RUN_ID)
    argv = build_argv(sys.executable, RUN_ID)
    env = {"SCAN_RUNS_DIR": str(tmp_path / "runs")}
    proc = launch(argv, paths.answer, paths.log, env)
    assert isinstance(proc, FakePopen)
    kw = seen["kwargs"]
    assert seen["argv"] is argv
    assert kw["stdout"].name == str(paths.answer) and kw["stdout"].mode == "wb"
    assert kw["stderr"].name == str(paths.log) and kw["stderr"].mode == "ab"
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["start_new_session"] is True
    assert "shell" not in kw
    assert kw["cwd"] == REPO_ROOT
    assert kw["env"] is env
    assert stat.S_IMODE(paths.answer.parent.stat().st_mode) == 0o700


def test_the_launcher_has_its_own_repo_root():
    import app.quickstart_launch as ql
    assert ql.REPO_ROOT == REPO_ROOT
    tree = ast.parse(Path(ql.__file__).read_text())
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert "app.manager" not in imported


# --- the engine-identity check and the guard (pinned 13) --------------------------------------

# taken while this module is imported, i.e. during collection: the guard is already in place then
GUARDED_AT_COLLECTION = getattr(subprocess.Popen._execute_child, "__qualname__", "")

def test_is_engine_argv():
    py = sys.executable
    assert is_engine_argv([py, "-m", "scanengine.cli", "quickstart"])
    assert is_engine_argv([py, "-I", "-m", "scanengine.cli", "run"])
    assert is_engine_argv([py, "-m", "scanengine.cli", "doctor"])          # any subcommand
    assert is_engine_argv([py, FAKE, "-m", "scanengine.cli", "quickstart"])  # Task 2's identity check sees it
    assert is_engine_argv(["/venv/bin/scan", "run", "--site", "lab"])
    assert is_engine_argv([py, "/venv/bin/scan", "quickstart"])
    assert is_engine_argv([py, "-Im", "scanengine.cli", "run"])             # combined short flags
    assert is_engine_argv([py, "-mscanengine.cli", "run"])
    assert is_engine_argv([py, "scanengine/cli.py", "run"])                 # the module's file as a script
    assert is_engine_argv([py, str(REPO_ROOT / "scanengine" / "cli.py"), "quickstart"])
    assert is_engine_argv(["sh", "-c", "scan run --site lab"])              # shell text
    assert is_engine_argv(["bash", "-lc", f"{py} -m scanengine.cli quickstart"])
    assert is_engine_argv(["sh", "-c", "scan run>log"])                     # punctuation glued on
    assert is_engine_argv(["sh", "-c", "(scan run)"])
    assert is_engine_argv(["sh", "-c", "cd x&&scan run"])
    assert is_engine_argv(["sh", "-c", "sh -c 'scan quickstart'"])          # nested
    assert not is_engine_argv(["sh", "-c", "echo scan; echo run"])
    assert not is_engine_argv([py, "scanengine/report.py"])
    assert not is_engine_argv([py, "-m", "scanengine.report"])
    assert not is_engine_argv(["/venv/bin/scan", "doctor"])
    assert not is_engine_argv(["/venv/bin/scan-console"])
    assert not is_engine_argv([py, "-c", "pass"])
    assert not is_engine_argv([])


def test_is_test_fake_argv(tmp_path):
    py = sys.executable
    assert is_test_fake_argv([py, FAKE, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT)
    assert is_test_fake_argv([py, str(REPO_ROOT / "tests" / "fake_engine.py"), "run"])
    assert not is_test_fake_argv([py, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT)
    assert not is_test_fake_argv([py, FAKE, "-m", "scanengine.cli"], cwd=tmp_path)   # not this repo's file
    other = tmp_path / "tests" / "fake_quickstart.py"
    other.parent.mkdir()
    other.write_text("")
    assert not is_test_fake_argv([py, str(other), "-m", "scanengine.cli"])
    assert not is_test_fake_argv([py])


def _assert_refused(tmp_path, args, **kwargs):
    """Start `args` the way a regressed guard would let it run, and require the guard's refusal. A
    live round never fires (MAJOR-2, pen R1): the program run is always /bin/false (the guard reads
    the argv, `executable` replaces what runs), from a temp folder, with every engine root a temp
    folder, and a child that did start is waited for before the test fails."""
    env = {"PATH": os.environ.get("PATH", ""), "SCAN_SITES_DIR": str(tmp_path / "sites"),
           "SCAN_RUNS_DIR": str(tmp_path / "runs"), "HOME": str(tmp_path)}
    kwargs.setdefault("executable", "/bin/false")
    if kwargs["executable"] is None:                      # the plain path: argv[0] itself is what runs
        del kwargs["executable"]
    try:
        proc = subprocess.Popen(args, cwd=tmp_path, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
    except RuntimeError as exc:
        assert str(exc) == GUARD_MSG
        return
    proc.wait(timeout=30)
    pytest.fail(f"the guard let {args!r} start")


REFUSED_FORMS = [
    [sys.executable, "-m", "scanengine.cli", "quickstart", "--json", "--site-per-network", "--run-id", RUN_ID],
    [sys.executable, "-m", "scanengine.cli", "run", "--site", "lab"],
    [sys.executable, "-I", "-m", "scanengine.cli", "run"],
    [sys.executable, str(Path(sys.prefix) / "bin" / "scan"), "quickstart"],
    [sys.executable, "scanengine/cli.py", "run"],                          # the module's file (MINOR-3)
    ["sh", "-c", "scan run --site lab"],                                   # shell text in an argv
    ["bash", "-lc", f"{sys.executable} -m scanengine.cli quickstart"],
    iter([sys.executable, "-m", "scanengine.cli", "run"]),                 # an iterator argv
]


@pytest.mark.parametrize("args", REFUSED_FORMS, ids=lambda a: " ".join(map(str, a)) if isinstance(a, list) else "iter")
def test_the_guard_refuses_a_real_engine_launch(tmp_path, args):
    _assert_refused(tmp_path, args)


def test_the_guard_refuses_engine_shell_text(tmp_path):
    py = sys.executable
    _assert_refused(tmp_path, f"{py} {FAKE} -m scanengine.cli; {py} -m scanengine.cli run", shell=True)
    _assert_refused(tmp_path, [f"{py} -m scanengine.cli run"], shell=True)     # a shell list is one command
    for text in ("scan run>log", "(scan run)", "cd x&&scan run", "true;scan quickstart"):
        _assert_refused(tmp_path, text, shell=True)                            # punctuation glued on


# MAJOR-A (pen R2): the plain launch path, as launch() and the manager take it: no executable, no
# shell, so argv[0] is what runs. Here argv[0] is /bin/false, so a regressed guard still runs nothing.
PLAIN_REFUSED = [["/bin/false", "-m", "scanengine.cli", "run"],
                 ["/bin/false", "scanengine/cli.py", "run"]]


@pytest.mark.parametrize("args", PLAIN_REFUSED, ids=" ".join)
def test_the_guard_refuses_the_plain_launch_path(tmp_path, args):
    _assert_refused(tmp_path, args, executable=None)


@pytest.mark.parametrize("text", ["false -m scanengine.cli run", "false tests/fake_quickstart.py -m scanengine.cli"])
def test_the_guard_refuses_plain_shell_text(tmp_path, text):
    _assert_refused(tmp_path, text, shell=True, executable=None)           # a shell gets no fake pass


def test_the_fake_form_with_an_executable_is_refused(tmp_path):
    # the absolute path, so is_test_fake_argv says yes from any cwd and only the executable clause refuses
    _assert_refused(tmp_path, [sys.executable, str(REPO_ROOT / FAKE), "-m", "scanengine.cli"])   # executable=/bin/false


def test_the_fake_form_through_a_shell_list_is_refused(tmp_path):
    # a list argv whose argv[1] is the real fake: only the shell clause refuses it (a broken guard
    # runs `sh -c false`, nothing else)
    _assert_refused(tmp_path, ["false", str(REPO_ROOT / FAKE), "-m", "scanengine.cli"], shell=True, executable=None)


def test_the_guard_checks_the_executable_too(tmp_path):
    # `executable` is what runs: [executable, *argv[1:]] is checked as well. The "scan" here is
    # /bin/false under that name, so a regressed guard still starts nothing real.
    scan = tmp_path / "bin" / "scan"
    scan.parent.mkdir()
    scan.symlink_to("/bin/false")
    try:
        proc = subprocess.Popen(["anything", "quickstart"], executable=str(scan), cwd=tmp_path,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except RuntimeError as exc:
        assert str(exc) == GUARD_MSG
    else:
        proc.wait(timeout=30)
        pytest.fail("the guard let the scan executable start")


# The os module's own starters bypass Popen. Each row's program is /bin/false, its argv only names
# the engine, so a regressed guard runs nothing real; exec* runs in a forked child, where a refusal
# exits 0 and a /bin/false that did start exits 1.
FALSE_ARGV = ["/bin/false", "-m", "scanengine.cli", "run"]
OS_FORMS = {
    "system": lambda: os.system("/bin/false -m scanengine.cli run"),
    "posix_spawn": lambda: os.waitpid(os.posix_spawn("/bin/false", FALSE_ARGV, {}), 0),
    "posix_spawnp": lambda: os.waitpid(os.posix_spawnp("false", ["false", "-m", "scanengine.cli"], {}), 0),
    "spawnv": lambda: os.spawnv(os.P_WAIT, "/bin/false", FALSE_ARGV),
    "spawnve": lambda: os.spawnve(os.P_WAIT, "/bin/false", FALSE_ARGV, {}),
    "spawnvp": lambda: os.spawnvp(os.P_WAIT, "false", FALSE_ARGV),
    "spawnvpe": lambda: os.spawnvpe(os.P_WAIT, "false", FALSE_ARGV, {}),
    "spawnl": lambda: os.spawnl(os.P_WAIT, "/bin/false", *FALSE_ARGV),
    "spawnle": lambda: os.spawnle(os.P_WAIT, "/bin/false", *FALSE_ARGV, {}),
    "spawnlp": lambda: os.spawnlp(os.P_WAIT, "false", *FALSE_ARGV),
    "spawnlpe": lambda: os.spawnlpe(os.P_WAIT, "false", *FALSE_ARGV, {}),
}
EXEC_FORMS = {                     # run in a fresh python (exec replaces the process that calls it)
    "execv": 'os.execv("/bin/false", ARGV)',
    "execve": 'os.execve("/bin/false", ARGV, {})',
    "execvp": 'os.execvp("false", ARGV)',
    "execvpe": 'os.execvpe("false", ARGV, {})',
    "execl": 'os.execl("/bin/false", *ARGV)',
    "execle": 'os.execle("/bin/false", *ARGV, {})',
    "execlp": 'os.execlp("false", *ARGV)',
    "execlpe": 'os.execlpe("false", *ARGV, {})',
}
EXEC_CHILD = """
import os, sys
sys.path[:0] = [{tests!r}, {repo!r}]
import pytest, conftest
conftest._fakes_only_install(pytest.MonkeyPatch())
ARGV = {argv!r}
try:
    {call}
except RuntimeError as exc:
    os._exit(0 if str(exc) == conftest.REAL_ENGINE_REFUSED else 3)
os._exit(5)
"""


@pytest.mark.parametrize("name", sorted(OS_FORMS))
def test_the_guard_covers_the_os_starters(name):
    with pytest.raises(RuntimeError, match=re.escape(GUARD_MSG)):
        OS_FORMS[name]()


@pytest.mark.parametrize("name", sorted(EXEC_FORMS))
def test_the_guard_covers_os_exec(name, tmp_path):
    # a fresh single-threaded python with the same guard installed (no fork from a threaded worker):
    # refused = exit 0; a regressed guard execs /bin/false = exit 1
    code = EXEC_CHILD.format(tests=str(REPO_ROOT / "tests"), repo=str(REPO_ROOT), argv=FALSE_ARGV,
                             call=EXEC_FORMS[name])
    proc = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)})
    assert proc.returncode == 0, proc.stderr.decode()[-400:]


def test_the_guard_is_in_place_from_collection_on():
    assert "fakes_only" in GUARDED_AT_COLLECTION


def test_the_guard_passes_the_fake_form():
    # the fake starts, and (no --run-id, no dirs) refuses with exit 2: argparse, no object
    proc = subprocess.run([sys.executable, FAKE, "-m", "scanengine.cli", "quickstart"], cwd=REPO_ROOT,
                          env={"PATH": os.environ.get("PATH", "")}, capture_output=True, timeout=60)
    assert proc.returncode == 2 and proc.stdout == b""
    assert isinstance(subprocess.Popen, type)                             # Popen stays a class


# --- tests/fake_quickstart.py -----------------------------------------------------------------

def test_the_fake_imports_no_engine_cli():
    tree = ast.parse((REPO_ROOT / FAKE).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    banned = ("scanengine.cli", "scanengine.scopeprop", "socket", "urllib", "http", "requests", "ssl")
    hits = sorted(n for n in names if any(n == b or n.startswith(b + ".") for b in banned))
    assert hits == []
    assert "__import__" not in (REPO_ROOT / FAKE).read_text()


class Fake:
    """Runs tests/fake_quickstart.py through `launch`, the way Task 2's launcher seam will: the argv
    build_argv makes, with the fake script put in as argv[1] (so the guard passes it)."""

    def __init__(self, tmp_path: Path):
        self.runs, self.sites = tmp_path / "runs", tmp_path / "sites"
        self.runs.mkdir()
        self.sites.mkdir()
        self.net_file = tmp_path / "net.json"
        self.set_net(**NET)
        self.env = {}
        self.count = 0
        self.procs = []

    def set_net(self, **net):
        self.net = net
        self.net_file.write_text(json.dumps(net))

    def start(self, *, env=None, run_id=None, **kwargs) -> tuple[subprocess.Popen, str]:
        self.count += 1
        run_id = run_id or f"20261125_1500{self.count:02d}"
        argv = build_argv(sys.executable, run_id, **kwargs)
        argv = [argv[0], FAKE, *argv[1:]]
        paths = call_paths(self.runs, run_id)
        full_env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(self.runs),
                    "SCAN_SITES_DIR": str(self.sites), "FAKE_QS_NET": str(self.net_file),
                    **self.env, **(env or {})}
        proc = launch(argv, paths.answer, paths.log, full_env)
        self.procs.append(proc)
        return proc, run_id

    def answer(self, proc, run_id, timeout=60) -> dict:
        proc.wait(timeout=timeout)
        text = call_paths(self.runs, run_id).answer.read_text()
        obj, end = json.JSONDecoder().raw_decode(text)                    # one object (indent=1: many lines)
        assert text[end:].strip() == ""
        assert "\n" in text.strip()                                     # indent=1: the multi-line reader is used
        check_contract(obj, proc.returncode)
        return obj

    def call(self, *, env=None, **kwargs) -> tuple[dict, str]:
        proc, run_id = self.start(env=env, **kwargs)
        return self.answer(proc, run_id), run_id

    def run_folders(self, run_id) -> list[Path]:
        return sorted(self.runs.glob(f"*/{run_id}"))

    def close(self):
        for proc in self.procs:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


@pytest.fixture
def fake(tmp_path):
    f = Fake(tmp_path)
    yield f
    f.close()


def check_contract(obj, returncode):
    """Every object the fake prints, against the engine's shapes (R's cli.py; pen ruling 1a)."""
    assert set(obj) == CONTRACT_KEYS, set(obj) ^ CONTRACT_KEYS
    assert obj["rc"] == returncode
    assert obj["status"] in STATUSES
    assert isinstance(obj["asked_again"], list) and all(isinstance(r, str) for r in obj["asked_again"])
    assert isinstance(obj["choices"], list) and isinstance(obj["refusals"], list)
    if obj["status"] != "choose":
        assert obj["choices"] == []
    if obj["proposal"] is not None:
        assert all(isinstance(c, str) for c in obj["proposal"]["removed"])
    if obj["cover"] is None:
        assert obj["cover_new"] is None
    screen = obj["screen"]
    if screen is not None:
        assert set(screen) == SCREEN_KEYS
        stripped = [line.strip() for line in screen["lines"]]
        assert any(line.startswith("site") for line in stripped)
        if obj["cover"] is not None:                                  # the cover ask: no single screen
            assert screen["binds"] is None and screen["preset"] is None and screen["token"] is None
        else:
            assert set(screen["binds"]) == BINDS_KEYS and screen["binds"]["site"] == obj["site"]
            assert f"site:      {obj['site']}" in stripped
            if screen["token"] is not None:
                assert stripped[-1] == f"token: {screen['token']}"


def _lines(obj):
    return [line.strip() for line in obj["screen"]["lines"]]


def _check_plain_ask(obj, site, *, key_site=True):
    assert obj["status"] == "ask" and obj["rc"] == 2
    assert obj["site"] == site and SITE_RE.fullmatch(site)
    screen = obj["screen"]
    assert TOKEN_RE.fullmatch(screen["token"])
    assert _lines(obj)[-1] == f"token: {screen['token']}"
    assert f"site:      {site}" in _lines(obj)
    assert screen["binds"]["site"] == site and screen["binds"]["cidr"] == NET["cidr"]
    assert screen["preset"] == "scale"                                # the resolved intensity preset
    assert obj["cover"] is None and obj["cover_new"] is None
    assert obj["again"].startswith("scan quickstart --site-per-network")
    assert obj["proposal"]["site"] == (site if key_site else None)   # (f): the key site's own scope write
    return screen["token"]


def test_fake_quickstart_honours_the_contract(fake):
    first, run_a = fake.call()
    site = first["site"]
    token = _check_plain_ask(first, site)
    assert first["asked_again"] == [] and first["site_created"] is True     # (a): [] by default
    assert first["choices"] == [] and first["proposal"]["removed"] == []     # (e), (c)
    assert first["screen"]["binds"]["gateway_mac"] == NET["mac"]
    assert first["screen"]["binds"]["fragile"] == [] and first["screen"]["binds"]["deny"] == []
    assert load_site(site, root=fake.sites).display_name == f"Network {NET['cidr']}"
    assert fake.run_folders(run_a) == []                                     # ask: site folder, no run folder

    again, run_b = fake.call()                                               # nothing changed: same token
    assert _check_plain_ask(again, site) == token and again["site_created"] is False
    assert fake.run_folders(run_b) == []

    wrong, run_c = fake.call(token=STALE)                                    # a stale token never scans
    assert _check_plain_ask(wrong, site) == token and wrong["acknowledged"] is None
    assert fake.run_folders(run_c) == []

    ran, run_d = fake.call(token=token, env={"FAKE_FINISH": "1"})
    assert ran["status"] == "ran" and ran["rc"] == 0 and ran["site"] == site
    assert ran["run_id"] == run_d and ran["run_dir"] == str(fake.runs / site / run_d)
    assert ran["acknowledged"] is not None
    state = json.loads((fake.runs / site / run_d / "run.json").read_text())
    assert (state["state"] == "done" and state["site"] == site
            and len(state["stages"]) == len(REAL_STAGES))
    assert int((fake.runs / site / run_d / "engine.pid").read_text()) == fake.procs[-1].pid

    repeat, run_e = fake.call()                                              # a second ask, unchanged
    assert _check_plain_ask(repeat, site, key_site=False) == token           # now an exact key match
    assert repeat["asked_again"] == [] and fake.run_folders(run_e) == []

    fake.set_net(**{**NET, "gateway": "192.0.2.254"})                        # same MAC, new IP: same token
    moved, _ = fake.call()
    assert _check_plain_ask(moved, site, key_site=False) == token and moved["asked_again"] == []

    (fake.sites / site / "scope.fragile").write_text("192.0.2.50/32\n")     # RF5: a scope.fragile edit
    edited, _ = fake.call()
    token2 = _check_plain_ask(edited, site, key_site=False)
    assert token2 != token and edited["asked_again"] == []                   # adding a fragile line passes
    assert edited["screen"]["binds"]["fragile"] == ["192.0.2.50/32"]
    assert "fragile:   192.0.2.50/32" in _lines(edited)
    done, _ = fake.call(token=token2, env={"FAKE_FINISH": "1"})
    assert done["status"] == "ran"
    (fake.sites / site / "scope.fragile").write_text("")                     # removing it is a widening
    widened, _ = fake.call()
    assert widened["asked_again"] == [
        f"192.0.2.50/32 was in scope.fragile when {NET['cidr']} was acknowledged and is not fragile now: "
        f"a widening needs a new acknowledgement; {REACK}"]


def test_fake_cover_ask_honours_the_contract(fake):
    fake.env["FAKE_QS_COVERED"] = json.dumps([
        {"site": "acme", "allow": "192.0.2.0/24", "last_scan": "2026-11-20T10:00:00+05:30"},
        {"site": "old", "allow": "192.0.2.0/25", "created": None}])
    ask, run_a = fake.call()
    assert ask["status"] == "ask" and ask["rc"] == 2 and ask["site"] is None
    assert ask["screen"]["binds"] is None and ask["screen"]["preset"] is None     # (b), pen ruling 1b
    assert ask["screen"]["token"] is None and ask["again"] is None
    assert ask["asked_again"] == [] and ask["choices"] == []
    assert ask["cover_new"] == {"again": "scan quickstart --site-per-network --new-site"}
    assert [item["site"] for item in ask["cover"]] == ["acme", "old"]
    for item in ask["cover"]:
        assert set(item) == COVER_KEYS
        assert isinstance(item["scope"]["allow"], list)
        assert item["scope"]["deny_lines"] == 0 and item["scope"]["fragile_lines"] == 0
        assert item["created_kind"] in {"created", "modified"}
        assert datetime.fromisoformat(item["created"]).tzinfo is not None
        assert (item["why"] is None) == (item["use"] is not None)
        assert any(line.startswith(f"site {item['site']} (") for line in _lines(ask))
    acme, old = ask["cover"]
    assert acme["created_kind"] == "created" and old["created_kind"] == "modified"
    assert datetime.fromisoformat(acme["last_scan"]).utcoffset() is not None
    assert old["last_scan"] is None
    assert acme["scope"]["allow"] == ["192.0.2.0/24"] and old["scope"]["allow"] == ["192.0.2.0/25"]
    assert TOKEN_RE.fullmatch(acme["use"]["token"])
    assert set(acme["use"]["binds"]) == BINDS_KEYS and acme["use"]["binds"]["site"] == "acme"
    assert acme["use"]["again"] == ("scan quickstart --site-per-network --use-site acme "
                                    f"--i-am-authorised {acme['use']['token']}")
    assert f"token: {acme['use']['token']}" in _lines(ask) and "site:      acme" in _lines(ask)
    assert old["why"] == ("scope.allow 192.0.2.0/25 is not exactly 192.0.2.0/24: "
                          "this site cannot be used for this network")
    assert f"cannot be used: {old['why']}" in _lines(ask)
    assert fake.run_folders(run_a) == []
    assert [p.name for p in fake.sites.iterdir() if p.name.startswith("net-")] == []   # no site written

    plain, run_b = fake.call(token=acme["use"]["token"])                     # F8: a plain confirm, cover again
    assert plain["cover"] == ask["cover"] and fake.run_folders(run_b) == []
    unusable, run_c = fake.call(use_site="old", token=STALE)
    assert unusable["cover"] is not None and fake.run_folders(run_c) == []
    stale, run_d = fake.call(use_site="acme", token=STALE)
    assert stale["cover"] is not None and fake.run_folders(run_d) == []

    used, run_e = fake.call(use_site="acme", token=acme["use"]["token"], env={"FAKE_FINISH": "1"})
    assert used["status"] == "ran" and used["site"] == "acme"
    assert used["run_dir"] == str(fake.runs / "acme" / run_e)
    after, _ = fake.call()                                                   # acknowledged: unchanged, same token
    assert after["cover"][0]["use"]["token"] == acme["use"]["token"] and after["asked_again"] == []

    capped, _ = fake.call(env={"FAKE_QS_CAP": "1"})
    assert capped["cover"] is not None and capped["cover_new"] is None
    assert any(line.startswith("no more sites can be made") for line in _lines(capped))
    refused, _ = fake.call(new_site=True, env={"FAKE_QS_CAP": "1"})        # NIT: --new-site under the cap
    assert refused["status"] == "refused" and refused["site"] is None
    assert "too many sites for this network" in refused["refusals"][-1]
    assert [p.name for p in fake.sites.iterdir() if p.name.startswith("net-")] == []


def test_fake_token_binds_the_site(fake):
    fake.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": "192.0.2.0/24"},
                                              {"site": "beta", "allow": "192.0.2.0/24"}])
    ask, _ = fake.call()
    acme, beta = ask["cover"]
    assert acme["use"]["token"] != beta["use"]["token"]
    assert {k: v for k, v in acme["use"]["binds"].items() if k != "site"} == \
           {k: v for k, v in beta["use"]["binds"].items() if k != "site"}   # only the site differs
    stray, run_id = fake.call(use_site="beta", token=acme["use"]["token"])  # A's token never confirms B
    assert stray["cover"] is not None and fake.run_folders(run_id) == []


def test_fake_new_site_holds_the_remove_and_scans_only_on_its_own_token(fake):
    fake.env["FAKE_QS"] = "choose"                                           # two networks; OTHER is removed
    fake.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": "192.0.2.0/24"}])
    held = (OTHER,)
    new, run_a = fake.call(remove=held, new_site=True)
    site = new["site"]
    token = _check_plain_ask(new, site)
    assert new["again"] == f"scan quickstart --site-per-network --remove {OTHER} --new-site"
    assert new["proposal"]["removed"] == [OTHER]                             # (c): CIDR strings
    assert (fake.sites / site / "site.yml").is_file() and fake.run_folders(run_a) == []

    plain, run_b = fake.call(remove=held, token=token)                       # T2 without --new-site: cover ask
    assert plain["cover"] is not None and fake.run_folders(run_b) == []
    assert all(" --remove " + OTHER in item["use"]["again"] for item in plain["cover"])
    assert plain["cover_new"]["again"] == f"scan quickstart --site-per-network --remove {OTHER} --new-site"

    ran, run_c = fake.call(remove=held, new_site=True, token=token, env={"FAKE_FINISH": "1"})
    assert ran["status"] == "ran" and ran["site"] == site
    assert ran["run_dir"] == str(fake.runs / site / run_c)

    exact, _ = fake.call(remove=held)                                        # now an exact key match
    assert _check_plain_ask(exact, site, key_site=False) == token
    assert "also covers this network, not used: acme (192.0.2.0/24)" in _lines(exact)

    second, _ = fake.call(remove=held, new_site=True)                        # MINOR-5: n=0 in use, so n=1
    assert second["status"] == "ask" and second["site"] != site and SITE_RE.fullmatch(second["site"])
    assert second["site_created"] is True


def test_fake_no_mac_network_comes_back_as_a_cover_list(fake):
    fake.set_net(cidr=NET["cidr"], gateway=None, mac="")                    # no gateway: a CIDR-only key
    first, _ = fake.call()
    site = first["site"]
    token = _check_plain_ask(first, site)
    assert first["screen"]["binds"]["gateway_mac"] is None
    assert first["screen"]["binds"]["no_gateway_reason"] == "no-default-route"
    assert fake.call(token=token, env={"FAKE_FINISH": "1"})[0]["status"] == "ran"
    for _ in range(2):                                                       # every repeat: the list, never exact
        repeat, run_id = fake.call()
        assert repeat["cover"] is not None and [i["site"] for i in repeat["cover"]] == [site]
        assert repeat["cover"][0]["use"]["token"] == token and fake.run_folders(run_id) == []
    used, _ = fake.call(use_site=site, token=token, env={"FAKE_FINISH": "1"})
    assert used["status"] == "ran" and used["site"] == site


def test_fake_managed_site_is_refused_by_name(fake):
    for kwargs, text in (({}, "a managed site: use its engagement"), ({"new_site": True}, "a managed site covers")):
        refused, run_id = fake.call(env={"FAKE_QS": "managed"}, **kwargs)
        assert refused["status"] == "refused" and refused["site"] == "client-managed"
        assert text in refused["refusals"][-1]
        assert fake.run_folders(run_id) == []
    assert [p.name for p in fake.sites.iterdir() if p.name.startswith("net-")] == []


def test_fake_widening_is_the_one_ask(fake):
    ask, _ = fake.call(env={"FAKE_QS_WIDENED": "192.0.2.0/25"})
    _check_plain_ask(ask, ask["site"])
    assert ask["widened"] == {"was": ["192.0.2.0/25"], "now": NET["cidr"]}
    lines = _lines(ask)
    assert lines[-2] == "widened:   scope.allow held 192.0.2.0/25 and now holds all of 192.0.2.0/24"


def test_fake_choose_and_refused_write_nothing(fake):
    choose, run_a = fake.call(env={"FAKE_QS": "choose"})
    assert choose["status"] == "choose" and choose["rc"] == 2 and choose["site"] is None
    assert choose["screen"] is None and choose["proposal"]["site"] is None
    assert choose["choices"] == [{"cidr": NET["cidr"], "remove": [OTHER]},
                                 {"cidr": OTHER, "remove": [NET["cidr"]]}]
    refused, run_b = fake.call(env={"FAKE_QS": "refused"})
    assert refused["status"] == "refused" and refused["rc"] == 2 and refused["site"] is None
    assert refused["refusals"]
    unknown, _ = fake.call(remove=("203.0.113.0/24",))                       # not a proposed network
    assert unknown["status"] == "refused" and unknown["site"] is None
    fake.set_net(**{**NET, "mac": ""})                                       # half a read: retry, nothing written
    half, _ = fake.call()
    assert half["status"] == "refused" and "retry in a moment" in half["refusals"][-1]
    assert list(fake.sites.iterdir()) == [] and fake.run_folders(run_a) == fake.run_folders(run_b) == []


def test_fake_refuses_a_run_id_that_exists_under_any_site(fake):
    (fake.runs / "elsewhere" / RUN_ID).mkdir(parents=True)
    obj, _ = fake.call(run_id=RUN_ID)
    assert obj["status"] == "refused" and obj["site"] is None
    assert f"run {RUN_ID} already exists" in obj["refusals"][-1]
    assert list(fake.sites.iterdir()) == []


@pytest.mark.parametrize("mode", ["none", "garbled", "crash"])
def test_fake_modes_with_no_object(fake, mode):
    proc, run_id = fake.start(env={"FAKE_QS": mode})
    proc.wait(timeout=60)
    text = call_paths(fake.runs, run_id).answer.read_text()
    with pytest.raises(ValueError):
        json.loads(text)


def test_fake_needs_its_dirs_and_known_flags(fake, tmp_path):
    for drop in ("SCAN_RUNS_DIR", "SCAN_SITES_DIR"):
        env = {"PATH": os.environ.get("PATH", ""), "SCAN_RUNS_DIR": str(fake.runs),
               "SCAN_SITES_DIR": str(fake.sites)}
        del env[drop]
        proc = subprocess.run([sys.executable, FAKE, *build_argv(sys.executable, RUN_ID)[1:]],
                              cwd=REPO_ROOT, env=env, capture_output=True, timeout=60)
        assert proc.returncode == 2 and proc.stdout == b""
    proc = subprocess.run([sys.executable, FAKE, *build_argv(sys.executable, RUN_ID)[1:], "--profile", "quick"],
                          cwd=REPO_ROOT, env={**os.environ, "SCAN_RUNS_DIR": str(fake.runs),
                                              "SCAN_SITES_DIR": str(fake.sites)},
                          capture_output=True, timeout=60)
    assert proc.returncode == 2 and proc.stdout == b""
    assert list(fake.sites.iterdir()) == []


def test_fake_holds_until_told_and_stops_on_sigint(fake, tmp_path):
    hold = tmp_path / "go"
    proc, run_id = fake.start(env={"FAKE_QS_HOLD": str(hold)})
    time.sleep(0.5)
    assert proc.poll() is None                                               # held: no answer yet
    hold.touch()
    token = fake.answer(proc, run_id)["screen"]["token"]

    proc, run_id = fake.start(token=token)
    run_json = None
    for _ in range(300):
        found = fake.run_folders(run_id)
        if found and (found[0] / "run.json").is_file():
            run_json = found[0] / "run.json"
            break
        time.sleep(0.05)
    assert run_json is not None and json.loads(run_json.read_text())["state"] == "running"
    assert proc.poll() is None
    os.kill(proc.pid, signal.SIGINT)
    obj = fake.answer(proc, run_id)
    assert obj["status"] == "ran" and obj["rc"] != 0
    assert json.loads(run_json.read_text())["state"] == "stopped"


# --- fix round 2 (pen opus-high R2): ONE-STOP, copied/warning lines, cover listing ---------------

ONE_STOP = "this call changed the scope: confirm this screen again"           # R e95b7fe cli.py


def _key(cidr, mac):
    import hashlib
    return "net-" + hashlib.sha256(f"{cidr}|{mac}".encode()).hexdigest()[:10]


def test_fake_copies_covering_lines_into_a_new_site(fake):
    fake.env["FAKE_QS_COVERED"] = json.dumps([
        {"site": "acme", "allow": NET["cidr"], "deny": ["192.0.2.250/32"], "fragile": ["192.0.2.50/32"]},
        {"site": "beta", "allow": NET["cidr"], "fragile": ["192.0.2.60/32", "192.0.2.50/32"]}])
    ask, _ = fake.call()
    assert [(i["site"], i["scope"]["deny_lines"], i["scope"]["fragile_lines"]) for i in ask["cover"]] == [
        ("acme", 1, 1), ("beta", 0, 2)]
    new, run_id = fake.call(new_site=True)
    _check_plain_ask(new, new["site"])
    assert new["screen"]["binds"]["deny"] == ["192.0.2.250/32"]
    assert new["screen"]["binds"]["fragile"] == ["192.0.2.50/32", "192.0.2.60/32"]
    lines = _lines(new)
    copied = [line for line in lines if line.startswith("copied:")]
    assert copied == ["copied:    deny 192.0.2.250/32 (from site acme)",
                      "copied:    fragile 192.0.2.50/32 (from site acme, beta)",
                      "copied:    fragile 192.0.2.60/32 (from site beta)"]
    assert not any(line.startswith("warning:") for line in lines)              # all copied: nothing lacking
    assert (fake.sites / new["site"] / "scope.fragile").read_text().count("# from site ") == 2
    assert fake.run_folders(run_id) == []


def test_fake_exact_winner_warns_of_lines_it_lacks(fake):
    fake.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": NET["cidr"]}])
    token = fake.call(new_site=True)[0]["screen"]["token"]
    site = fake.call(new_site=True, token=token, env={"FAKE_FINISH": "1"})[0]["site"]
    (fake.sites / "acme" / "scope.fragile").write_text("192.0.2.70/32\n")       # a line the winner lacks
    exact, _ = fake.call()
    assert exact["site"] == site and exact["cover"] is None
    lines = _lines(exact)
    at = lines.index("also covers this network, not used: acme (192.0.2.0/24)")
    assert lines[at + 1] == ("warning:   site acme holds deny none and fragile 192.0.2.70/32: "
                             "not applied to this site, whose own scope is used")
    assert exact["screen"]["binds"]["fragile"] == []                              # never hashed


def test_fake_one_stop_asks_once_more_with_the_same_token(fake):
    token = fake.call()[0]["screen"]["token"]
    stop, run_a = fake.call(token=token, env={"FAKE_QS_ONESTOP": "1"})
    assert stop["status"] == "ask" and stop["screen"]["token"] == token
    assert stop["asked_again"] == [ONE_STOP] and fake.run_folders(run_a) == []
    ran, _ = fake.call(token=token, env={"FAKE_QS_ONESTOP": "1", "FAKE_FINISH": "1"})
    assert ran["status"] == "ran"


def test_fake_widening_on_a_confirm_is_one_stop_never_ran(fake):
    first = fake.call()[0]
    token = first["screen"]["token"]
    assert first["widened"] is None                                            # no rewrite, no widening
    stop, run_a = fake.call(token=token, env={"FAKE_QS_WIDENED": "192.0.2.0/25"})  # plants the /25, rewrites it
    assert stop["status"] == "ask" and stop["widened"] == {"was": ["192.0.2.0/25"], "now": NET["cidr"]}
    assert stop["asked_again"] == [ONE_STOP] and stop["screen"]["token"] == token
    assert fake.run_folders(run_a) == []
    ran, _ = fake.call(token=token, env={"FAKE_QS_WIDENED": "192.0.2.0/25", "FAKE_FINISH": "1"})
    assert ran["status"] == "ran" and ran["widened"] is None                    # planted once: nothing rewritten now


def test_fake_cover_listing_drafts_and_template_copies(fake):
    # MINOR-E: the drafts are the fake's own (another gateway's key sites, never confirmed)
    for mac in ("02:00:5e:00:00:99", "02:00:5e:00:00:98", "02:00:5e:00:00:97"):
        fake.set_net(**{**NET, "mac": mac})
        assert fake.call()[0]["site"] == _key(NET["cidr"], mac)
    with_line, untouched, emptied = (_key(NET["cidr"], m) for m in ("02:00:5e:00:00:99", "02:00:5e:00:00:98",
                                                                     "02:00:5e:00:00:97"))
    with (fake.sites / with_line / "scope.fragile").open("a") as f:
        f.write("192.0.2.50/32\n")
    (fake.sites / emptied / "scope.fragile").write_text("")                    # empty is not the header: holds lines
    tmpl = fake.sites / "tmpl-copy"
    tmpl.mkdir()
    (tmpl / "site.yml").write_text("name: tmpl-copy\ndisplay_name: Copy\n")
    (tmpl / "scope.allow").write_bytes((REPO_ROOT / "sites" / "example" / "scope.allow").read_bytes())
    fake.set_net(**NET)
    ask, _ = fake.call()
    assert sorted(i["site"] for i in ask["cover"]) == sorted([with_line, emptied])   # QSPN-DRAFT-2
    assert untouched not in [i["site"] for i in ask["cover"]]


def test_fake_cover_lists_a_key_shaped_draft_whose_allow_lost_the_mark(fake):
    # NIT-1 (opus-high 225ef56): sitekey.site_state is in_use for a never-confirmed key site whose scope.allow
    # is not ours (no PROPOSED_MARK, not the template's copy): a hand edit, so it covers and is listed
    fake.set_net(**{**NET, "mac": "02:00:5e:00:00:96"})
    hand = fake.call()[0]["site"]
    assert hand == _key(NET["cidr"], "02:00:5e:00:00:96")
    (fake.sites / hand / "scope.allow").write_text(f"{NET['cidr']}\n")           # no mark; deny/fragile bare
    fake.set_net(**NET)
    ask, _ = fake.call()
    assert isinstance(ask["cover"], list) and ask["cover"]
    assert [i["site"] for i in ask["cover"]] == [hand]
    assert ask["cover"][0]["why"] is None and ask["cover"][0]["use"]["token"]


def test_fake_first_call_does_not_replace_the_templates_line(fake):
    # NEXT 102 (scanengine/cli.py:1256-1258): a scope.allow still byte-equal to the template's is nobody's
    # scope, so the first scope write for any network reports nothing in `replaced` (old = []); the same
    # for 192.0.2.0/24 itself, and on every later call
    fake.set_net(cidr="198.51.100.0/24", gateway="198.51.100.1", mac=NET["mac"])
    first, _ = fake.call()
    assert first["site_created"] is True and first["proposal"]["written"] is True
    assert first["proposal"]["replaced"] == [] and first["widened"] is None
    again, _ = fake.call()
    assert again["proposal"]["replaced"] == [] and again["proposal"]["unchanged"] is True
    fake.set_net(**NET)
    own, _ = fake.call()
    assert own["site_created"] is True and own["proposal"]["written"] is True
    assert own["proposal"]["replaced"] == []


def test_fake_new_site_warns_when_its_draft_already_holds_lines(fake):
    # MINOR-D: the second --new-site reuses the draft, which holds the copied lines now: no new union,
    # a warning for what the covering site holds beyond them, in that file's own order
    fake.env["FAKE_QS_COVERED"] = json.dumps([{"site": "acme", "allow": NET["cidr"], "fragile": ["192.0.2.50/32"]}])
    first, _ = fake.call(new_site=True)
    assert "copied:    fragile 192.0.2.50/32 (from site acme)" in _lines(first)
    (fake.sites / "acme" / "scope.fragile").write_text("192.0.2.50/32\n192.0.2.70/32\n192.0.2.65/32\n")
    again, _ = fake.call(new_site=True)
    assert again["site"] == first["site"]
    lines = _lines(again)
    assert not any(line.startswith("copied:") for line in lines)
    assert ("warning:   site acme holds deny none and fragile 192.0.2.70/32, 192.0.2.65/32: "
            "not applied to this site, whose own scope is used") in lines
    assert again["screen"]["binds"]["fragile"] == ["192.0.2.50/32"]


NO_GATEWAY_NOTE = ("the default route (192.0.2.1 on eth0) does not lead through eth1: no gateway recorded for "
                   "198.51.100.0/24 (a move is detected by the address range only)")


def test_fake_choose_second_network_is_the_engines(fake):
    choose, _ = fake.call(env={"FAKE_QS": "choose"})
    second = choose["proposal"]["networks"][1]
    assert (second["cidr"], second["iface"], second["gateway_ip"], second["gateway_mac"],
            second["no_gateway_reason"]) == (OTHER, "eth1", None, None, "route-on-other-interface")
    assert choose["proposal"]["notes"] == [NO_GATEWAY_NOTE,
                                           "one network per scan for now: drop the others with --remove CIDR"]
    picked, _ = fake.call(remove=(NET["cidr"],), env={"FAKE_QS": "choose"})     # the no-gateway one
    assert picked["status"] == "ask" and picked["screen"]["binds"]["gateway_mac"] is None
    assert picked["screen"]["binds"]["no_gateway_reason"] == "route-on-other-interface"
    assert picked["site"] == _key(OTHER, "")


def test_fake_ran_names_the_report(fake):
    token = fake.call()[0]["screen"]["token"]
    ran, run_id = fake.call(token=token, env={"FAKE_FINISH": "1"})
    assert ran["report"] == str(fake.runs / ran["site"] / run_id / "report.html")
    assert Path(ran["report"]).is_file()


def test_fake_no_network_is_the_engines_refusal(fake):
    obj, _ = fake.call(env={"FAKE_QS": "refused"})
    assert obj["status"] == "refused" and obj["site"] is None
    prop = obj["proposal"]
    assert prop["site"] is None and prop["networks"] == [] and prop["removed"] == []
    assert prop["excluded"] == [{"interface": "eth0 203.0.113.10/24",
                                 "reason": "public address: external scans use their own path"}]
    assert (prop["discover_estimate_s"], prop["discover_estimate"]) == (0, "0 s")
    assert obj["refusals"][-1] == ("scope propose: no network to propose: connect this machine to the "
                                   "network you want to scan")
    assert list(fake.sites.iterdir()) == []


def test_fake_widened_lists_every_held_line(fake):
    ask, _ = fake.call(env={"FAKE_QS_WIDENED": "192.0.2.0/25,203.0.113.0/24"})
    assert ask["widened"] == {"was": ["192.0.2.0/25", "203.0.113.0/24"], "now": NET["cidr"]}


def test_fake_texts_match_the_engine(fake):
    choose, _ = fake.call(env={"FAKE_QS": "choose"})
    assert "one network per scan for now: drop the others with --remove CIDR" in choose["proposal"]["notes"]
    one, _ = fake.call(remove=(OTHER,), env={"FAKE_QS": "choose"})
    assert choose["proposal"]["discover_estimate_s"] > one["proposal"]["discover_estimate_s"]   # summed
    refused, _ = fake.call(new_site=True, env={"FAKE_QS": "managed"})
    assert refused["refusals"][-1] == "quickstart: a managed site covers this network; nothing written"


def test_fake_staged_one_click_advances_and_stops_as_the_engine_does(fake, tmp_path):
    """NEXT 254: FAKE_STAGE_FILES + FAKE_GATE on a confirmed one-click scan: each stage runs until the
    gate passes it; a Stop mid-versions still runs vulns and analyse, as scanengine/pipeline.py does."""
    import live_fixture
    first, _ = fake.call()
    token = _check_plain_ask(first, first["site"])
    files = live_fixture.write_stage_dirs(tmp_path / "stage-files", 4,     # its own folder: not fake.sites
                                           live_fixture.site_scope(tmp_path / "fixture-site"))
    gate = tmp_path / "gate"
    proc, run_id = fake.start(token=token, env={"FAKE_STAGE_FILES": str(files), "FAKE_GATE": str(gate)})
    run_dir = fake.runs / first["site"] / run_id

    def stage(name):
        try:
            return json.loads((run_dir / "run.json").read_text())["stages"][name]
        except (OSError, ValueError, KeyError):
            return {}

    def wait(predicate):
        end = time.monotonic() + 30
        while time.monotonic() < end and not predicate():
            time.sleep(0.05)
        return predicate()

    assert wait(lambda: stage("discover").get("state") == "running")
    assert not (run_dir / "hosts.json").exists()
    gate.write_text("2")
    assert wait(lambda: stage("versions").get("state") == "running")
    assert (run_dir / "hosts.json").is_file() and (run_dir / "ports.json").is_file()
    assert stage("vulns")["state"] == "queued"
    os.kill(proc.pid, signal.SIGINT)
    obj = fake.answer(proc, run_id)
    assert obj["status"] == "ran" and obj["rc"] == 1
    stages = json.loads((run_dir / "run.json").read_text())["stages"]
    assert (stages["versions"]["state"], stages["versions"]["reason"]) == ("stopped", "stopped by user")
    assert (stages["smb"]["state"], stages["smb"]["reason"]) == ("stopped", "run stopped before this stage")
    assert [stages[s]["state"] for s in ("vulns", "analyse")] == ["done", "done"]
    assert [stages[s]["state"] for s in ("analyst", "report")] == ["stopped", "stopped"]
    assert (run_dir / "inventory.json").is_file()
