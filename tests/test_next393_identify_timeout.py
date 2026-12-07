"""NEXT 393: an identity probe that runs out of time is its own answer, never "the wrong binary".

On 1 Dec a busy host (three test suites) took ~30 s over the probe inventory and nxc and testssl were
refused with "replace it: the binary at ... is not nxc"; both were fine. These tests pin: a timeout is
not a wrong binary; a timed-out tool still never runs (fail safe, its own message, no "replace");
a timed-out probe is retried exactly once with a longer limit; a wrong binary is refused exactly as
before; the per-tool probes run in a bounded parallel pool that gives the serial answers and runs the
same argv. Every `run` here is a fake: no test starts a real tool.
"""
import subprocess
import threading
import time

import pytest

from scanengine import doctor, tools
from scanengine.stages import unusable_reason, usable
from helpers import make_ctx

# The first line each tool's own probe prints (tests/test_tools.py GENUINE, 13 Nov builds).
GENUINE = {
    "nmap": "Nmap version 7.92 ( https://nmap.org )\n",
    "nuclei": "[INF] Nuclei Engine Version: v3.4.10\n",
    "naabu": "\t\tprojectdiscovery.io\n[INF] Current Version: 2.7.0\n",
    "httpx": "\t\tprojectdiscovery.io\n[INF] Current Version: v1.12.0\n",
    "arp-scan": "arp-scan 1.10.0\n",
    "ssh-audit": "# ssh-audit v3.9.0, https://github.com/jtesta/ssh-audit\n  --skip-rate-test      skip the connection rate test\n",
    "testssl": "    testssl.sh version 3.2.5 from https://testssl.sh/\n",
    "nxc": "usage: nxc [-h] [--version]\n    Netexec: a network execution tool\n",
    "ping": "ping from iputils 20240117\n",
}
# r2 MUST-1: the rejection is path-free (it reaches run.json and the client's report); the hand check is
# only in the operator's places (the doctor's fix line, `scan tools`)
BUSY_NXC = "could not confirm nxc in time: the machine is busy; try again"


def proc(out="", err=""):
    return subprocess.CompletedProcess([], 0, stdout=out, stderr=err)


class FakeRun:
    """A recording `run`: `answers` is a list of what successive calls return; an exception
    instance in it is raised instead. Every call's argv and kwargs are kept."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


def timeout(limit=10):
    return subprocess.TimeoutExpired(["x"], limit)


# --- identity_check: three answers, only one of them lets a tool run ---------------------------

def test_a_timeout_on_both_tries_is_timed_out_not_wrong():
    run = FakeRun(timeout())
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is tools.Identity.TIMED_OUT
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is not tools.Identity.WRONG


def test_a_wrong_binary_is_wrong_not_timed_out():
    run = FakeRun(proc("1.5.1 - Yippie-Ki-Yay - 0000000\n"))
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is tools.Identity.WRONG


def test_the_genuine_tool_is_confirmed():
    run = FakeRun(proc(GENUINE["nxc"]))
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is tools.Identity.CONFIRMED


def test_a_binary_that_cannot_be_started_is_still_wrong():
    # OSError (permission denied, bad interpreter) is a real fault of the file: unchanged
    run = FakeRun(OSError("Permission denied"))
    assert tools.identity_check("nmap", "/opt/nmap", run=run) is tools.Identity.WRONG
    assert len(run.calls) == 1                        # no retry: only a timeout is retried


def test_an_unknown_tool_name_is_wrong():
    run = FakeRun(proc("anything"))
    assert tools.identity_check("ghost", "/opt/ghost", run=run) is tools.Identity.WRONG
    assert run.calls == []


def test_identify_is_true_only_for_confirmed():
    assert tools.identify("nxc", "/opt/nxc", run=FakeRun(proc(GENUINE["nxc"]))) is True
    assert tools.identify("nxc", "/opt/nxc", run=FakeRun(timeout())) is False
    assert tools.identify("nxc", "/opt/nxc", run=FakeRun(proc("nope"))) is False


# --- the retry: once, longer, same argv, only on a timeout ---------------------------------------

def test_a_timed_out_probe_is_retried_once_with_a_longer_limit():
    run = FakeRun(timeout(), proc(GENUINE["nxc"]))
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is tools.Identity.CONFIRMED
    assert [kw["timeout"] for _, kw in run.calls] == [10, 30]
    assert tools.IDENTITY_TIMEOUTS == (10, 30)


def test_the_retry_happens_once_only():
    run = FakeRun(timeout())
    tools.identity_check("testssl", "/opt/testssl.sh", run=run)
    assert len(run.calls) == 2


def test_a_retry_that_answers_wrong_is_wrong():
    run = FakeRun(timeout(), proc("testssl\n"))
    assert tools.identity_check("testssl", "/opt/testssl.sh", run=run) is tools.Identity.WRONG


@pytest.mark.parametrize("first", [proc(GENUINE["nmap"]), proc("garbage\n")])
def test_an_answered_probe_is_never_retried(first):
    run = FakeRun(first, proc(GENUINE["nmap"]))
    tools.identity_check("nmap", "/opt/nmap", run=run)
    assert len(run.calls) == 1


def test_the_retry_runs_the_same_fixed_local_argv_with_no_shell():
    run = FakeRun(timeout())
    tools.identity_check("nxc", "/opt/nxc", run=run)
    assert [argv for argv, _ in run.calls] == [["/opt/nxc", "--help"]] * 2
    for _, kw in run.calls:
        assert "shell" not in kw and kw["stdin"] is subprocess.DEVNULL
        assert kw["capture_output"] is True and kw["text"] is True
        assert "env" in kw


def test_both_identity_calls_get_the_scrubbed_environment(monkeypatch):
    """r1 NIT-2: the 10 s call and the 30 s retry each start with `scrubbed_environ()`, never the
    operator's shell: a phone-home and a proxy variable planted in os.environ reach neither."""
    monkeypatch.setenv("PDCP_X", "upload-me")
    monkeypatch.setenv("https_proxy", "http://198.51.100.7:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.7:3128")
    run = FakeRun(timeout(), timeout())
    assert tools.identity_check("nxc", "/opt/nxc", run=run) is tools.Identity.TIMED_OUT
    assert [kw["timeout"] for _, kw in run.calls] == [10, 30]
    for _, kw in run.calls:
        assert kw["env"] == tools.scrubbed_environ()
        assert not {"PDCP_X", "https_proxy", "HTTPS_PROXY"} & set(kw["env"])


def test_the_total_identity_wait_per_tool_is_bounded():
    assert sum(tools.IDENTITY_TIMEOUTS) <= 40
    assert len(tools.IDENTITY_TIMEOUTS) == 2


# --- ToolInfo: a timed-out tool is always a rejected one -------------------------------------------

def test_a_timed_out_tool_info_must_carry_a_rejection():
    with pytest.raises(ValueError):
        tools.ToolInfo("nxc", "/opt/nxc", False, None, None, timed_out=True)
    info = tools.ToolInfo("nxc", "/opt/nxc", False, None, BUSY_NXC, timed_out=True)
    assert tools.paths({"nxc": info}) == {}


def test_the_busy_reason_is_plain_words_and_never_says_replace():
    assert tools.TIMED_OUT.format(name="nxc") == BUSY_NXC
    assert "replac" not in tools.TIMED_OUT.lower() and "not nxc" not in BUSY_NXC


@pytest.mark.parametrize("path", ["/opt/nxc", "/opt/my tools/nxc"])
def test_the_busy_rejection_names_no_path_and_no_hand_check(found_all, monkeypatch, path):
    """r2 MUST-1: `rejected` is the client-report text (run.json, report-main's tool table, the annex's
    pre-run line): it never names the scanner's path or tells the reader to run anything."""
    monkeypatch.setattr(tools, "find", lambda name, search=None: path if name == "nxc"
                        else f"/opt/{tools.BINARIES[name][0]}")
    nxc = tools.inventory(probe=True, run=nxc_at(path, timed_out=("nxc",)))["nxc"]
    assert nxc.timed_out is True and nxc.rejected == BUSY_NXC
    assert "/opt/" not in nxc.rejected and "by hand" not in nxc.rejected
    assert set(tools.TIMED_OUT.replace("{name}", "")) & set("{}") == set()      # {name} is its only field


def test_identity_argv_hands_out_a_copy(monkeypatch):
    """r2 NIT-6: a caller that changes what identity_argv returned never changes a later probe's argv."""
    for name, want in (("nxc", ["--help"]), ("nmap", ["--version"]), ("nuclei", ["-version", "-duc"])):
        got = tools.identity_argv(name)
        got.append("-u")
        got[0] = "--evil"
        run = FakeRun(proc(GENUINE[name]))
        assert tools.identity_check(name, f"/opt/{name}", run=run) is tools.Identity.CONFIRMED
        assert run.calls[0][0] == [f"/opt/{name}", *want]
        assert tools.identity_argv(name) == want
        assert tools.hand_check(name, f"/opt/{name}") == " ".join([f"/opt/{name}", *want])


@pytest.mark.parametrize("name", sorted(tools.BINARIES))
def test_the_hand_check_is_the_tools_own_identity_argv(name):
    """r1 NIT-4: a binary that really hangs reads "busy" for ever, so the words name the one command
    that tells the operator which it is: the identity probe's own fixed argv on that path, never a
    guessed `--version` (iputils ping refuses it; nxc proves itself only through --help)."""
    path = f"/opt/{name}"
    run = FakeRun(proc(GENUINE[name]))
    tools.identity_check(name, path, run=run)
    assert run.calls[0][0] == [path, *tools.identity_argv(name)]
    assert tools.hand_check(name, path) == " ".join(run.calls[0][0])


def test_the_hand_check_quotes_a_path_it_could_not_copy_as_one_word():
    # the words are for copying into a shell: a path with a blank or a ; stays one word, runs nothing else
    assert tools.hand_check("nmap", "/opt/my tools/nmap;id") == "'/opt/my tools/nmap;id' --version"


def test_the_hand_check_for_a_name_with_no_identity_argv_still_names_a_version_call():
    # no row has this today (every TIMED_OUT row is a tool with an identity); fail to the plain words
    assert tools.identity_argv("not-a-tool") is None
    assert tools.hand_check("not-a-tool", "/opt/x") == "/opt/x --version"


# --- inventory: a timed-out tool is not run, a wrong one is refused as before --------------------

def answer_by_argv(timed_out=(), wrong=(), seen=None):
    """A `run` for a whole inventory over found binaries at /opt/<name>: each tool's probes answer
    genuine, except the `timed_out` ones (every call times out) and the `wrong` ones (garbage)."""
    lock = threading.Lock()

    def run(argv, **kwargs):
        name = next(n for n in tools.BINARIES if argv[0] == f"/opt/{tools.BINARIES[n][0]}")
        if seen is not None:
            with lock:
                seen.append((tuple(argv), kwargs.get("timeout"), kwargs.get("shell")))
        if name in timed_out:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if name in wrong:
            return proc("garbage 1.0\n")
        return proc(GENUINE[name])
    return run


def nxc_at(path, **kw):
    """answer_by_argv, with nxc found at `path` (which may hold a blank) instead of /opt/nxc."""
    base = answer_by_argv(**kw)
    return lambda argv, **k: base(["/opt/nxc", *argv[1:]] if argv[0] == path else argv, **k)


@pytest.fixture
def found_all(tmp_path, monkeypatch):
    """Every tool found at /opt/<binary>, nothing on disk and nothing executed."""
    monkeypatch.setattr(tools, "find", lambda name, search=None: f"/opt/{tools.BINARIES[name][0]}")
    monkeypatch.setattr(tools.os, "geteuid", lambda: 0)          # no getcap call either way


def test_a_timed_out_tool_is_rejected_with_the_busy_reason_and_not_in_paths(found_all):
    infos = tools.inventory(probe=True, run=answer_by_argv(timed_out=("nxc",)))
    nxc = infos["nxc"]
    assert nxc.path == "/opt/nxc" and nxc.timed_out is True
    assert nxc.rejected == BUSY_NXC and nxc.version is None
    assert "nxc" not in tools.paths(infos)
    assert infos["nmap"].rejected is None and infos["nmap"].timed_out is False
    assert "nmap" in tools.paths(infos)


def test_a_timed_out_tool_gets_no_version_probe(found_all):
    seen = []
    tools.inventory(probe=True, run=answer_by_argv(timed_out=("testssl",), seen=seen))
    testssl = [argv for argv, _, _ in seen if argv[0] == "/opt/testssl"]
    assert len(testssl) == 2                          # the probe and its one retry, then nothing


def test_a_wrong_binary_is_still_refused_exactly_as_before(found_all):
    infos = tools.inventory(probe=True, run=answer_by_argv(wrong=("nxc",)))
    assert infos["nxc"].rejected == "not nxc: identity check failed"
    assert infos["nxc"].timed_out is False
    assert "nxc" not in tools.paths(infos)


@pytest.mark.parametrize("odd", [None, "maybe", "confirmed", True, 1])
def test_an_unexpected_identity_answer_fails_closed_as_wrong(found_all, monkeypatch, odd):
    """Allow-only (pen, NEXT 393 r0): only Identity.CONFIRMED gives a runnable row. None, a plain
    string (even the enum's own value "confirmed"), True: refused with the wrong-binary words."""
    monkeypatch.setattr(tools, "identity_check", lambda name, path, **kw: odd)
    infos = tools.inventory(probe=True, run=answer_by_argv())
    # the binary rows; a script tool with no interpreter found is not probed at all (Task 6)
    assert all(i.rejected == f"not {n}: identity check failed" and not i.timed_out
               for n, i in infos.items() if n in tools.BINARIES)
    assert tools.paths(infos) == {}


def test_a_timed_out_tool_is_not_usable_by_its_stage(found_all, tmp_path):
    infos = tools.inventory(probe=True, run=answer_by_argv(timed_out=("nxc",)))
    ctx = make_ctx(tmp_path, tools=infos)
    assert usable(ctx, "nxc") is None
    assert unusable_reason(ctx, "nxc") == BUSY_NXC


# --- parallel: bounded, the serial answers, the same argv ----------------------------------------

def test_parallel_gives_the_same_answers_as_serial(found_all, monkeypatch):
    run = answer_by_argv(timed_out=("nxc",), wrong=("httpx",))
    parallel = tools.inventory(probe=True, run=run)
    monkeypatch.setattr(tools, "PROBE_WORKERS", 1)
    serial = tools.inventory(probe=True, run=run)
    assert parallel == serial
    # the order a reader sees is kept: the binaries, then the script tools (Task 6)
    assert list(parallel) == [*tools.BINARIES, *tools.SCRIPT_TOOLS]
    assert {n: (i.rejected, i.timed_out, i.version)
            for n, i in parallel.items() if n in tools.BINARIES} == {
        n: (BUSY_NXC, True, None) if n == "nxc"
        else ("not httpx: identity check failed", False, None) if n == "httpx"
        else (None, False, tools.version(n, f"/opt/{tools.BINARIES[n][0]}", run=run))
        for n in tools.BINARIES}


def test_parallel_runs_the_same_argv_as_serial(found_all, monkeypatch):
    run_p, run_s = [], []
    tools.inventory(probe=True, run=answer_by_argv(timed_out=("testssl",), seen=run_p))
    monkeypatch.setattr(tools, "PROBE_WORKERS", 1)
    tools.inventory(probe=True, run=answer_by_argv(timed_out=("testssl",), seen=run_s))
    assert sorted(run_p) == sorted(run_s)
    assert all(shell is None for _, _, shell in run_p)
    # no new external command: every argv is a tool's IDENTITY or VERSION_ARGS argv
    allowed = set()
    for n, binaries in tools.BINARIES.items():
        ident = tools.IDENTITY[n][0] or tools.VERSION_ARGS[n]
        allowed |= {(f"/opt/{binaries[0]}", *ident), (f"/opt/{binaries[0]}", *tools.VERSION_ARGS[n])}
    assert {argv for argv, _, _ in run_p} <= allowed


def test_the_probes_really_run_in_parallel(found_all):
    """Two tools' identity probes meet at a barrier: a serial inventory would wait there alone."""
    barrier, first = threading.Barrier(2, timeout=5), {"/opt/nmap": True, "/opt/nxc": True}
    base = answer_by_argv()

    def run(argv, **kwargs):
        if first.pop(argv[0], False):                   # each tool's first (identity) probe only
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                raise AssertionError("the probes ran one after another")
        return base(argv, **kwargs)
    infos = tools.inventory(probe=True, run=run)
    assert infos["nmap"].rejected is None and infos["nxc"].rejected is None


@pytest.mark.parametrize("workers", [None, 3])
def test_the_pool_is_bounded(found_all, monkeypatch, workers):
    if workers is not None:
        monkeypatch.setattr(tools, "PROBE_WORKERS", workers)
    lock, live, peak = threading.Lock(), [0], [0]
    base = answer_by_argv()

    def run(argv, **kwargs):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.05)
        with lock:
            live[0] -= 1
        return base(argv, **kwargs)
    tools.inventory(probe=True, run=run)
    assert 2 <= peak[0] <= tools.PROBE_WORKERS
    assert 2 <= tools.PROBE_WORKERS <= len(tools.BINARIES) + len(tools.SCRIPT_TOOLS)


def test_an_error_in_one_probe_still_stops_the_inventory(found_all):
    # anything a probe cannot classify is not swallowed: the inventory fails and no run starts
    base = answer_by_argv()

    def run(argv, **kwargs):
        if argv[0] == "/opt/nuclei":
            raise ValueError("unparseable")
        return base(argv, **kwargs)
    with pytest.raises(ValueError):
        tools.inventory(probe=True, run=run)


def test_a_page_view_inventory_runs_nothing_and_uses_no_pool(found_all, monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("ran a tool")
    monkeypatch.setattr(tools, "ThreadPoolExecutor", boom)
    infos = tools.inventory(run=boom)
    assert all(i.rejected is None and not i.timed_out for i in infos.values())


# --- the doctor and the run's refusal: busy, not "replace it" --------------------------------------

def busy_infos(name="nxc", path=None):
    infos = {n: tools.ToolInfo(n, f"/opt/{n}", n in tools.RAW_TOOLS) for n in tools.STAGE_TOOLS}
    infos[name] = tools.ToolInfo(name, path or f"/opt/{name}", False, None,
                                 tools.TIMED_OUT.format(name=name), timed_out=True)
    return infos


def test_the_doctor_says_busy_for_a_timed_out_tool_and_still_blocks(monkeypatch):
    checks = doctor._tool_checks(busy_infos("nmap"), ["discover"])
    got = next(c for c in checks if c.id == "tool:nmap")
    assert got.ok is False and got.blocking is True                 # the run is still refused
    assert got.detail == "could not confirm nmap in time: the machine is busy; try again"
    assert got.fix == ("try again in a few minutes: the machine was too busy to confirm nmap; "
                       "if a quiet machine still says this, run /opt/nmap --version by hand")
    assert got.fix == doctor.BUSY.format(name="nmap", path="/opt/nmap",
                                         check=tools.hand_check("nmap", "/opt/nmap"))
    assert "replac" not in (got.detail + got.fix).lower()


# r2 MINOR-2: the fix line's hand check is each tool's own identity argv, spelled out here (never computed
# from the code under test), so a doctor that falls back to `<path> --version` fails on nxc and the PD tools
HAND_CHECKS = [("nxc", "/opt/nxc", ["smb"], "/opt/nxc --help"),
               ("naabu", "/opt/naabu", ["ports"], "/opt/naabu -version -duc"),
               ("nuclei", "/opt/nuclei", ["web"], "/opt/nuclei -version -duc"),
               ("ping", "/opt/ping", ["discover"], "/opt/ping -V"),
               ("nmap", "/opt/my tools/nmap", ["discover"], "'/opt/my tools/nmap' --version")]


@pytest.mark.parametrize("name, path, stages, check", HAND_CHECKS)
def test_the_doctor_fix_names_the_tools_own_hand_check(name, path, stages, check):
    got = next(c for c in doctor._tool_checks(busy_infos(name, path), stages) if c.id == f"tool:{name}")
    assert got.ok is False
    assert got.fix == (f"try again in a few minutes: the machine was too busy to confirm {name}; "
                       f"if a quiet machine still says this, run {check} by hand")
    assert got.detail == f"could not confirm {name} in time: the machine is busy; try again"
    assert got.fix.count("by hand") == 1 and "by hand" not in got.detail


def test_the_doctor_still_says_replace_it_for_a_wrong_binary():
    infos = busy_infos("nmap")
    infos["nmap"] = tools.ToolInfo("nmap", "/opt/nmap", True, None, "not nmap: identity check failed")
    got = next(c for c in doctor._tool_checks(infos, ["discover"]) if c.id == "tool:nmap")
    assert got.fix == "replace it: the binary at /opt/nmap is not nmap" and got.blocking is True


def test_a_timed_out_tool_is_not_usable_for_the_doctor():
    assert doctor._usable(busy_infos("nmap"), "nmap") is False
    assert [c.id for c in doctor._caps_checks(busy_infos("nmap"))] == ["caps:arp-scan", "caps:naabu"]


# --- the console's cache of a busy answer (r1 MINOR-1) -------------------------------------------
# A tool still unconfirmed after 40 s made every page view and every POST /scans probe again (40 s+,
# nine processes each), and concurrent views each ran their own. A busy answer is now kept for
# BUSY_REPROBE_AFTER_S on a monotonic clock, one lock makes concurrent gate calls share one probe, and
# the kept answer still keeps the tool out: it is the same rejected row, and the engine re-probes at
# cmd_run whatever the console holds.

class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def busy_answer():
    return busy_infos("nxc")


def clean_answer():
    return {n: tools.ToolInfo(n, f"/opt/{n}", n in tools.RAW_TOOLS) for n in tools.STAGE_TOOLS}


class Seam:
    """A fake `tools.inventory` that counts its probing calls and answers from `answer()`."""

    def __init__(self, answer, gate=None):
        self.answer, self.gate, self.probes = answer, gate, 0
        self.lock = threading.Lock()

    def __call__(self, search=None, probe=False):
        assert probe is True
        with self.lock:
            self.probes += 1
        if self.gate is not None:
            assert self.gate.wait(5), "the slow probe was never let go"
        return self.answer()


@pytest.fixture
def console(monkeypatch):
    from app import web_scans
    clock = Clock()
    monkeypatch.setattr(web_scans, "_PROBED", None)
    monkeypatch.setattr(web_scans, "_clock", clock, raising=False)    # RED at 798e8572 had none
    return web_scans, clock


def test_the_busy_reprobe_wait_is_a_minute_on_the_monotonic_clock():
    from app import web_scans
    assert web_scans.BUSY_REPROBE_AFTER_S == 60
    assert web_scans._clock is time.monotonic


def test_two_calls_inside_the_window_probe_once_and_the_tool_stays_out(console, monkeypatch):
    web_scans, clock = console
    seam = Seam(busy_answer)
    monkeypatch.setattr(tools, "inventory", seam)
    first = web_scans._probed_inventory()
    clock.now += web_scans.BUSY_REPROBE_AFTER_S - 0.5
    second = web_scans._probed_inventory()
    assert seam.probes == 1
    for infos in (first, second):                       # the kept answer still refuses the tool
        assert infos["nxc"].timed_out is True and infos["nxc"].rejected
        assert "nxc" not in tools.paths(infos)


def test_a_call_after_the_window_probes_again(console, monkeypatch):
    web_scans, clock = console
    seam = Seam(busy_answer)
    monkeypatch.setattr(tools, "inventory", seam)
    web_scans._probed_inventory()
    clock.now += web_scans.BUSY_REPROBE_AFTER_S
    web_scans._probed_inventory()
    assert seam.probes == 2


def test_the_window_counts_from_the_end_of_the_probe(console, monkeypatch):
    # a 40 s probe must not eat the window: the answer is stamped when it comes back
    web_scans, clock = console

    def slow():
        clock.now += 45
        return busy_answer()
    seam = Seam(slow)
    monkeypatch.setattr(tools, "inventory", seam)
    web_scans._probed_inventory()
    clock.now += web_scans.BUSY_REPROBE_AFTER_S - 1
    web_scans._probed_inventory()
    assert seam.probes == 1


@pytest.mark.parametrize("bend", ["backwards", "nan stamp", "nan clock", "inf stamp"])
def test_a_clock_that_runs_backwards_probes_again(console, monkeypatch, bend):
    # an elapsed time the code cannot make sense of is not "inside the window": probe, never trust
    web_scans, clock = console
    seam = Seam(busy_answer)
    monkeypatch.setattr(tools, "inventory", seam)
    web_scans._probed_inventory()
    if bend == "backwards":
        clock.now -= 1
    elif bend == "nan clock":
        clock.now = float("nan")
    else:
        seam_, infos, _ = web_scans._PROBED
        web_scans._PROBED = (seam_, infos, float("nan") if bend == "nan stamp" else float("inf"))
    web_scans._probed_inventory()
    assert seam.probes == 2


def test_a_busy_answer_then_a_clean_one_is_kept_for_good(console, monkeypatch):
    web_scans, clock = console
    answers = [busy_answer(), clean_answer()]
    seam = Seam(lambda: answers.pop(0) if len(answers) > 1 else answers[0])
    monkeypatch.setattr(tools, "inventory", seam)
    web_scans._probed_inventory()
    clock.now += web_scans.BUSY_REPROBE_AFTER_S
    assert "nxc" in tools.paths(web_scans._probed_inventory())
    clock.now += 10 ** 6
    web_scans._probed_inventory()
    assert seam.probes == 2


def test_a_clean_answer_is_never_probed_again(console, monkeypatch):
    web_scans, clock = console
    seam = Seam(clean_answer)
    monkeypatch.setattr(tools, "inventory", seam)
    for step in (0, 1, web_scans.BUSY_REPROBE_AFTER_S, 10 ** 6, -5):
        clock.now += step
        web_scans._probed_inventory()
    assert seam.probes == 1


@pytest.mark.parametrize("cached", [busy_answer, clean_answer])
def test_a_replaced_inventory_is_a_new_host_even_inside_the_window(console, monkeypatch, cached):
    web_scans, clock = console
    first = Seam(cached)
    monkeypatch.setattr(tools, "inventory", first)
    web_scans._probed_inventory()
    second = Seam(busy_answer)
    monkeypatch.setattr(tools, "inventory", second)
    got = web_scans._probed_inventory()
    assert (first.probes, second.probes) == (1, 1)
    assert "nxc" not in tools.paths(got)


@pytest.mark.parametrize("answer", [busy_answer, clean_answer])
def test_concurrent_gate_calls_share_one_probe(console, monkeypatch, answer):
    web_scans, _ = console
    gate = threading.Event()
    seam = Seam(answer, gate=gate)
    monkeypatch.setattr(tools, "inventory", seam)
    n, ready, got = 6, [], []
    lock = threading.Lock()

    def view():
        with lock:
            ready.append(1)
        infos = web_scans._probed_inventory()
        with lock:
            got.append(infos)
    threads = [threading.Thread(target=view) for _ in range(n)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + 5
    while (len(ready) < n or seam.probes < 1) and time.monotonic() < deadline:
        time.sleep(0.001)
    time.sleep(0.02)                         # let the other views reach the gate while the probe runs
    gate.set()
    for t in threads:
        t.join(5)
    assert seam.probes == 1 and len(got) == n
    assert all(infos is got[0] for infos in got)


def test_a_probe_that_raises_caches_nothing_and_the_next_call_probes(console, monkeypatch):
    # fail closed: an inventory error reaches the page (no gate answer is made up), and the lock is let go
    web_scans, _ = console
    calls = []

    def seam(search=None, probe=False):
        calls.append(probe)
        if len(calls) == 1:
            raise ValueError("unparseable")
        return busy_answer()
    monkeypatch.setattr(tools, "inventory", seam)
    with pytest.raises(ValueError):
        web_scans._probed_inventory()
    assert web_scans._PROBED is None
    assert "nxc" not in tools.paths(web_scans._probed_inventory())
    assert calls == [True, True]


# --- the client's reports: a busy tool names no path on the scanner (r2 MUST-1, item 2) -------------
# run.json `tools.<name>.rejected` prints raw in the main report's tool table (report-main.html, "rejected:
# ... (its stage did not use it)"), and `pre_run_gaps` (doctor.gap_lines: each failing check's detail)
# in the annex's pre-run line. Neither may carry the scanner's binary path or an instruction to run it.

def _busy_run(tmp_path, monkeypatch, path, extra_gaps=()):
    from test_report_context import make_site, plant
    monkeypatch.setattr(tools, "find", lambda name, search=None: path if name == "nxc"
                        else f"/opt/{tools.BINARIES[name][0]}")
    monkeypatch.setattr(tools.os, "geteuid", lambda: 0)
    infos = tools.inventory(probe=True, run=nxc_at(path, timed_out=("nxc",)))
    # run.json's `tools`, the shape cmd_run records (scanengine/cli.py, `tools={i.name: ...}`)
    recorded = {i.name: {"path": i.path, "version": i.version, "privileged": i.privileged}
                | ({"rejected": i.rejected} if i.rejected else {})
                for i in infos.values() if i.path}
    gaps = doctor.gap_lines(doctor._tool_checks(infos, ["smb"]), overridden=True) + list(extra_gaps)
    assert any("could not confirm nxc in time" in g for g in gaps)
    make_site(tmp_path)
    return plant(tmp_path, tools=recorded, gaps=gaps)


@pytest.mark.parametrize("path", ["/opt/nxc", "/opt/my tools/nxc"])
def test_the_main_report_and_the_annex_name_no_path_for_a_busy_tool(tmp_path, monkeypatch, path):
    from html import unescape
    from test_report_context import NOW, SITE
    from scanengine import report
    from scanengine.site import load_site
    run_dir = _busy_run(tmp_path, monkeypatch, path)
    ctx = report.build_context(run_dir, load_site(SITE, root=tmp_path), NOW)
    main, annex = unescape(report.render_main(ctx)), unescape(report.render_annex(ctx))
    assert f"rejected: {BUSY_NXC} (its stage did not use it)" in main
    assert f"started despite: {BUSY_NXC}" in annex
    for page in (main, annex):
        assert "/opt/" not in page and "by hand" not in page and "--help" not in page


def test_the_annex_pre_run_line_scrubs_a_path_in_any_gap(tmp_path, monkeypatch):
    """Item 2 (on main before this branch): the templates check's detail names the tree it looked in
    (doctor.NO_TEMPLATES); the annex prints every pre-run gap through no_paths, as Appendix J's reasons."""
    from html import unescape
    from test_report_context import NOW, SITE
    from scanengine import report
    from scanengine.site import load_site
    templates = doctor.NO_TEMPLATES.format(path="/opt/scan/nuclei-templates")
    run_dir = _busy_run(tmp_path, monkeypatch, "/opt/nxc", extra_gaps=[templates])
    annex = unescape(report.render_annex(report.build_context(run_dir, load_site(SITE, root=tmp_path), NOW)))
    assert f"no templates at {report.PATH_SCRUBBED}: no web finding from a template" in annex
    assert "/opt/" not in annex
