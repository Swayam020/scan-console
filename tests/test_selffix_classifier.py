"""NEXT 624c2 (§4, §6, §8; spec tests 6, 7, 8, 10b, 12, 14, 15, 16, 17 and carries C1, C3, C4, C6).

The classifier reads the call's own output (never a tool's screen), keeps the §4.6 windows, the §4.5
device rule and the burst rule, and writes §8's record. In `record` (the only mode 624c2 ships) no
door is called: every action row says `acted: false` and the client report words are empty.

Each test drives `Classifier.after` with a log the call would have appended (from the pre-read
offset, as `Observer` passes it) and a stub guard that records any door call. The real Guard's own
refusals, doors and quiet set are 624a/624b/c1's tests; here the guard is a recorder, so a door call
fails the "record calls no door" test instead of being silently accepted.
"""
import inspect
import json
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

from helpers import make_scope
from scanengine import selffix
from scanengine.grammar import Ctx, Refused
from scanengine.guard import (Guard, QuietRefused, SELF_FIX_STAGES, SELF_FIX_WHY, Stopped,
                              WindowEnded)
from scanengine.intensity import TODAY, Intensity

TOOLS = {"nuclei": {"version": "3.11.1"}, "nmap": {"version": "7.92"}}
GIVEUP = "Skipped {host}:{port} from target list as found unresponsive 2 times\n"
LOSSY = "Warning: {ip} giving up on port because retransmission cap hit (10)\n"


class StubGuard:
    """`current_intensity` plus the three fix doors; a record-mode run must call none of the doors."""

    def __init__(self, intensity=TODAY):
        self.values = intensity
        self.doors = []

    def current_intensity(self):
        return self.values

    def slow_family(self, *args, **kwargs):
        self.doors.append(("slow_family", args, kwargs))
        return {}

    def slow_host(self, *args, **kwargs):
        self.doors.append(("slow_host", args, kwargs))
        return {}

    def quiet(self, *args, **kwargs):
        self.doors.append(("quiet", args, kwargs))
        return True


class Bench:
    """A classifier over a run folder, fed one finished call at a time."""

    def __init__(self, tmp_path, *, mode="record", intensity=TODAY, tools=None, clock=None):
        self.run = Path(tmp_path) / "run"
        self.run.mkdir(parents=True, exist_ok=True)
        self.guard = StubGuard(intensity)
        self.model = selffix.Classifier(self.guard, tools if tools is not None else TOOLS, self.run,
                                        mode=mode, clock=clock)
        self.calls = 0

    def feed(self, tool, args, *, text=None, prior="", rc=0, exc=None, log_name=None):
        """One finished call: `text` is what it appended to its own log, `prior` what was there before."""
        path = size = None
        if text is not None or log_name is not None:
            self.calls += 1
            path = self.run / (log_name or f"call-{self.calls}.log")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(prior + (text or ""), encoding="utf-8")
            size = len(prior.encode())
        self.model.after(tool, args, path, size, rc, exc)

    def timeout(self, tool, args):
        self.feed(tool, args, exc=subprocess.TimeoutExpired(tool, 30))

    def finish(self):
        record = self.model.finish()
        assert record["observer"] == "ok"
        return record


def actions_of(record, action):
    return [r for r in record["actions"] if r["action"] == action]


# --- §9 test 6: reading rules (M1) -------------------------------------------------------------------------------

def test_6a_a_cr_led_line_and_an_unasked_socket_act_on_nothing(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
           text="\r" + GIVEUP.format(host="192.0.2.10", port=80))
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
           text=GIVEUP.format(host="192.0.2.99", port=80))
    record = b.finish()
    assert record["unattributed"] == 2
    assert record["actions"] == [] and record["quiet"] == {} and record["host_cuts"] == {}


def test_6b_a_give_up_for_b_in_a_multi_device_call_feeds_only_the_window(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-u", "http://192.0.2.11", "-json"],
           text=GIVEUP.format(host="192.0.2.11", port=80))
    record = b.finish()
    assert record["actions"] == []                       # no host cut, no quiet
    assert record["quiet"] == {} and record["host_cuts"] == {}
    assert b.model._window["web"][-1]["signals"]["no_answer"] == 1


def test_6c_a_multi_address_timeout_feeds_only_the_window(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    b.timeout("nmap", ["-sT", "192.0.2.10", "192.0.2.11"])
    record = b.finish()
    assert record["actions"] == [] and record["cut_short"] == []
    assert b.model._window["port"][-1]["signals"]["slow"] == 1


def test_reading_rules_refuse_a_symlinked_log(tmp_path):
    b = Bench(tmp_path)
    real = b.run / "real.log"
    real.write_text(GIVEUP.format(host="192.0.2.10", port=80))
    link = b.run / "link.log"
    link.symlink_to(real)
    b.model.after("nuclei", ["-u", "http://192.0.2.10", "-json"], link, 0, 0, None)
    record = b.finish()
    assert record["actions"] == [] and record["unattributed"] == 0


# --- §4.6 congestion and §4.5 device rule -----------------------------------------------------------------------

def test_7_six_timeouts_on_distinct_devices_cut_the_family_and_quiet_nobody(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    for n in range(6):
        b.timeout("nmap", ["-sT", f"192.0.2.{10 + n}"])
    record = b.finish()
    slowed = actions_of(record, "slowed")
    assert [(r["family"], r["changes"]) for r in slowed] == [
        ("port", {"port_rate": [300, 150], "port_device_rate": [300, 150]})]
    assert actions_of(record, "quiet") == [] and record["quiet"] == {}
    assert b.model.current().port_rate == 150


def test_7_a_limited_row_on_a_name_call_cuts_that_device(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    row = {"url": "https://192.0.2.10:443", "host": "192.0.2.10", "status_code": 429, "port": 443}
    (b.run / "httpx-1.json").write_text(json.dumps(row) + "\n")
    b.model.after("httpx", ["-u", "https://192.0.2.10:443", "-o", "httpx-1.json"], None, None, 0, None)
    record = b.finish()
    cuts = actions_of(record, "host_slowed")
    assert [(r["ip"], r["signals"], r["changes"]) for r in cuts] == [
        ("192.0.2.10", {"limited": 1}, {"cuts": [0, 1]})]


def test_7_give_ups_on_one_devices_scale_calls_cut_then_quiet(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    for _ in range(2):
        b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
               text=GIVEUP.format(host="192.0.2.10", port=80))
    record = b.finish()
    assert [r["action"] for r in record["actions"]] == ["host_slowed", "host_slowed", "quiet"]
    entry = record["quiet"]["192.0.2.10"]
    assert (entry["stage"], entry["cause"], entry["signals"]) == (
        "web", "device", {"no_answer": 2, "slow": 0})


def test_7_three_quiet_marks_link_them_and_cut_the_family(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    line = GIVEUP.format(host="192.0.2.10", port=80) * 2      # two no-answer sockets in one call
    for n in range(3):
        b.feed("nuclei", ["-u", f"http://192.0.2.{10 + n}", "-json"],
               text=line.replace("192.0.2.10", f"192.0.2.{10 + n}"))
    record = b.finish()
    assert {e["cause"] for e in record["quiet"].values()} == {"link"}
    assert [r["family"] for r in actions_of(record, "slowed")] == ["web"]
    # a fourth device that would otherwise quiet gets no mark for the next window
    b.feed("nuclei", ["-u", "http://192.0.2.20", "-json"],
           text=(GIVEUP.format(host="192.0.2.20", port=80)) * 2)
    assert "192.0.2.20" not in b.finish()["quiet"]


def test_7_three_testssl_marks_link_them_with_no_cut(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("tls")
    for n in range(3):
        ip = f"192.0.2.{10 + n}"
        for _ in range(2):                                   # the first call cuts, the second quiets
            b.feed("testssl", ["--quiet", f"{ip}:443"], rc=246)
    record = b.finish()
    assert {e["cause"] for e in record["quiet"].values()} == {"link"}
    assert actions_of(record, "slowed") == []


def test_7_a_ping_timeout_is_not_a_slow_signal(tmp_path):
    b = Bench(tmp_path)
    b.timeout("ping", ["-c", "1", "-W", "2", "192.0.2.10"])
    record = b.finish()
    assert record["actions"] == [] and record["observed"] == []


def test_7_all_filtered_after_naabu_is_observed_only(tmp_path):
    b = Bench(tmp_path)
    ips = [f"192.0.2.{20 + n}" for n in range(5)]
    (b.run / "ports.json").write_text(json.dumps({ip: [] for ip in ips}))
    (b.run / "filtered.json").write_text(json.dumps({ip: [{"port": 22}] for ip in ips}))
    b.model.start_stage("ports")
    b.model.observe_ports()
    record = b.finish()
    assert record["observed"] == [{"class": "BLOCK", "signal": "filtered_after_open",
                                   "stage": "ports", "acted": False}]
    assert record["actions"] == []


def test_7_the_same_block_page_on_five_devices_is_observed_only(tmp_path):
    b = Bench(tmp_path)
    urls = [f"https://192.0.2.{10 + n}:443" for n in range(5)]
    rows = [{"url": u, "host": u.split("//")[1].split(":")[0], "status_code": 429, "port": 443,
             "hash": {"body_sha256": "same"}} for u in urls]
    args = ["-u", *urls, "-o", "httpx.json"]
    (b.run / "httpx.json").write_text("\n".join(json.dumps(r) for r in rows))
    b.model.after("httpx", args, None, None, 0, None)
    record = b.finish()
    assert {"class": "BLOCK", "signal": "same_block_page", "stage": "", "acted": False} \
        in record["observed"]


def test_7_nuclei_rc_1_is_a_tool_row_with_no_slow_down(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"], rc=1)
    record = b.finish()
    assert [(r["class"], r["action"], r["ip"]) for r in record["actions"]] == [("TOOL", "tool_fault",
                                                                               "192.0.2.10")]
    assert actions_of(record, "host_slowed") == []


# --- §9 test 8: one test per row of §4.1's per-tool table --------------------------------------------------------

def test_8_nuclei_httpx_naabu_nmap_nonzero_are_tool_rows(tmp_path):
    b = Bench(tmp_path)
    for tool, args in (("nuclei", ["-u", "http://192.0.2.10", "-json"]),
                       ("httpx", ["-u", "http://192.0.2.10"]),
                       ("naabu", ["-host", "192.0.2.10"]),
                       ("nmap", ["-sT", "192.0.2.10"])):
        b.feed(tool, args, rc=1)
    record = b.finish()
    assert [(r["class"], r["action"]) for r in record["actions"]] == [("TOOL", "tool_fault")] * 4


def test_8_testssl_exits_follow_the_table(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("tls")
    ip = "192.0.2.10"
    b.feed("testssl", ["--quiet", f"{ip}:443"], rc=240)      # a TOOL fault
    assert actions_of(b.finish(), "tool_fault")[0]["ip"] == ip
    for rc in (245, 239):                                    # not TLS / a normal result: no row
        c = Bench(tmp_path / f"rc{rc}")
        c.feed("testssl", ["--quiet", f"{ip}:443"], rc=rc)
        assert c.finish()["actions"] == []
    b2 = Bench(tmp_path / "single")
    b2.feed("testssl", ["--quiet", f"{ip}:443"], rc=246)     # one target: no_answer, a host cut
    rec = b2.finish()
    assert [(r["action"], r["ip"]) for r in rec["actions"]] == [("host_slowed", ip)]


def test_8_ssh_audit_rc1_with_a_report_is_clean(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ssh")
    # one no-answer on a device, then a clean ssh-audit report, then one no-answer: no quiet (the
    # clean call reset the streak; rc 1 with a parsable report is the success rule)
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
           text=GIVEUP.format(host="192.0.2.10", port=80))
    b.feed("ssh-audit", ["192.0.2.10"], text=json.dumps({"banner": {"software": "OpenSSH_9"}}) + "\n",
           rc=1)
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
           text=GIVEUP.format(host="192.0.2.10", port=80))
    record = b.finish()
    assert record["quiet"] == {} and actions_of(record, "tool_fault") == []


def test_8_nxc_and_ping_exits_are_results_not_rows(tmp_path):
    b = Bench(tmp_path)
    b.feed("nxc", ["smb", "192.0.2.10"], rc=1)
    b.feed("ping", ["-c", "1", "192.0.2.10"], rc=1)
    assert b.finish()["actions"] == []


# --- §9 test 10b: the time formula and the allowance -------------------------------------------------------------

def test_10b_fix_until_takes_the_shorter_limit():
    assert selffix.fix_until(100) is None
    assert selffix.fix_until(100, 30) == 130
    assert selffix.fix_until(100, None, 30) == 130
    assert selffix.fix_until(100, 50, 20) == 120
    assert selffix.fix_until(100, -5) == 95                  # a shortening limit may shorten past now
    assert selffix.fix_until(100, True, 30) == 130           # a bool is not a duration
    assert selffix.fix_until(100, 12.5) == 112.5


def test_10b_allowance_has_a_floor_and_a_share():
    assert selffix.allowance(None) == 300
    assert selffix.allowance(-100) == 300
    assert selffix.allowance(True) == 300
    assert selffix.allowance(1000) == 300                    # 25% below the floor
    assert selffix.allowance(2000) == 500
    assert selffix.allowance(4000) == 1000


# --- §9 test 14: record mode calls no door and never reaches the client report ------------------------------------

def test_14_record_calls_no_door_and_every_row_says_not_acted(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    for n in range(6):
        b.timeout("nmap", ["-sT", f"192.0.2.{10 + n}"])
    b.model.start_stage("web")
    for _ in range(2):
        b.feed("nuclei", ["-u", "http://192.0.2.20", "-json"],
               text=GIVEUP.format(host="192.0.2.20", port=80))
    record = b.finish()
    assert b.guard.doors == []
    assert record["mode"] == "record"
    assert record["actions"] and all(r["acted"] is False for r in record["actions"])
    assert selffix.method_lines(record) == [] and selffix.gap_lines(record) == []
    assert selffix.gap_ips(record) == {"quiet_ips": [], "cut_short_ips": []}


def test_14_an_on_record_is_what_speaks_in_the_client_report(tmp_path):
    b = Bench(tmp_path, mode="on")
    b.model.start_stage("ports")
    for n in range(6):
        b.timeout("nmap", ["-sT", f"192.0.2.{10 + n}"])
    record = b.finish()
    assert record["mode"] == "on" and all(r["acted"] is True for r in record["actions"])
    assert selffix.method_lines(record)


# --- §9 test 15: an observer failure never changes the call's result ---------------------------------------------

class ReaderGuard:
    """The little the Observer needs: a log path (which may raise) and a call result."""

    def __init__(self, rc=7, log_raises=False, call_raises=None):
        self.rc, self.log_raises, self.call_raises = rc, log_raises, call_raises
        self.called = 0
        self.values = TODAY

    def current_intensity(self):
        return self.values

    def log_path(self, name):
        if self.log_raises:
            raise OSError("no log")
        return Path("/nonexistent") / name

    def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
        self.called += 1
        if self.call_raises is not None:
            raise self.call_raises
        return self.rc


def test_15_a_classifier_raise_changes_nothing_and_is_recorded_once(tmp_path):
    guard = ReaderGuard(rc=7)

    class Broken(selffix.Classifier):
        def after(self, *args):
            raise RuntimeError("boom")

    model = Broken(guard, TOOLS, tmp_path)
    observer = selffix.Observer(guard, model)
    assert observer.call("nmap", ["-sT", "192.0.2.10"], "n.log") == 7
    record = model.finish()
    assert record["observer"] == "stopped: RuntimeError"
    assert guard.called == 1
    # no further fix follows: a classifier that raises again is never asked again? it is asked, but
    # `observe_failed` closed the run, so nothing else happens.
    assert observer.call("nmap", ["-sT", "192.0.2.10"], "n.log") == 7
    assert model.finish()["actions"] == []


def test_15_a_log_that_does_not_exist_yet_is_read_from_its_start(tmp_path):
    """The pre-read's stat is best effort, but a missing log is not a missing path: the call's whole
    log is new and its signals are read from offset 0 after the call."""
    log = tmp_path / "nuclei.log"

    class Writing:
        def current_intensity(self):
            return TODAY

        def log_path(self, name):
            return log

        def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
            log.write_text(GIVEUP.format(host="192.0.2.10", port=80))
            return 0

    model = selffix.Classifier(Writing(), TOOLS, tmp_path)
    model.start_stage("web")
    selffix.Observer(Writing(), model).call("nuclei", ["-u", "http://192.0.2.10", "-json"],
                                            "nuclei.log")
    record = model.finish()
    assert record["host_cuts"] == {"192.0.2.10": 1}


def test_15_a_pre_read_that_raises_still_delegates_the_call(tmp_path):
    guard = ReaderGuard(rc=0, log_raises=True)
    model = selffix.Classifier(guard, TOOLS, tmp_path)
    observer = selffix.Observer(guard, model)
    assert observer.call("nmap", ["-sT", "192.0.2.10"], "n.log") == 0
    assert guard.called == 1 and model.finish()["observer"] == "ok"


def test_15_the_guards_exception_is_reraised_unchanged(tmp_path):
    boom = subprocess.TimeoutExpired("nmap", 30)
    guard = ReaderGuard(call_raises=boom)
    model = selffix.Classifier(guard, TOOLS, tmp_path)
    observer = selffix.Observer(guard, model)
    try:
        observer.call("nmap", ["-sT", "192.0.2.10"], "n.log")
    except subprocess.TimeoutExpired as got:
        assert got is boom
    else:
        raise AssertionError("the exception was swallowed")
    assert model.finish()["observer"] == "ok"


def test_15_a_stopped_call_is_ignored_not_recorded(tmp_path):
    guard = ReaderGuard(call_raises=WindowEnded("window"))
    model = selffix.Classifier(guard, TOOLS, tmp_path)
    try:
        selffix.Observer(guard, model).call("nmap", ["-sT", "192.0.2.10"], "n.log")
    except WindowEnded:
        pass
    record = model.finish()
    assert record["actions"] == [] and record["unattributed"] == 0


# --- pen R2b MINOR-4: the Observer is identity-, argument- and signature-faithful ---------------------------------

# every exception category a call can carry through the observer: the quiet refuse, a plain refusal,
# the two stops, a timeout and an abort. The result must be the very object the guard raised.
CARRIED_EXCEPTIONS = [
    QuietRefused("quiet gate"),
    Refused("a plain refusal"),
    Stopped(),
    WindowEnded(),
    subprocess.TimeoutExpired("nmap", 30),
    KeyboardInterrupt(),
]


@pytest.mark.parametrize("exc", CARRIED_EXCEPTIONS, ids=lambda exc: type(exc).__name__)
def test_15_the_same_exception_object_comes_back_for_every_category(tmp_path, exc):
    """MINOR-4: a bare `raise`, never `raise type(exc)(...)`, a copy or a wrapper."""
    guard = ReaderGuard(call_raises=exc)
    model = selffix.Classifier(guard, TOOLS, tmp_path)
    with pytest.raises(BaseException) as caught:
        selffix.Observer(guard, model).call("nmap", ["-sT", "192.0.2.10"], "n.log")
    assert caught.value is exc
    assert guard.called == 1


def test_15_every_argument_reaches_the_guard_unchanged(tmp_path):
    """MINOR-4: a forwarding spy sees tool, args, log name, timeout, exclusive and env_extra exactly."""
    seen = {}

    class Spy(ReaderGuard):
        def call(self, tool, args, log_name, timeout=None, *, exclusive=False, env_extra=None):
            seen.update(tool=tool, args=list(args), log_name=log_name, timeout=timeout,
                        exclusive=exclusive, env_extra=dict(env_extra or {}))
            return 0

    guard = Spy()
    args = ["-u", "http://192.0.2.10:80", "-json"]
    assert selffix.Observer(guard, selffix.Classifier(guard, TOOLS, tmp_path)).call(
        "nuclei", args, "web/n.log", 12.5, exclusive=True,
        env_extra={"A": "1", "B": None}) == 0
    assert seen == {"tool": "nuclei", "args": args, "log_name": "web/n.log", "timeout": 12.5,
                    "exclusive": True, "env_extra": {"A": "1", "B": None}}


def test_15_the_observer_call_takes_exactly_the_guards_parameters():
    """MINOR-4: a new `Guard.call` parameter, or a narrower Observer signature, must fail here."""
    def surface(function):
        return [(p.name, p.kind, p.default)
                for p in inspect.signature(function).parameters.values()]
    assert surface(selffix.Observer.call) == surface(Guard.call)


# --- §9 test 16: another tool version reads "not available" and acts on nothing ---------------------------------

def test_16_another_nuclei_version_acts_on_nothing(tmp_path):
    b = Bench(tmp_path, tools={"nuclei": {"version": "3.9.0"}, "nmap": {"version": "7.92"}})
    b.model.start_stage("web")
    b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
           text=GIVEUP.format(host="192.0.2.10", port=80) * 2)
    record = b.finish()
    assert record["actions"] == [] and record["quiet"] == {}
    assert record["not_available"] == {
        "nuclei": "not checked for this version (nuclei 3.9.0)"}


def test_16_another_nmap_version_acts_on_nothing(tmp_path):
    b = Bench(tmp_path, tools={"nuclei": {"version": "3.11.1"}, "nmap": {"version": "7.94"}})
    b.model.start_stage("ports")
    b.feed("nmap", ["-sT", "192.0.2.10"], text=LOSSY.format(ip="192.0.2.10"))
    record = b.finish()
    assert record["actions"] == [] and record["quiet"] == {}
    assert record["not_available"] == {"nmap": "not checked for this version (nmap 7.94)"}


# --- C1: cut_short ----------------------------------------------------------------------------------------------

def test_c1_a_cut_then_a_later_timeout_marks_the_address_cut_short(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("tls")
    b.feed("testssl", ["--quiet", "192.0.2.10:443"], rc=246)      # first no_answer: a host cut
    b.timeout("testssl", ["--quiet", "192.0.2.10:443"])           # then it timed out
    record = b.finish()
    assert record["host_cuts"]["192.0.2.10"] == 2       # both network calls cut the host
    assert record["cut_short"] == ["192.0.2.10"]


def test_c1_a_cut_then_a_later_give_up_marks_it_cut_short(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("web")
    for _ in range(2):
        b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
               text=GIVEUP.format(host="192.0.2.10", port=80))
    assert b.finish()["cut_short"] == ["192.0.2.10"]


def test_c1_a_multi_address_timeout_during_a_family_cut_marks_every_address(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    for n in range(6):
        b.timeout("nmap", ["-sT", f"192.0.2.{10 + n}"])
    b.timeout("nmap", ["-sT", "192.0.2.10", "192.0.2.11"])
    record = b.finish()
    assert record["cut_short"] == ["192.0.2.10", "192.0.2.11"]


def test_c1_9_12_a_multi_device_give_up_at_rc_0_adds_no_address(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    for n in range(6):
        b.timeout("nmap", ["-sT", f"192.0.2.{10 + n}"])
    assert b.finish()["cut_short"] == []
    b.feed("nmap", ["-sT", "192.0.2.10", "192.0.2.11"], text=LOSSY.format(ip="192.0.2.10"))
    assert b.finish()["cut_short"] == []


# --- C3: the whole device is quiet, and only a device's own marks count toward the burst ------------------------

def test_c3_a_quiet_address_quiets_every_address_of_its_mac(tmp_path):
    b = Bench(tmp_path)
    (b.run / "hosts.json").write_text(json.dumps([
        {"ip": "192.0.2.10", "mac": "AA:BB:CC:DD:EE:FF"},
        {"ip": "192.0.2.11", "mac": "aa:bb:cc:dd:ee:ff"},
        {"ip": "192.0.2.12", "mac": "00:11:22:33:44:55"}]))
    b.model.start_stage("web")
    for _ in range(2):
        b.feed("nuclei", ["-u", "http://192.0.2.10", "-json"],
               text=GIVEUP.format(host="192.0.2.10", port=80))
    record = b.finish()
    assert set(record["quiet"]) == {"192.0.2.10", "192.0.2.11"}
    assert record["quiet"]["192.0.2.11"]["via"] == "192.0.2.10"
    assert "via" not in record["quiet"]["192.0.2.10"]
    # the sibling's rows carry the same signals, and the burst counts the device once
    assert [r["ip"] for r in actions_of(record, "quiet")] == ["192.0.2.10", "192.0.2.11"]
    assert {ip for _n, ip in b.model._marks} == {"192.0.2.10"}


# --- C4/C6: the stage record calls ------------------------------------------------------------------------------

def test_c4_raise_path_rows_come_from_the_classifiers_own_quiet_record(tmp_path):
    """MINOR-3: under `record` the failed stage really did probe those addresses, so its raise path
    derives no "not checked" row; only an acted run (mode `on`) lost them."""
    b = Bench(tmp_path)
    b.model.start_stage("ports")
    for _ in range(2):
        b.feed("testssl", ["--quiet", "192.0.2.10:443"], rc=246)
    assert b.model.raise_path_rows("ports") == []            # its own stage: no earlier mark
    assert b.model.raise_path_rows("web") == [{"stage": "web", "item": "192.0.2.10",
                                               "why": "quiet"}]
    assert b.model.raise_path_rows("versions") == []         # versions' own rows say it
    assert b.model.raise_path_rows("fragile") == []          # pinned out of the list
    b.model.fold("web", {}, "failed")
    assert b.finish()["not_checked"] == []


def test_c4_an_acted_run_writes_the_raise_path_rows(tmp_path):
    """The other half of MINOR-3: 624d's `on` run keeps the record the stage lost to its failure."""
    b = Bench(tmp_path, mode="on")
    b.model.start_stage("ports")
    for _ in range(2):
        b.feed("testssl", ["--quiet", "192.0.2.10:443"], rc=246)
    b.model.start_stage("web")
    b.model.fold("web", {}, "failed")
    assert b.finish()["not_checked"] == [{"stage": "web", "item": "192.0.2.10",
                                          "why": "quiet"}]


def test_c6_the_fragile_stage_is_skipped_and_the_list_is_not_widened(tmp_path):
    assert "fragile" not in SELF_FIX_STAGES and len(SELF_FIX_STAGES) == 11
    b = Bench(tmp_path)
    rows = [{"item": "192.0.2.10", "why": "quiet"}]
    b.model.fold("fragile", {"not_checked": rows}, "failed")
    b.model.fold("fragile", {"not_checked": rows}, "done")
    assert b.finish()["not_checked"] == []
    b.model.fold("web", {"not_checked": rows}, "done")
    assert b.finish()["not_checked"] == [{"stage": "web", "item": "192.0.2.10", "why": "quiet"}]


def test_not_checked_rows_keep_only_fixed_words_and_are_deduped(tmp_path):
    """NIT-4: an item that is not an address is dropped as well as a made-up why or a non-string."""
    b = Bench(tmp_path)
    b.model.note_not_checked("web", [
        {"item": "192.0.2.10", "why": "quiet"},
        {"item": "192.0.2.10", "why": "quiet"},
        {"item": "192.0.2.11", "why": "made up"},
        {"item": "192.0.2.10:443", "why": "quiet"},
        {"item": "a device", "why": "quiet"},
        {"item": 7, "why": "quiet"},
        "junk"])
    assert b.finish()["not_checked"] == [{"stage": "web", "item": "192.0.2.10", "why": "quiet"}]


def test_nit7_a_no_probe_stage_writes_no_not_checked_row(tmp_path):
    """NIT-7: wazuh probes no host, so it cannot have lost one; the tuple is the pipeline's own."""
    from scanengine import pipeline
    assert selffix.NO_PROBE_STAGES == pipeline.NO_PROBE_STAGES
    b = Bench(tmp_path)
    b.model.start_stage("wazuh")
    b.model.note_not_checked("wazuh", [{"item": "192.0.2.10", "why": "quiet"}])
    b.model.fold("wazuh", {"not_checked": [{"item": "192.0.2.11", "why": "quiet"}]}, "done")
    assert b.finish()["not_checked"] == []


# --- §9 test 12: records and report words -----------------------------------------------------------------------

def test_12_the_record_has_the_8_shape(tmp_path):
    record = Bench(tmp_path).finish()
    assert set(record) == {"mode", "start", "end", "quiet", "host_cuts", "cut_short",
                          "not_checked", "observed", "unattributed", "observer", "actions"}
    assert set(record["start"]) == {"web_rps", "web_device_rps", "web_concurrency",
                                    "web_devices_parallel", "port_rate", "port_device_rate",
                                    "versions_parallel", "tls_parallel"}
    assert record["mode"] == "record" and record["observer"] == "ok"


def test_12_the_200_row_cap_counts_the_drop(tmp_path):
    b = Bench(tmp_path)
    b.model.start_stage("tls")
    for n in range(205):
        b.timeout("testssl", ["--quiet", f"192.0.2.{n}:443"])      # MINOR-11: documentation addresses
    record = b.finish()
    assert len(record["actions"]) == 200 and record["actions_dropped"] == 5
    assert [r["n"] for r in record["actions"]] == list(range(1, 201))


def family_row(signals, key="web_rps", family="web", at="14:32"):
    return {"n": 1, "at": at, "stage": "web", "class": "CONGESTION", "action": "slowed",
            "signals": signals, "family": family, "changes": {key: [800, 400]}, "acted": True}


def test_12_the_family_sentence_names_its_trigger_and_key():
    signals = {"no_answer": 2}
    assert selffix.method_lines({"mode": "on", "actions": [family_row(signals)]}) == [
        "The scan slowed its web checks down at 14:32 because many checks to different devices got "
        "no answer in time: from at most 800 to 400 requests a second in total."]
    assert selffix.method_lines({"mode": "on", "actions": [family_row(signals, "web_device_rps")]}) == [
        "The scan slowed its web checks down at 14:32 because many checks to different devices got "
        "no answer in time: from at most 800 to 400 requests a second to each device."]


def test_12_the_family_sentence_reads_limited_and_both():
    no_row, limited_row, both_row = (family_row(s) for s in
                                     ({"no_answer": 1}, {"limited": 2},
                                      {"slow": 1, "limited": 1}))
    words = selffix.method_lines({"mode": "on", "actions": [no_row, limited_row, both_row]})
    assert "devices got no answer in time" in words[0]
    assert "devices asked the scanner to slow down" in words[1]
    assert "devices got no answer in time and others asked the scanner to slow down" in words[2]


def test_12_the_host_sentence_reads_its_trigger():
    def rows(signals):
        return [{"n": 1, "at": "14:32", "stage": "web", "class": "DEVICE", "action": "host_slowed",
                 "ip": ip, "signals": signals, "changes": {"cuts": [0, 1]}, "acted": True}
                for ip in ("192.0.2.10", "192.0.2.11", "192.0.2.12")]
    assert selffix.method_lines({"mode": "on", "actions": rows({"no_answer": 1})}) == [
        "It checked 3 devices more slowly after some of their checks got no answer in time."]
    assert selffix.method_lines({"mode": "on", "actions": rows({"limited": 1})}) == [
        "It checked 3 devices more slowly after they asked the scanner to slow down."]
    assert selffix.method_lines({"mode": "on", "actions": rows({"no_answer": 1, "limited": 1})}) == [
        "It checked 3 devices more slowly after some of their checks got no answer in time and "
        "they also asked the scanner to slow down."]


def test_12_the_serialised_and_retried_sentences():
    serial = {"n": 1, "at": "14:32", "stage": "tls", "class": "CAPACITY", "action": "serialised",
              "ip": "192.0.2.10", "signals": {}, "acted": True}
    assert selffix.method_lines({"mode": "on", "actions": [serial]}) == [
        "It checked the secure (TLS) services of 1 device in smaller rounds, because it has more "
        "of them than the scan checks together at once."]
    retried = [{"n": n, "at": "14:32", "stage": "web", "class": "TOOL", "action": "retried",
                "ip": None, "signals": {}, "result": "recovered" if n < 4 else "failed again",
                "acted": True} for n in range(1, 5)]
    assert selffix.method_lines({"mode": "on", "actions": retried}) == [
        "4 checks failed once and were repeated; 3 passed when repeated."]


def test_12_the_quiet_gap_sentence_reads_its_signals():
    record = {"mode": "on", "quiet": {"192.0.2.10": {"stage": "web", "at": "14:32",
                                                     "cause": "device",
                                                     "signals": {"no_answer": 2, "slow": 0}}}}
    assert selffix.gap_lines(record) == [
        "192.0.2.10: got no answer to 2 checks, so the scan stopped testing it after the web step. "
        "Later checks were not run on it."]
    record["quiet"]["192.0.2.10"]["signals"] = {"no_answer": 1, "slow": 1}
    assert selffix.gap_lines(record) == [
        "192.0.2.10: got no answer to 1 check or they timed out, so the scan stopped testing it "
        "after the web step. Later checks were not run on it."]


def test_12_the_link_and_cut_short_gap_sentences():
    quiet = {f"192.0.2.{10 + n}": {"stage": "web", "at": "14:32", "cause": "link",
                                   "signals": {"no_answer": 1, "slow": 0}} for n in range(3)}
    assert selffix.gap_lines({"mode": "on", "quiet": quiet}) == [
        "3 devices were not checked after the web step: many devices stopped answering at about "
        "the same time; this can also mean the scanner's own connection was struggling."]
    one = {"192.0.2.10": {"stage": "web", "at": "14:32", "cause": "link",
                          "signals": {"no_answer": 1, "slow": 0}}}
    assert selffix.gap_lines({"mode": "on", "quiet": one})[0].startswith("1 device was not checked")
    assert selffix.gap_lines({"mode": "on", "cut_short": ["192.0.2.10"]}) == [
        "192.0.2.10: not fully checked: the scan stopped testing it early."]


def test_12_the_sibling_and_retry_gap_sentences():
    quiet = {"192.0.2.11": {"stage": "web", "at": "14:32", "cause": "device", "via": "192.0.2.10",
                            "signals": {"no_answer": 2, "slow": 0}}}
    assert selffix.gap_lines({"mode": "on", "quiet": quiet}) == [
        "192.0.2.11: not checked after the web step: another address of the same device stopped "
        "answering."]
    rows = [{"n": 1, "action": "not_retried", "result": "not checked: no time left", "acted": True},
            {"n": 2, "action": "not_retried", "result": "failed again", "acted": True}]
    assert selffix.gap_lines({"mode": "on", "actions": rows}) == [
        "1 check was not repeated because the scan's time ran out.",
        "1 check failed again when repeated and was not checked."]


def test_12_a_no_op_cut_writes_no_row(tmp_path):
    b = Bench(tmp_path, intensity=Intensity(web_rps=1, web_device_rps=1))
    b.model.start_stage("web")
    for n in range(6):
        b.feed("nuclei", ["-u", f"http://192.0.2.{10 + n}", "-json"],
               text=GIVEUP.format(host=f"192.0.2.{10 + n}", port=80) * 2)
    record = b.finish()
    assert actions_of(record, "slowed") == []
    assert record["host_cuts"]                 # the calls were read; only the cut moved nothing


def test_12_record_only_input_and_unknown_rows_never_reach_the_client_report():
    record = {"mode": "on",
              "actions": [{"n": 1, "action": "tool_fault", "class": "TOOL", "ip": "192.0.2.10",
                           "signals": {}, "acted": True}],
              "observed": [{"class": "INPUT", "signal": "input_refused", "acted": False},
                           {"class": "TOOL", "signal": "unknown", "acted": False}]}
    assert selffix.method_lines(record) == [] and selffix.gap_lines(record) == []


def test_nit5_junk_types_are_never_printed():
    """NIT-5/NIT-2: `cut_short`, a quiet key or entry, a quiet entry's `signals`, and an action's `at`,
    `changes` and `signals` are checked before they are printed; a wrong type or a non-canonical
    address prints nothing rather than raising or naming a field."""
    record = {"mode": "on",
              "quiet": {"192.0.2.10": {"stage": 7, "cause": "device", "signals": {}},
                        "192.0.2.11": {"stage": 7, "cause": "link", "signals": {}},
                        "192.0.2.007": {"stage": "web", "cause": "device",
                                        "signals": {"no_answer": 2}},   # O29: non-canonical key
                        "192.0.2.13": {"stage": "web", "cause": "device",
                                       "signals": {"no_answer": "a"}},  # NIT-2: wrong value type
                        7: {"stage": "web", "cause": "device",
                            "signals": {"no_answer": 2}}},              # NIT-2: non-string key sorts
              "cut_short": ["192.0.2.12", "192.0.2.007", 7, None],       # O29c: non-canonical entry
              "actions": [
                  {"n": 1, "action": "slowed", "stage": "web", "family": "web", "at": 5,
                   "signals": {"no_answer": 1}, "changes": {"web_rps": [800, 400]}, "acted": True},
                  {"n": 2, "action": "slowed", "stage": "web", "family": "web", "at": "now",
                   "signals": {"no_answer": 1}, "changes": {"web_rps": ["800", "400"]}, "acted": True},
                  {"n": 3, "action": "slowed", "stage": "web", "family": "web", "at": "now",
                   "signals": {"no_answer": 1}, "changes": [800, 400], "acted": True},
                  {"n": 4, "action": "not_retried", "result": 7, "acted": True},
                  {"n": 5, "action": "slowed", "stage": "web", "family": "web", "at": "now",
                   "signals": ["no_answer"], "changes": {"web_rps": [800, 400]}, "acted": True},
                  {"n": 6, "action": "host_slowed", "ip": "192.0.2.10", "signals": 7,
                   "acted": True},
                  {"n": 7, "action": "slowed", "stage": "web", "family": "web", "at": "now",
                   "signals": {"no_answer": "1"}, "changes": {"web_rps": [800, 400]}, "acted": True},
                  {"n": 8, "action": "host_slowed", "ip": "192.0.2.10",
                   "signals": {"no_answer": [1]}, "acted": True}]}     # NIT-2: junk signal values
    assert selffix.method_lines(record) == []
    assert selffix.gap_lines(record) == [
        "192.0.2.12: not fully checked: the scan stopped testing it early."]
    assert selffix.gap_ips(record)["cut_short_ips"] == ["192.0.2.12"]


def test_12_no_scanned_host_text_reaches_a_self_fix_line():
    record = {"mode": "on",
              "quiet": {"192.0.2.10": {"stage": "web", "at": "<b>14:32</b>", "cause": "device",
                                       "signals": {"no_answer": 1, "slow": 0,
                                                   "<script>evil</script>": 9}}},
              "actions": [family_row({"no_answer": 1, "evil banner": 1}, key="web_rps"),
                          {"n": 2, "action": "host_slowed", "ip": "192.0.2.10",
                           "signals": {"<i>": 1}, "acted": True}]}
    lines = selffix.method_lines(record) + selffix.gap_lines(record)
    assert lines
    for line in lines:
        for hostile in ("evil", "<script>", "<b>", "<i>"):
            assert hostile not in line


def test_12_gap_ips_names_the_quiet_and_cut_short_addresses_only():
    record = {"mode": "on",
              "quiet": {"192.0.2.10": {"stage": "web", "cause": "device", "signals": {}},
                        "192.0.2.99": {"stage": "web", "cause": "device", "signals": {}}},
              "cut_short": ["192.0.2.11", "192.0.2.98"],
              "not_checked": [{"stage": "web", "item": "192.0.2.12", "why": "quiet"},
                              {"stage": "tls", "item": "192.0.2.13", "why": "no_time"},
                              {"stage": "web", "item": "a device", "why": "quiet"}]}
    assert selffix.gap_ips(record) == {
        "quiet_ips": ["192.0.2.10", "192.0.2.12", "192.0.2.13", "192.0.2.99"],
        "cut_short_ips": ["192.0.2.11", "192.0.2.98"]}
    assert selffix.gap_ips({"mode": "record", "quiet": {"192.0.2.10": {}}, "cut_short": ["192.0.2.11"]}) \
        == {"quiet_ips": [], "cut_short_ips": []}


@pytest.mark.parametrize("why", SELF_FIX_WHY)
def test_12_gap_ips_takes_every_not_checked_why_word(why):
    """MINOR-2: whatever the reason it was not checked, the address was not reached (§7.4, probe P7)."""
    record = {"mode": "on", "not_checked": [{"stage": "web", "item": "192.0.2.12", "why": why}]}
    assert selffix.gap_ips(record)["quiet_ips"] == ["192.0.2.12"]


# --- §9 test 17: concurrency -------------------------------------------------------------------------------------

def test_17_thirty_two_threads_number_their_rows_without_gaps(tmp_path):
    """MINOR-5: the clock yields inside the row lock (probe P5), so a row's number and its append can
    interleave if the lock is lost; 32 threads x 2 calls must still be rows 1..64, no gap, no repeat."""
    def sleepy():
        time.sleep(0.0005)
        return datetime(2026, 12, 7, 14, 32)

    b = Bench(tmp_path, clock=sleepy)
    b.model.start_stage("tls")
    start = threading.Barrier(32)

    def worker(n):
        start.wait()
        ip = f"192.0.2.{10 + n}"
        for _ in range(2):
            b.feed("testssl", ["--quiet", f"{ip}:443"], rc=246, log_name=f"log-{n}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    record = b.finish()
    assert record["observer"] == "ok"
    numbers = [r["n"] for r in record["actions"]]
    assert numbers == list(range(1, len(numbers) + 1))              # gap-free and unique
    assert len(numbers) >= 64                                       # every call left a row
    assert json.loads(json.dumps(record)) == record                 # every record row is JSON


def test_17_thirty_two_threads_through_the_observer_over_a_real_guard(tmp_path):
    """MINOR-5/P5, the item itself: Observer -> Guard.call -> Classifier.after on one real Guard (a
    fake tool that exits 246, so every call is a signal). Every row is numbered once, and every line
    the run audits is a JSON object: the classifier writes no audit line of its own."""
    script = tmp_path / "testssl"
    script.write_text("#!/bin/sh\nexit 246\n", encoding="utf-8")
    script.chmod(0o755)
    run = tmp_path / "run17"
    (run / "tls").mkdir(parents=True)
    guard = Guard(Ctx(make_scope(["192.0.2.0/24"]), run, tmp_path / "tpl"),
                  tmp_path / "audit.jsonl", {"testssl": str(script)})

    def sleepy():
        time.sleep(0.0005)
        return datetime(2026, 12, 7, 14, 32)

    model = selffix.Classifier(guard, TOOLS, run, clock=sleepy)
    observer = selffix.Observer(guard, model)
    model.start_stage("tls")
    start = threading.Barrier(32)

    def worker(n):
        start.wait()
        ip = f"192.0.2.{10 + n}"
        for _ in range(2):
            observer.call("testssl", ["--quiet", f"{ip}:443"], f"tls/{ip}.log", timeout=30)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    record = model.finish()
    assert record["observer"] == "ok"
    numbers = [r["n"] for r in record["actions"]]
    assert numbers == list(range(1, len(numbers) + 1))
    assert len(numbers) >= 64
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 64                            # one per call: no audit line came from the classifier
    for line in lines:
        assert isinstance(json.loads(line), dict)


# --- pen R2a M1/M2: the reads are bounded, offset-based and inside the run --------------------------------------

def test_a_log_slice_past_the_read_cap_is_truncated_once_and_acts_on_nothing(tmp_path):
    """PEN-M1: only the bytes from the pre-read offset are read, capped; a capped slice is recorded once
    and nothing in it is acted on (a part cannot judge the whole call)."""
    b = Bench(tmp_path)
    b.model.start_stage("web")
    cap = selffix.READ_CAP
    text = GIVEUP.format(host="192.0.2.10", port=80) + "x" * (cap + 1)
    for _ in range(2):
        b.feed("nuclei", ["-u", "http://192.0.2.10:80", "-json"], text=text)
    record = b.finish()
    assert record["actions"] == []
    truncated = [r for r in record["observed"] if r["signal"] == "truncated"]
    assert truncated == [{"class": "TOOL", "signal": "truncated", "stage": "web", "acted": False}]


def test_a_large_earlier_log_does_not_hide_the_calls_own_lines(tmp_path):
    """PEN-M1: the read starts at the pre-read offset, so a long earlier log neither costs the read nor
    counts as truncated."""
    b = Bench(tmp_path)
    b.model.start_stage("web")
    b.feed("nuclei", ["-u", "http://192.0.2.10:80", "-json"],
           prior="x" * (selffix.READ_CAP + 1), text=GIVEUP.format(host="192.0.2.10", port=80))
    record = b.finish()
    assert [r["action"] for r in record["actions"]] == ["host_slowed"]
    assert not any(r["signal"] == "truncated" for r in record["observed"])


# --- MINOR-1: a log not read whole is never a clean call (the device streak) -----------------------------------

def _two_giveups_around(b, middle):
    """Give-up, `middle` (a call fed between them), give-up: the actions show whether the middle call
    reset the device's §4.5 streak. A reset leaves no quiet; no reset reaches quiet on the third call."""
    args = ["-u", "http://192.0.2.10:80", "-json"]
    give_up = GIVEUP.format(host="192.0.2.10", port=80)
    b.model.start_stage("web")
    b.feed("nuclei", args, text=give_up)
    middle(b, args)
    b.feed("nuclei", args, text=give_up)
    return [r["action"] for r in b.finish()["actions"]]


def test_a_truncated_read_never_resets_the_device_streak(tmp_path):
    """MINOR-1: a slice past the cap is "unknown", not "clean". The truncated call neither resets the
    streak nor marks the device quiet; the two give-ups around it still add up to a quiet mark."""
    b = Bench(tmp_path)

    def truncated(bench, args):
        bench.feed("nuclei", args, text=GIVEUP.format(host="192.0.2.10", port=80)
                   + "x" * (selffix.READ_CAP + 1))

    assert _two_giveups_around(b, truncated) == ["host_slowed", "host_slowed", "quiet"]


def test_an_unreadable_log_never_resets_the_device_streak(tmp_path):
    """MINOR-1: an OSError read (a symlinked log is refused) is unknown too, never a clean call."""
    b = Bench(tmp_path)
    link = b.run / "link.log"
    (b.run / "target.log").write_text(GIVEUP.format(host="192.0.2.10", port=80), encoding="utf-8")
    link.symlink_to(b.run / "target.log")

    def unreadable(bench, args):
        bench.model.after("nuclei", args, link, 0, 0, None)

    assert _two_giveups_around(b, unreadable) == ["host_slowed", "host_slowed", "quiet"]


def test_a_whole_clean_log_still_resets_the_device_streak(tmp_path):
    """PIN: a log read whole with no give-up is a clean call and does reset the streak, so the two
    give-ups around it do not reach quiet (the MINOR-1 fix must not turn every call into "unknown")."""
    b = Bench(tmp_path)

    def clean(bench, args):
        bench.feed("nuclei", args, text="")

    assert _two_giveups_around(b, clean) == ["host_slowed", "host_slowed"]


def test_an_httpx_output_file_outside_the_run_is_not_read(tmp_path):
    """PEN-M2: the -o path is the caller's arg, and a call that raised was never vetted; a path that
    resolves outside the run folder acts on nothing."""
    outside = Path(tmp_path) / "outside.json"
    outside.write_text(json.dumps({"url": "http://192.0.2.10:80", "host": "192.0.2.10", "scheme": "http",
                                   "port": 80, "status_code": 429}) + "\n")
    b = Bench(tmp_path)
    b.model.start_stage("web")
    b.feed("httpx", ["-u", "http://192.0.2.10:80", "-o", "../outside.json"], rc=0)
    assert b.finish()["actions"] == []


def test_an_httpx_call_without_an_exit_code_reads_no_output(tmp_path):
    """PEN-M2: no exit code means the call did not finish normally; its -o file is not read."""
    b = Bench(tmp_path)
    b.model.start_stage("web")
    out = b.run / "httpx.json"
    out.write_text(json.dumps({"url": "http://192.0.2.10:80", "host": "192.0.2.10", "scheme": "http",
                               "port": 80, "status_code": 429}) + "\n")
    b.feed("httpx", ["-u", "http://192.0.2.10:80", "-o", "httpx.json"], rc=None)
    assert b.finish()["actions"] == []


# --- MUST-1 and MINOR-2: every path that reads no log whole is unknown, never clean ---------------------------

@pytest.mark.parametrize("tool,args", [
    ("nuclei", ["-u", "http://192.0.2.10:80", "-json"]),
    ("nmap", ["192.0.2.10"]),
])
def test_a_call_whose_log_path_is_none_never_resets_the_streak(tmp_path, tool, args):
    """MUST-1: path is None when the pre-read's log_path raised (Observer.call). That is a failed read,
    not "no log", so the call is unknown and the two give-ups around it still reach quiet."""
    b = Bench(tmp_path)

    def no_path(bench, _):
        bench.model.after(tool, args, None, None, 0, None)

    assert _two_giveups_around(b, no_path) == ["host_slowed", "host_slowed", "quiet"]


def test_an_httpx_call_without_an_output_file_never_resets_the_streak(tmp_path):
    """MINOR-2: an httpx call with no -o has no log to read whole; it is unknown, never clean."""
    b = Bench(tmp_path)

    def no_output(bench, _):
        bench.feed("httpx", ["-u", "http://192.0.2.10:80"], rc=0)

    assert _two_giveups_around(b, no_output) == ["host_slowed", "host_slowed", "quiet"]


def test_an_httpx_call_without_an_exit_code_never_resets_the_streak(tmp_path):
    """MINOR-2: no exit code means no normal finish and no read (PEN-M2); unknown, never clean."""
    b = Bench(tmp_path)

    def no_rc(bench, _):
        bench.feed("httpx", ["-u", "http://192.0.2.10:80", "-o", "httpx.json"], rc=None)

    assert _two_giveups_around(b, no_rc) == ["host_slowed", "host_slowed", "quiet"]


def test_an_httpx_output_file_that_cannot_be_read_never_resets_the_streak(tmp_path):
    """MINOR-2: an -o that is not a regular file is refused by the read rule; the call is unknown."""
    b = Bench(tmp_path)

    def unreadable(bench, _):
        (bench.run / "httpx.json").mkdir()
        bench.model.after("httpx", ["-u", "http://192.0.2.10:80", "-o", "httpx.json"], None, None, 0, None)

    assert _two_giveups_around(b, unreadable) == ["host_slowed", "host_slowed", "quiet"]


@pytest.mark.parametrize("tool,args,version", [
    ("nuclei", ["-u", "http://192.0.2.10:80", "-json"], "2.0.0"),
    ("nmap", ["192.0.2.10"], "7.00"),
])
def test_a_call_under_an_unchecked_version_never_resets_the_streak(tmp_path, tool, args, version):
    """MINOR-2: a nuclei or nmap call under a version the give-up reader did not check returns before
    reading its log; an empty log must not count as clean or the device streak resets unseen."""
    b = Bench(tmp_path)

    def unchecked(bench, _):
        saved = bench.model._tools
        bench.model._tools = {**TOOLS, tool: {"version": version}}
        try:
            bench.feed(tool, args, text="")
        finally:
            bench.model._tools = saved

    assert _two_giveups_around(b, unchecked) == ["host_slowed", "host_slowed", "quiet"]
