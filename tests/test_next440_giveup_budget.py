"""NEXT 440 (440-DESIGN-3D): a per-socket give-up budget in the web stage.

nuclei stops testing an (address, port) inside one call once it has had too many errors there, and says so in that
call's own log (`Skipped <host>:<port> from target list as found unresponsive <n> times`, giveups.NUCLEI_GIVEUP). Every
LATER call of the web pass used to start afresh and pay that error cap again. Now the first give-up strikes that
(address, port) from every later call: Pass B, the name calls pinned to the same address and port. A call left with no
-u is not made. The budget only narrows: a later argv is the planned one minus some `-u` pairs; nothing is added.
A stop comes only from the call's own log, for a socket that call itself asked; only under a nuclei version the
regex was taken from (giveups.REGEX_VERSIONS). FakeGuard only, documentation addresses only: no tool runs.
"""
import json
import random
import shutil
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from helpers import FakeGuard, make_ctx, pass_tree, nuclei_pass_b
from scanengine import giveups
from scanengine.intensity import SCALE, TODAY
from scanengine.pipeline import run_pipeline
from scanengine.report import _scan_gaps
from scanengine.run import COUNTS_NOT_SHOWN, RunState, StageState
from scanengine.stages import StageResult, web
from scanengine.tools import ToolInfo
from test_stages import NAME, versions_json
from test_web_parallel import SCOPE, TABLE, Play, ip_of, urls_of

SKIP = "[INF] Skipped {sock} from target list as found unresponsive 30 times\n"
CHECKED = "3.11.1"          # giveups.REGEX_VERSIONS["nuclei"]
NAMES = ((NAME, ("192.0.2.3", "192.0.2.4")),)
CONFIG = Path(__file__).resolve().parents[1] / "config"


class GiveUpPlay(Play):
    """Play, plus give-up lines: `say(args, log)` returns the text the call appends to its own log after it ran."""

    def __init__(self, run_dir, say, **kw):
        super().__init__(run_dir, **kw)
        self.say = say

    def __call__(self, tool, args, log):
        rc = super().__call__(tool, args, log)
        if tool == "nuclei":
            text = self.say(list(args), log)
            if text:
                with open(self.run_dir / log, "a") as handle:
                    handle.write(text)
        return rc


def tools(version):
    return {"nuclei": ToolInfo("nuclei", "/opt/nuclei", False, version),
            "httpx": ToolInfo("httpx", "/opt/httpx", False, version)}


def run_web(tmp_path, say, intensity=SCALE, names=NAMES, version=CHECKED, table=TABLE, report_counts=None, **play_kw):
    tmp_path.mkdir(parents=True, exist_ok=True)
    versions_json(tmp_path, table)
    play = GiveUpPlay(tmp_path, say, **play_kw)
    guard = FakeGuard(tmp_path, handler=play)
    tree = pass_tree(tmp_path / "tpl")
    ctx = make_ctx(tmp_path, guard, scope=SCOPE, names=names, profile={"nuclei": True},
                   tools=tools(version), intensity=intensity, templates_dir=tree, report_counts=report_counts)
    return play, guard, web.run(ctx)


def on(log_name, *socks):
    """A say() that writes a Skipped line for each socket into the call whose log is `log_name`."""
    return lambda args, log: "".join(SKIP.format(sock=s) for s in socks) if log == log_name else ""


def calls(play):
    """{-jle file: argv} of every nuclei call (each call has its own -jle)."""
    return {a[a.index("-jle") + 1]: a for a, _log in play.nuclei}


def without_u(args):
    out, i = [], 0
    while i < len(args):
        if args[i] == "-u":
            i += 2
            continue
        out.append(args[i])
        i += 1
    return out


def nobody(args, log):
    return ""


# --- what is struck --------------------------------------------------------------------------------------------------

def test_scale_a_pass_a_give_up_strikes_that_socket_from_the_device_s_later_calls(tmp_path):
    play, _g, result = run_web(tmp_path, on("nuclei/192.0.2.4-a.log", "192.0.2.4:80"))
    c = calls(play)
    assert urls_of(c["nuclei/192.0.2.4-a.jsonl"]) == ["https://192.0.2.4:443", "http://192.0.2.4:80"]
    for later in ("nuclei/192.0.2.4-b.jsonl", f"nuclei/192.0.2.4-{NAME}-a.jsonl", f"nuclei/192.0.2.4-{NAME}-b.jsonl"):
        assert urls_of(c[later]) == ["https://192.0.2.4:443"], later        # 443 on the same address keeps its checks
    assert urls_of(c["nuclei/192.0.2.7-b.jsonl"]) == ["http://192.0.2.7:8080"]
    assert urls_of(c[f"nuclei/192.0.2.3-{NAME}-b.jsonl"]) == ["https://192.0.2.3:443"]
    assert result.state == "done"


def test_a_call_whose_every_url_is_struck_is_never_made(tmp_path):
    play, guard, result = run_web(tmp_path, on("nuclei/192.0.2.7-a.log", "192.0.2.7:8080"))
    c = calls(play)
    assert "nuclei/192.0.2.7-a.jsonl" in c and "nuclei/192.0.2.7-b.jsonl" not in c
    assert "nuclei/192.0.2.4-b.jsonl" in c                                 # the other devices go on
    assert all(urls_of(a) for a, _log in play.nuclei)
    assert all("-u" in args for tool, args in guard.calls if tool == "nuclei")
    assert result.state == "done"


def test_today_the_plain_call_s_give_up_strikes_the_name_calls_and_pass_b(tmp_path):
    play, _g, result = run_web(tmp_path, on("web-pass-a.log", "192.0.2.4:80"), intensity=TODAY)
    c = calls(play)
    assert urls_of(c["nuclei-pass-a.jsonl"]) == ["https://192.0.2.4:443", "http://192.0.2.4:80",
                                                 "http://192.0.2.7:8080"]
    assert urls_of(c[f"nuclei-pass-a-{NAME}.jsonl"]) == ["https://192.0.2.3:443", "https://192.0.2.4:443"]
    assert urls_of(c["nuclei-pass-b.jsonl"]) == ["https://192.0.2.4:443", "http://192.0.2.7:8080"]
    assert urls_of(c[f"nuclei-pass-b-{NAME}.jsonl"]) == ["https://192.0.2.3:443", "https://192.0.2.4:443"]
    assert result.state == "done"


def test_today_a_name_call_s_give_up_strikes_the_plain_pass_b(tmp_path):
    """The name call asks the pinned address, so its Skipped token is the address: the same socket for every call."""
    play, _g, _r = run_web(tmp_path, on(f"web-pass-a-{NAME}.log", "192.0.2.4:443"), intensity=TODAY)
    c = calls(play)
    assert urls_of(c["nuclei-pass-b.jsonl"]) == ["http://192.0.2.4:80", "http://192.0.2.7:8080"]
    assert urls_of(c[f"nuclei-pass-b-{NAME}.jsonl"]) == ["https://192.0.2.3:443", "http://192.0.2.4:80"]


# --- what is never a stop ---------------------------------------------------------------------------------------------

def _baseline(tmp_path, intensity=SCALE):
    play, _g, _r = run_web(tmp_path / "base", nobody, intensity=intensity)
    return calls(play)


@pytest.mark.parametrize("text", [
    SKIP.format(sock="192.0.2.7:8080"),                    # a socket of another device: this call never asked it
    SKIP.format(sock="198.51.100.9:80"),                   # a socket no call asked
    SKIP.format(sock="192.0.2.4:8443"),                    # this device, a port this call never asked
    "[INF] note: Skipped 192.0.2.4:80 from target list as found unresponsive 30 times\n",   # not at a line start
    "[INF] Skipped 192.0.2.4 from target list as found unresponsive 30 times\n",           # no port
    "[INF] Skipped http://192.0.2.4:notaport from target list as found unresponsive 30 times\n",
])
def test_a_line_naming_no_socket_the_call_asked_strikes_nothing(tmp_path, text):
    base = _baseline(tmp_path)
    play, _g, result = run_web(tmp_path / "run", lambda a, log: text if log == "nuclei/192.0.2.4-a.log" else "")
    assert calls(play) == base
    assert result.counts.get("give_up_stopped", []) == []


def test_a_stop_comes_only_from_the_call_s_own_log(tmp_path):
    """A line in device .4's log naming device .7's socket (which .7's own call asked) never strikes .7."""
    base = _baseline(tmp_path)
    play, _g, _r = run_web(tmp_path / "run", on("nuclei/192.0.2.4-a.log", "192.0.2.7:8080"))
    assert calls(play)["nuclei/192.0.2.7-b.jsonl"] == base["nuclei/192.0.2.7-b.jsonl"]


@pytest.mark.parametrize("version", [None, "3.12.0"])
def test_an_unchecked_nuclei_version_keeps_today_s_calls(tmp_path, version):
    say = on("nuclei/192.0.2.4-a.log", "192.0.2.4:80")
    base_play, _g, _r = run_web(tmp_path / "base", nobody)
    play, _g, result = run_web(tmp_path / "run", say, version=version)
    assert calls(play) == calls(base_play)
    assert result.counts["give_up_budget"] == \
        f"not applied: not checked for this version (nuclei {version or 'unknown'})"
    assert "give_up_stopped" not in result.counts


# --- only narrows (pen pin) ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
@pytest.mark.parametrize("seed", range(12))
def test_across_random_stops_every_later_argv_is_a_subset_of_the_no_budget_argv(tmp_path, intensity, seed):
    rnd = random.Random(seed)
    every = ["192.0.2.3:443", "192.0.2.4:443", "192.0.2.4:80", "192.0.2.7:8080", "198.51.100.9:80"]
    picks = {}

    def say(args, log):
        if log not in picks:
            picks[log] = [s for s in every if rnd.random() < 0.35]
        return "".join(SKIP.format(sock=s) for s in picks[log])

    base_play, _g, _r = run_web(tmp_path / "base", say, version=None, intensity=intensity)
    picks.clear()
    play, guard, result = run_web(tmp_path / "run", say, intensity=intensity)
    base, got = calls(base_play), calls(play)
    assert set(got) <= set(base)                                   # no call the plan did not have
    for jle, args in got.items():
        urls = urls_of(args)
        assert urls, jle                                           # never a call with zero -u
        assert without_u(args) == without_u(base[jle]), jle        # every other flag and value as planned
        planned = urls_of(base[jle])
        assert urls == [u for u in planned if u in urls], jle      # a subsequence of the planned -u list
    assert all("-u" in args for tool, args in guard.calls if tool == "nuclei")
    assert result.state == "done"


# --- recorded (run.json) -------------------------------------------------------------------------------------------------

def test_the_web_counts_record_each_stop_with_its_reason(tmp_path):
    _p, _g, result = run_web(tmp_path, on("web-pass-a.log", "192.0.2.4:80"), intensity=TODAY)
    c = result.counts
    assert c["give_up_budget"] == "applied"
    assert c["give_up_stopped"] == [{
        "ip": "192.0.2.4", "port": 80, "after": "addresses pass A", "times": 30,
        "skipped": ["http://192.0.2.4:80", f"http://{NAME}:80"]}]
    # the name call A and both B calls lost a -u; no call was dropped whole
    assert c["give_up_skipped_urls"] == 3 and c["give_up_skipped_calls"] == 0


def test_a_dropped_call_is_counted(tmp_path):
    _p, _g, result = run_web(tmp_path, on("nuclei/192.0.2.7-a.log", "192.0.2.7:8080"))
    c = result.counts
    assert c["give_up_stopped"] == [{"ip": "192.0.2.7", "port": 8080, "after": "192.0.2.7 pass A",
                                     "times": 30, "skipped": ["http://192.0.2.7:8080"]}]
    assert c["give_up_skipped_calls"] == 1 and c["give_up_skipped_urls"] == 0


def test_a_clean_pass_records_applied_and_zero(tmp_path):
    _p, _g, result = run_web(tmp_path, nobody)
    c = result.counts
    assert c["give_up_budget"] == "applied" and c["give_up_stopped"] == []
    assert c["give_up_skipped_calls"] == 0 and c["give_up_skipped_urls"] == 0


def test_the_stop_rows_are_kept_out_of_the_shown_counts():
    assert "give_up_stopped" in COUNTS_NOT_SHOWN


# --- giveups: a skipped service is a gap, never "tested" ------------------------------------------------------------------

def _services_run(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (d / "ports.json").write_text(json.dumps({"192.0.2.4": []}))
    (d / "web-services.json").write_text(json.dumps({"http://192.0.2.4:80": {}, f"http://{NAME}:80": {}}))
    (d / "web-pass-a.log").write_text(SKIP.format(sock="192.0.2.4:80"))
    (d / f"web-pass-a-{NAME}.log").write_text("[INF] ok\n")        # the name's call ran clean: it was not asked :80
    return d


STOPPED = [{"ip": "192.0.2.4", "port": 80, "after": "addresses pass A", "times": 30,
            "skipped": ["http://192.0.2.4:80", f"http://{NAME}:80"]}]
TOOLS = {"nuclei": {"version": CHECKED}}


def test_giveups_marks_a_struck_name_service_as_given_up(tmp_path):
    d = _services_run(tmp_path)
    c = giveups.stage_counts(d, "web", TOOLS, stopped=STOPPED)
    table = json.loads((d / "web-services.json").read_text())
    assert table["http://192.0.2.4:80"]["gave_up"] is True
    assert table[f"http://{NAME}:80"]["gave_up"] is True              # not False: it was never tested
    assert c["gave_up"] == 2
    assert {"ip": "192.0.2.4", "port": 80, "tool": "nuclei", "name": NAME,
            "skipped_after": "addresses pass A"} in c["gave_up_hosts"]


def test_giveups_without_stops_is_today_s_answer(tmp_path):
    d = _services_run(tmp_path)
    c = giveups.stage_counts(d, "web", TOOLS)
    assert json.loads((d / "web-services.json").read_text())[f"http://{NAME}:80"]["gave_up"] is False
    assert c["gave_up"] == 1


def test_the_pipeline_hands_the_web_stage_s_stops_to_giveups(tmp_path):
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")
    d = _services_run(tmp_path)
    for f in d.iterdir():
        shutil.copy(f, run / f.name)
    state = RunState(id=run.name, range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, tools=TOOLS,
                     stages={"discover": StageState(), "ports": StageState(), "web": StageState(),
                             "analyse": StageState()})
    state = run_pipeline(state, make_ctx(run), {}, {
        "discover": lambda ctx: StageResult("done"), "ports": lambda ctx: StageResult("done"),
        "web": lambda ctx: StageResult("done", counts={"give_up_stopped": STOPPED, "give_up_skipped_urls": 1})})
    assert state.stages["web"].counts["gave_up"] == 2


# --- report ---------------------------------------------------------------------------------------------------------------

CLAUSE = "After the first stop, the scan skipped its later web checks on them to save time."
WEB_GAP = {"gave_up": 1, "gave_up_hosts": [{"ip": "192.0.2.4", "port": 80, "tool": "nuclei"}]}


def _section(tmp_path, counts):
    from test_giveups_report import section
    return section(tmp_path, web=StageState("done", counts=counts))


def test_the_report_adds_the_clause_when_later_checks_were_skipped(tmp_path):
    s = _section(tmp_path, WEB_GAP | {"give_up_skipped_urls": 2, "give_up_skipped_calls": 0})
    assert "stopped testing 1 web service on 1 device: they stopped answering" in s
    assert CLAUSE in s


def test_the_report_adds_the_clause_for_a_dropped_call_too(tmp_path):
    assert CLAUSE in _section(tmp_path, WEB_GAP | {"give_up_skipped_urls": 0, "give_up_skipped_calls": 1})


def test_no_clause_when_nothing_was_skipped(tmp_path):
    s = _section(tmp_path, WEB_GAP | {"give_up_skipped_urls": 0, "give_up_skipped_calls": 0})
    assert "stopped testing 1 web service" in s and CLAUSE not in s
    assert CLAUSE not in _section(tmp_path / "old", WEB_GAP)       # a run from before 440


def test_the_gaps_say_whether_later_checks_were_skipped():
    def gaps(counts):
        run = RunState(id="r", range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                       scanner_ip=None, privileged=False, stages={"web": StageState("done", counts=counts)})
        return _scan_gaps(run)
    assert gaps(WEB_GAP | {"give_up_skipped_urls": 2})["give_up_skipped"] is True
    assert gaps(WEB_GAP | {"give_up_skipped_urls": "x", "give_up_skipped_calls": True})["give_up_skipped"] is False


# --- r1: mutants M11, M15 survived on ae9e7f3a; safety r0 SHOULD-1, SHOULD-2, NIT-1, NIT-2, NIT-3 ---------------------------

def test_a_pass_b_give_up_strikes_the_later_pass_b_calls(tmp_path):
    play, _g, result = run_web(tmp_path, on("web-pass-b.log", "192.0.2.4:443"), intensity=TODAY)
    c = calls(play)
    assert urls_of(c["nuclei-pass-b.jsonl"]) == ["https://192.0.2.4:443", "http://192.0.2.4:80", "http://192.0.2.7:8080"]
    assert urls_of(c[f"nuclei-pass-b-{NAME}.jsonl"]) == ["https://192.0.2.3:443", "http://192.0.2.4:80"]
    assert result.counts["give_up_stopped"] == [{"ip": "192.0.2.4", "port": 443, "after": "addresses pass B",
                                                 "times": 30, "skipped": [f"https://{NAME}:443"]}]


@pytest.mark.parametrize("url", ["http://198.51.100.9:80", "http://192.0.2.4:8080", "not a url", 7, "http://[x"])
def test_giveups_ignores_a_struck_url_that_is_no_web_target_of_this_run_or_another_port(tmp_path, url):
    d = _services_run(tmp_path)
    stopped = [{"ip": "192.0.2.4", "port": 80, "after": "addresses pass A", "times": 30, "skipped": [url]}]
    c = giveups.stage_counts(d, "web", TOOLS, stopped=stopped)
    assert c["gave_up"] == 1
    assert json.loads((d / "web-services.json").read_text())[f"http://{NAME}:80"]["gave_up"] is False


BAD = ["[INF] Skipped http://[x:80 from target list as found unresponsive 30 times\n",
       "[INF] Skipped 192.0.2.4:80 from target list as found unresponsive " + "9" * 5000 + " times\n"]


@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
@pytest.mark.parametrize("bad", BAD[:1], ids=["bracket"])
def test_a_line_the_parser_cannot_read_strikes_nothing_and_never_fails_the_stage(tmp_path, intensity, bad):
    log = "web-pass-a.log" if intensity is TODAY else "nuclei/192.0.2.4-a.log"
    base = _baseline(tmp_path, intensity)
    play, _g, result = run_web(tmp_path / "run", lambda a, lg: bad if lg == log else "", intensity=intensity)
    assert calls(play) == base and result.state == "done"
    assert result.counts["give_up_stopped"] == []


@pytest.mark.parametrize("intensity", [TODAY, SCALE], ids=["today", "scale"])
def test_a_count_past_int_s_digit_limit_is_a_stop_with_no_count(tmp_path, intensity):
    """r2 (critical r1 NIT-1): giveups reads the line as a give-up with no count, and so does the budget."""
    log = "web-pass-a.log" if intensity is TODAY else "nuclei/192.0.2.4-a.log"
    _p, _g, result = run_web(tmp_path, lambda a, lg: BAD[1] if lg == log else "", intensity=intensity)
    assert [(r["ip"], r["port"], r["times"]) for r in result.counts["give_up_stopped"]] == [("192.0.2.4", 80, None)]
    assert result.state == "done"


def test_a_good_line_beside_an_unreadable_one_still_stops_its_socket(tmp_path):
    say = lambda a, lg: BAD[0] + SKIP.format(sock="192.0.2.4:80") if lg == "nuclei/192.0.2.4-a.log" else ""  # noqa: E731
    play, _g, _r = run_web(tmp_path, say)
    assert urls_of(calls(play)["nuclei/192.0.2.4-b.jsonl"]) == ["https://192.0.2.4:443"]


def test_text_in_a_log_before_the_call_is_not_the_call_s_own(tmp_path):
    """NIT-1: the guard appends to a log; what was there before the call (a Pass B log, which the play never rewrites)
    is no give-up of this call, so the name's later Pass B on the same socket keeps it."""
    base = _baseline(tmp_path)
    (tmp_path / "run" / "nuclei").mkdir(parents=True)
    (tmp_path / "run" / "nuclei" / "192.0.2.4-b.log").write_text(SKIP.format(sock="192.0.2.4:80"))
    play, _g, result = run_web(tmp_path / "run", nobody)
    key = f"nuclei/192.0.2.4-{NAME}-b.jsonl"
    assert calls(play)[key] == base[key]
    assert result.counts["give_up_stopped"] == []


def test_a_stop_keeps_the_budget_s_record_in_the_reported_counts(tmp_path):
    """SHOULD-2: the plain call gives up on .4:80; the name call (narrowed) is then stopped. The last counts the stage
    reported, which the pipeline keeps on a Stop, hold the row and the struck name service."""
    from scanengine.guard import Stopped
    seen = []
    with pytest.raises(Stopped):
        run_web(tmp_path, on("web-pass-a.log", "192.0.2.4:80"), intensity=TODAY,
                report_counts=lambda c: seen.append(json.loads(json.dumps(c))), stop_on=("192.0.2.3",))
    assert seen[-1]["give_up_stopped"] == [{"ip": "192.0.2.4", "port": 80, "after": "addresses pass A", "times": 30,
                                            "skipped": [f"http://{NAME}:80"]}]
    assert seen[-1]["give_up_skipped_urls"] == 1


def test_after_a_stop_the_pipeline_still_marks_the_struck_service(tmp_path):
    from scanengine.guard import Stopped
    run = tmp_path / "20261112_145000"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text("[]")
    for f in _services_run(tmp_path).iterdir():
        shutil.copy(f, run / f.name)

    def web_stage(ctx):
        ctx.report_counts({"give_up_stopped": STOPPED, "give_up_skipped_urls": 1})
        raise Stopped("run was stopped")

    state = RunState(id=run.name, range="192.0.2.0/29", profile="standard", started="2026-11-12T14:50:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, tools=TOOLS,
                     stages={"discover": StageState(), "ports": StageState(), "web": StageState(),
                             "analyse": StageState()})
    state = run_pipeline(state, make_ctx(run), {}, {
        "discover": lambda ctx: StageResult("done"), "ports": lambda ctx: StageResult("done"), "web": web_stage})
    assert state.stages["web"].state == "stopped"
    assert state.stages["web"].counts["gave_up"] == 2
    assert json.loads((run / "web-services.json").read_text())[f"http://{NAME}:80"]["gave_up"] is True


def test_the_report_names_a_name_service_by_its_name(tmp_path):
    s = _section(tmp_path, {"gave_up": 2, "gave_up_hosts": [
        {"ip": "192.0.2.4", "port": 80, "tool": "nuclei"},
        {"ip": "192.0.2.4", "port": 80, "tool": "nuclei", "name": NAME, "skipped_after": "addresses pass A"}],
        "give_up_skipped_urls": 1})
    assert f"192.0.2.4:80, {NAME}:80" in s
    assert "stopped testing 2 web services on 1 device" in s


# --- r1 mutants on 37ffb656: M3 (a whole Pass A call struck), M18 (a Stop right after a new stop) ------------------------

@pytest.mark.parametrize("intensity,log", [(TODAY, "web-pass-a.log"), (SCALE, "nuclei/192.0.2.4-a.log")],
                         ids=["today", "scale"])
def test_a_name_s_pass_a_whose_every_socket_was_given_up_on_is_never_made(tmp_path, intensity, log):
    play, guard, result = run_web(tmp_path, on(log, "192.0.2.4:443", "192.0.2.4:80"), intensity=intensity,
                                  names=((NAME, ("192.0.2.4",)),),
                                  table={k: v for k, v in TABLE.items() if k != "192.0.2.3"})
    named = [jle for jle in calls(play) if NAME in jle]
    assert named == []                                         # neither the name's Pass A nor its Pass B
    assert all(urls_of(a) for a, _log in play.nuclei)
    assert result.counts["give_up_skipped_calls"] == 2 + (1 if intensity is SCALE else 0)   # scale: .4's own B too
    assert result.state == "done"


def test_a_stop_right_after_a_new_stop_keeps_its_row(tmp_path):
    """The plain call gives up on .7:8080 (no later call strikes anything yet); the name call is then stopped."""
    from scanengine.guard import Stopped
    seen = []
    with pytest.raises(Stopped):
        run_web(tmp_path, on("web-pass-a.log", "192.0.2.7:8080"), intensity=TODAY,
                report_counts=lambda c: seen.append(json.loads(json.dumps(c))), stop_on=("192.0.2.3",))
    assert seen[-1]["give_up_stopped"] == [{"ip": "192.0.2.7", "port": 8080, "after": "addresses pass A",
                                            "times": 30, "skipped": []}]



# --- r2 (critical r1 SHOULD-1, NIT-1) -----------------------------------------------------------------------------------

@pytest.mark.parametrize("sep", ["\r", "\v", "\f", "\x1c", "\x85", "\u2028"])
def test_only_a_newline_starts_a_line(tmp_path, sep):
    """Text after any separator but \\n is not at a line start for the budget: no stop. giveups' text parse agrees; its
    file read turns a lone \\r into a newline, so there the budget is the stricter reader (critical r2 NIT)."""
    text = f"[ERR] x{sep}" + SKIP.format(sock="192.0.2.4:80")
    base = _baseline(tmp_path)
    play, _g, result = run_web(tmp_path / "run", lambda a, lg: text if lg == "nuclei/192.0.2.4-a.log" else "")
    assert calls(play) == base and result.counts["give_up_stopped"] == []
    assert giveups.parse_nuclei_rows(text) == []


@pytest.mark.parametrize("bad", BAD, ids=["bracket", "digits"])
def test_giveups_reads_an_odd_line_without_raising_and_still_counts_a_good_one(tmp_path, bad):
    d = _services_run(tmp_path)
    (d / "web-pass-a.log").write_text(bad + SKIP.format(sock="192.0.2.4:80"))
    c = giveups.stage_counts(d, "web", TOOLS)
    assert c["gave_up"] == 1
    assert c.get("unattributed", 0) == (1 if bad is BAD[0] else 0)    # "[x" names no socket; the long count is .4:80
