"""NEXT 624c2: the pipeline wiring, run.json, the report words and the console list (§6, §8).

The pipeline starts a classifier only for a site whose `self_fix` is `record`; it wraps `ctx.guard`
in the observer, folds each stage's left-out rows (C4/C6), and records the stage's fix deadline and
allowance on the context (624d's doors read them). An acted record puts the §8 words in the client
report and the three lists on the console's operator view; a record-only run puts nothing there.

The last tests are static: §9 test 3c's allow-list of pre-existing refusal handlers, and carry C3's
stage shape (a device with a quiet address gets no deep step on any sibling address).
"""
import ast
import json
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import FakeGuard, make_ctx, nmap_xml, tool_infos, xhost, xport
from scanengine import pipeline, report, report_main, selffix
from scanengine.area_words import CHECKED
from scanengine.intensity import TODAY, Intensity
from scanengine.pipeline import run_pipeline
from scanengine.report_main import WORST_WORD, _no_fix_word, not_reached
from scanengine.stages import StageResult, ports
from test_pipeline import new_state, ok, setup
from test_selffix_classifier import GIVEUP, TOOLS, StubGuard
from test_stages import LIVE, naabu_then_nmap

CONFIG = Path(__file__).resolve().parents[1] / "config"
GIVE = "Skipped 192.0.2.10:80 from target list as found unresponsive 2 times\n"


def record_site():
    return SimpleNamespace(self_fix="record")


def handler_that_writes_giveups(run):
    """A fake nuclei: every call appends one give-up line to its own log and exits 0."""
    def handler(tool, args, log_name):
        path = run / log_name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(GIVE)
        return 0
    return handler


def nuclei_stage(times):
    def run(ctx):
        for _ in range(times):
            ctx.guard.call("nuclei", ["-u", "http://192.0.2.10:80", "-as"], "nuclei/pass.log",
                           timeout=60)
        return StageResult("done")
    return run


# --- pipeline wiring ---------------------------------------------------------------------------------------------

def test_record_wraps_the_guard_and_folds_each_stage(tmp_path):
    run = setup(tmp_path)
    fake = FakeGuard(run)
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    seen = {}

    def discover(c):
        seen["guard"] = type(c.guard).__name__
        return StageResult("done", counts={"not_checked": [{"item": "192.0.2.10", "why": "quiet"}]})

    state = run_pipeline(new_state(["discover"]), ctx, {}, {"discover": discover})
    assert seen["guard"] == "Observer"
    record = state.self_fix
    assert record["mode"] == "record" and record["observer"] == "ok"
    assert {"stage": "discover", "item": "192.0.2.10", "why": "quiet"} in record["not_checked"]
    saved = json.loads((run / "run.json").read_text())
    assert saved["self_fix"] == record                  # §8: saved with the run


@pytest.mark.parametrize("site", [None, SimpleNamespace(self_fix="off")])
def test_a_context_without_a_site_or_with_off_records_nothing(tmp_path, site):
    run = setup(tmp_path)
    fake = FakeGuard(run)
    ctx = make_ctx(run, fake)
    if site is not None:
        ctx.site = site
    seen = {}

    def discover(c):
        seen["guard"] = type(c.guard).__name__
        return StageResult("done")

    state = run_pipeline(new_state(["discover"]), ctx, {}, {"discover": discover})
    assert seen["guard"] == "FakeGuard"                 # not wrapped
    assert state.self_fix is None
    assert json.loads((run / "run.json").read_text())["self_fix"] is None


def test_the_stage_gets_its_fix_deadline_and_allowance(tmp_path, monkeypatch):
    run = setup(tmp_path)
    fake = FakeGuard(run)
    fake.window_left = lambda: 120.0
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    monkeypatch.setattr(pipeline, "estimate", lambda name, cin, intensity: 4000)
    seen = {}

    def discover(c):
        seen["fix_until"], seen["fix_allowance"] = c.fix_until, c.fix_allowance
        return StageResult("done")

    t_before = time.monotonic()
    run_pipeline(new_state(["discover"]), ctx, {}, {"discover": discover})
    assert seen["fix_allowance"] == 1000                # 25% of 4000 s, above the 300 s floor
    assert t_before + 120 <= seen["fix_until"] <= time.monotonic() + 120


def test_the_budget_judgement_reads_the_guards_current_values(tmp_path, monkeypatch):
    """MINOR-1 (spec §6 :364): the judgement asks `ctx.guard.current_intensity()` each stage, never
    the classifier's simulated table. The six timeouts make the classifier record a cut to 150 in
    `record` mode while the guard stays at 300; then the fake lowers itself to 120 the way a 624d
    door would, and the ports judgement must follow the guard: 120, not the classifier's 150."""
    run = setup(tmp_path)
    fake = FakeGuard(run)

    def timeout(tool, args, log_name):
        raise subprocess.TimeoutExpired(tool, 30)

    fake.handler = timeout
    fake.current_intensity = lambda: TODAY
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    seen = []

    def estimate(name, cin, intensity):
        seen.append((name, intensity.port_rate))
        return 10

    monkeypatch.setattr(pipeline, "estimate", estimate)

    def discover(c):
        for n in range(6):
            try:
                c.guard.call("nmap", ["-sT", f"192.0.2.{10 + n}"], f"ports/p{n}.log", timeout=30)
            except subprocess.TimeoutExpired:
                pass
        fake.current_intensity = lambda: Intensity(port_rate=120)
        return StageResult("done")

    run_pipeline(new_state(["discover", "ports"]), ctx, {}, {"discover": discover, "ports": ok()})
    assert seen == [("discover", 300), ("ports", 120)]


def test_a_failed_stage_records_no_quiet_row_it_did_probe(tmp_path):
    """MINOR-3: under `record` the web stage did probe the addresses, so its failure derives no
    "not checked" row; 624d's `on` run keeps them (classifier test C4 holds that half)."""
    run = setup(tmp_path)
    fake = FakeGuard(run)
    fake.handler = handler_that_writes_giveups(run)
    fake.log_path = lambda name: run / name
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    state = new_state(["discover", "ports", "web"])
    state.tools = {"nuclei": {"version": "3.11.1"}}

    def web(c):
        return StageResult("failed", reason="boom")

    finished = run_pipeline(state, ctx, {}, {"discover": nuclei_stage(2), "ports": ok(), "web": web})
    assert finished.stages["web"].state == "failed"
    assert finished.self_fix["not_checked"] == []
    assert all(row["stage"] != "fragile" for row in finished.self_fix["not_checked"])


# --- pen R2b MINOR-6: one real stage, three settings; main's behaviour is the golden --------------------------------

GOLDEN_TOP = 1000


def golden_ports(tmp_path, tag, site):
    """The real ports stage through the pipeline on canned tools: its argv, its stable counts and the
    report's appendix gaps. `site` None is main (no `self_fix` key at all)."""
    base = tmp_path / tag
    base.mkdir()
    run = setup(base)
    (run / "hosts.json").write_text(json.dumps(LIVE))
    fake = naabu_then_nmap(
        run, [("192.0.2.2", 445), ("192.0.2.2", 22), ("192.0.2.3", 443)],
        xml=nmap_xml(xhost("192.0.2.2", ports=xport(22, "ssh") + xport(445, "microsoft-ds")),
                     xhost("192.0.2.3", ports=xport(443, "https"))))
    ctx = make_ctx(run, fake, profile={"top_ports": GOLDEN_TOP},
                   tools=tool_infos("nmap", "naabu"))
    if site is not None:
        ctx.site = site
    state = run_pipeline(new_state(["discover", "ports"]), ctx, {},
                         {"discover": ok(), "ports": ports.run})
    counts = {k: v for k, v in state.stages["ports"].counts.items()
              if k not in ("actual_s", "auto_fragile_s") and not k.startswith("load_")}
    return list(fake.calls), counts, report._scan_gaps(state)


def test_14_the_golden_is_mains_for_off_and_record(tmp_path):
    """MINOR-6: `off` sends and records exactly what main does; `record` sends the same argv (it wraps
    the guard but changes no argument) and its report is main's too. Only the run.json `self_fix`
    record differs, and this test does not compare that."""
    main = golden_ports(tmp_path, "main", None)
    off = golden_ports(tmp_path, "off", SimpleNamespace(self_fix="off"))
    record = golden_ports(tmp_path, "record", record_site())
    assert main[0] == off[0] == record[0]        # argv
    assert main[1] == off[1] == record[1]        # stable counts
    assert main[2] == off[2] == record[2]        # the report's appendix gaps
    assert len(main[0]) == 3                     # the golden really ran the real stage


# --- pen R2b NIT-2/NIT-3: the pipeline leaves nothing behind --------------------------------------------------------

def test_nit2_a_raising_finish_does_not_skip_the_listeners_finish(tmp_path, monkeypatch):
    """NIT-2 (mutant O23): `classifier.finish()` has its own try, so its raise never skips
    `listener.finish()`."""
    run = setup(tmp_path)
    fake = FakeGuard(run)
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    finished = []

    class StubListener:
        def finish(self, timeout=None):
            finished.append("finish")

        def handoff_done(self, failed):
            pass

    monkeypatch.setattr(pipeline.listen, "begin", lambda state, ctx: StubListener())

    def boom(self):
        raise RuntimeError("record")

    monkeypatch.setattr(selffix.Classifier, "finish", boom)
    state = run_pipeline(new_state(["discover"]), ctx, {}, {"discover": ok()})
    assert state.self_fix is None
    assert finished == ["finish"]


def test_nit3_the_fix_deadline_does_not_outlive_the_stage_loop(tmp_path):
    """NIT-3 (mutant O19): wazuh is the last name in STAGE_ORDER, so no later iteration clears its
    deadline; after the loop both values must be None."""
    run = setup(tmp_path)
    fake = FakeGuard(run)
    fake.window_left = lambda: 120.0
    ctx = make_ctx(run, fake)
    ctx.site = record_site()
    run_pipeline(new_state(["wazuh"]), ctx, {}, {"wazuh": ok()})
    assert ctx.fix_until is None and ctx.fix_allowance is None


# --- the client report and the console --------------------------------------------------------------------------

def test_the_report_takes_words_and_gap_ips_only_from_an_acted_record():
    state = new_state([])
    state.self_fix = {"mode": "record",
                      "quiet": {"192.0.2.10": {"stage": "web", "cause": "device",
                                               "signals": {"no_answer": 2, "slow": 0}}},
                      "cut_short": ["192.0.2.11"]}
    gaps = report._scan_gaps(state)
    assert not (gaps or {}).get("self_fix")
    assert "quiet_ips" not in (gaps or {})
    state.self_fix["mode"] = "on"
    gaps = report._scan_gaps(state)
    assert gaps["self_fix"][0].startswith("192.0.2.10: got no answer to 2 checks")
    assert gaps["quiet_ips"] == ["192.0.2.10"]
    assert gaps["cut_short_ips"] == ["192.0.2.11"]


def test_a_quiet_and_a_cut_short_device_never_read_nothing_found():
    ip = "192.0.2.10"
    assert ip in not_reached({"quiet_ips": [ip]})
    assert report_main.cut_short({"cut_short_ips": [ip]}) == frozenset({ip})
    assert _no_fix_word(False, [ip], frozenset(), CHECKED, cut_short=frozenset({ip})) == "not_fully"
    assert WORST_WORD["not_fully"] == "Not fully checked"
    net = report_main.network_of([{"id": ip, "ips": [ip]}], {"items": []}, (), lambda d: None,
                                 "192.0.2.0/29", vulns_word=CHECKED, cut_short=frozenset({ip}))
    rows = {r["id"]: (r["worst"], r["worst_word"]) for area in net["areas"] for r in area["devices"]}
    assert rows[ip] == ("not_fully", "Not fully checked")


def test_the_console_lists_the_three_row_sets_on_loopback_only(tmp_path):
    from app import feedview
    runs = tmp_path / "runs"
    run_dir = runs / "lab" / "20261112_145000"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text("{}")
    status = {"state": "done", "started": "2026-11-12T14:50:00+05:30",
              "finished": "2026-11-12T14:51:00+05:30", "stages": {},
              "self_fix": {"mode": "record", "actions": [{"n": 1}], "not_checked": [{"stage": "web"}],
                           "observed": [{"class": "BLOCK"}], "cut_short": ["192.0.2.10"]}}
    out = feedview.snapshot(runs, "lab", "20261112_145000", status, sites_root=tmp_path / "sites")
    assert out["self_fix"] == {"mode": "record", "actions": [{"n": 1}],
                               "not_checked": [{"stage": "web"}], "observed": [{"class": "BLOCK"}]}
    lan = feedview.snapshot(runs, "lab", "20261112_145000", status, lan=True,
                            sites_root=tmp_path / "sites")
    assert lan["self_fix"] is None                     # the LAN view never carries the operator list


def test_the_console_keeps_only_rows_that_are_dicts():
    from app import feedview
    assert feedview._self_fix_rows({"self_fix": {"mode": "record", "actions": [{"n": 1}, "junk"],
                                                 "not_checked": None, "observed": [3]}}) == {
        "mode": "record", "actions": [{"n": 1}], "not_checked": [], "observed": []}
    assert feedview._self_fix_rows({"self_fix": "junk"}) is None
    assert feedview._self_fix_rows({}) is None


# --- §9 test 3c: the allow-list of pre-existing refusal handlers --------------------------------------------------

# spec §9.3c's list, with the line numbers shifted by the parts built since (checked by the AST walk):
# versions per-host (was versions.py:117), ports confirm (387), login (109), pipeline's loud clause
# (106), the tier build (628) and a hypervisor read (701), the web pool abort (1066).
# MINOR-10 (spec §9.3c): the allow-list is the WHOLE set of broad handlers in the files 624d's
# `except QuietRefused` clauses touch, per qualified function, as a multiset (two `except Exception`
# in one function are two entries). Exact equality: a new `except Exception` anywhere in one of these
# files fails this test until it is named here deliberately (mutant O30). `Refused`, `QuietRefused`
# and `InputRefused` count as broad too: a handler naming one can swallow a refusal. 624d1's own
# `except QuietRefused` clauses are named here deliberately, at the site that holds each one.
BROAD_REFUSAL_TYPES = frozenset({"Refused", "QuietRefused", "InputRefused", "Exception",
                                 "BaseException", "<bare>"})

ALLOW = {
    "scanengine/stages/versions.py": {
        "_keep_finished": [["Exception"]],
        "_run_per_host.one": [["Exception"]],
        "_stopped_with_finished": [["Exception"]],
    },
    # 624d1 (§4.3): the mass rounds, the singles and the retry each hold their own clause.
    "scanengine/stages/tls.py": {
        "_mass_call": [["QuietRefused"]],
        "_retry": [["QuietRefused"]],
        "_sequential": [["QuietRefused"]],
    },
    # 624d1: naabu, the nmap-only path, confirm and both extra calls; `_recall_after` and `_extra_after`
    # hold the re-call's second refusal.
    "scanengine/stages/ports.py": {
        "_confirm": [["Refused"]],
        "_confirm_one": [["QuietRefused"]],
        "_extra_after": [["QuietRefused"]],
        "_naabu_extra": [["QuietRefused"]],
        "_naabu_then_nmap": [["QuietRefused"]],
        "_nmap_extra": [["QuietRefused"]],
        "_nmap_only": [["QuietRefused"]],
        "_nodeport_estimate": [["Exception"]],  # r1: estimate never stops a scan stage
        "_recall_after": [["QuietRefused"]],
    },
    "scanengine/stages/login.py": {"run": [["Refused"]]},
    "scanengine/pipeline.py": {
        "_apply_recorded": [["Exception"]],
        "_attempt": [["Exception"], ["Refused"]],
        "_backstop": [["Exception"]],
        "_classified_with": [["Exception"]],
        "_exact_inputs": [["Exception"]],
        "_fragile_gate": [["Exception"]],
        "_fragile_record": [["Exception"]],
        "_hand_off": [["Exception"]],
        "_hv_reads": [["Exception"], ["Exception"]],
        "_hv_reads.worker": [["Exception"]],
        "_hv_results": [["BaseException"]],
        "_load_counts": [["Exception"]],
        "_over_budget": [["Exception"]],
        "_plan_copy_now": [["Exception"]],
        "_post_stage": [["Exception"], ["Exception"]],
        "_record_raw_left": [["Exception"]],
        "_stages": [["Exception"], ["Exception"]],
        "_tier_build": [["Exception"], ["Refused"]],
        "_tiers_on": [["Exception"]],
        "_until_stopped.target": [["BaseException"]],
        "_vulns_stage": [["Exception"], ["Exception"]],
        "run_pipeline": [["Exception"], ["Exception"]],
    },
    # 624d1: both httpx calls (in `run`) and nuclei (in `run.call`) hold their own clause; `_recall_after`
    # holds the re-call's second refusal. The pool's abort stays `run`'s broad clause as on main.
    "scanengine/stages/web.py": {
        "_recall_after": [["QuietRefused"]],
        "_probe_once": [["QuietRefused"]],          # NEXT 345: the probe-only httpx call's quiet race, as run's
        "run": [["QuietRefused"], ["QuietRefused"], ["Exception"], ["BaseException"]],
        "run.call": [["QuietRefused"]],
    },
}


def handlers_by_function(path: Path) -> dict[str, list[set[str]]]:
    """Every `except` in the file: qualified enclosing function name -> its type names (`<bare>` for a
    bare except). Qualified, so a nested `worker` never collides with a top-level one."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def function_of(node):
        names = []
        cur = node
        while cur in parents:
            parent = parents[cur]
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(parent.name)
            cur = parent
        return ".".join(reversed(names))

    out: dict[str, list[set[str]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            kinds = {"<bare>"} if node.type is None else {
                n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(node.type)
                if isinstance(n, (ast.Name, ast.Attribute))}
            out.setdefault(function_of(node), []).append(kinds)
    return out


def broad_handlers(path: Path) -> dict[str, list[list[str]]]:
    out: dict[str, list[list[str]]] = {}
    for function, handlers in handlers_by_function(path).items():
        broad = [sorted(kinds & BROAD_REFUSAL_TYPES) for kinds in handlers
                 if kinds & BROAD_REFUSAL_TYPES]
        if broad:
            out[function] = broad
    return out


def test_3c_the_preexisting_broad_refusal_handlers_are_exactly_the_allow_list():
    root = Path(__file__).resolve().parents[1]
    for name, expected in ALLOW.items():
        got = broad_handlers(root / name)
        assert {fn: sorted(kinds) for fn, kinds in got.items()} == \
               {fn: sorted(kinds) for fn, kinds in expected.items()}, name


def test_3c_no_handler_in_the_classifier_swallows_a_refusal():
    """624c2 adds no refusal handler of its own: the observer re-raises whatever the guard raised, and
    the classifier's own broad catches never name `Refused` (624d adds the `except QuietRefused`
    clauses at the sites ALLOW pins)."""
    root = Path(__file__).resolve().parents[1]
    got = handlers_by_function(root / "scanengine/selffix.py")
    for function, handlers in got.items():
        for kinds in handlers:
            assert "Refused" not in kinds and "QuietRefused" not in kinds, (function, kinds)


# 624d1 (§4.3, spec §9.3c(c)): the site that holds each `except QuietRefused` and re-calls or drops.
# A one-target call does not re-call, but it must still not fall to the site's broad clause.
QUIET_REFUSED_SITES = {
    "scanengine/stages/tls.py": {"_mass_call", "_sequential", "_retry"},
    "scanengine/stages/ports.py": {"_confirm_one", "_naabu_extra", "_naabu_then_nmap", "_nmap_extra",
                                  "_nmap_only"},
    "scanengine/stages/web.py": {"run", "run.call", "_probe_once"},
}


def test_3c_every_quiet_refused_site_has_its_own_clause_before_the_broad_one():
    """624d1: every self-fix action (re-call, drop) sits in its own `except QuietRefused` clause, and
    where the same `try` also has a broad refusal clause the QuietRefused one comes first, so main's
    handling of every other refusal is untouched. (The second refusal is handled inside the re-call
    helper; the site's own clause is what keeps the race out of the broad clause.)"""
    root = Path(__file__).resolve().parents[1]
    for name, expected in QUIET_REFUSED_SITES.items():
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        got = handlers_by_function(root / name)
        for function in expected:
            assert any("QuietRefused" in kinds for kinds in got.get(function, ())), (name, function)
        for node in ast.walk(tree):                # source order is node.handlers' order
            if not isinstance(node, ast.Try):
                continue
            kinds = [{"<bare>"} if h.type is None else
                     {n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(h.type)
                      if isinstance(n, (ast.Name, ast.Attribute))}
                     for h in node.handlers]
            quiet = [i for i, k in enumerate(kinds) if "QuietRefused" in k]
            broad = [i for i, k in enumerate(kinds)
                     if k & (BROAD_REFUSAL_TYPES - {"QuietRefused"})]
            assert not (quiet and broad) or max(quiet) < min(broad), (name, kinds)


# --- carry C3: a device with any quiet address gets no deep step on a sibling ------------------------------------

A, B, C = "192.0.2.60", "192.0.2.61", "192.0.2.62"
MAC = "AA:BB:CC:DD:EE:07"


def test_c3_a_quiet_address_keeps_its_whole_device_out_of_the_ports_step(tmp_path):
    """The shape of the 624b probe (probe_sibling_624b.py): A and B are one device (one MAC).
    The classifier's record marks B quiet when A is, and a ports run given that record's quiet set
    reaches neither A nor B; the third device C is still probed."""
    run = tmp_path / "sib"
    run.mkdir()
    shutil.copy(CONFIG / "rules.yml", run / "rules.yml")
    (run / "hosts.json").write_text(json.dumps([
        {"ip": A, "mac": MAC, "seen_by": "tcp+arp"},
        {"ip": B, "mac": MAC, "seen_by": "tcp+arp"},
        {"ip": C, "mac": "00:11:22:33:44:55", "seen_by": "tcp+arp"}]))
    model = selffix.Classifier(StubGuard(), TOOLS, run)
    model.start_stage("web")
    for _ in range(2):                                      # two give-ups for A: quiet
        log = run / f"n{model._calls}.log"
        log.write_text(GIVEUP.format(host=A, port=80))
        model.after("nuclei", ["-u", f"http://{A}:80", "-json"], log, 0, 0, None)
    quiet = model.finish()["quiet"]
    assert set(quiet) == {A, B} and quiet[B]["via"] == A

    found = [(B, 22), (B, 445), (A, 502), (C, 22), (C, 445)]
    xml = nmap_xml(xhost(C, ports=xport(22, "ssh") + xport(445, "microsoft-ds")))
    guard = naabu_then_nmap(run, found, xml=xml)
    guard.quiet_set = lambda: frozenset(quiet)
    result = ports.run(make_ctx(run, guard, profile={"top_ports": 1000},
                                tools=tool_infos("nmap", "naabu")))
    assert result.state in ("done", "partial"), result
    table = json.loads((run / "ports.json").read_text())
    assert set(table) == {C}
    for _tool, args in guard.calls:
        assert not any(A in str(arg) or B in str(arg) for arg in args)


# --- NIT-1 (O23): an abort inside a stage still writes the self_fix record ---------------------------------------

def test_a_stage_abort_still_writes_the_self_fix_record(tmp_path):
    """NIT-1: KeyboardInterrupt in a stage must not leave `state.self_fix` a bare None. `finish()` runs
    in run_pipeline's `finally`, so the record has the same shape a normal end writes (§8, schema 1.10)."""
    run = setup(tmp_path)
    ctx = make_ctx(run, FakeGuard(run))
    ctx.site = record_site()

    def abort(_ctx):
        raise KeyboardInterrupt

    state = new_state(["discover"])
    with pytest.raises(KeyboardInterrupt):
        run_pipeline(state, ctx, {}, {"discover": abort})
    record = state.self_fix
    assert isinstance(record, dict)
    assert record["mode"] == "record" and record["observer"] == "ok"
    assert {"mode", "start", "end", "quiet", "host_cuts", "cut_short", "not_checked",
            "observed", "unattributed", "observer", "actions"} <= set(record)
