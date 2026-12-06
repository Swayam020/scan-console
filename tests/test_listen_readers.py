"""NEXT 495a, spec 2026-12-06-passive-listener-design.md §9.5 (R2-n8): the two run.json `tools` rows a usable
listener adds reach every reader of `tools`, and a row without a stage changes no count.

The readers §9.5 names: the report's method block (report.py) and the client main report's "exact tools this run
called" table (report-main.html), the Analyst pipeline's run detail (main.js toolsH, which prints every row raw),
giveups.stage_counts (web/ports/versions), webcarry.load_baseline, app/feedview.snapshot and manager.py's kill
readers (test_manager_listen.py covers the kill path). client_words gains the
`\\btcpdump(?:-listen(?:-timer)?)?\\b` belt (reads "the passive listener") for method-note text only. The client PDF
never shows listener DATA; that is 495c's test 11, not the absence of the word.

Offline: synthetic runs, RFC 5737 addresses, no capture, no real interface. The node block reads the shipped
pipeline main.js and runs only its toolsH function over a fixed meta.run.tools."""
import json
import re
import subprocess
from pathlib import Path

import pytest
import test_report_context as trc
import test_ui_settings_static as sts
import test_webcarry as tw
import ui_fixture
from node_timeout import NODE_TIMEOUT
from test_report_context import site  # noqa: F401  (pytest fixture)

from scanengine import giveups, webcarry
from scanengine.client_words import _TOOL_KEYS, client_text
from scanengine.guard import (
    LISTEN_BIN,
    LISTEN_TIMEOUT_BIN,
    LISTEN_TIMER_TOOL,
    LISTEN_TOOL,
)
from scanengine.report import render_main
from scanengine.run import RunState

NOW = trc.NOW
PIPE = Path(__file__).resolve().parents[1] / "app" / "static_analyst" / "pipeline"
LISTENER_ROWS = {
    LISTEN_TOOL: {"path": LISTEN_BIN, "version": "tcpdump version 4.99.5", "privileged": True},
    LISTEN_TIMER_TOOL: {"path": LISTEN_TIMEOUT_BIN, "version": "timeout (GNU coreutils) 9.1",
                        "privileged": False},
}


def part(page: str, sid: str) -> str:
    m = re.search(rf'<section class="page[^"]*" id="{sid}">(.*?)</section>', page, re.DOTALL)
    assert m, f"the main report has no page {sid!r}"
    return m.group(1)


# --- client_words: the belt (§9.5, method-note text only) ---------------------------------------

def test_tcpdump_reads_as_the_passive_listener_in_client_words():
    assert client_text("tcpdump found 3 devices") == "the passive listener found 3 devices"
    assert client_text("The tcpdump run") == "The passive listener run"      # the determiner rule keeps the lead
    assert client_text("No tcpdump entry") == "No passive listener entry"
    assert client_text("nmap and tcpdump") == "the scan and the passive listener"   # the other mappings are unchanged
    # r2 F20: both run.json row names read as the one phrase, never "the listener-listen"
    assert client_text("tcpdump-listen started") == "the passive listener started"
    assert client_text("The tcpdump-listen-timer row") == "The passive listener row"
    assert "listener-listen" not in client_text("tcpdump-listen and tcpdump-listen-timer")


def test_the_belts_literal_is_in_the_key_table():
    """client_text only tries a pattern when its literal is in the text (_TOOL_KEYS): a mapping without its key is dead."""
    assert ("tcpdump",) in _TOOL_KEYS


# --- the report's method block and the client main report's table -------------------------------

def test_both_listener_rows_reach_the_method_context_and_the_client_table(tmp_path, site):  # noqa: F811
    """§9.5 R3-M1 option a: both rows ARE listed like every other tool the run called. The client copy still has
    no path column (M8), so the pinned binary paths never print."""
    ctx = trc.build_ctx(tmp_path, site, tools={**trc.TOOL_VERSIONS, **LISTENER_ROWS})
    assert set(LISTENER_ROWS) <= set(ctx["method"]["tools"])         # the method block filters no row
    body = part(render_main(ctx), "method")
    assert "<td>tcpdump-listen</td>" in body and "tcpdump version 4.99.5" in body
    assert "<td>tcpdump-listen-timer</td>" in body and "timeout (GNU coreutils) 9.1" in body
    # each row's own privileged answer: the timer row's comes from euid when the guard builds it
    assert re.search(r"<tr><td>tcpdump-listen</td><td class=\"mono\">tcpdump version 4\.99\.5</td><td>yes</td>", body)
    assert re.search(r"<tr><td>tcpdump-listen-timer</td><td class=\"mono\">timeout \(GNU coreutils\) 9\.1</td>"
                     r"<td>no</td>", body)
    for path in (LISTEN_BIN, LISTEN_TIMEOUT_BIN):
        assert path not in body                                       # M8: no path on the client page


def test_the_guards_rows_carry_the_euid_flag_into_the_table(tmp_path, site, monkeypatch):  # noqa: F811
    """The producer→reader chain: `listen_tool_rows` marks the timer row from euid; the report prints that flag as
    recorded, so a non-root run's timer row says no."""
    from test_guard_listen import ready_guard

    from scanengine import guard as guard_mod
    guard, _fake = ready_guard(tmp_path, monkeypatch)
    monkeypatch.setattr(guard_mod.os, "geteuid", lambda: 1000)
    rows = guard.listen_tool_rows()
    assert rows[LISTEN_TIMER_TOOL]["privileged"] is False
    ctx = trc.build_ctx(tmp_path, site, tools=rows)
    body = part(render_main(ctx), "method")
    assert re.search(r"<tr><td>tcpdump-listen-timer</td><td class=\"mono\">[^<]*</td><td>no</td>", body)


# --- main.js: the Analyst run detail prints every row raw ---------------------------------------

def _tools_h(tools: dict) -> str:
    js = (PIPE / "main.js").read_text()
    fn = js[js.index("function toolsH(keys)"):js.index("function renderRunDetail()")]
    assert "toolsH(Object.keys(r.tools || {}))" in js            # the run detail passes it every row
    src = ("const meta = {run: {tools: " + json.dumps(tools) + "}};\n"
           "const esc = (x) => String(x);\n" + fn +
           "\nconsole.log(toolsH(Object.keys(meta.run.tools)));")
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", src], check=False, env=env, capture_output=True, text=True,
                       timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().splitlines()[-1]


@sts.needs_node
def test_the_analyst_run_detail_lists_both_listener_rows_raw():
    out = _tools_h(LISTENER_ROWS)
    rows = out.split("<li ")
    assert any(">tcpdump-listen<" in row for row in rows)
    assert any(">tcpdump-listen-timer<" in row for row in rows)
    assert "tcpdump version 4.99.5" in out and "timeout (GNU coreutils) 9.1" in out
    plain, timer = next(r for r in rows if ">tcpdump-listen<" in r), next(r for r in rows if ">tcpdump-listen-timer<" in r)
    assert "ap-tag" in plain and "ap-tag" not in timer           # the row's own privileged flag, raw


def _node(src: str) -> str:
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "-e", src], check=False, env=env, capture_output=True, text=True,
                       timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().splitlines()[-1]


@sts.needs_node
def test_no_stage_tool_string_selects_a_listener_row():
    """r2 F13(d): `toolKeys` matches a stage's tool string against run.json's rows by substring; no stage's tool name
    may select the listener's two rows (they would then read as that stage's commands)."""
    js = (PIPE / "main.js").read_text()
    fn = next(line.strip() for line in js.splitlines() if line.strip().startswith("const toolKeys ="))
    stages = ["nmap", "nuclei", "httpx", "naabu", "testssl", "testssl.sh", "arp-scan", "ssh-audit",
              "nxc", "sslscan", "smb"]
    src = ("const meta = {run: {tools: " + json.dumps(LISTENER_ROWS) + "}};\n" + fn + "\n"
           "const stages = " + json.dumps(stages) + ";\n"
           "console.log(JSON.stringify(stages.map((tool) => toolKeys({tool}))));")
    assert json.loads(_node(src)) == [[] for _ in stages]


# --- giveups: a stage-less row changes no count --------------------------------------------------

def _plant_giveup_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.5", "mac": "00:00:5e:00:53:05",
                                                     "seen_by": "tcp"}]))   # r2 F24: RFC 7042 fixture
    (run_dir / "ports.json").write_text(json.dumps({"192.0.2.5": [{"port": 22}]}))
    (run_dir / "ports.log").write_text(
        "Starting Nmap 7.92 ( https://nmap.org )\n"
        "Warning: 192.0.2.5 giving up on port because retransmission cap hit (10)\n")
    (run_dir / "versions.log").write_text(
        "Starting Nmap 7.92 ( https://nmap.org )\n"
        "Warning: 192.0.2.5 giving up on port because retransmission cap hit (10)\n")
    return run_dir


@pytest.mark.parametrize("stage", ["ports", "versions"])
def test_a_stage_less_tool_row_changes_no_give_up_count(tmp_path, stage):
    run_dir = _plant_giveup_run(tmp_path)
    base = {"nmap": {"path": "/usr/bin/nmap", "version": "7.92", "privileged": True}}
    got = giveups.stage_counts(run_dir, stage, base)
    assert got is not None and got.get("gave_up") == 1          # the count this run has, not a null
    assert giveups.stage_counts(run_dir, stage, {**base, **LISTENER_ROWS}) == got


def test_a_stage_less_tool_row_changes_no_web_give_up_count(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "web-services.json").write_text(json.dumps({
        "http://192.0.2.5:80": {"carried_from": None}}))
    (run_dir / "web-pass-a.log").write_text(
        "[INF] Skipped http://192.0.2.5:80 from target list as found unresponsive 1 times\n")
    base = {"nuclei": {"path": "/opt/nuclei", "version": "3.11.1", "privileged": False}}
    assert giveups.stage_counts(run_dir, "web", base) is not None
    assert giveups.stage_counts(run_dir, "web", {**base, **LISTENER_ROWS}) == giveups.stage_counts(run_dir, "web", base)


# --- webcarry: the baseline reads only the row it names ------------------------------------------

def test_the_web_carry_baseline_is_found_with_the_two_rows_present(tmp_path):
    prev = tw.make_run(tmp_path, "20261113_100000", httpx=[tw.hx()], nuclei=[tw.nl("a")])
    state = RunState.load(prev)
    state.tools = {**state.tools, **LISTENER_ROWS}
    state.save(prev)
    base, why = webcarry.load_baseline(tw.current(tmp_path), "192.0.2.0/29", "standard", tw.NUCLEI, tw.TPL,
                                       scope_sha256=tw.SCOPE)
    assert why is None and base is not None and base.run_id == "20261113_100000"


# --- the console feed: pass-through, counts unchanged -------------------------------------------

def test_the_console_feed_lists_the_rows_and_keeps_its_totals(tmp_path):
    run_dir, _site = ui_fixture.plant(tmp_path, "full")
    before = ui_fixture_snapshot(tmp_path, run_dir)
    raw = json.loads((run_dir / "run.json").read_text())
    raw["tools"] = {**raw.get("tools", {}), **LISTENER_ROWS}
    (run_dir / "run.json").write_text(json.dumps(raw))
    after = ui_fixture_snapshot(tmp_path, run_dir)
    assert set(LISTENER_ROWS) <= set(after["run"]["tools"])       # the feed passes every row through
    assert after["totals"] == before["totals"]                    # a row without a stage changes no count
    assert after["coverage"] == before["coverage"]


def ui_fixture_snapshot(tmp_path, run_dir):
    from app.feedview import FileMemo, snapshot
    from app.manager import ScanManager
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    return snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(),
                    sites_root=Path(tmp_path) / "sites")
