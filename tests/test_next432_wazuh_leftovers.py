"""NEXT 432 (429 safety r0 + critical r1 leftovers; C6: the Wazuh read path and what the pages say about an agent).

O1 (429 r0 OD-1): `sudo python3 -` puts '' (the ssh user's cwd) first on sys.path, so a json.py planted in that account's
home ran as root on the next scan. The remote command is now `sudo python3 -I -` (isolated: no cwd, no user site, no
PYTHON* variables), pinned in the grammar and checked again by SshRunner, which refuses any other remote command before
ssh starts. The script still only reads on the manager; nothing about the manager changes.
Local python and tmp_path only: no ssh, no manager, no network."""
import shlex
import subprocess
import sys
from functools import partial

import pytest

from scanengine import grammar, wazuh
from scanengine.grammar import SIEM_SSH_OPTIONS, Refused, vet_siem_ssh
from scanengine.guard import siem_ssh_argv
from scanengine.wazuh import AGENTS_PY, SshRunner, WazuhError

HOST = "siem-reader@198.51.100.9"          # documentation range; no real host is contacted
ISOLATED = "sudo python3 -I -"


# --- O1: the isolated remote command ---------------------------------------------------------------------------------

def test_the_remote_command_is_the_isolated_read_exactly():
    assert grammar.SIEM_REMOTE == ISOLATED


@pytest.mark.parametrize("args, remote", [
    ([], "sudo python3 -I - "),
    (["a"], "sudo python3 -I - a"),
    (["2026-11-12T09:20:00", "192.0.2.6"], "sudo python3 -I - 2026-11-12T09:20:00 192.0.2.6"),
    (["a b"], "sudo python3 -I - 'a b'"),
])
def test_the_grammar_builds_the_whole_argv_with_the_isolated_command(args, remote):
    final, targets = vet_siem_ssh([HOST, *args], HOST)
    assert final == [*SIEM_SSH_OPTIONS, "--", HOST, remote] and targets == [HOST]


def run_with(tmp_path, monkeypatch, vet):
    (tmp_path / "ssh-pass").write_text("x")
    started = []

    def fake_run(argv, **_kw):
        started.append(argv)
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wazuh.subprocess, "run", fake_run)
    return started, SshRunner(HOST, tmp_path / "ssh-pass", vet)


def test_the_runner_runs_the_isolated_command(tmp_path, monkeypatch):
    started, runner = run_with(tmp_path, monkeypatch, partial(siem_ssh_argv, siem_host=HOST))
    runner("x", ["a"])
    assert started == [["ssh", *SIEM_SSH_OPTIONS, "--", HOST, "sudo python3 -I - a"]]


@pytest.mark.parametrize("remote", [
    "sudo python3 - a",            # the old form: cwd first on sys.path
    "sudo python3 - ",
    "sudo python3 -",
    "sudo python3 -I -a",
    "sudo python3 -I  - a",
    "python3 -I - a",
    "sudo python3 -I -c 'import os' a",
    "sudo python3 -I - a; id",     # not reachable through the grammar's quoting, refused here all the same
    "sudo python3 -I -\na",
    "sudo /usr/bin/python3 -I - a",
])
def test_the_runner_refuses_any_other_remote_command_before_ssh_starts(tmp_path, monkeypatch, remote):
    def vet(args):
        final = siem_ssh_argv(args, HOST)
        return [*final[:-1], remote]
    started, runner = run_with(tmp_path, monkeypatch, vet)
    with pytest.raises(WazuhError, match="remote command"):
        runner("x", ["a"])
    assert started == []


def test_the_runner_refuses_an_argv_whose_host_is_not_its_own(tmp_path, monkeypatch):
    def vet(args):
        final = siem_ssh_argv(args, HOST)
        return [*final[:-2], "other@198.51.100.10", final[-1]]
    started, runner = run_with(tmp_path, monkeypatch, vet)
    with pytest.raises(WazuhError, match="remote command"):
        runner("x", ["a"])
    assert started == []


def interpreter_flags() -> list[str]:
    """SIEM_REMOTE's python flags, run here with this python: `sudo python3 -I -` -> [sys.executable, '-I', '-']."""
    words = shlex.split(grammar.SIEM_REMOTE)
    assert words[:2] == ["sudo", "python3"]
    return [sys.executable, *words[2:]]


def test_a_module_planted_in_the_ssh_users_folder_is_never_imported(tmp_path):
    """The attack O1 closes, run locally: a json.py in the cwd. Under the isolated command the script imports the real
    json and the plant never runs (under `python3 -` it ran: RED file)."""
    home = tmp_path / "home"
    home.mkdir()
    marker = tmp_path / "planted-ran"
    (home / "json.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise SystemExit(7)\n")
    (home / "sqlite3.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise SystemExit(7)\n")
    db = tmp_path / "global.db"
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("create table agent (id integer, name text, ip text, register_ip text, connection_status text, "
              "last_keepalive integer, os_name text)")
    c.execute("insert into agent values (6, 'pc-a', '192.0.2.5', 'any', 'active', 1794475000, 'Linux')")
    c.commit()
    c.close()
    script = AGENTS_PY.replace("/var/ossec/queue/db/global.db", str(db))
    proc = subprocess.run(interpreter_flags(), input=script, capture_output=True, text=True, cwd=home,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(home)})
    assert not marker.exists(), proc
    assert proc.returncode == 0 and '"pc-a"' in proc.stdout, proc


# --- NIT-1, NIT-2, OD-1 (429 critical r1): the old pipe register (wazuh_agents.txt) read by inventory ------------------

from scanengine import inventory                                     # noqa: E402
from scanengine.wazuh import parse_pipe_register                     # noqa: E402

PIPE = ["6|pc-a|192.0.2.5|any|active|1794475000|Linux", "7|pc-b|192.0.2.9|any|disconnected|1794400000|Windows 11"]


def txt_run(tmp_path, raw: bytes):
    (tmp_path / inventory.AGENTS_TXT).write_bytes(raw)
    return inventory._agents(tmp_path)


def test_a_line_holding_a_nul_is_no_row_and_is_counted():
    reg = parse_pipe_register("\n".join([PIPE[0], "7|pc-b|192.0.2.9|any|active|1794400000|Win\x00dows"]) + "\n")
    assert [a["name"] for a in reg] == ["pc-a"] and reg.dropped == 1


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be"])
def test_a_utf16_register_is_not_read_as_rows(tmp_path, encoding):
    """PowerShell 5.1 `>` writes UTF-16: base raised, 429 read it as garbage rows (every device absent, silently). Now
    every line holds a NUL, so the register is unreadable: not checked, as the stage says of one (OD-1 rule)."""
    raw = ("\r\n".join(PIPE) + "\r\n").encode(encoding)
    assert txt_run(tmp_path, raw) is None


@pytest.mark.parametrize("bom", [b"\xff\xfe", b"\xfe\xff"])
def test_a_utf16_byte_order_mark_alone_refuses_the_register(tmp_path, bom):
    assert txt_run(tmp_path, bom + ("\n".join(PIPE) + "\n").encode()) is None


def test_a_readable_register_reads_as_before(tmp_path):
    rows = txt_run(tmp_path, ("\r\n".join(PIPE) + "\r\n").encode())
    assert [(a["ip"], a["status"]) for a in rows] == [("192.0.2.5", "active"), ("192.0.2.9", "disconnected")]


def test_an_empty_register_is_an_empty_register(tmp_path):
    assert txt_run(tmp_path, b"") == [] and txt_run(tmp_path, b"\n\n") == []


@pytest.mark.parametrize("bad, verdict", [(1, "rows"), (2, "rows"), (3, None), (9, None)])
def test_a_register_mostly_unreadable_is_not_checked(tmp_path, bad, verdict):
    """OD-1: the .txt's dropped-line count was thrown away, so an all-unreadable register read as an empty one (every
    device `absent`, uncounted). The wazuh stage's own rule now holds here too: more than half the lines unreadable is
    no register (stages/wazuh.py: dropped * 2 > lines), so the run reads `not checked`."""
    raw = ("\n".join(PIPE + ["garbage"] * bad) + "\n").encode()
    got = txt_run(tmp_path, raw)
    assert (got is None) if verdict is None else [a["name"] for a in got] == ["pc-a", "pc-b"]


def test_the_inventory_and_the_fleet_agree_on_a_unreadable_register(tmp_path):
    (tmp_path / inventory.AGENTS_TXT).write_bytes(b"garbage\nmore garbage\n")
    assert inventory.fleet(tmp_path, []) is None


# --- N6 (429 r0 NIT-6): `unknown` is its own state, never filed under "installed, not reporting" ----------------------
# N5 (429 r0 NIT-5): the Live UI shows it as the report does, `unknown (<word>)`, cut and printable, and counts it apart.

import json as _json                                                     # noqa: E402
from pathlib import Path                                                 # noqa: E402

from scanengine import analyst, report                                   # noqa: E402
from scanengine.inventory import agent_not_reporting, agent_status_unknown    # noqa: E402
from test_agent_health import SILENT, dev                                # noqa: E402
from test_next429_unknown_status import lab_site, unknown_run            # noqa: E402,F401  (fixture)

STATES = {"active": (False, False), "disconnected": (True, False), "never_connected": (True, False),
          "pending": (True, False), "upgrading": (False, True), "": (False, True), "Active": (False, True)}


@pytest.mark.parametrize("raw, want", STATES.items(), ids=[k or "blank" for k in STATES])
def test_not_reporting_and_status_unknown_are_two_states(raw, want):
    d = dev("windows", dict(SILENT, status=raw))
    assert (agent_not_reporting(d), agent_status_unknown(d)) == want


def test_no_agent_and_not_checked_are_neither():
    for d in (dev("windows", None), dev("windows", None, checked=False)):
        assert not agent_not_reporting(d) and not agent_status_unknown(d)


def test_the_report_files_unknown_apart_from_not_reporting(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(unknown_run(tmp_path, "upgrading"), lab_site, NOW)
    assert ctx["kpis"]["agents"] == {"checked": True, "devices": 1, "addresses": 2, "not_reporting": 0,
                                     "status_unknown": 1}
    cov = ctx["coverage"]
    assert cov["not_reporting"] == []
    assert [(a["id"], a["agent_name"], a["status"]) for a in cov["status_unknown"]] == [
        ("192.0.2.9", "admin.lab", "unknown (upgrading)")]
    assert "1 of 3 devices run an active SIEM agent; 1 more has one installed whose status is unknown" \
        in ctx["summary_points"]
    html = report.render_main(ctx)
    assert "installed but not reporting" not in html.lower().replace("0 have an agent installed but not reporting", "")
    assert "Agent installed, status unknown" in html and "unknown (upgrading)" in html
    assert "1 have an agent installed whose status the scanner does not know" in html


def test_the_analyst_counts_unknown_apart(tmp_path, lab_site):
    from test_report_context import NOW
    index = analyst.build_facts(unknown_run(tmp_path, "upgrading"), lab_site, NOW)["index"]
    data = index["F:no-agent"]["data"]                     # the fixture's finding names the camera and the odd host
    assert (data["agent_not_reporting"], data["agent_status_unknown"]) == (0, 1)


def test_console_kpis_count_unknown_apart():
    from app.rundata import RunData, kpis
    devices = [dev("windows", SILENT), dev("windows", dict(SILENT, status="active")),
               dev("windows", dict(SILENT, status="upgrading")), dev("windows", None)]
    k = kpis(RunData(site="lab", run_id="20261112_140000", dir=Path("."), state={}, devices=devices))
    assert (k["agented_devices"], k["agent_not_reporting"], k["agent_status_unknown"]) == (1, 1, 1)


def test_the_device_page_and_hosts_filter_say_status_unknown(tmp_path):
    from test_web_hosts import DEVICE_B, RUN_ID, SITE, build as build_hosts, plant as plant_hosts
    runs_root, client = build_hosts(tmp_path)
    odd = dict(DEVICE_B, wazuh=dict(SILENT, os="Linux", status="upgrading", other_agents=[]))
    plant_hosts(runs_root, RUN_ID, devices=[odd])
    body = client.get(f"/runs/{SITE}/{RUN_ID}/hosts/192.0.2.20").text
    assert "installed, not reporting" not in body and 'id="agent-status-unknown"' in body
    assert "installed, status unknown" in body and "unknown (upgrading)" in body
    assert "192.0.2.20" in client.get(f"/runs/{SITE}/{RUN_ID}/hosts", params={"agent": "unknown"}).text
    assert "192.0.2.20" not in client.get(f"/runs/{SITE}/{RUN_ID}/hosts", params={"agent": "not-reporting"}).text


def test_the_cli_summary_counts_unknown_apart(tmp_path):
    from scanengine import cli
    devices = [dict(dev("windows", SILENT), id="192.0.2.9", ips=["192.0.2.9"]),
               dict(dev("windows", dict(SILENT, status="upgrading")), id="192.0.2.10", ips=["192.0.2.10"])]
    (tmp_path / "inventory.json").write_text(_json.dumps(devices))
    (tmp_path / "findings.json").write_text(_json.dumps({"findings": [], "rule_errors": []}))
    line = cli.summary(tmp_path).splitlines()[0]
    assert "agent installed, not reporting 1" in line and "agent status unknown 1" in line


# --- N5: feed.js ------------------------------------------------------------------------------------------------------

import test_ui_settings_static as sts                                    # noqa: E402
from test_uip_a3_one_stop_source_node import UI, _node                   # noqa: E402

FEED = UI / "feed.js"


def _agent(recs):
    src = f"""(async () => {{
const f = await import({_json.dumps(FEED.as_uri())});
console.log(JSON.stringify({_json.dumps(recs)}.map((r) => [f.agentState(r), f.agentLabel(r)])));
}})();"""
    return _node(src)


@sts.needs_node
def test_live_labels_an_unknown_word_as_the_report_does():
    long = "x" * 60
    got = _agent([{"wazuh_checked": True, "wazuh": {"status": "upgrading"}},
                  {"wazuh_checked": True, "wazuh": {"status": "act\u202eive"}},
                  {"wazuh_checked": True, "wazuh": {"status": long}},
                  {"wazuh_checked": True, "wazuh": {"status": ""}},
                  {"wazuh_checked": True, "wazuh": {"status": 3}},
                  {"wazuh_checked": True, "wazuh": {"status": "Active"}},
                  {"wazuh_checked": True, "wazuh": {"status": "a b\xa0c\u2028d"}},
                  {"wazuh_checked": True, "wazuh": {"status": "\U0001f600" * 41}}])
    assert got == [["unknown", "Monitoring agent status unknown (upgrading)"],
                   ["unknown", "Monitoring agent status unknown (act?ive)"],
                   ["unknown", f"Monitoring agent status unknown ({'x' * 40})"],
                   ["unknown", "Monitoring agent status unknown"],
                   ["unknown", "Monitoring agent status unknown"],
                   ["unknown", "Monitoring agent status unknown (Active)"],
                   ["unknown", "Monitoring agent status unknown (a b?c?d)"],
                   ["unknown", f"Monitoring agent status unknown ({chr(0x1f600) * 40})"]]


@sts.needs_node
def test_live_keeps_the_known_states_and_the_legacy_record():
    got = _agent([{"wazuh_checked": True, "wazuh": {"status": s}} for s in
                  ("active", "disconnected", "never_connected", "pending")]
                 + [{"wazuh_checked": True, "wazuh": {"name": "pc"}}, {"wazuh_checked": True, "wazuh": None},
                    {"wazuh_checked": False, "wazuh": {"status": "active"}}])
    assert got == [["active", "Monitoring agent active"], ["disconnected", "Monitoring agent not reporting"],
                   ["never_connected", "Monitoring agent never connected"], ["pending", "Monitoring agent pending"],
                   ["active", "Monitoring agent active"], ["absent", "No monitoring agent"],
                   ["not-checked", "Monitoring coverage not checked"]]


def test_live_counts_unknown_apart_and_the_monitoring_page_shows_it():
    feed, page = FEED.read_text(), (UI / "pages" / "monitoring.js").read_text()
    assert "const agents = { active: 0, silent: 0, unknown: 0, absent: 0, not_checked: 0 };" in feed
    assert "else if (v.agent === 'unknown') agents.unknown += 1;" in feed
    assert "[a.unknown, 'agent installed, status unknown']" in page and "watched, status unknown" not in page and "g.unknown" in page


def test_the_dashboard_counts_unknown_apart(tmp_path, monkeypatch):
    from test_report_context import AGENTED, CAMERA, WORKSTATION, plant as plant_run
    from test_site import make_site
    from test_theme import client_over
    client = client_over(tmp_path, monkeypatch)
    make_site(tmp_path / "sites")
    silent = dict(WORKSTATION, id="192.0.2.10", ips=["192.0.2.10"], wazuh=dict(SILENT, name="b.lab", other_agents=[]))
    odd = dict(WORKSTATION, wazuh=dict(SILENT, name="a.lab", status="upgrading", other_agents=[]))
    from test_report_context import run_files
    plant_run(tmp_path, artefacts=run_files({"inventory.json": [AGENTED, CAMERA, silent, odd]}))
    page = client.get("/classic").text
    assert 'data-not-reporting="1"' in page and 'data-status-unknown="1"' in page
    assert "1 installed, not reporting" in page and "1 installed, status unknown" in page
    assert "1 more have an agent that is not reporting; 1 more have an agent whose status is unknown" in page
    bar = page[page.index('<div class="coverage-bar"'):page.index("</div>", page.index('<div class="coverage-bar"'))]
    assert bar.count('class="on"') == 1 and bar.count('class="silent"') == 1 and bar.count('class="agent-unknown"') == 1
    assert '<span class="agent-unknown">Installed, status unknown</span>' in page


# --- 432 r1 (r0 safety review 5d565c9f) ------------------------------------------------------------------------------

# NIT-1: the wall's command is its own literal, so a grammar that slid back to `sudo python3 -` is still refused
def test_the_wall_holds_when_the_grammar_itself_regresses(tmp_path, monkeypatch):
    monkeypatch.setattr(grammar, "SIEM_REMOTE", "sudo python3 -")
    monkeypatch.setattr(wazuh, "SIEM_REMOTE", "sudo python3 -", raising=False)    # every copy of the grammar's constant
    started, runner = run_with(tmp_path, monkeypatch, partial(siem_ssh_argv, siem_host=HOST))
    with pytest.raises(WazuhError, match="remote command"):
        runner("x", ["a"])
    assert started == []


def test_the_wall_pins_the_isolated_read_as_a_literal():
    import ast
    tree = ast.parse(Path(wazuh.__file__).read_text())
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert "SIEM_REMOTE" not in names                       # not the grammar's constant
    assert wazuh.ISOLATED_READ == ("sudo", "python3", "-I", "-")
    assert wazuh.siem_remote(["a b"]) == "sudo python3 -I - 'a b'"


# SHOULD-1: an agent in a status the scanner does not know is counted, register-wide, as "not active", never as
# "not reporting" (the fleet line, the dark-agent findings, the analyst's fact and its prompt)
def _unknown_and_silent_run(tmp_path):
    import json
    from test_agent_health import agent, health_run
    run = health_run(tmp_path)
    path = run / "wazuh_agents.json"
    path.write_text(json.dumps([*json.loads(path.read_text()), agent("9", "odd.lab", "192.0.2.20", "upgrading", None)]))
    return run


def _lab_site(tmp_path):
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path / "sites")
    return load_site("lab", root=tmp_path / "sites")


def test_the_fleet_line_says_not_active(tmp_path):
    from test_report_context import NOW
    from scanengine import report
    site = _lab_site(tmp_path)
    ctx = report.build_context(_unknown_and_silent_run(tmp_path), site, NOW)
    assert ctx["fleet"]["line"].startswith("3 of 4 registered SIEM agents are not active; ")
    html, annex = report.render_main(ctx), report.render_annex(ctx)
    assert "registered SIEM agents are not reporting" not in html + annex


@pytest.mark.parametrize("rule", ["RULE_IN", "RULE_OUT", "RULE_UNKNOWN"])
def test_the_dark_agent_titles_say_not_active(rule):
    from scanengine import coverage
    title = coverage.TEXT[getattr(coverage, rule)][0]
    assert title.endswith(" are not active") and "not reporting" not in title


def test_the_fleet_table_lines_say_not_active():
    from scanengine import report
    src = (Path(report.__file__).parent / "templates" / "report-main.html").read_text()
    assert 'plural("registered agent") }}, not reporting, whose' not in src
    assert src.count('plural("registered agent") }}, not active, whose last address did not answer this scan') == 2


def test_the_analyst_reads_not_active(tmp_path):
    from scanengine import analyst
    from test_report_context import NOW
    site = _lab_site(tmp_path)
    value = analyst.build_facts(_unknown_and_silent_run(tmp_path), site, NOW)["index"]["K:siem_fleet"]["data"]["value"]
    assert value == {"registered": 4, "active": 1, "not_active": 3, "seen_online": value["seen_online"]}
    prompt = (Path(analyst.__file__).parent / "templates" / "analyst-system.txt").read_text()
    assert "SIEM agents that are not active" in prompt and "how many are not active" in prompt
    assert "SIEM agents that are not reporting" not in prompt


# NIT-3: Live tests blankness with Python's own whitespace set (str.strip), not String.trim
@sts.needs_node
def test_live_blankness_is_python_s():
    got = _agent([{"wazuh_checked": True, "wazuh": {"status": "\x1c\x1f\x85"}},
                  {"wazuh_checked": True, "wazuh": {"status": "\ufeff"}}])
    assert got == [["unknown", "Monitoring agent status unknown"],
                   ["unknown", "Monitoring agent status unknown (?)"]]


# r1 critical SHOULD-A: the Appendix F title over that count says "not active" too (index and heading)
def test_the_appendix_f_title_says_not_active(tmp_path):
    from test_report_context import NOW
    from scanengine import report
    ctx = report.build_context(_unknown_and_silent_run(tmp_path), _lab_site(tmp_path), NOW)
    annex = report.render_annex(ctx)
    assert dict(report.ANNEX_SECTIONS)["F"] == "SIEM agents not active"
    assert "SIEM agents not active" in annex and "SIEM agents not reporting" not in annex
