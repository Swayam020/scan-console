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
