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
