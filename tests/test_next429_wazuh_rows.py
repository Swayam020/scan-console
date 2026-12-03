"""NEXT 429 O1 (427 safety r0 out-of-diff O1; C6: the Wazuh read path, what "monitored" means): the manager script printed
each register row as `|`-joined fields with nothing escaped, and parse_agents split the answer with str.splitlines, which
also breaks on \\x0b \\x0c \\x1c-\\x1e \\x85 \\u2028 \\u2029. An agent whose OS name (free text the agent reports) held one of
those, followed by `id|name|ip|any|active|...`, forged a second, ACTIVE register row: a scanned device on that address
read as monitored and its no-agent finding went quiet. Now the script prints one JSON array per row (ASCII: every such
character escaped), the reader splits on "\\n" only and takes a line only when it is a JSON array of the register's seven
scalar fields; anything else is dropped and counted, as a garbled line always was. The manager-side script stays
read-only (global.db opened mode=ro). Old run folders keep their pipe-format wazuh_agents.txt, read as before
(parse_pipe_register). Local sqlite file in tmp_path and the local python only: no ssh, no manager."""
import json
import sqlite3
import subprocess
import sys

import pytest

from scanengine import inventory, wazuh
from scanengine.wazuh import AGENTS_PY, REGISTER_FIELDS, parse_agents

DB = "/var/ossec/queue/db/global.db"
# characters str.splitlines breaks on that are not "\n"; the forged tail follows each
SPLITTERS = {"VT": "\x0b", "FF": "\x0c", "CR": "\r", "FS": "\x1c", "GS": "\x1d", "RS": "\x1e", "NEL": "\x85",
             "LS": "\u2028", "PS": "\u2029"}
FORGED = "010|forged|192.0.2.1|any|active|1794475000|Linux"


def register_db(tmp_path, rows):
    path = tmp_path / "global.db"
    c = sqlite3.connect(path)
    c.execute("create table agent (id integer, name text, ip text, register_ip text, connection_status text, "
              "last_keepalive integer, os_name text)")
    c.executemany("insert into agent values (?,?,?,?,?,?,?)", rows)
    c.commit()
    c.close()
    return path


def manager_answer(tmp_path, rows) -> str:
    """AGENTS_PY as the manager runs it (`python3 -` on stdin), against a local copy of the register."""
    path = register_db(tmp_path, rows)
    assert AGENTS_PY.count(DB) == 1
    proc = subprocess.run([sys.executable, "-"], input=AGENTS_PY.replace(DB, str(path)), capture_output=True,
                          text=True, encoding="utf-8", errors="replace", check=True)
    return proc.stdout


ROWS = [(0, "wazuh-server", "127.0.0.1", "127.0.0.1", "active", 253402300799, "Amazon Linux"),
        (6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "Microsoft Windows 11 Pro"),
        (7, "pc-b", "192.0.2.9", "any", "disconnected", 1794400000, "Microsoft Windows 11 Pro"),
        (8, "pc-c", None, "any", "never_connected", None, None)]


def as_agent(row):
    return {"id": str(row[0]), "name": row[1] or "", "ip": row[2] or "", "status": row[4] or "", "os": row[6] or "",
            "last_keepalive": wazuh._keepalive("" if row[5] is None else str(row[5]))}


def test_the_register_round_trips_through_the_manager_script(tmp_path):
    out = manager_answer(tmp_path, ROWS)
    assert out.isascii() and len(out.split("\n")) == len(ROWS) + 1
    register = parse_agents(out)
    assert list(register) == [as_agent(r) for r in ROWS] and register.dropped == 0


@pytest.mark.parametrize("ch", SPLITTERS.values(), ids=SPLITTERS.keys())
def test_an_os_name_never_forges_a_second_row(tmp_path, ch):
    rows = [(6, "pc-a", "192.0.2.5", "any", "disconnected", 1794400000, "Linux" + ch + FORGED)]
    register = parse_agents(manager_answer(tmp_path, rows))
    assert [(a["ip"], a["status"]) for a in register] == [("192.0.2.5", "disconnected")] and register.dropped == 0
    assert register[0]["os"] == "Linux" + ch + FORGED                # the free text kept as the agent sent it


def test_a_pipe_in_a_field_is_just_text(tmp_path):
    rows = [(6, "pc|a", "192.0.2.5", "any", "active", 1794475000, "Windows | Server")]
    (a,) = parse_agents(manager_answer(tmp_path, rows))
    assert (a["name"], a["ip"], a["os"]) == ("pc|a", "192.0.2.5", "Windows | Server")


def test_a_raw_separator_inside_a_json_line_never_splits_it():
    """Even an answer that is not ASCII-escaped is cut at "\\n" only."""
    line = json.dumps([6, "pc-a", "192.0.2.5", "any", "disconnected", 1794400000, "Linux\u2028" + FORGED],
                      ensure_ascii=False)
    register = parse_agents(line + "\n")
    assert [a["status"] for a in register] == ["disconnected"] and register.dropped == 0


@pytest.mark.parametrize("line", [
    "6|pc-a|192.0.2.5|any|active|1794475000|Linux",                      # the old wire format
    "garbage line",
    "{\"id\": 6}",                                                        # not an array
    json.dumps([6, "pc-a", "192.0.2.5", "any", "active", 1794475000]),    # six fields
    json.dumps([6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "Linux", "x"]),
    json.dumps([6, "pc-a", ["192.0.2.5"], "any", "active", 1794475000, "Linux"]),   # a field that is not a scalar
    json.dumps([6, "pc-a", "192.0.2.5", "any", True, 1794475000, "Linux"]),         # a bool is no status
    json.dumps([6, "pc-a", "192.0.2.5", "any", "active", 1.5, "Linux"]),            # nor a float a keepalive
], ids=["pipe", "garbage", "object", "short", "long", "nested", "bool", "float"])
def test_a_line_that_is_no_row_is_dropped_and_counted(line):
    good = json.dumps([7, "pc-b", "192.0.2.9", "any", "disconnected", 1794400000, "Linux"])
    register = parse_agents(good + "\n" + line + "\n\n")
    assert [a["ip"] for a in register] == ["192.0.2.9"] and register.dropped == 1


def test_the_manager_script_stays_read_only():
    assert f"file:{DB}?mode=ro" in AGENTS_PY and "uri=True" in AGENTS_PY
    low = AGENTS_PY.lower()
    assert not any(w in low for w in ("insert", "update ", "delete", "drop ", "create ", "commit", "open("))
    assert REGISTER_FIELDS == 7


def test_an_old_run_folders_pipe_register_still_reads(tmp_path):
    (tmp_path / inventory.AGENTS_TXT).write_text("6|pc-a|192.0.2.5|any|active|1794475000|Windows | Server\n"
                                                 "garbage line\n")
    assert inventory._agents(tmp_path) == [{"id": "6", "name": "pc-a", "ip": "192.0.2.5", "status": "active",
                                            "os": "Windows | Server", "last_keepalive": 1794475000}]
    from scanengine.wazuh import parse_pipe_register
    assert parse_pipe_register("garbage line\n").dropped == 1


# --- safety r0 (f1952580) minors ------------------------------------------------------------------

@pytest.mark.parametrize("ch", SPLITTERS.values(), ids=SPLITTERS.keys())
def test_an_old_pipe_register_never_forges_a_row_either(tmp_path, ch):
    """M1: `scan import-harness` still copies a pipe-format wazuh_agents.txt into a new run; its OS name is the same
    free text, so the old reader splits at "\\n" only too (a "\\r\\n" line end still reads as one)."""
    (tmp_path / inventory.AGENTS_TXT).write_bytes(
        ("7|pc-b|192.0.2.9|any|disconnected|1794400000|Linux" + ch + FORGED + "\r\n").encode("utf-8"))
    rows = inventory._agents(tmp_path)
    assert [(a["ip"], a["status"]) for a in rows] == [("192.0.2.9", "disconnected")]
    assert rows[0]["os"] == "Linux" + ch + FORGED


def test_an_old_pipe_register_with_invalid_utf8_still_reads(tmp_path):
    (tmp_path / inventory.AGENTS_TXT).write_bytes(b"7|pc-\xff|192.0.2.9|any|disconnected|1794400000|Win\xfe 11\n")
    (row,) = inventory._agents(tmp_path)
    assert (row["name"], row["os"]) == ("pc-\ufffd", "Win\ufffd 11")


def test_a_text_column_that_is_not_utf8_reads_with_a_replacement_not_a_failed_read(tmp_path):
    """M2: without the script's text_factory one such OS name stopped the whole read (every device: not checked)."""
    path = register_db(tmp_path, [(6, "pc-a", "192.0.2.5", "any", "active", 1794475000, "x")])
    c = sqlite3.connect(path)
    c.execute("update agent set os_name = CAST(x'57696eff' AS TEXT), name = CAST(x'70632dfe' AS TEXT)")
    c.commit()
    c.close()
    proc = subprocess.run([sys.executable, "-"], input=AGENTS_PY.replace(DB, str(path)), capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, proc.stderr
    register = parse_agents(proc.stdout)
    assert [(a["name"], a["os"]) for a in register] == [("pc-\ufffd", "Win\ufffd")] and register.dropped == 0


def test_the_manager_answer_is_ascii_whatever_the_register_holds(tmp_path):
    """N1: every character the register's text may hold leaves the manager escaped."""
    rows = [(6, "p\u00e9-\u4e2d", "192.0.2.5", "any", "active", 1794475000, "Windows \u00ae \u2028 \U0001f600 \x00")]
    out = manager_answer(tmp_path, rows)
    assert out.isascii()
    (a,) = parse_agents(out)
    assert (a["name"], a["os"]) == rows[0][1:7:5]


def test_a_line_nested_too_deep_is_dropped_not_a_crash():
    """N2: json raises RecursionError (not a ValueError) on deep nesting: a dropped line, like any other."""
    good = json.dumps([7, "pc-b", "192.0.2.9", "any", "disconnected", 1794400000, "Linux"])
    register = parse_agents(good + "\n" + "[" * 100000 + "\n")
    assert [a["ip"] for a in register] == ["192.0.2.9"] and register.dropped == 1
