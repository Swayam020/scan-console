"""NEXT 423 (C6: the inventory feeds the fragile classification): a nuclei.jsonl line whose `ip` or `host` is not text took
analyse down (inventory.build: TypeError 'unhashable type: list' at web[f["ip"]]). parsers.nuclei_lines, the one reader every
consumer uses (inventory, webkev, webfind, eol, the web stage's own count), now drops such a line and counts it with the other
unreadable lines; the good lines beside it are kept. A null `ip` or `host` reads as a missing one, as before (nuclei omits the
key when it has no value). A non-text template-id is the same crash one line later (web[ip].add) and is dropped the same way.
Made-up hosts on 192.0.2.x only."""
import json

import pytest

from scanengine import inventory, parsers
from test_inventory import SCOPE, port, write_run

GOOD = {"template-id": "tech-detect", "info": {"name": "Tech", "severity": "info"}, "ip": "192.0.2.5",
        "host": "http://192.0.2.5:80", "port": "80", "matched-at": "http://192.0.2.5:80"}

NOT_TEXT = [["192.0.2.5"], {"a": "192.0.2.5"}, 5, 5.5, True]
NOT_TEXT_IDS = ["list", "dict", "int", "float", "bool"]


def _write(path, *objs):
    path.write_text("".join(json.dumps(o) + "\n" for o in objs))
    return path


@pytest.mark.parametrize("bad", NOT_TEXT, ids=NOT_TEXT_IDS)
@pytest.mark.parametrize("key", ["ip", "host", "template-id"])
def test_a_line_with_a_non_text_ip_host_or_template_is_dropped_and_counted(tmp_path, key, bad):
    got, dropped = parsers.nuclei_lines(_write(tmp_path / "n.jsonl", GOOD | {key: bad}, GOOD))
    assert dropped == 1 and len(got) == 1 and got[0]["ip"] == "192.0.2.5"


def test_a_host_that_will_not_split_is_dropped_and_counted(tmp_path):
    line = {k: v for k, v in GOOD.items() if k != "ip"} | {"host": "http://[192.0.2.5"}
    got, dropped = parsers.nuclei_lines(_write(tmp_path / "n.jsonl", line, GOOD))
    assert (len(got), dropped) == (1, 1)


def test_a_null_ip_reads_as_missing_and_the_host_gives_the_address(tmp_path):
    got, dropped = parsers.nuclei_lines(_write(tmp_path / "n.jsonl", GOOD | {"ip": None}))
    assert dropped == 0 and got[0]["ip"] == "192.0.2.5"


def test_a_null_ip_and_host_read_as_missing_as_before(tmp_path):
    got, dropped = parsers.nuclei_lines(_write(tmp_path / "n.jsonl", GOOD | {"ip": None, "host": None}))
    assert dropped == 0 and got[0]["ip"] == ""


@pytest.mark.parametrize("bad", NOT_TEXT + [None], ids=NOT_TEXT_IDS + ["null"])
def test_inventory_build_survives_any_ip_shape_and_keeps_the_good_line(tmp_path, bad):
    write_run(tmp_path, [{"ip": "192.0.2.5", "mac": "00:11:22:00:00:05", "seen_by": "tcp"}],
              {"192.0.2.5": {"ports": [port(80, "http")], "hostscripts": {}}})
    other = GOOD | {"template-id": "other-check", "ip": bad, "host": bad}
    _write(tmp_path / "nuclei.jsonl", other, GOOD)
    (dev,) = inventory.build(tmp_path, {}, SCOPE)
    assert dev["web"] == ["tech-detect"]
