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


# --- review of the same bad line elsewhere (self-review before the first review): the web stage's carry and merge read raw
# nuclei lines themselves, so the same line took the NEXT run's web stage down

BAD_LINES = [{"ip": ["192.0.2.2"]}, {"host": {"u": 1}}, {"ip": None, "host": "http://[192.0.2.2"}, {"template-id": ["x"]},
             {"ip": 7}]
BAD_IDS = ["list-ip", "dict-host", "unsplittable-host", "list-template", "int-ip"]


@pytest.mark.parametrize("bad", BAD_LINES, ids=BAD_IDS)
def test_a_baseline_keeps_no_line_nuclei_lines_would_drop(tmp_path, bad):
    from scanengine import webcarry
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a") | bad, nl("b")])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is not None, why
    assert [o["template-id"] for o in base.lines] == ["b"]
    got = webcarry.carry_findings(base, webcarry.Plan(scan=[], carried=["http://192.0.2.2:80"]), {})
    assert [o["template-id"] for o in got] == ["b"]      # never raises on what the baseline kept


@pytest.mark.parametrize("bad,found_dropped", [({"template-id": ["x"]}, (2, 2)), ({"template-id": {"a": 1}}, (2, 2)),
                                               ({"matched-at": ["http://192.0.2.2:80/"]}, (4, 0)),
                                               ({"matched-at": {"u": 1}}, (4, 0))],
                         ids=["list-template", "dict-template", "list-matched", "dict-matched"])
def test_the_web_merge_survives_an_unhashable_key_and_counts_as_the_reader_does(tmp_path, bad, found_dropped):
    """A fresh and a carried line each with the bad key, beside a good one of each: the merge never raises; a non-text
    template-id is two unreadable lines (nuclei_lines), an odd matched-at is no key to compare by, so the lines stay."""
    from scanengine.stages import web
    from test_webcarry import nl
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(nl("a") | bad) + "\n" + json.dumps(nl("b")) + "\n")
    (tmp_path / "nuclei-carried.jsonl").write_text(json.dumps(nl("c") | bad) + "\n" + json.dumps(nl("d")) + "\n")
    assert web._merge_findings_counted(tmp_path) == found_dropped


# pen 2 Dec: a port that str.isdigit() passes but int() refuses ("²") raised; a non-ASCII digit ("٣") read as port 3. Only
# ASCII digits are a port; anything else is no port (the line stays, as a port-less line always did).
@pytest.mark.parametrize("odd", ["²", "٣", "8²", "１", "9" * 5000, "123456"],
                         ids=["superscript", "arabic-indic", "mixed", "fullwidth", "5000-digits", "six-digits"])
def test_a_port_of_non_ascii_digits_is_no_port_and_never_raises(tmp_path, odd):
    from scanengine import webcarry
    got, dropped = parsers.nuclei_lines(_write(tmp_path / "n.jsonl", GOOD | {"port": odd}))
    assert dropped == 0 and got[0]["port"] is None
    assert webcarry.finding_address(GOOD | {"port": odd}) == ("192.0.2.5", None)


def test_an_ascii_port_still_reads():
    from scanengine import webcarry
    assert webcarry.finding_address(GOOD | {"port": "8080"}) == ("192.0.2.5", 8080)
    assert webcarry.finding_address(GOOD | {"port": 443}) == ("192.0.2.5", 443)
