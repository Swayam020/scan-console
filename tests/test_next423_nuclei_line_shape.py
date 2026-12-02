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
def test_carry_findings_never_raises_on_a_line_the_reader_drops(tmp_path, bad):
    """load_baseline refuses such a baseline (r0 SHOULD-1, below); carry_findings holds on its own too."""
    from scanengine import webcarry
    from test_webcarry import nl
    base = webcarry.Baseline("20261113_100000", tmp_path, {"http://192.0.2.2:80": {}}, [nl("a") | bad, nl("b")], {})
    got = webcarry.carry_findings(base, webcarry.Plan(scan=[], carried=["http://192.0.2.2:80"]), {})
    assert "b" in [o["template-id"] for o in got]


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


# --- safety-reviewer r0 (c1c3f1cb CHANGES) ------------------------------------------------------------------------------

# MUST-1: the B3 shared-copy path read the same bad line through finding_address. (Only lines with a good matched-at
# reach finding_address there.)
MATCHED = "http://192.0.2.2:80/a"
SHARED_BAD = [{"ip": None, "host": {"u": 1}}, {"ip": "", "host": ["x"]}, {"host": 7}, {"ip": None, "host": "http://[192.0.2.2"},
              {"ip": ["192.0.2.2"]}, {"template-id": ["x"]}]
SHARED_IDS = ["dict-host", "list-host", "int-host", "unsplittable-host", "list-ip", "list-template"]


@pytest.mark.parametrize("bad", SHARED_BAD, ids=SHARED_IDS)
def test_r0_must1_the_shared_copy_skips_a_line_the_reader_drops_and_never_raises(tmp_path, bad):
    from scanengine.stages import web
    from test_webcarry import nl
    line = nl("a") | {"matched-at": MATCHED} | bad
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(line) + "\n" + json.dumps(nl("b")) + "\n")
    web._copy_shared(tmp_path, {"http://192.0.2.2:80": ["http://192.0.2.3:80"]})
    copies = [json.loads(x) for x in (tmp_path / web.SHARED_JSONL).read_text().splitlines()]
    assert [c["template-id"] for c in copies] == ["b"]          # NIT-2: an unreadable line is counted once, not copied


@pytest.mark.parametrize("bad", SHARED_BAD, ids=SHARED_IDS)
def test_r0_must1_finding_address_never_raises(bad):
    from scanengine import webcarry
    from test_webcarry import nl
    ip, _port = webcarry.finding_address(nl("a") | bad)
    assert isinstance(ip, str)


# SHOULD-1 + MINOR-1: a baseline holding a line the reader drops (or a torn line) is no baseline: its service would be carried
# while its finding is lost. The whole web check runs again (fail closed), and the carry note says why.
@pytest.mark.parametrize("bad", BAD_LINES, ids=BAD_IDS)
def test_r0_should1_a_baseline_with_an_unreadable_line_is_no_baseline(tmp_path, bad):
    from scanengine import webcarry
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("a") | bad, nl("b")])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and why == "run 20261113_100000 has unreadable nuclei lines"


def test_r0_should1_a_torn_baseline_line_is_no_baseline(tmp_path):
    from scanengine import webcarry
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[nl("b")])
    with open(tmp_path / "20261113_100000" / "nuclei.jsonl", "a") as fh:
        fh.write('{"template-id": "a", "info": {')
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and "unreadable nuclei lines" in why


def test_r0_minor1_a_line_the_bound_makes_unreadable_is_no_baseline(tmp_path):
    from scanengine import webcarry
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
    host = "http://" + "u" * 185 + "@[2001:db8::1]/x"
    line = {k: v for k, v in nl("a").items() if k != "ip"} | {"host": host}
    assert parsers.nuclei_line_ip(line) is not None             # whole, it reads
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[line, nl("b")])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and "unreadable nuclei lines" in why


def test_r0_should1_the_new_carry_note_prints_whole_in_the_report():
    from scanengine.report import count_word
    note = "run 20261113_100000 has unreadable nuclei lines"
    assert count_word("carry_note", note) == note


# NIT-1 (on main before this branch): a deeply nested line is an unreadable line, never a RecursionError
def test_r0_nit1_a_deeply_nested_line_is_counted_not_raised(tmp_path):
    path = tmp_path / "n.jsonl"
    path.write_text("[" * 200_000 + "\n" + json.dumps(GOOD) + "\n")
    assert [len(x) if isinstance(x, list) else x for x in parsers.nuclei_lines(path)] == [1, 1]
    assert parsers.jsonl(path)[1] == 1


# --- critical r1 (4c621ea1 APPROVE-WITH-NITS) ---------------------------------------------------------------------------

def test_r1_new1_a_line_whose_service_the_bound_cuts_is_no_baseline(tmp_path):
    """NEW-1 (since 361): _bounded cut a long name URL's ':port', so the carried line named no service and was lost while its
    service was carried. A line whose service URL the bound changes is unreadable for the carry: no baseline."""
    from scanengine import webcarry
    from test_webcarry import NUCLEI, SCOPE, TPL, current, hx, make_run, nl
    name = ".".join(["a" * 60] * 3) + ".example.com"           # a legal DNS name of 194 characters
    line = nl("a") | {"matched-at": f"http://{name}:8080/login", "host": f"http://{name}:8080", "port": "8080"}
    assert webcarry.line_service_url(line) == f"http://{name}:8080"   # (critical r2 nit) the raw line names its service
    make_run(tmp_path, "20261113_100000", httpx=[hx()], nuclei=[line, nl("b")])
    base, why = webcarry.load_baseline(current(tmp_path), "192.0.2.0/29", "standard", NUCLEI, TPL, scope_sha256=SCOPE)
    assert base is None and why == "run 20261113_100000 has unreadable nuclei lines"


def test_r1_new2_an_unreadable_fresh_line_never_shadows_a_carried_one(tmp_path):
    """NEW-2: fresh-beats-carried took its keys from every pass line, so an unreadable fresh line with a carried line's
    (template-id, matched-at) removed the carried finding. Only lines the reader keeps are fresh."""
    from scanengine.stages import web
    from test_webcarry import nl
    (tmp_path / web.PASS_A_JSONL).write_text(json.dumps(nl("a") | {"ip": ["192.0.2.2"]}) + "\n")
    (tmp_path / "nuclei-carried.jsonl").write_text(json.dumps(nl("a")) + "\n")
    assert web._merge_findings_counted(tmp_path) == (1, 1)
