"""NEXT 168 C1: the eight areas' words live in scanengine/area_words.py, one answer for the console and the report. feedview
imports them back (the same objects), and `area_words` applies the follow-up the snapshot applied after the table: a file
missing or unreadable reads "not checked", an import's areas "recorded by an import", unreadable vulns "not checked"."""
from app import feedview
from scanengine import area_words as aw

OK = {"inventory.json": None, "vulns.json": None, "findings.json": None}
DONE = {s: {"state": "done"} for s in aw.AREA_STAGE.values()}


def test_feedview_uses_the_scanengine_objects():
    for name in ("AREA_FILE", "AREA_STAGE", "BEING", "CHECKED", "LIVE", "NOT_CHECKED", "PARTLY", "RECORDED",
                 "TABLE_STATES", "WAITING", "_word", "area_words", "coverage_words"):
        assert getattr(feedview, name) is getattr(aw, name), name


def test_no_file_read_leaves_the_table_words():
    assert aw.area_words("done", DONE) == aw.coverage_words("done", DONE)
    assert all(v["word"] == aw.NOT_CHECKED for v in aw.area_words("unreadable", DONE).values())


def test_a_missing_or_unreadable_file_never_reads_checked():
    out = aw.area_words("done", DONE, file_problems={**OK, "inventory.json": ("missing", "inventory.json is missing")})
    for area in ("devices", "ports", "services", "smb", "web", "tls", "ssh", "agent"):
        assert out[area] == {"word": aw.NOT_CHECKED, "reason": "inventory.json is missing", "state": "missing"}, area
    assert out["vulns"]["word"] == aw.CHECKED and out["findings"]["word"] == aw.CHECKED
    out = aw.area_words("done", DONE, file_problems={**OK, "vulns.json": ("unreadable", "vulns.json is not readable yet")})
    assert out["vulns"]["state"] == "unreadable" and out["vulns"]["word"] == aw.NOT_CHECKED


def test_unreadable_vuln_results_read_not_checked():
    out = aw.area_words("done", DONE, file_problems=OK, matches_known=False)
    assert out["vulns"] == {"word": aw.NOT_CHECKED, "state": "unreadable", "reason": "the vulnerability results cannot be read"}


def test_an_import_records_its_files_never_checked():
    devices = [{"id": "192.0.2.10", "ports": [{"port": 22}]}]
    out = aw.area_words("imported", {"vulns": {"state": "done"}}, file_problems=OK, devices=devices, findings_read=True)
    for area in ("devices", "ports", "services", "findings"):
        assert out[area]["word"] == aw.RECORDED, area
    assert out["vulns"]["word"] == aw.CHECKED and out["smb"]["word"] == aw.NOT_CHECKED
