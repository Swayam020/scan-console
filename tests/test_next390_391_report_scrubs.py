"""NEXT 390 (353 r2 nits) and NEXT 391 (385 r0 SHOULD-1): report-text scrubs.

390: Annex C's certificate notes table names each service by host:port only, as the past-end table does (a hand-built
or planted url with user:pw@, a path or a query never prints); the column is "Service". An older findings.json (url,
no where, no past_end_total) still renders, cut the same way. A url that cannot be split costs nothing (no raise in
analyse or the report). An empty host gives the finding no url (never "https://"). The past-end list cut at
NOTES_ROWS_MAX says how many more there are.
391: Appendix J's version-failure and port-group reasons name no path on the scanner (the 385 scrub, at scan_gaps
build time), and so are the same lists in its stage table (annex_count) and each stage's own reason there. certs.py
no longer imports the unused CTRL."""
import json

import pytest
from test_next353_cert_findings import _annex, _c, mine, row, run_all, tls
from test_report_context import NOW, SITE, make_site, plant

from scanengine import certs, report
from scanengine.report import _scan_gaps, build_context, render_annex
from scanengine.run import RunState, StageState
from scanengine.site import load_site

START = "2026-11-20T10:00:00+00:00"
CRED_URL = "https://u:pw@192.0.2.10:9443/p?q=1"
PATH_SCRUBBED = "(a path on the scanner)"


def dev(ip, *urls_tls):
    return {"id": ip, "names": {}, "http": [{"url": u, "tls": t} for u, t in urls_tls]}


def notes_table(c):
    i = c.index('class="grid cert-notes"')
    return c[i:c.index("</table>", i)]


# ---- 390 n1: the notes row names host:port only -------------------------------------------------------------------------

def test_a_notes_row_keeps_host_and_port_only(tmp_path):
    run, data = run_all(tmp_path, [row("192.0.2.10", 9443, t=tls("2099-01-01T00:00:00Z", self_signed=True),
                                       url=CRED_URL)])
    (r,) = data["cert_notes"]["rows"]
    assert r["where"] == "192.0.2.10:9443" and "url" not in r
    assert "pw" not in json.dumps(data["cert_notes"]) and "q=1" not in json.dumps(data["cert_notes"])
    t = notes_table(_c(_annex(tmp_path / "a", data["cert_notes"])))
    assert "192.0.2.10:9443" in t and "pw" not in t and "/p" not in t and "q=1" not in t and "https://" not in t


def test_the_notes_column_is_service():
    notes = {"https": 1, "read": 1, "dates_unread": 0,
             "rows": [{"device": "192.0.2.10", "name": "", "where": "192.0.2.10:443", "kinds": ["self-signed"]}]}
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        t = notes_table(_c(_annex(Path(d), notes)))
    assert "<th>Service</th>" in t and "<th>Address</th>" not in t


def test_an_older_findings_json_still_renders_cut_to_host_and_port(tmp_path):
    """A findings.json written before 390: the row has `url` (raw), no `where`; no past_end_total."""
    old = {"https": 2, "read": 2, "dates_unread": 0,
           "rows": [{"device": "192.0.2.10", "name": "n", "url": CRED_URL, "kinds": ["self-signed"], "end": None,
                     "days": None}],
           "past_end": [{"device": "192.0.2.21", "where": "192.0.2.21:8443"}]}
    b = certs.annex_block(old)
    assert b["rows"][0]["where"] == "192.0.2.10:9443" and b["past_end_more"] == 0
    c = _c(_annex(tmp_path, old))
    assert "192.0.2.10:9443" in c and "192.0.2.21:8443" in c and "pw" not in c and "q=1" not in c
    assert "more" not in c.split("report's findings section", 1)[1].split("</table>", 1)[0]


# ---- 390: a url that cannot be split, an empty host ---------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["https://[192.0.2.10:443", "https://u:pw@[192.0.2.10/x"])
def test_a_url_that_cannot_be_split_never_raises(bad):
    out, notes = certs.apply([], [dev("192.0.2.10", (bad, tls("2025-01-01T00:00:00Z", self_signed=True)))], START)
    (f,) = out
    assert f["where"] == "" and "url" not in f and f["devices"][0]["id"] == "192.0.2.10"
    assert notes["rows"][0]["where"] == "" and notes["past_end"][0]["where"] == ""
    b = certs.annex_block({**notes, "rows": [{**notes["rows"][0], "url": bad}]})
    assert b["rows"][0]["where"] == ""


def test_a_url_that_cannot_be_split_never_reaches_certs_through_analyse(tmp_path):
    """Pen 390: can a bad url reach analyse? No: parsers.httpx_pairs drops a row whose url cannot be split (counted as
    dropped, parsers.py), so certs.apply never sees it there; the guard in _where covers a device row from anywhere
    else (the test above). The other row is still a finding and the annex renders."""
    run, data = run_all(tmp_path, [row("192.0.2.10", t=tls("2025-01-01T00:00:00Z"), url="https://[192.0.2.10:443"),
                                   row("192.0.2.21", 8443, t=tls("2025-01-01T00:00:00Z"))])
    assert sorted(f["where"] for f in mine(data)) == ["192.0.2.21:8443"]
    _c(_annex(tmp_path / "a", data["cert_notes"]))           # renders


def test_an_empty_host_gives_the_finding_no_url():
    out, _ = certs.apply([], [dev("192.0.2.10", ("https://", tls("2025-01-01T00:00:00Z")))], START)
    (f,) = out
    assert "url" not in f and f["where"] == "" and f["rule"] == "tls-cert-expired"
    out, _ = certs.apply([], [dev("192.0.2.10", ("https://192.0.2.10:443", tls("2025-01-01T00:00:00Z")))], START)
    assert out[0]["url"] == "https://192.0.2.10:443"


# ---- 390 n2: the past-end list says how many more -----------------------------------------------------------------------

def test_the_past_end_list_cut_at_the_cap_says_how_many_more(tmp_path, monkeypatch):
    monkeypatch.setattr(certs, "NOTES_ROWS_MAX", 2)
    devs = [dev(f"192.0.2.{i}", (f"https://192.0.2.{i}:443", tls("2025-01-01T00:00:00Z"))) for i in range(10, 15)]
    out, notes = certs.apply([], devs, START)
    assert len(out) == 5 and len(notes["past_end"]) == 2 and notes["past_end_total"] == 5
    b = certs.annex_block(notes)
    assert len(b["past_end"]) == 2 and b["past_end_more"] == 3
    c = _c(_annex(tmp_path, notes))
    assert "and 3 more; the report's findings section lists them all" in c


def test_no_more_line_when_the_list_is_whole(tmp_path):
    out, notes = certs.apply([], [dev("192.0.2.10", ("https://192.0.2.10:443", tls("2025-01-01T00:00:00Z")))], START)
    assert notes["past_end_total"] == 1 and certs.annex_block(notes)["past_end_more"] == 0
    assert "more; the report's findings section" not in _c(_annex(tmp_path, notes))


@pytest.mark.parametrize("total", [-1, "9", None, True])
def test_a_junk_total_is_read_as_the_list_itself(total):
    b = certs.annex_block({"past_end": [{"device": "192.0.2.10", "where": "192.0.2.10:443"}], "past_end_total": total})
    assert b["past_end_more"] == 0


# ---- 391: Appendix J reasons name no path on the scanner ----------------------------------------------------------------

VERSIONS = StageState("partial", reason="x", counts={"failed": [
    {"ip": "192.0.2.5", "reason": "nmap exited 1: cannot open /opt/scanner/share/nmap/nmap-services"},
    {"ip": "192.0.2.6", "reason": "timed out after 80/443 and/or N/A"}]})
PORTS = StageState("partial", reason="x", counts={"failed_groups": [
    {"group": 1, "hosts": ["192.0.2.7"], "reason": "rejected binary ~/.local/bin/nmap"}]})


def _run(stages):
    return RunState(id="r", range="r", profile="p", started="x", scanner_ip=None, privileged=False, stages=stages,
                    state="partial")


def test_scan_gaps_reasons_name_no_path():
    gaps = _scan_gaps(_run({"versions": VERSIONS, "ports": PORTS}))
    assert gaps["version_hosts"][0]["reason"] == f"nmap exited 1: cannot open {PATH_SCRUBBED}"
    assert gaps["version_hosts"][1]["reason"] == "timed out after 80/443 and/or N/A"
    assert gaps["port_groups"][0]["reason"] == f"rejected binary {PATH_SCRUBBED}"
    assert gaps["version_hosts"][0]["ip"] == "192.0.2.5" and gaps["port_groups"][0]["hosts"] == ["192.0.2.7"]


def test_appendix_j_prints_no_scanner_path(tmp_path):
    make_site(tmp_path)
    stages = {"discover": StageState("done"), "versions": VERSIONS, "ports": PORTS, "analyse": StageState("done")}
    page = render_annex(build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW))
    assert "/opt/scanner" not in page and "~/.local" not in page
    assert page.count(PATH_SCRUBBED) >= 2 and "192.0.2.5" in page and "192.0.2.7" in page


def test_a_non_string_reason_is_left_as_it_is():
    st = StageState("partial", reason="x", counts={"failed": [{"ip": "192.0.2.5", "reason": None}]})
    assert _scan_gaps(_run({"versions": st}))["version_hosts"][0]["reason"] is None


def test_certs_no_longer_imports_ctrl():
    assert not hasattr(certs, "CTRL") and report.PATH_SCRUBBED == PATH_SCRUBBED


def test_appendix_j_stage_table_counts_and_reasons_name_no_path(tmp_path):
    """The same reasons are in Appendix J's stage table too (the raw counts), and a stage's own reason can name one."""
    make_site(tmp_path)
    stages = {"discover": StageState("done"), "ports": PORTS,
              "versions": StageState("failed", reason="nmap rejected: /usr/local/bin/nmap is not owned by root"),
              "analyse": StageState("done")}
    page = render_annex(build_context(plant(tmp_path, stages=stages), load_site(SITE, root=tmp_path), NOW))
    assert "/usr/local/bin" not in page and "~/.local" not in page
    assert f"nmap rejected: {PATH_SCRUBBED} is not owned by root" in page


def test_annex_count_scrubs_paths_and_leaves_other_values_alone():
    from scanengine.report import ANNEX_COUNT_CAP, annex_count
    # pen 391 ruling: a value with no path is returned unchanged (the same object, its type kept)
    for same in ([1, 2], {"a": "80/443"}, ("x", 1), [{"ip": "192.0.2.5", "reason": "timed out"}], 5, 2.5, True, None,
                 "failed: exit 1", "https://192.0.2.5:443/a and/or N/A"):
        assert annex_count(same) is same
    assert annex_count("cannot read /etc/x.conf") == f"cannot read {PATH_SCRUBBED}"
    got = annex_count([{"ip": "192.0.2.5", "reason": "open /opt/a/b"}])
    assert "/opt/a" not in got and PATH_SCRUBBED in got and "192.0.2.5" in got
    long = annex_count([f"/opt/x{i}" for i in range(ANNEX_COUNT_CAP + 2)])
    assert "/opt/" not in long and long.endswith("… and 2 more")
