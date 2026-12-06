"""Task 5: every CVE the lookup decided, with its verdict, as a CSV.

Two ways out of one run folder, one set of rows behind both:

* `scan export-cves RUN_DIR [--out FILE]` — the rows on stdout, or into the file `--out` names;
* `GET /runs/{site}/{run_id}/cves.csv` — the same rows as a download, linked from the run page in
  the style of that page's `/report.pdf` route.

One row per **checked** CVE: `vulns.json`'s own rows and its `ruled_out` rows alike, because the
point of the file is that nothing the lookup decided is missing from it — the `ruled_out` rows
and every no-fix row. Columns, in this order:

    ip,hostname,port,product,cve,cvss,severity,kev,epss,tier,status,release,fixed_version

`ip` and `hostname` come from the inventory device the row matched (`hostname` the name that
inventory gave it), `product` from the product string of the service the row matched, and `severity`
and `tier` are the band and the verdict `scanengine.report_vulns` already works out for this run
(`band`, `tier`) — the export invents no arithmetic of its own. Rows are sorted by ip, then port,
then the tier order (confirmed, likely, possible, ruled_out), then CVSS descending, an unknown CVSS
last. An unknown CVSS, an absent EPSS, and the `release`/`fixed_version` of a row that is not a
ruled-out one are all written as empty values. A KEV is `yes` or `no`, the way this product spells a
boolean elsewhere.

Values are quoted by the `csv` module, and a value a spreadsheet would run — one starting `=`, `+`,
`-` or `@` — is written behind a `'`, so a product string `=cmd` lands as `'=cmd`.

Synthetic data only: RFC 5737 addresses, invented products and CVE ids, no scanner and no socket.
"""
import csv
import io
import json
import re
from pathlib import Path

import pytest
from test_web_runs import DONE_ID as RUN_ID, SITE, build, plant_run

from scanengine import cli
from scanengine.run import StageState
from scanengine.vulnkb.model import NOFIX, RULED_OUT, UNVERIFIED

APACHE = "Apache httpd 2.4.52"
TLS_PRODUCT = "Apache httpd 2.4.52 mod_tls"
SSH = "OpenSSH 8.9p1"
RELEASE, FIXED = "jammy", "1:8.9p1-1ubuntu0.9"
WEB, FILE = "192.0.2.20", "192.0.2.21"        # the two devices of the fixture run
RUN_URL = f"/runs/{SITE}/{RUN_ID}"

HEADER = ["ip", "hostname", "port", "product", "cve", "cvss", "severity", "kev", "epss",
          "tier", "status", "release", "fixed_version"]

# run.json's own stage rows, the vulns counts keyed the way `scanengine.vulns._lookup` writes them:
# 7 CVE rows, 2 of them ruled out, 2 carrying a KEV.
STAGES = {"analyse": StageState(state="done", counts={"devices": 2, "findings": 0,
                                                       "rule_errors": 0}),
          "vulns": StageState(state="done", counts={
              "services": 3, "services_without_product": 0, "cves": 7, "ruled_out": 2, "kev": 2,
              "distro": 4, "banner": 3})}


def _device(ip, name, services):
    """One inventory record as analyse leaves it, with the services the rows below match."""
    return {"id": ip, "ips": [ip], "macs": [], "vendor": "",
            "names": {"netbios": name, "rdp": None, "tls": []},
            "ports": [{"port": port, "proto": "tcp", "service": service, "product": product}
                      for port, service, product in services],
            "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
            "fragile": False, "role": "server", "evidence": []}


def _row(device, port, cve, cvss, *, confidence, status="vulnerable", kev=False, epss=None,
         source="oval"):
    """One vulns.json row as scanengine.vulnkb.model writes it."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": epss,
            "confidence": confidence, "status": status, "source": source}


def _ruled(device, port, cve, cvss):
    """One ruled-out row exactly as RuledOut.to_json writes it (scanengine/vulnkb/model.py)."""
    return {"device": device, "port": port, "cve": cve, "release": RELEASE,
            "fixed_version": FIXED, "cvss": cvss, "kev": False, "epss": None,
            "cvss_version": "3.1", "status": RULED_OUT, "source": "oval"}


WEB01 = _device(WEB, "WEB01", [(80, "http", APACHE), (443, "https", TLS_PRODUCT)])
FILE02 = _device(FILE, "FILE02", [(22, "ssh", SSH)])
DEVICES = [WEB01, FILE02]

# One CVE of every verdict, spread over three services, and two the distro's own backport rules out.
# Deliberately NOT in the order the CSV is written in: the export has to sort.
ROWS = [
    _row(WEB, 80, "CVE-2026-2002", 7.5, confidence="banner", source="nvd"),
    _row(WEB, 80, "CVE-2026-2001", 9.8, confidence="distro", kev=True, epss=0.91),
    _row(WEB, 443, "CVE-2026-2005", 6.5, confidence="banner", source="nvd"),
    _row(WEB, 80, "CVE-2026-2003", 5.5, confidence="banner", status=UNVERIFIED, kev=True),
    # a low Ubuntu no-fix row: the report's own tables hide it, a checked CVE it still is
    _row(WEB, 80, "CVE-2026-2004", 4.5, confidence="distro", status=NOFIX),
    _row(FILE, 22, "CVE-2026-2009", None, confidence="distro"),
    _row(FILE, 22, "CVE-2026-2006", 8.1, confidence="distro", epss=0.02),
]
# The ruled-out rows keep their own name: the status column below compares against `RULED_OUT`,
# the status string the model writes into these rows, and rebinding that name to the rows would
# compare a CSV cell to a list of dicts.
RULED_ROWS = [_ruled(WEB, 80, "CVE-2026-2007", 9.1), _ruled(FILE, 22, "CVE-2026-2008", 7.1)]
# NEXT 374: the rows carry KEV answers, so the KB that wrote them loaded a CISA list (a KB without one reads `not checked`)
VULNS_DOC = {"knowledge_base": {"nvd": "2026-11-12", "kev": "2026-11-12",
                                "line": "Knowledge base as of: NVD 2026-11-12, KEV 2026-11-12"},
             "vulns": ROWS, "ruled_out": RULED_ROWS}


def _files(devices=DEVICES, doc=VULNS_DOC) -> dict:
    """The artefacts of the fixture run; `doc=None` is the run whose vulns step wrote no
    vulns.json at all."""
    files = {"inventory.json": json.dumps(devices),
             "findings.json": '{"findings": [], "rule_errors": []}'}
    if doc is not None:
        files["vulns.json"] = json.dumps(doc)
    return files


def plant(tmp_path: Path, files: dict) -> Path:
    """The fixture run on disk, in its site's folder. Call it after `build`, which makes the site's
    run folder and the site itself."""
    runs_root = tmp_path / "runs"
    (runs_root / SITE).mkdir(parents=True, exist_ok=True)
    return plant_run(runs_root, RUN_ID, stages=STAGES, files=files)


def _csv(ip, host, port, product, cve, cvss, severity, kev, epss, tier, status, release="",
         fixed=""):
    """One expected CSV row, in HEADER's order, exactly as the file holds it."""
    return [ip, host, str(port), product, cve, cvss, severity, kev, epss, tier, status, release,
            fixed]


# ip, then port, then the tier order, then CVSS descending: the two confirmed CVEs on the web host's
# Apache first (9.8, then the hidden 4.5 no-fix one), then its likely, its possible, and only then
# the one its distro backport rules out, however high that one scores.
EXPECTED = [
    _csv(WEB, "WEB01", 80, APACHE, "CVE-2026-2001", "9.8", "critical", "yes", "0.91",
         "confirmed", "vulnerable"),
    _csv(WEB, "WEB01", 80, APACHE, "CVE-2026-2004", "4.5", "medium", "no", "",
         "confirmed", NOFIX),
    _csv(WEB, "WEB01", 80, APACHE, "CVE-2026-2002", "7.5", "high", "no", "",
         "possible", "vulnerable"),
    _csv(WEB, "WEB01", 80, APACHE, "CVE-2026-2003", "5.5", "medium", "yes", "",
         "possible", UNVERIFIED),
    _csv(WEB, "WEB01", 80, APACHE, "CVE-2026-2007", "9.1", "critical", "no", "",
         "ruled_out", RULED_OUT, RELEASE, FIXED),
    _csv(WEB, "WEB01", 443, TLS_PRODUCT, "CVE-2026-2005", "6.5", "medium", "no", "",
         "possible", "vulnerable"),
    _csv(FILE, "FILE02", 22, SSH, "CVE-2026-2006", "8.1", "high", "no", "0.02",
         "confirmed", "vulnerable"),
    _csv(FILE, "FILE02", 22, SSH, "CVE-2026-2009", "", "unknown", "no", "",
         "confirmed", "vulnerable"),
    _csv(FILE, "FILE02", 22, SSH, "CVE-2026-2008", "7.1", "high", "no", "",
         "ruled_out", RULED_OUT, RELEASE, FIXED),
]


def _rows(text: str) -> list[list[str]]:
    """The CSV as a spreadsheet reads it: every value of every line, quoting gone."""
    return list(csv.reader(text.splitlines()))


# --- scan export-cves -----------------------------------------------------------------------------

def test_the_cli_writes_the_header_and_every_checked_cve_in_that_order(tmp_path, capsys):
    run_dir = plant(tmp_path, _files())
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 0
    assert _rows(capsys.readouterr().out) == [HEADER, *EXPECTED]   # 9 CVE rows, both files


def test_a_status_with_a_comma_in_it_is_quoted_and_a_ruled_out_row_keeps_its_fix(tmp_path,
                                                                                 capsys):
    """`vulnerable, no fix released` and `distro-patched, unverified` are two values each, and the
    release and the fixed version say which decision ruled a CVE out."""
    run_dir = plant(tmp_path, _files())
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 0
    out = capsys.readouterr().out
    assert '"vulnerable, no fix released"' in out and '"distro-patched, unverified"' in out
    ruled = [r for r in _rows(out) if r[HEADER.index("tier")] == "ruled_out"]
    assert [(r[HEADER.index("cve")], r[HEADER.index("release")],
             r[HEADER.index("fixed_version")]) for r in ruled] == [
        ("CVE-2026-2007", RELEASE, FIXED), ("CVE-2026-2008", RELEASE, FIXED)]


def test_the_csv_orders_addresses_by_number_not_by_string(tmp_path, capsys):
    """192.0.2.9 before 192.0.2.10, as every other address list in the product sorts them."""
    nine, ten = "192.0.2.9", "192.0.2.10"
    devices = [_device(ten, "TEN", [(22, "ssh", SSH)]), _device(nine, "NINE", [(22, "ssh", SSH)])]
    doc = {**VULNS_DOC, "vulns": [_row(ten, 22, "CVE-2026-2101", 5.0, confidence="distro"),
                                  _row(nine, 22, "CVE-2026-2102", 5.0, confidence="distro")],
           "ruled_out": []}
    run_dir = plant(tmp_path, _files(devices, doc))
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 0
    assert [r[0] for r in _rows(capsys.readouterr().out)[1:]] == [nine, ten]


def test_export_cves_writes_the_same_rows_into_the_file_it_names(tmp_path, capsys):
    run_dir = plant(tmp_path, _files())
    dest = tmp_path / "checked-cves.csv"
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir), "--out", str(dest)]) == 0
    assert _rows(dest.read_text(encoding="utf-8")) == [HEADER, *EXPECTED]


# OWASP's CSV-injection list: the four formula signs, and a leading tab or carriage return
@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_a_value_a_spreadsheet_would_run_is_written_behind_an_apostrophe(tmp_path, capsys,
                                                                        prefix):
    """A service banner of `=cmd` is text, not a formula: the guard sits on the value, so the cell
    keeps a banner a reader can still read."""
    product = f"{prefix}cmd"
    device = _device("192.0.2.30", "NODE04", [(8080, "http", product)])
    doc = {"vulns": [_row("192.0.2.30", 8080, "CVE-2026-2050", 5.5, confidence="distro")],
           "ruled_out": []}
    run_dir = plant(tmp_path, _files([device], doc))
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 0
    out = capsys.readouterr().out
    assert f"'{product}" in out                      # the guard is in the bytes, not a quote
    rows = list(csv.reader(io.StringIO(out, newline="")))   # a \r inside a quoted cell stays in it
    assert rows[1][HEADER.index("product")] == f"'{product}"


def test_a_run_that_wrote_no_vulns_json_is_one_line_and_exit_2(tmp_path, capsys):
    """No vulns.json is not an empty export: a CSV of a header and no rows would read as a lookup
    that decided nothing, when nothing was looked up."""
    run_dir = plant(tmp_path, _files(doc=None))
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 2
    captured = capsys.readouterr()
    assert len(captured.err.splitlines()) == 1 and "vulns.json" in captured.err
    assert captured.out == ""


# --- the console's download -----------------------------------------------------------------------

def test_the_console_route_answers_the_csv_with_a_filename(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    plant(tmp_path, _files())
    resp = client.get(f"{RUN_URL}/cves.csv")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    disposition = resp.headers["content-disposition"]
    assert re.search(r'filename="[^"]*\.csv"', disposition), disposition
    assert RUN_ID in disposition
    assert _rows(resp.text) == [HEADER, *EXPECTED]   # the same rows the command writes


def test_the_console_reports_link_the_csv():
    # the run page that linked it went (NEXT 458a): /ui Reports links it, loopback only (pages/reports.js)
    from pathlib import Path
    reports = (Path(__file__).resolve().parents[1] / "app/static/ui/pages/reports.js").read_text(encoding="utf-8")
    assert 'href="${base}/cves.csv"' in reports and "!ctx.lan && ran ?" in reports


def test_the_csv_route_refuses_a_name_that_could_climb(tmp_path, monkeypatch):
    _app, _launcher, client = build(tmp_path, monkeypatch)
    assert client.get(f"/runs/BAD!/{RUN_ID}/cves.csv").status_code == 404


# --- the two refusals of a run with nothing to export (review #11) --------------------------------

def test_export_cves_refuses_a_run_that_wrote_no_vulns_json(tmp_path):
    """No file: the refusal names the file, and it is the same one line the command prints."""
    run_dir = plant(tmp_path, _files(doc=None))
    text, error = cli.cves_csv(run_dir)
    assert text is None and error is not None
    assert str(run_dir / "vulns.json") in error and "wrote no vulns.json" in error


def test_export_cves_refuses_a_vulns_json_it_cannot_read(tmp_path):
    """A file the run wrote and this reader cannot parse is a different refusal from no file at all,
    and a header over no rows would say neither: it would read as a lookup that decided nothing."""
    run_dir = plant(tmp_path, _files())
    (run_dir / "vulns.json").write_text('{"vulns": [{"cve": "CVE-0', encoding="utf-8")
    text, error = cli.cves_csv(run_dir)
    assert text is None and error is not None
    assert str(run_dir / "vulns.json") in error and "cannot be read" in error


def test_export_cves_prints_the_unreadable_refusal_as_one_line_and_exit_2(tmp_path, capsys):
    """The command's answer to a half-written vulns.json: one line on stderr, exit 2, nothing on
    stdout — the same shape as the refusal for a run with no file at all."""
    run_dir = plant(tmp_path, _files())
    (run_dir / "vulns.json").write_text('{"vulns": [{"cve": "CVE-0', encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["export-cves", str(run_dir)]) == 2
    captured = capsys.readouterr()
    assert len(captured.err.splitlines()) == 1 and "cannot be read" in captured.err
    assert captured.out == ""


@pytest.mark.parametrize("body,words", [(None, "wrote no vulns.json"),
                                        ('{"vulns": [{"cve": "CVE-0', "cannot be read")])
def test_the_csv_route_404s_a_run_with_nothing_to_export(tmp_path, monkeypatch, body, words):
    """Both answers, and one status: no file, and a file that cannot be read — the route has no rows
    to serve either way, so it 404s naming the file, as the `/report.pdf` route does for a run with
    no PDF. Nothing is served but a header over no rows."""
    _app, _launcher, client = build(tmp_path, monkeypatch)
    run_dir = plant(tmp_path, _files(doc=None if body is None else VULNS_DOC))
    if body is not None:
        (run_dir / "vulns.json").write_text(body, encoding="utf-8")
    resp = client.get(f"{RUN_URL}/cves.csv")
    assert resp.status_code == 404
    assert "vulns.json" in resp.json()["detail"] and words in resp.json()["detail"]


