"""Task 4: the console shows the tiers, and a device's page lists every CVE checked against it.

The run page gains the tile row the PDF report gained in Task 3 — **Checked**, Confirmed, Likely,
Possible, Ruled out — and it prints the five figures `scanengine.report_vulns.vulns_context` put in
its own context for this run folder: the page counts nothing a second time, so the run page, the
report and a later export cannot each invent their own arithmetic. A run whose `vulns.json` has no
`ruled_out` key prints "not recorded" on the Ruled-out tile, never a nought, and a run whose vulns
step recorded nothing at all keeps the sentence the report already prints ("CVEs were not looked up
in this run (skipped): <the step's own reason>") and prints no tiles.

A device's page gains a CVEs table: every CVE this run checked against this device, one row each,
with the verdict in a Tier column — the confirmed, the likely, the distro-patched unverified
("possible") and the ones a distro backport rules out alike, because the point of the page is that
nothing the lookup decided is hidden. Rows are in Task 2's order (a known-exploited CVE first,
then the tier order, then CVSS), and the chips under the heading — All / Confirmed / Likely /
Possible / Ruled out — are plain links carrying `?tier=`, so a filtered list stays a link someone
can paste and no script is needed to narrow it. `?tier=` takes the four tier words and `all`; the
default is All, and a value that names no tier is that default rather than an error.

Markup these tests read, in the shape the two sheets already use:

* the run page's tile row is one element carrying `id="vuln-tiers"`, holding one element per tile
  carrying `data-tier="checked|confirmed|likely|possible|ruled_out"`; a tile's figure is the first
  `<span class="v">` inside it and its label the first `<span class="k">` or `<span class="l">`,
  which is this page's own `.stat` tile and the report sheet's `.tier` tile;
* the device page's CVEs panel carries `id="cves"`; its table has a Tier column, a Port column and
  one `<tr data-tier="...">` per checked CVE of that device and of no other;
* the chips are inside an element carrying `id="cve-filter"`, as `<a href="...?tier=...">` links
  with no `onclick`: a chip's href is this device's own page and its label is the tier's own words
  ("All", "Confirmed", "Likely", "Possible", "Ruled out"), a count after the word if it shows one.

Synthetic data only: RFC 5737 addresses, invented products and CVE ids, no scanner and no socket.
"""
import json
import re
import shutil
from html import unescape
from pathlib import Path

import pytest
import yaml
from test_web_runs import DONE_ID as RUN_ID, SITE, build, plant_run

from app import web_runs
from scanengine.report_vulns import TIERS, vulns_context
from scanengine.run import StageState
from scanengine.vulnkb.model import RULED_OUT, UNVERIFIED

APACHE = "Apache httpd 2.4.52"
SSH = "OpenSSH 8.9p1"
TLS = "TLS 1.2"
RELEASE, FIXED = "jammy", "1:8.9p1-1ubuntu0.9"
WEB, FILE = "192.0.2.20", "192.0.2.21"      # the two devices of the standard fixture run
TWO = "192.0.2.22"                              # a third one, for the two-service page
RUN_URL = f"/runs/{SITE}/{RUN_ID}"
SKIPPED_REASON = "no vulnerability knowledge base"

# run.json's stage rows, the counts keyed the way `scanengine.vulns._lookup` writes them
STAGES = {"analyse": StageState(state="done", counts={"devices": 2, "findings": 0,
                                                       "rule_errors": 0}),
          "vulns": StageState(state="done", counts={
              "services": 2, "services_without_product": 0, "cves": 6, "ruled_out": 1, "kev": 3,
              "distro": 3, "banner": 3})}
# the same run with nothing to read: the step was there, and it skipped
SKIPPED = dict(STAGES, vulns=StageState(state="skipped", reason=SKIPPED_REASON))


def _device(ip, name, port, product, service):
    """One inventory record as analyse leaves it, with the one service the rows below match."""
    return {"id": ip, "ips": [ip], "macs": [], "vendor": "",
            "names": {"netbios": name, "rdp": None, "tls": []},
            "ports": [{"port": port, "proto": "tcp", "service": service, "product": product}],
            "smb_signing": None, "wazuh": None, "wazuh_checked": True, "web": [],
            "fragile": False, "role": "server", "evidence": []}


WEB01 = _device(WEB, "WEB01", 80, APACHE, "http")
FILE02 = _device(FILE, "FILE02", 22, SSH, "ssh")
DEVICES = [WEB01, FILE02]


def _row(device, port, cve, cvss, *, confidence, status="vulnerable", kev=False, epss=None,
         source="oval"):
    """One vulns.json row as scanengine.vulnkb.model writes it."""
    return {"device": device, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "epss": epss,
            "confidence": confidence, "status": status, "source": source}


def _ruled(device, port, cve, cvss, *, kev=False):
    """One ruled-out row exactly as RuledOut.to_json writes it (scanengine/vulnkb/model.py)."""
    return {"device": device, "port": port, "cve": cve, "release": RELEASE,
            "fixed_version": FIXED, "cvss": cvss, "kev": kev, "epss": None,
            "cvss_version": "3.1", "status": RULED_OUT, "source": "oval"}


# The web host's Apache carries one CVE of every kind the lookup decides: a known-exploited one the
# distro confirms, a plain confirmed one, a banner-only one, a known-exploited one the distro has
# likely patched, and one its own backport rules out.
CONF_KEV = _row(WEB, 80, "CVE-2026-2001", 9.8, confidence="distro", kev=True, epss=0.91)
CONF = _row(WEB, 80, "CVE-2026-2002", 4.0, confidence="distro")
LIKELY = _row(WEB, 80, "CVE-2026-2003", 7.5, confidence="banner", source="nvd")
POSSIBLE = _row(WEB, 80, "CVE-2026-2004", 5.0, confidence="banner", status=UNVERIFIED, kev=True)
RULED = _ruled(WEB, 80, "CVE-2026-2005", 9.1)
# The ssh host's two, the KEV on the banner one: a known-exploited CVE outranks its own tier.
CONF2 = _row(FILE, 22, "CVE-2026-2010", 4.0, confidence="distro")
LIKELY_KEV = _row(FILE, 22, "CVE-2026-2011", 5.0, confidence="banner", kev=True, source="nvd")
ROWS = [CONF_KEV, CONF, LIKELY, POSSIBLE, CONF2, LIKELY_KEV]
RULED_OUT = [RULED]
VULNS_DOC = {"vulns": ROWS, "ruled_out": RULED_OUT}

WEB_ORDER = ["CVE-2026-2001", "CVE-2026-2004", "CVE-2026-2002", "CVE-2026-2003", "CVE-2026-2005"]
FILE_ORDER = ["CVE-2026-2011", "CVE-2026-2010"]

# the two-service device: one CVE on each of its ports, so the table has to say which is which
TWO_ROWS = [_row(TWO, 80, "CVE-2026-2020", 5.0, confidence="distro"),
            _row(TWO, 443, "CVE-2026-2021", 5.0, confidence="distro")]
TWO_DOC = {"vulns": TWO_ROWS, "ruled_out": []}
TWO03 = _device(TWO, "NODE03", 80, APACHE, "http")
TWO03["ports"].append({"port": 443, "proto": "tcp", "service": "https", "product": TLS})


def _plant(runs_root: Path, *, doc: dict | None = None, devices: list | None = None,
           stages: dict | None = None, with_doc: bool = True, raw: str | None = None) -> Path:
    """The fixture run as the vulns step leaves it: run.json with its vulns stage, an inventory, an
    empty findings.json and this vulns.json (`with_doc=False` writes none at all, `raw` writes this
    text instead of a document — a run whose file cannot be parsed)."""
    files = {"inventory.json": json.dumps(DEVICES if devices is None else devices),
             "findings.json": '{"findings": [], "rule_errors": []}'}
    if raw is not None:
        files["vulns.json"] = raw
    elif with_doc:
        files["vulns.json"] = json.dumps(VULNS_DOC if doc is None else doc)
    return plant_run(runs_root, RUN_ID, stages=STAGES if stages is None else stages, files=files)


def _get(tmp_path, monkeypatch, url: str, **plant_kw):
    """One GET against the fixture run, planted as `plant_kw` asks: the response, so a test can
    read both its status and its page.

    Each GET builds its own app over the same `tmp_path`, so the two roots `build` creates are
    cleared first: the previous GET's run already made `runs/<site>`, and `build` (and
    `make_site`) create theirs plain, so a second GET would otherwise fail on a folder that is
    there. What is on disk when this returns is exactly what this call's `plant_kw` asks for."""
    for name in ("runs", "sites"):
        root = tmp_path / name
        if root.exists():
            shutil.rmtree(root)
    _app, _launcher, client = build(tmp_path, monkeypatch)
    _plant(tmp_path / "runs", **plant_kw)
    return client.get(url)


def host_url(device_id: str) -> str:
    return f"{RUN_URL}/hosts/{device_id}"


# --- readers -------------------------------------------------------------------------------------

def _words(markup: str) -> str:
    """Markup as a reader sees it: tags and entities gone, a hyphen as the space it is often
    written for ("Ruled out" and "Ruled-out" are the same two words here), runs of whitespace as
    one space, lower-cased — so an assertion is about the words on the page, not the tags."""
    text = unescape(re.sub(r"<[^>]+>", " ", markup)).replace("-", " ")
    return re.sub(r"\s+", " ", text).strip().lower()


def tiles(body: str) -> dict:
    """{tier: {"label": ..., "figure": ...}} for the run page's tile row: every element carrying
    `data-tier="..."`, its figure the first `<span class="v">` inside it and its label the first
    `<span class="k">` or `<span class="l">`, neither of them read past the next tile."""
    assert 'id="vuln-tiers"' in body, "the run page has no tier tile row"
    out = {}
    for m in re.finditer(r'data-tier="([a-z_]+)"', body):
        region = body[m.end():m.end() + 600].split("data-tier=")[0]
        figure = re.search(r'<span class="v">([^<]*)</span>', region)
        label = re.search(r'<span class="[kl]">([^<]*)</span>', region)
        assert figure and label, f'the {m.group(1)} tile shows no figure and label: {region[:200]}'
        out[m.group(1)] = {"label": _words(label.group(1)),
                           "figure": unescape(figure.group(1)).strip()}
    return out


def _figures(body: str) -> dict:
    return {t: tile["figure"] for t, tile in tiles(body).items()}


def cve_table(body: str) -> str:
    """The device page's CVEs table: the panel carrying `id="cves"`, from its <table> to its
    </table>, so an assertion about the CVEs table cannot be satisfied by another table."""
    start = body.find('id="cves"')
    assert start >= 0, 'the device page has no CVEs panel (no element with id="cves")'
    found = re.search(r"<table\b.*?</table>", body[start:], re.S)
    assert found, "the device page's CVEs panel holds no table"
    return found.group(0)


def cve_rows(body: str) -> list[tuple[str, str, str]]:
    """The CVEs table's rows as [(tier, cve, row markup)], in page order: a row is the `<tr>`
    carrying `data-tier="<tier>"`, and the CVE is the id it prints."""
    table = cve_table(body)
    out = []
    for m in re.finditer(r'<tr\b[^>]*\bdata-tier="([a-z_]+)"[^>]*>(.*?)</tr>', table, re.S):
        cve = re.search(r"CVE-\d{4}-\d{4}", m.group(2))
        assert cve, f"a tier row prints no CVE id: {m.group(0)[:200]}"
        out.append((m.group(1), cve.group(0), m.group(2)))
    assert out, "the CVEs table holds no row with a data-tier"
    return out


def cve_ids(body: str) -> list[str]:
    return [cve for _, cve, _ in cve_rows(body)]


def chip_block(body: str) -> str:
    """The device page's filter chips: from the element carrying `id="cve-filter"` to the table
    below it, so the chips are read as a block and not as the whole page."""
    start = body.find('id="cve-filter"')
    assert start >= 0, 'the device page has no tier filter (no element with id="cve-filter")'
    rest = body[start:]
    stop = re.search(r"<table\b|</section>", rest)
    return rest[:stop.start()] if stop else rest


def chip_href(body: str, label: str) -> str:
    """A chip's href, looked up by the words its label starts with ("ruled out", "all"): a chip may
    carry its count after the word, but it has to say which tier it is first."""
    for m in re.finditer(r'<a\b[^>]*href="([^"]*)"[^>]*>(.*?)</a>', chip_block(body), re.S):
        if _words(m.group(2)).startswith(label):
            return m.group(1)
    raise AssertionError(f"no {label!r} chip among these: {chip_block(body)[:300]}")


# --- the run page's tile row ---------------------------------------------------------------------

def test_the_run_page_shows_the_five_tiles_with_the_contexts_counts(tmp_path, monkeypatch):
    """Six CVE rows plus the one the distro rules out: 7 checked, 3 confirmed, 2 likely, 1 possible,
    1 ruled out — and one tile row, whatever else the page holds."""
    body = _get(tmp_path, monkeypatch, RUN_URL).text
    assert body.count('data-tier="confirmed"') == 1
    assert _figures(body) == {"checked": "7", "confirmed": "3", "likely": "2", "possible": "1",
                              "ruled_out": "1"}
    assert {t: tiles(body)[t]["label"] for t in ("checked", "confirmed", "likely", "possible",
                                                 "ruled_out")} == {
        "checked": "checked", "confirmed": "confirmed", "likely": "likely",
        "possible": "possible", "ruled_out": "ruled out"}


def test_the_tiles_are_the_contexts_figures_and_the_page_counts_nothing_again(tmp_path,
                                                                             monkeypatch):
    """The five figures are the ones `vulns_context` returns for this run's own rows, so the run
    page, the report and a later export cannot each invent their own arithmetic."""
    body = _get(tmp_path, monkeypatch, RUN_URL).text
    v = vulns_context(ROWS, DEVICES, StageState(state="done", counts={}), True,
                      kb_as_of=None, ruled_out=RULED_OUT)
    got = _figures(body)
    assert {t: int(got[t]) for t in TIERS} == {t: v["tiers"][t]["count"] for t in TIERS}
    assert int(got["checked"]) == v["checked"]


def test_an_older_vulns_json_reads_the_ruled_out_tile_as_not_recorded(tmp_path, monkeypatch):
    """No `ruled_out` key is a run that recorded nothing, not a run that ruled nothing out: the
    tile says so, and the other four still count this run's own 6 CVEs."""
    body = _get(tmp_path, monkeypatch, RUN_URL, doc={"vulns": ROWS}).text
    # the figure slot is a number's place: a dash there, the sentence on the tile's sub-line
    assert tiles(body)["ruled_out"]["figure"] == "–"
    region = body[body.index('data-tier="ruled_out"'):].split("</div>")[0]
    assert re.search(r'<span class="s">\s*not recorded \(older run\)\s*</span>', region)
    assert {t: tiles(body)[t]["figure"] for t in ("checked", "confirmed", "likely", "possible")} \
        == {"checked": "6", "confirmed": "3", "likely": "2", "possible": "1"}


def test_a_run_that_looked_nothing_up_keeps_the_not_looked_up_sentence(tmp_path, monkeypatch):
    """No vulns.json at all: the page says the CVEs were not looked up and why, in the step's own
    words, and prints no tiles — no zeros, which would read as a clean network."""
    body = _get(tmp_path, monkeypatch, RUN_URL, stages=SKIPPED, with_doc=False).text
    assert "not looked up" in body and SKIPPED_REASON in body
    assert "data-tier" not in body


# --- the site's own policy, and a vulns.json this console cannot read -----------------------------

def _run_page_context(tmp_path, monkeypatch, site_vulns: dict | None):
    """The fixture run under a site whose `vulns:` block is `site_vulns` (None: no block at all), as
    `app/web_runs.py` builds it for the run page."""
    for name in ("runs", "sites"):
        root = tmp_path / name
        if root.exists():
            shutil.rmtree(root)
    app, _launcher, _client = build(tmp_path, monkeypatch)
    _plant(tmp_path / "runs")
    cfg = yaml.safe_load((tmp_path / "sites" / SITE / "site.yml").read_text(encoding="utf-8"))
    if site_vulns is not None:
        cfg["vulns"] = site_vulns
        (tmp_path / "sites" / SITE / "site.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return web_runs._vulns(app.state.console, SITE, RUN_ID,
                           {"stages": {"vulns": {"state": "done", "counts": {}}}})


@pytest.mark.parametrize("site_vulns,expected", [({"hide_low_nofix": False}, False),
                                                 ({"hide_low_nofix": True}, True),
                                                 (None, True)])
def test_the_run_pages_context_carries_the_sites_hide_low_nofix(tmp_path, monkeypatch,
                                                                site_vulns, expected):
    """`vulns: {hide_low_nofix: false}` in site.yml reaches the context the run page builds, the way
    `scan report` passes it (review #4): the tables that context builds — the ones these tiles do not
    read, and the first page ever to print `shown` will — cannot then describe the other policy than
    the report's. No key is the product's own on."""
    v = _run_page_context(tmp_path, monkeypatch, site_vulns)
    assert v["hide_low_nofix"] is expected
    assert v["tiers"]["confirmed"]["count"] == 3 and v["checked"] == 7   # the tiles, unchanged


# --- a device's own page -------------------------------------------------------------------------

def test_a_device_page_that_cannot_read_the_cve_results_says_so(tmp_path, monkeypatch):
    """A truncated vulns.json is a different fact from a run that decided nothing about this device:
    the CVEs panel stays and says the results cannot be read, the run page's own warning for one
    device, instead of the section vanishing as if there were nothing to show (review #3)."""
    body = _get(tmp_path, monkeypatch, host_url(WEB), raw='{"vulns": [{"cve": "CVE-0').text
    assert 'id="cves"' in body, "the panel hid itself, which reads as nothing decided"
    assert "cve results unreadable: vulns.json could not be read" in _words(body)
    assert 'id="cve-filter"' not in body                 # nothing to filter, so no chips either
    assert "data-tier" not in body                       # and no rows claimed for this device
    # a run that wrote no vulns.json at all keeps the other answer: no panel, no warning
    assert 'id="cves"' not in _get(tmp_path, monkeypatch, host_url(WEB), with_doc=False).text


def test_the_device_page_lists_every_checked_cve_of_that_device_alone(tmp_path, monkeypatch):
    body = _get(tmp_path, monkeypatch, host_url(WEB)).text
    rows = cve_rows(body)
    assert [cve for _, cve, _ in rows] == WEB_ORDER
    assert [tier for tier, _, _ in rows] == ["confirmed", "possible", "confirmed", "likely",
                                             "ruled_out"]
    # the Tier column prints the verdict of its own row, and of the ruled-out row in particular
    for tier, _, row in rows:
        assert tier.replace("_", " ") in _words(row), row[:200]
    assert [tier for tier, _, row in rows if "ruled out" in _words(row)] == ["ruled_out"]
    # and nothing from the other device's CVEs is on this device's page
    assert "CVE-2026-2010" not in body and "CVE-2026-2011" not in body


def test_the_other_device_page_lists_its_own_two_rows(tmp_path, monkeypatch):
    body = _get(tmp_path, monkeypatch, host_url(FILE)).text
    assert cve_ids(body) == FILE_ORDER
    assert "CVE-2026-2001" not in body


def test_the_cves_table_has_a_tier_column_and_says_which_service_each_cve_is_on(tmp_path,
                                                                               monkeypatch):
    """A device with two services has to show which CVE sits on which, or its table is a list of
    CVEs with no way back to the port they were matched on."""
    body = _get(tmp_path, monkeypatch, host_url(TWO), doc=TWO_DOC, devices=[TWO03]).text
    table = cve_table(body)
    assert re.search(r"<th[^>]*>[^<]*\bTier\b", table, re.I), table[:300]
    assert re.search(r"<th[^>]*>[^<]*\bPort\b", table, re.I), table[:300]
    rows = {cve: _words(row) for _, cve, row in cve_rows(body)}
    assert "80" in rows["CVE-2026-2020"] and "443" in rows["CVE-2026-2021"]


def test_the_device_page_orders_its_rows_kev_then_tier_then_cvss(tmp_path, monkeypatch):
    """Task 2's order, on the page too: a known-exploited CVE first whatever its tier (the
    possible one above a plain confirmed 4.0), then the tier order, then CVSS — and on the ssh
    host a known-exploited likely outranks a confirmed, so no score may undo the KEV."""
    body = _get(tmp_path, monkeypatch, host_url(WEB)).text
    assert cve_ids(body) == WEB_ORDER
    file_ = _get(tmp_path, monkeypatch, host_url(FILE)).text
    assert cve_ids(file_) == FILE_ORDER


# --- the filter chips ----------------------------------------------------------------------------

def test_the_page_offers_the_five_chips_as_plain_links(tmp_path, monkeypatch):
    body = _get(tmp_path, monkeypatch, host_url(WEB)).text
    assert chip_href(body, "confirmed") == f"{host_url(WEB)}?tier=confirmed"
    assert chip_href(body, "likely") == f"{host_url(WEB)}?tier=likely"
    assert chip_href(body, "possible") == f"{host_url(WEB)}?tier=possible"
    assert chip_href(body, "ruled out") == f"{host_url(WEB)}?tier=ruled_out"
    # All is this page with nothing filtered, and none of this needs a script
    assert chip_href(body, "all").split("?")[0] == host_url(WEB)
    assert "onclick" not in chip_block(body)


@pytest.mark.parametrize("tier,cves", [
    ("confirmed", ["CVE-2026-2001", "CVE-2026-2002"]),
    ("likely", ["CVE-2026-2003"]),
    ("possible", ["CVE-2026-2004"]),
    ("ruled_out", ["CVE-2026-2005"]),
    ("all", WEB_ORDER)])
def test_the_tier_query_keeps_exactly_that_tiers_rows(tmp_path, monkeypatch, tier, cves):
    resp = _get(tmp_path, monkeypatch, f"{host_url(WEB)}?tier={tier}")
    assert resp.status_code == 200
    assert 'id="cve-filter"' in resp.text          # a filtered page is still the page
    assert cve_ids(resp.text) == cves


def test_a_tier_that_names_nothing_is_the_default_all_and_no_error(tmp_path, monkeypatch):
    """A value that names no tier is the whole list, not a 400 and not an empty table: a query
    someone typed, or a link an older page left behind, still shows the device."""
    for query in ("?tier=nonsense", "?tier=", "?tier=vulnerable"):
        resp = _get(tmp_path, monkeypatch, f"{host_url(WEB)}{query}")
        assert resp.status_code == 200, query
        assert cve_ids(resp.text) == WEB_ORDER, query


def test_the_default_page_is_all_with_no_query_at_all(tmp_path, monkeypatch):
    assert cve_ids(_get(tmp_path, monkeypatch, host_url(WEB)).text) == WEB_ORDER
