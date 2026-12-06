"""NEXT 581 (C3, report PDF layout; Swayam's ask 5 Dec): the main report's printed pages.

Made-up data only (RFC 5737). The fixture is the shape the QA card saw, printed from the same
synthetic run the layout was fixed against: 34 devices, 16 of them fragile (15 judged by the
scanner, one listed by the site), 8 rule findings whose fix lines reach 13 of the 16 devices with
an open problem and 3 more touched only by the low fixes, and one software fix (10 CVEs on
OpenSSH 9.6). Nine open problems, 2 high; the "Three points" line and the level bar agreed on
nothing before the fix. A busy ports step (~90 labelled counters) is the 400-word cell QA saw.

Half of this file is the required print test: the page is rendered with the real browser
`find_chrome()` finds (`CHROME_PATH` honoured), and the PDF's word boxes are read with poppler's
`pdftotext -bbox` -- no new dependency (pdfplumber is not in this venv; pypdf and fitz are not
either). It pins (a) no two words overlap on pages 1-2, (b) no word starts left of the 16mm page
margin on pages 1-2, (c) page 1 carries the running footer and page 2 the running header. The
browser half skips cleanly, naming the reason, only where no Chrome is found; the unit half
always runs here and pins the one count source, the cover line inside the padded body, the one
fragile table with its why column, the six-line stage cell with its Appendix J pointer, Appendix
J's one-counter-per-line cell, and the two "16"s named apart.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

import test_report_context as trc
from scanengine.report import (COUNT_LABELS, COUNTS_NOT_SHOWN, build_context, find_chrome,
                               render_annex, render_main, render_pdf)
from scanengine.run import RunState, StageState
from scanengine.site import load_site

FRAGILE = [f"192.0.2.{10 + i}" for i in range(16)]          # CAM00..CAM15
NORMAL = [f"192.0.2.{100 + i}" for i in range(18)]          # SRV00..SRV17
NAMES = dict(zip(FRAGILE, [f"CAM{i:02}" for i in range(16)])) | dict(
    zip(NORMAL, [f"SRV{i:02}" for i in range(18)]))
KB = {"line": "NVD 2026-11-30, KEV 2026-11-30", "nvd": "2026-11-30", "kev": "2026-11-30"}
LEVELS = ("critical", "high", "medium", "low")
MARGIN = 16 * 72 / 25.4            # the page's left margin in points (16mm); the stray line sat at 0


def _finding(rule, severity, title, action, ips):
    return {"rule": rule, "severity": severity, "title": title, "action": action,
            "devices": [{"id": ip, "name": NAMES[ip]} for ip in ips]}


def _dense_run(tmp_path):
    """The synthetic run the QA card's 19 pages are modelled on. Its own site so the 16 devices the
    fixes reach and the 16 fragile devices are the same NUMBER for different sets (defect 8)."""
    trc.make_site(tmp_path)
    # one of the scanner-judged devices is also on the site's list: the one table must say both.
    (tmp_path / trc.SITE / "scope.fragile").write_text(
        "# Fragile devices: discovery and port listing only.\n192.0.2.10/32\n", encoding="utf-8")
    devices, auto = [], {}
    for ip in FRAGILE:
        devices.append(trc.device(ip, netbios=NAMES[ip], role="camera", fragile=True,
                                  ports=[trc.port(80, service="http", product="GoAhead-Webs"),
                                         trc.port(554, service="rtsp", product="")]))
        auto[ip] = {"signature": "camera-ports", "why": "camera ports 80/tcp and 554/tcp"}
    for ip in NORMAL:
        devices.append(trc.device(ip, netbios=NAMES[ip], role="server",
                                  ports=[trc.port(22, service="ssh", product="OpenSSH 9.6"),
                                         trc.port(443, service="https", product="nginx 1.18.0"),
                                         trc.port(445, service="smb", product="Samba smbd 4.16")],
                                  smb="not-required"))
    # NEXT 581 (real-report QA MF4): one device with TWO addresses, as a real network has. On base
    # the address cell kept white-space:nowrap, so its "a, b" ran past its 19% column into TYPE.
    devices.append(trc.device("192.0.2.200", ["192.0.2.200", "192.0.2.201"], netbios="WEB01",
                              role="server", ports=[trc.port(443, service="https",
                                                            product="nginx 1.18.0")],
                              smb="not-required"))
    # the first 6 fixes (2 high + 4 medium) reach 13 devices; the three low fixes add the last 3
    first13 = FRAGILE[:9] + NORMAL[:4]
    late = [FRAGILE[9], NORMAL[4], NORMAL[5]]
    findings = [
        _finding("smb-unsigned", "high", "SMB signing not required",
                 "Require SMB signing on every file server.", NORMAL[:4]),
        _finding("no-agent", "medium", "No SIEM agent", "Enrol the device with the SIEM.", first13),
        _finding("web-panel", "medium", "Web panel exposed",
                 "Confirm the panel should face the LAN.", FRAGILE[:8]),
        _finding("telnet-open", "medium", "Telnet open", "Disable Telnet; use SSH.", FRAGILE[1:8]),
        _finding("snmp-default", "medium", "Default SNMP community",
                 "Change the community string.", FRAGILE[2:9]),
        _finding("tls-legacy", "low", "Legacy TLS offered", "Turn off TLS 1.0 and 1.1.", [late[1]]),
        _finding("ssh-password", "low", "SSH password login enabled",
                 "Require keys for SSH.", [late[0]]),
        _finding("printer-ipp", "low", "Printer port open to the LAN",
                 "Restrict IPP to the print server.", [late[2]]),
    ]
    # 10 CVEs, one product and one device: ONE software fix, every score in the high band, so the
    # plan stays 9 items and 2 high while the CVE page is long enough to run over a page break.
    vulns = [{"device": NORMAL[0], "port": 22, "cve": f"CVE-2026-30{i:02}",
              "cvss": 7.5 + i * 0.05, "kev": False, "epss": 0.1 + i / 100, "confidence": "distro",
              "status": "vulnerable", "source": "oval"} for i in range(10)]
    ports = {ip: [{"port": 80, "proto": "tcp"}, {"port": 554, "proto": "tcp"}] for ip in FRAGILE}
    wazuh = {"agents_total": 34, "agents_active": 6, "since_utc": "2026-11-12T09:20:00",
             "scanner_ip": trc.SCANNER, "alerts_from_scan": 7,
             "alerts": [{"rule": "2501", "level": 3, "description": "Scanned ports",
                        "agent": "CAM01", "count": 5}]}
    diff = {"previous": "20261110_100000", "new": FRAGILE[:6], "gone": ["192.0.2.4"],
            "changes": [{"device": NORMAL[0], "opened": [443], "closed": [80], "versions": []}],
            "agents": {"before": 2, "after": 6}}
    artefacts = trc.run_files({
        "inventory.json": devices,
        "findings.json": {"findings": findings, "rule_errors": []},
        "vulns.json": {"vulns": vulns, "ruled_out": [], "knowledge_base": KB},
        "ports.json": ports, "wazuh.json": wazuh, "diff.json": diff})
    # the 400-word cell: ~90 labelled counters on the ports step, in run.json order
    wall = {k: (i % 4) + 1 for i, k in enumerate(
        [k for k in COUNT_LABELS if k not in COUNTS_NOT_SHOWN][:90])}
    stages = {name: StageState(state="done", counts={}) for name in
              ("discover", "ports", "versions", "vulns", "web", "smb", "ssh", "tls", "wazuh",
               "analyse")}
    stages["discover"] = StageState(state="done", counts={"hosts": 34, "arp_entries": 34})
    stages["ports"] = StageState(state="done", counts={"open": 98, **wall})
    stages["versions"] = StageState(state="done", counts={"probed": 18, "fragile_skipped": 16})
    stages["vulns"] = StageState(state="done", counts={"rows": 10, "checked": 98})
    stages["web"] = StageState(state="partial", reason=(
        "the web check stopped on 192.0.2.13:443 after two timeouts; the remaining checks on that "
        "host were skipped to save time, and the run continued with the rest of the network"))
    stages["smb"] = StageState(state="done", counts={"fingerprinted": 18})
    stages["tls"] = StageState(state="skipped", reason="site has no TLS check settings")
    stages["analyse"] = StageState(state="done", counts={"devices": 34, "findings": 8})
    run_dir = trc.plant(tmp_path, artefacts=artefacts, stages=stages)
    state = RunState.load(run_dir)
    state.auto_fragile = auto
    state.save(run_dir)
    return build_context(run_dir, load_site(trc.SITE, root=tmp_path), trc.NOW)


@pytest.fixture
def dense(tmp_path):
    return _dense_run(tmp_path)


@pytest.fixture
def dense_page(dense):
    return render_main(dense)


def _mixed_run(tmp_path):
    """NEXT 581 (real-report QA SF6/SF7): a run whose fragile counts DIFFER -- 4 wholly fragile
    devices (one address each, every address left alone) and 3 devices that carry a fragile address
    among two, so the wholly count (4), the partly count (3) and the fragile-address count (7) are
    three different numbers. `_dense_run`'s fragile devices have one address each, so there the
    counts coincide and hid the wording bug. Kept apart from `_dense_run` so the tuned print-test
    pagination is untouched. Three high findings keep the summary's coverage point off page 2."""
    trc.make_site(tmp_path)
    devices, auto = [], {}
    for i, ip in enumerate(("192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13")):
        devices.append(trc.device(ip, netbios=f"WHOLE{i}", role="camera", fragile=True,
                                  ports=[trc.port(80, service="http", product="GoAhead-Webs"),
                                         trc.port(554, service="rtsp", product="")]))
        auto[ip] = {"signature": "camera-ports", "why": "camera ports 80/tcp and 554/tcp"}
    for i, (a, b) in enumerate((("192.0.2.20", "192.0.2.21"), ("192.0.2.22", "192.0.2.23"),
                                ("192.0.2.24", "192.0.2.25"))):
        devices.append(trc.device(a, [a, b], netbios=f"PART{i}", role="camera", fragile=True,
                                  ports=[trc.port(80, service="http", product="GoAhead-Webs")]))
        auto[a] = {"signature": "camera-ports", "why": "camera ports 80/tcp and 554/tcp"}
    for ip, name in (("192.0.2.100", "SRV0"), ("192.0.2.101", "SRV1")):
        devices.append(trc.device(ip, netbios=name, role="server",
                                  ports=[trc.port(22, service="ssh", product="OpenSSH 9.6"),
                                         trc.port(445, service="smb", product="Samba smbd 4.16")],
                                  smb="not-required"))

    def _mf(rule, title, ip, name):
        return {"rule": rule, "severity": "high", "title": title, "action": "Fix it.",
                "devices": [{"id": ip, "name": name}]}

    findings = [_mf("smb-unsigned", "SMB signing not required", "192.0.2.100", "SRV0"),
                _mf("tls-legacy", "Legacy TLS offered", "192.0.2.101", "SRV1"),
                _mf("ssh-password", "SSH password login enabled", "192.0.2.100", "SRV0")]
    stages = dict(trc.STAGES)
    stages["ports"] = StageState(state="done", counts={"open": 10})
    stages["versions"] = StageState(state="done", counts={"probed": 2, "fragile_skipped": 7})
    artefacts = trc.run_files({
        "inventory.json": devices,
        "findings.json": {"findings": findings, "rule_errors": []},
        "diff.json": None, "wazuh.json": None})
    run_dir = trc.plant(tmp_path, artefacts=artefacts, stages=stages)
    state = RunState.load(run_dir)
    state.auto_fragile = auto
    state.save(run_dir)
    return build_context(run_dir, load_site(trc.SITE, root=tmp_path), trc.NOW)


@pytest.fixture
def mixed(tmp_path):
    return _mixed_run(tmp_path)


def _section(page, sid):
    m = re.search(rf'<section[^>]*id="{sid}".*?</section>', page, re.S)
    assert m, sid
    return m.group(0)


def _flat(html):
    from html import unescape
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html))).strip()


def test_the_management_points_and_the_level_bar_count_one_source(dense):
    """Defect 7: the "Three points" sentence and the bar beside it counted findings and plan items
    (a software fix is a plan item, not a finding): the sentence said 1 high, the bar 2 high."""
    plan = dense["plan"]
    by_level = {lv: sum(1 for it in plan["items"] if it["level"] == lv) for lv in LEVELS}
    assert by_level == {"critical": 0, "high": 2, "medium": 4, "low": 3}   # 8 findings + 1 fix
    assert plan.get("by_level") == by_level, "the plan carries no one by-level source"
    sentence = next(p for p in dense["summary_points"] if "critical," in p)
    nums = [int(n) for n in re.search(
        r"(\d+) critical, (\d+) high, (\d+) medium, (\d+) low", sentence).groups()]
    assert nums == [by_level[lv] for lv in LEVELS], sentence
    assert "open problems" in sentence and "findings" not in sentence
    legend = re.search(r'<div class="legend">(.*?)</div>',
                       _section(render_main(dense), "glance"), re.S).group(1)
    assert [int(n) for n in re.findall(r"<b>(\d+)</b>", legend)] == nums


class _DivDepth(HTMLParser):
    """Is the cover's count-definitions line inside the padded .body (where .foot and .body carry
    the 16mm side padding) or after it, at the page's x=0?"""

    def __init__(self):
        super().__init__()
        self.depth = 0
        self.body_depth = None
        self.inside_at_count = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "div":
            self.depth += 1
            if self.body_depth is None and "body" in (a.get("class") or "").split():
                self.body_depth = self.depth
        elif tag == "p" and a.get("id") == "count-definitions":
            self.inside_at_count = self.body_depth is not None and self.depth >= self.body_depth

    def handle_endtag(self, tag):
        if tag == "div":
            self.depth -= 1


def test_the_cover_count_line_sits_inside_the_padded_body(dense_page):
    """Defect 2: the line that names both counts was a child of .cover itself, outside the 16mm
    padding of .body and .foot, so it printed from x=0."""
    probe = _DivDepth()
    probe.feed(_section(dense_page, "cover"))
    assert probe.inside_at_count is True, (
        "the cover's #count-definitions line is outside .body: it starts at x=0, not the 16mm margin")


def test_the_fragile_list_is_one_table_with_a_why_column(dense_page):
    """Defect 6b and the pen's ruling: the same hosts were listed on page 6 ("Left alone on
    purpose") and again in section 7 ("Treated as fragile automatically"). One table per document,
    with the why (listed by the site / judged by the scanner). Defect 5 rides here: the panel table
    had no <thead>, so its continuation page had no column headers."""
    net, method = _section(dense_page, "network"), _section(dense_page, "method")
    panel = net.split("Left alone on purpose", 1)[1]
    table = re.search(r"<table.*?</table>", panel, re.S).group(0)
    assert "<thead>" in table, "the one fragile table has no header row to repeat"
    head = _flat(re.search(r"<thead>(.*?)</thead>", table, re.S).group(1)).lower()
    assert "why" in head
    assert "listed fragile by this site" in table
    assert "judged fragile by the scanner" in table
    for ip in FRAGILE:
        assert table.count(ip) == 1, f"{ip} is not listed exactly once in the one fragile table"
    assert "Treated as fragile automatically" not in method
    for sub in re.findall(r"<table.*?</table>", method, re.S):
        for ip in FRAGILE:
            assert ip not in sub, f"section 7 lists the fragile host {ip} a second time"


def test_a_busy_stage_shows_six_counts_then_points_to_appendix_j(dense_page):
    """Defect 9: counts_cell joined every labelled counter with ", " -- ~400 words in one cell."""
    method = _section(dense_page, "method")
    row = re.search(r"<tr><td>ports</td>.*?</tr>", method, re.S).group(0)
    cell = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)[2]
    assert "more in Appendix J of the technical annex" in cell, "no pointer to the full counters"
    more = re.search(r"and (\d+) more", cell)
    assert more and int(more.group(1)) > 0
    before = cell.split('<span class="mut">and ', 1)[0]       # the six lines, before the pointer
    lines = [ln for ln in re.split(r"<br\s*/?>", before) if _flat(ln)]
    assert len(lines) == 6, f"expected 6 short count lines, got {len(lines)}: {_flat(before)}"


def test_appendix_j_prints_one_counter_per_line(dense):
    """Defect 9, annex side: Appendix J's cell was one comma-joined k=v wall in mono."""
    annex = _section(render_annex(dense), "annex-j")
    row = re.search(r"<tr><td>ports</td>.*?</tr>", annex, re.S).group(0)
    cell = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)[2]
    parts = [p for p in re.split(r"<br\s*/?>", cell) if _flat(p)]
    assert len(parts) >= 10, f"Appendix J still joins the counters: {_flat(cell)[:120]}"
    for part in parts:
        assert "," not in _flat(part), f"more than one counter on a line: {_flat(part)}"


def test_the_two_sixteens_name_their_sets(dense):
    """Defect 8: "13 of 16 devices that need attention" and "Left alone on purpose 16" read as one set."""
    assert dense["plan"]["reach"]["line"] == (
        "The first 6 fixes reach 13 of the 16 devices with an open problem")
    panel = _section(render_main(dense), "network").split("Left alone on purpose", 1)[1]
    assert "16 fragile devices, port-listed only" in _flat(panel.split("</h3>", 1)[0] + panel[:200])


# --- SF6/SF7: page 2's fragile counts name their units and are stated once (real-report QA) -----

def test_each_fragile_count_on_page_2_names_its_unit(mixed):
    """SF6: page 2 showed a wholly fragile-device count beside a sentence counting fragile devices
    with a different meaning, both under the words "fragile"/"left alone". The figure now names each
    count: wholly fragile devices (every address left alone) vs devices with a fragile address that
    are not wholly fragile. RED on 5049770b, where neither count said which set it counted."""
    assert (mixed["kpis"]["fragile"], mixed["kpis"]["partly_fragile"]) == (4, 3)
    glance = next(g for g in mixed["glance"] if g["key"] == "fragile")
    assert glance["value"] == 4                                    # wholly fragile devices
    assert "4 wholly fragile devices (every address left alone)" in glance["means"]
    assert ("3 more devices have a fragile address but are not wholly fragile; the fragile rule "
            "did not hold back their other addresses.") in glance["means"]
    assert "4 of" not in glance["means"]                           # never left as a bare share
    assert "3 fragile" not in glance["means"]                      # the 3 is never called just "fragile"


def test_the_fragile_share_is_stated_once_on_page_2(mixed):
    """SF7: the "<n> of <m> devices are fragile ... never probed ..." paragraph repeated the
    "Left alone on purpose" figure above it. Page 2 now states the fact once: the figure's wholly
    count and the never-probed claim, with no share sentence beside it. RED on 5049770b, whose page
    2 carried both the figure and the "<n> of <m> ... never probed" paragraph."""
    glance_text = _flat(_section(render_main(mixed), "glance"))
    assert not re.search(r"\b\d+ of \d+ devices (?:is|are) fragile\b", glance_text), glance_text
    assert glance_text.count("never probed for versions") == 1, glance_text
    assert "4 wholly fragile devices (every address left alone)" in glance_text


def test_the_singular_fragile_counts_read_as_one_unit(tmp_path):
    """CHECK 2 input shapes: one wholly fragile device beside one partly fragile device, so both
    sentences read in the singular and the partly count of one is not "more" of nothing; and a
    partly device with no wholly fragile one, where "more" has nothing to be more than."""
    trc.make_site(tmp_path)
    site = load_site(trc.SITE, root=tmp_path)
    two = {**trc.WORKSTATION, "ips": ["192.0.2.9", "192.0.2.7"], "fragile": True}
    ctx = trc.build_ctx(tmp_path / "r", site, over={"inventory.json": [trc.AGENTED, trc.CAMERA, two]})
    assert (ctx["kpis"]["fragile"], ctx["kpis"]["partly_fragile"]) == (1, 1)
    glance = next(g for g in ctx["glance"] if g["key"] == "fragile")
    assert "1 wholly fragile device (every address left alone)" in glance["means"]
    assert ("1 more device has a fragile address but is not wholly fragile; the fragile rule did "
            "not hold back its other address.") in glance["means"]
    one = {**trc.CAMERA, "ips": ["192.0.2.7", "192.0.2.8"]}
    ctx0 = trc.build_ctx(tmp_path / "z", site, over={"inventory.json": [trc.AGENTED, one, trc.WORKSTATION]})
    assert (ctx0["kpis"]["fragile"], ctx0["kpis"]["partly_fragile"]) == (0, 1)
    g0 = next(g for g in ctx0["glance"] if g["key"] == "fragile")
    assert ("1 device has a fragile address but is not wholly fragile; the fragile rule did not "
            "hold back its other address.") in g0["means"]
    assert "more" not in g0["means"]


# --- the print test: the real browser and poppler's word boxes ---------------------------------

class _WordPageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pages = []
        self.page = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)          # HTMLParser lowercases attribute names: xmin, ymin, xmax, ymax
        if tag == "page":
            self.page = {"width": float(a["width"]), "height": float(a["height"]), "words": []}
            self.pages.append(self.page)
        elif tag == "word" and self.page is not None:
            self.page["words"].append(
                (float(a["xmin"]), float(a["ymin"]), float(a["xmax"]), float(a["ymax"]), ""))

    def handle_data(self, data):
        if self.page and self.page["words"] and data.strip():
            x0, y0, x1, y1, text = self.page["words"][-1]
            self.page["words"][-1] = (x0, y0, x1, y1, text + data)


def _word_pages(pdf, first=None, last=None):
    cmd = ["pdftotext", "-bbox"]
    if first is not None:
        cmd += ["-f", str(first)]
    if last is not None:
        cmd += ["-l", str(last)]
    out = subprocess.run(cmd + [str(pdf), "-"], capture_output=True, text=True, check=True).stdout
    parser = _WordPageParser()
    parser.feed(out)
    assert parser.pages, "pdftotext -bbox read no pages"
    return parser.pages


def _overlaps(page, eps=2.0):
    words = page["words"]
    hits = []
    for i, (ax0, ay0, ax1, ay1, at) in enumerate(words):
        for bx0, by0, bx1, by1, bt in words[i + 1:]:
            if (min(ax1, bx1) - max(ax0, bx0) > eps) and (min(ay1, by1) - max(ay0, by0) > eps):
                hits.append((at, bt, (ax0, ay0, ax1, ay1), (bx0, by0, bx1, by1)))
    return hits


@pytest.fixture(scope="module")
def rendered_pdf(tmp_path_factory):
    """The dense fixture printed by the real browser, once for this module's print tests."""
    chrome = find_chrome()
    if not chrome:
        pytest.skip("no Chrome on this machine (find_chrome() is None): the print layout test needs "
                    "one, so this half skips; set CHROME_PATH to a chrome/chromium")
    if not shutil.which("pdftotext"):
        pytest.skip("no pdftotext (poppler) on this machine to read the PDF's word boxes")
    tmp = tmp_path_factory.mktemp("pdf-layout")
    ctx = _dense_run(tmp)
    html = tmp / "report.html"
    html.write_text(render_main(ctx), encoding="utf-8")
    pdf = tmp / "report.pdf"
    render_pdf(html, pdf, chrome=chrome)
    return pdf


def test_the_fixture_fills_more_than_the_nominal_eight_pages(rendered_pdf):
    pages = _word_pages(rendered_pdf)
    assert len(pages) >= 12, f"the dense fixture printed only {len(pages)} pages"


def test_no_two_words_overlap_on_the_cover_or_the_glance_page(rendered_pdf):
    """Defect 1: the cover's TOC and sevbox printed ON TOP of page 2's headline."""
    for number, page in enumerate(_word_pages(rendered_pdf, 1, 2), 1):
        hits = _overlaps(page, eps=2.0)
        assert not hits, (
            f"page {number}: {len(hits)} overlapping word boxes, first: "
            f"{hits[0][0]!r} over {hits[0][1]!r} at {tuple(round(v, 1) for v in hits[0][2])} / "
            f"{tuple(round(v, 1) for v in hits[0][3])}")


def test_no_text_starts_left_of_the_page_margin_on_pages_one_and_two(rendered_pdf):
    """Defect 2: the stray count line printed from x=0, left of the 16mm margin."""
    for number, page in enumerate(_word_pages(rendered_pdf, 1, 2), 1):
        left = [w for w in page["words"] if w[0] < MARGIN - 2]
        assert not left, (
            f"page {number}: {len(left)} words start left of the 16mm margin, first: "
            f"{left[0][4]!r} at x={left[0][0]:.1f}pt")


def test_page_one_has_its_running_footer_and_page_two_its_header(rendered_pdf):
    """Defect 3: the cover page had no footer; the glance page had no running header."""
    first = subprocess.run(["pdftotext", "-f", "1", "-l", "1", str(rendered_pdf), "-"],
                           capture_output=True, text=True, check=True).stdout
    second = subprocess.run(["pdftotext", "-f", "2", "-l", "2", str(rendered_pdf), "-"],
                            capture_output=True, text=True, check=True).stdout
    assert "Page 1 of" in first, "page 1 (the cover) has no running footer"
    assert "site lab" in second, "page 2 has no running header"
    assert "Page 2 of" in second


def _page_text(page):
    return " ".join(w[4] for w in page["words"])


# --- the QA-card additions (real-report QA, pen 5 Dec 21:07) --------------------------------

def test_the_worst_matches_heading_keeps_its_cve_table(dense_page, rendered_pdf):
    """Review finding 1: defect 4 (a heading left alone at a page foot) had no test; reverting the
    .keep wrapper failed nothing. The fixture's CVE table is short enough to sit whole on one page,
    so every row it prints must be on the page that carries "The worst matches". On base the
    heading shared its page with only the first two rows (CVE-3009, CVE-3008) and the table ran on."""
    cves = re.findall(r'<td class="mono">(CVE-\d{4}-\d+)</td>', _section(dense_page, "cves"))
    assert len(cves) >= 4, "the fixture printed no CVE table"
    texts = [_page_text(page) for page in _word_pages(rendered_pdf)]
    heading = [i for i, text in enumerate(texts) if "the worst matches" in text.lower()]
    assert len(heading) == 1, f"'The worst matches' is on {len(heading)} pages"
    on_page = set(re.findall(r"CVE-\d{4}-\d+", texts[heading[0]]))
    missing = [cve for cve in cves if cve not in on_page]
    assert not missing, (
        f"the CVE table ran past 'The worst matches': {missing} are on a later page")


def test_every_page_with_a_table_row_repeats_its_column_header(rendered_pdf):
    """Review finding 2: defect 5 was pinned only as "<thead> exists"; that cannot see a regression
    to display:block or a wrapper that stops the header repeating. Read the printed pages instead.
    A findings-table row names its rule id; the fragile table is the last table before section 6,
    and its rows carry the why (judged by the scanner / listed by the site)."""
    texts = [_page_text(page).lower() for page in _word_pages(rendered_pdf)]
    rules = ("smb-unsigned", "no-agent", "web-panel", "telnet-open", "snmp-default", "tls-legacy",
             "ssh-password", "printer-ipp")
    finding_pages = [i for i, text in enumerate(texts) if any(rule in text for rule in rules)]
    assert finding_pages, "no findings-table row was printed"
    for i in finding_pages:
        for word in ("problem", "level", "where", "what to do"):
            assert word in texts[i], (
                f"page {i + 1} carries a finding row but not the column header word {word!r}")
    # the fragile table: from the panel caption to section 6
    start = max(i for i, text in enumerate(texts) if "found and port-listed only" in text)
    end = next(i for i in range(start, len(texts)) if "changes and monitoring" in texts[i])
    fragile_pages = [i for i in range(start, end)
                     if re.search(r"\bcam\d\d\b", texts[i])
                     and ("judged fragile by the scanner" in texts[i]
                          or "listed fragile by this site" in texts[i])]
    assert fragile_pages, "no fragile-table row was printed"
    for i in fragile_pages:
        assert "why it was left alone" in texts[i], (
            f"page {i + 1} carries a fragile-table row but not its column header")


def test_the_last_page_is_not_the_sign_off_alone(rendered_pdf):
    """Review finding 3: the sign-off could move alone to the last page. [J] This is fixture-
    dependent: the sign-off keeps break-inside:avoid, so a different report length can still strand
    it; this fixture's method section is long enough that it does not. The sign-off plus the running
    header and footer is ~42 words, so a word count alone does not catch it on base: also require a
    line of the report's own content (the generated line or the fragile-counts block) on that page."""
    last = _page_text(_word_pages(rendered_pdf)[-1])
    assert "sign-off" in last.lower()
    content = [marker for marker in ("Generated ", "What the fragile counts mean",
                                     "The exact tools this run called")
               if marker.lower() in last.lower()]
    assert content, "the last page holds nothing but the sign-off and its running furniture"
    assert len(last.split()) > 40, f"the last page holds only {len(last.split())} words"


def test_a_two_address_device_stays_inside_its_address_column(rendered_pdf):
    """Real-report QA MF4: with white-space:nowrap the joined "a, b" address cell overprinted the
    TYPE column. The network table is fixed: Device 16%, Address 19%, Type 33%; the address column
    ends 35% into the 178mm text width, so no address word may cross that x. On base the second
    address (192.0.2.201) ran past it into the Type column."""
    pages = _word_pages(rendered_pdf)
    page = next(page for page in pages
                if any(w[4].startswith("192.0.2.200") for w in page["words"]))
    edge = MARGIN + 0.35 * (210 - 32) * 72 / 25.4          # 16% + 19% of the text width
    address = [w for w in page["words"]
               if w[4].startswith("192.0.2.200") or w[4].startswith("192.0.2.201")]
    assert len(address) >= 2, "the two-address device printed fewer than two address words"
    for x0, y0, x1, y1, text in address:
        assert x1 <= edge + 2, (
            f"the address word {text!r} reaches x={x1:.1f}pt, past the address column's "
            f"{edge:.1f}pt into the Type column")


def test_the_three_points_heading_keeps_its_list(dense, tmp_path):
    """Real-report QA MF5: page 2 ended on 'Three points for the management meeting' with its list
    alone on the next page. The real report had a little more in "What this scan checked"; ten more
    made-up lines reproduce that (at nine the heading and list still fit on page 2; at ten the
    heading strands at its foot and the list starts page 3 without the .keep wrapper). (A Chrome
    render, like the rest of this half.)"""
    chrome, pdftotext = find_chrome(), shutil.which("pdftotext")
    if not chrome:
        pytest.skip("no Chrome on this machine (find_chrome() is None): set CHROME_PATH")
    if not pdftotext:
        pytest.skip("no pdftotext (poppler) on this machine to read the PDF's word boxes")
    ctx = dict(dense)
    ctx["areas"] = {**dense["areas"], "checked": list(dense["areas"]["checked"]) + [
        {"label": f"A check that was run to the end ({i + 1})"} for i in range(10)]}
    html, pdf = tmp_path / "report.html", tmp_path / "report.pdf"
    html.write_text(render_main(ctx), encoding="utf-8")
    render_pdf(html, pdf, chrome=chrome)
    texts = [_page_text(page).lower() for page in _word_pages(pdf)]
    heading = [i for i, text in enumerate(texts)
               if "three points for the management meeting" in text]
    first_point = [i for i, text in enumerate(texts)
                   if "smb signing not required: 4 devices" in text]
    assert heading and first_point, "the fixture printed no management points"
    assert heading[0] == first_point[0], (
        f"'Three points...' is on page {heading[0] + 1} but its list starts page {first_point[0] + 1}")
