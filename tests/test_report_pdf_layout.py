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
    assert "16 fragile devices, never probed" in _flat(panel.split("</h3>", 1)[0] + panel[:200])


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
