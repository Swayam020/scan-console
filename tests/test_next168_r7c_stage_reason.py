"""NEXT 168 r7c (pen DECIDE-NIGHT-30N item 9, NIT-A of review 61261c7f; pen 1 Dec "(i)"): no stage's own reason reaches the
LAN-served main report. A StageState.reason is the engine's text for the analyst (tool names, exit codes, paths, a SIEM client's
exception text): the main report says page 2's plain per-state sentence (area_words.PLAIN_REASON) instead, and the raw reason is
kept for the loopback-only annex's stage record. Page 4 and page 2 never disagree: a vulnerability step that ended partial with
its results read shows them under "Partly checked", and every other not-done case says page 2's own plain why.

Fixture addresses are RFC 5737 only."""
import re
import shutil
import subprocess
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_report_context as t                                       # noqa: E402

from scanengine.area_words import PLAIN_REASON                         # noqa: E402
from scanengine.report import build_context, render_annex, render_main  # noqa: E402
from scanengine.run import StageState                                  # noqa: E402
from scanengine.site import load_site                                  # noqa: E402
from scanengine.stages import StageContext                             # noqa: E402
from scanengine.stages import wazuh as wazuh_stage                     # noqa: E402
from scanengine.wazuh import WazuhError                                # noqa: E402

SENT = "SENTINELREASON"
PARTLY_LINE = ("Partly checked: part of the network could not be checked in this step, so these results may leave some out. "
               "Section 7 lists what each step of the scan did.")
STATES = ("done", "partial", "failed", "skipped", "stopped", "running")
SCAN_STAGES = ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "wazuh", "vulns", "analyse")
VROW = {"device": "192.0.2.10", "port": 22, "cve": "CVE-2024-6387", "cvss": 8.1, "severity": "high", "confidence": "distro",
        "product": "OpenSSH", "version": "8.9p1", "kev": False, "epss": 0.5}


def text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def section(page: str, sid: str) -> str:
    m = re.search(rf'<section class="page" id="{sid}">(.*?)</section>', page, re.S)
    assert m, sid
    return text(m.group(1))


def wazuh_exc_reason(tmp_path: Path) -> str:
    """The wazuh stage's own reason when its SIEM client raises: str(exc), which can name the manager."""
    class Raising:
        def agents(self):
            raise WazuhError(f"{SENT}-wazuh-exc https://siem.example.com:55000/agents refused")
    ctx = StageContext(run_dir=tmp_path, target_range=t.RANGE, scope=None, guard=None, profile={}, local_ips=set(),
                       read_neigh=lambda: "", started="2026-11-12T14:00:00+05:30", scanner_ip="192.0.2.2",
                       config_dir=tmp_path, siem=Raising())
    got = wazuh_stage.run(ctx)
    assert got.state == "failed" and SENT in got.reason          # the path is real: the raw text is what reaches run.json
    return got.reason


def sentinel_dir(tmp_path: Path, state: str, *, analyst_junk: bool = False, vulns_file: bool = True) -> Path:
    stages = {n: StageState(state=state, reason=f"{SENT}-{n}-{state}") for n in SCAN_STAGES}
    stages["versions"] = StageState(state=state, reason=f"{SENT}-versions-{state}",
                                    counts={"failed": [{"ip": "192.0.2.10", "reason": f"{SENT}-host-{state}"}]})
    stages["ports"] = StageState(state=state, reason=f"{SENT}-ports-{state}",
                                 counts={"failed_groups": [{"group": 1, "hosts": ["192.0.2.11"],
                                                            "reason": f"{SENT}-group-{state}"}]})
    stages["wazuh"] = StageState(state="failed", reason=wazuh_exc_reason(tmp_path))
    stages["analyst"] = StageState(state="failed", reason=f"{SENT}-analyst-{state}")
    art = dict(t.FULL)
    if vulns_file:
        art["vulns.json"] = {"vulns": [VROW], "ruled_out": []}
    t.make_site(tmp_path)
    run = t.plant(tmp_path, stages=stages, artefacts=art)
    if analyst_junk:
        (run / "analyst.json").write_text(f'{{"{SENT}-analyst-junk": ', encoding="utf-8")
    return run


def sentinel_run(tmp_path: Path, state: str, **kw):
    return build_context(sentinel_dir(tmp_path, state, **kw), load_site(t.SITE, root=tmp_path), t.NOW)


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("vulns_file", [True, False])
def test_no_stage_reason_reaches_the_main_report(tmp_path, state, vulns_file):
    ctx = sentinel_run(tmp_path, state, vulns_file=vulns_file)
    page = render_main(ctx)
    assert SENT not in page and SENT not in text(page)
    assert "siem.example.com" not in page
    assert str(tmp_path) not in page                              # no run-folder path either


def test_an_unreadable_analyst_note_says_so_plainly_on_the_main_report(tmp_path):
    ctx = sentinel_run(tmp_path, "done", analyst_junk=True)
    raw = ctx["method"]["analyst"]["why_not"]                     # the parser's own text, with the run folder's path in it
    assert "analyst.json" in raw and str(tmp_path) in raw
    page = render_main(ctx)
    assert SENT not in page and str(tmp_path) not in page and "analyst.json" not in text(page)
    assert "No analyst notes in this report: the analyst's notes could not be read." in text(page)


def test_a_failed_analyst_stage_says_page_twos_sentence(tmp_path):
    page = text(render_main(sentinel_run(tmp_path, "done")))
    assert f"No analyst notes in this report: {PLAIN_REASON['failed'][0].lower()}{PLAIN_REASON['failed'][1:-1]}." in page


def test_section_seven_says_the_plain_sentence_per_stage(tmp_path):
    page = render_main(sentinel_run(tmp_path, "partial"))
    m = re.search(r"<th>Reason</th></tr></thead>\s*<tbody>(.*?)</tbody>", page, re.S)
    assert m
    rows = re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S)
    cells = {re.findall(r"<td>(.*?)</td>", r)[0]: unescape(re.findall(r"<td>(.*?)</td>", r)[-1]) for r in rows}
    assert cells["discover"] == PLAIN_REASON["partial"]
    assert cells["wazuh"] == PLAIN_REASON["failed"]
    method = text(page)
    assert f"Not run to the end: discover — {PLAIN_REASON['partial'][:-1]}; " in method   # NEXT 336: one full stop, at the end
    # scan_gaps keeps the host and the group, never the tool's reason
    assert "Version detection failed on 1 host(s), which show no product or version: 192.0.2.10." in method
    assert "group 1 (192.0.2.11)" in method


def test_a_done_stage_with_a_reason_shows_no_reason_cell_text(tmp_path):
    page = render_main(sentinel_run(tmp_path, "done"))
    m = re.search(r"<th>Reason</th></tr></thead>\s*<tbody>(.*?)</tbody>", page, re.S)
    row = next(r for r in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S) if r.startswith("<td>discover</td>"))
    assert row.endswith("<td>—</td>")


def test_the_annex_keeps_every_raw_reason_for_the_loopback_reader(tmp_path):
    ctx = sentinel_run(tmp_path, "partial", analyst_junk=True)
    annex = text(render_annex(ctx))
    for n in ("discover", "ports", "versions", "smb", "web", "tls", "ssh", "vulns", "analyse"):
        assert f"{SENT}-{n}-partial" in annex, n
    assert f"{SENT}-wazuh-exc" in annex
    assert f"{SENT}-host-partial" in annex and f"{SENT}-group-partial" in annex
    assert "Analyst: analyst output unreadable:" in annex and "Expecting" in annex


# ---- page 4 against page 2 (NIT-A) ------------------------------------------------------------------------------------

def vulns_run(tmp_path: Path, state: str | None, vulns_json):
    stages = dict(t.STAGES)
    if state is not None:
        stages["vulns"] = StageState(state=state, reason=f"{SENT}-vulns-{state}")
    art = dict(t.FULL)
    if vulns_json is not None:
        art["vulns.json"] = vulns_json
    t.make_site(tmp_path)
    run = t.plant(tmp_path, stages=stages, artefacts=art)
    if vulns_json == "JUNK":
        (run / "vulns.json").write_text(t.JUNK, encoding="utf-8")
    return build_context(run, load_site(t.SITE, root=tmp_path), t.NOW)


def page2_vulns(ctx):
    for bucket in ("checked", "partly", "recorded", "not_checked"):
        for row in ctx["areas"][bucket]:
            if row["key"] == "vulns":
                return bucket, row
    raise AssertionError("no vulns row")


CASES = [("partial-rows", "partial", {"vulns": [VROW], "ruled_out": []}),
         ("partial-none", "partial", None),
         ("failed-none", "failed", None),
         ("skipped-none", "skipped", None),
         ("done-rows", "done", {"vulns": [VROW], "ruled_out": []}),
         ("done-junk", "done", "JUNK"),
         ("no-stage", None, None)]


@pytest.mark.parametrize("label,state,vj", CASES, ids=[c[0] for c in CASES])
def test_page_four_agrees_with_page_two(tmp_path, label, state, vj):
    ctx = vulns_run(tmp_path, state, vj if vj != "JUNK" else {"vulns": []})
    if vj == "JUNK":
        ctx = vulns_run(tmp_path / "j", state, "JUNK")
    page = render_main(ctx)
    p4 = section(page, "cves")
    bucket, row = page2_vulns(ctx)
    assert SENT not in p4
    if bucket == "checked":
        assert "Not checked in this run" not in p4 and "Partly checked" not in p4
        assert "CVE-2024-6387" in p4
    elif bucket == "partly":
        assert label == "partial-rows"
        assert PARTLY_LINE in p4
        assert "CVE-2024-6387" in p4                                 # the results the run did record are shown
        assert "Not checked in this run" not in p4 and "not looked up" not in p4
    else:
        assert "Not checked in this run." in p4
        assert f"{row['why']} Section 7 lists what each step of the scan did." in p4
        assert "Partly checked" not in p4 and "CVE-2024-6387" not in p4


def test_partial_rows_is_page_two_partly(tmp_path):
    ctx = vulns_run(tmp_path, "partial", {"vulns": [VROW], "ruled_out": []})
    assert page2_vulns(ctx)[0] == "partly"
    page = render_main(ctx)
    assert "partly checked" in section(page, "glance").lower()          # page 2 says it ...
    assert PARTLY_LINE in section(page, "cves")                          # ... and page 4 says the same


# ---- the printed main report (by hand: CHROME_PATH; suite.sh sets none yet, NEXT 304) ----------------------------------

def test_the_printed_main_report_carries_no_stage_reason(tmp_path):
    from scanengine import report
    from test_report_v2_print import _tool
    chrome = _tool("Chrome", report.find_chrome)
    pdftotext = _tool("pdftotext", lambda: shutil.which("pdftotext"))
    run_dir = sentinel_dir(tmp_path, "partial", analyst_junk=True)
    # the printed copy is the main report alone (generate's first file)
    _, pdf = report.generate(run_dir, load_site(t.SITE, root=tmp_path), t.NOW, chrome=chrome)
    out = subprocess.run([pdftotext, "-layout", str(pdf), "-"], capture_output=True, text=True, timeout=60, check=True).stdout
    assert "Known vulnerabilities" in out
    assert SENT not in out and "siem.example.com" not in out and "analyst.json" not in out
