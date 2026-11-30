"""NEXT 168 R7 (PLAN §6 items 7 and 9): the render kit on a whole report. The v2 main report and its annex, printed by a real
Chrome through report.generate() from a fixture run, embed every font as CID TrueType and none as Type 3 (step 1 checked
a sample page only); and the report stage gets a time estimate, so the console's progress and the run page say how long
the print should take. The estimate is measured (MEASURED below: generate() with main + annex PDFs on the VM, under an office scan's
and other suites' load). Documentation ranges only."""
import json
import shutil
import subprocess

import pytest
from test_pipeline import _report_stage_run
from test_report_context import NOW, SITE, make_site, plant
from test_report_v2_print import _tool

from scanengine import estimate, report
from scanengine.intensity import DEFAULT_INTENSITY
from scanengine.site import load_site

I = DEFAULT_INTENSITY            # the print does not depend on scan intensity


def _est(counts):
    return estimate.estimate("report", counts, I)


# every generate() (main + annex PDFs) measured on the VM, 30 Nov-1 Dec, office scan and suites around (briefs/next168/r7)
MEASURED = {3: [3.46, 3.39, 3.57, 4.72, 5.6, 4.89, 3.45, 9.47], 64: [5.07], 256: [6.56, 5.87, 6.1, 10.95, 8.34, 7.34, 8.88, 9.02],
            500: [8.2], 1000: [13.28, 15.85, 17.71, 19.65]}


@pytest.mark.parametrize("devices", sorted(MEASURED))
def test_the_report_estimate_is_above_the_typical_print_and_no_measured_print_is_flagged(devices):
    runs = sorted(MEASURED[devices])
    assert _est({"devices": devices}) >= runs[len(runs) // 2]                     # at or above the median print
    assert not any(estimate.over_twice(_est({"devices": devices}), round(s)) for s in runs)   # none reads as slow
    assert _est({"devices": devices}) <= 2 * runs[0] + 6                         # not padded past use


def test_the_report_estimate_is_the_model_and_grows_with_devices():
    assert _est({"devices": 0}) == estimate.REPORT_S_BASE
    assert _est({"devices": 1000}) == round(estimate.REPORT_S_BASE + 1000 * estimate.REPORT_S_PER_DEVICE)
    assert _est({"devices": 1000}) > _est({"devices": 10})


@pytest.mark.parametrize("counts", [{}, {"devices": None}, {"devices": -1}, {"devices": True}, {"devices": "9"}])
def test_no_device_count_no_report_estimate(counts):
    assert _est(counts) is None


def test_the_report_stage_records_its_estimate_from_the_inventory(tmp_path, monkeypatch):
    run, finished, _ = _report_stage_run(tmp_path, monkeypatch, lambda run_dir, site, now, chrome=None: (None, None))
    n = len(json.loads((run / "inventory.json").read_text()))
    assert finished.stages["report"].state == "done"
    assert finished.stages["report"].counts == {"estimate_s": _est({"devices": n})}


def test_an_unreadable_inventory_costs_the_estimate_never_the_print(tmp_path, monkeypatch):
    def printer(run_dir, site, now, chrome=None):
        return None, None
    import scanengine.pipeline as pipeline
    real = pipeline._report_estimate
    monkeypatch.setattr(pipeline, "_report_estimate", lambda run_dir, i: (_ for _ in ()).throw(ValueError("odd")))
    run, finished, _ = _report_stage_run(tmp_path, monkeypatch, printer)
    assert finished.stages["report"].state == "done" and "estimate_s" not in (finished.stages["report"].counts or {})
    monkeypatch.setattr(pipeline, "_report_estimate", real)
    (run / "inventory.json").write_text("{not json")
    assert pipeline._report_estimate(run, I) is None


def test_the_printed_report_and_annex_embed_cid_truetype_only(tmp_path):
    chrome = _tool("Chrome", report.find_chrome)
    pdffonts = _tool("pdffonts", lambda: shutil.which("pdffonts"))
    make_site(tmp_path)
    run_dir = plant(tmp_path)
    _, pdf = report.generate(run_dir, load_site(SITE, root=tmp_path), NOW, chrome=chrome)
    for p in (pdf, report.annex_paths(run_dir)[1]):
        out = subprocess.run([pdffonts, str(p)], capture_output=True, text=True, timeout=60, check=True).stdout
        rows = out.splitlines()[2:]
        assert rows and all("CID TrueType" in r for r in rows) and "Type 3" not in out, (p.name, out)


def test_the_running_footer_never_runs_into_the_page_number(tmp_path):
    """R7 look check (briefs/next168/r7): with a marking, a run id and the site's own footer, the left footer ran under
    "Page N of M" ("... Lab Org · SOCPage 2 of 9"). The two margin boxes now split the width, and the left one wraps."""
    import re
    chrome = _tool("Chrome", report.find_chrome)
    pdftotext = _tool("pdftotext", lambda: shutil.which("pdftotext"))
    make_site(tmp_path)
    run_dir = plant(tmp_path)
    _, pdf = report.generate(run_dir, load_site(SITE, root=tmp_path), NOW, chrome=chrome)
    text = subprocess.run([pdftotext, "-layout", str(pdf), "-"], capture_output=True, text=True, timeout=60,
                          check=True).stdout
    assert re.search(r"Page 2 of \d+", text), text[-400:]
    assert not re.search(r"\S ?Page \d+ of \d+", text.replace("  ", "\n")), re.findall(r".{30}Page \d+ of \d+", text)[:3]


def test_r7_look_item3_a_not_checked_vulnerability_page_says_why(tmp_path):
    """ui-reviewer (next168-r7-8cfd38b3) item 3: page 4 with no lookup was a heading alone on a blank page."""
    import re
    from html import unescape
    from scanengine.report import build_context, render_main
    make_site(tmp_path)
    ctx = build_context(plant(tmp_path), load_site(SITE, root=tmp_path), NOW)
    why = next(a["why"] for a in ctx["areas"]["not_checked"] if a["key"] == "vulns")
    page = re.search(r'<section class="page" id="cves">(.*?)</section>', render_main(ctx), re.S)
    text = " ".join(unescape(re.sub(r"<[^>]+>", " ", page.group(1) if page else "")).split())
    assert why and f"Not checked in this run. {why} Section 7 lists what each step of the scan did." in text, text
