"""NEXT 168 R4 (PLAN §9b (c), the hard gate before R8): v2's method page carries v1's "Devices that looked like a
hypervisor" block word for word, plus the two hypervisor limit lines from briefs/hv-report-lines.md (ui-4, pen's
answers 30 Nov): L1, the hypervisors the scanner cannot recognise, on a run whose ports stage ended done or partial
(r4c, pen DECIDE-NIGHT-30N item 7), its ports
generated from the signatures the run recorded (run.json `hypervisor_signatures`); L2, a hypervisor that hides its
markers, only when the safe check cleared a device. Test data: 192.0.2.x only."""
import json
import re
from html import unescape
from pathlib import Path

import pytest
from test_hvcheck_step5d import ESXI, HV_DEV, HV_IP, hv
from test_report_context import DEVICES, NOW, SITE, STAGES, make_site, plant, run_files

from scanengine import hvread, hvwords, rules
from scanengine.report import build_context, render_annex, render_main
from scanengine.run import StageState
from scanengine.site import load_site

REPO = Path(__file__).resolve().parents[1]
L1_TAIL = ("A hypervisor whose management ports are filtered or moved, and other hypervisors (for example Hyper-V, "
           "XCP-ng, Nutanix, KVM), are not recognised, so they were probed like any server. If your network has one, "
           "add its address to the site's fragile list (scope.fragile in the site folder) and the scanner will "
           "leave it alone.")
L1 = ("The scanner recognises a hypervisor by its management ports: VMware ESXi (902 with 443, or 427 with 443), "
      "vCenter (5480) and Proxmox VE (8006). " + L1_TAIL)
L1_SHORT = "The scanner recognises a hypervisor by its management ports (this run did not record which ones). " + L1_TAIL
L2 = ("The safe check clears a device only when its answer shows no sign of a hypervisor. A hypervisor set up to hide "
      "those signs (for example a company certificate and a management page that gives a plain 'not found') can be "
      "cleared, and then it gets the normal checks. The version scan that follows looks for the same signs again and "
      "puts the device back if it finds any.")


def _sec(page, sid):
    m = re.search(rf'<section[^>]*id="{sid}"[^>]*>(.*?)</section>', page, re.S)
    return m.group(1) if m else ""


def _text(fragment):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment or "")).split())


def _recorded():
    return hvread.signature_record(rules.load(REPO / "config" / "rules.yml"))


def _run(tmp_path, devices, signatures="rules", stages=None):
    make_site(tmp_path)
    run_dir = plant(tmp_path, stages=STAGES if stages is None else stages,
                    artefacts=run_files({"inventory.json": devices}))
    raw = json.loads((run_dir / "run.json").read_text())
    raw["hypervisor_signatures"] = _recorded() if signatures == "rules" else signatures
    (run_dir / "run.json").write_text(json.dumps(raw))
    return build_context(run_dir, load_site(SITE, root=tmp_path), NOW)


def _method(ctx):
    return _text(_sec(render_main(ctx), "method"))


def test_the_v1_block_is_on_the_method_page_word_for_word(tmp_path):
    page = render_main(_run(tmp_path, [*DEVICES, HV_DEV]))
    method = _sec(page, "method")
    assert "<h3>Devices that looked like a hypervisor</h3>" in method
    assert "<thead><tr><th>Address</th><th>Verdict</th><th>What the scan did</th></tr></thead>" in method
    assert f'<td class="mono">{HV_IP}</td><td>Confirmed</td>' in method
    assert "got a safe check first (1 device): 1 was confirmed" in _text(method)


def test_no_candidate_no_block(tmp_path):
    ctx = _run(tmp_path, DEVICES)
    assert ctx["method"]["hypervisor"] is None
    assert "Devices that looked like a hypervisor" not in render_main(ctx) + render_annex(ctx)


def test_l1_names_the_ports_the_run_recorded(tmp_path):
    assert L1 in _method(_run(tmp_path, DEVICES))


def test_l1_is_generated_from_the_record_never_typed(tmp_path):
    rec = _recorded()
    rec["hypervisor-proxmox"] = {"ports_any": [8006, 8007]}
    rec.pop("hypervisor-vcenter")
    got = _method(_run(tmp_path, DEVICES, signatures=rec))
    assert ("The scanner recognises a hypervisor by its management ports: VMware ESXi (902 with 443, or 427 with 443) "
            "and Proxmox VE (8006 or 8007). ") in got


def test_every_built_in_signature_has_a_name_in_the_line():
    assert set(hvwords.SIGNATURE_NAMES) == set(hvread.HYPERVISOR_SIGNATURES)
    assert set(_recorded()) == set(hvread.HYPERVISOR_SIGNATURES)     # the rules file holds every one


def test_l1_says_the_short_sentence_when_the_run_recorded_none_or_a_bad_record(tmp_path):
    assert L1_SHORT in _method(_run(tmp_path, DEVICES, signatures=None))
    assert L1_SHORT in _method(_run(tmp_path / "b", DEVICES, signatures={"hypervisor-proxmox": {"ports_any": []}}))


def test_l1_is_not_shown_without_a_ports_stage(tmp_path):
    stages = {k: v for k, v in STAGES.items() if k != "ports"}
    got = _method(_run(tmp_path, DEVICES, stages=stages))
    assert "recognises a hypervisor" not in got


def test_l2_only_when_a_device_was_cleared(tmp_path):
    assert L2 not in _method(_run(tmp_path, [*DEVICES, HV_DEV]))
    cleared = {**HV_DEV, "hypervisor": hv("cleared", "negative")}
    assert L2 in _method(_run(tmp_path / "b", [*DEVICES, cleared]))
    kept = {**HV_DEV, "hypervisor": hv("kept", "unsure", product=ESXI)}
    assert L2 not in _method(_run(tmp_path / "c", [*DEVICES, kept]))


def test_the_lines_come_after_the_block_and_before_the_gaps(tmp_path):
    cleared = {**HV_DEV, "hypervisor": hv("cleared", "negative")}
    got = _method(_run(tmp_path, [*DEVICES, cleared]))
    assert got.index("Devices that looked like a hypervisor") < got.index("The scanner recognises") < got.index(L2[:40])


def test_a_signature_without_a_name_says_the_short_sentence_never_a_raw_id():
    got = hvwords.missed_line({"hypervisor-esxi-auth": {"ports_all": [902, 443]}, "hypervisor-new": {"ports_any": [9]}})
    assert got == L1_SHORT and "hypervisor-new" not in got


# --- r4b (review 0f234df5) -----------------------------------------------------------------------------------------
def test_r4b_nit4_the_template_holds_v1s_block_unchanged():
    v1 = (REPO / "tests" / "fixtures" / "report-v1.html").read_text()
    block = re.search(r"\{% set hvm = method\.hypervisor %\}.*?</table>\n\{% endif %\}\n", v1, re.S).group()
    # NEXT 581 (defect 5): the heading and its table sit in one .keep wrapper, so a page break cannot leave the heading
    # alone at the foot of the method page. The wrapper is layout only, so it is taken off before the comparison; v1's
    # words and rows stay the pin.
    tmpl = (REPO / "scanengine" / "templates" / "report-main.html").read_text()
    tmpl = tmpl.replace('<div class="keep"><h3>Devices that looked like a hypervisor</h3>',
                        '<h3>Devices that looked like a hypervisor</h3>')
    tmpl = tmpl.replace("</tbody>\n</table></div>\n{% endif %}\n{% set hvl",
                        "</tbody>\n</table>\n{% endif %}\n{% set hvl")
    assert block in tmpl


def test_r4b_nit3_three_ports_repeats_and_alternatives_read_as_words():
    got = hvwords.missed_line({"hypervisor-esxi-auth": {"ports_all": [902, 443, 80]},
                               "hypervisor-esxi-slp": {"ports_any": [427, 427]},
                               "hypervisor-proxmox": {"ports_any": [8006, 8007, 8008]}})
    assert got.startswith("The scanner recognises a hypervisor by its management ports: VMware ESXi (902 with 443 and "
                          "80, or 427) and Proxmox VE (8006, 8007 or 8008). ")


@pytest.mark.parametrize("state", ["done", "partial"])
def test_r4c_l1_shows_when_the_ports_stage_ran(tmp_path, state):
    stages = {**STAGES, "ports": StageState(state=state)}
    assert L1 in _method(_run(tmp_path, DEVICES, stages=stages))


@pytest.mark.parametrize("state", ["failed", "queued", "skipped", "running", "stopped"])
def test_r4c_l1_is_not_shown_when_the_ports_stage_did_not_run(tmp_path, state):
    # pen DECIDE-NIGHT-30N item 7 (review r4 NIT-2): the hypervisor hand-off runs only after ports ended done or partial
    # (pipeline.py:311); otherwise no hypervisor check ran, and a line on its limits would say it did
    stages = {**STAGES, "ports": StageState(state=state)}
    assert "recognises a hypervisor" not in _method(_run(tmp_path, DEVICES, stages=stages))


# --- R4 pen read (7e25014b): an odd record never raises, it names no port -------------------------------------------
@pytest.mark.parametrize("when", [{"ports_all": [902, 443], "ports_any": [427]}, {}, {"ports_some": [443]},
                                  {"ports_any": "443"}, {"ports_any": [True]}, {"ports_any": [0]}, "443", None])
def test_pen_r4_an_odd_when_says_the_short_sentence_never_raises(when):
    assert hvwords.missed_line({"hypervisor-esxi-auth": {"ports_all": [902, 443]}, "hypervisor-proxmox": when}) == L1_SHORT
