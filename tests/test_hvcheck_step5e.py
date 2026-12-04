"""HYPERVISOR-CHECK-30N step 5e (HV-BUILD-LIKELY-30N, plan v4.1 + v4.2): a build read from a confirmed ESXi host's own
answer, found in the KB 316595 build list and below its update line's fixed build, gives a LIKELY row (confidence
'product-build', status 'vulnerable'); anything short of that stays banner-level 'possible' as step 5c built it.
Synthetic tables only (made-up builds, CVE-2099-*, 192.0.2.x); the shipped data waits on R18 (group F, later).
List: /data/agentic/briefs/hvcheck-5e-tests.md."""
import json
import subprocess
from pathlib import Path

import pytest

from scanengine.vulnkb import vmsa
from scanengine.vulnkb.model import BANNER_ONLY, POSSIBLE_STATUSES

from node_timeout import NODE_TIMEOUT
from test_hvcheck_step5c import ESXI, Store, esxi_device, write as write5c
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
LIKELY = ("product-build", "vulnerable")
U1 = {"vmsa": "VMSA-2099-0006", "cve": ["CVE-2099-0061"], "product": "esxi", "branch": "8.0", "line": "8.0 U1",
      "fixed_build": 99000300, "workaround": "none", "source": "made-up test entry", "review": "test fixture"}
U2 = {**U1, "line": "8.0 U2", "fixed_build": 99000600}
NOLINE = {k: v for k, v in U1.items() if k != "line"}
BUILDS = [{"build": 99000200, "branch": "8.0", "line": "8.0 U1", "source": "made-up KB row", "review": "test fixture"},
          {"build": 99000500, "branch": "8.0", "line": "8.0 U2", "source": "made-up KB row", "review": "test fixture"}]


def write(tmp_path, entries, builds=()):
    import yaml
    p = tmp_path / "vmsa_builds.yml"
    p.write_text('source: "test"\n' + yaml.safe_dump({"entries": list(entries), "builds": list(builds)}))
    return p


def table(entries, builds=BUILDS):
    return vmsa.Table(tuple(vmsa._entry(e) for e in entries), [],
                      builds={b["build"]: (b["branch"], b["line"]) for b in builds})


def rows(device, entries, builds=BUILDS, store=None):
    return [r.to_json() for r in vmsa.match([device], table(entries, builds), store or Store())]


def dev(build, **kw):
    return esxi_device(build=str(build), version="8.0.2", **kw)


def kind(r):
    return (r["confidence"], r["status"])


# --- A. table shape: the update line and the KB 316595 build list ------------------------------------------------------

def test_an_entry_with_an_update_line_loads(tmp_path):
    t = vmsa.load(write(tmp_path, [U1]))
    assert t.errors == [] and [(e.vmsa, e.branch, e.line, e.fixed_build) for e in t.entries] == [
        ("VMSA-2099-0006", "8.0", "8.0 U1", 99000300)]


def test_two_lines_of_one_advisory_and_branch_load_apart(tmp_path):
    t = vmsa.load(write(tmp_path, [U1, U2]))
    assert t.errors == [] and sorted(e.line for e in t.entries) == ["8.0 U1", "8.0 U2"]


def test_the_same_advisory_branch_and_line_twice_is_refused(tmp_path):
    t = vmsa.load(write(tmp_path, [U1, {**U1, "fixed_build": 99000400}, U2]))
    assert [e.line for e in t.entries] == ["8.0 U2"] and len(t.errors) == 2


@pytest.mark.parametrize("line", ["7.0 U3", "8.0", "U2", "8.0 update 2", 8.0, ""])
def test_an_entry_whose_line_is_not_on_its_branch_is_refused(tmp_path, line):
    t = vmsa.load(write(tmp_path, [{**U1, "line": line}, U2]))
    assert [e.line for e in t.entries] == ["8.0 U2"] and len(t.errors) == 1


def test_a_builds_row_loads_build_to_line(tmp_path):
    t = vmsa.load(write(tmp_path, [U1], BUILDS))
    assert t.errors == [] and t.builds == {99000200: ("8.0", "8.0 U1"), 99000500: ("8.0", "8.0 U2")}


def test_the_same_build_listed_twice_is_refused_and_named(tmp_path):
    t = vmsa.load(write(tmp_path, [U1], [*BUILDS, {**BUILDS[0], "line": "8.0 U2"}]))
    assert 99000200 not in t.builds and 99000500 in t.builds
    assert any("99000200" in e for e in t.errors)


@pytest.mark.parametrize("bend", [{"line": "7.0 U3"}, {"branch": "7.0"}, {"build": "99000200"}, {"build": 0},
                                  {"build": True}, {"extra": 1}])
def test_a_builds_row_that_is_not_well_formed_is_refused(tmp_path, bend):
    t = vmsa.load(write(tmp_path, [U1], [{**BUILDS[0], **bend}, BUILDS[1]]))
    assert t.builds == {99000500: ("8.0", "8.0 U2")} and len(t.errors) == 1


@pytest.mark.parametrize("bend", [{"source": ""}, {"review": "pending"}, {"review": "TODO"}])
def test_an_entry_or_builds_row_with_no_source_or_a_pending_review_is_refused(tmp_path, bend):
    t = vmsa.load(write(tmp_path, [{**U1, **bend}, U2], [{**BUILDS[0], **bend}, BUILDS[1]]))
    assert [e.line for e in t.entries] == ["8.0 U2"] and t.builds == {99000500: ("8.0", "8.0 U2")}
    assert len(t.errors) == 2


def test_a_5c_file_with_no_builds_list_still_loads(tmp_path):
    t = vmsa.load(write5c(tmp_path, [NOLINE]))
    assert t.errors == [] and t.builds == {} and t.entries[0].line is None


# --- B. the likely boundary: one test per HV-BUILD-LIKELY condition ----------------------------------------------------

def test_a_confirmed_hostagent_esxi_build_in_the_kb_below_its_lines_fix_gives_a_likely_row():
    (r,) = rows(dev(99000200), [U1, U2])
    assert (r["device"], r["port"], r["cve"], r["source"]) == (ESXI, 443, "CVE-2099-0061", "vmsa")
    assert kind(r) == LIKELY


@pytest.mark.parametrize("build", [99000300, 99000301])
def test_the_same_build_at_or_above_its_lines_fix_gives_none(build):
    builds = [*BUILDS, {**BUILDS[0], "build": build}]
    assert rows(dev(build), [U1, U2], builds) == []


def test_a_build_below_another_lines_fix_only_gives_no_row():
    # 99000500 is on U2 (fixed 99000600: below it, a row); make U2's fix lower so only U1's fix is above the build
    assert rows(dev(99000500), [{**U1, "fixed_build": 99000900}, {**U2, "fixed_build": 99000400}]) == []


@pytest.mark.parametrize("verdict", ["reading", "unclear", "kept", None])
def test_a_verdict_that_is_not_confirmed_gives_no_row(verdict):
    assert rows(dev(99000200, verdict=verdict), [U1, U2]) == []


@pytest.mark.parametrize("api", ["VirtualCenter", None, ""])
def test_an_api_type_other_than_hostagent_gives_no_row(api):
    d = dev(99000200)
    d["hypervisor"]["product"]["api_type"] = api
    assert rows(d, [U1, U2]) == []


@pytest.mark.parametrize("line,likely", [("embeddedEsx", True), ("esx", True), ("esxio", True), ("vpx", False),
                                         ("ws", False), (None, False)])
def test_only_an_esxi_product_line_gives_a_likely_row(line, likely):
    got = rows(dev(99000200, line=line), [U1, U2])
    assert [kind(r) for r in got] == ([LIKELY] if likely else [])


@pytest.mark.parametrize("build", ["", "99000200a", "-1", None])
def test_a_version_without_a_clean_build_gives_no_row(build):
    d = dev(99000200)
    d["hypervisor"]["product"]["build"] = build
    assert rows(d, [U1, U2]) == []


def test_an_nmap_banner_version_alone_gives_no_vmsa_row():
    d = {"id": ESXI, "ips": [ESXI], "hypervisor": None,
         "ports": [{"port": 443, "proto": "tcp", "product": "VMware ESXi", "version": "8.0.2 build-99000200"}]}
    assert rows(d, [U1, U2]) == []


def test_a_kb_build_on_another_branch_than_the_hosts_version_is_not_trusted():
    # the host says 8.0.2; the build list puts its build on 7.0: treated as missing from the list (group C), not likely
    builds = [{**BUILDS[0], "branch": "7.0", "line": "7.0 U3"}, BUILDS[1]]
    assert all(kind(r) != LIKELY for r in rows(dev(99000200), [U1, U2], builds))


def test_an_entry_with_no_line_stays_possible_even_for_a_listed_build():
    (r,) = rows(dev(99000200), [NOLINE])
    assert kind(r) == ("banner", BANNER_ONLY)


# --- C. builds missing from KB 316595: possible, flagged only below the branch's lowest fix ----------------------------

def test_a_build_missing_from_the_kb_below_the_branchs_lowest_fix_gives_a_possible_row():
    (r,) = rows(dev(99000100), [U1, U2])
    assert kind(r) == ("banner", BANNER_ONLY)


@pytest.mark.parametrize("build", [99000300, 99000450, 99000700])
def test_a_build_missing_from_the_kb_at_or_above_the_branchs_lowest_fix_gives_none(build):
    assert rows(dev(build), [U1, U2]) == []


def test_a_possible_row_from_a_missing_build_says_why():
    (r,) = rows(dev(99000100), [U1, U2])
    assert r["note"] == ("VMSA-2099-0006: build 99000100 is not in the build list; it is below the lowest fixed build "
                         "99000300 for ESXi 8.0")


# --- D. tier, severity and KEV: the engine's likely rules, no cap and no lift ------------------------------------------

PB_ROW = {"device": ESXI, "port": 443, "cve": "CVE-2099-0061", "source": "vmsa", "confidence": "product-build",
          "status": "vulnerable", "cvss": 9.8, "kev": True, "epss": None}


def test_tier_reads_a_product_build_row_as_likely():
    from scanengine.report_vulns import tier
    assert PB_ROW["confidence"] not in ("distro", "authenticated", "banner")
    assert PB_ROW["status"] not in POSSIBLE_STATUSES
    assert tier(PB_ROW) == "likely"


def _tier_of_js(row):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    path, env = NODE
    js = (f"import {{ tierOf }} from '{REPO / 'app/static/ui/catalog.js'}';"
          f"console.log(tierOf({json.dumps(row)}));")
    return subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True,
                          check=True, timeout=NODE_TIMEOUT).stdout.strip()


@needs_node
def test_the_console_tier_of_agrees_on_a_product_build_row():
    assert _tier_of_js(PB_ROW) == "likely"
    assert _tier_of_js({**PB_ROW, "confidence": "banner", "status": BANNER_ONLY}) == "possible"


@needs_node
def test_a_likely_row_from_the_match_reads_likely_in_both_tiers():
    from scanengine.report_vulns import tier
    (r,) = rows(dev(99000200), [U1, U2])
    assert tier(r) == "likely" and _tier_of_js(r) == "likely"


@pytest.mark.parametrize("cvss,band", [(9.8, "critical"), (7.5, "high"), (5.0, "medium"), (None, "unknown")])
def test_a_likely_row_keeps_its_cvss_band(cvss, band):
    from scanengine.report_vulns import band as band_of
    (r,) = rows(dev(99000200), [U1, U2], store=Store(cvss={} if cvss is None else {"CVE-2099-0061": cvss}))
    assert r["cvss"] == cvss and band_of(r["cvss"]) == band


def test_a_likely_kev_row_is_listed_as_kev_from_the_kb_only():
    (r,) = rows(dev(99000200), [U1, U2], store=Store(kev={"CVE-2099-0061"}))
    assert r["kev"] is True and kind(r) == LIKELY
    (r,) = rows(dev(99000200), [U1, U2])
    assert r["kev"] is False


@needs_node
def test_a_possible_row_from_a_missing_build_stays_possible_in_both_tiers():
    from scanengine.report_vulns import tier
    (r,) = rows(dev(99000100), [U1, U2], store=Store(kev={"CVE-2099-0061"}, cvss={"CVE-2099-0061": 9.8}))
    assert tier(r) == "possible" and _tier_of_js(r) == "possible"


# --- E. merge and counting ---------------------------------------------------------------------------------------------

def test_one_device_and_cve_gives_one_row_and_likely_wins():
    got = rows(dev(99000200), [U1, U2, {**NOLINE, "vmsa": "VMSA-2099-0007", "fixed_build": 99000900}])
    assert [(r["cve"], kind(r)) for r in got] == [("CVE-2099-0061", LIKELY)]
    assert "VMSA-2099-0006" in got[0]["note"]


def test_merge_never_revives_a_ruled_out_cve_for_a_likely_row():
    from scanengine import vulns
    hv = vmsa.match([dev(99000200)], table([U1, U2]), Store())
    ruled = [type("R", (), {"device": ESXI, "port": 443, "cve": "CVE-2099-0061"})()]
    merged, added = vulns.merge_vmsa([], ruled, hv)
    assert merged == [] and added == 0


def test_the_vulns_step_counts_likely_vmsa_rows_apart(tmp_path, monkeypatch):
    from scanengine import vulns
    monkeypatch.setattr(vmsa, "VMSA_FILE", write(tmp_path, [U1, U2], BUILDS))
    got, refused = vulns.vmsa_rows([dev(99000200)], Store())
    assert [(r.cve, r.confidence) for r in got] == [("CVE-2099-0061", "product-build")] and refused == 0
    assert vulns.vmsa_counts(2, 1, likely=1) == {"vmsa_rows": 2, "vmsa_likely": 1, "vmsa_refused": 1}
    assert vulns.vmsa_counts(1, 0, likely=0) == {"vmsa_rows": 1}


def test_the_slp_workaround_note_rides_on_a_likely_row_too():
    (r,) = rows(dev(99000200), [{**U1, "workaround": "disable SLP"}, U2])
    assert kind(r) == LIKELY and r["note"].endswith("; workaround may be in place: 427 not seen open")


def test_the_likely_row_note_shows_the_build_and_its_line():
    (r,) = rows(dev(99000200), [U1, U2])
    assert r["note"] == "VMSA-2099-0006: build 99000200 (ESXi 8.0 U1) is below the fixed build 99000300"
