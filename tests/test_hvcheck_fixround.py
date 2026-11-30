"""HYPERVISOR-CHECK-30N fix round on 7d987276 (whole-branch safety review: 3 MUST, 3 SHOULD, NITs; the pen's M1 ruling):
M1 the read ships OFF (site.yml `hypervisor_read: true` turns it on); M2 the cleared words and an exact request count;
M3 two backstop whys; S1 a listed build with no entry for its line falls back to the possible floor; S2 merge_vmsa per
the Q2 rule; S3 (a)-(c) test gaps; N2 C0 bytes are garbage; N3 evidence and product strings capped; N4 a device with an
address that had no read is kept at the hand-off.
Synthetic only: RFC 5737 addresses, made-up builds and CVE-2099-* ids; fakes only (no socket opens)."""
import ast
import inspect
import json
from pathlib import Path

import pytest
import yaml

from scanengine import hvread, hvwords, pipeline, vulns
from scanengine.hvread import Answer, Verdict
from scanengine.report import HV_VERDICT_WORDS
from scanengine.site import SiteError, load_site
from scanengine.vulnkb import vmsa
from scanengine.vulnkb.model import BANNER_ONLY, VulnFinding

from test_hvcheck_step2_hvread import _imports, about, ans
from test_hvcheck_step3_handoff import (CLEARED, CONFIRMED, PORTS, TWO_A, TWO_B, HvGuard, dev, hand_off, hv_network,
                                        runs)
from test_hvcheck_step5c import ESXI as ESXI_IP, Store
from test_hvcheck_step5e import BUILDS, U1, U2, dev as esxi, rows, table
from test_report_context import SITE, make_site

ROOT = Path(__file__).resolve().parents[1]
ALL_RAN = {s: "done" for s in hvwords.DEEP}


def hv(verdict, why="", kinds=("vmware",), product=None, **kw):
    out = {"verdict": verdict, "kinds": list(kinds), "why": why, **kw}
    return {**out, "product": product} if product is not None else out


# --- M1: the read is off unless the site turns it on --------------------------------------------------------------------

def _site(tmp_path, extra=None):
    d = make_site(tmp_path)
    if extra is not None:
        cfg = yaml.safe_load((d / "site.yml").read_text())
        (d / "site.yml").write_text(yaml.safe_dump({**cfg, **extra}))
    return load_site(SITE, root=tmp_path)


def test_a_site_says_nothing_and_the_read_is_off(tmp_path):
    assert _site(tmp_path).hypervisor_read is False


@pytest.mark.parametrize("value, on", [(True, True), (False, False), (None, False)])
def test_the_site_key_turns_the_read_on(tmp_path, value, on):
    assert _site(tmp_path, {"hypervisor_read": value}).hypervisor_read is on


@pytest.mark.parametrize("value", ["yes", "true", 1, 0, [], {}])
def test_anything_but_true_or_false_is_a_load_error(tmp_path, value):
    with pytest.raises(SiteError, match="hypervisor_read"):
        _site(tmp_path, {"hypervisor_read": value})


def test_the_cli_gives_the_guard_its_sources_only_when_the_site_turns_the_read_on():
    src = (ROOT / "scanengine" / "cli.py").read_text()
    assert "ports_extra=site.ports_extra()) if site.hypervisor_read else None)" in src   # hv5e rebase §3: HvSources gains profile + ports_extra (as step3 pins)


def test_a_guard_says_whether_its_read_is_on(tmp_path):
    from helpers import make_scope
    from scanengine.grammar import Ctx
    from scanengine.guard import Guard, HvSources
    ctx = Ctx(make_scope(["192.0.2.0/24"]), tmp_path, tmp_path / "tpl")
    assert Guard(ctx, tmp_path / "a.jsonl", {}).hv_on is False
    assert Guard(ctx, tmp_path / "a.jsonl", {}, hv_sources=HvSources(rules=ROOT / "config" / "rules.yml",
                                                                     site_rules=None, oui=tmp_path / "x", profile={},
                                                                     ports_extra=())).hv_on is True


class OffGuard(HvGuard):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.hv_on = False


def test_a_hand_off_with_the_read_off_plans_nothing_and_records_check_off(tmp_path):
    g = OffGuard(runs(tmp_path), [dev(TWO_A, TWO_B)])
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert blocked is None and "plan" not in g.events and not [e for e in g.events if isinstance(e, tuple)]
    assert stage.counts["hv_skipped"] == "the hypervisor check is off for this site (site.yml hypervisor_read)"
    assert {TWO_A, TWO_B} <= set(state.hypervisor)
    for ip in (TWO_A, TWO_B):
        assert state.hypervisor[ip]["verdict"] == "kept" and state.hypervisor[ip]["why"] == "check-off"
        assert ip in state.auto_fragile
    assert json.loads((ctx.run_dir / "run.json").read_text())["hypervisor"][TWO_A]["why"] == "check-off"


def test_a_fake_guard_that_does_not_say_is_off():
    from helpers import FakeGuard
    assert getattr(FakeGuard, "hv_on", False) is False      # the pipeline reads a missing hv_on as off


def test_end_to_end_a_default_run_sends_no_read_and_records_the_check_off(tmp_path, monkeypatch):
    from scanengine import guard as guard_mod
    from test_guard_fragile import run_small
    wire = []
    monkeypatch.setattr(guard_mod.hvwire, "exchange", lambda *a, **k: wire.append(a))
    net, state, lines = run_small(tmp_path, monkeypatch, net=hv_network(), hv_sources=None)    # what cli gives today
    assert wire == [] and not any(x.get("tool") == "hvread" for x in lines)
    assert state.hypervisor["192.0.2.5"]["why"] == "check-off" and "192.0.2.5" in state.auto_fragile
    assert state.stages["ports"].counts["hv_skipped"].startswith("the hypervisor check is off")


def test_check_off_reads_as_off_and_as_never_checked():
    assert hvwords.device_line(hv("kept", "check-off"), [443], ALL_RAN) == (
        "Its ports looked like a hypervisor; the safe check is off for this site, so it was left alone to be safe.")
    assert hvwords.method_sentence([{"hypervisor": hv("kept", "check-off")}], ALL_RAN) == (
        "1 device whose ports looked like a hypervisor was left alone without a check.")


# --- M2: the cleared words, and an exact request count ------------------------------------------------------------------

def test_the_report_verdict_of_a_cleared_device():
    assert HV_VERDICT_WORDS["cleared"] == "Cleared by one safe check"
    assert "Not a hypervisor" not in HV_VERDICT_WORDS.values()


@pytest.mark.parametrize("stages, words", [(ALL_RAN, "was checked normally"),
                                           ({**ALL_RAN, "versions": "partial"}, "was not treated as a hypervisor")])
def test_one_cleared_device_answered_the_safe_check(stages, words):
    got = hvwords.method_sentence([{"hypervisor": hv("cleared", "negative", requests=1)}], stages)
    assert got.endswith("1 answered the safe check with an answer that did not come from a hypervisor, and "
                        f"{words}.")


@pytest.mark.parametrize("stages, words", [(ALL_RAN, "were checked normally"),
                                           ({**ALL_RAN, "versions": "partial"}, "were not treated as hypervisors")])
def test_two_cleared_devices_answered_the_safe_check(stages, words):
    devs = [{"hypervisor": hv("cleared", "negative", requests=1)}] * 2
    assert hvwords.method_sentence(devs, stages).endswith(
        f"2 answered the safe check with an answer that did not come from a hypervisor, and {words}.")


def test_the_method_sentence_never_says_turned_out_or_instead_of_the_deeper_checks():
    devs = [{"hypervisor": hv("cleared", "negative", requests=1)}, {"hypervisor": hv("confirmed", requests=1)}]
    got = hvwords.method_sentence(devs, ALL_RAN)
    assert "turned out" not in got and "instead of the deeper checks" not in got and "per address" not in got


def test_the_request_count_is_exact():
    devs = [{"hypervisor": hv("confirmed", "about", requests=1)},
            {"hypervisor": hv("cleared", "negative", ("proxmox", "vmware"), requests=2)}]     # 443 and 8006: two
    assert hvwords.method_sentence(devs, ALL_RAN).startswith(
        "Devices whose ports looked like a hypervisor got a safe check first (2 devices, 3 requests): ")
    one = [{"hypervisor": hv("confirmed", "about", requests=1)}]
    assert hvwords.method_sentence(one, ALL_RAN).startswith(
        "Devices whose ports looked like a hypervisor got a safe check first (1 device, 1 request): ")


@pytest.mark.parametrize("requests", [None, "2", True, -1])
def test_an_unknown_request_count_is_never_guessed(requests):
    record = hv("confirmed", "about") if requests is None else hv("confirmed", "about", requests=requests)
    got = hvwords.method_sentence([{"hypervisor": record}], ALL_RAN)
    assert got.startswith("Devices whose ports looked like a hypervisor got a safe check first (1 device): ")
    assert "request" not in got.split(":")[0].split("(")[1]


def test_a_confirmed_line_counts_its_own_requests():
    product = {"full_name": "VMware ESXi 8.0.9 build-50000000", "api_type": "HostAgent"}
    assert hvwords.device_line(hv("confirmed", "about", product=product, requests=2), [443, 8006], ALL_RAN).startswith(
        "VMware ESXi 8.0.9 build-50000000, read with 2 safe requests.")
    assert hvwords.device_line(hv("confirmed", "about", product=product, requests=1), [443], ALL_RAN).startswith(
        "VMware ESXi 8.0.9 build-50000000, read with one safe request.")


def test_the_record_counts_each_addresss_requests(tmp_path):
    two = dev(TWO_A, TWO_B)
    g = HvGuard(runs(tmp_path), [two], reads={})
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert state.hypervisor[TWO_A]["requests"] == 1 and state.hypervisor[TWO_B]["requests"] == 1


def test_a_device_read_on_two_ports_counts_two(tmp_path):
    both = type(dev(TWO_A))(ips=(TWO_A,), signatures=("hypervisor-esxi-auth", "hypervisor-proxmox"),
                            reads=((TWO_A, 443, "vmware"), (TWO_A, 8006, "proxmox")))
    g = HvGuard(runs(tmp_path), [both])
    state, ctx, stage, blocked = hand_off(tmp_path, g, ports={**PORTS, TWO_A: [443, 8006]})
    assert state.hypervisor[TWO_A]["verdict"] == "cleared" and state.hypervisor[TWO_A]["requests"] == 2


def test_the_inventory_sums_a_devices_requests():
    from scanengine.inventory import hypervisor_of
    record = {TWO_A: hv("cleared", "negative", requests=1, device=[TWO_A, TWO_B]),
              TWO_B: hv("cleared", "negative", requests=1, device=[TWO_A, TWO_B])}
    assert hypervisor_of(record, [TWO_A, TWO_B])["requests"] == 2
    record[TWO_B] = {**record[TWO_B], "requests": "x"}
    assert "requests" not in hypervisor_of(record, [TWO_A, TWO_B])     # one unknown count: no count at all
    assert "requests" not in hypervisor_of({TWO_A: hv("kept", "not-planned")}, [TWO_A])


# --- M3: two backstop whys ---------------------------------------------------------------------------------------------

def test_the_marker_backstop_says_the_version_scan_looked_like_a_hypervisor():
    assert hvwords.device_line(hv("kept", "backstop-marker"), [443], ALL_RAN) == (
        "Its answer to one safe check did not look like a hypervisor, but the version scan that followed did, "
        "so it was left alone to be safe.")


@pytest.mark.parametrize("why", ["backstop-unbacked", "versions-backstop"])     # an older run.json: the neutral words
def test_the_unbacked_backstop_says_the_version_scan_did_not_back_the_answer_up(why):
    assert hvwords.device_line(hv("kept", why), [443], ALL_RAN) == (
        "Its answer to one safe check did not look like a hypervisor, but the version scan that followed did not back "
        "that answer up, so it was left alone to be safe.")


@pytest.mark.parametrize("why", ["backstop-marker", "backstop-unbacked", "versions-backstop"])
def test_both_backstop_whys_count_as_read(why):
    assert why in hvwords.READ_KEPT


def _cleared_state(tmp_path, versions, stage_state="done"):
    from scanengine.run import RunState, StageState
    from helpers import FakeGuard, make_ctx, make_scope
    run = runs(tmp_path)
    (run / "versions.json").write_text(json.dumps(versions))
    ctx = make_ctx(run, guard=FakeGuard(run, vet=False), scope=make_scope(["192.0.2.0/24"]))
    state = RunState(id="r", range="192.0.2.0/24", profile="standard", started="2026-11-30T00:00:00+05:30",
                     scanner_ip="192.0.2.6", privileged=False, stages={"versions": StageState(stage_state)})
    state.auto_fragile = {}
    state.hypervisor = {ip: {"verdict": "cleared", "kinds": ["vmware"], "why": "negative", "device": [TWO_A, TWO_B]}
                        for ip in (TWO_A, TWO_B)}
    return state, ctx


def _port(product="nginx"):
    return {"ports": [{"port": 443, "proto": "tcp", "product": product}]}


def test_a_marker_in_the_version_record_gives_backstop_marker(tmp_path):
    state, ctx = _cleared_state(tmp_path, {TWO_A: _port("VMware ESXi SOAP API"), TWO_B: _port()})
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"backstop-marker"}


@pytest.mark.parametrize("versions, stage_state", [
    ({}, "done"),                                                     # no record for either address
    ({TWO_A: _port(), TWO_B: {"ports": [{"port": 22, "proto": "tcp"}]}}, "done"),   # one has no entry for 443
    ({TWO_A: _port(), TWO_B: _port()}, "failed"),                     # versions failed: nothing backs the clear
])
def test_an_unbacked_clear_gives_backstop_unbacked(tmp_path, versions, stage_state):
    state, ctx = _cleared_state(tmp_path, versions, stage_state)
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"backstop-unbacked"}


def test_a_backed_clear_stays_clear(tmp_path):
    state, ctx = _cleared_state(tmp_path, {TWO_A: _port(), TWO_B: _port()})
    assert pipeline._backstop(state, ctx, state.stages["versions"]) is None
    assert {state.hypervisor[ip]["verdict"] for ip in (TWO_A, TWO_B)} == {"cleared"}


def test_no_code_writes_the_old_backstop_why_any_more():
    assert '"versions-backstop"' not in inspect.getsource(pipeline)


# --- S1: a listed build with no entry for its line falls back to the possible floor ------------------------------------

def test_a_listed_build_whose_line_has_no_entry_falls_back_to_the_floor():
    builds = [*BUILDS, {**BUILDS[0], "build": 99000100, "line": "8.0 GA"}]
    (r,) = rows(esxi(99000100), [U1, U2], builds)                     # GA: no GA entry; below the lowest fix (U1's)
    assert (r["confidence"], r["status"]) == ("banner", BANNER_ONLY)
    assert "no fixed build listed for its line" in r["note"] and "99000300" in r["note"]


def test_the_floor_fallback_gives_no_row_at_or_above_the_lowest_fix():
    builds = [*BUILDS, {**BUILDS[0], "build": 99000350, "line": "8.0 GA"}]
    assert rows(esxi(99000350), [U1, U2], builds) == []


def test_a_listed_build_the_same_as_unlisted_gives_the_same_tier():
    listed = rows(esxi(99000100), [U1, U2], [*BUILDS, {**BUILDS[0], "build": 99000100, "line": "8.0 GA"}])
    unlisted = rows(esxi(99000100), [U1, U2])
    assert [(r["cve"], r["confidence"]) for r in listed] == [(r["cve"], r["confidence"]) for r in unlisted]


@pytest.mark.parametrize("line", ["8.0 U1c", "8.0 U1d", "8.0 GAa"])
def test_a_line_is_the_update_stream_and_a_patch_letter_is_refused(tmp_path, line):
    from test_hvcheck_step5e import write
    t = vmsa.load(write(tmp_path, [U1], [{**BUILDS[0], "line": line}]))
    assert t.builds == {} and len(t.errors) == 1
    t = vmsa.load(write(tmp_path, [{**U1, "line": line}, U2]))
    assert [e.line for e in t.entries] == ["8.0 U2"] and len(t.errors) == 1


# --- S2: merge_vmsa per the Q2 rule -------------------------------------------------------------------------------------

CVE = "CVE-2099-0061"


def finding(confidence, status="vulnerable", port=902, source="nvd", cve=CVE):
    return VulnFinding(device=ESXI_IP, port=port, cve=cve, source=source, confidence=confidence, cvss=7.5, kev=False,
                       epss=None, status=status)


def ruled(cve=CVE, port=22):
    return type("R", (), {"device": ESXI_IP, "port": port, "cve": cve})()


LIKELY_ROW = finding("product-build", port=443, source="vmsa")
BANNER_ROW = finding("banner", BANNER_ONLY, port=443, source="vmsa")


@pytest.mark.parametrize("held", [finding("distro"), finding("authenticated")])
@pytest.mark.parametrize("row", [LIKELY_ROW, BANNER_ROW])
def test_a_confirmed_lookup_row_on_the_key_drops_the_vmsa_row(held, row):
    merged, added = vulns.merge_vmsa([held], [], [row])
    assert merged == [held] and added == 0


@pytest.mark.parametrize("row", [LIKELY_ROW, BANNER_ROW])
def test_a_ruled_out_cve_on_another_port_never_comes_back(row):
    merged, added = vulns.merge_vmsa([], [ruled(port=22)], [row])
    assert merged == [] and added == 0


def test_a_likely_vmsa_row_replaces_the_possible_lookup_rows_and_counts_once():
    possible = [finding("banner", BANNER_ONLY, port=902), finding("banner", "possible, version banner only", port=80)]
    other = finding("banner", BANNER_ONLY, port=902, cve="CVE-2099-0099")
    merged, added = vulns.merge_vmsa([*possible, other], [], [LIKELY_ROW])
    assert sorted((f.cve, f.port, f.confidence) for f in merged) == [(CVE, 443, "product-build"),
                                                                     ("CVE-2099-0099", 902, "banner")]
    assert added == 1


def test_a_banner_vmsa_row_is_added_only_when_no_lookup_row_holds_the_key():
    held = finding("banner", BANNER_ONLY, port=902)
    merged, added = vulns.merge_vmsa([held], [], [BANNER_ROW])
    assert merged == [held] and added == 0
    merged, added = vulns.merge_vmsa([], [], [BANNER_ROW])
    assert merged == [BANNER_ROW] and added == 1


def test_a_likely_lookup_row_keeps_the_key():
    held = finding("version")                                         # neither banner nor distro: tier likely
    merged, added = vulns.merge_vmsa([held], [], [LIKELY_ROW])
    assert merged == [held] and added == 0


ORDER = {"confirmed": 3, "likely": 2, "possible": 1}


@pytest.mark.parametrize("lookup", [[], [finding("banner", BANNER_ONLY)], [finding("distro")],
                                    [finding("banner", BANNER_ONLY), finding("banner", BANNER_ONLY, port=80)],
                                    [finding("distro"), finding("banner", BANNER_ONLY, port=80)]])
@pytest.mark.parametrize("row", [LIKELY_ROW, BANNER_ROW])
@pytest.mark.parametrize("ruled_out", [[], [ruled()]])
def test_the_invariant_one_row_per_device_and_cve_the_strongest_survives(lookup, row, ruled_out):
    from scanengine.report_vulns import tier
    merged, added = vulns.merge_vmsa(list(lookup), list(ruled_out), [row])
    on_key = [f for f in merged if (f.device, f.cve) == (ESXI_IP, CVE)]
    if ruled_out:
        assert [f for f in on_key if f.source == "vmsa"] == []                   # never comes back
        return
    vm = [f for f in on_key if f.source == "vmsa"]
    assert len(vm) <= 1 and added == len(vm)
    if vm:                                                                       # a vmsa row is alone on its key
        assert on_key == vm
    best = max(ORDER[tier(f.to_json())] for f in [*lookup, row])
    assert max(ORDER[tier(f.to_json())] for f in on_key) == best                 # the strongest tier survives


# --- S3 (a): the shipped table is empty until R18 -----------------------------------------------------------------------

def test_the_shipped_table_is_empty_and_matches_nothing():
    t = vmsa.load(vmsa.VMSA_FILE)
    assert t.errors == [] and t.entries == () and t.builds == {}
    assert vmsa.match([esxi(99000100)], t, Store()) == []


# --- S3 (b): the import pin sees every way to reach the wire module ----------------------------------------------------

@pytest.mark.parametrize("src", ["import scanengine.hvwire\n", "import scanengine.hvwire as w\n",
                                 "from scanengine import hvwire\n", "from scanengine.hvwire import exchange\n",
                                 "import importlib\nm = importlib.import_module('scanengine.hvwire')\n",
                                 "x = __import__('scanengine.hvwire')\n",
                                 "def f(g):\n    return g.hvwire.exchange\n",
                                 "def f(g):\n    return getattr(g, 'hvwire')\n"])
def test_the_import_pin_catches_each_way_in(tmp_path, src):
    p = tmp_path / "m.py"
    p.write_text(src)
    assert any("hvwire" in m for m in _imports(p))


def test_the_import_pin_ignores_comments_and_docstrings(tmp_path):
    p = tmp_path / "m.py"
    p.write_text('"""hvwire is the wire."""\n# hvwire\ndef f():\n    """through hvwire"""\n    return 1\n')
    assert not any("hvwire" in m for m in _imports(p))


# --- S3 (c): a known-exploited product-build row fires no shipped rule --------------------------------------------------

def test_a_kev_product_build_row_fires_no_rules_yml_rule():
    from scanengine import rules as rules_mod
    ruleset = rules_mod.load_layers(ROOT / "config" / "rules.yml", None)
    row = {"cve": CVE, "kev": True, "confidence": "product-build", "status": "vulnerable", "cvss": 9.8,
           "source": "vmsa", "port": 443}
    from test_report_context import device as inventory_device
    plain = inventory_device("192.0.2.5")
    assert rules_mod.evaluate([plain], ruleset.rules) == []                  # the device alone fires nothing
    assert rules_mod.evaluate([{**plain, "vulns": [row]}], ruleset.rules) == []
    banner = {**row, "confidence": "banner", "status": BANNER_ONLY}            # the same CVE at banner level does
    assert [f["rule"] for f in rules_mod.evaluate([{**plain, "vulns": [banner]}], ruleset.rules)] == ["vuln-kev-banner"]


# --- N2: C0 control bytes in a text answer are garbage ------------------------------------------------------------------

CERT = b"0\x82 CN=login.example.test"


def test_a_binary_body_declared_latin_1_is_garbage_not_a_clear():
    import gzip
    body = gzip.compress(b"<html>404</html>" * 20)
    got = hvread.judge("vmware", ans(status=404, body=body, ctype="text/html; charset=iso-8859-1", cert=CERT), ())
    assert (got.verdict, got.why) == ("kept", "garbage")


@pytest.mark.parametrize("byte", [b"\x00", b"\x01", b"\x08", b"\x0b", b"\x0c", b"\x1b", b"\x1f"])
def test_any_c0_byte_but_tab_cr_lf_is_garbage(byte):
    got = hvread.judge("vmware", ans(status=404, body=b"<html>4" + byte + b"04</html>", cert=CERT), ())
    assert (got.verdict, got.why) == ("kept", "garbage")


def test_tab_cr_and_lf_still_read():
    got = hvread.judge("vmware", ans(status=404, body=b"<html>\t404\r\n</html>\n", cert=CERT), ())
    assert got.verdict == "cleared"


# --- N3: evidence and product strings are capped ------------------------------------------------------------------------

def test_a_long_server_header_is_capped_in_the_evidence():
    got = hvread.judge("vmware", ans(status=404, body=b"<html>404</html>", headers=[("Server", "x" * 60000)],
                                     cert=CERT), ())
    assert got.verdict == "cleared" and len(got.evidence["server"]) == hvread.EVIDENCE_CAP


def test_long_product_strings_are_capped():
    got = hvread.judge("vmware", ans(status=200, body=about(full="F" * 60000, name="N" * 60000, version="8.0.2"),
                                     ctype="text/xml"), ())
    assert got.verdict == "confirmed"
    assert all(len(v) <= hvread.EVIDENCE_CAP for v in got.product.values() if isinstance(v, str))
    assert len(got.product["full_name"]) == hvread.EVIDENCE_CAP


# --- N4: a device with an address that had no read is kept at the hand-off ----------------------------------------------

def test_a_device_whose_sibling_had_no_read_is_kept_not_cleared(tmp_path):
    partial = type(dev(TWO_A))(ips=(TWO_A, TWO_B), signatures=("hypervisor-esxi-auth",),
                               reads=((TWO_A, 443, "vmware"),))       # TWO_B has no 443
    g = HvGuard(runs(tmp_path), [partial], reads={(TWO_A, "vmware"): CLEARED})
    state, ctx, stage, blocked = hand_off(tmp_path, g, ports={**PORTS, TWO_B: [8006]})
    assert {state.hypervisor[ip]["verdict"] for ip in (TWO_A, TWO_B)} == {"kept"}
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"unread-address"}
    assert {TWO_A, TWO_B} <= set(state.auto_fragile) and stage.counts["hv_cleared"] == 0


def test_a_device_whose_sibling_had_no_read_can_still_be_confirmed(tmp_path):
    partial = type(dev(TWO_A))(ips=(TWO_A, TWO_B), signatures=("hypervisor-esxi-auth",),
                               reads=((TWO_A, 443, "vmware"),))
    g = HvGuard(runs(tmp_path), [partial], reads={(TWO_A, "vmware"): CONFIRMED})
    state, ctx, stage, blocked = hand_off(tmp_path, g, ports={**PORTS, TWO_B: [8006]})
    assert {state.hypervisor[ip]["verdict"] for ip in (TWO_A, TWO_B)} == {"confirmed"}


def test_the_unread_address_why_has_its_words_and_counts_as_read():
    assert hvwords.device_line(hv("kept", "unread-address"), [443], ALL_RAN) == (
        "Its ports looked like a hypervisor; the safe check could not reach every address of it, so it was left "
        "alone to be safe.")
    assert "unread-address" in hvwords.READ_KEPT


# --- fix round 2 (review 72b4ecd2 APPROVE-WITH-CHANGES: SHOULD-1, SHOULD-2, NIT-1, NIT-2, NIT-3, NIT-5) -----------------

@pytest.mark.parametrize("raw", ["yes", "on", "TRUE", "True", "Yes", "ON", "y", "off", "no", "FALSE"])
def test_only_a_literal_true_or_false_is_read(tmp_path, raw):
    """SHOULD-1: YAML 1.1 reads an unquoted yes, on or TRUE as a boolean; only the words true and false load."""
    d = make_site(tmp_path)
    with (d / "site.yml").open("a") as fh:
        fh.write(f"hypervisor_read: {raw}\n")
    with pytest.raises(SiteError, match="hypervisor_read"):
        load_site(SITE, root=tmp_path)


@pytest.mark.parametrize("raw, on", [("true", True), ("false", False), ("true   # Swayam's go", True), ("", False)])
def test_the_literal_words_load(tmp_path, raw, on):
    d = make_site(tmp_path)
    with (d / "site.yml").open("a") as fh:
        fh.write(f"hypervisor_read: {raw}\n")
    assert load_site(SITE, root=tmp_path).hypervisor_read is on


def test_a_confirmed_line_with_no_known_count_says_a_safe_check():
    """SHOULD-2: an older record carries no count: never "one safe request"."""
    product = {"full_name": "VMware ESXi 8.0.9 build-50000000", "api_type": "HostAgent"}
    for record in (hv("confirmed", "about", product=product), hv("confirmed", "about", product=product, requests="2")):
        assert hvwords.device_line(record, [443], ALL_RAN).startswith("VMware ESXi 8.0.9 build-50000000, read with a safe check.")


def test_a_cleared_line_agrees_with_its_count():
    """NIT-1: a device read twice says so; one read, or no count, keeps the one-check words."""
    two = hvwords.device_line(hv("cleared", "negative", requests=2), [443, 8006], ALL_RAN)
    assert "Its answers to 2 safe checks did not come from a hypervisor" in two
    for record in (hv("cleared", "negative", requests=1), hv("cleared", "negative")):
        assert "Its answer to one safe check did not come from a hypervisor" in hvwords.device_line(record, [443], ALL_RAN)


def test_a_connect_that_sent_nothing_is_not_a_request(tmp_path):
    """NIT-2: the count is of requests sent (the answer's writes); a refused connect is not one."""
    refused = Answer(error="refused")
    g = HvGuard(runs(tmp_path), [dev(TWO_A, TWO_B)])
    g.hvread = lambda ip, port, kind: (refused, Verdict("kept", "refused"))
    g.last = [dev(TWO_A, TWO_B)]
    state, ctx, stage, blocked = hand_off(tmp_path, g)
    assert state.hypervisor[TWO_A]["why"] == "refused" and state.hypervisor[TWO_A]["requests"] == 0


def test_a_sent_read_counts_one(tmp_path):
    g = HvGuard(runs(tmp_path), [dev(TWO_A, TWO_B)])
    state, ctx, stage, blocked = hand_off(tmp_path, g)                   # NGINX: writes 1
    assert [state.hypervisor[ip]["requests"] for ip in (TWO_A, TWO_B)] == [1, 1]


def test_an_unread_address_keeps_the_more_specific_reason(tmp_path):
    """NIT-3: combine first; unread-address only where the result would have been cleared."""
    partial = type(dev(TWO_A))(ips=(TWO_A, TWO_B), signatures=("hypervisor-esxi-auth",), reads=((TWO_A, 443, "vmware"),))
    g = HvGuard(runs(tmp_path), [partial], reads={(TWO_A, "vmware"): Verdict("kept", "marker")})
    state, ctx, stage, blocked = hand_off(tmp_path, g, ports={**PORTS, TWO_B: [8006]})
    assert {state.hypervisor[ip]["why"] for ip in (TWO_A, TWO_B)} == {"marker"}


# NIT-5: the switch through `scan run` itself, not the source text
from test_cli import approve, run_args, stub_pipeline, use_site          # noqa: E402


@pytest.mark.parametrize("line, on", [(None, False), ("hypervisor_read: false\n", False), ("hypervisor_read: true\n", True)])
def test_scan_run_gives_the_guard_its_sources_only_on_a_site_that_turned_the_read_on(tmp_path, monkeypatch, line, on):
    site = use_site(tmp_path, monkeypatch)
    if line is not None:
        with (site.dir / "site.yml").open("a") as fh:
            fh.write(line)
    approve(site)
    seen = stub_pipeline(monkeypatch)
    from scanengine import cli
    assert cli.main(run_args()) == 0
    assert seen["ctx"].guard.hv_on is on and (seen["ctx"].guard.hv_sources is None) is (not on)


# --- fix round 2, the pen's line-read: the key is read from its one line, never past a duplicate -----------------------

@pytest.mark.parametrize("lines", [["false", "yes"], ["yes", "false"], ["true", "true"], ["false", "false"],
                                   ["true", "on"], ["on", "true"]])
def test_a_second_hypervisor_read_line_is_a_load_error(tmp_path, lines):
    """PyYAML keeps the last of two keys: `false` then `yes` would load True while the strict line check passed on
    `false`. Exactly one top-level line may name the key."""
    d = make_site(tmp_path)
    with (d / "site.yml").open("a") as fh:
        fh.write("".join(f"hypervisor_read: {w}\n" for w in lines))
    with pytest.raises(SiteError, match="hypervisor_read"):
        load_site(SITE, root=tmp_path)


def test_a_crlf_file_saying_true_loads(tmp_path):
    d = make_site(tmp_path)
    text = (d / "site.yml").read_text() + "hypervisor_read: true\n"
    (d / "site.yml").write_bytes(text.replace("\n", "\r\n").encode())
    assert load_site(SITE, root=tmp_path).hypervisor_read is True


def test_a_commented_true_beside_an_on_is_still_a_load_error(tmp_path):
    d = make_site(tmp_path)
    with (d / "site.yml").open("a") as fh:
        fh.write("# hypervisor_read: true\nhypervisor_read: on\n")
    with pytest.raises(SiteError, match="hypervisor_read"):
        load_site(SITE, root=tmp_path)


def test_a_commented_line_beside_a_true_loads(tmp_path):
    d = make_site(tmp_path)
    with (d / "site.yml").open("a") as fh:
        fh.write("# hypervisor_read: false\nhypervisor_read: true\n")
    assert load_site(SITE, root=tmp_path).hypervisor_read is True
