"""Z7: the report's words about hosts the scanner judged fragile (design: Report wording, RZ-2 / S3).

Planted runs on RFC 5737 addresses. The default site's scope.fragile holds 192.0.2.7 (CAMERA, which the
inventory already flags); 192.0.2.9 (WORKSTATION) is the address the scanner judges in these tests.
"""
import dataclasses
import json
import re
from pathlib import Path

import pytest
from test_report_context import (CAMERA, DEVICES, NOW, SITE, STAGES, WORKSTATION, device, make_site,
                                 plant, port, run_files)

from scanengine.intensity import SCALE, TODAY
from scanengine.report import build_context, render_main
from scanengine.run import StageState
from scanengine.site import load_site

AUTO = {"192.0.2.9": {"signature": "ot-ics-ports", "why": "TCP 502 open"}}
RAW_KEYS = ("port_device_rate", "port_rate", "web_rps", "web_device_rps", "nmap_lone_rate",
            "auto_fragile", "ports_only")


def flagged(device):
    return {**device, "fragile": True}


def build(tmp_path, *, auto="unset", intensity=SCALE, scanner="naabu+nmap", ping="used",
          ports_counts=None, devices=None):
    make_site(tmp_path)
    stages = dict(STAGES)
    stages["discover"] = StageState("done", counts={"live": 4, "ping": ping})   # discover records `live`
    stages["ports"] = StageState("done", counts={"open": 6, "scanner": scanner, **(ports_counts or {})})
    run_dir = plant(tmp_path, stages=stages,
                    artefacts=run_files({"inventory.json": devices or DEVICES}))
    path = run_dir / "run.json"
    raw = json.loads(path.read_text())
    raw["intensity"] = dataclasses.asdict(intensity)
    if auto != "unset":
        raw["auto_fragile"] = auto
    else:
        raw.pop("auto_fragile", None)
    path.write_text(json.dumps(raw))
    ctx = build_context(run_dir, load_site(SITE, root=tmp_path), NOW)
    return ctx, render_main(ctx)


def method_text(page):
    """Page 7 of the main report (id="method"), as a reader reads it."""
    m = re.search(r'<section class="page[^"]*" id="method">(.*?)</section>', page, re.S)
    assert m, "no method page"
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1)))


AUTO_DEVICES = [DEVICES[0], CAMERA, flagged(WORKSTATION)]


def test_site_only_counts(tmp_path):
    _, page = build(tmp_path, auto={})
    assert ("1 host(s) on the site's fragile list and 0 host(s) the scanner judged fragile were "
            "discovered and port-listed only") in method_text(page)


def test_auto_only_counts(tmp_path):
    devices = [DEVICES[0], {**CAMERA, "fragile": False}, flagged(WORKSTATION)]
    _, page = build(tmp_path, auto=AUTO, devices=devices)
    assert ("0 host(s) on the site's fragile list and 1 host(s) the scanner judged fragile"
            in method_text(page))


def test_an_address_on_both_counts_as_site(tmp_path):
    both = {"192.0.2.7": {"signature": "camera-ports", "why": "TCP 554 open"}}
    ctx, page = build(tmp_path, auto=both)
    assert ("1 host(s) on the site's fragile list and 0 host(s) the scanner judged fragile"
            in method_text(page))
    assert "auto-fragile-pointer" not in page      # nothing auto left to point at (NEXT 581)
    assert ctx["method"]["auto_fragile"]["rows"] == []


def test_the_scanner_s_basis_is_stated(tmp_path):
    text = method_text(build(tmp_path, auto={})[1])
    assert ("The scanner judges a host after port listing, from its open ports, its ping reply and, "
            "on the local network, its network card's maker. So discovery and port listing reached "
            "every live host that answered, before any host was judged fragile.") in text   # B9 item 5
    assert "This doesn't protect a device that can't take a port scan: put it on the site's fragile list first." in text


def test_naabu_rate_wording(tmp_path):
    text = method_text(build(tmp_path, auto={}, scanner="naabu+nmap", intensity=SCALE)[1])
    assert "at about 20 packets per second per device (scale preset)" in text
    assert "shared by up to 64 hosts" not in text


def test_naabu_rate_wording_today_preset(tmp_path):
    text = method_text(build(tmp_path, auto={}, scanner="naabu+nmap", intensity=TODAY)[1])
    assert "at about 300 packets per second per device (today preset)" in text


def test_nmap_rate_wording(tmp_path):
    text = method_text(build(tmp_path, auto={}, scanner="nmap", intensity=SCALE)[1])
    assert ("by nmap at up to 80 packets per second per call, shared by up to 64 hosts scanned at once, "
            "so the last hosts of a call can get most of it") in text
    assert "per device" not in text.split("This doesn't protect")[0].split("never probed")[1]


def test_no_rate_sentence_when_the_run_recorded_no_scanner(tmp_path):
    text = method_text(build(tmp_path, auto={}, scanner=None)[1])
    assert "packets per second" not in text


@pytest.mark.parametrize("ping,word", [("missing", "missing"), ("rejected", "rejected"),
                                       ("no reply", "unanswered")])
def test_ping_note(tmp_path, ping, word):
    text = method_text(build(tmp_path, auto={}, ping=ping)[1])
    assert f"Ping was {word}, so no host was judged by its TTL." in text


def test_names_only_ping_note_has_its_own_sentence(tmp_path):
    """Every live address is in scope only by name, and names are never pinged: its own sentence,
    not the 'Ping was {word}' template, which does not fit."""
    ctx, page = build(tmp_path, auto={}, ping="names only")
    note = ("Ping was not used: every live host is in scope only by name, and names are never "
            "pinged, so no host was judged by its TTL.")
    assert ctx["method"]["auto_fragile"]["ping"] == note
    assert note in method_text(page)


@pytest.mark.parametrize("ping", ["used", "no live hosts"])
def test_no_ping_note_when_ttl_data_exists_or_nothing_was_asked(tmp_path, ping):
    """`used` has TTL data, so no note; `no live hosts` asked nothing, so nothing to explain."""
    ctx, page = build(tmp_path, auto={}, ping=ping)
    assert ctx["method"]["auto_fragile"]["ping"] is None
    assert "Ping was" not in method_text(page)


def test_known_gaps_text(tmp_path):
    text = method_text(build(tmp_path, auto={})[1])
    assert ("Not detected yet: devices seen only over UDP (BACnet, IPMI), Nutanix hosts (Prism, 9440), "
            "and switches and firewalls with Dell, HPE or Intel network cards that do not answer ping.") in text
    assert "Hyper-V hosts (they look like Windows)" not in text


def test_hyperv_is_recognised_by_port_but_not_protected_from_probes(tmp_path):
    """NEXT 508: the limits text must agree with the report's own "Windows Hyper-V host" label."""
    text = method_text(build(tmp_path, auto={})[1])
    assert ("A device with Hyper-V&#39;s connection port (2179) open is identified as Windows: as a Windows computer "
            "when 135 is open too, else labelled a likely Windows Hyper-V host. That is only a type read from the "
            "ports, not protection: "
            "the host is probed like Windows unless its address is on the site&#39;s fragile list.") in text
    assert "Windows Hyper-V host" in text


def test_port_2179_gives_the_hyperv_likely_label(tmp_path):
    """NEXT 508: made-up device; the label the report prints comes from config/likely-roles.yml."""
    from scanengine import likely_roles
    table = Path(__file__).resolve().parents[1] / "config" / "likely-roles.yml"
    rules, errors = likely_roles.load(table)
    assert errors == []
    d = {"id": "192.0.2.11", "ips": ["192.0.2.11"], "macs": [], "vendor": "",
         "role": "unknown", "fragile": False, "ports": [{"port": 2179, "proto": "tcp"}]}
    likely_roles.assign([d], rules, judged=True)
    assert d["role_likely"]["label"] == "Windows Hyper-V host"
    hv = {**device("192.0.2.11", ports=[port(2179)]), "role_likely": d["role_likely"]}
    _, page = build(tmp_path, auto={}, devices=[DEVICES[0], CAMERA, hv])
    net = re.search(r'<section class="page" id="network">(.*?)</section>', page, re.S).group(1)
    assert "Windows Hyper-V host" in net


def test_the_section_lists_address_signature_fact_and_probes_not_run(tmp_path):
    """NEXT 581 (defect 6b): one fragile table per document. The address, its signature's plain words
    and its why are in the one table under "Left alone on purpose" (Your network); the method
    paragraph keeps the probes that were not run."""
    _, page = build(tmp_path, auto=AUTO, devices=AUTO_DEVICES)
    net = re.search(r'<section class="page[^"]*" id="network">(.*?)</section>', page, re.S).group(1)
    panel = net.split("Left alone on purpose", 1)[1]
    flat = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", panel))
    assert "192.0.2.9" in flat and "TCP 502 open" in flat
    assert "OT, ICS or building control" in flat
    method = method_text(page)
    for probe in ("versions", "SMB", "web", "TLS", "SSH"):
        assert probe in method


@pytest.mark.parametrize("auto", [{}, None])
def test_section_absent_for_an_empty_or_unrecorded_set(tmp_path, auto):
    kw = {} if auto is None else {"auto": auto}
    assert "auto-fragile-pointer" not in build(tmp_path, **kw)[1]


def test_a_run_before_1_2_keeps_the_one_count_sentence(tmp_path):
    ctx, page = build(tmp_path)                     # no auto_fragile key at all
    text = method_text(page)
    assert ctx["method"]["auto_fragile"] is None
    assert ("1 host(s) on the site's fragile list were discovered and port-listed only, never probed "
            "for versions, SMB, web, TLS or SSH.") in text
    for new in ("judged fragile", "Ping was", "Not detected yet", "packets per second",
                "doesn't protect"):
        assert new not in text


def test_fallback_counts_say_why(tmp_path):
    auto = {"192.0.2.9": {"signature": "classification-failed", "why": "classification failed: X"},
            "192.0.2.8": {"signature": "classification-failed", "why": "classification failed: X"},
            "192.0.2.6": {"signature": "ports-fallback", "why": "signature ports not listed"}}
    text = method_text(build(tmp_path, auto=auto, devices=AUTO_DEVICES)[1])
    assert ("2 address(es) were treated as fragile because the check that judges hosts could not run; "
            "they were not probed for that reason, not because they were found to be devices.") in text
    assert ("1 address(es) were treated as fragile because the extra port listing the check needs did "
            "not finish; they were not probed for that reason, not because they were found to be "
            "devices.") in text


def test_no_fallback_line_when_none_fell_back(tmp_path):
    assert "could not run" not in method_text(build(tmp_path, auto=AUTO, devices=AUTO_DEVICES)[1])


@pytest.mark.parametrize("auto", [{}, AUTO])
@pytest.mark.parametrize("scanner", ["naabu+nmap", "nmap"])
def test_no_raw_config_key_in_the_method_section(tmp_path, auto, scanner):
    page = build(tmp_path, auto=auto, scanner=scanner, devices=AUTO_DEVICES)[1]
    text = method_text(page)
    for key in RAW_KEYS:
        assert key not in text


# --- Z0 final review S1 + S2 ------------------------------------------------------------------

def test_the_stage_table_never_prints_the_fallback_address_list(tmp_path):
    """S1: run.json keeps the ports fallback list and the estimate's fallback reason, but the
    client report's stage table prints neither (scanengine.run COUNTS_NOT_SHOWN; the console's run page that shared it went
    with NEXT 458a)."""
    from scanengine.run import COUNTS_NOT_SHOWN
    counts = {"auto_fragile_fallback": [{"ip": "192.0.2.9", "reason": "extra port call failed"}],
              "auto_fragile_fallback_count": 1, "estimate_extra_error": "no extra ports file"}
    _, page = build(tmp_path, auto={}, ports_counts=counts)
    assert "auto_fragile_fallback=" not in page and "estimate_extra_error=" not in page
    assert "'reason'" not in page
    assert {"auto_fragile_fallback", "estimate_extra_error"} <= set(COUNTS_NOT_SHOWN)


def test_a_device_with_two_auto_addresses_counts_once(tmp_path):
    """S2: both counts in the method sentence are devices, not addresses."""
    ws = flagged(WORKSTATION)
    second = "192.0.2.19"
    ws = {**ws, "ips": [*ws.get("ips", [ws["id"]]), second]}
    auto = {**AUTO, second: {"signature": "ot-ics-ports", "why": "TCP 502 open"}}
    devices = [DEVICES[0], {**CAMERA, "fragile": False}, ws]
    _, page = build(tmp_path, auto=auto, devices=devices)
    assert ("0 host(s) on the site's fragile list and 1 host(s) the scanner judged fragile"
            in method_text(page))
