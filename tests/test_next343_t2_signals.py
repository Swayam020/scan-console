"""NEXT 343 T2 (FRAGILE-TIERS-1N, spec v6 §1.2, [J] on contents): the added forced OT/medical signals. Not shadow: at merge
these change today's fragile set, in the cautious direction only (more devices fragile; more port connects per live host).

- ot-ics-ports gains OPC UA 4840, PCWorx 1962, CODESYS 2455/1217, ProConOS 20547, HART-IP 5094.
- MELSEC 5006/5007 counts only as a pair (ot-ics-melsec) or with another OT signal (that signal fires on its own): 5006 alone is
  Bokeh's default port, so a data-science workstation on an unknown network must not turn fragile (N9).
- medical-ports gains DICOM 2761/2762.
- ot-maker and medical-maker: card makers, checked against the IEEE MA-L names as oui.csv prints them (1 Dec copy; the
  fixtures below are those exact strings). A term the copy does not hold yet (Yokogawa, Digi International, eWON) is kept
  for a later copy; "Fujitsu Siemens Computers" (PCs) is not an OT maker.
- Each is an ot_medical row in fragile_tiers: leave_alone, truly_fragile only under fragile_ot_light (§1.3 rules 1-2).
- The report, the console's Settings words and the scope page name each in plain words.
Synthetic RFC 5737 addresses; made-up MACs."""
import json
import subprocess
from pathlib import Path

import pytest

from scanengine import autofragile, tiers
from scanengine.report import _signature_name
from scanengine.rules import fragile_hit, load
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, needs_node

REPO = Path(__file__).resolve().parents[1]
RS = load(REPO / "config" / "rules.yml")
MAC = "00:10:00:00:00:02"
OT_ADDED = (4840, 1962, 2455, 1217, 20547, 5094)
MELSEC = (5006, 5007)
DICOM_ADDED = (2761, 2762)
NEW_IDS = ("ot-ics-melsec", "medical-maker", "ot-maker")


def dev(ports=(), vendor="", on_link=True, families=()) -> dict:
    return {"id": "192.0.2.20", "ips": ["192.0.2.20"], "macs": [MAC] if on_link else [], "vendor": vendor if on_link else "",
            "os_family_guess": None, "ttl_families": list(families), "names": {"netbios": None, "rdp": None, "tls": []},
            "ports": [{"port": p, "proto": "tcp", "product": ""} for p in ports], "hypervisor": None, "role": None}


def sigs(device) -> tuple:
    return tuple(s.id for s in RS.fragile if fragile_hit(device, s.when) is not None)


def test_the_shipped_rules_load_clean_with_the_new_signatures_and_rows():
    assert RS.errors == [] and RS.fragile_errors == [] and RS.tier_errors == []
    ids = [s.id for s in RS.fragile]
    assert all(i in ids for i in NEW_IDS) and all(RS.tiers[i] == "ot_medical" for i in NEW_IDS)
    # the first match is the one a reader is shown: OT/medical makers before the network makers, medical before OT
    assert ids.index("medical-maker") < ids.index("ot-maker") < ids.index("network-maker")


@pytest.mark.parametrize("port", OT_ADDED)
def test_each_added_ot_port_alone_is_ot(port):
    assert sigs(dev([port], families=("unix-like",)))[:1] == ("ot-ics-ports",)


@pytest.mark.parametrize("port", DICOM_ADDED)
def test_each_added_dicom_port_alone_is_medical(port):
    assert sigs(dev([port], families=("windows",)))[:1] == ("medical-ports",)


@pytest.mark.parametrize("ports", [[5006], [5007], [5006, 22, 8888], [5007, 80]])
def test_one_melsec_port_alone_is_not_fragile(ports):
    """N9: 5006 is Bokeh's default port; a workstation with it (and Jupyter on 8888) stays an ordinary host."""
    assert sigs(dev(ports, "Dell Inc.", families=("unix-like",))) == ()


def test_the_melsec_pair_is_ot():
    assert sigs(dev([5006, 5007], families=("unix-like",))) == ("ot-ics-melsec",)


def test_one_melsec_port_with_another_ot_signal_is_ot():
    assert "ot-ics-ports" in sigs(dev([5006, 502]))
    assert "ot-maker" in sigs(dev([5006], "Mitsubishi Electric Corporation"))


def test_the_signature_ports_gain_the_eight_listed_ports():
    got = autofragile.signature_ports(RS)
    assert set(OT_ADDED + DICOM_ADDED) <= set(got) and not set(MELSEC) & set(got) and len(got) == len(set(got)) == 35


OT_MAKERS = ["Rockwell Automation", "SIEMENS AG", "Siemens Industrial Automation Products Ltd., Chengdu",
             "Mitsubishi Electric Corporation", "OMRON Corporation", "Beckhoff Automation GmbH",
             "Phoenix Contact GmbH & Co. KG", "WAGO Kontakttechnik GmbH", "Moxa.Inc", "MOXA TECHNOLOGIES CORP., LTD.",
             "Hirschmann Automation and Control GmbH", "ABB AG", "Emerson Process Management Power & Water Solutions, Inc.",
             "Lantronix", "HMS Industrial Networks", "ADVANTECH CO., LTD.", "Johnson Controls, Inc.", "Tridium, Inc.",
             "Yokogawa Electric Corporation", "Digi International Inc", "eWON SA"]
MEDICAL_MAKERS = ["GE Healthcare", "GE Medical System(China) Co., Ltd.", "Philips Patient Monitoring",
                  "Philips Medical Systems - Cardiac and Monitoring Systems (CM", "Philips Healthcare PCCI",
                  "Siemens AG, Healthcare Sector", "Drägerwerk AG & Co. KG aA", "Draeger Medical Systems, Inc.",
                  "Mindray Co., Ltd.", "Baxter International Inc", "B.Braun Melsungen AG", "FRESENIUS-VIAL",
                  "Medtronic CRM", "Hill-Rom", "Welch Allyn, Inc.", "NIHON KOHDEN AMERICA", "SPACELABS MEDICAL",
                  "Masimo Corporation", "Carestream Health, Inc.", "Becton, Dickinson  and Company", "ICU Medical, Inc.",
                  "Carefusion", "ZOLL Lifecor Corporation", "Nonin Medical Inc.", "BIOTRONIK GmbH & Co",
                  "Abbott Point of Care", "Roche Diagnostics GmbH", "Stryker Corporation", "ESAOTE S.p.A.",
                  "Omron Healthcare Co., Ltd", "Karl Storz Imaging", "Varex Imaging", "SIRONA DENTAL SYSTEMS GmbH & Co. KG"]
# r1 (pen MINOR-1 ruling, 2 Dec): widened with names that are only OT or only medical, each as the 1 Dec oui.csv prints it.
OT_MAKERS += ["Red Lion Controls, LP", "Red Lion Controls Inc.", "RuggedCom Inc.", "RuggedCom", "SCHWEITZER ENGINEERING",
              "HIMA PAUL HILDEBRANDT GmbH Co. KG", "Invensys", "Invensys Controls UK Limited", "Unitronics LTD",
              "B&R Industrial Automation GmbH ", "Bosch Rexroth AG", "Bosch Rexroth (Changzhou) Co. Ltd.",
              "Westermo Network Technologies AB", "Westermo Neratec AG",
              "TOSHIBA MITSUBISHI-ELECTRIC INDUSTRIAL SYSTEMS CORPORATION", "MITSUBISHI ELECTRIC AUTOMATION (CHINA) LTD.",
              "Honeywell Environmental & Combustion Controls", "Honeywell Connected Building", "YAMATAKE-HONEYWELL CO., LTD."]
MEDICAL_MAKERS += ["Maquet GmbH", "Maquet Critical Care AB", "Getinge Sterilization AB", "Physio-Control, Inc",
                   "Mortara Instrument, Inc.", "SCHILLER AG", "FUKUDA DENSHI CO., LTD.", "Medison Co., Ltd.",
                   "MEDISON Xray Co., Ltd", "Respironics, Inc.", "ResMed Ltd", "Sysmex Corporation", "Beckman Coulter K.K.",
                   "BECKMAN LAB. AUTOMATION DIV.", "VARIAN", "DATEX DIVISION OF", "GE Healthcare"]
# deferred (pen, 2 Dec): broad conglomerate names whose cards are often handhelds, cameras or office gear; leave_alone would
# hide them from the scan. Near-misses of the new terms too.
DEFERRED_OR_NEAR = ["Honeywell", "Honeywell SPS", "Honeywell International Inc", "GENERAL ELECTRIC CORPORATION",
                    "General Electric Digital Energy", "OLYMPUS CORPORATION", "OLYMPUS IMAGE SYSTEMS, INC.",
                    "Zahner-Elektrik Ingeborg Zahner-Schiller GmbH & Co. KG.", "Beckmann GmbH", "Mitsubishi Precision Co.,LTd.",
                    "MITSUBISHI CHEMICAL AMERICA, INC.", "Himachal Futuristic Communications Ltd", "Himax Technologies, Inc",
                    "APC by Schneider Electric"]


NOT_OT_OR_MEDICAL = ["Fujitsu Siemens Computers", "Philips Lighting BV", "Philips Oral Healthcare, Inc.", "Dell Inc.",
                     "Apple, Inc.", "Bytedance", "TALARIS SYSTEMS, INC.", "Jaewoncnc", "DIGI I'S LTD", "Hewlett Packard"]


@pytest.mark.parametrize("maker", OT_MAKERS)
def test_an_ot_maker_card_is_ot(maker):
    got = sigs(dev([80], maker))
    assert "ot-maker" in got and "medical-maker" not in got, got


@pytest.mark.parametrize("maker", MEDICAL_MAKERS)
def test_a_medical_maker_card_is_medical_first(maker):
    """Siemens or Omron healthcare cards match both: the medical row is first, so a reader is told medical."""
    assert sigs(dev([80], maker))[:1] == ("medical-maker",)


@pytest.mark.parametrize("maker", NOT_OT_OR_MEDICAL + DEFERRED_OR_NEAR)
def test_other_makers_are_neither(maker):
    got = sigs(dev([22, 445], maker))
    assert "ot-maker" not in got and "medical-maker" not in got, got


@pytest.mark.parametrize("maker", ["Rockwell Automation", "GE Healthcare"])
def test_a_maker_without_a_card_is_nothing(maker):
    device = dev([80], on_link=False)
    device["vendor"] = maker
    assert "ot-maker" not in sigs(device) and "medical-maker" not in sigs(device)


def test_a_maker_on_both_lists_is_ot_before_network():
    """Nokia Siemens Networks matches network-maker too: the OT row is recorded first, and the tier is leave_alone."""
    box = dev([22, 80], "Nokia Siemens Networks GmbH & Co. KG.")
    got = sigs(box)
    assert got[0] == "ot-maker" and "network-maker" in got
    assert tiers.decide(box, got, RS).tier == tiers.LEAVE_ALONE


@pytest.mark.parametrize("device", [dev([5006, 5007]), dev([4840]), dev([2761]), dev([80], "Rockwell Automation"),
                                    dev([80], "GE Healthcare")], ids=["melsec", "opc-ua", "dicom-tls", "ot-maker",
                                                                      "medical-maker"])
def test_every_new_signal_is_leave_alone_and_light_reads_only_under_the_opt_in(device):
    d = tiers.decide(device, sigs(device), RS)
    assert (d.tier, d.rule) == (tiers.LEAVE_ALONE, 1)
    d = tiers.decide(device, sigs(device), RS, ot_light=True)
    assert (d.tier, d.rule) == (tiers.TRULY_FRAGILE, 2)


def test_the_report_names_each_new_signature():
    assert _signature_name("ot-maker") == "OT, ICS or building control"
    assert _signature_name("ot-ics-melsec") == "OT, ICS or building control"
    assert _signature_name("medical-maker") == "medical device"


def test_the_scope_page_names_each_new_signature():
    js = (REPO / "app" / "static" / "ui" / "pages" / "scope.js").read_text()
    words = js[js.index("const SIG_WORDS = ["):js.index("]];", js.index("const SIG_WORDS = ["))]
    assert "['ot-maker', 'May be industrial control equipment']" in words


@needs_node
def test_settings_says_a_maker_matched_for_the_maker_rows():
    js = ("globalThis.document = { querySelector: () => null };"
          f"import('{(REPO / 'app' / 'static' / 'ui' / 'model.js').as_uri()}').then((m) => console.log(JSON.stringify("
          "[['ot-maker', \"network card maker 'Rockwell Automation'\"], ['medical-maker', \"network card maker 'GE Healthcare'\"],"
          " ['ot-ics-melsec', 'TCP 5006 + 5007 open']].map(([s, w]) => m.fragileWhy(s, w)))));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert out.returncode == 0, out.stderr
    ot, med, melsec = json.loads(out.stdout)
    assert ot["type"] == "Likely industrial control" and ot["why"].startswith("Card maker also makes industrial control equipment")
    assert "Rockwell Automation" in ot["why"]
    assert med["type"] == "Likely medical device" and med["why"].startswith("Card maker also makes medical equipment")
    assert "port" not in med["why"].split("(")[0]
    assert melsec["type"] == "Likely industrial control" and "TCP 5006 + 5007" in melsec["why"]   # rules.py's format


# --- pen condition 1 (2 Dec, §1.3 rule 1 "every OT/medical device", fail closed): the tier is leave_alone when ANY recorded
# signature is OT/medical, not only the first; row order sets only the label shown. Two-maker names are made up (the 1 Dec
# oui.csv copy holds none matching camera/network/power/bmc and OT/medical; only Nokia Siemens Networks: network + OT).
TWO_SIGNALS = [  # (vendor or "", ports, the non-OT/medical signature, the OT/medical one)
    ("Hikvision Siemens Example", [80], "camera-maker", "ot-maker"),
    ("Hikvision Medical Example", [80], "camera-maker", "medical-maker"),
    ("Cisco Rockwell Automation Example", [22, 80], "network-maker", "ot-maker"),
    ("Schneider Medical Example", [80], "power-maker", "medical-maker"),
    ("Dell Siemens Example", [443], "bmc-maker", "ot-maker"),
    ("Hangzhou Hikvision Digital Technology Co.,Ltd.", [80, 502], "camera-maker", "ot-ics-ports"),
    ("Cisco Systems, Inc", [22, 2762], "network-maker", "medical-ports"),
]
OUI_TWO = {f"0010{i:02X}": v for i, (v, *_rest) in enumerate(TWO_SIGNALS)}


def _classified(tmp_path, i, ruleset):
    vendor, ports, *_ = TWO_SIGNALS[i]
    run = tmp_path / f"run{i}-{len(list(tmp_path.iterdir()))}"
    run.mkdir()
    (run / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.30", "mac": f"00:10:{i:02x}:00:00:01",
                                                 "seen_by": "tcp+arp", "ttl": 64, "os_family_guess": "unix-like"}]))
    (run / "ports.json").write_text(json.dumps({"192.0.2.30": [
        {"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [], "scripts": {},
         "cert_sha1": None} for p in ports]}))
    from helpers import make_scope
    return autofragile.classify(run, OUI_TWO, make_scope(["192.0.2.0/24"]), ruleset, extra_only=())["192.0.2.30"]


@pytest.mark.parametrize("i", range(len(TWO_SIGNALS)), ids=[f"{a}+{b}" for *_x, a, b in TWO_SIGNALS])
def test_any_ot_or_medical_signature_makes_the_device_leave_alone_whatever_the_row_order(tmp_path, i):
    import dataclasses
    import itertools
    vendor, ports, other, ot = TWO_SIGNALS[i]
    device, firsts = dev(ports, vendor), []
    for ruleset in (RS, dataclasses.replace(RS, fragile=list(reversed(RS.fragile)))):
        recorded = autofragile.recorded_signatures(_classified(tmp_path, i, ruleset))
        assert recorded is not None and {other, ot} <= set(recorded)
        firsts.append(recorded[0])
        for perm in itertools.permutations(recorded):
            d = tiers.decide(device, perm, RS)
            assert (d.tier, d.rule, d.promotable) == (tiers.LEAVE_ALONE, 1, False), (perm, d)
            assert ot in d.why
            d = tiers.decide(device, perm, RS, ot_light=True)
            assert (d.tier, d.rule) == (tiers.TRULY_FRAGILE, 2), (perm, d)
    # in one of the two orders the label shown (the first id) is not an OT/medical row: the tier did not follow the label
    assert any(RS.tiers[f] != "ot_medical" for f in firsts), firsts


def test_no_shipped_camera_row_and_ot_or_medical_row_share_a_one_maker_name():
    """The count the pen asked for (2 Dec): IEEE names matching camera-maker and ot-maker/medical-maker. Pinned on a sample
    of real camera names; the full oui.csv count (0 on the 1 Dec copy) is in the branch notes."""
    for name in ("Hangzhou Hikvision Digital Technology Co.,Ltd.", "Zhejiang Dahua Technology Co., Ltd.",
                 "Axis Communications AB", "Bosch Security Systems B.V.", "Honeywell Video Systems"):
        got = sigs(dev([80], name))
        assert "camera-maker" in got and "ot-maker" not in got and "medical-maker" not in got, (name, got)


# --- pen condition 2 (2 Dec): 5006 alone, beside web ports only, is the Bokeh case: its own test, not the pair's inverse.
# r0 safety MINOR-2: through the real classify, on hosts the product would judge (off-link, and an Intel card), with the run's
# own extra_ports list as extra_only (the pipeline's), for every profile.
def _bokeh_run(tmp_path, ports, mac, profile, naabu):
    from helpers import make_scope
    from scanengine.engagement import load_profiles
    run = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
    run.mkdir()
    (run / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.31", "mac": mac, "seen_by": "tcp+arp" if mac else "tcp",
                                                 "ttl": 64, "os_family_guess": "unix-like"}]))
    (run / "ports.json").write_text(json.dumps({"192.0.2.31": [
        {"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [], "scripts": {},
         "cert_sha1": None} for p in ports]}))
    extra = autofragile.extra_ports(load_profiles(REPO / "config" / "profiles.yml")[profile], (), RS, naabu)
    return autofragile.classify(run, {"001009": "Intel Corporate"}, make_scope(["192.0.2.0/24"]), RS,
                                extra_only=extra).get("192.0.2.31")


@pytest.mark.parametrize("mac", ["", "00:10:09:00:00:01"], ids=["off-link", "intel-card"])
@pytest.mark.parametrize("profile, naabu", [("quick", True), ("standard", True), ("full", False), ("full", True)])
def test_bokeh_5006_beside_web_ports_only_stays_an_ordinary_host(tmp_path, mac, profile, naabu):
    assert _bokeh_run(tmp_path, [5006, 80, 443], mac, profile, naabu) is None
    pair = _bokeh_run(tmp_path, [5006, 5007, 80, 443], mac, profile, naabu)
    assert pair is not None and pair["signature"] == "ot-ics-melsec"


# --- mutant survivor RX12 (2 Dec): each word-bounded term must not match inside a longer word (unknown networks: a name we
# have never seen). Made-up names, except Zollner (an electronics contract maker) and Abbey Systems (in the 1 Dec copy).
@pytest.mark.parametrize("name", ["Pomrono Example Ltd", "Gizmoxa Example GmbH", "Wagonwheel Example Inc", "Emersonia Example",
                                  "Siemensstadt Example AG", "Zollner Elektronik AG", "Baxterwood Example", "Abbey Systems Ltd",
                                  "Jaewoncnc", "Paramedicals Example"])
def test_a_word_bounded_term_inside_a_longer_word_is_neither(name):
    got = sigs(dev([80], name))
    assert "ot-maker" not in got and "medical-maker" not in got, (name, got)


def test_the_old_fix1_stand_in_4840_now_marks_a_printer_nic_ot():
    """FIX 1's tests used 4840 as a made-up site extra that spared a printer NIC (web ports only); since T2 it is OPC UA,
    an OT signature port: the same device is now fragile and left alone (the cautious direction; those tests use 23456)."""
    box = dev([80, 443, 4840], "HP Inc.")
    assert sigs(box)[:1] == ("ot-ics-ports",) and tiers.decide(box, sigs(box), RS).tier == tiers.LEAVE_ALONE


# --- r0 safety MUST-1 (pen pick A, 2 Dec): ot-ics-melsec lists no port. Listing 5006/5007 would show a device ports main never
# showed; an unknown card maker with HTTPS + 5007 then failed ports_only and the bare view stripped 443 too: the mark was lost.
# Through the real classify, with what each profile's own extra call would list (the port is shown only if a list names it).
@pytest.mark.parametrize("port", [5006, 5007])
@pytest.mark.parametrize("profile, naabu", [("quick", True), ("standard", True), ("full", False)])
def test_an_unknown_maker_with_https_and_one_melsec_port_keeps_its_mark(tmp_path, port, profile, naabu):
    from helpers import make_scope
    from scanengine.engagement import load_profiles
    extra = autofragile.extra_ports(load_profiles(REPO / "config" / "profiles.yml")[profile], (), RS, naabu)
    listed = [p for p in (443, port) if p == 443 or p in extra]
    run = tmp_path / "run"
    run.mkdir()
    (run / "hosts.json").write_text(json.dumps([{"ip": "192.0.2.32", "mac": "00:10:0a:00:00:01", "seen_by": "tcp+arp",
                                                 "ttl": 64, "os_family_guess": "unix-like"}]))
    (run / "ports.json").write_text(json.dumps({"192.0.2.32": [
        {"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": [], "scripts": {},
         "cert_sha1": None} for p in listed]}))
    got = autofragile.classify(run, {"00100A": "Shenzhen Example Tech Co., Ltd."}, make_scope(["192.0.2.0/24"]), RS,
                               extra_only=extra).get("192.0.2.32")
    assert got is not None and got["signature"] == "embedded-unknown-maker"
    assert port not in extra                                     # main never listed it; T2 must not either


def test_the_melsec_row_lists_no_port():
    melsec = next(s for s in RS.fragile if s.id == "ot-ics-melsec")
    assert melsec.list_ports is False and not set(MELSEC) & set(autofragile.signature_ports(RS))
