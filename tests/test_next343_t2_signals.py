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


def test_the_signature_ports_gain_the_ten_added_ports():
    got = autofragile.signature_ports(RS)
    assert set(OT_ADDED + MELSEC + DICOM_ADDED) <= set(got) and len(got) == len(set(got)) == 37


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


@pytest.mark.parametrize("maker", NOT_OT_OR_MEDICAL)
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
          " ['ot-ics-melsec', 'TCP 5006, 5007 open']].map(([s, w]) => m.fragileWhy(s, w)))));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    ot, med, melsec = json.loads(out.stdout)
    assert ot["type"] == "Likely industrial control" and ot["why"].startswith("Industrial control maker")
    assert "Rockwell Automation" in ot["why"]
    assert med["type"] == "Likely medical device" and med["why"].startswith("Medical equipment maker")
    assert "port" not in med["why"].split("(")[0]
    assert melsec["type"] == "Likely industrial control" and "TCP 5006, 5007" in melsec["why"]
