"""NEXT 429 O2 (427 safety r0 out-of-diff O2; C6: what "monitored" means): a register row whose connection_status is
none of the four the scanner reads (active, disconnected, never_connected, pending) — a Wazuh state added after this was
written, or a garbled register — matched no wazuh_status condition at all, so a Windows server with such an agent got no
SIEM finding (not windows-no-agent: an agent is registered; not agent-not-reporting: the word is not in its list), and an
empty status even read as ACTIVE. Now any other word reads as `unknown`: never monitored (agent_active stays == active),
the raw word kept in the device's wazuh record and shown beside it (`unknown (<raw word>)`), and its own medium finding,
`agent-status-unknown`, on the five roles agent-not-reporting covers. is_stale is unchanged. Pen 2 Dec: approved as
proposed. Synthetic RFC 5737 data only; the register is planted."""
import json
from pathlib import Path

import pytest

from scanengine import report
from scanengine.inventory import agent_active, agent_status, build, fleet
from scanengine.rules import WAZUH_STATUSES, _check_when, load, matches
from test_agent_health import KEEP_NEW, SCOPE, SILENT, agent, dev, fired, plant

def agent_status_text(device):
    from scanengine.inventory import agent_status_text as text      # RED: a missing name fails each test, not the file
    return text(device)


CONFIG_RULES = Path(__file__).resolve().parents[1] / "config" / "rules.yml"
FIVE_ROLES = {"windows", "linux", "domain-controller", "pam-vault", "jump-server"}
WORDS = {"future": "upgrading", "garbled": "act\ufffdve", "blank": "", "case": "Active", "padded": "active ",
         "absent": "absent", "unknown": "unknown"}


@pytest.mark.parametrize("raw", WORDS.values(), ids=WORDS.keys())
def test_a_word_the_scanner_does_not_know_reads_unknown_never_active(raw):
    d = dev("windows", dict(SILENT, status=raw))
    assert agent_status(d) == "unknown" and not agent_active(d)
    assert matches(d, {"wazuh_status": "unknown"}) and matches(d, {"wazuh": "absent"})
    others = {"absent", "active", "disconnected", "never_connected", "pending"}
    assert not any(matches(d, {"wazuh_status": o}) for o in others)


@pytest.mark.parametrize("raw", [None, 3, ["active"]], ids=["null", "int", "list"])
def test_a_status_that_is_not_text_reads_unknown_too(raw):
    d = dev("windows", dict(SILENT, status=raw))
    assert agent_status(d) == "unknown" and not agent_active(d)


def test_the_four_known_words_and_the_legacy_record_are_unchanged():
    for word in ("active", "disconnected", "never_connected", "pending"):
        assert agent_status(dev("windows", dict(SILENT, status=word))) == word
    legacy = {k: v for k, v in SILENT.items() if k != "status"}       # before statuses only active agents were mapped
    assert agent_status(dev("windows", legacy)) == "active"
    assert agent_status(dev("windows", None)) == "absent"


def test_unknown_is_a_status_a_rule_may_name():
    assert "unknown" in WAZUH_STATUSES
    assert _check_when({"wazuh_status": "unknown"}) is None
    assert _check_when({"wazuh_status": ["unknown", "pending"]}) is None


def test_the_device_keeps_the_raw_word_and_shows_it(tmp_path):
    plant(tmp_path, ["192.0.2.9", "192.0.2.10"], [agent("7", "pc-b", "192.0.2.9", "upgrading", KEEP_NEW),
                                                  agent("8", "pc-c", "192.0.2.10", "", KEEP_NEW)])
    devices = {d["id"]: d for d in build(tmp_path, {}, SCOPE)}
    b, c = devices["192.0.2.9"], devices["192.0.2.10"]
    assert b["wazuh"]["status"] == "upgrading" and agent_status(b) == "unknown"
    assert agent_status_text(b) == "unknown (upgrading)"
    assert c["wazuh"]["status"] == "" and agent_status(c) == "unknown" and not agent_active(c)   # no longer active
    assert agent_status_text(c) == "unknown"
    f = fleet(tmp_path, list(devices.values()))
    assert (f["active"], f["not_reporting"]) == (0, 2)
    assert {a["status"] for a in f["agents"]} == {"upgrading", ""}


def test_the_shown_word_is_one_short_printable_line():
    d = dev("windows", dict(SILENT, status="up\ngrading\x1b[31m" + "x" * 100))
    text = agent_status_text(d)
    assert text.startswith("unknown (up?grading?[31m") and text.endswith(")") and len(text) <= len("unknown ()") + 40
    assert text.isprintable()


@pytest.mark.parametrize("ports,role", [((445,), "windows"), ((22, 111), "linux"),
                                        ((53, 88, 389, 445), "domain-controller")])
def test_a_server_or_workstation_with_an_unknown_status_gets_its_own_finding(ports, role):
    hits = fired(dev(None, dict(SILENT, status="upgrading"), ports=ports))
    assert "agent-status-unknown" in hits
    assert not {"agent-not-reporting", "windows-no-agent", "tier0-no-agent"} & hits


@pytest.mark.parametrize("ports", [(554,), (9100,), (8080,)])     # camera, printer, unknown
def test_a_camera_printer_or_unknown_device_gets_none(ports):
    assert "agent-status-unknown" not in fired(dev(None, dict(SILENT, status="upgrading"), ports=ports))


def test_the_known_states_never_fire_it():
    for status in ("active", "disconnected", "never_connected", "pending"):
        assert "agent-status-unknown" not in fired(dev(None, dict(SILENT, status=status)))
    assert "agent-status-unknown" not in fired(dev(None, None))
    assert "agent-status-unknown" not in fired(dev(None, dict(SILENT, status="upgrading"), checked=False))


def test_the_rule_reads_as_approved():
    rs = load(CONFIG_RULES)
    assert rs.errors == []
    rule = next(r for r in rs.rules if r.id == "agent-status-unknown")
    silent = next(r for r in rs.rules if r.id == "agent-not-reporting")
    assert rule.severity == "medium" and rule.title == "SIEM agent in a state the scanner does not know"
    assert rule.action == ("Check the agent's status on the manager; the scanner reads only active, disconnected, "
                           "never_connected and pending.")
    assert set(rule.when["role_in"]) == set(silent.when["role_in"]) == FIVE_ROLES
    assert rule.when["wazuh_status"] in ("unknown", ["unknown"])


def unknown_run(tmp_path, raw):
    from test_report_context import AGENTED, CAMERA, WORKSTATION, plant as plant_run, run_files
    odd = dict(WORKSTATION, wazuh=dict(SILENT, name="admin.lab", os="Windows", status=raw, other_agents=[]))
    run_dir = plant_run(tmp_path, artefacts=run_files({"inventory.json": [AGENTED, CAMERA, odd]}))
    (run_dir / "wazuh_agents.json").write_text(json.dumps([agent("3", "file01.lab", "192.0.2.5"),
                                                           agent("7", "admin.lab", "192.0.2.9", raw, KEEP_NEW)]))
    return run_dir


def test_report_section_4_shows_unknown_with_the_raw_word(tmp_path, lab_site):
    from test_report_context import NOW
    ctx = report.build_context(unknown_run(tmp_path, "<b>upgrading</b>"), lab_site, NOW)
    assert [(a["id"], a["status"]) for a in ctx["coverage"]["status_unknown"]] == [
        ("192.0.2.9", "unknown (<b>upgrading</b>)")]
    assert [a["id"] for a in ctx["coverage"]["with_agent"]] == ["192.0.2.5"]
    row = next(r for r in ctx["appendix_inventory"] if r["id"] == "192.0.2.9")
    assert row["agent_status"] == "unknown"
    html = report.render_main(ctx)
    assert "unknown (&lt;b&gt;upgrading&lt;/b&gt;)" in html and "<b>upgrading</b>" not in html


@pytest.fixture
def lab_site(tmp_path):
    from scanengine.site import load_site
    from test_report_context import make_site
    make_site(tmp_path)
    return load_site("lab", root=tmp_path)


def test_a_register_row_without_a_status_reads_unknown_a_device_record_without_one_stays_active(tmp_path):
    """safety r0 M3 (pen 2 Dec: option a): every register format since statuses carries one, so a row without it is
    no legacy row and never reads monitored; the legacy case is an older inventory's DEVICE record, which stays active."""
    row = {k: v for k, v in agent("7", "pc-b", "192.0.2.9", "active", KEEP_NEW).items() if k != "status"}
    plant(tmp_path, ["192.0.2.9"], [row])
    (d,) = build(tmp_path, {}, SCOPE)
    assert agent_status(d) == "unknown" and not agent_active(d)
    assert "agent-status-unknown" in fired(dev(None, d["wazuh"]))            # its record, on a Windows host
    assert fleet(tmp_path, [d])["not_reporting"] == 1                   # the fleet and the device now agree
    legacy = {k: v for k, v in SILENT.items() if k != "status"}
    assert agent_status(dev("windows", legacy)) == "active"
