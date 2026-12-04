"""NEXT 496 (C3, client-facing wording): why a device's role is unknown, one reason per device.

The rule is `scanengine.roles.unknown_reason`, in the brief's order: no open ports, randomised MAC
(privacy), fragile: not probed, services seen, no matching rule. Every surface uses that one
function: the report (p2 caption, p6 summary + rows, Annex A), the console pages, and the feed.
Fixed words only — a planted field in a run's inventory is never trusted, and a reason is escaped
like the other fields.

All devices are made up, on RFC 5737 addresses; no scanner, no network, no run data."""
import re
import sys
from html import unescape
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import test_report_context as t                                   # noqa: E402
from scanengine import report_main, roles                          # noqa: E402
from scanengine.report import build_context, render_annex, render_main  # noqa: E402
from scanengine.site import load_site                              # noqa: E402

NO_PORTS = "no open ports"
RANDOM = "randomised MAC (privacy)"
FRAGILE = "fragile: not probed"
SERVICES = "services seen, no matching rule"


def dev(ip, *, role="unknown", ports=(), macs=(), vendor="", fragile=False, names=None, **extra) -> dict:
    raw = ports
    return {"id": ip, "ips": [ip], "macs": list(macs) if macs is not None else None, "vendor": vendor,
            "names": names or {"netbios": None, "rdp": None, "tls": []},
            "ports": ([p if isinstance(p, dict) else {"port": p, "proto": "tcp", "service": "", "product": ""}
                       for p in raw] if isinstance(raw, list) else raw),
            "fragile": fragile, "role": role, "evidence": [], **extra}


# --- the rule: each reason, the order, and a known role ---------------------------------------

def test_no_open_ports_is_the_first_reason():
    assert roles.unknown_reason(dev("192.0.2.1", ports=[])) == NO_PORTS


def test_randomised_mac_privacy_from_the_locally_administered_bit():
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["02:11:22:33:44:55"])) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["da-a1-19-00-00-01"])) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["f20000000002"])) == RANDOM


def test_the_oui_readers_private_mac_word_is_the_same_reason():
    assert roles.unknown_reason(dev("192.0.2.3", ports=[22], vendor="Private MAC (randomized)")) == RANDOM


def test_fragile_not_probed_when_the_ports_did_not_earn_a_randomised_mac_reason():
    assert roles.unknown_reason(dev("192.0.2.4", ports=[80], macs=["00:00:00:00:00:01"],
                                  fragile=True)) == FRAGILE


def test_services_seen_no_matching_rule_is_the_last_reason():
    assert roles.unknown_reason(dev("192.0.2.5", ports=[8080], macs=["00:00:00:00:00:01"])) == SERVICES


def test_the_order_is_first_match_wins():
    """A fragile device with no open port is 'no open ports'; a fragile private-MAC device with a
    port is 'randomised MAC (privacy)': the earlier reason always wins."""
    assert roles.unknown_reason(dev("192.0.2.6", ports=[], fragile=True)) == NO_PORTS
    both = dev("192.0.2.7", ports=[80], macs=["02:00:00:00:00:01"], fragile=True)
    assert roles.unknown_reason(both) == RANDOM


@pytest.mark.parametrize("role", ["printer", "linux", "network-device", "windows"])
def test_a_known_role_has_no_reason(role):
    assert roles.unknown_reason(dev("192.0.2.8", role=role, ports=[])) is None


def test_the_unknown_spellings_all_get_a_reason():
    for role in ("unknown", None, "", "unknown"):
        assert roles.unknown_reason(dev("192.0.2.9", role=role, ports=[])) == NO_PORTS
    no_key = dev("192.0.2.9", ports=[]); del no_key["role"]
    assert roles.unknown_reason(no_key) == NO_PORTS


@pytest.mark.parametrize("bad", [None, "ports", [{"port": "22"}], [{"proto": "tcp"}], [None],
                                 [{"port": True}], [{"port": 22.0}]])
def test_malformed_port_records_read_as_no_open_ports(bad):
    """A list with no usable port record is 'no open ports'; junk is not an open port."""
    assert roles.unknown_reason(dev("192.0.2.10", ports=bad)) == NO_PORTS


def test_one_usable_port_among_junk_is_a_service_seen():
    assert roles.unknown_reason(dev("192.0.2.10", ports=[{"port": 22}, "junk"])) == SERVICES


@pytest.mark.parametrize("macs", [None, "02:00:00:00:00:01", [None], ["zz:zz"], ["02:00:00:00:00:0"], ["00:00:00:00:00:01"]])
def test_only_a_real_locally_administered_mac_counts(macs):
    """The second hex digit's 0x2 bit, exactly as oui.vendor reads it; a torn MAC does not."""
    assert roles.unknown_reason(dev("192.0.2.11", ports=[22], macs=macs)) == SERVICES


def test_the_reason_never_uses_raw_text_from_the_record():
    hostile = dev("192.0.2.12", ports=[22], vendor="<script>alert(1)</script>",
                  names={"netbios": "<img src=x onerror=1>", "rdp": None, "tls": []})
    assert roles.unknown_reason(hostile) == SERVICES
    assert roles.unknown_reason(dev("192.0.2.12", ports=[], role_why="<script>alert(1)</script>")) == NO_PORTS
    assert roles.unknown_reason(dev("192.0.2.12", ports=[22], role_unknown_why="no open ports")) == SERVICES


# --- summary counts ----------------------------------------------------------------------------

def test_counts_per_reason_in_the_fixed_order_and_zeroes_left_out():
    devices = [dev("192.0.2.20", ports=[]),
               dev("192.0.2.21", ports=[22], macs=["02:00:00:00:00:01"]),
               dev("192.0.2.22", ports=[80], fragile=True),
               dev("192.0.2.23", ports=[8080]),
               dev("192.0.2.24", ports=[22], role="linux")]
    assert roles.unknown_reason_counts(devices) == [(NO_PORTS, 1), (RANDOM, 1), (FRAGILE, 1), (SERVICES, 1)]
    assert roles.unknown_reason_tally(devices) == {NO_PORTS: 1, RANDOM: 1, FRAGILE: 1, SERVICES: 1}
    assert roles.unknown_reason_counts([dev("192.0.2.20", ports=[]),
                                        dev("192.0.2.21", ports=[], role="printer")]) == [(NO_PORTS, 1)]


def test_counts_are_safe_on_junk():
    assert roles.unknown_reason_counts(None) == []
    assert roles.unknown_reason_counts([None, "x", 3]) == []


# --- the report --------------------------------------------------------------------------------

def _ctx(tmp_path, devices):
    t.make_site(tmp_path)
    return build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices})),
                         load_site(t.SITE, root=tmp_path), t.NOW)


def _text(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<style.*?</style>", " ", html, flags=re.S))).split())


def test_the_report_summary_counts_each_reason_and_each_row_says_its_own(tmp_path):
    devices = [t.device("192.0.2.5", netbios="NOPORTS", role="unknown", ports=[]),
               t.device("192.0.2.6", netbios="RAND", role="unknown", ports=[t.port(22)],
                        macs=["02:11:22:33:44:55"]),
               t.device("192.0.2.7", netbios="FRAG", role="unknown", ports=[t.port(80)], fragile=True),
               t.device("192.0.2.8", netbios="SVC", role="unknown", ports=[t.port(8080)]),
               t.device("192.0.2.9", netbios="KNOWN", role="linux", ports=[t.port(22)])]
    ctx = _ctx(tmp_path, devices)
    assert ctx["kpis"]["unknown_role"] == 4
    assert ctx["unknown_reason_counts"] == [(NO_PORTS, 1), (RANDOM, 1), (FRAGILE, 1), (SERVICES, 1)]
    main = _text(render_main(ctx))
    assert "4 of them could not be given a type yet: 1 no open ports; 1 randomised MAC (privacy); " \
           "1 fragile: not probed; 1 services seen, no matching rule." in main
    # "What the devices are" carries the per-reason counts, not a bare unknown total
    net = re.search(r'<section class="page" id="network">(.*?)</section>', render_main(ctx), re.S).group(1)
    for why in (NO_PORTS, RANDOM, FRAGILE, SERVICES):
        assert re.search(rf"<div>{re.escape(why)}</div><div class=\"mono\">1</div>", net), why
    annex = _text(render_annex(ctx))
    for why in (NO_PORTS, RANDOM, FRAGILE, SERVICES):
        assert why in annex


def test_the_reason_is_escaped_in_the_report(tmp_path, monkeypatch):
    """The reason is fixed text, but the template must still escape it like the other fields: a
    monkeypatch that puts markup in the reason's place must not create an element."""
    monkeypatch.setattr(report_main, "unknown_reason", lambda d: "<script>alert(1)</script>")
    monkeypatch.setattr(roles, "unknown_reason", lambda d: "<script>alert(1)</script>")
    monkeypatch.setattr(roles, "UNKNOWN_REASONS", ("<script>alert(1)</script>",))
    monkeypatch.setattr(report_main, "UNKNOWN_REASON_ORDER", ("<script>alert(1)</script>",))
    ctx = _ctx(tmp_path, [t.device("192.0.2.7", netbios="BOX02", role="unknown", ports=[t.port(8888)])])
    for page in (render_main(ctx), render_annex(ctx)):
        assert "<script>alert(1)</script>" not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert "<script" not in page


def test_a_known_role_shows_no_reason_in_the_report(tmp_path):
    ctx = _ctx(tmp_path, [t.device("192.0.2.9", netbios="KNOWN", role="linux", ports=[t.port(22)])])
    page = _text(render_main(ctx))
    assert "No role:" not in page and "could not be given a type yet" in page
    assert "unknown_reasons" in ctx and ctx["unknown_reasons"] == {}
    assert ctx["unknown_reason_counts"] == []


# --- the console pages -------------------------------------------------------------------------

def test_rundata_kpis_carry_the_reason_and_the_counts(tmp_path):
    from app import rundata
    t.make_site(tmp_path)
    devices = [t.device("192.0.2.5", role="unknown", ports=[]),
               t.device("192.0.2.6", role="unknown", ports=[t.port(22)], macs=["02:00:00:00:00:01"]),
               t.device("192.0.2.7", role="linux", ports=[t.port(22)])]
    run = t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices}))
    rd = rundata.load_run(run.parent.parent, t.SITE, t.RUN_ID, sites_root=tmp_path)
    k = rundata.kpis(rd)
    assert k["unknown_role"] == 2
    assert k["unknown_reason_counts"] == [(NO_PORTS, 1), (RANDOM, 1)]
    assert k["unknown_reasons"] == {"192.0.2.5": NO_PORTS, "192.0.2.6": RANDOM}


def test_the_console_device_rows_carry_the_reason(tmp_path):
    from app import rundata, web_hosts
    rd = rundata.RunData(site=t.SITE, run_id=t.RUN_ID, dir=tmp_path, state={})
    row = web_hosts._row(rd, dev("192.0.2.5", ports=[]))
    assert row["role"] == "unknown" and row["role_why"] == NO_PORTS
    detail = web_hosts._detail(dev("192.0.2.6", ports=[22], macs=["02:00:00:00:00:01"]))
    assert detail["role_why"] == RANDOM
    assert web_hosts._detail(dev("192.0.2.7", role="printer", ports=[]))["role_why"] is None


def test_the_unclassified_page_says_why_and_counts(tmp_path):
    from app.main import create_app
    from fastapi.testclient import TestClient
    from scanengine.run import RunState, StageState
    import json
    runs = tmp_path / "runs"; (runs / t.SITE).mkdir(parents=True)
    sites = tmp_path / "sites"; sites.mkdir()
    t.make_site(sites)
    run = runs / t.SITE / t.RUN_ID
    run.mkdir(parents=True)
    devices = [t.device("192.0.2.5", role="unknown", ports=[]),
               t.device("192.0.2.6", role="unknown", ports=[t.port(22)], macs=["02:00:00:00:00:01"]),
               t.device("192.0.2.7", role="linux", ports=[t.port(22)])]
    RunState(id=t.RUN_ID, range=t.RANGE, profile=t.PROFILE, started=t.STARTED, scanner_ip=t.SCANNER,
             privileged=True, stages={"analyse": StageState(state="done")}, state="done",
             finished=t.FINISHED, site=t.SITE, engagement=None, tools={}).save(run)
    (run / "inventory.json").write_text(json.dumps(devices))
    (run / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))
    app = create_app(runs, sites, launcher=lambda *a: None)
    body = TestClient(app, base_url="http://127.0.0.1:8765").get(f"/runs/{t.SITE}/{t.RUN_ID}/unclassified").text
    assert f"{NO_PORTS}" in body and f"{RANDOM}" in body
    assert "1 no open ports" in body and "1 randomised MAC (privacy)" in body
    assert "192.0.2.7" not in body                       # a known role is not on the page


def test_classic_dashboard_line_counts_per_reason(tmp_path, monkeypatch):
    """The /classic line keeps its total and adds one count per reason (the old bare count alone)."""
    from test_theme import client_over, make_site as theme_site, device, port, plant, run_files, DEVICES
    client = client_over(tmp_path, monkeypatch)
    theme_site(tmp_path / "sites")
    unlabelled = [device("192.0.2.30", role="unknown", ports=[port(8888, service="unknown")]),
                  device("192.0.2.31", role=None, ports=[])]
    plant(tmp_path, artefacts=run_files({"inventory.json": [*DEVICES, *unlabelled]}))
    page = client.get("/classic").text
    assert "2 devices have no role yet: 1 no open ports; 1 services seen, no matching rule." in page
