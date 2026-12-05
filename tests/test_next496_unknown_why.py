"""NEXT 496 (C3/C6, client-facing wording): why a device's role is unknown, one reason per device.

Fix round r1 (product review 0e9f7403):
- "no open ports" only when this run's own ports stage really listed ports (failed / stopped /
  interrupted / skipped / absent stage, an import, a fragile device: no such claim, fail closed);
- a locally administered MAC is not proof of privacy randomisation (QEMU/KVM, Docker, VirtualBox):
  "locally assigned MAC (privacy or virtual)", or "(virtual)" for a known virtual prefix;
- report p6: the per-reason rows sit under their own "Why N devices are not identified" heading,
  so the role rows still add up to the device count;
- no "No role: fragile: ..." double colon; the client words use an em dash;
- the surviving unknowns page keeps its reason, nothing on /classic.

Fix round r2 (safety review d1511d91):
- M1: the device record (live build included) carries `unknown_why: None`; only the role patch,
  gated on analyse + the hold, carries the reason;
- minor 1: one shared `ports_were_checked` (area_words' own rule) for report, unknowns page and
  console, including a live/partial ports stage;
- minor 2: a partly fragile device (one fragile address, one probed) is not "fragile: not probed"
  on the p6 row or in the annex;
- nit 8: scope.js uses an em dash.

All devices are made up, on RFC 5737 addresses; no scanner, no network, no run data."""
import json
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
RANDOM = "locally assigned MAC (privacy or virtual)"
VIRTUAL = "locally assigned MAC (virtual)"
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

def test_no_open_ports_only_when_this_runs_ports_stage_finished():
    assert roles.unknown_reason(dev("192.0.2.1", ports=[]), ports_checked=True) == NO_PORTS
    # fail closed (r1 must-fix 1): the default and an unproven stage claim nothing
    assert roles.unknown_reason(dev("192.0.2.1", ports=[])) is None
    assert roles.unknown_reason(dev("192.0.2.1", ports=[]), ports_checked=False) is None


@pytest.mark.parametrize("state", ["failed", "stopped", "interrupted", "skipped", "queued", "running"])
def test_a_ports_stage_that_did_not_finish_proves_nothing(state):
    assert not roles.ports_were_checked("partial", {"ports": {"state": state}})
    assert not roles.ports_were_checked("done", {"ports": {"state": state}})


@pytest.mark.parametrize("run_state,stage", [("done", "done"), ("partial", "partial"),
                                             ("stopped", "done"), ("interrupted", "done"),
                                             ("done", "partial")])
def test_a_ports_stage_that_ran_proves_an_empty_list(run_state, stage):
    assert roles.ports_were_checked(run_state, {"ports": {"state": stage}})


def test_an_import_records_ports_but_never_proves_an_empty_list():
    """Pen ruling on the fix DESIGN: an imported run with no recorded ports stage must not claim
    'no open ports' for anyone (another device's ports prove nothing about this device)."""
    assert not roles.ports_were_checked("imported", {})
    assert not roles.ports_were_checked("imported", {"vulns": {"state": "done"}})
    devices = [dev("192.0.2.30", ports=[]), dev("192.0.2.31", ports=[22])]
    assert roles.unknown_reason_counts(devices) == [(SERVICES, 1)]


def test_the_ports_stage_shape_reads_run_json_dicts_and_stage_objects():
    from scanengine.run import StageState
    assert roles.ports_were_checked("done", {"ports": StageState(state="done")})
    assert not roles.ports_were_checked("done", {"ports": StageState(state="failed")})
    assert not roles.ports_were_checked("done", None)
    assert not roles.ports_were_checked(None, {"ports": {"state": "done"}})


def test_a_fragile_device_is_never_no_open_ports():
    """r1 must-fix 1: fragile means port-listed only, so even a completed ports stage does not
    make an empty list 'no open ports'."""
    assert roles.unknown_reason(dev("192.0.2.4", ports=[], fragile=True), ports_checked=True) == FRAGILE
    assert roles.unknown_reason(dev("192.0.2.4", ports=[], fragile=True)) == FRAGILE


def test_randomised_mac_from_the_locally_administered_bit_is_not_called_privacy():
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["02:11:22:33:44:55"]),
                                ports_checked=True) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["da-a1-19-00-00-01"]),
                                ports_checked=True) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["f20000000002"]),
                                ports_checked=True) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=["f200.0000.0002"]),
                                ports_checked=True) == RANDOM


@pytest.mark.parametrize("mac", ["52:54:00:12:34:56", "52-54-00-12-34-56", "525400123456",
                                 "5254.0012.3456", "02:42:ac:11:00:02", "02:42:AC:11:00:02",
                                 "0242ac110002", "0a:00:27:11:22:33"])
def test_a_known_virtual_prefix_says_virtual_not_privacy(mac):
    assert roles.unknown_reason(dev("192.0.2.2", ports=[22], macs=[mac]),
                                ports_checked=True) == VIRTUAL


def test_the_oui_readers_private_mac_word_keeps_the_generic_wording():
    assert roles.unknown_reason(dev("192.0.2.3", ports=[22], vendor="Private MAC (randomized)"),
                                ports_checked=True) == RANDOM


def test_fragile_not_probed_when_the_ports_did_not_earn_a_mac_reason():
    assert roles.unknown_reason(dev("192.0.2.4", ports=[80], macs=["00:00:00:00:00:01"],
                                    fragile=True), ports_checked=True) == FRAGILE


def test_services_seen_no_matching_rule_is_the_last_reason():
    assert roles.unknown_reason(dev("192.0.2.5", ports=[8080], macs=["00:00:00:00:00:01"]),
                                ports_checked=True) == SERVICES


def test_the_order_is_first_match_wins():
    """A fragile private-MAC device with a port reads the MAC reason; one with no listed port and
    a finished ports stage reads 'no open ports' only when it is not fragile."""
    assert roles.unknown_reason(dev("192.0.2.6", ports=[], fragile=True),
                                ports_checked=True) == FRAGILE
    both = dev("192.0.2.7", ports=[80], macs=["02:00:00:00:00:01"], fragile=True)
    assert roles.unknown_reason(both, ports_checked=True) == RANDOM
    assert roles.unknown_reason(dev("192.0.2.6", ports=[]), ports_checked=True) == NO_PORTS


@pytest.mark.parametrize("role", ["printer", "linux", "network-device", "windows"])
def test_a_known_role_has_no_reason(role):
    assert roles.unknown_reason(dev("192.0.2.8", role=role, ports=[]), ports_checked=True) is None


def test_the_unknown_spellings_all_get_a_reason():
    for role in ("unknown", None, "", "unknown"):
        assert roles.unknown_reason(dev("192.0.2.9", role=role, ports=[]),
                                    ports_checked=True) == NO_PORTS
    no_key = dev("192.0.2.9", ports=[]); del no_key["role"]
    assert roles.unknown_reason(no_key, ports_checked=True) == NO_PORTS


@pytest.mark.parametrize("bad", [None, "ports", [{"port": "22"}], [{"proto": "tcp"}], [None],
                                 [{"port": True}], [{"port": 22.5}]])
def test_malformed_port_records_read_as_no_open_ports_when_the_ports_stage_ran(bad):
    """A list with no usable port record is 'no open ports' only when this run's ports stage
    actually listed ports; junk is not an open port."""
    assert roles.unknown_reason(dev("192.0.2.10", ports=bad), ports_checked=True) == NO_PORTS
    assert roles.unknown_reason(dev("192.0.2.10", ports=bad)) is None


def test_one_usable_port_among_junk_is_a_service_seen():
    assert roles.unknown_reason(dev("192.0.2.10", ports=[{"port": 22}, "junk"]),
                                ports_checked=True) == SERVICES
    # the feed.js mirror reads JSON 22.0 as the whole number 22 (Number.isInteger): the engine's
    # reader must give the same answer, or one device gets two reasons on two surfaces
    assert roles.unknown_reason(dev("192.0.2.10", ports=[{"port": 22.0}]),
                                ports_checked=True) == SERVICES


@pytest.mark.parametrize("macs", [None, "02:00:00:00:00:01", [None], ["zz:zz"], ["02:00:00:00:00:0"],
                                  ["00:00:00:00:00:01"]])
def test_only_a_real_locally_administered_mac_counts(macs):
    """The second hex digit's 0x2 bit, exactly as oui.vendor reads it; a torn MAC does not."""
    assert roles.unknown_reason(dev("192.0.2.11", ports=[22], macs=macs),
                                ports_checked=True) == SERVICES


def test_the_reason_never_uses_raw_text_from_the_record():
    hostile = dev("192.0.2.12", ports=[22], vendor="<script>alert(1)</script>",
                  names={"netbios": "<img src=x onerror=1>", "rdp": None, "tls": []})
    assert roles.unknown_reason(hostile, ports_checked=True) == SERVICES
    assert roles.unknown_reason(dev("192.0.2.12", ports=[], role_why="<script>alert(1)</script>"),
                                ports_checked=True) == NO_PORTS
    assert roles.unknown_reason(dev("192.0.2.12", ports=[22], role_unknown_why="no open ports"),
                                ports_checked=True) == SERVICES


# --- summary counts ----------------------------------------------------------------------------

def test_counts_per_reason_in_the_fixed_order_and_zeroes_left_out():
    devices = [dev("192.0.2.20", ports=[]),
               dev("192.0.2.21", ports=[22], macs=["02:00:00:00:00:01"]),
               dev("192.0.2.25", ports=[22], macs=["52:54:00:00:00:01"]),
               dev("192.0.2.22", ports=[80], fragile=True),
               dev("192.0.2.23", ports=[8080]),
               dev("192.0.2.24", ports=[22], role="linux")]
    assert roles.unknown_reason_counts(devices, ports_checked=True) == [
        (NO_PORTS, 1), (RANDOM, 1), (VIRTUAL, 1), (FRAGILE, 1), (SERVICES, 1)]
    assert roles.unknown_reason_counts([dev("192.0.2.20", ports=[]),
                                        dev("192.0.2.21", ports=[], role="printer")],
                                       ports_checked=True) == [(NO_PORTS, 1)]


def test_counts_are_safe_on_junk():
    assert roles.unknown_reason_counts(None) == []
    assert roles.unknown_reason_counts([None, "x", 3]) == []


# --- the report --------------------------------------------------------------------------------

def _ctx(tmp_path, devices, *, stages=None, state="done"):
    t.make_site(tmp_path)
    return build_context(t.plant(tmp_path, artefacts=t.run_files({"inventory.json": devices}),
                                 stages=stages, state=state),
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
    assert "4 of them could not be given a type yet: 1 no open ports; 1 locally assigned MAC (privacy or virtual); " \
           "1 fragile: not probed; 1 services seen, no matching rule." in main
    net = re.search(r'<section class="page" id="network">(.*?)</section>', render_main(ctx), re.S).group(1)
    for why in (NO_PORTS, RANDOM, FRAGILE, SERVICES):
        assert re.search(rf"<div>{re.escape(why)}</div><div class=\"mono\">1</div>", net), why
    annex = _text(render_annex(ctx))
    for why in (NO_PORTS, RANDOM, FRAGILE, SERVICES):
        assert why in annex


def test_the_p6_reason_rows_sit_under_their_own_heading_and_roles_sum_to_the_total(tmp_path):
    """r1 must-fix 2: the reasons must not sit beside the roles as if they were device types."""
    devices = [t.device("192.0.2.5", netbios="KNOWN", role="linux", ports=[t.port(22)]),
               t.device("192.0.2.6", netbios="NOPORTS", role="unknown", ports=[]),
               t.device("192.0.2.7", netbios="SVC", role="unknown", ports=[t.port(8080)])]
    ctx = _ctx(tmp_path, devices)
    net = re.search(r'<section class="page" id="network">(.*?)</section>', render_main(ctx), re.S).group(1)
    # the roles block is between "What the devices are" and the reason block; it holds every
    # device once (2 unknown + 1 linux = the 3 devices this run found)
    roles_block = net.split("What the devices are</h3>", 1)[1].split('id="unknown-why"', 1)[0]
    assert sum(int(n) for n in re.findall(r'<div class="mono">(\d+)</div>', roles_block)) == 3
    assert "no open ports" not in roles_block and "services seen" not in roles_block
    # the reasons are a separate labelled block
    assert 'id="unknown-why"' in net
    assert "Why 2 devices are not identified" in net
    why_block = net.split('id="unknown-why"', 1)[1]
    assert re.search(r"<div>no open ports</div><div class=\"mono\">1</div>", why_block)
    assert re.search(r"<div>services seen, no matching rule</div><div class=\"mono\">1</div>", why_block)
    assert ctx["network"]["unknown_heading"] == "Why 2 devices are not identified"


def test_the_heading_admits_an_unknown_device_with_no_proven_reason(tmp_path):
    """When the ports stage did not run, its empty list proves nothing: the reasons shown are a
    subset of the unknown devices and the heading says so."""
    devices = [t.device("192.0.2.5", netbios="NOPORTS", role="unknown", ports=[]),
               t.device("192.0.2.6", netbios="SVC", role="unknown", ports=[t.port(8080)])]
    ctx = _ctx(tmp_path, devices, stages={"ports": t.StageState(state="failed", reason="nmap exited 2"),
                                           "analyse": t.StageState(state="done")}, state="partial")
    assert ctx["unknown_reason_counts"] == [(SERVICES, 1)]
    assert ctx["network"]["unknown_heading"] == "Why 1 of the 2 devices are not identified"
    net = re.search(r'<section class="page" id="network">(.*?)</section>', render_main(ctx), re.S).group(1)
    assert "Why 1 of the 2 devices are not identified" in net
    assert "no open ports" not in net
    assert "4 of them" not in _text(render_main(ctx))
    assert "2 of them could not be given a type yet: 1 services seen, no matching rule." in _text(render_main(ctx))


@pytest.mark.parametrize("stage_state", ["failed", "stopped", "interrupted", "skipped"])
def test_a_report_never_says_no_open_ports_for_an_unfinished_ports_stage(tmp_path, stage_state):
    """r1 must-fix 1, per surface: report p2 caption, p6 summary and Annex A."""
    devices = [t.device("192.0.2.5", netbios="NOPORTS", role="unknown", ports=[]),
               t.device("192.0.2.6", netbios="SVC", role="unknown", ports=[t.port(8080)])]
    ctx = _ctx(tmp_path, devices,
               stages={"ports": t.StageState(state=stage_state, reason="not finished"),
                       "analyse": t.StageState(state="done")}, state="partial")
    assert ctx["unknown_reason_counts"] == [(SERVICES, 1)]
    assert ctx["unknown_reasons"] == {"192.0.2.6": SERVICES}
    main = _text(render_main(ctx))
    assert "no open ports" not in main
    assert "2 of them could not be given a type yet: 1 services seen, no matching rule." in main
    assert "Why 1 of the 2 devices are not identified" in main
    assert NO_PORTS not in _text(render_annex(ctx))


def test_the_reason_is_escaped_in_the_report(tmp_path, monkeypatch):
    """The reason is fixed text, but the template must still escape it like the other fields: a
    monkeypatch that puts markup in the reason's place must not create an element."""
    monkeypatch.setattr(report_main, "unknown_reason", lambda d, ports_checked=False: "<script>alert(1)</script>")
    monkeypatch.setattr(roles, "unknown_reason", lambda d, ports_checked=False: "<script>alert(1)</script>")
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
    assert "No role" not in page and "could not be given a type yet" in page
    assert "unknown_reasons" in ctx and ctx["unknown_reasons"] == {}
    assert ctx["unknown_reason_counts"] == []


def test_the_report_row_uses_an_em_dash_not_a_second_colon(tmp_path):
    """r1 nit 8: "No role: fragile: not probed" reads "No role — fragile: not probed"."""
    ctx = _ctx(tmp_path, [t.device("192.0.2.7", netbios="FRAG", role="unknown", ports=[t.port(80)],
                                   fragile=True)])
    for page in (render_main(ctx), render_annex(ctx)):
        assert "No role — fragile: not probed" in page
        assert "No role: fragile" not in page


# --- the console pages -------------------------------------------------------------------------

def test_the_surviving_unclassified_page_says_why_and_counts(tmp_path):
    """/classic is being deleted by 458a; the unknowns page survives until 458b and stays honest."""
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
             privileged=True, stages={"ports": StageState(state="done"),
                                      "analyse": StageState(state="done")}, state="done",
             finished=t.FINISHED, site=t.SITE, engagement=None, tools={}).save(run)
    (run / "inventory.json").write_text(json.dumps(devices))
    (run / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))
    app = create_app(runs, sites, launcher=lambda *a: None)
    body = TestClient(app, base_url="http://127.0.0.1:8765").get(
        f"/runs/{t.SITE}/{t.RUN_ID}/unclassified").text
    assert NO_PORTS in body and RANDOM in body
    assert "1 no open ports" in body and f"1 {RANDOM}" in body
    assert "192.0.2.7" not in body                       # a known role is not on the page
    assert "the rest were not checked" not in body


def test_the_unclassified_page_omits_no_open_ports_when_the_ports_stage_failed(tmp_path):
    """r1 must-fix 1, the page's half: a failed ports stage must not say 'no open ports' for every
    unknown device. The reason rows shown must not imply they sum to the unknown total."""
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
               t.device("192.0.2.6", role="unknown", ports=[t.port(22)])]
    RunState(id=t.RUN_ID, range=t.RANGE, profile=t.PROFILE, started=t.STARTED, scanner_ip=t.SCANNER,
             privileged=True, stages={"ports": StageState(state="failed", reason="nmap exited 2"),
                                      "analyse": StageState(state="done")},
             state="partial", finished=t.FINISHED, site=t.SITE, engagement=None, tools={}).save(run)
    (run / "inventory.json").write_text(json.dumps(devices))
    (run / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))
    app = create_app(runs, sites, launcher=lambda *a: None)
    body = TestClient(app, base_url="http://127.0.0.1:8765").get(
        f"/runs/{t.SITE}/{t.RUN_ID}/unclassified").text
    assert NO_PORTS not in body
    assert "1 services seen, no matching rule" in body
    assert "the rest were not checked for open ports in this run" in body
    assert "the rules gave it no role." in body   # the empty-ports device's row: no unproven reason

# --- the feed (server side, both views) ---------------------------------------------------------

def _feed_snapshot(tmp_path, ports_state):
    """One finished run through app.feedview.snapshot: a ports stage in `ports_state`, an unknown
    device with no listed port and a known-role one. Returns (analyst snapshot, lan view)."""
    from app.feedview import FileMemo, lan_view, snapshot
    from app.manager import ScanManager
    from scanengine.run import RunState, StageState
    import json
    runs = tmp_path / "runs"; (runs / t.SITE).mkdir(parents=True)
    sites = tmp_path / "sites"; sites.mkdir()
    t.make_site(sites)
    run = runs / t.SITE / t.RUN_ID
    run.mkdir(parents=True)
    devices = [t.device("192.0.2.5", role="unknown", ports=[]),
               t.device("192.0.2.6", role="linux", ports=[t.port(22)])]
    RunState(id=t.RUN_ID, range=t.RANGE, profile=t.PROFILE, started=t.STARTED, scanner_ip=t.SCANNER,
             privileged=True, stages={"ports": StageState(state=ports_state),
                                      "analyse": StageState(state="done")},
             state="partial" if ports_state != "done" else "done",
             finished=t.FINISHED, site=t.SITE, engagement=None, tools={}).save(run)
    (run / "inventory.json").write_text(json.dumps(devices))
    (run / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))
    (run / "hosts.json").write_text(json.dumps([{"ip": d["id"], "seen_by": "tcp"} for d in devices]))
    status = ScanManager(runs).status(t.SITE, t.RUN_ID)
    snap = snapshot(runs, t.SITE, t.RUN_ID, status, memo=FileMemo(), sites_root=sites)
    return snap, lan_view(snap)


@pytest.mark.parametrize("ports_state,want", [
    ("done", "no open ports"),
    ("partial", "no open ports"),
    ("failed", None),
    ("stopped", None),
    ("interrupted", None),
    ("skipped", None),
])
def test_the_feed_sends_no_open_ports_only_when_the_ports_stage_ran(tmp_path, ports_state, want):
    """r1 must-fix 1, the LAN feed's half: the fixed reason is computed with this run's ports
    stage, so a failed/stopped/interrupted/skipped stage sends no 'no open ports'.

    r2 M1: the reason rides only on the role patch. The device record carries an explicit null,
    so nothing is claimed on the live build before analyse."""
    snap, lan = _feed_snapshot(tmp_path, ports_state)
    records = {e["id"]: e["record"] for e in snap["events"] if e["type"] == "device"}
    assert records["192.0.2.5"]["unknown_why"] is None
    assert records["192.0.2.6"]["unknown_why"] is None
    patches = {e["id"]: e["patch"] for e in snap["events"]
               if e["type"] == "update" and e.get("what") == "role"}
    assert patches["192.0.2.5"]["unknown_why"] == want
    assert patches["192.0.2.6"]["unknown_why"] is None
    assert snap["coverage"]["ports"]["word"] == ("checked" if ports_state == "done" else
                                                  "partly checked" if ports_state == "partial" else
                                                  "not checked in this scan")
    lan_records = {e["id"]: e["record"] for e in lan["events"] if e["type"] == "device"}
    assert lan_records["192.0.2.5"]["unknown_why"] is None
    lan_patches = {e["id"]: e["patch"] for e in lan["events"]
                   if e["type"] == "update" and e.get("what") == "role"}
    assert lan_patches["192.0.2.5"]["unknown_why"] == want


def test_the_feed_never_sends_an_unproven_reason_on_the_role_patch(tmp_path):
    """The role patch carries the same fixed word; an unknown device with a service keeps it."""
    snap, _ = _feed_snapshot(tmp_path, "failed")
    patches = [e["patch"] for e in snap["events"] if e["type"] == "update" and e.get("what") == "role"
               and e["id"] == "192.0.2.5"]
    assert patches and patches[0]["unknown_why"] is None


# --- fix r2: M1 live snapshot, predicate parity, partly fragile, scope nit 8 -------------------

@pytest.mark.parametrize("stage", ["versions", "vulns", "analyse"])
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
def test_a_live_snapshot_before_analyse_carries_no_reason_at_all(tmp_path, stage, lan):
    """r2 M1: during a live scan the device records are the live build (no role rule has run).
    Every record's reason is explicit null, and no role patch exists yet, so neither view can say
    'services seen, no matching rule' before analyse."""
    from test_next275_gradual_roles import plant, snap, upto
    run_dir = plant(tmp_path, upto(stage))
    out = snap(tmp_path, run_dir, lan=lan)
    if lan:
        from app.feedview import lan_view
        out = lan_view(out)
    records = [e["record"] for e in out["events"] if e["type"] == "device"]
    assert records and all("unknown_why" in r and r["unknown_why"] is None for r in records)
    assert not [e for e in out["events"] if e["type"] == "update" and e.get("what") == "role"]
    assert "services seen, no matching rule" not in json.dumps(out)


def test_once_analyse_ran_the_role_patch_is_the_only_carrier(tmp_path):
    """r2 M1: after analyse the record still says null; the reason arrives on the role patch."""
    from test_next275_gradual_roles import plant, snap, upto
    from test_next275_gradual_roles import dev as live_dev
    # analyse writes the string "unknown" for a device no rule named (rules.py:575)
    devices = [live_dev("192.0.2.21", ports=[135, 139], role="unknown"),
               live_dev("192.0.2.24", ports=[22], role="unknown")]
    run_dir = plant(tmp_path, upto("analyse", last="done"),
                    extra_files={"inventory.json": devices})
    out = snap(tmp_path, run_dir)
    records = {e["id"]: e["record"] for e in out["events"] if e["type"] == "device"}
    patches = {e["id"]: e["patch"] for e in out["events"]
               if e["type"] == "update" and e.get("what") == "role"}
    assert records and all(r["unknown_why"] is None for r in records.values())
    assert patches and all(p["unknown_why"] == SERVICES for p in patches.values())


@pytest.mark.parametrize("ports_state", ["done", "partial", "failed", "stopped", "skipped"])
def test_the_ports_predicate_is_the_feeds_coverage_word_for_the_same_run(tmp_path, ports_state):
    """r2 minor 1: roles.ports_were_checked is the predicate behind the feed's "Open ports" word,
    so it agrees with the snapshot's coverage for a finished run (the snapshot uses area_words,
    i.e. the table plus what the stage files say), not only with the bare coverage_words table.
    The old assertion called coverage_words inside the function under test: tautological (nit)."""
    from scanengine.area_words import CHECKED, PARTLY
    snap, _ = _feed_snapshot(tmp_path, ports_state)
    assert roles.ports_were_checked(snap["run"]["state"], snap["stages"]) == (
        snap["coverage"]["ports"]["word"] in (CHECKED, PARTLY))
    # the case the review named: a live run with a partial ports stage is checked for both
    assert roles.ports_were_checked("running", {"ports": {"state": "partial"}})
    assert roles.ports_were_checked("running", {"ports": {"state": "done"}})


@pytest.mark.parametrize("run_state", ["failed", "unreadable", "bogus"])
def test_a_failed_unreadable_or_unknown_run_never_counts_as_ports_checked(run_state):
    """N3 (critical review 3a3d1924): the Python pin behind the client "no open ports" claim when
    this run's own state proves nothing — the node twin is skipped on a machine with no node. A
    failed, unreadable or unknown run state counts no area as checked, even with a done ports
    stage: the predicate must not read the stage alone."""
    assert not roles.ports_were_checked(run_state, {"ports": {"state": "done"}})


def test_the_report_and_the_console_agree_on_a_partial_ports_stage(tmp_path):
    """r2 minor 1: the pipeline prints the report while run.state is still 'running' (the post
    stages run before the final state). On a partial ports stage the old report predicate said
    nothing while the console said 'no open ports'; now both say it."""
    devices = [t.device("192.0.2.5", netbios="NOPORTS", role="unknown", ports=[]),
               t.device("192.0.2.6", netbios="SVC", role="unknown", ports=[t.port(8080)])]
    stages = {"discover": t.StageState(state="done"),
              "ports": t.StageState(state="partial", reason="1 host did not answer"),
              "analyse": t.StageState(state="done")}
    ctx = _ctx(tmp_path, devices, stages=stages, state="running")
    assert ctx["unknown_reasons"] == {"192.0.2.5": NO_PORTS, "192.0.2.6": SERVICES}
    assert ctx["unknown_reason_counts"] == [(NO_PORTS, 1), (SERVICES, 1)]
    assert "1 no open ports" in _text(render_main(ctx))
    from app.feedview import FileMemo, snapshot
    from app.manager import ScanManager
    root = tmp_path / "feed"
    runs = root / "runs"; sites = root / "sites"
    t.make_site(sites)
    run_dir = runs / t.SITE / t.RUN_ID
    run_dir.mkdir(parents=True)
    from scanengine.run import RunState, StageState
    RunState(id=t.RUN_ID, range=t.RANGE, profile=t.PROFILE, started=t.STARTED, scanner_ip=t.SCANNER,
             privileged=True, stages=stages, state="running", finished=None, site=t.SITE,
             engagement=None, tools={}).save(run_dir)
    (run_dir / "inventory.json").write_text(json.dumps(devices))
    (run_dir / "findings.json").write_text(json.dumps({"findings": [], "rule_errors": []}))
    (run_dir / "hosts.json").write_text(json.dumps([{"ip": d["id"], "seen_by": "tcp"} for d in devices]))
    status = ScanManager(runs).status(t.SITE, t.RUN_ID)
    snap = snapshot(runs, t.SITE, t.RUN_ID, status, memo=FileMemo(), sites_root=sites)
    assert snap["coverage"]["ports"]["word"] == "partly checked"
    patches = {e["id"]: e["patch"] for e in snap["events"]
               if e["type"] == "update" and e.get("what") == "role"}
    assert patches["192.0.2.5"]["unknown_why"] == NO_PORTS


def test_a_partly_fragile_device_is_not_fragile_not_probed_in_the_report(tmp_path):
    """r2 minor 2: one fragile address, one probed address: the p6 row says the other address was
    probed, so its reason must not be 'fragile: not probed' — on p6 or in Annex A."""
    root = tmp_path / "case"
    t.make_site(root)
    (root / t.SITE / "scope.fragile").write_text("192.0.2.41/32\n")
    devices = [t.device("192.0.2.40", ips=["192.0.2.40", "192.0.2.41"], netbios="MERGED",
                        role="unknown", ports=[t.port(443)], fragile=True)]
    run_dir = t.plant(root, artefacts=t.run_files({"inventory.json": devices}), stages=t.STAGES)
    site = load_site(t.SITE, root=root)
    ctx = build_context(run_dir, site, t.NOW)
    assert ctx["kpis"]["partly"] == [{"id": "192.0.2.40", "name": "MERGED",
                                      "left": ["192.0.2.41"], "rest": ["192.0.2.40"]}]
    row = next(r for a in ctx["network"]["areas"] for r in a["devices"] if r["id"] == "192.0.2.40")
    assert row["fragile"] is False and row["left"] == ["192.0.2.41"]
    assert row["role_why"] == SERVICES
    annex_row = next(r for r in ctx["appendix_inventory"] if r["id"] == "192.0.2.40")
    assert annex_row["role_why"] == SERVICES
    main = _text(render_main(ctx))
    assert "No role — fragile: not probed" not in main
    # the p2 caption and the p6 tally use the same per-address answer
    assert "1 of them could not be given a type yet: 1 services seen, no matching rule." in main
    assert "Why 1 device is not identified" in main
    assert FRAGILE not in main and FRAGILE not in _text(render_annex(ctx))


def test_the_scope_page_joins_the_role_and_reason_with_an_em_dash():
    """r2 nit 8: scope.js is the one surviving ': ' join ("Not identified yet: fragile: not
    probed" was a double colon on the fragile devices page)."""
    js = (Path(__file__).resolve().parents[1] / "app" / "static" / "ui" / "pages" / "scope.js").read_text()
    assert "`${roleLabel(v)} — ${v.unknown_why}`" in js
    assert "`${roleLabel(v)}: ${v.unknown_why}`" not in js
