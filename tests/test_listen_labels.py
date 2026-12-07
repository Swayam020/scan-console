"""NEXT 495c (spec docs/superpowers/specs/2026-12-06-passive-listener-design.md §9, §11 test 11): the "Seen" labels and
the listener's client words. A hint shows only on a device whose role is `unknown` with no `role_likely`; analyse writes
`device["seen"] = {class, rule}` from listen.json through one loader and findings.json stays byte-identical; seen-only
devices stay out of the counts and KPIs, get one client line and the annex rows with the spec's fixed words; the method
notes use fixed words chosen by reason id, never the §5.2 reason text and never "tcpdump"; model.js mirrors Python
exactly. RFC 5737 addresses and example-only names."""
import ast
import copy
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import test_report_context as rc                                       # noqa: E402
import test_next168_r5_tiles as r5                                     # noqa: E402
from test_l98_js_modules_parse import needs_node                      # noqa: E402
from test_next317_confirmed_words import _js                          # noqa: E402
from scanengine import listen, seenview                                # noqa: E402
from scanengine import report_main                                    # noqa: E402
from scanengine.analyse import analyse                                # noqa: E402
from scanengine.report import build_context, render_annex, render_main  # noqa: E402
from scanengine.site import load_site                                 # noqa: E402
from helpers import make_scope                                        # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app" / "static" / "ui"

# §9.1 and §9.3, verbatim (Swayam's call is the final wording; these are the spec's defaults)
MEANS = "the device announced this about itself; nothing was checked"
CELL = "Not identified yet — announces a printer service (seen, not checked)"
LINE = ("3 more devices announced themselves on the network but did not answer the scan; they were not tested "
        "(2 phones or tablets, 1 printer)")
ANNEX_WORD = "seen only by listening, not tested"
NO_LINK = "Listening for devices was not used this time: the scan link is not an Ethernet network."


def _row(ip, cls="printer", rule="printer-service", sources=("arp",)):
    return {"ip": ip, "mac": None, "sources": list(sources), "first_seen": "2026-11-12T14:51:00+05:30",
            "last_seen": "2026-11-12T14:51:00+05:30", "services": [], "class_hint": cls, "hint_reason": rule}


def _listen(devices, **over):
    doc = {"setting": True, "state": "done", "reason": None, "promiscuous": True,
           "multicast_joined": {"mdns": True, "llmnr": True, "ssdp": True},
           "targets_on_link": 8, "blocks": 1, "chunk_s": 20, "tools": {}, "hints_error": [],
           "counts": {}, "chunks": {"run": 1, "rows": []}, "devices": devices}
    doc.update(over)
    return doc


def _site(tmp_path):
    rc.make_site(tmp_path)
    return load_site(rc.SITE, root=tmp_path)


# --- §9.1: the hint and its gate ---------------------------------------------------------------------------------------

def _loaded(tmp_path, rows):
    run = tmp_path / "run"
    run.mkdir()
    (run / "listen.json").write_text(json.dumps(_listen(rows)), encoding="utf-8")
    return seenview.load(run)


def test_a_hint_attaches_only_to_an_unknown_device_with_no_likely_role(tmp_path):
    devices = [
        {"id": "192.0.2.10", "ips": ["192.0.2.10"], "role": "unknown"},
        {"id": "192.0.2.11", "ips": ["192.0.2.11"], "role": "printer"},
        {"id": "192.0.2.12", "ips": ["192.0.2.12"], "role": "unknown",
         "role_likely": {"label": "PC, laptop or server", "why": "open ports", "rule": "r", "source": "likely"}},
    ]
    seenview.attach(devices, _loaded(tmp_path, [_row(ip) for ip in ("192.0.2.10", "192.0.2.11", "192.0.2.12")]))
    assert devices[0]["seen"] == {"class": "printer", "rule": "printer-service"}
    assert "seen" not in devices[1] and "seen" not in devices[2]


def test_analyse_gives_no_seen_when_a_likely_role_exists(tmp_path):
    """MINOR-6: the seen step is after likely roles (M16b): a device the table gives role_likely keeps no `seen`."""
    cfg = _config(tmp_path)
    (cfg / "likely-roles.yml").write_text(
        "likely:\n  - id: web-here\n    label: PC, laptop or server\n    when: {ports_any: [80]}\n"
        "    why: port 80 is open\n    source: \"judgement: test fixture\"\n", encoding="utf-8")
    devices = [rc.device("192.0.2.10", ports=[rc.port(80, service="http")])]
    run_dir = tmp_path / "with_likely"
    run_dir.mkdir()
    (run_dir / "listen.json").write_text(json.dumps(_listen([_row("192.0.2.10")])), encoding="utf-8")
    analyse(run_dir, cfg, make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard",
            devices=copy.deepcopy(devices))
    inventory = json.loads((run_dir / "inventory.json").read_text())
    assert inventory[0]["role_likely"]["rule"] == "web-here"     # the table labelled it
    assert "seen" not in inventory[0]                            # so the listener's hint never attaches


def test_a_stale_hint_is_cleared_when_the_device_is_no_longer_unknown(tmp_path):
    stale = {"id": "192.0.2.10", "ips": ["192.0.2.10"], "role": "printer",
             "seen": {"class": "printer", "rule": "printer-service"}}
    seenview.attach([stale], _loaded(tmp_path, [_row("192.0.2.10")]))
    assert "seen" not in stale


def test_the_loader_accepts_only_the_closed_class_vocabulary_and_a_rule_id(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    rows_in = [
        _row("192.0.2.10", cls="printer", rule="printer-service"),
        _row("192.0.2.11", cls="made up", rule="printer-service"),
        _row("192.0.2.12", cls="printer", rule="not a rule id!"),
        _row("not-an-ip", cls="printer", rule="printer-service"),
        "not a row",
    ]
    rows_in[0]["name"] = "Alice-iPhone"          # spec test 10: a name in the file is never carried on (§9.2)
    (run / "listen.json").write_text(json.dumps(_listen(rows_in)), encoding="utf-8")
    rows = seenview.load(run)
    assert "Alice-iPhone" not in json.dumps(rows)
    assert [r["ip"] for r in rows] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    assert rows[0] == {"ip": "192.0.2.10", "class": "printer", "rule": "printer-service", "arp": True}
    assert rows[1]["class"] is None and rows[2]["class"] is None and rows[2]["rule"] is None


# --- §9.2: analyse writes seen; findings are unchanged -----------------------------------------------------------------

def _config(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir(exist_ok=True)
    shutil.copy(ROOT / "config" / "rules.yml", cfg / "rules.yml")
    (cfg / "cdn.yml").write_text("cdns:\n  - name: cloudflare\n    server: [cloudflare]\n", encoding="utf-8")
    return cfg


def _analyse(tmp_path, name, listen_doc):
    run_dir = tmp_path / name
    run_dir.mkdir()
    if listen_doc is not None:
        (run_dir / "listen.json").write_text(json.dumps(listen_doc), encoding="utf-8")
    devices = [rc.device("192.0.2.30")]
    result = analyse(run_dir, _config(tmp_path), make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard",
                     devices=copy.deepcopy(devices))
    return run_dir, result, devices


def test_analyse_writes_seen_and_findings_are_identical(tmp_path):
    with_hints, result_h, _ = _analyse(tmp_path, "with", _listen([_row("192.0.2.30")]))
    without, result_w, _ = _analyse(tmp_path, "without", None)
    inventory = json.loads((with_hints / "inventory.json").read_text())
    assert inventory[0]["seen"] == {"class": "printer", "rule": "printer-service"}
    assert "seen" not in json.loads((without / "inventory.json").read_text())[0]
    assert (with_hints / "findings.json").read_text() == (without / "findings.json").read_text()
    assert result_h["devices"] == result_w["devices"] == 1           # §9.3: a seen-only row adds no device


def test_fixture_names_never_written_to_any_output(tmp_path):
    """MINOR-4: spec test 10 re-run - fixture names stay in listen.json, nowhere else."""
    # Plant fixture names in every ignored key
    hostile = {"ip": "192.0.2.99", "class_hint": "printer", "hint_reason": "printer-service", "sources": ["arp"],
               "name": "Alice-iPhone", "names": ["DESKTOP-AB12CD"], "txt": "TXT-MODEL-HERE",
               "server": "SERVER-NAME", "services": [{"port": 80}], "mac": "00:11:22:33:44:55"}
    run_dir = rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen([hostile])}))
    # Run analyse
    analyse(run_dir, _config(tmp_path), make_scope(["192.0.2.0/24"]), {}, "192.0.2.0/24", "standard",
            devices=[rc.device("192.0.2.99")])
    # Run the report
    site = _site(tmp_path)
    ctx = build_context(run_dir, site, rc.NOW)
    main = r5.text(render_main(ctx))
    annex = r5.text(render_annex(ctx))
    # Grep every output: none should have any fixture name
    outputs = [
        ("inventory.json", (run_dir / "inventory.json").read_text()),
        ("findings.json", (run_dir / "findings.json").read_text()),
        ("main HTML", main),
        ("annex HTML", annex),
    ]
    forbidden = ("Alice-iPhone", "DESKTOP-AB12CD", "TXT-MODEL-HERE", "SERVER-NAME", "00:11:22:33:44:55")
    for name, text in outputs:
        for bad in forbidden:
            assert bad not in text, f"{name} contains forbidden fixture string '{bad}'"


def test_only_the_listener_and_the_analyse_loader_read_listen_json():
    """MINOR-3: walk scanengine/ and app/; flag any Constant 'listen.json' and LISTEN_FILE outside the allow-list."""
    allowed = {"scanengine/listen.py", "scanengine/seenview.py"}
    hits = []
    for folder in ("scanengine", "app"):
        for path in (ROOT / folder).rglob("*.py"):
            rel = path.relative_to(ROOT).as_posix()
            if rel in allowed:
                continue
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            for node in ast.walk(tree):
                # Flag any string constant "listen.json"
                if isinstance(node, ast.Constant) and node.value == "listen.json":
                    hits.append(f"{rel}:{node.lineno}:Constant 'listen.json'")
                # Flag any use of LISTEN_FILE
                if isinstance(node, ast.Name) and node.id == "LISTEN_FILE":
                    hits.append(f"{rel}:{node.lineno}:LISTEN_FILE")
    assert not hits, f"only listen.py and seenview.py may read listen.json (§9.2): {hits}"
    # not vacuous: check that allowed files do use it
    assert "listen.json" in (ROOT / "scanengine" / "seenview.py").read_text(encoding="utf-8")
    assert "listen.json" in (ROOT / "scanengine" / "listen.py").read_text(encoding="utf-8")


# --- §9.3: seen-only devices, the client line and the annex ------------------------------------------------------------

def test_no_seen_only_entry_without_a_broadcast_arp_sender():
    rows = [{"ip": "192.0.2.40", "class": "printer", "arp": True},
            {"ip": "192.0.2.41", "class": "printer", "arp": False}]
    out = seenview.seen_only(rows, [])
    assert [r["ip"] for r in out] == ["192.0.2.40"]
    # a row heard only as mDNS is never seen-only, whatever its class
    assert seenview.seen_only([{"ip": "192.0.2.42", "class": "printer", "arp": False}], []) == []


def test_seen_only_devices_stay_out_of_counts_and_kpis(tmp_path):
    site = _site(tmp_path)
    rows = [_row("203.0.113.21", "phone"), _row("203.0.113.22", "phone"), _row("203.0.113.23", "printer")]
    run_dir = rc.plant(tmp_path)
    without = build_context(run_dir, site, rc.NOW)
    (run_dir / "listen.json").write_text(json.dumps(_listen(rows)), encoding="utf-8")
    with_rows = build_context(run_dir, site, rc.NOW)
    assert without["kpis"] == with_rows["kpis"]
    assert without["network"]["roles"] == with_rows["network"]["roles"]
    assert [a["count"] for a in without["network"]["areas"]] == [a["count"] for a in with_rows["network"]["areas"]]
    assert without["plan"] == with_rows["plan"]
    assert with_rows["seen_only"]["count"] == 3 and without["seen_only"] is None
    assert all(r["ip"] not in {d["id"] for d in with_rows["appendix_inventory"]} for r in with_rows["seen_only"]["rows"])


def test_seen_only_excludes_discovered_and_mdns_only(tmp_path):
    """MINOR-6: build_context test - discovered devices and mDNS-only rows are not seen-only (M10)."""
    site = _site(tmp_path)
    # One discovered device, one mDNS-only row, one ARP-heard row
    discovered_ip = "192.0.2.10"
    mdns_only = _row("192.0.2.20", sources=[])  # no arp in sources
    mdns_only["sources"] = ["mdns"]  # mDNS only, not ARP
    arp_heard = _row("192.0.2.30")  # ARP sender
    # Plant a run with a discovered device
    run_dir = rc.plant(tmp_path)
    # Add the discovered device to inventory.json
    inventory = json.loads((run_dir / "inventory.json").read_text())
    inventory.append({"id": discovered_ip, "ips": [discovered_ip], "role": "printer", "ports": []})
    (run_dir / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    (run_dir / "listen.json").write_text(json.dumps(_listen([mdns_only, arp_heard])), encoding="utf-8")
    ctx = build_context(run_dir, site, rc.NOW)
    # Only the ARP-heard row should be seen-only
    assert ctx["seen_only"] is not None
    assert len(ctx["seen_only"]["rows"]) == 1
    assert ctx["seen_only"]["rows"][0]["ip"] == "192.0.2.30"
    # The mDNS-only row is NOT in seen-only
    assert "192.0.2.20" not in str(ctx["seen_only"])
    # Discovered device is NOT in seen-only
    assert discovered_ip not in str(ctx["seen_only"])


def test_the_client_line_is_the_specified_sentence(tmp_path):
    site = _site(tmp_path)
    rows = [_row("203.0.113.21", "phone"), _row("203.0.113.22", "phone"), _row("203.0.113.23", "printer")]
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen(rows)})), site, rc.NOW)
    main = r5.text(render_main(ctx))
    assert LINE in main


def test_the_annex_lists_seen_only_by_ip_class_and_the_fixed_phrase(tmp_path):
    site = _site(tmp_path)
    rows = [_row("203.0.113.21", "phone"), _row("203.0.113.23", "printer")]
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen(rows)})), site, rc.NOW)
    annex = r5.text(render_annex(ctx))
    assert "203.0.113.21" in annex and "203.0.113.23" in annex
    assert "phone or tablet" in annex and "printer" in annex
    assert annex.count(ANNEX_WORD) == 2


# --- §9.5: the method-note words ----------------------------------------------------------------------------------------

SENTINEL = "SENTINEL-REASON-TEXT-tcpdump"


def test_the_method_note_uses_fixed_words_and_never_the_reason_text(tmp_path):
    site = _site(tmp_path)
    doc = _listen([], state="skipped", reason={"id": "no-link", "text": SENTINEL})
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": doc}),
                                 listen={"setting": True, "state": "skipped", "reason": "no-link",
                                         "devices": 0, "chunks": 0}), site, rc.NOW)
    main = r5.text(render_main(ctx))
    assert NO_LINK in main
    assert SENTINEL not in main and "tcpdump" not in main
    assert ctx["method"]["listener"] == NO_LINK


def test_a_used_listener_says_so_and_defines_seen(tmp_path):
    site = _site(tmp_path)
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen([])}),
                                 listen={"setting": True, "state": "done", "reason": None,
                                         "devices": 0, "chunks": 1}), site, rc.NOW)
    assert ctx["method"]["listener"] == f"Listening for devices was used this time. Seen: {MEANS}."
    assert f"Seen: {MEANS}." in r5.text(render_main(ctx))


# --- the binding: no listener, no "Seen" text, never an error -----------------------------------------------------------

@pytest.mark.parametrize("artefacts,run", [
    (rc.run_files({"listen.json": None}), {}),                                    # an old run: no listen.json
    (rc.run_files({"listen.json": None}), {"listen": {"setting": False, "state": "off", "reason": None,
                                                      "devices": 0, "chunks": 0}}),
    (rc.run_files({"listen.json": {"setting": True}}), {}),                       # a torn file: no rows
])
def test_a_run_without_a_listener_shows_no_seen_text(tmp_path, artefacts, run):
    site = _site(tmp_path)
    ctx = build_context(rc.plant(tmp_path, artefacts=artefacts, **run), site, rc.NOW)
    assert ctx["seen_only"] is None and ctx["method"]["listener"] is None
    main, annex = r5.text(render_main(ctx)), r5.text(render_annex(ctx))
    assert "announced themselves" not in main and ANNEX_WORD not in annex and MEANS not in main + annex


def test_a_corrupt_listen_json_never_errors(tmp_path):
    site = _site(tmp_path)
    run_dir = rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": None}))
    (run_dir / "listen.json").write_text(rc.JUNK, encoding="utf-8")
    ctx = build_context(run_dir, site, rc.NOW)
    assert ctx["seen_only"] is None


def test_a_non_regular_listen_json_returns_empty(tmp_path):
    """MINOR-2: loader checks lstat + S_ISREG + size cap before reading."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    # Use a FIFO (named pipe) as a non-regular file
    fifo = run_dir / "listen.json"
    os.mkfifo(fifo)
    # Opening a FIFO without a writer blocks; seenview.load must return [] without opening
    rows = seenview.load(run_dir)
    assert rows == []


# --- console: the piece through the LAN allow-list and both cells -------------------------------------------------------

def test_the_lan_copy_lets_only_a_valid_seen_fact_through():
    from app.feedview import _seen_fact, lan_view
    assert _seen_fact({"class": "printer", "rule": "printer-service"}) == {"class": "printer", "rule": "printer-service"}
    for bad in (None, "printer", {"class": "made up", "rule": "r"}, {"class": "printer", "rule": "not a rule id!"},
                {"class": "printer", "rule": 7}, [1, 2]):
        assert _seen_fact(bad) is None
    # MUST-FIX-1 (NEXT 495c): `seen` is removed from LAN view (spec §12: only analyst role patch, not LAN)
    # The _seen_fact validator still works, but lan_view drops `seen` because LAN_PATCH no longer lists it.
    fact = {"class": "printer", "rule": "printer-service"}
    snap = {"events": [
        {"t": 0.0, "type": "device", "id": "192.0.2.60",
         "record": {"id": "192.0.2.60", "seen": fact, "unknown_why": None}},
        {"t": 0.0, "type": "update", "id": "192.0.2.60", "what": "role", "port": None,
         "patch": {"seen": fact, "unknown_why": None}},
    ]}
    out = lan_view(snap)
    assert "seen" not in out["events"][0]["record"]   # LAN view drops `seen`
    assert "seen" not in out["events"][1]["patch"]     # LAN view drops `seen`


@needs_node
def test_the_python_and_js_seen_words_are_the_same():
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
console.log(JSON.stringify([m.SEEN, m.SEEN_MEANS, m.SEEN_CLASS_WORDS]));""")
    assert out[0] == report_main.SEEN == "Seen"
    assert out[1] == report_main.SEEN_MEANS == MEANS
    assert out[2] == {k: list(v) for k, v in report_main.SEEN_CLASS_WORDS.items()}
    assert set(report_main.SEEN_CLASS_WORDS) == set(listen.SEEN_CLASSES)


@needs_node
def test_the_console_cell_says_the_seen_words():
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
const fact = {{ class: 'printer', rule: 'printer-service' }};
console.log(JSON.stringify([m.roleWithWhy({{ role: 'unknown', seen: fact }}),
  m.roleWithWhy({{ role: 'unknown', seen: fact, unknown_why: 'no open ports' }}),
  m.roleWithWhy({{ role: 'unknown', seen: null, unknown_why: 'no open ports' }}),
  m.roleWithWhy({{ role: 'printer', role_label: 'Printer', seen: fact }}),
  m.roleWithWhy({{ role: 'unknown', seen: fact, role_likely: {{ label: 'PC' }} }})]));""")
    assert out == [CELL, CELL, "Not identified yet — no open ports", "Printer", "Not identified yet"]


@needs_node
def test_the_devices_page_cell_says_the_seen_words():
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
const d = await import({json.dumps((UI / 'pages' / 'devices.js').as_uri())});
const ui = {{ roleLabel: (v) => m.roleLabel(v), esc: (s) => String(s) }};
const fact = {{ class: 'printer', rule: 'printer-service' }};
console.log(JSON.stringify([d.roleOfRow({{ v: {{ role: 'unknown', seen: fact }}, g: null, cls: 'unknown' }}, m, ui),
  d.roleOfRow({{ v: {{ role: 'unknown', seen: null, unknown_why: 'no open ports' }}, g: null, cls: 'unknown' }}, m, ui)]));""")
    assert out == [CELL, "Not identified yet — no open ports"]


@needs_node
def test_the_feed_keeps_a_seen_fact_only_on_an_unguessed_unknown_device():
    out = _js(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const {{ createFeed }} = await import({json.dumps((UI / 'feed.js').as_uri())});
const fact = {{ class: 'printer', rule: 'printer-service' }};
const f = createFeed({{ snapshot: {{ events: [
  {{ t: 0, type: 'device', id: '192.0.2.61', record: {{ id: '192.0.2.61', seen: fact }} }},
  {{ t: 0, type: 'device', id: '192.0.2.62', record: {{ id: '192.0.2.62' }} }}] }} }});
f.start();
console.log(JSON.stringify([f.device('192.0.2.61').seen, f.device('192.0.2.62').seen]));""")
    assert out == [{"class": "printer", "rule": "printer-service"}, None]
