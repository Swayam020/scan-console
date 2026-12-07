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
import subprocess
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
LINE = ("4 more devices announced themselves on the network but did not answer the scan; they were not tested "
        "(3 phones or tablets, 1 printer)")
ANNEX_WORD = "seen only by listening, not tested"
NO_LINK = "Listening for devices was not used this time: the scan link is not an Ethernet network."
LISTEN_ON = {"setting": True, "state": "done", "reason": None, "devices": 0, "chunks": 1}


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
    # Spec test 10: every file under the run folder, not a listed set (listen.json is where they may live); bytes compare
    forbidden = tuple(s.encode() for s in ("Alice-iPhone", "DESKTOP-AB12CD", "TXT-MODEL-HERE", "SERVER-NAME",
                                           "00:11:22:33:44:55"))
    files = [p for p in run_dir.rglob("*") if p.is_file() and p.name != "listen.json"]
    assert len(files) >= 2  # not vacuous: the run folder carries other files to grep
    for path in files:
        data = path.read_bytes()
        for bad in forbidden:
            assert bad not in data, f"{path.relative_to(run_dir)} contains forbidden fixture string {bad!r}"
    for name, text in (("main HTML", main), ("annex HTML", annex)):
        for bad in forbidden:
            assert bad not in text.encode(), f"{name} contains forbidden fixture string {bad!r}"


def _listen_reads(source):
    """Every way a module names the listener's file: the literal, the bare name, an attribute (`seenview.LISTEN_FILE`,
    review M14) and an import alias, as (line, what) pairs."""
    hits = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and node.value == "listen.json":
            hits.append((node.lineno, "Constant 'listen.json'"))
        elif isinstance(node, ast.Name) and node.id == "LISTEN_FILE":
            hits.append((node.lineno, "Name LISTEN_FILE"))
        elif isinstance(node, ast.Attribute) and node.attr == "LISTEN_FILE":
            hits.append((node.lineno, "Attribute LISTEN_FILE"))
        elif isinstance(node, ast.alias) and node.name.split(".")[-1] == "LISTEN_FILE":
            hits.append((node.lineno, "import LISTEN_FILE"))
    return hits


def test_only_the_listener_and_the_analyse_loader_read_listen_json():
    """MINOR-3: walk scanengine/ and app/; flag the literal and every LISTEN_FILE use outside the allow-list."""
    allowed = {"scanengine/listen.py", "scanengine/seenview.py"}
    hits = []
    for folder in ("scanengine", "app"):
        for path in (ROOT / folder).rglob("*.py"):
            rel = path.relative_to(ROOT).as_posix()
            if rel in allowed:
                continue
            hits += [f"{rel}:{line}:{what}" for line, what in _listen_reads(path.read_text(encoding="utf-8"))]
    assert not hits, f"only listen.py and seenview.py may read listen.json (§9.2): {hits}"
    # not vacuous: the allowed files do use it, and the detector sees the attribute and import forms (M14/M13)
    assert "listen.json" in (ROOT / "scanengine" / "seenview.py").read_text(encoding="utf-8")
    assert "listen.json" in (ROOT / "scanengine" / "listen.py").read_text(encoding="utf-8")
    assert _listen_reads("X = Path(run) / seenview.LISTEN_FILE")
    assert _listen_reads("from scanengine.seenview import LISTEN_FILE")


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
    run_dir = rc.plant(tmp_path, listen=LISTEN_ON)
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
    discovered_heard = _row(discovered_ip)  # MINOR-2: the discovered device is in listen.json too, as an ARP sender
    # Plant a run with a discovered device
    run_dir = rc.plant(tmp_path, listen=LISTEN_ON)
    # Add the discovered device to inventory.json
    inventory = json.loads((run_dir / "inventory.json").read_text())
    inventory.append({"id": discovered_ip, "ips": [discovered_ip], "role": "printer", "ports": []})
    (run_dir / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    (run_dir / "listen.json").write_text(json.dumps(_listen([mdns_only, arp_heard, discovered_heard])),
                                         encoding="utf-8")
    ctx = build_context(run_dir, site, rc.NOW)
    # Only the ARP-heard row should be seen-only
    assert ctx["seen_only"] is not None
    assert len(ctx["seen_only"]["rows"]) == 1
    assert ctx["seen_only"]["rows"][0]["ip"] == "192.0.2.30"
    # The mDNS-only row is NOT in seen-only
    assert "192.0.2.20" not in str(ctx["seen_only"])
    # The discovered device is NOT in seen-only (removing `row["ip"] not in found` fails on these rows/sentence). Its own
    # address still appears in the inventory pages, as before; only the seen-only line must never count it.
    assert discovered_ip not in str(ctx["seen_only"])
    assert discovered_ip not in ctx["seen_only"]["sentence"]


def test_the_client_line_is_the_specified_sentence(tmp_path):
    site = _site(tmp_path)
    rows = [_row("203.0.113.21", "phone"), _row("203.0.113.22", "phone"), _row("203.0.113.23", "printer"),
            _row("203.0.113.24", "tablet")]      # NIT-2: a tablet counts with the phones ("3 phones or tablets")
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen(rows)}),
                                 listen=LISTEN_ON), site, rc.NOW)
    main = r5.text(render_main(ctx))
    assert LINE in main


def test_the_annex_lists_seen_only_by_ip_class_and_the_fixed_phrase(tmp_path):
    site = _site(tmp_path)
    rows = [_row("203.0.113.21", "phone"), _row("203.0.113.23", "printer")]
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen(rows)}),
                                 listen=LISTEN_ON), site, rc.NOW)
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


def test_a_used_listener_says_so_without_defining_seen(tmp_path):
    """MUST-FIX-2(d): the used sentence carries no "Seen:" definition; the PDF has no listener Seen cell to define."""
    site = _site(tmp_path)
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": _listen([])}),
                                 listen={"setting": True, "state": "done", "reason": None,
                                         "devices": 0, "chunks": 1}), site, rc.NOW)
    assert ctx["method"]["listener"] == "Listening for devices was used this time."
    main = r5.text(render_main(ctx))
    assert "Listening for devices was used this time." in main
    assert f"Seen: {MEANS}" not in main


@pytest.mark.parametrize("state,reason,data_ok,expected", [
    ("done", None, True, "Listening for devices was used this time."),
    ("listening", None, True, "Listening for devices was used this time."),
    ("done", None, False, None),                       # a missing/corrupt listen.json: no listener sentence
    ("listening", None, False, None),
    ("skipped", "no-link", True, NO_LINK),             # §9.5's own sentence
    ("skipped", "no-link", False, None),               # _skip does write listen.json; missing/unreadable -> fail closed
    ("LISTENING", "no-link", True, None),              # NIT-3: an unknown state prints nothing even for the one known id
    ("skipped", "no-rights", True, None),              # MINOR-1: the other skip phrases are builder words -> none
    ("skipped", "tools", True, None),
    ("paused", "paused", True, None),                  # MUST-FIX-2(a): "paused" is not printed
    ("stopped", "join-timeout", True, None),           # MUST-FIX-2(b): never "stopped early: it did not stop in time"
    ("stopped", "window", True, None),                 # MINOR-1: the end phrases are builder words -> none
    ("failed", "packet-storm", True, None),
    ("off", None, True, None),                         # MUST-FIX-2(c): an unknown state -> nothing
    (None, None, True, None),
    (5, None, True, None),
    ("LISTENING", "window", True, None),               # an unknown state with a known end id: still nothing
])
def test_the_listener_method_note_pairs(state, reason, data_ok, expected):
    assert report_main.listener_note(
        {"setting": True, "state": state, "reason": reason}, data_ok) == expected


@pytest.mark.parametrize("summary", [None, {}, [], "done", {"setting": "true", "state": "done"},
                                     {"setting": 1, "state": "done"}, {"setting": False, "state": "done"}])
def test_the_listener_method_note_needs_setting_true(summary):
    assert report_main.listener_note(summary, True) is None


@pytest.mark.parametrize("payload", [None, rc.JUNK])
def test_a_done_summary_with_no_readable_listen_json_prints_no_listener_sentence(tmp_path, payload):
    """MUST-FIX-2: a missing or corrupt listen.json shows no listener sentence (fail closed)."""
    site = _site(tmp_path)
    run_dir = rc.plant(tmp_path, artefacts=rc.run_files({"listen.json": None}),
                       listen={"setting": True, "state": "done", "reason": None, "devices": 0, "chunks": 1})
    if payload is not None:
        (run_dir / "listen.json").write_text(payload, encoding="utf-8")
    ctx = build_context(run_dir, site, rc.NOW)
    assert ctx["method"]["listener"] is None
    main = r5.text(render_main(ctx))
    assert "Listening for devices" not in main and MEANS not in main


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


def test_seen_only_needs_the_run_summary_to_say_the_listener_was_on(tmp_path):
    """NIT-5: listen.json rows alone, with no run.json listen summary, show no line and no annex rows."""
    site = _site(tmp_path)
    ctx = build_context(rc.plant(tmp_path, artefacts=rc.run_files(
        {"listen.json": _listen([_row("203.0.113.24")])})), site, rc.NOW)
    assert ctx["seen_only"] is None
    assert ANNEX_WORD not in r5.text(render_annex(ctx))


def test_one_address_repeated_in_listen_json_is_one_seen_only_row(tmp_path):
    """NIT-1: a repeated address keeps its first row; the count is one, not the number of rows."""
    run = tmp_path / "run"
    run.mkdir()
    doc = _listen([_row("192.0.2.50"), _row("192.0.2.50", "computer", "computer-service")])
    (run / "listen.json").write_text(json.dumps(doc), encoding="utf-8")
    rows = seenview.load(run)
    assert [r["ip"] for r in rows] == ["192.0.2.50"]
    assert rows[0]["class"] == "printer"                       # the first row wins
    assert len(seenview.seen_only(rows, [])) == 1


def test_a_classless_seen_only_row_reads_device_and_needs_no_parenthesis():
    """NIT-6: a classless row is "device" in the line and the annex, and an all-classless line has no "(2 devices)"."""
    classless = [{"ip": "192.0.2.70", "class": None}, {"ip": "192.0.2.71", "class": None}]
    assert report_main.seen_only_sentence(classless) == (
        "2 more devices announced themselves on the network but did not answer the scan; they were not tested")
    assert report_main.seen_class_word(None) == report_main.seen_class_word("other") == "device"
    mixed = [{"ip": "192.0.2.72", "class": "printer"}, {"ip": "192.0.2.73", "class": None}]
    assert report_main.seen_only_sentence(mixed).endswith("(1 printer)")


def test_a_non_regular_listen_json_returns_empty(tmp_path):
    """MINOR-2: lstat refuses a FIFO before opening. Run under /usr/bin/timeout so a regression can never hang the
    suite (opening the FIFO without a writer blocks forever)."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    os.mkfifo(run_dir / "listen.json")
    code = "import sys; from scanengine import seenview; print(len(seenview.load(sys.argv[1])), seenview.present(sys.argv[1]))"
    out = subprocess.run(["/usr/bin/timeout", "10", sys.executable, "-c", code, str(run_dir)],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "0 False"


def test_a_symlinked_listen_json_is_refused(tmp_path):
    """MINOR-2: a link is never followed, even to a valid listen.json."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(_listen([_row("192.0.2.80")])), encoding="utf-8")
    (run_dir / "listen.json").symlink_to(target)
    assert seenview.load(run_dir) == [] and seenview.present(run_dir) is False


def test_an_oversized_listen_json_is_refused(tmp_path, monkeypatch):
    """NIT-4: the size cap fails closed. The cap is monkeypatched small, so no 64 MiB file is ever written."""
    doc = json.dumps(_listen([_row("192.0.2.81")]))       # valid JSON, larger than the patched cap
    monkeypatch.setattr(seenview, "_SIZE_CAP", 64)
    assert len(doc.encode()) > 64
    (tmp_path / "listen.json").write_text(doc, encoding="utf-8")
    assert seenview.load(tmp_path) == [] and seenview.present(tmp_path) is False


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
    """NIT-2: the article rule is compared class by class, not only the constants (M9/M18); NIT-3 pins the third
    copy of §8.4's class set to listen.SEEN_CLASSES; NIT-4: a prototype name is never read as a class."""
    out = _js(f"""const m = await import({json.dumps((UI / 'model.js').as_uri())});
const classes = [...Object.keys(m.SEEN_CLASS_WORDS), 'made-up'];
console.log(JSON.stringify({{ consts: [m.SEEN, m.SEEN_MEANS, m.SEEN_CLASS_WORDS],
  words: classes.map(c => [c, m.seenWords({{ class: c }})]),
  none: m.seenWords(null), own: m.seenWords({{ class: 'constructor' }}),
  roleOwn: m.roleWithWhy({{ role: 'unknown', seen: {{ rule: 'r' }} }}) }}));""")
    assert out["consts"][0] == report_main.SEEN == "Seen"
    assert out["consts"][1] == report_main.SEEN_MEANS == MEANS
    assert out["consts"][2] == {k: list(v) for k, v in report_main.SEEN_CLASS_WORDS.items()}
    assert set(report_main.SEEN_CLASS_WORDS) == set(listen.SEEN_CLASSES) == set(seenview.SEEN_CLASSES)
    pairs = dict(out["words"])
    assert sorted(pairs) == sorted([*report_main.SEEN_CLASS_WORDS, "made-up"])
    for cls in [*report_main.SEEN_CLASS_WORDS, "made-up"]:
        assert pairs[cls] == report_main.seen_words(cls), cls
    assert out["none"] == report_main.seen_words(None)                 # no class -> "a device service"
    assert out["own"] == report_main.seen_words(None)                  # a prototype name is no class
    assert out["roleOwn"] == "Not identified yet"                      # no class word: no Seen cell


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
    """§9.1 plus review NIT-8: an unknown device with no guessed label and no named gateway keeps it; a guessed label,
    a named gateway and a real role each clear it (the gateway half lives only here)."""
    out = _js(f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const {{ createFeed }} = await import({json.dumps((UI / 'feed.js').as_uri())});
const fact = {{ class: 'printer', rule: 'printer-service' }};
const f = createFeed({{ snapshot: {{ events: [
  {{ t: 0, type: 'device', id: '192.0.2.61', record: {{ id: '192.0.2.61', seen: fact }} }},
  {{ t: 0, type: 'device', id: '192.0.2.62', record: {{ id: '192.0.2.62' }} }},
  {{ t: 0, type: 'device', id: '192.0.2.63', record: {{ id: '192.0.2.63', seen: fact, role_likely: {{ label: 'PC' }} }} }},
  {{ t: 0, type: 'device', id: '192.0.2.64', record: {{ id: '192.0.2.64', seen: fact, gateway: 'the office router' }} }},
  {{ t: 0, type: 'device', id: '192.0.2.65', record: {{ id: '192.0.2.65', seen: fact, role: 'printer' }} }}] }} }});
f.start();
console.log(JSON.stringify(['192.0.2.61', '192.0.2.62', '192.0.2.63', '192.0.2.64', '192.0.2.65']
  .map(ip => f.device(ip).seen)));""")
    assert out == [{"class": "printer", "rule": "printer-service"}, None, None, None, None]
