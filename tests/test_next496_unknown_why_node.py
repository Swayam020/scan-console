"""NEXT 496, the console side: the fixed reason for an unknown role in feed.js/model.js/devices.js.

Fix round r1 (product review 0e9f7403):
- "no open ports" only when the snapshot's coverage says this run's ports stage finished (the
  same fail-closed rule as model.js portsChecked); the seeded default record before its role patch
  never derives a reason the server has already answered;
- a locally administered MAC is not proof of privacy randomisation (QEMU/Docker/VirtualBox):
  "locally assigned MAC (privacy or virtual)" / "(virtual)";
- no double colon: the role/why joins use an em dash ("Not identified yet — fragile: not
  probed"), never "Not identified yet: fragile: not probed".
Node runs the real modules. TEST-NET-1 only."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

FEED, MODEL, DEVICES, FRAME = UI / "feed.js", UI / "model.js", UI / "pages" / "devices.js", UI / "frame.js"
WHY = ["no open ports", "locally assigned MAC (privacy or virtual)",
       "locally assigned MAC (virtual)", "fragile: not probed",
       "services seen, no matching rule"]


def _feed(events, coverage=None):
    snap = {"events": events}
    if coverage is not None:
        snap["coverage"] = coverage
    return f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const {{ createFeed }} = await import({json.dumps(FEED.as_uri())});
const M = await import({json.dumps(MODEL.as_uri())});
const f = createFeed({{ snapshot: {json.dumps(snap)} }});
console.log(JSON.stringify([...f.state.devices.values()].map((v) => ({{ id: v.id, role: v.role, why: v.unknown_why,
  label: M.roleLabel(v), withWhy: M.roleWithWhy(v) }}))));"""


def _events(*records):
    out = [{"t": 0, "type": "run", "state": "done"}]
    for i, rec in enumerate(records):
        out.append({"t": 1 + i, "type": "device", "id": rec["id"], "record": rec})
    return out


PORTS_DONE = {"ports": {"word": "checked", "reason": None}}
PORTS_PARTIAL = {"ports": {"word": "partly checked", "reason": None}}
PORTS_FAILED = {"ports": {"word": "not checked in this scan", "reason": "This step could not finish."}}
BASE = {"ips": [], "macs": [], "vendor": "", "fragile": False}


@sts.needs_node
def test_the_feed_derives_each_reason_with_the_engines_rule_when_the_ports_stage_ran():
    recs = [
        {**BASE, "id": "192.0.2.1", "role": "unknown", "ports": []},
        {**BASE, "id": "192.0.2.2", "role": "unknown", "ports": [{"port": 22}], "macs": ["02:11:22:33:44:55"]},
        {**BASE, "id": "192.0.2.3", "role": "unknown", "ports": [{"port": 80}], "fragile": True},
        {**BASE, "id": "192.0.2.4", "role": "unknown", "ports": [{"port": 8080}]},
        {**BASE, "id": "192.0.2.5", "role": "printer", "ports": []},
    ]
    out = _node(_feed(_events(*recs), PORTS_DONE))
    assert [r["why"] for r in out] == [WHY[0], WHY[1], WHY[3], WHY[4], None]
    assert [r["label"] for r in out] == ["Not identified yet"] * 4 + ["Printer"]
    assert [r["withWhy"] for r in out] == [
        "Not identified yet — no open ports",
        "Not identified yet — locally assigned MAC (privacy or virtual)",
        "Not identified yet — fragile: not probed",
        "Not identified yet — services seen, no matching rule",
        "Printer"]


@sts.needs_node
def test_no_open_ports_needs_the_ports_stage_to_have_run():
    """r1 must-fix 1: a failed (or absent) ports stage must not make every unknown device read
    'no open ports' — the same fail-closed rule as model.js portsChecked."""
    recs = [{**BASE, "id": "192.0.2.1", "role": "unknown", "ports": []}]
    for coverage in (PORTS_FAILED, {"ports": {"word": "not checked in this scan", "reason": None}}, {}):
        out = _node(_feed(_events(*recs), coverage))
        assert [r["why"] for r in out] == [None], coverage
    # a partial ports stage still proves the empty list; an import does not
    assert [r["why"] for r in _node(_feed(_events(*recs), PORTS_PARTIAL))] == [WHY[0]]
    assert [r["why"] for r in _node(_feed(_events(*recs),
            {"ports": {"word": "recorded by an import", "reason": None}}))] == [None]


@sts.needs_node
def test_a_fragile_device_is_never_no_open_ports():
    recs = [{**BASE, "id": "192.0.2.3", "role": "unknown", "ports": [], "fragile": True}]
    assert [r["why"] for r in _node(_feed(_events(*recs), PORTS_DONE))] == [WHY[3]]


@sts.needs_node
def test_a_locally_administered_mac_is_not_always_privacy():
    """r1 minor 4: QEMU/KVM, Docker and VirtualBox also set the bit."""
    recs = [
        {**BASE, "id": "192.0.2.6", "role": "unknown", "ports": [{"port": 22}], "macs": ["02:11:22:33:44:55"]},
        {**BASE, "id": "192.0.2.7", "role": "unknown", "ports": [{"port": 22}], "macs": ["52:54:00:12:34:56"]},
        {**BASE, "id": "192.0.2.8", "role": "unknown", "ports": [{"port": 22}], "macs": ["02:42:ac:11:00:02"]},
        {**BASE, "id": "192.0.2.9", "role": "unknown", "ports": [{"port": 22}], "macs": ["0a:00:27:11:22:33"]},
    ]
    out = _node(_feed(_events(*recs), PORTS_DONE))
    assert [r["why"] for r in out] == [WHY[1], WHY[2], WHY[2], WHY[2]]


@sts.needs_node
def test_the_servers_word_wins_and_a_foreign_value_is_ignored():
    recs = [
        # the server's fixed word, even where the local rule would say something else
        {**BASE, "id": "192.0.2.6", "role": "unknown", "ports": [], "unknown_why": WHY[4]},
        # free text is not one of the fixed words: fall back to the derived rule (ports stage ran)
        {**BASE, "id": "192.0.2.7", "role": "unknown", "ports": [], "unknown_why": "<script>alert(1)</script>"},
        # a role that was named: no reason at all
        {**BASE, "id": "192.0.2.8", "role": "linux", "ports": [], "unknown_why": WHY[0]},
    ]
    out = _node(_feed(_events(*recs), PORTS_DONE))
    assert [r["why"] for r in out] == [WHY[4], WHY[0], None]
    assert "<script>" not in json.dumps(out)


@sts.needs_node
def test_a_server_answered_record_is_not_re_derived_before_its_role_patch():
    """r1 minor 6: the device event seeds ports [] before the role patch; a server answer of null
    (known role) must not be replaced by a derived 'no open ports' in the gap."""
    recs = [{**BASE, "id": "192.0.2.9", "role": "unknown", "ports": [], "unknown_why": None}]
    out = _node(_feed(_events(*recs), PORTS_DONE))
    assert [r["why"] for r in out] == [None]
    # the same record without the server's key (an older snapshot) does derive it
    recs = [{**BASE, "id": "192.0.2.9", "role": "unknown", "ports": []}]
    out = _node(_feed(_events(*recs), PORTS_DONE))
    assert [r["why"] for r in out] == [WHY[0]]


@sts.needs_node
def test_the_devices_table_row_and_side_panel_count_the_reason():
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps(MODEL.as_uri())});
const D = await import({json.dumps(DEVICES.as_uri())});
const mk = (ip, why, role = 'unknown', likely = null) => ({{ v: {{ ip, role, role_label: role === 'unknown' ? 'Not identified yet' : 'Linux server',
  unknown_why: why, role_likely: likely, vulns: [], possible: [], findings: [] }}, st: 'done', mk: {{ level: 'none', sure: true }},
  cls: role === 'unknown' ? 'unknown' : 'server', g: null }});
const rows = [mk('192.0.2.1', 'no open ports'), mk('192.0.2.2', 'no open ports'),
              mk('192.0.2.3', 'locally assigned MAC (privacy or virtual)'),
              mk('192.0.2.4', 'locally assigned MAC (virtual)'),
              mk('192.0.2.5', 'fragile: not probed'),
              mk('192.0.2.6', 'services seen, no matching rule'), mk('192.0.2.7', null, 'linux'),
              mk('192.0.2.8', 'services seen, no matching rule', 'unknown', {{ label: 'Personal device' }})];
for (const r of rows) r.g = D.guessOfRow(r, M);
const model = {{ ...M, totals: () => ({{ devices: rows.length }}), matchingRan: () => true, matchingDone: () => true }};
const feed = {{ state: {{ phase: {{ live: false }}, run: {{ state: 'done' }} }} }};
const ui = {{ esc: (s) => String(s), fmt: (n) => String(n), sevMark: (l, w) => w || l, svgIcon: () => '', nameOf: (v) => v.ip,
  roleLabel: M.roleLabel }};
const ST = [{{ id: 'done', label: 'Checked' }}];
const d = D.summaryData(rows, feed, model, ST);
const html = D.view.summary(d, {{ feed, model, ui, f: {{ cls: 'all', kev: false, lvl: '', st: '', q: '', g: '' }}, ST }});
console.log(JSON.stringify({{ byWhy: d.byWhy, html, roles: rows.map((r) => D.roleOfRow(r, M, ui)),
  knownCell: D.roleCell(rows[6], M, ui) }}));"""
    out = _node(src)
    # the partially-identified guess's role is unknown too: its reason counts (as the engine's counts do)
    assert out["byWhy"] == [["no open ports", 2], ["locally assigned MAC (privacy or virtual)", 1],
                            ["locally assigned MAC (virtual)", 1], ["fragile: not probed", 1],
                            ["services seen, no matching rule", 2]]
    assert "Why not identified yet" in out["html"]
    assert "no open ports" in out["html"] and "fragile: not probed" in out["html"]
    assert out["roles"] == [
        "Not identified yet — no open ports", "Not identified yet — no open ports",
        "Not identified yet — locally assigned MAC (privacy or virtual)",
        "Not identified yet — locally assigned MAC (virtual)",
        "Not identified yet — fragile: not probed",
        "Not identified yet — services seen, no matching rule",
        "Linux server", "Personal device"]
    assert out["knownCell"] == '<span class="dv-role">Linux server</span>'
    assert "unknown_why" in DEVICES.read_text()


@sts.needs_node
def test_the_drawer_type_row_says_the_reason_escaped():
    """frame.js builds the Type row with model.roleWithWhy and escapes it; the reason has no markup."""
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps(MODEL.as_uri())});
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const role = {{ role: 'unknown', role_label: 'Not identified yet', unknown_why: 'no open ports' }};
const hostile = {{ role: 'unknown', role_label: 'Not identified yet', unknown_why: '<script>alert(1)</script>' }};
console.log(JSON.stringify([esc(M.roleWithWhy(role)), esc(M.roleWithWhy(hostile))]));"""
    out = _node(src)
    assert out[0] == "Not identified yet — no open ports"
    assert out[1] == "Not identified yet — &lt;script&gt;alert(1)&lt;/script&gt;" and "<script>" not in out[1]
    frame = FRAME.read_text()
    assert "${esc(model.roleWithWhy(v))}" in frame
    assert "roleWithWhy" in MODEL.read_text() and "UNKNOWN_WHY" in FEED.read_text()

@sts.needs_node
def test_the_js_mirror_gives_the_same_reason_as_the_python_rule():
    """r1: the two surfaces must never give one device two reasons. The same records through the
    engine's rule and through feed.js unknownWhyOf, with and without the ports-stage answer."""
    from scanengine import roles
    cases = [
        ({"role": "unknown", "ports": []}, False),
        ({"role": "unknown", "ports": []}, True),
        ({"role": "unknown", "ports": [], "fragile": True}, True),
        ({"role": "unknown", "ports": [{"port": 22}]}, True),
        ({"role": "unknown", "ports": [{"port": 22.0}]}, True),
        ({"role": "unknown", "ports": [{"port": 22.5}]}, True),
        ({"role": "unknown", "ports": [{"port": True}]}, True),
        ({"role": "unknown", "ports": [{"port": "22"}]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["02:11:22:33:44:55"]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["52:54:00:12:34:56"]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["02:42:ac:11:00:02"]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["0a:00:27:11:22:33"]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["f200.0000.0002"]}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "vendor": "Private MAC (randomized)"}, True),
        ({"role": "unknown", "ports": [{"port": 22}], "macs": ["00:00:00:00:00:01"],
          "fragile": True}, True),
        ({"role": "linux", "ports": []}, True),
    ]
    src = f"""const F = await import({json.dumps(FEED.as_uri())});
const cases = {json.dumps(cases)};
console.log(JSON.stringify(cases.map(([rec, pc]) => F.unknownWhyOf(rec, pc))));"""
    js = _node(src)
    py = [roles.unknown_reason({"id": "192.0.2.1", "ips": ["192.0.2.1"], **rec}, ports_checked=pc)
          for rec, pc in cases]
    assert js == py


@sts.needs_node
def test_the_ports_predicate_is_the_python_rules_twin_on_live_and_partial():
    """r2 minor 1: feed.js portsWereChecked and roles.ports_were_checked give one answer for the
    same coverage word on every run-state x ports-stage pair, including a live run with a partial
    ports stage (the 6/80 disagreement the review found)."""
    from scanengine import roles
    from scanengine.area_words import coverage_words
    states = ["starting", "running", "done", "partial", "stopped", "interrupted", "imported",
              "failed", "unreadable", "bogus"]
    stages = ["done", "partial", "failed", "stopped", "skipped", "running", "queued", None]
    cases = []
    for run_state in states:
        for stage in stages:
            raw = {} if stage is None else {"ports": {"state": stage, "reason": None}}
            cases.append([run_state, stage, coverage_words(run_state, raw)["ports"]["word"],
                          roles.ports_were_checked(run_state, raw)])
    src = f"""const F = await import({json.dumps(FEED.as_uri())});
const cases = {json.dumps(cases)};
console.log(JSON.stringify(cases.map(([rs, st, word, py]) =>
  [rs, st, word, py, F.portsWereChecked({{ coverage: {{ ports: {{ word }} }} }})])));"""
    out = _node(src)
    assert [r[3] for r in out] == [r[4] for r in out], [r for r in out if r[3] != r[4]]
    assert [r[4] for r in out if r[0] == "running" and r[1] == "partial"] == [True]
