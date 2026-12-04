"""NEXT 496, the console side: the fixed reason for an unknown role in feed.js/model.js/devices.js.

The server computes `unknown_why` (scanengine/roles.py) and sends it to both views. The feed also
derives it with the same four-word rule when a record carries none (an older snapshot, a live
build, a hand-built test), so the console never shows a bare "Not identified yet" where it can say
why. A value that is not one of the four fixed strings is ignored; a known role shows no reason.
The Devices table adds the reason to the row, the side panel counts per reason, and the drawer's
Type row says it. Node runs the real modules. TEST-NET-1 only."""
import json

import test_ui_settings_static as sts
from test_uip_a3_one_stop_source_node import UI, _node

FEED, MODEL, DEVICES, FRAME = UI / "feed.js", UI / "model.js", UI / "pages" / "devices.js", UI / "frame.js"
WHY = ["no open ports", "randomised MAC (privacy)", "fragile: not probed",
       "services seen, no matching rule"]


def _feed(events):
    return f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const {{ createFeed }} = await import({json.dumps(FEED.as_uri())});
const M = await import({json.dumps(MODEL.as_uri())});
const f = createFeed({{ snapshot: {{ events: {json.dumps(events)} }} }});
console.log(JSON.stringify([...f.state.devices.values()].map((v) => ({{ id: v.id, role: v.role, why: v.unknown_why,
  label: M.roleLabel(v), withWhy: M.roleWithWhy(v) }}))));"""


def _events(*records):
    out = [{"t": 0, "type": "run", "state": "done"}]
    for i, rec in enumerate(records):
        out.append({"t": 1 + i, "type": "device", "id": rec["id"], "record": rec})
    return out


BASE = {"ips": [], "macs": [], "vendor": "", "fragile": False}


@sts.needs_node
def test_the_feed_derives_each_reason_with_the_engines_rule():
    recs = [
        {**BASE, "id": "192.0.2.1", "role": "unknown", "ports": []},
        {**BASE, "id": "192.0.2.2", "role": "unknown", "ports": [{"port": 22}], "macs": ["02:11:22:33:44:55"]},
        {**BASE, "id": "192.0.2.3", "role": "unknown", "ports": [{"port": 80}], "fragile": True},
        {**BASE, "id": "192.0.2.4", "role": "unknown", "ports": [{"port": 8080}]},
        {**BASE, "id": "192.0.2.5", "role": "printer", "ports": []},
    ]
    out = _node(_feed(_events(*recs)))
    assert [r["why"] for r in out] == [WHY[0], WHY[1], WHY[2], WHY[3], None]
    assert [r["label"] for r in out] == ["Not identified yet"] * 4 + ["Printer"]
    assert [r["withWhy"] for r in out] == [
        "Not identified yet — no open ports", "Not identified yet — randomised MAC (privacy)",
        "Not identified yet — fragile: not probed", "Not identified yet — services seen, no matching rule",
        "Printer"]


@sts.needs_node
def test_the_servers_word_wins_and_a_foreign_value_is_ignored():
    recs = [
        # the server's fixed word, even where the local rule would say something else
        {**BASE, "id": "192.0.2.6", "role": "unknown", "ports": [], "unknown_why": WHY[3]},
        # free text is not one of the four: fall back to the derived rule
        {**BASE, "id": "192.0.2.7", "role": "unknown", "ports": [], "unknown_why": "<script>alert(1)</script>"},
        # a role that was named: no reason at all
        {**BASE, "id": "192.0.2.8", "role": "linux", "ports": [], "unknown_why": WHY[0]},
    ]
    out = _node(_feed(_events(*recs)))
    assert [r["why"] for r in out] == [WHY[3], WHY[0], None]
    assert "<script>" not in json.dumps(out)


@sts.needs_node
def test_the_devices_table_row_and_side_panel_count_the_reason():
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps(MODEL.as_uri())});
const D = await import({json.dumps(DEVICES.as_uri())});
const mk = (ip, why, role = 'unknown', likely = null) => ({{ v: {{ ip, role, role_label: role === 'unknown' ? 'Not identified yet' : 'Linux server',
  unknown_why: why, role_likely: likely, vulns: [], possible: [], findings: [] }}, st: 'done', mk: {{ level: 'none', sure: true }},
  cls: role === 'unknown' ? 'unknown' : 'server', g: null }});
const rows = [mk('192.0.2.1', 'no open ports'), mk('192.0.2.2', 'no open ports'),
              mk('192.0.2.3', 'randomised MAC (privacy)'), mk('192.0.2.4', 'fragile: not probed'),
              mk('192.0.2.5', 'services seen, no matching rule'), mk('192.0.2.6', null, 'linux'),
              mk('192.0.2.7', 'services seen, no matching rule', 'unknown', {{ label: 'Personal device' }})];
for (const r of rows) r.g = D.guessOfRow(r, M);
const model = {{ ...M, totals: () => ({{ devices: rows.length }}), matchingRan: () => true, matchingDone: () => true }};
const feed = {{ state: {{ phase: {{ live: false }}, run: {{ state: 'done' }} }} }};
const ui = {{ esc: (s) => String(s), fmt: (n) => String(n), sevMark: (l, w) => w || l, svgIcon: () => '', nameOf: (v) => v.ip,
  roleLabel: M.roleLabel }};
const ST = [{{ id: 'done', label: 'Checked' }}];
const d = D.summaryData(rows, feed, model, ST);
const html = D.view.summary(d, {{ feed, model, ui, f: {{ cls: 'all', kev: false, lvl: '', st: '', q: '', g: '' }}, ST }});
console.log(JSON.stringify({{ byWhy: d.byWhy, html, roles: rows.map((r) => D.roleOfRow(r, M, ui)),
  knownCell: D.roleCell(rows[5], M, ui) }}));"""
    out = _node(src)
    # the partially-identified guess's role is unknown too: its reason counts (as the engine's counts do)
    assert out["byWhy"] == [["no open ports", 2], ["randomised MAC (privacy)", 1],
                            ["fragile: not probed", 1], ["services seen, no matching rule", 2]]
    assert "Why not identified yet" in out["html"]
    assert "no open ports" in out["html"] and "fragile: not probed" in out["html"]
    assert out["roles"] == ["Not identified yet: no open ports", "Not identified yet: no open ports",
                            "Not identified yet: randomised MAC (privacy)",
                            "Not identified yet: fragile: not probed",
                            "Not identified yet: services seen, no matching rule",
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