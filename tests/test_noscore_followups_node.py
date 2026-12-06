"""Pen 30 Nov (after 2c88a022), from review fb77eb8d NIT-3/NIT-4: node renders of the mixed case, a scored level beside a
known-exploited CVE that has no score, at the map card, Home's Fix first and the Patching page. Each must say
"Known exploited, no score" there, and only there: a group whose exploited row is scored, and a group whose worst level is
itself "No score", keep the plain "Known exploited".
- Home Fix first: the real pages/home.js (the home-words harness) with the real pages/plan.js and model.js in place of its stubs.
- Patching: the real pages/patching.js with the real model.js.
- Map card: map.js's own tag lines (drawDevice), run on a rec made the way scene.js makes it (that line stays pinned in
  test_noscore_words_everywhere_node.py); the whole map needs a canvas.
The kevTag in all three is frame.js's own line."""
import json
import re
import subprocess

import pytest

import test_ui_settings_static as sts
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI
from test_uip_home_words_node import HARNESS as HOME_BASE

MODEL, PLAN, PATCH, MAP = UI / "model.js", UI / "pages" / "plan.js", UI / "pages" / "patching.js", UI / "pages" / "map.js"
FRAME = (UI / "frame.js").read_text()
_i = FRAME.index("const kevTag = ")
KEV_TAG = FRAME[_i:FRAME.index("\n", _i)]
NO_SCORE, PLAIN = "Known exploited, no score", "Known exploited"


def row(dev, port, cve, cvss, kev, conf="distro"):
    return {"device": dev, "port": port, "cve": cve, "cvss": cvss, "kev": kev, "confidence": conf, "status": "vulnerable", "source": "oval"}


# OpenSSH: a scored Low beside an unscored known-exploited CVE (the mixed case) -> "Known exploited, no score"
# Tomcat:  a High that is itself known-exploited, plus an unscored known-exploited CVE -> plain (one exploited CVE is scored)
# nginx:   only an unscored known-exploited CVE: its level already says "No score" -> plain
ROWS = [row("192.0.2.20", 22, "CVE-2026-3001", 3.1, False), row("192.0.2.20", 22, "CVE-2026-3002", None, True),
        row("192.0.2.21", 8080, "CVE-2026-3003", 8.1, True), row("192.0.2.21", 8080, "CVE-2026-3004", None, True),
        row("192.0.2.1", 443, "CVE-2026-3005", None, True)]
PORTS = {22: ("ssh", "OpenSSH", "7.4"), 8080: ("http", "Apache Tomcat", "9.0.1"), 443: ("https", "nginx", "1.18.0")}


def devices():
    out = []
    for ip, label in (("192.0.2.20", "intranet"), ("192.0.2.21", "erp"), ("192.0.2.1", "fw")):
        rs = [r for r in ROWS if r["device"] == ip]
        ports = sorted({r["port"] for r in rs})
        out.append({"id": ip, "ip": ip, "label": label, "vulns": rs, "findings": [], "possible": [],
                    "ports": [{"port": p, "service": PORTS[p][0], "product": PORTS[p][1], "version": PORTS[p][2]} for p in ports]})
    return out


def _js(src):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    path, env = sts.NODE
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


TEXT = "const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim();"


@sts.needs_node
def test_the_patching_page_tags_the_mixed_case_only():
    out = _js(f"""
globalThis.document = {{ createElement: () => ({{ remove() {{}} }}), head: {{ appendChild() {{}} }}, querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps(MODEL.as_uri())});
const {{ mount }} = await import({json.dumps(PATCH.as_uri())});
const esc = (s) => String(s ?? '');
{KEV_TAG}
{TEXT}
const devs = {json.dumps(devices())};
const ctx = {{ ui: {{ esc, svgIcon: () => '', head: () => '', fmt: String, soonBanner: () => '', kevTag, sevMark: (l) => `<span class="sev">${{M.LEVEL_LABEL[l]}}</span>` }}, model: M }};
const feed = {{ state: {{ headline: {json.dumps(ROWS)} }}, device: (id) => devs.find((d) => d.id === id) || null, devices: () => devs, on: () => () => {{}} }};
const host = {{ innerHTML: '', addEventListener() {{}}, removeEventListener() {{}}, querySelector: () => null }};
const page = mount(host, feed, ctx);
const rows = [...host.innerHTML.matchAll(/<td class="name">([\\s\\S]*?)<div class="muted small">[\\s\\S]*?<\\/td><td>([\\s\\S]*?)<\\/td>/g)].map((m) => [text(m[1]), text(m[2])]);
page.destroy();
console.log(JSON.stringify(rows));
""")
    by = {name.split(" Known")[0]: (name, worst) for name, worst in out}
    assert set(by) == {"OpenSSH 7.4", "Apache Tomcat 9.0.1", "nginx 1.18.0"}, out
    assert by["OpenSSH 7.4"][0].endswith(NO_SCORE) and by["OpenSSH 7.4"][1].startswith("Low"), out
    assert by["Apache Tomcat 9.0.1"][0].endswith(PLAIN) and NO_SCORE not in by["Apache Tomcat 9.0.1"][0], out
    assert by["nginx 1.18.0"][0].endswith(PLAIN) and NO_SCORE not in by["nginx 1.18.0"][0] and by["nginx 1.18.0"][1].startswith("No score"), out


def _home(tmp_path):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    ui_stub = "ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '', kevTag: () => '' },"
    feed_state = "findings: [], notes: [], devices: new Map(), coverage: [] },\n  meta: {}, on() { return () => {}; } };"
    out_at = "console.log(JSON.stringify({ head:"
    for s in (ui_stub, feed_state, out_at):
        assert HOME_BASE.count(s) == 1, s
    harness = (HOME_BASE
               .replace(ui_stub, f"ui: {{ esc, fmt: String, fmtTime: (s) => s, sevMark: (l, w) => `<span class=\"sev\">${{w}}</span>`, kevTag: ({KEV_TAG.split(' = ', 1)[1].rstrip(';')}) }},")
               .replace(feed_state, "findings: [], headline: c.rows, notes: [], devices: new Map(), coverage: [] },\n  meta: {}, on() { return () => {}; },"
                                    " device: (id) => c.devs.find((d) => d.id === id) || null, devices: () => c.devs };")
               .replace(out_at, "const att = host.innerHTML.match(/<ol class=\"hm-att\">([\\s\\S]*?)<\\/ol>/);\n"
                                "console.log(JSON.stringify({ fix: att ? [...att[1].matchAll(/<li>([\\s\\S]*?)<\\/li>/g)].map((m) => text(m[1])) : null }));\n"
                                "if (0) console.log(JSON.stringify({ head:"))
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    # the real plan with the real model (Home's ctx.model is the harness's stub)
    (root / "pages/plan.js").write_text(f"import * as M from {json.dumps(MODEL.as_uri())};\nimport {{ buildPlan as real }} from {json.dumps(PLAN.as_uri())};\n"
                                        "export const buildPlan = (feed) => real(feed, M);\n"
                                        f"export {{ heldWords }} from {json.dumps(PLAN.as_uri())};\n")   # NEXT 325b r1
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(harness)
    case = {"ends": ["done"], "m": 5, "kev": 4, "rows": ROWS, "devs": devices()}
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_home_fix_first_tags_the_mixed_case_only(tmp_path):
    fix = _home(tmp_path)["fix"]
    assert fix and len(fix) == 3, fix
    by = {next(p for p in ("OpenSSH", "Tomcat", "nginx") if p in li): li for li in fix}
    assert set(by) == {"OpenSSH", "Tomcat", "nginx"}, fix
    assert f"Low {NO_SCORE}" in by["OpenSSH"], fix
    assert f"High {PLAIN}" in by["Tomcat"] and NO_SCORE not in by["Tomcat"], fix
    assert f"No score {PLAIN}" in by["nginx"] and NO_SCORE not in by["nginx"], fix


@sts.needs_node
def test_the_map_card_tags_the_mixed_case_only():
    page = MAP.read_text()
    i = page.index("    const tags = [r.status === 'fragile'")
    tags = page[i:page.index("\n", page.index("    if (r.kev) tags.push(kevTag(r.kevWord));", i))]
    assert tags.count("\n") == 2, tags   # the three lines that make the card's tags
    out = _js(f"""
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
const M = await import({json.dumps(MODEL.as_uri())});
{KEV_TAG}
{TEXT}
const sevMark = (l) => `<span class="sev">${{M.LEVEL_LABEL[l]}}</span>`;
const out = {{}};
for (const v of {json.dumps(devices())}) {{
  const mk = M.deviceMark(v);   // as scene.js makes the rec (level, kevNoScore, wordSure, kev)
  const r = {{ status: 'done', lit: true, level: mk.level, kevNoScore: M.kevNoScore(v.vulns, mk.level), kevWord: M.kevWord(v.vulns, mk.level), wordSure: M.wordSure(v, mk), kev: M.hasKev(v) }};
{tags}
  out[v.label] = text(tags.join(' '));
}}
console.log(JSON.stringify(out));
""")
    assert out == {"intranet": f"Low {NO_SCORE}", "erp": f"High {PLAIN}", "fw": f"No score {PLAIN}"}, out
