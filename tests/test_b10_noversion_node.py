"""Build 10, the pen's 3b + 3c (30 Nov, from ui-3's walk item 3 and the 90e14a3e review).
3b: a non-fragile device with no rows and no port with a product or a CPE (nothing the lookup could match it against,
    scanengine/vulns.py _matchable) is 'not-checked' with the reason "no version was read", never 'done', whatever the
    vulns coverage says. A device with one matchable port among others is 'done' (the mixed case).
3c: fail closed: only "checked" counts as the lookup having run (matchingRan); "partly checked" does not.
The real model.js runs in node over synthetic devices; the planted run (ui_fixture kind "noversion": a Stop during versions,
the lookup still ran, no product read but one) runs through the real feedview, feed.js and model.js, analyst and LAN.
Synthetic addresses only (192.0.2.x)."""
import json
import shutil
import subprocess

import pytest

import ui_fixture
from app.feedview import PLAIN_REASON, UNCONFIRMED_REASON, lan_view
from node_timeout import NODE_TIMEOUT
from test_feedview_lan import _snap_of
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import UI

NV = "no version was read"

RULE = r"""
const [, , root, casesJson] = process.argv;
globalThis.document = { querySelector: () => null };
const M = await import(root + '/model.js');
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const state = { run: { state: c.end || 'done' }, phase: { live: false }, findings: [], devices: new Map(),
    coverage: { vulns: { word: c.word }, services: { word: 'checked' }, ...c.cov } };
  const v = { id: '192.0.2.5', ip: '192.0.2.5', fragile: false, vulns: [], possible: [], findings: [], ports: [], record: { ips: ['192.0.2.5'] }, ...c.v };
  out[name] = [M.deviceStatus(v, state), M.deviceChecked(v, state), M.noVersionRead(v, state), M.deviceWhy(v, state, 'run why'),
    M.notCheckedWord(v, state), M.forDevice({ uncheckedWhy: () => 'run why' }, v).uncheckedWhy(state)];
}
console.log(JSON.stringify(out));
"""

ROW = {"cve": "CVE-2024-0001", "cvss": 7.5}
CASES = {
    #                     vulns word, device                                                   status, checked, nover, why, word
    "no-ports": ("checked", {}, ["not-checked", False, True, NV, f"Not checked: {NV}"]),
    "ports-no-product": ("checked", {"ports": [{"port": 445, "product": ""}, {"port": 139}]},
                         ["not-checked", False, True, NV, f"Not checked: {NV}"]),
    "product": ("checked", {"ports": [{"port": 22, "product": "OpenSSH"}]}, ["done", True, False, "run why", "Not checked"]),
    "cpe-only": ("checked", {"ports": [{"port": 443, "product": "", "cpes": ["cpe:/a:vendor:thing"]}]},
                 ["done", True, False, "run why", "Not checked"]),
    "empty-cpe-strings": ("checked", {"ports": [{"port": 443, "cpes": ["", None]}]},
                          ["not-checked", False, True, NV, f"Not checked: {NV}"]),
    "mixed": ("checked", {"ports": [{"port": 22, "product": "OpenSSH"}, {"port": 9100, "product": ""}]},
              ["done", True, False, "run why", "Not checked"]),
    "rows-no-product": ("checked", {"vulns": [ROW]}, ["done", True, False, "run why", "Not checked"]),
    "possible-no-product": ("checked", {"possible": [ROW]}, ["done", True, False, "run why", "Not checked"]),
    "fragile": ("checked", {"fragile": True}, ["fragile", False, False, "run why", "Not checked"]),
    "finding-no-product": ("checked", {"findings": [{"severity": "high"}]},       # Live's rule: a finding lights it (NEXT 232)
                           ["not-checked", True, True, NV, f"Not checked: {NV}"]),
    # 3c: "partly checked" is not "ran": every device with no rows is not checked, for the run's own reason
    "partly-product": ("partly checked", {"ports": [{"port": 22, "product": "OpenSSH"}]},
                       ["not-checked", False, False, "run why", "Not checked"]),
    "partly-no-ports": ("partly checked", {}, ["not-checked", False, False, "run why", "Not checked"]),
    "lookup-skipped": ("not checked in this scan", {}, ["not-checked", False, False, "run why", "Not checked"]),
    "still-matching": ("being checked", {}, ["checking", False, False, "run why", "Not checked"]),
    # pen 30 Nov R1: no open port at all, on a run whose ports were checked: "Nothing found" as before (b9 item 9), never "not checked"
    "zero-ports-ports-checked": ("checked", {}, ["done", True, False, "run why", "Not checked"]),
    "zero-ports-ports-partly": ("checked", {}, ["done", True, False, "run why", "Not checked"]),
    "zero-ports-import": ("checked", {}, ["done", True, False, "run why", "Not checked"]),
    "zero-ports-ports-not-checked": ("checked", {}, ["not-checked", False, True, NV, f"Not checked: {NV}"]),   # an empty list proves nothing
    "one-port-ports-checked": ("checked", {"ports": [{"port": 9100}]}, ["not-checked", False, True, NV, f"Not checked: {NV}"]),
    # pen 30 Nov R2: the reason follows the version check's own state (analyst: state; LAN: feedview's plain sentence only)
    "versions-stopped": ("checked", {}, ["not-checked", False, True, "the version check did not finish", "Not checked: the version check did not finish"]),
    "versions-failed": ("checked", {}, ["not-checked", False, True, "the version check did not finish", "Not checked: the version check did not finish"]),
    "versions-partly": ("checked", {}, ["not-checked", False, True, "the version check did not finish", "Not checked: the version check did not finish"]),
    "versions-file-unread": ("checked", {}, ["not-checked", False, True, "the version check did not finish", "Not checked: the version check did not finish"]),
    "versions-skipped": ("checked", {}, ["not-checked", False, True, "no version check ran in this scan", "Not checked: no version check ran in this scan"]),
    "versions-no-stage": ("checked", {}, ["not-checked", False, True, "no version check ran in this scan", "Not checked: no version check ran in this scan"]),   # a profile without it
    "lan-versions-stopped": ("checked", {}, ["not-checked", False, True, "the version check did not finish", "Not checked: the version check did not finish"]),
    "lan-versions-not-run": ("checked", {}, ["not-checked", False, True, "no version check ran in this scan", "Not checked: no version check ran in this scan"]),
    "versions-imported": ("checked", {}, ["not-checked", False, True, NV, f"Not checked: {NV}"]),
}
NC_W = "not checked in this scan"
COV = {   # the RULE harness's coverage on top of vulns (the case's word) and services "checked"
    "zero-ports-ports-checked": {"ports": {"word": "checked"}},
    "zero-ports-ports-partly": {"ports": {"word": "partly checked"}},
    "zero-ports-import": {"ports": {"word": "recorded by an import"}},
    "zero-ports-ports-not-checked": {"ports": {"word": NC_W, "state": "stopped"}},
    "one-port-ports-checked": {"ports": {"word": "checked"}},
    "versions-stopped": {"services": {"word": NC_W, "state": "stopped", "reason": "run stopped before this stage"}},
    "versions-failed": {"services": {"word": NC_W, "state": "failed", "reason": "TimeoutError"}},
    "versions-partly": {"services": {"word": "partly checked", "state": "partial"}},
    "versions-file-unread": {"services": {"word": NC_W, "state": "unreadable"}},
    "versions-skipped": {"services": {"word": NC_W, "state": "skipped", "reason": "quick profile"}},
    "versions-no-stage": {"services": {"word": NC_W, "state": None, "reason": None}},
    "lan-versions-stopped": {"services": {"word": NC_W, "reason": PLAIN_REASON["stopped"]}},
    "lan-versions-not-run": {"services": {"word": NC_W, "reason": PLAIN_REASON["skipped"]}},
    "versions-imported": {"services": {"word": "recorded by an import"}},
}


def test_r2_the_lan_not_run_sentence_is_feedviews_word_for_word():
    model = (UI / "model.js").read_text()
    assert f"const NOT_RUN_SENTENCE = '{PLAIN_REASON['skipped']}';" in model
    assert PLAIN_REASON["skipped"] == PLAIN_REASON["not checked"]          # both "did not run" states read the same on LAN
    assert PLAIN_REASON["stopped"] != PLAIN_REASON["skipped"] and UNCONFIRMED_REASON != PLAIN_REASON["skipped"]


def _node(tmp_path, script, *args):
    if NODE is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    path, env = NODE
    root = tmp_path / "ui"
    if not root.exists():
        shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
        (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(script)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), *args], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_3b_3c_the_rule_over_every_kind_of_device(tmp_path):
    out = _node(tmp_path, RULE, json.dumps({k: {"word": w, "v": v, "cov": COV.get(k, {})} for k, (w, v, _) in CASES.items()}))
    for name, (_, _, want) in CASES.items():
        status, checked, nover, why, word = want
        # forDevice: a page's model whose uncheckedWhy is the device's reason first (whyNot still puts a Stop's words before it)
        assert out[name] == [status, checked, nover, why, word, why], name


FEED = r"""
const [, , root, snapPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const M = await import(root + '/model.js');
const f = createFeed({ snapshot: JSON.parse(readFileSync(snapPath, 'utf8')) });
const s = f.state;
console.log(JSON.stringify({ ran: M.matchingRan(s), devices: Object.fromEntries([...s.devices.values()].map((v) =>
  [v.id, [M.deviceStatus(v, s), M.notCheckedWord(v, s), M.deviceChecked(v, s)]])), bar: M.barShare(s) }));
"""


def _mixed_run(tmp_path):
    """The full run (versions done), every product and CPE taken off but one (192.0.2.20:22), no vulns rows."""
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    inv = json.loads((run_dir / "inventory.json").read_text())
    for d in inv:
        for p in d.get("ports") or []:
            if (d["id"], p.get("port")) != ("192.0.2.20", 22):
                p.update(product="", version="", cpes=[])
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    vj = json.loads((run_dir / "vulns.json").read_text())
    (run_dir / "vulns.json").write_text(json.dumps({**vj, "vulns": [], "ruled_out": []}))
    fj = json.loads((run_dir / "findings.json").read_text())
    (run_dir / "findings.json").write_text(json.dumps({**fj, "findings": [f for f in fj["findings"] if not f["rule"].startswith("vuln-")]}))
    return run_dir


UNF = "the version check did not finish"


@needs_node
@pytest.mark.parametrize("lan", [False, True], ids=["analyst", "lan"])
@pytest.mark.parametrize("kind, why, mixed, bar", [
    # the pen's fixture: a Stop during versions, the lookup still ran. feedview shows a device's products only once versions
    # finished (shown: done or partial), so no device has a version on screen: every probed one is not checked, .20 too
    ("noversion", UNF, None, 2 / 5),           # versions stopped (R2): "the version check did not finish"; .20 too
    # versions finished: .20's port 22 had a product (its other ports none): the mixed device is "done"
    ("mixed", NV, ["done", "Not checked", True], None),
], ids=["versions-stopped", "versions-done-mixed"])
def test_3b_a_run_whose_lookup_had_nothing_to_match(tmp_path, lan, kind, why, mixed, bar):
    nc = ["not-checked", f"Not checked: {why}"]
    run_dir = ui_fixture.plant(tmp_path, "noversion")[0] if kind == "noversion" else _mixed_run(tmp_path)
    snap = _snap_of(run_dir)
    if lan:
        snap = lan_view(snap)
    (tmp_path / "snap.json").write_text(json.dumps(snap))
    out = _node(tmp_path, FEED, str(tmp_path / "snap.json"))
    assert out["ran"] is True                                          # the lookup ran: coverage says "checked"
    assert out["devices"] == {
        "192.0.2.1": [*nc, False], "192.0.2.21": [*nc, False],
        "192.0.2.10": [*nc, True], "192.0.2.110": [*nc, True],         # each carries a finding (SMB signing, legacy TLS): Live lights it
        "192.0.2.20": mixed or [*nc, False],
        "192.0.2.200": ["fragile", "Not checked", False],
    }, out
    if bar is not None:
        assert out["bar"] == pytest.approx(bar)                        # a stopped run fills to the share checked (.10, .110)


def test_3b_feedview_carries_a_ports_cpes_to_the_analyst_view_only(tmp_path):
    run_dir = ui_fixture.plant(tmp_path, "full")[0]
    inv = json.loads((run_dir / "inventory.json").read_text())
    inv[0]["ports"][0]["cpes"] = ["cpe:/a:openbsd:openssh:9.6", "", 7]
    (run_dir / "inventory.json").write_text(json.dumps(inv))
    snap = _snap_of(run_dir)

    def svc(sn):
        return next(e["patch"]["ports"] for e in sn["events"]
                    if e.get("type") == "update" and e.get("id") == inv[0]["id"] and e.get("what") == "services")
    ports = svc(snap)
    assert ports[0]["cpes"] == ["cpe:/a:openbsd:openssh:9.6"]          # strings only, the empty one dropped
    assert all(p["cpes"] == [] for p in ports[1:])
    assert all("cpes" not in p for p in svc(lan_view(snap)))           # LAN_PORT does not list it: the LAN view fails closed


def test_3b_every_page_says_why_not_just_not_checked():
    read = lambda rel: (UI / rel).read_text()   # noqa: E731
    model = read("model.js")
    assert "export const NO_VERSION_WHY = 'no version was read';" in model
    assert "if (matchingRan(state)) return noVersionRead(v, state) ? 'not-checked' : 'done';" in model
    assert "export const matchingRan = (state) => vulnsWord(state) === 'checked';" in model          # 3c
    # Devices: the row, and the status hint + note through pm (whyNot first, then the reason)
    dv = read("pages/devices.js")
    assert "st === 'not-checked' ? `<span class=\"muted\">${esc(model.notCheckedWord(v, feed.state, hw?.()))}</span>`" in dv
    # the Map: tag, legend, card
    mp = read("pages/map.js")
    assert "${r.status === 'checking' ? 'Still being checked' : esc(M.notCheckedWord(v, s, words(ctx)?.why))}" in mp
    assert "x.k === 'not-checked' && ncWhy ? `<span class=\"mp-unsure mp-q\">(${esc(ncWhy)})</span>`" in mp   # NEXT 251: the hold first
    assert "Not checked: ${esc(whyNot(ctx, M.forDevice(M, v), s))}." in mp
    # the drawer: its line, its level words and the list's cell
    fr = read("frame.js")
    assert "held ? held.why : model.deviceWhy(v, feed.state, model.uncheckedWhy(feed.state))" in fr
    assert "st === 'not-checked' ? esc(model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why)) : NOT_DONE_NONE[st]" in fr
    assert "st === 'not-checked' ? `<span class=\"muted\">${esc(model.notCheckedWord(v, feed.state, heldWords(PAGE_CTX)?.why))}</span>` : minibar(v)" in fr
    # the light (tooltip + card) and the older 2D flow carry the flag from the rec
    sc = read("dash/atlas/scene.js")
    assert "nover: M.noVersionRead(v, s) ? (hw || M.noVersionWhy(s)) : status === 'not-checked' ? hw : ''," in sc and "${r.nover ? `: ${r.nover}` : ''}" in sc
    assert "nover: M.noVersionRead(v, feed.state) ? M.noVersionWhy(feed.state) : ''," in read("dash/flow-2d/main.js")
    # Live's count, Home's "devices checked", the ledger, Changes, the internet card
    assert "not checked${all.some((r) => r.nover) ? `: ${all.find((r) => r.nover).nover}` : ''}" in read("dash/atlas/main.js")
    home = read("pages/home.js")
    assert "nover ? `${fmt(nover)} ${pl(nover, 'device was', 'devices were')} not checked: ${whyNot(ctx, ctx.model.legendNoVersion(ctx.model), feed.state)}.` : ''" in home   # NEXT 251
    assert "nc || left ? 'None found on the devices checked' : 'None found'" in home        # 3b NIT 2: the worst-level cell
    assert "whyNot(ctx, model.forDevice(model, v), feed.state)" in read("ledger.js")
    assert "${esc(model.notCheckedWord(v, s, words(ctx)?.why))}" in read("pages/changes.js")
    assert "problems not checked${why ? `: ${esc(why)}` : ''}" in read("pages/inetcard.js")   # NEXT 251: why = whyNot(…, legendNoVersion)


@needs_node
@pytest.mark.parametrize("frag, nover, want", [
    ([False, False, False], [False, True, True],
     "Nothing to fix on the 1 device checked; 2 devices were not checked: no version was read."),
    ([True, False, False], [False, False, True],
     "Nothing to fix on the 1 device checked; 1 fragile device was left alone. 1 device was not checked: no version was read."),
    ([False, False], [False, False], "Nothing to fix was found."),          # none: Home's words as before
], ids=["no-fragile", "fragile-and-nover", "none"])
def test_3b_home_names_the_devices_with_no_version_read(tmp_path, monkeypatch, frag, nover, want):
    import test_ui_b9_carryover_node as co
    head = co.HEAD.replace(
        "{ id: `d${i}`, fragile: f, vulns: [], ports: [{ port: 22, product: 'OpenSSH' }] }",
        "{ id: `d${i}`, fragile: f, vulns: [], ports: [{ port: 22, product: 'OpenSSH' }], nover: (c.nover || [])[i] }",
    ).replace("deviceChecked: (v) => !v.fragile, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish',", "deviceChecked: (v) => !v.fragile && !v.nover, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish',")
    assert head.count("c.nover") == 1 and head.count("!v.nover") == 1
    monkeypatch.setattr(co, "HEAD", head)
    out = co._h1(tmp_path, frag=frag, nover=nover)
    assert out["h1"] == want, out
    assert out["att"] == (want if any(nover) else "Nothing to fix in this scan.")   # the Fix first column says the same


# the pen 30 Nov (review aeda9b13 NIT 1): the card's bar beside "no device was fully checked" is never the green "None found" bar:
# it is the not-checked bar with Live's words; a card with a device checked keeps the clean bar (real pages/home.js, b9 harness)
_BAR_LOG = "console.log(JSON.stringify({ h1: h1 ?"


def _bar_card(tmp_path, monkeypatch, frag):
    import test_ui_b9_carryover_node as co
    assert co.HEAD.count(_BAR_LOG) == 1
    head = co.HEAD.replace(_BAR_LOG, "const bars = [...host.innerHTML.matchAll(/<span class=\"hm-bar[^\"]*\"[^>]*>/g)].map((m) => m[0]);\n"
                           "const wl = host.innerHTML.match(/<span class=\"(?:muted|hm-clean)\">([^<]*)<\\/span><small>worst level<\\/small>/);\n"
                           "console.log(JSON.stringify({ bars, worst: wl ? wl[1] : null, h1: h1 ?")
    snap = "started: `start-${id}` }, devices: new Map() }, mark: false });"
    assert head.count(snap) == 1                        # the card reads its run's own snapshot: give it the case's devices too
    head = head.replace(snap, "started: `start-${id}` }, devices: new Map((c.frag || []).map((f, k) => [`d${k}`, { id: `d${k}`, fragile: f, vulns: [] }])) }, mark: false });")
    monkeypatch.setattr(co, "HEAD", head)
    return co._h1(tmp_path, frag=frag, ends=["done"])


@needs_node
@pytest.mark.parametrize("frag, bar, worst", [
    ([True] * 3, '<span class="hm-bar nc" title="No known vulnerability or finding; no device was fully checked">',
     "None found; no device was fully checked"),
    ([False, True], '<span class="hm-bar clean" title="None found">', None),
], ids=["all-fragile", "one-checked"])
def test_nit1_the_bar_beside_no_device_checked_is_never_green(tmp_path, monkeypatch, frag, bar, worst):
    out = _bar_card(tmp_path, monkeypatch, frag)
    assert out["bars"] == [bar], out
    if worst:
        assert out["worst"] == worst, out


def test_nit1_one_rule_for_the_cell_and_the_bar():
    home = (UI / "pages" / "home.js").read_text()
    assert "const NONE_CHECKED = 'No known vulnerability or finding; no device was fully checked';" in home
    assert "const noneChecked = (snap) => ctx.model.noneChecked(snap.state);" in home   # pen 30 Nov: the one rule moved to model.js (ui-2's 0-row walk)
    assert "if (noneChecked(snap)) return '<span class=\"muted\">None found; no device was fully checked</span>';" in home
    assert ": markLevel(snap) === null ? (noneChecked(snap) ? `<span class=\"hm-bar nc\" title=\"${esc(NONE_CHECKED)}\"></span>` : '<span class=\"hm-bar clean\" title=\"None found\"><i></i></span>')" in home
