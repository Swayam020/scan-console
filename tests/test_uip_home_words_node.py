"""ui-1's walk, 29 Nov (pen order to ui-3): two Home words.
(1) The head said "from its latest finished scan" above a stopped scan ("finished" in FINISHED means ended any way): the word now
    follows how the shown latest scans ended (all done: "finished"; one other end: said after it; mixed: none), and under a hold
    (a Stop out, or before the first slot read) there is no end word at all.
(2) "76 confirmed or likely vulnerability matches. None of them is confirmed" read odd: one sentence, "76 likely vulnerability
    matches, none confirmed yet", counts exact; a partly confirmed set keeps "confirmed or likely" and its "N of them" line.
The real pages/home.js runs in node with the A5 harness's stubs (net, feed, plan, the slot)."""
import json
import subprocess

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] };
globalThis.setTimeout = () => 0; globalThis.clearTimeout = () => {};
globalThis.__slot = () => (c.slotPending ? new Promise(() => {}) : Promise.resolve({ failed: false, stopping: Boolean(c.stopping) }));
const run = (id, state) => ({ id, state, started: `start-${id}` });
const sites = c.ends.map((e, i) => ({ site: `s${i}`, display_name: `Net ${i}`, runs: [run(`r${i}`, e)] }));
globalThis.__get = (url) => {
  if (url === '/api/sites') return Promise.resolve({ sites });
  const id = decodeURIComponent(url.split('/')[4]); const i = Number(id.slice(1));
  return Promise.resolve({ state: { run: { state: c.noSnapState ? undefined : c.ends[i], started: `start-${id}` }, devices: new Map() }, mark: false });
};
const { mount } = await import(root + '/pages/home.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const t = { devices: 9, matches: c.m ?? 0, notConfirmed: c.nc ?? 0, kev: c.kev ?? 0, possible: 0, unique: c.m ?? 0, byLevel: {} };
const ctx = { lan: false, site: 's0', runId: 'r0', sites,
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '', kevTag: () => '' },
  model: { tookWords: () => '', totals: () => t, matchingRan: () => true, deviceMark: () => ({ level: 'none' }), noVersionRead: (v) => Boolean(v.nover), noVersionWhy: () => 'no version was read', legendNoVersion: (m) => ({ ...m, uncheckedWhy: (st) => (m.matchingRan(st) ? m.noVersionWhy(st) : '') }), deviceStatus: (v) => (v.fragile ? 'fragile' : v.nover ? 'not-checked' : 'done'), deviceChecked: (v) => !v.fragile, noneChecked(st) { const d = st.devices; return !st.phase?.live && d instanceof Map && d.size > 0 && ![...d.values()].some((v) => this.deviceChecked(v, st)); }, noneCheckedWhy: () => 'the version check did not finish', pl: (n, a, b) => (n === 1 ? a : b) } };
const feed = { state: { run: { state: c.ends[0], started: 'start-r0', finished: 'end-r0' }, phase: { live: false, text: '' }, findings: [], notes: [], devices: new Map(), coverage: [] },
  meta: {}, on() { return () => {}; } };
const settle = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r)); };
const host = { innerHTML: '', querySelectorAll: () => [] };
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const page = mount(host, feed, ctx);
await settle();
const head = host.innerHTML.match(/<h1>Home<\/h1><p>([\s\S]*?)<\/p>/), each = host.innerHTML.match(/<section class="hm-col hm-net"><h2>[^<]*<\/h2><p class="quiet hm-from">([\s\S]*?)<\/p>/);
const lede = host.innerHTML.match(/<p class="hm-lede">([\s\S]*?)<\/p>/);
const cardF = host.innerHTML.match(/<div class="hm-card-f">([\s\S]*?)<\/div>/), dt = host.innerHTML.match(/<dl class="hm-dl"><dt>([^<]*)<\/dt>/);
const vrow = host.innerHTML.match(/<b>Vulnerability matches<\/b><small>([^<]*)<\/small>/), clabel = host.innerHTML.match(/<div class="hm-nums">[\s\S]*?<\/div>\s*<div>[\s\S]*?<small>([^<]*)/);
console.log(JSON.stringify({ head: head ? text(head[1]) : null, each: each ? text(each[1]) : null, lede: lede ? text(lede[1]) : null,
  card: cardF ? text(cardF[1]) : null, dt: dt ? dt[1] : null, vrow: vrow ? vrow[1] : null, clabel: clabel ? clabel[1] : null }));
page.destroy();
"""


def _run(tmp_path, **kw):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text("export const buildPlan = () => [];\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(kw)], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("ends, head, each", [
    (["done"], "Every network this console scans, from its latest finished scan.", "each from its latest finished scan"),
    (["stopped"], "Every network this console scans, from its latest scan, which was stopped.", "each from its latest scan"),
    (["partial"], "Every network this console scans, from its latest scan, which finished partly.", "each from its latest scan"),
    (["done", "stopped"], "Every network this console scans, from its latest scan.", "each from its latest scan"),
    (["done", "done"], "Every network this console scans, from its latest finished scan.", "each from its latest finished scan"),
], ids=["done", "stopped", "partial", "mixed", "two-done"])
def test_home_head_says_how_the_latest_scans_really_ended(tmp_path, ends, head, each):
    out = _run(tmp_path, ends=ends)
    assert out["head"] == head and out["each"] == each


@needs_node
@pytest.mark.parametrize("ends", [["stopped"], ["done"]], ids=["stopped", "done"])   # review ed0344c2 NIT 1: done is NEXT 162 b's own case
@pytest.mark.parametrize("kw", [{"stopping": True}, {"slotPending": True}], ids=["stop-out", "before-first-slot-read"])
def test_home_head_has_no_end_word_under_a_hold(tmp_path, kw, ends):
    """SAFETY NEXT 162 b kept: a held run gets no end word in the heads (no "finished", no "stopped")."""
    out = _run(tmp_path, ends=ends, **kw)
    assert out["head"] == "Every network this console scans, from its latest scan." and out["each"] == "each from its latest scan"


@needs_node
@pytest.mark.parametrize("m, nc, kev, want", [
    (76, 76, 0, "76 likely vulnerability matches, none confirmed yet. Matched from the version a service shows."),
    (1, 1, 0, "1 likely vulnerability match, not confirmed yet. Matched from the version a service shows."),
    (5, 5, 2, "5 likely vulnerability matches, none confirmed yet; 2 known-exploited, on the CISA list. Matched from the version a service shows."),
    (10, 4, 0, "10 confirmed or likely vulnerability matches. 4 of them are not confirmed: matched from the version a service shows."),
    (3, 0, 0, "3 confirmed or likely vulnerability matches."),
], ids=["all-nc", "one-nc", "all-nc-kev", "some-nc", "none-nc"])
def test_home_lede_says_none_confirmed_yet_in_one_sentence(tmp_path, m, nc, kev, want):
    out = _run(tmp_path, ends=["done"], m=m, nc=nc, kev=kev)
    assert want in out["lede"], out["lede"]
    assert "None of them is confirmed" not in out["lede"] and "It is not confirmed" not in out["lede"]


@needs_node
@pytest.mark.parametrize("end, card, dt", [
    ("done", "Latest finished scan", "Last finished"),
    ("stopped", "Latest scan", "Last scan"),
    ("partial", "Latest scan", "Last scan"),
], ids=["done", "stopped", "partial"])
def test_cards_say_finished_only_for_a_done_run(tmp_path, end, card, dt):
    """review ed0344c2 NIT 2: the card foot and the scans list say "finished" only for a run that ended done; the end word follows."""
    out = _run(tmp_path, ends=[end])
    assert out["card"].startswith(card + " start-r0"), out["card"]
    assert out["dt"] == dt
    if end == "stopped":
        assert "· Stopped" in out["card"]


@needs_node
@pytest.mark.parametrize("kw", [{"stopping": True}, {"slotPending": True}], ids=["stop-out", "before-first-slot-read"])
def test_cards_have_no_finished_under_a_hold(tmp_path, kw):
    out = _run(tmp_path, ends=["done"], **kw)
    assert out["card"].startswith("Latest scan start-r0") and out["dt"] == "Last scan"
    assert "Finished" not in out["card"] and "Stopped" not in out["card"]


@needs_node
@pytest.mark.parametrize("m, nc, vrow, clabel", [
    (76, 76, "likely, none confirmed yet · 76 different CVEs", "likely"),
    (10, 4, "confirmed or likely · 10 different CVEs", "confirmed or likely"),
    (3, 0, "confirmed or likely · 3 different CVEs", "confirmed or likely"),
], ids=["all-nc", "some-nc", "none-nc"])
def test_numbers_row_and_card_label_say_likely_when_none_confirmed(tmp_path, m, nc, vrow, clabel):
    """review ed0344c2 NIT 3: as the lede, "likely" when every match is unconfirmed; counts exact."""
    out = _run(tmp_path, ends=["done"], m=m, nc=nc)
    assert out["vrow"] == vrow and out["clabel"] == clabel, out


@needs_node
def test_scans_list_fails_closed_on_a_snapshot_without_a_state(tmp_path):
    """review 72304cf6 NIT 1: a snapshot with no run state never reads "Last finished" (as the card: "Latest scan")."""
    out = _run(tmp_path, ends=["done"], noSnapState=True)
    assert out["dt"] == "Last scan" and out["card"].startswith("Latest scan"), out
