"""NEXT 354 safety final (59f382bc) MF1 + MF3: M2's "never 0" holds in the live flow and on every console page that prints a
known-exploited figure. The real feed.js, model.js and pages run in node over a real ui_fixture run (analyst and LAN shapes) whose
KB has no CISA list (kev null) or a dated one; net.js and the Stop's slot are stubs."""
import json
import re
import shutil
import subprocess

import pytest
import ui_fixture
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

from app.feedview import FileMemo, lan_view, snapshot
from app.manager import ScanManager

WORDS = "no CISA known-exploited list loaded"
SHAPES = ["analyst", "lan"]
ZERO_KEV = re.compile(r"(?i)(\b0\b\s*(so far\s*)?\(?known[- ]exploited|known[- ]exploited\s*:?\s*0\b)")

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
globalThis.setTimeout = () => 0; globalThis.clearTimeout = () => {};
globalThis.__slot = () => Promise.resolve({ failed: false, stopping: false });
globalThis.__get = () => Promise.resolve(c.snap);
const { createFeed } = await import(root + '/feed.js');
const model = await import(root + '/model.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const settle = async () => { for (let i = 0; i < 80; i++) await new Promise((r) => setImmediate(r)); };
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const runs = [{ id: 'r1', state: 'done', started: '2026-01-02T10:00:00+05:30' }];
const ui = { esc, svgIcon: () => '', head: (t, s, x) => `<h1>${esc(t)}</h1>`, fmt: String, fmtWindow: () => '', soonBanner: () => '', fmtTime: (s) => s, sevMark: () => '', kevTag: () => '', conf: () => '', nameOf: (v) => v.id };
const ctx = { lan: c.shape === 'lan', site: 'lab', runId: 'r1', sites: [{ site: 'lab', display_name: 'Lab', runs }], runs, model, ui, token: 't', toast: () => {}, markReport: () => {}, report: { html: false, pdf: false } };
const feed = createFeed({ snapshot: c.snap });
const inner = { innerHTML: '', classList: { add() {}, remove() {} }, addEventListener() {}, removeEventListener() {}, querySelector: () => null, querySelectorAll: () => [] };
const host = { innerHTML: '', classList: { add() {}, remove() {} }, dataset: {}, style: {}, querySelector: () => inner, querySelectorAll: () => [], addEventListener() {}, removeEventListener() {} };
const mod = await import(root + '/pages/' + c.page + '.js');
const page = mod.mount(host, feed, ctx);
await settle();
const all = host.innerHTML + inner.innerHTML;
console.log(JSON.stringify({ html: all, text: text(all) }));
page.destroy?.();
"""

LIVE = r"""
const [, , root, a, b] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
const fs = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const model = await import(root + '/model.js');
const boot = JSON.parse(fs.readFileSync(a, 'utf8')), next = JSON.parse(fs.readFileSync(b, 'utf8'));
const feed = createFeed({ snapshot: boot });
feed.load(next);
console.log(JSON.stringify({ kb: feed.meta.knowledge_base, missing: model.kevListMissing(feed.meta.knowledge_base), kev: model.totals(feed.state).kev }));
"""


def _node():
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    return path, env


def _ui_copy(tmp_path):
    root = tmp_path / "ui"
    shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
    (root / "package.json").write_text('{"type":"module"}')
    unc = (root / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\nexport const postForm = () => Promise.resolve({});\n")
    return root


def _snaps(tmp_path, kev):
    """The end-of-run snapshot of a ui_fixture run whose KB's kev is `kev` (None: a KB with no CISA list), analyst and LAN."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    v = json.loads((run_dir / "vulns.json").read_text())
    v["knowledge_base"]["kev"] = kev
    if kev is None:
        v["vulns"] = [{**r, "kev": False} for r in v["vulns"]]
    (run_dir / "vulns.json").write_text(json.dumps(v))
    runs_root = run_dir.parents[1]
    status = ScanManager(runs_root).status(run_dir.parent.name, run_dir.name)
    end = snapshot(runs_root, run_dir.parent.name, run_dir.name, status, memo=FileMemo(), sites_root=tmp_path / "sites")
    return {"analyst": json.loads(json.dumps(end)), "lan": json.loads(json.dumps(lan_view(end)))}


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("kev, missing", [(None, True), ("2026-11-14", False)])
def test_a_knowledge_base_that_arrives_after_boot_is_read_by_load(tmp_path, shape, kev, missing):
    """MF1: the console boots before the vulns step wrote vulns.json (knowledge_base null) and then polls with feed.load()."""
    end = _snaps(tmp_path, kev)[shape]
    boot = {**end, "knowledge_base": None}
    root = _ui_copy(tmp_path)
    (tmp_path / "h.mjs").write_text(LIVE)
    (tmp_path / "a.json").write_text(json.dumps(boot))
    (tmp_path / "b.json").write_text(json.dumps(end))
    path, env = _node()
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), str(tmp_path / "a.json"), str(tmp_path / "b.json")],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["missing"] is missing and out["kb"] == end["knowledge_base"], out


def _page(tmp_path, page, snap, shape):
    root = _ui_copy(tmp_path)
    (tmp_path / "h.mjs").write_text(HARNESS)
    path, env = _node()
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps({"page": page, "snap": snap, "shape": shape})],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("page", ["reports", "monitoring", "history"])
def test_the_pages_never_print_0_for_a_missing_cisa_list(tmp_path, page, shape):
    got = _page(tmp_path / "off", page, _snaps(tmp_path / "off", None)[shape], shape)["html"]
    assert WORDS in got, got
    assert not ZERO_KEV.search(re.sub(r"<[^>]+>", " ", got)), got      # critical r2 minor 3: no 0 figure beside the label either
    kept = _page(tmp_path / "on", page, _snaps(tmp_path / "on", "2026-11-14")[shape], shape)["html"]
    assert WORDS not in kept, kept


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
def test_the_fix_first_filter_button_has_no_zero_for_a_missing_list(tmp_path, shape):
    off = _page(tmp_path / "off", "fix", _snaps(tmp_path / "off", None)[shape], shape)["text"]
    assert "Known exploited —" in off and WORDS in off, off
    on = _page(tmp_path / "on", "fix", _snaps(tmp_path / "on", "2026-11-14")[shape], shape)["text"]
    assert "Known exploited —" not in on and WORDS not in on and "Known exploited" in on, on


def _live(snap):
    snap = json.loads(json.dumps(snap))
    snap["run"]["state"] = "running"
    for e in snap["events"]:                    # the feed's run state is replayed from its events
        if e.get("type") == "run":
            e["state"], e["finished"] = "running", None
    return snap


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("live", [False, True], ids=["finished", "live"])
def test_reports_known_exploited_is_not_0_so_far_when_the_list_is_missing(tmp_path, shape, live):
    """Critical r2 MUST-FIX 2: the live branch printed "0 so far" before the KEV-missing gate."""
    snap = _snaps(tmp_path / "off", None)[shape]
    got = _page(tmp_path / "off", "reports", _live(snap) if live else snap, shape)["html"]
    text = re.sub(r"<[^>]+>", " ", got)
    assert WORDS in got and not ZERO_KEV.search(text) and "0 so far" not in text, text


SUMMARY = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
globalThis.__slot = () => Promise.resolve({ failed: false, stopping: false });
const { createFeed } = await import(root + '/feed.js');
const model = await import(root + '/model.js');
const { collect, summaryData, view } = await import(root + '/pages/vulns.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const ui = { esc, fmt: String, sevMark: () => '' };
const feed = createFeed({ snapshot: c.snap });
const m = { ...model, uncheckedWhy: () => 'x' };
const sd = summaryData(collect(feed, m), feed, m);
console.log(JSON.stringify({ html: view.summary(sd, { feed, model: m, ui, f: { lvl: 'all', kev: false, sure: '', prod: '', q: '' }, he: () => false }), kev: sd.T.kev }));
"""


@needs_node
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("live", [False, True], ids=["finished", "live"])
def test_the_vulnerabilities_known_exploited_card_says_not_checked_when_the_list_is_missing(tmp_path, shape, live):
    """Critical r2 MUST-FIX 1 (vulns.js view.summary): a dash and the words, no "None matched so far", no "Show only these"."""
    def card(sub, kev):
        snap = _snaps(tmp_path / sub, kev)[shape]
        root = _ui_copy(tmp_path / sub)
        (tmp_path / sub / "h.mjs").write_text(SUMMARY)
        path, env = _node()
        r = subprocess.run([path, str(tmp_path / sub / "h.mjs"), root.as_uri(), json.dumps({"snap": _live(snap) if live else snap})],
                           capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
        assert r.returncode == 0, r.stderr[-2000:]
        html = json.loads(r.stdout.strip().splitlines()[-1])["html"]
        return html.split('class="panel vn-kevcard"')[1].split("</section>")[0]
    off = card("off", None)
    assert WORDS in off and "None matched" not in off and "Show only these" not in off and '<span class="n">0</span>' not in off, off
    on = card("on", "2026-11-14")
    assert WORDS not in on and '<span class="n">—</span>' not in on, on
