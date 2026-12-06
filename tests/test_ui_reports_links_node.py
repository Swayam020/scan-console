"""NEXT 458a (pen rulings Q2-Q4, 3 Dec): the old run page is gone, so /ui Reports carries what only it linked to, on loopback
only: the analyst page (until 458c) and the run's raw data files (files/<name>, only the names the feed says the run wrote).
The LAN view links neither. And Make report reads the server's answer itself: 204 is "Report made", a 4xx/5xx shows the
server's own detail (escaped), never a follow to a deleted run page. The real pages/reports.js and the real net.js run in node."""
import json
import subprocess

import pytest
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
let tick = null;
globalThis.setTimeout = (f) => 1;
globalThis.clearTimeout = () => {};
globalThis.setInterval = (f) => { tick = f; return 1; };
globalThis.clearInterval = () => {};
globalThis.__slot = () => Promise.resolve({ failed: false, stopping: false });
globalThis.__post = () => Promise.resolve(c.post);
const { mount } = await import(root + '/pages/reports.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const runs = [{ id: '20261112_140000', state: 'done', started: 'S1' }];
const totals = () => ({ devices: 6, matches: 3, likely: 1, confirmed: 2, kev: 0, ports: 9, byLevel: { critical: 0, high: 1, medium: 2, low: 0, unknown: 0 } });
const model = { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals, tookWords: () => '', matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', clientText: (s) => s, LEVELS: ['critical', 'high', 'medium', 'low'],
  LEVEL_LABEL: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }, pl: (n, a, b) => (n === 1 ? a : b), uncheckedWhy: () => '' };
const toasts = [];
const ctx = { lan: Boolean(c.lan), site: 'lab', runId: '20261112_140000', runs, sites: [{ site: 'lab', display_name: 'Lab', runs }], report: { html: c.html, pdf: false, annex: false },
  token: 'tok', toast: (h) => toasts.push(h), ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' }, model, markReport() {} };
const feed = { state: { run: { state: 'done', finished: 'F' }, phase: { live: false }, stages: [], notes: [], files: c.files.map((name) => ({ t: 1, stage: null, name })), coverage: { vulns: { word: 'checked' } } },
  meta: { run: { started: 'S0', profile: 'standard', range: '192.0.2.0/24' }, engagement: {}, authorisation: null },
  devices: () => [], on: () => () => {} };
const root2 = { innerHTML: '' };
let click = null;
const host = { innerHTML: '', classList: { add() {}, remove() {} }, querySelector: () => root2, addEventListener(t, f) { if (t === 'click') click = f; }, removeEventListener() {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); tick && tick(); };
const page = mount(host, feed, ctx);
await settle(); await settle();
const html = root2.innerHTML;
if (c.click) { click({ target: { closest: (s) => (s === '[data-make-report]' ? {} : null) }, preventDefault() {} }); await settle(); }
page.destroy();
console.log(JSON.stringify({ html, toasts }));
"""

NET = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
let seen = null;
globalThis.fetch = async (url, opts) => { seen = opts; return { ok: c.status >= 200 && c.status < 300, status: c.status, redirected: false,
  json: async () => { if (c.body === null) throw new Error('no json'); return c.body; } }; };
const { postForm } = await import(root + '/net.js');
const out = await postForm('/runs/lab/20261112_140000/report', new URLSearchParams({ token: 't' }));
console.log(JSON.stringify({ out, redirect: seen && seen.redirect }));
"""

RUN = "/runs/lab/20261112_140000"
FILES = ["run.json", "inventory.json", "findings.json"]


def _node():
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    return path, env


def _reports(tmp_path, *, lan=False, html=True, files=FILES, post=None, click=False):
    path, env = _node()
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    (root / "pages/reports.js").write_text((UI / "pages/reports.js").read_text())
    (root / "catalog.js").write_text((UI / "catalog.js").read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = () => new Promise(() => {});\nexport const postForm = () => globalThis.__post();\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: false } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    case = {"lan": lan, "html": html, "files": list(files), "post": post, "click": click}
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _post_form(tmp_path, status, body):
    path, env = _node()
    root = tmp_path / "net"
    root.mkdir()
    (root / "net.js").write_text((UI / "net.js").read_text())
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "n.mjs").write_text(NET)
    r = subprocess.run([path, str(tmp_path / "n.mjs"), root.as_uri(), json.dumps({"status": status, "body": body})],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_loopback_reports_link_the_analyst_page_and_each_file_the_run_wrote(tmp_path):
    html = _reports(tmp_path)["html"]
    assert f'href="{RUN}/analyst"' in html
    for name in FILES:
        assert f'href="{RUN}/files/{name}"' in html
    assert f'href="{RUN}/files/diff.json"' not in html                   # only what the feed says the run wrote


@needs_node
def test_the_lan_view_links_neither_the_analyst_nor_the_run_files(tmp_path):
    html = _reports(tmp_path, lan=True)["html"]
    assert "/analyst" not in html and "/files/" not in html


@needs_node
def test_a_run_with_no_files_shows_no_run_data_line(tmp_path):
    html = _reports(tmp_path, files=[])["html"]
    assert "/files/" not in html and f'href="{RUN}/analyst"' in html


@needs_node
@pytest.mark.parametrize(("status", "body", "want"), [
    (204, None, True),
    (409, {"detail": "a report is being made for this run"}, "busy"),
    (409, {"detail": "this run has no inventory to report"}, {"detail": "this run has no inventory to report"}),
    (503, {"detail": "no Chrome on this machine"}, {"detail": "no Chrome on this machine"}),
    (500, None, False),
])
def test_post_form_reads_the_answer_itself(tmp_path, status, body, want):
    got = _post_form(tmp_path, status, body)
    assert got["out"] == want and got["redirect"] == 'manual'     # never follows a page (NEXT 458a Q3)


@needs_node
def test_make_report_says_made_on_success(tmp_path):
    toasts = _reports(tmp_path, html=False, post=True, click=True)["toasts"]
    assert len(toasts) == 1 and "Report made" in toasts[0]


@needs_node
def test_make_report_shows_the_servers_detail_escaped(tmp_path):
    toasts = _reports(tmp_path, html=False, post={"detail": "no <b>Chrome</b> here"}, click=True)["toasts"]
    assert len(toasts) == 1 and "could not be made" in toasts[0]
    assert "no &lt;b&gt;Chrome&lt;/b&gt; here" in toasts[0] and "<b>Chrome</b>" not in toasts[0]
