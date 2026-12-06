"""SAFETY item 4 (pen 28 Nov, after ui-1's history.js N2 0a06b3a2) and #27, in node:
- Reports' heldNow() took the site's newest as `listed ? runs[0].id : ctx.runId`: with a stale or foreign ctx.runId (a run missing
  from the site list) only the shown run was held, and the list's newest, runs[0], read its end word ("Finished") before the first
  slot read said whether a Stop was out. Loopback now holds runs[0] whatever the list holds (and the unlisted shown run too).
- #27: page 1's preview shows the authorisation the feed carries for a free run (feedview.free_authorisation, as Settings reads
  it), a grey bar for an engagement run (final review N1), "Not read" for an unreadable engagement or a missing record, never a sentence from anywhere else.
The real pages/reports.js, pages/unconfirmed.js and catalog.js run in node; net.js, feed.js and the slot read are stubs."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

SENTENCE = "Scan authorised by a one-time acknowledgement for 192.0.2.0/24 <free & internal>."   # review 4ab642e2 NIT 2: specials
SHOWN = "Scan authorised by a one-time acknowledgement for 192.0.2.0/24 &lt;free &amp; internal&gt;."   # escaped, as the page writes it
HARNESS = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} }, querySelector: () => null, querySelectorAll: () => [] };
globalThis.window = { addEventListener() {}, removeEventListener() {} };
let timers = [], tick = null;
globalThis.setTimeout = (f) => { timers.push(f); return timers.length; };
globalThis.clearTimeout = () => { timers = []; };
globalThis.setInterval = (f) => { tick = f; return 1; };
globalThis.clearInterval = () => {};
let answer = null;                                            // the slot's first read is out until the test answers it
globalThis.__slot = () => new Promise((r) => { answer = r; });
globalThis.__get = () => Promise.resolve({ state: { run: { state: 'done' } }, run: { report: { html: true } } });
const { mount } = await import(root + '/pages/reports.js');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (x) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[x]);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const runs = Array.from({ length: 3 }, (_, i) => ({ id: `r${i + 1}`, state: 'done', started: `S${i + 1}` }));
const totals = () => ({ devices: 6, matches: 3, likely: 1, confirmed: 2, kev: 0, ports: 9, byLevel: { critical: 0, high: 1, medium: 2, low: 0, unknown: 0 } });
const model = { kevListMissing: () => false, kevNotChecked: () => false, KEV_MISSING_LOWER: '', totals, tookWords: () => '', matchingRan: () => true, noneChecked: () => false, noneCheckedWhy: () => '', clientText: (s) => s, LEVELS: ['critical', 'high', 'medium', 'low'],
  LEVEL_LABEL: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }, pl: (n, a, b) => (n === 1 ? a : b), uncheckedWhy: () => '' };
const ctx = { lan: Boolean(c.lan), site: 'lab', runId: c.runId, runs, sites: [{ site: 'lab', display_name: 'Lab', runs }], report: { html: true, pdf: false },
  ui: { esc, fmt: String, fmtTime: (s) => s, sevMark: () => '' }, model, markReport() {} };
const feed = { state: { run: { state: 'done', finished: 'F' }, phase: { live: Boolean(c.live) }, stages: [], notes: [], coverage: { vulns: { word: 'checked' } } },
  meta: { run: { started: 'S0', profile: 'standard', range: '192.0.2.0/24' }, engagement: c.engagement || {}, authorisation: c.auth ?? null },
  devices: () => [], on: () => () => {} };
const root2 = { innerHTML: '' };
const host = { innerHTML: '', classList: { add() {}, remove() {} }, querySelector: () => root2, addEventListener() {}, removeEventListener() {} };
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); tick && tick(); };
const word = (id) => { const row = root2.innerHTML.split('<tr').find((t) => t.includes(`run=${id}#`)) || ''; return text((row.split('<td>')[2] || '').split('</td>')[0]); };
const auth = () => { const m = root2.innerHTML.match(/<span>Authorisation<\/span><b[^>]*>(.*?)<\/b><\/div>/s); return m ? text(m[1]) : null; };
const bar = () => { const m = root2.innerHTML.match(/<span>Authorisation<\/span><b[^>]*>(.*?)<\/b><\/div>/s); return !!m && m[1].includes('rp-gb'); };
const look = () => ({ r1: word('r1'), r2: word('r2'), auth: auth(), bar: bar(), make: root2.innerHTML.includes('data-make-report') });
const out = {};
const page = mount(host, feed, ctx);
await settle();
out.before = look();                                          // the first slot read is out
if (answer) { answer({ failed: false, stopping: false }); await settle(); await settle(); }
out.after = look();
page.destroy();
console.log(JSON.stringify(out));
"""


def run_reports(tmp_path, **case):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    (root / "pages/reports.js").write_text((UI / "pages/reports.js").read_text())
    (root / "catalog.js").write_text((UI / "catalog.js").read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\nexport const postForm = () => new Promise(() => {});\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: false } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)],
                       capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
@pytest.mark.parametrize("shown", ["r1", "rX"], ids=["listed", "not-listed"])
def test_loopback_holds_the_lists_newest_before_the_first_slot_read_whatever_the_list_holds(tmp_path, shown):
    out = run_reports(tmp_path, runId=shown)
    assert out["before"]["r1"].startswith("Checking…") and out["before"]["make"] is False    # held: no end word, no Make report
    assert out["after"]["r1"] == "Finished" and out["after"]["r2"] == "Finished"             # the slot answered: clear


@needs_node
def test_27_the_preview_shows_the_free_runs_authorisation_from_the_feed(tmp_path):
    a = {"sentence": SENTENCE, "free_run_hours": 4, "cidr": "192.0.2.0/24", "acknowledged": "192.0.2.0/24"}
    assert run_reports(tmp_path, runId="r1", auth=a)["after"]["auth"] == SHOWN       # esc() on the sentence: a raw '<' would drop text


@needs_node
def test_27_a_live_scan_keeps_the_grey_bar(tmp_path):
    """review 4ab642e2 NIT 3: while the scan runs the row is a grey bar, no words, even with a record."""
    a = {"sentence": SENTENCE, "free_run_hours": 4, "cidr": "192.0.2.0/24", "acknowledged": "192.0.2.0/24"}
    assert run_reports(tmp_path, runId="r1", auth=a, live=True)["after"]["auth"] == ""


@needs_node
@pytest.mark.parametrize("shown", ["r1", "rX"], ids=["listed", "not-listed"])
def test_lan_is_unchanged_its_rows_read_their_words_and_the_preview_not_read(tmp_path, shown):
    """review 4ab642e2 NIT 1: on LAN there is no slot read and the feed carries no authorisation (not in LAN_TOP): the list's
    newest is not held by the loopback rule (its own read says it is clear), and the preview reads "Not read"."""
    out = run_reports(tmp_path, runId=shown, lan=True)
    assert out["after"]["r1"] == "Finished" and out["after"]["auth"] == "Not read"


@needs_node
@pytest.mark.parametrize("case", [{}, {"engagement": {"id": "E1"}}], ids=["no-record", "engagement-unreadable"])
def test_27_the_preview_reads_not_read_without_a_free_record(tmp_path, case):
    """An engagement id with no window (feedview: the engagement file could not be read) stays "Not read" (fail closed)."""
    a = {"sentence": SENTENCE, "free_run_hours": 4, "cidr": "192.0.2.0/24", "acknowledged": "192.0.2.0/24"} if case else None
    out = run_reports(tmp_path, runId="r1", auth=a, **case)["after"]
    assert out["auth"] == "Not read" and out["bar"] is False


@needs_node
@pytest.mark.parametrize("auth", [None, "free"], ids=["no-free-record", "stray-free-record"])
def test_n1_an_engagement_runs_preview_is_a_grey_bar_never_not_read(tmp_path, auth):
    """final review N1: a read engagement (id + window) authorises the run; the report cover prints it from its own record, which
    this page does not hold: a grey bar, no words, and never the free-run sentence even if one were carried."""
    a = {"sentence": SENTENCE, "free_run_hours": 4, "cidr": "192.0.2.0/24", "acknowledged": "192.0.2.0/24"} if auth else None
    out = run_reports(tmp_path, runId="r1", auth=a, engagement={"id": "E1", "from": "x"})["after"]
    assert out["bar"] is True and out["auth"] == ""


@needs_node
def test_n1_lan_view_of_an_engagement_run_is_a_grey_bar(tmp_path):
    """review cfd24308 NIT N2: the LAN feed carries engagement id/from/to (LAN_TOP, LAN_ENGAGEMENT), so the client view of a read
    engagement run shows the same wordless bar (LAN Settings already shows that window); nothing new reaches the client view."""
    out = run_reports(tmp_path, runId="r1", lan=True, engagement={"id": "E1", "from": "x"})["after"]
    assert out["bar"] is True and out["auth"] == ""
