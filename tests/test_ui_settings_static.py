"""B1 Settings (design 3, frames design-round5-pages/04-settings, -empty; carbon), read as text: read only (no request, no form,
"Add a device" disabled); networks only as the scanner found them; the site's never-touched list as written, said apart on LAN
(the LAN feed does not carry it); the fragile list locked; every safety word of the card kept; every figure from the feed."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "app" / "static" / "ui"
ST = UI / "pages" / "settings.js"


def _code(text):
    return re.sub(r"(^|\s)//[^\n]*", r"\1", text)


def test_settings_is_read_only():
    s = _code(ST.read_text())
    assert "import " not in s                                                      # no net.js, no request helper
    for bad in ("fetch(", "getJSON", "postForm", "<form", "<input", "<select", "<textarea", "location."):
        assert bad not in s, bad
    add = s[s.index('<button class="btn small soon" disabled'):s.index("Add a device</button>")]
    assert "data-soon=" in add                                                     # the add stays disabled (brief, task 3)
    assert s.count("<button") == s.count("data-soon=") + s.count("data-more>") + s.count("data-dev=")


def test_the_card_safety_words_are_kept():
    s = _code(ST.read_text())
    for words in ("You never type a range: the scanner finds its networks itself.",
                  "Switching a network off narrows the scan and needs no new approval. Adding one is never typed: if the scanner finds it, it appears here.",
                  "Never touched wins: an address on this list is skipped even inside a network that is switched on.",
                  "Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.",
                  'title="Added by the scanner. It cannot be removed."',
                  "Inside this window, on the networks listed here",
                  "Everything works without it. A SIEM only adds context; its logs never leave your network.",
                  "Its password is never shown here.", "Left alone, on purpose"):
        assert words in s, words


def test_never_touched_is_the_sites_own_list_and_said_apart_on_lan():
    s = _code(ST.read_text())
    assert "deny = m.scope.deny;" in s
    assert ": lanNoDeny ? '<p class=\"muted st-note\">This view does not list them: the never-touched list is kept on the console that runs the scans.</p>'" in s
    assert "const lanNoDeny = ctx.lan && known && !Array.isArray(deny)" in s           # the LAN words only on the LAN view
    assert "never touched · from the site's list" in s
    # the LAN feed has no deny list (so the branch above is the LAN one)
    assert 'LAN_SCOPE = ("allow", "fragile")' in (REPO / "app" / "feedview.py").read_text()


def test_figures_come_from_the_feed_and_networks_are_never_typed():
    s = _code(ST.read_text())
    assert "const allow = m.scope.allow || []" in s and "ctx.model.networksOf(m, st)" in s
    assert "const nDev = ctx.model.totals(st).devices;" in s
    assert "fragile = devs.filter((v) => v.fragile)" in s
    assert "const nFrag = nDev == null ? '—' : fmt(fragile.length);" in s and "${tile(nFrag, 'never probed, on purpose', 'frag')}" in s
    assert "fmt(fragile.length)}" not in s.replace("Show all ${fmt(fragile.length)}", "")   # never a bare 0 before devices are checked
    assert "grade" not in s.lower() and "score" not in s.lower()


def test_three_columns_from_the_frame():
    s = _code(ST.read_text())
    for kick in ("What we scan, and what we leave alone", "Who approved it, and how it runs", "What this console cannot see yet"):
        assert f'<p class="st-kick">{kick}</p>' in s, kick
    assert s.index("sec('Networks found'") < s.index("sec('Never touched'") < s.index("sec('Devices we never probe'") < s.index("sec('Authorisation'")


def test_an_unreadable_scope_is_not_available_never_zero_or_untouched():
    # review B1-settings MUST 1: feed.meta.scope_known !== true (loopback) -> networks "not available", never 0 or "No networks
    # were found"; Never touched says it could not be read and assumes nothing; the LAN words stay LAN only
    s = _code(ST.read_text())
    assert "const known = m.scope_known === true;" in s
    assert "const NA = 'Not available: the scope file could not be read.';" in s
    assert "${known ? tile(fmt(allow.length)," in s and ": tile('—', 'networks: not available')}" in s
    assert "const netRows = !known ? `<p class=\"muted st-note\">${NA}</p>` : allow.length ?" in s
    assert "noDeny = !known || (!ctx.lan && !Array.isArray(deny));" in s
    assert "const denyRows = noDeny ? `<p class=\"muted st-note\">${NA} Nothing is assumed untouched.</p>`" in s
    assert "const denyTag = !Array.isArray(deny) || !known ? '<span class=\"chip\">—</span>'" in s
    assert "const nets3 = `${netRows}${known && oth ? `" in s                            # no "in no listed network" against an unknown list
    assert "scope_known: snap.scope != null" in (UI / "feed.js").read_text()          # the flag this reads (T06b)


def test_an_unread_approver_or_window_reads_not_read_never_not_set():
    # review e613917c SHOULD 1 (ui-1's T14 dossier): an unreadable engagement read "Approved by: Not set". Unknown is never "Not
    # set": an engagement whose file could not be read (feedview keeps its id, from/to stay null) and an approver the feed does not
    # carry read "Not read"; only a carried empty value reads "Not set". The window follows the same engagement read.
    s = _code(ST.read_text())
    assert "const eng = m.engagement || {}, ap = eng.approver;" in s
    assert "const engUnread = !eng.id || !eng.from;" in s                     # b: no engagement and a lost one read alike
    assert ("const apText = typeof ap === 'string' ? ap : ap && typeof ap === 'object' ? [ap.name, ap.role].filter(Boolean).join(', ') "
            ": null;") in s and "const approver = engUnread ? null : apText;" in s
    # b (pen ruling): the SIEM: only a carried word reads Connected; a missing or empty one reads "Not read"
    assert "const siemKnown = typeof m.siem === 'string' && m.siem !== '', siemOn = siemKnown && m.siem !== 'none';" in s
    assert "const siemWord = !siemKnown ? 'Not read' : siemOn ? 'Connected' : 'None';" in s
    assert "${tile(siemWord, 'SIEM, optional add-on', 'txt')}" in s and "${siemOn ? 'Connected, read-only' : siemWord}" in s
    assert "m.siem !== 'none'" not in s.replace("siemKnown && m.siem !== 'none'", "")   # no other SIEM test
    assert "const UNREAD = '<span class=\"muted\">Not read</span>', NOTSET = '<span class=\"muted\">Not set</span>';" in s
    assert "${row('Approved by', approver == null ? UNREAD : approver ? esc(approver) : NOTSET)}" in s
    assert "const windowText = engUnread ? 'Not read' : fmtWindow();" in s
    assert "${row('Window', engUnread ? UNREAD : esc(windowText))}" in s
    # SAFETY UI polish #16: the engagement path's tile is as before; a free run's own tile is pinned in tests/test_uip_feed.py
    assert ": tile(esc(windowText), 'approved scan window', 'txt wide')}" in s
    assert "esc(approver) ||" not in s and s.count("fmtWindow()") == 1    # no other path to "Not set" for an unread value
    assert len(re.findall(r"Not set(?! up)", s)) == 1                         # the one real empty value (the chip "Not set up" aside)
    # the facts this reads: an unreadable engagement file keeps its id with a null window (feedview), a null engagement is {}
    fv = (REPO / "app" / "feedview.py").read_text()
    assert 'engagement = {"id": eid, "from": None, "to": None}' in fv and "except (EngagementError, OSError, ValueError):\n                pass" in fv
    assert "engagement: snap.engagement || {}" in (UI / "feed.js").read_text()


# ---------- b round (fix-reader on 0e89ec9b, pen): the page itself, run in node on fake feeds ----------
# settings.js has no import: a copy named .mjs is loaded by node (the same node test_l98_js_modules_parse finds) with a fake
# document (the stylesheet link), a fake host, ctx.ui / ctx.model stubs and frame.js's own fmtWindow rule ("Not set" with no
# window), and its mount() renders once per case; each case prints the Approved by row, the Window row and the two tiles.
import json
import shutil
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

HARNESS = r"""
const [, , page, casesJson] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(page);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const text = (h) => h.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
const out = {};
for (const [name, meta] of Object.entries(JSON.parse(casesJson))) {
  const m = { scope: { allow: [], deny: [], fragile: [] }, scope_known: true, ...meta };
  const feed = { meta: m, state: { phase: { live: false } }, devices: () => [], on: () => () => {} };
  const fmtWindow = () => { const e = feed.meta.engagement; return e.from ? `${e.from} to ${e.to} IST` : 'Not set'; };   // frame.js's rule
  const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
  const ctx = { lan: false, ui: { esc, svgIcon: () => '', fmt: String, nameOf: (d) => d.id, roleLabel: String, fmtWindow },
                model: { networksOf: () => [], pl: (n, a, b) => (n === 1 ? a : b), totals: () => ({ devices: 0 }) } };
  mount(host, feed, ctx).destroy();
  const h = host.innerHTML;
  const row = (k) => { const i = h.indexOf(`<span class="k">${k}</span>`); return i < 0 ? null : text(h.slice(i, h.indexOf('</div>', i))).slice(k.length).trim(); };
  const tile = (label) => { const i = h.indexOf(`<span>${label}</span>`); return i < 0 ? null : text(h.slice(h.lastIndexOf('<b>', i), i)); };
  out[name] = { approved: row('Approved by'), window: row('Window'), windowTile: tile('approved scan window'),
                siemTile: tile('SIEM, optional add-on'), siemRow: row('Status') };
  if (h.includes('<img') || h.includes('<script')) out[name].markup = true;   // review 0b2f0793 NIT 2: an approver's markup ran
}
console.log(JSON.stringify(out));
"""

WIN = {"id": "eng-1", "from": "2026-11-12T14:30:00+05:30", "to": "2026-11-30T14:30:00+05:30"}
CASES = {
    "no engagement": {"engagement": {}, "siem": "none"},                       # feedview None -> feed.js {}
    "unreadable engagement": {"engagement": {"id": "eng-1", "from": None, "to": None}, "siem": "none"},
    "window, no id": {"engagement": {k: v for k, v in WIN.items() if k != "id"}, "siem": "none"},   # review NIT: no id is unread too
    "window, no approver field": {"engagement": WIN, "siem": "none"},          # the LAN feed (NEXT 175: never an approver)
    "empty-string approver": {"engagement": {**WIN, "approver": ""}, "siem": "none"},
    "empty approver object": {"engagement": {**WIN, "approver": {"name": "", "role": ""}}, "siem": "none"},
    "named approver": {"engagement": {**WIN, "approver": {"name": "Ada Ray", "role": "CISO"}}, "siem": "connected"},
    "siem missing": {"engagement": WIN},
    "siem empty": {"engagement": WIN, "siem": ""},
    # review 0b2f0793 NIT 2 (NEXT 175): the approver now comes from the engagement file, so markup in it is shown as text
    "html approver": {"engagement": {**WIN, "approver": {"name": "<img src=x onerror=zz>Zed", "role": "<script>zz</script>"}},
                      "siem": "none"},
}


def _render(tmp_path):
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so the page was not run:\n{NODE_BROKEN}")
    page = tmp_path / "settings.mjs"
    shutil.copyfile(ST, page)
    harness = tmp_path / "harness.mjs"
    harness.write_text(HARNESS)
    path, env = NODE
    r = subprocess.run([path, str(harness), page.as_uri(), json.dumps(CASES)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_b_the_page_reads_not_read_for_every_unknown_and_not_set_only_for_a_carried_empty(tmp_path):
    out = _render(tmp_path)
    NR = {"approved": "Not read", "window": "Not read", "windowTile": "Not read"}
    for case in ("no engagement", "unreadable engagement", "window, no id"):   # the feed cannot tell these apart: fail closed
        assert {k: out[case][k] for k in NR} == NR, (case, out[case])
    w = "2026-11-12T14:30:00+05:30 to 2026-11-30T14:30:00+05:30 IST"
    assert out["window, no approver field"] == {"approved": "Not read", "window": w, "windowTile": w,
                                                "siemTile": "None", "siemRow": "None"}
    assert out["empty-string approver"]["approved"] == "Not set" and out["empty approver object"]["approved"] == "Not set"
    assert out["named approver"]["approved"] == "Ada Ray, CISO"
    assert out["html approver"]["approved"] == "&lt;img src=x onerror=zz&gt;Zed, &lt;script&gt;zz&lt;/script&gt;"
    assert not [c for c, o in out.items() if o.get("markup")], out              # no case put a live tag on the page
    assert out["named approver"]["siemTile"] == "Connected" and out["named approver"]["siemRow"] == "Connected, read-only"
    for case in ("siem missing", "siem empty"):                                # never "Connected" for an unknown SIEM
        assert out[case]["siemTile"] == "Not read" and out[case]["siemRow"] == "Not read", (case, out[case])
    for case, o in out.items():                                                 # "Not set" only where a carried value is empty
        if case not in ("empty-string approver", "empty approver object"):
            assert "Not set" not in json.dumps(o), (case, o)
