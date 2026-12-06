"""Pen 30 Nov (ui-2's 0-row walk of the real stopped-mid-versions shape): a run that ended with devices found but not one of them
checked (a Stop mid-versions: no versions.json, an inventory with no product; a quick profile with no version check; every device
fragile) has no match figures. The vulnerability lookup "ran" over nothing it could match, so its 0s are no result:
- Live's stub gives the real reason, never "every device was left alone" when none was (left alone only when all are fragile);
- Live's lower totals panel and Home's The numbers show "—" and the reason, never a big 0 (devices and ports stay numbers);
- Home's lede says no device was fully checked, with the reason, never a bare "0 confirmed or likely vulnerability matches";
- the Home network card's two counts are "—"; its worst cell keeps "None found; no device was fully checked".
One rule, model.noneChecked (run ended, devices found, none passes deviceChecked), with its reason model.noneCheckedWhy.
A run with one checked device keeps its 0s: "0 on the devices checked" is true there.
Everything runs the real model.js; Home is the real pages/home.js (ui-3's harness: net, feed, plan and the slot stubbed); the
frame panel is frame.js's own totalsHTML; Live's stub is atlas main.js's own statement."""
import json
import subprocess

import pytest

import test_uip_home_words_node as hw
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI

MODEL = (UI / "model.js").as_uri()
STOP_WHY, QUICK_WHY = "the version check did not finish", "no version check ran in this scan"
FRAGILE_WHY = "every device was left alone (fragile, not probed)"


def dev(i, fragile=False, product=""):
    return {"id": f"192.0.2.{i}", "ip": f"192.0.2.{i}", "fragile": fragile, "open_ports": 2, "vulns": [], "possible": [], "findings": [],
            "ports": [{"port": 22, "proto": "tcp", "service": "", "product": product, "version": "", "cpes": []},
                      {"port": 443, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": []}]}


def shape(kind):
    """The state feedview gives a run in each shape (coverage words as feedview writes them; totals of a vulns step with 0 rows)."""
    services = {"stop": {"state": "stopped", "word": "not checked", "reason": "This step was stopped."},
                "quick": {}, "fragile": {"state": "done", "word": "checked"}, "one": {"state": "stopped", "word": "not checked"},
                "all": {"state": "stopped", "word": "not checked"}}[kind]
    devs = ([dev(i, fragile=True) for i in range(1, 4)] if kind == "fragile"
            else [dev(1, product="OpenSSH")] + [dev(i) for i in range(2, 4)] if kind == "one"
            else [dev(i, product="OpenSSH") for i in range(1, 4)] if kind == "all" else [dev(i) for i in range(1, 4)])
    return {"run": {"state": "done" if kind == "quick" else "stopped", "started": "start-r0", "finished": "end-r0"},
            "phase": {"live": False, "text": ""},
            "coverage": {"vulns": {"state": "done", "word": "checked"}, "ports": {"state": "done", "word": "checked"}, "services": services},
            "totals": {"devices_found": 3, "matches": 0, "cves": 0, "kev": 0, "likely": 0, "possible": 0, "devices_matched": 0,
                       "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}},
            "findings": [], "notes": [], "devices": devs}


SHAPES = ["stop", "quick", "fragile"]
WHY = {"stop": STOP_WHY, "quick": QUICK_WHY, "fragile": FRAGILE_WHY}
TO_STATE = "const toState = (j) => ({ ...j, devices: new Map(j.devices.map((d) => [d.id, d])) });"


def _js(src):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    src = "globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };\n" + src
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_node
def test_the_one_rule_and_its_reason():
    cases = {k: shape(k) for k in [*SHAPES, "one"]}
    live = shape("stop"); live["phase"]["live"] = True
    cases["live"] = live
    out = _js(f"""
const M = await import({json.dumps(MODEL)});
{TO_STATE}
const out = {{}};
for (const [k, j] of Object.entries({json.dumps(cases)})) {{ const s = toState(j); out[k] = [M.noneChecked(s), M.noneCheckedWhy(s)]; }}
out.empty = M.noneChecked(toState({{ ...{json.dumps(cases["stop"])}, devices: [] }}));
console.log(JSON.stringify(out));
""")
    for k in SHAPES:
        assert out[k] == [True, WHY[k]], (k, out)
    assert out["one"][0] is False and out["live"][0] is False and out["empty"] is False, out


# ----- Home: the real page with the real model -----
FEED = "const feed = { state: { run: { state: c.ends[0], started: 'start-r0', finished: 'end-r0' }, phase: { live: false, text: '' }, findings: [], notes: [], devices: new Map(), coverage: [] },"
OUT = "page.destroy();"


def _home(tmp_path, st, kb=None):
    h = hw.HARNESS
    model_at = h.index("  model: { tookWords:")
    model_end = h.index("\n", model_at)
    get_at = "  return Promise.resolve({ state: { run: { state: c.noSnapState ? undefined : c.ends[i], started: `start-${id}` }, devices: new Map() }, mark: false });"
    for s in (FEED, OUT, get_at):
        assert h.count(s) == 1, s
    h = (h[:model_at] + "  model: M };" + h[model_end:])
    h = h.replace("const { mount } = await import(root + '/pages/home.js');",
                  f"const {{ mount }} = await import(root + '/pages/home.js');\nconst M = await import({json.dumps(MODEL)});\n{TO_STATE}\nconst ST = toState(c.st);")
    h = h.replace(get_at, "  return Promise.resolve({ state: toState(c.st), kb: c.kb, mark: false });")
    h = h.replace(FEED, "const feed = { state: ST,").replace("  meta: {}, on() {", "  meta: { knowledge_base: c.kb }, on() {")
    h = h.replace(OUT, "const nums = [...host.innerHTML.matchAll(/<div class=\"hm-row\"><div><b>([^<]*)<\\/b><small>([\\s\\S]*?)<\\/small><\\/div><span class=\"hm-n[^\"]*\">([^<]*)<\\/span>/g)].map((m) => [m[1], text(m[2]), m[3]]);\n"
                       "const cnums = host.innerHTML.match(/<div class=\"hm-nums\">([\\s\\S]*?)<\\/div>\\s*<\\/div>\\s*<div class=\"hm-card-f\">/);\n"
                       "console.log(JSON.stringify({ lede: lede ? text(lede[1]) : null, nums, card: cnums ? [...cnums[1].matchAll(/<div>([\\s\\S]*?)<small>([\\s\\S]*?)<\\/small>/g)].map((m) => [text(m[1]), text(m[2])]) : null }));\n" + OUT)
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
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark, knowledge_base: snapshot.kb } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "h.mjs").write_text(h)
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    case = {"ends": [st["run"]["state"]], "st": st, "kb": kb if kb is not None else {"kev": "2026-11-10"}}
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), json.dumps(case)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    out["rows"] = {n: (sub, v) for n, sub, v in out["nums"]}
    return out


@needs_node
@pytest.mark.parametrize("kind", SHAPES)
def test_home_none_checked_gives_no_zero_as_a_result(tmp_path, kind):
    out = _home(tmp_path, shape(kind))
    why = WHY[kind]
    assert f"No device was fully checked: {why}." in out["lede"], out
    assert "0 confirmed or likely" not in out["lede"] and "0 likely" not in out["lede"], out
    assert out["rows"]["Devices"] == ("6 open ports", "3"), out          # devices and ports stay numbers
    for name in ("Vulnerability matches", "Known-exploited"):   # NEXT 252: no "Not confirmed" row
        assert out["rows"][name] == (f"not checked: {why}", "—"), (name, out)
    worst, matches, kev = out["card"]
    assert worst[0] == "None found; no device was fully checked", out    # ui-3's words kept
    assert matches[0] == "—" and kev[0] == "—", out


@needs_node
def test_home_one_checked_device_keeps_its_zeros(tmp_path):
    out = _home(tmp_path, shape("one"))
    assert "0 confirmed or likely vulnerability matches." in out["lede"] and "No device was fully checked" not in out["lede"], out
    assert out["rows"]["Vulnerability matches"][1] == "0" and out["rows"]["Known-exploited"][1] == "0" and "Not confirmed" not in out["rows"], out
    _, matches, kev = out["card"]
    assert matches[0] == "0" and kev[0] == "0", out


# ----- Live: frame.js's totals panel and atlas main.js's stub line, with the real model -----
def _fn(src, head):
    i = src.index(head)
    return src[i:src.index("\n}\n", i) + 3]


@needs_node
@pytest.mark.parametrize("kind", [*SHAPES, "one"])
def test_live_totals_panel(kind):
    frame = (UI / "frame.js").read_text()
    out = _js(f"""
const model = await import({json.dumps(MODEL)});
const {{ totals, LEVELS, LEVEL_LABEL }} = model;
const SEVC = {{}}, fmt = String, esc = (s) => String(s ?? ''), heldNow = () => false;
const feed = {{ meta: {{ knowledge_base: {{ kev: '2026-11-10' }} }} }};
{TO_STATE}
{_fn(frame, "function totalsHTML(s) {")}
const h = totalsHTML(toState({json.dumps(shape(kind))}));
const text = (x) => x.replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim();
console.log(JSON.stringify({{ text: text(h), zeros: (h.match(/<span class="n">0<\\/span>/g) || []).length, dashes: (h.match(/nc-dash/g) || []).length }}));
""")
    if kind == "one":
        assert out["zeros"] == 2 and out["dashes"] == 0, out   # matches, known-exploited (NEXT 252: no not-confirmed tile)
        return
    assert out["zeros"] == 0 and out["dashes"] == 2, out
    assert f"not checked: {WHY[kind]}" in out["text"] and f"Not checked: no device was fully checked ({WHY[kind]})." in out["text"], out
    assert out["text"].startswith("3 devices found 6 open ports"), out


def _stub(kind, possible=0, hold="false"):
    live = (UI / "dash/atlas/main.js").read_text()
    i = live.index("    if (showStub) set(hud.stub, M.matchingRan(s)")
    stmt = live[i:live.index("\n  }\n", i)]
    return _js(f"""
const M = await import({json.dumps(MODEL)});
const fmt = String, esc = (x) => String(x ?? ''), showStub = true, HOLD = {hold}, ctx = HOLD ? {{ stopFailed: () => true }} : {{}}, checkingSlot = () => false, yet = HOLD;
{TO_STATE}
const s = toState({json.dumps(shape(kind))}), t = {{ ...M.totals(s), possible: {possible} }};
const all = [...s.devices.values()].map((v) => ({{ v, status: M.deviceStatus(v, s), lit: M.deviceChecked(v, s) || M.deviceStatus(v, s) === 'fragile' }}));
const checked = all.filter((r) => r.lit && r.status !== 'fragile');
let said = ''; const set = (_, h) => {{ said = h; }}, hud = {{ stub: {{}} }};
{stmt}
console.log(JSON.stringify({{ said: said.replace(/<[^>]+>/g, '') }}));
""")["said"]


@needs_node
@pytest.mark.parametrize("kind, possible", [*((k, 0) for k in [*SHAPES, "one"]), ("stop", 2)])
def test_live_stub_gives_the_real_reason(kind, possible):
    out = _stub(kind, possible)
    if kind == "fragile":
        assert out == "No known vulnerabilities matched: every device was left alone, so there was little to match.", out
    elif kind == "one":
        assert out == "No known vulnerabilities matched on the 1 device checked.", out
    elif possible:
        assert out == f"No confirmed or likely vulnerability matched: no device was fully checked ({STOP_WHY}); 2 possible matches to check first.", out
    else:
        assert out == f"Not checked for known vulnerabilities: no device was fully checked ({WHY[kind]}).", out
    assert kind == "fragile" or "left alone" not in out, out


# ----- review 856f583d MUST-2 / SHOULD-1: a hold (a Stop out, not confirmed, the slot not read) wins over the none-checked words -----
@needs_node
@pytest.mark.parametrize("kind", SHAPES)
def test_live_stub_under_a_hold_says_only_not_checked(kind):
    assert _stub(kind, hold="true") == "Not checked for known vulnerabilities.", kind


@needs_node
def test_live_stub_under_a_hold_keeps_a_checked_runs_words():
    """review a7f80fd8 SHOULD-1: a held run that did check a device keeps its words as before this branch."""
    assert _stub("one", hold="true") == "No known vulnerabilities matched on the 1 device checked so far."   # NEXT 258: so far


@needs_node
def test_live_totals_panel_under_a_hold_has_no_none_checked_words():
    frame = (UI / "frame.js").read_text()
    out = _js(f"""
const model = await import({json.dumps(MODEL)});
const {{ totals, LEVELS, LEVEL_LABEL }} = model;
const SEVC = {{}}, fmt = String, esc = (s) => String(s ?? ''), heldNow = () => true;
{TO_STATE}
{_fn(frame, "function totalsHTML(s) {")}
const h = totalsHTML(toState({json.dumps(shape("stop"))}));
console.log(JSON.stringify({{ h }}));
""")["h"]
    # the hold keeps the panel as it was before this change (its own hold words are pinned in test_held_words_pages_static.py);
    # what this change adds, the none-checked reason, never shows under a hold
    assert STOP_WHY not in out and "no device was fully checked" not in out
    # review a7f80fd8 MUST-1: no 0 under a hold either: the match figures are the hold's dash
    assert '<span class="n">0</span>' not in out and out.count('title="Not checked yet">—') == 2 and "not checked yet" in out, out


@needs_node
@pytest.mark.parametrize("hold", [{"stopping": True}, {"slotPending": True}], ids=["stop-out", "before-first-slot-read"])
def test_home_under_a_hold_never_says_none_checked_or_a_zero(tmp_path, hold):
    st = shape("stop")
    out = _home_held(tmp_path, st, hold)
    assert "No device was fully checked" not in out["lede"], out
    for name in ("Vulnerability matches", "Known-exploited"):   # NEXT 252: no "Not confirmed" row
        assert out["rows"][name][1] == "—" and STOP_WHY not in out["rows"][name][0], (name, out)


def _home_held(tmp_path, st, hold):
    orig = subprocess.run

    def run(args, **kw):                      # the case JSON is the last argument: add the hold to it
        case = json.loads(args[-1]); case.update(hold)
        return orig([*args[:-1], json.dumps(case)], **kw)
    subprocess.run = run
    try:
        return _home(tmp_path, st)
    finally:
        subprocess.run = orig


# ----- review 856f583d SHOULD-3 (pen 30 Nov: in this branch): History's trend, the Vulns line, Reports' figures -----
@needs_node
@pytest.mark.parametrize("kind", [*SHAPES, "one"])
def test_history_counts_no_none_checked_scan_as_checked(kind):
    """history.js `checked` decides the trend sentence, the cells and the chart: a none-checked scan is no point (no drop to 0)."""
    h = (UI / "pages/history.js").read_text()
    i = h.index("  const checked = (r) =>")
    line = h[i:h.index("\n", i)]
    out = _js(f"""
const M = await import({json.dumps(MODEL)});
{TO_STATE}
const ctx = {{ model: M }};
{line}
const s = toState({json.dumps(shape(kind))});
console.log(JSON.stringify({{ c: checked({{ state: s, t: M.totals(s) }}) }}));
""")
    assert out["c"] is (kind == "one"), (kind, out)


@needs_node
@pytest.mark.parametrize("kind, held", [*((k, False) for k in [*SHAPES, "one"]), ("stop", True)])
def test_vulns_line_says_not_checked_when_none_was(kind, held):
    said = _js(f"""
const M = await import({json.dumps(MODEL)});
const {{ view }} = await import({json.dumps((UI / "pages/vulns.js").as_uri())});
{TO_STATE}
const feed = {{ state: toState({json.dumps(shape(kind))}) }};
const said = view.sub([], {{ rows: [], possible: [], cves: [] }}, {{ feed, model: M, ui: {{ fmt: String }}, wd: () => ({json.dumps(held)} ? {{ how: '' }} : null) }});
console.log(JSON.stringify({{ said }}));
""")["said"]
    if kind == "one" or held:
        assert "no device was fully checked" not in said, (kind, said)
    else:
        assert said == f"Not checked for known vulnerabilities: no device was fully checked ({WHY[kind]}).", (kind, said)
    assert kind != "stop" or held or "matched yet" not in said, said


def _reports(tmp_path, monkeypatch, none, ran=True):
    import test_uip_reports_newest_held_node as rp
    h = rp.HARNESS
    if not ran:   # review 1e46f807 SHOULD-2: the check for known vulnerabilities did not run (a Stop before it)
        assert h.count("matchingRan: () => true,") == 1
        h = h.replace("matchingRan: () => true,", "matchingRan: () => false,")
    old_model = "noneChecked: () => false, noneCheckedWhy: () => '',"
    old_look = "const look = () => ({ "
    for s in (old_model, old_look):
        assert h.count(s) == 1, s
    h = h.replace(old_model, f"noneChecked: () => {json.dumps(none)}, noneCheckedWhy: () => {json.dumps(STOP_WHY)},")
    h = h.replace(old_look, "const look = () => ({ all: text(root2.innerHTML), cur: ((root2.innerHTML.split('<tr').find((t) => t.includes('aria-current')) || '').match(/<td class=\"num\">([^<]*)<\\/td>/g) || []).map(text), ")
    monkeypatch.setattr(rp, "HARNESS", h)
    return rp.run_reports(tmp_path, runId="r1")["after"]


@needs_node
def test_reports_none_checked_shows_the_reason_never_0(tmp_path, monkeypatch):
    out = _reports(tmp_path, monkeypatch, True)
    assert f"Not checked: no device was fully checked ({STOP_WHY}). That is not the same as nothing found." in out["all"], out
    assert "Nothing to confirm: no device was fully checked." in out["all"], out
    assert "did not check known vulnerabilities" in out["all"] and "No matches to confirm" not in out["all"], out   # NIT-1: the head (a done run)
    assert out["cur"] == ["6", "—"], out      # devices stay a number; the matches cell is "—"


@needs_node
def test_reports_with_a_checked_device_keeps_its_figures(tmp_path, monkeypatch):
    out = _reports(tmp_path, monkeypatch, False)
    assert "no device was fully checked" not in out["all"] and out["cur"] == ["6", "3"], out


@needs_node
@pytest.mark.parametrize("kind, held", [("stop", False), ("one", False), ("stop", True)])
def test_vulns_empty_table_row_says_not_checked(kind, held):
    """review a7f80fd8 MUST-2: an ended none-checked run's empty table is never "No known vulnerabilities yet"."""
    row = _js(f"""
const M = await import({json.dumps(MODEL)});
const {{ view }} = await import({json.dumps((UI / "pages/vulns.js").as_uri())});
{TO_STATE}
const feed = {{ state: toState({json.dumps(shape(kind))}) }};
view.possibleRows = () => '';
const h = view.rows([], {{ rows: [], possible: [], cves: [] }}, {{ feed, model: M, f: {{ lvl: 'all' }}, ui: {{ fmt: String, esc: (x) => String(x ?? ''), sevMark: () => '', kevTag: () => '' }}, wd: () => ({json.dumps(held)} ? {{ how: '' }} : null) }});
console.log(JSON.stringify({{ row: h.replace(/<[^>]+>/g, '') }}));
""")["row"]
    if kind == "stop" and not held:
        assert row == f"Not checked for known vulnerabilities: no device was fully checked ({STOP_WHY}).", row
    else:
        assert "no device was fully checked" not in row, row


# ---------- NEXT 257/258: the rest of the pages (pen 30 Nov, one branch from 304ef2b9) ----------
def _possible(kind, n):
    st = shape(kind)
    st["totals"]["possible"] = n
    return st


@needs_node
@pytest.mark.parametrize("hold", ["false", "true"])
def test_live_totals_panel_lists_possible_matches_when_none_was_checked(hold):
    """NEXT 258 (review 2b923571 N1): the stub names "N possible"; the panel beside it no longer hides them."""
    frame = (UI / "frame.js").read_text()
    out = _js(f"""
const model = await import({json.dumps(MODEL)});
const {{ totals, LEVELS, LEVEL_LABEL }} = model;
const SEVC = {{}}, fmt = String, esc = (s) => String(s ?? ''), heldNow = () => {hold};
{TO_STATE}
{_fn(frame, "function totalsHTML(s) {")}
const h = totalsHTML(toState({json.dumps(_possible("stop", 2))}));
console.log(JSON.stringify({{ h, zeros: (h.match(/<span class="n">0<\\/span>/g) || []).length }}));
""")
    assert "2 possible, listed apart and not counted" in out["h"] and out["zeros"] == 0, out


VULNS_SUM = """
const M = await import({model});
const {{ view, summaryData }} = await import({vulns});
{to_state}
const feed = {{ state: toState({st}), meta: {{}} }};
const k = {{ feed, model: M, f: {{ lvl: 'all', kev: false, sure: 'all', prod: '' }}, ui: {{ fmt: String, esc: (x) => String(x ?? ''), sevMark: (l, w) => w, kevTag: () => '' }}, he: () => {he} }};
const sd = summaryData({{ rows: [], cves: [], prods: [] }}, feed, M);
const text = (x) => x.replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim();
console.log(JSON.stringify({{ sum: text(view.summary(sd, k)), note: view.note(sd, k) }}));
"""


def _vulns_sum(kind, held=False):
    return _js(VULNS_SUM.format(model=json.dumps(MODEL), vulns=json.dumps((UI / "pages/vulns.js").as_uri()), to_state=TO_STATE,
                                st=json.dumps(shape(kind)), he=json.dumps("Stopping" if held else None)))


@needs_node
@pytest.mark.parametrize("kind", SHAPES)
def test_vulns_summary_says_not_checked_never_level_or_tier_zeros(kind):
    """NEXT 258: no "0 confirmed / 0 likely", no level rows of 0, no "None matched so far" when no device was checked."""
    out = _vulns_sum(kind)
    assert out["sum"] == f"Not checked 3 devices were found. No device was fully checked for known vulnerabilities ({WHY[kind]}). An empty list here means not checked, not safe.", out
    assert out["note"] == f"No device was fully checked: {WHY[kind]}. An empty list here means not checked, not safe.", out


@needs_node
def test_vulns_summary_under_a_hold_says_so_far_and_a_checked_run_keeps_its_panels():
    held = _vulns_sum("stop", held=True)
    assert "so far" in held["sum"] and "so far" in held["note"] and WHY["stop"] not in held["sum"] + held["note"], held
    one = _vulns_sum("one")
    assert "By level" in one["sum"] and "How sure we are" in one["sum"] and "no device was fully checked" not in one["sum"].lower(), one


@needs_node
def test_reports_under_a_held_stop_over_none_checked_says_not_yet_never_0(tmp_path, monkeypatch):
    """NEXT 258 (review a7f80fd8 SHOULD-3): before the first slot read the run is held: not-yet words, never 0."""
    import test_uip_reports_newest_held_node as rp
    _reports(tmp_path, monkeypatch, True)                     # patches the harness (none checked); "before" is the held read
    before = rp.run_reports(tmp_path / "b", runId="r1")["before"]
    assert "Not checked yet: no device has been checked for known vulnerabilities so far." in before["all"], before
    assert "Nothing to confirm yet." in before["all"] and STOP_WHY not in before["all"], before


@needs_node
def test_reports_under_a_held_stop_before_the_check_ran_never_says_did_not_run(tmp_path, monkeypatch):
    """review 1e46f807 SHOULD-2: while a Stop is held its tools may still run: "did not run in this scan" would be final."""
    import test_uip_reports_newest_held_node as rp
    out = _reports(tmp_path, monkeypatch, False, ran=False)   # after the slot read: the run's own words come back
    assert "did not run" in out["all"], out
    before = rp.run_reports(tmp_path / "b", runId="r1")["before"]
    assert "did not run" not in before["all"] and "Not checked yet: no device has been checked for known vulnerabilities so far." in before["all"], before
    assert "Nothing to confirm yet." in before["all"], before


@needs_node
def test_live_stub_with_possible_matches_under_a_hold_says_so_far():
    """review 1e46f807 N1: the possible branch also says "so far" for a held run that checked devices."""
    said = _stub("one", possible=2, hold="true")
    assert said == "No confirmed or likely vulnerability matched on the 1 device checked so far; 2 possible matches to check first.", said


MON = """
globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [], createElement: () => ({{ remove() {{}} }}), head: {{ appendChild() {{}} }} }};
const M = await import({model});
const {{ mount }} = await import({mon});
{to_state}
const ctx = {{ lan: true, stopFailed: () => false, stopping: () => false, model: M,
  ui: {{ esc: (s) => String(s ?? ''), svgIcon: () => '', head: (h) => `<h1>${{h}}</h1>`, fmt: String, fmtWindow: () => 'Not set', soonBanner: () => '' }} }};
const feed = {{ meta: {{ siem: 'none' }}, state: toState({st}), on: () => () => {{}} }};
const host = {{ innerHTML: '' }};
const v = mount(host, feed, ctx);
const h = host.innerHTML, i = h.indexOf('What it would compare against');
console.log(JSON.stringify({{ base: h.slice(i, h.indexOf('</section>', i)).replace(/<[^>]+>/g, ' ').replace(/\\s+/g, ' ').trim() }}));
v.destroy();
"""


@needs_node
@pytest.mark.parametrize("kind", [*SHAPES, "one"])
def test_monitoring_baseline_never_shows_0_matches_when_none_was_checked(tmp_path, kind):
    """NEXT 257: the baseline's match figure is "Not checked" when no device was checked; one checked device keeps its 0."""
    import shutil
    (tmp_path / "pages").mkdir()
    for rel in ("pages/monitoring.js", "pages/unconfirmed.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    base = _js(MON.format(model=json.dumps(MODEL), mon=json.dumps((tmp_path / "pages/monitoring.js").as_uri()), to_state=TO_STATE,
                          st=json.dumps(shape(kind))))["base"]
    if kind == "one":
        assert "0 vulnerability matches" in base, base
    else:
        assert "Not checked vulnerability" in base and "0 vulnerability" not in base, base



# ---------- NEXT 261 (pen 30 Nov, items 2-5; item 1 waits for the external view) ----------
ROW = {"device": "192.0.2.1", "port": 22, "cve": "CVE-2026-0001", "cvss": 7.5, "kev": False, "confidence": "distro", "status": "vulnerable", "source": "oval"}


def _fragile_with_rows():
    st = shape("fragile")
    st["devices"][0]["vulns"] = [ROW]
    st["headline"] = [ROW]
    st["totals"].update(matches=1, cves=1, devices_matched=1)
    st["totals"]["by_severity"]["high"] = 1
    return st


def _fragile_possible_only():
    st = shape("fragile")
    st["devices"][0]["possible"] = [{**ROW, "confidence": "banner"}]
    st["totals"]["possible"] = 1
    return st


@needs_node
def test_rows_shown_means_not_none_checked():
    """NEXT 261 (4): rows on a fragile device were checked for: never "Not checked" over them (the rule, so every page agrees)."""
    out = _js(f"""
const M = await import({json.dumps(MODEL)});
{TO_STATE}
const dv = toState({json.dumps(_fragile_with_rows())}), hl = toState({{ ...{json.dumps(shape("stop"))}, headline: [{json.dumps(ROW)}] }});
const po = toState({json.dumps(_fragile_possible_only())});
console.log(JSON.stringify({{ dv: M.noneChecked(dv), hl: M.noneChecked(hl), po: M.noneChecked(po), bare: M.noneChecked(toState({json.dumps(shape("fragile"))})) }}));
""")
    assert out == {"dv": False, "hl": False, "po": True, "bare": True}, out   # review 96e0113d SHOULD-2: possible rows alone do not count


@needs_node
def test_vulns_summary_over_a_fragile_device_with_rows_shows_the_rows_figures():
    out = _js(VULNS_SUM.format(model=json.dumps(MODEL), vulns=json.dumps((UI / "pages/vulns.js").as_uri()), to_state=TO_STATE,
                               st=json.dumps(_fragile_with_rows()), he="null"))
    assert "By level" in out["sum"] and "Not checked" not in out["sum"] and "no device was fully checked" not in out["note"].lower(), out


@needs_node
@pytest.mark.parametrize("kind", [*SHAPES, "one"])
def test_monitoring_chip_says_not_a_full_baseline_when_none_was_checked(tmp_path, kind):
    """NEXT 261 (2): a done run with no device checked is not "the baseline"."""
    import shutil
    (tmp_path / "pages").mkdir()
    for rel in ("pages/monitoring.js", "pages/unconfirmed.js"):
        shutil.copy(UI / rel, tmp_path / rel)
    (tmp_path / "package.json").write_text('{"type": "module"}')
    st = shape(kind)
    st["run"]["state"] = "done"
    base = _js(MON.format(model=json.dumps(MODEL), mon=json.dumps((tmp_path / "pages/monitoring.js").as_uri()), to_state=TO_STATE,
                          st=json.dumps(st)))["base"]
    if kind == "one":
        assert "This scan is the baseline" in base, base
    else:
        assert "No device was fully checked: not a full baseline" in base and "This scan is the baseline" not in base, base


# ----- NEXT 261 (3): behaviour tests where only pins were -----
@needs_node
@pytest.mark.parametrize("kind", [*SHAPES, "one"])
def test_findings_tab_count(kind):
    frame = (UI / "frame.js").read_text()
    i = frame.index("const countOf = (t) => {")
    fn = frame[i:frame.index("\n};\n", i) + 4]
    out = _js(f"""
const model = await import({json.dumps(MODEL)});
const totals = model.totals, boot = {{ snapshot: true }};
{TO_STATE}
const feed = {{ state: toState({json.dumps(shape(kind))}) }};
{fn}
console.log(JSON.stringify({{ n: countOf({{ count: 'findings' }}), d: countOf({{ count: 'devices' }}) }}));
""")
    assert out == {"n": 0 if kind == "one" else None, "d": 3}, out


@needs_node
def test_home_sparkline_skips_a_none_checked_scan():
    home = (UI / "pages/home.js").read_text()
    i = home.index("  function spark(site, runs) {")
    fn = home[i:home.index("\n  }\n", i) + 4]
    # review 96e0113d NIT-1: the two helpers below are home.js's own lines
    assert "  const matchesChecked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;" in home
    assert "  const noneChecked = (snap) => ctx.model.noneChecked(snap.state);" in home
    snaps = {"r1": shape("stop"), "r2": shape("one"), "r3": shape("all")}
    out = _js(f"""
const M = await import({json.dumps(MODEL)});
const esc = (x) => String(x ?? ''), fmt = String, SPARK_RUNS = 6, sites = [{{ site: 'a' }}], held = () => false;
{TO_STATE}
const snaps = Object.fromEntries(Object.entries({json.dumps(snaps)}).map(([k, j]) => {{ const st = toState(j); return [k, {{ state: st, t: M.totals(st) }}]; }}));
const snapOf = (site, id) => snaps[id] || null, ctx = {{ model: M }};
const matchesChecked = (r) => Boolean(r) && ctx.model.matchingRan(r.state) && r.t.matches != null;
const noneChecked = (snap) => ctx.model.noneChecked(snap.state);
{fn}
const label = (h) => (h.match(/aria-label="([^"]*)"/) || [])[1] || '';
console.log(JSON.stringify({{ three: label(spark('a', [{{ id: 'r3' }}, {{ id: 'r2' }}, {{ id: 'r1' }}])), only: spark('a', [{{ id: 'r1' }}]) }}));
""")
    assert out == {"three": "Matches over the last 2 finished scans: 0, 0", "only": ""}, out


@needs_node
def test_reports_runs_table_row_is_a_dash_under_a_held_stop_over_none_checked(tmp_path, monkeypatch):
    """reports.js's runs-table cell under a hold (the model is mocked: this is not model.noneChecked coverage)."""
    import test_uip_reports_newest_held_node as rp
    _reports(tmp_path, monkeypatch, True)
    before = rp.run_reports(tmp_path / "b", runId="r1")["before"]
    assert before["cur"] == ["6", "—"], before


@needs_node
@pytest.mark.parametrize("hold, said", [("true", "No known vulnerabilities matched so far."), ("false", "No known vulnerabilities matched in this run.")])
def test_live_stub_every_device_checked(hold, said):
    assert _stub("all", hold=hold) == said


def test_next252_no_not_confirmed_figure_or_words_left():
    """NEXT 252 (pen 30 Nov): the engine's not_confirmed counts banner rows in the head, which are tier possible, so it is always 0:
    no page prints it. The Vulns tier split keeps its read until NEXT 263 gives a 'likely' key (pen: "leave the tier split")."""
    read = lambda rel: (UI / rel).read_text()
    for rel in ("pages/home.js", "frame.js", "empty.js", "pages/reports.js", "pages/services.js"):
        assert "notConfirmed" not in read(rel) and "matches not confirmed" not in read(rel), rel
    assert "not confirmed, from the version a service shows" not in read("pages/reports.js") and "unsure" not in read("pages/reports.js")
    vulns = read("pages/vulns.js")
    assert "not confirmed: shown in the same colour, hatched" not in vulns
    assert "T.notConfirmed" not in vulns and vulns.count("T.likely") == 1 and "confirmed: T.confirmed" in vulns   # NEXT 263; review 3b336c8f MUST-1: model.totals confirmed
    assert "not_confirmed" not in (UI.parent.parent / "static_analyst/pipeline/main.js").read_text()
