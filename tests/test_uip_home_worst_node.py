"""Home's worst level (pen 28 Nov, after Live sweep 2 #30), in node: home.js worst() took the feed's by_severity, which counts
CVE matches only, so a device whose worst is a finding (9 fragile cameras with a Medium finding on the real run) read "None
found" when no match had a level. It now takes each device's model.deviceMark level (findings and confirmed or likely
matches, as Live's card, the lights, the drawer and the map), when the match check did not run it reads "At least <level> · matches not checked" (or "Not checked" with no level).
The real worst() source from pages/home.js runs against the real model.js (the whole ui tree copied as an ES module tree)."""
import json
import shutil
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import UI

HARNESS = r"""
const [, , root, worstSrc, levelsSrc, casesJson] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };   // model.js reads the page's shape meta at load
const model = await import(root + '/model.js');
const ctx = { model, ui: { sevMark: (l, w) => `<sev ${l}>${w}` } };
const matchesChecked = (r) => r.checked;
const esc = (v) => String(v).replace(/[<>&"']/g, '');   // home.js's ctx.ui.esc (the held word is plain text)
const fmt = (n) => Number(n).toLocaleString('en-US');   // NEXT 264: home.js's fmt (Home's fragile line prints the count with it)
const worst = new Function('ctx', 'matchesChecked', 'esc', 'fmt', `${levelsSrc}\n${worstSrc}\nreturn worst;`)(ctx, matchesChecked, esc, fmt);   // review NIT-3: home.js's own LEVELS
const dev = (d) => ({ fragile: false, findings: [], vulns: [], ports: [{ port: 22, product: 'OpenSSH' }], ...d });   // pen 30 Nov 3b: a port it can be matched by
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const devices = c.noMap ? undefined : new Map(c.devices.map((d, i) => [String(i), dev(d)]));
  // pen 30 Nov 3b: the real model reads the lookup's word: the run's coverage follows the card's own `checked`
  const coverage = { vulns: { word: c.checked === false ? 'not checked in this scan' : 'checked' }, ports: { word: 'checked' }, services: { word: 'checked' } };
  const snap = { checked: c.checked, t: { byLevel: c.byLevel || {} }, state: { devices, coverage } };
  out[name] = (c.held ? worst(snap, false, c.word || '') : worst(snap)).replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
}
console.log(JSON.stringify(out));
"""
CRIT = {"cve": "CVE-2026-0001", "cvss": 9.8, "tier": "likely"}
LOW = {"cve": "CVE-2026-0002", "cvss": 3.1, "tier": "likely"}
CASES = {
    # the real run's shape at one level: a fragile camera's Medium finding, no match with a level -> Medium (was "None found")
    "finding_only": {"checked": True, "devices": [{"fragile": True, "findings": [{"severity": "medium"}]}, {}]},
    "finding_over_match": {"checked": True, "byLevel": {"low": 1}, "devices": [{"vulns": [LOW]}, {"fragile": True, "findings": [{"severity": "high"}]}]},
    "match_over_finding": {"checked": True, "byLevel": {"critical": 1}, "devices": [{"vulns": [CRIT]}, {"findings": [{"severity": "medium"}]}]},
    "info_only": {"checked": True, "devices": [{"findings": [{"severity": "info"}]}]},
    "info_and_no_version": {"checked": True, "devices": [{"findings": [{"severity": "info"}]}, {"ports": [{"port": 9100}]}]},   # 3b NIT 2
    # the pen 30 Nov (review 8e19da78 NIT 1): no device checked at all: Live's words, never "on the devices checked" (or plain "None found")
    "none_checked_no_version": {"checked": True, "devices": [{"ports": [{"port": 9100}]}, {"ports": [{"port": 515}]}]},
    "no_version_and_zero_ports": {"checked": True, "devices": [{"ports": [{"port": 9100}]}, {"ports": []}]},   # R1: no port, ports checked: checked
    "none_checked_all_fragile": {"checked": True, "devices": [{"fragile": True}, {"fragile": True}]},
    "none_checked_fragile_and_no_version": {"checked": True, "devices": [{"fragile": True}, {"ports": [{"port": 9100}]}]},
    "one_checked_one_fragile": {"checked": True, "devices": [{"fragile": True}, {}]},   # NEXT 253: scoped, the fragile one said
    "one_checked_two_fragile": {"checked": True, "devices": [{"fragile": True}, {"fragile": True}, {}]},
    "fragile_and_no_version": {"checked": True, "devices": [{"fragile": True}, {"ports": [{"port": 22}]}, {}]},
    "many_fragile": {"checked": True, "devices": [{"fragile": True}] * 1200 + [{}]},   # NEXT 264: the count as Home's fragile line prints it
    # the match check did not run (review 1c5c2763 SHOULD-2, the pen's words): a finding's level is a floor, never the worst
    "not_checked": {"checked": False, "devices": [{"findings": [{"severity": "high"}]}]},
    "not_checked_no_finding": {"checked": False, "devices": [{"findings": [{"severity": "info"}]}]},
    "no_devices_map": {"checked": True, "noMap": True, "devices": []},   # review NIT-1: fail closed, never "None found"
    # review b34060f7 MUST-1 (was a KNOWN GAP, review 1c5c2763 NIT-2, d14f9ce3 NIT-3): an unscored match only reads "No score",
    # never "None found" beside its count; known exploited too; not checked stays "Not checked" (no floor is a "No score")
    "unscored_match_only": {"checked": True, "devices": [{"vulns": [{"cve": "CVE-2026-0003", "tier": "likely"}]}]},
    "unscored_kev_only": {"checked": True, "devices": [{"vulns": [{"cve": "CVE-2026-0004", "tier": "confirmed", "kev": True}]}]},
    "unscored_not_checked": {"checked": False, "devices": [{"vulns": [{"cve": "CVE-2026-0003", "tier": "likely"}]}]},
    "finding_and_unscored": {"checked": True, "devices": [{"findings": [{"severity": "medium"}], "vulns": [{"cve": "CVE-2026-0003", "tier": "likely"}]}]},   # NIT-2: one device
    "unscored_and_low": {"checked": True, "devices": [{"vulns": [{"cve": "CVE-2026-0003", "tier": "likely", "kev": True}]}, {"vulns": [LOW]}]},
    "no_devices": {"checked": True, "devices": []},
    # critical-words SHOULD-2 (pen 29 Nov): a held newest run (Stop out, not confirmed, or the slot not read yet) whose matching
    # reads checked: its tools may still be running, so its card's worst is a floor or "Not checked", never "None found"
    "held_clean": {"checked": True, "held": True, "devices": [{}]},
    "held_finding": {"checked": True, "held": True, "devices": [{"findings": [{"severity": "high"}]}]},
    # pen 30 Nov (ui-3's render walk): the card passes its held words: the worst cell says them, never a floor or "Not checked"
    "held_checking": {"checked": True, "held": True, "word": "not shown yet: still checking", "devices": [{"findings": [{"severity": "high"}]}]},
    "held_stop": {"checked": True, "held": True, "word": "not checked yet", "devices": [{"findings": [{"severity": "critical"}]}]},   # NIT-3: the word beats a floor
}


@needs_node
def test_home_worst_level_is_each_devices_mark_findings_included(tmp_path):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
    (root / "package.json").write_text('{"type":"module"}')
    home = (UI / "pages" / "home.js").read_text()
    i, j = home.index("  const markLevel = (snap) => {"), home.index("  function worst(snap, checked = matchesChecked(snap), heldWord = '') {")
    src = home[i:home.index("\n  }\n", j) + 4].strip()
    levels = "\n".join(ln for ln in home.splitlines() if ln.startswith(("const LEVELS = ", "const LEVEL_WORD = ")))
    assert levels.count("\n") == 1
    (tmp_path / "h.mjs").write_text(HARNESS)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), root.as_uri(), src, levels, json.dumps(CASES)], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == {"finding_only": "Medium", "finding_over_match": "High", "match_over_finding": "Critical", "info_only": "None found", "info_and_no_version": "None found on the devices checked",
                   "none_checked_no_version": "None found; no device was fully checked", "none_checked_all_fragile": "None found; no device was fully checked",
                   "none_checked_fragile_and_no_version": "None found; no device was fully checked", "one_checked_one_fragile": "None found on the devices checked; 1 fragile device was left alone",
                   "one_checked_two_fragile": "None found on the devices checked; 2 fragile devices were left alone",
                   "fragile_and_no_version": "None found on the devices checked; 1 fragile device was left alone",
                   "many_fragile": "None found on the devices checked; 1,200 fragile devices were left alone", "no_version_and_zero_ports": "None found on the devices checked",
                   "not_checked": "At least High · matches not checked", "not_checked_no_finding": "Not checked",
                   "no_devices": "None found", "no_devices_map": "Not checked", "unscored_match_only": "No score",
                   "unscored_kev_only": "No score", "unscored_not_checked": "Not checked", "unscored_and_low": "Low", "finding_and_unscored": "Medium",
                   "held_clean": "Not checked", "held_finding": "At least High · matches not checked",
                   "held_checking": "Not shown yet: still checking", "held_stop": "Not checked yet"}, out


TOOK = r"""
const [, , root] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { tookWords } = await import(root + '/model.js');
const at = (s) => new Date(Date.UTC(2026, 10, 28, 4, 0, 0) + s * 1000).toISOString();
const out = {};
for (const s of [0, 52, 59.4, 59.6, 90, 3599, 3600, 3900]) out[s] = tookWords(at(0), at(s));
out.back = tookWords(at(10), at(0)); out.bad = tookWords('not a date', at(0)); out.none = tookWords(null, at(0)); out.none2 = tookWords(at(0), undefined);
console.log(JSON.stringify(out));
"""


@needs_node
def test_one_duration_formatter_for_home_history_and_reports(tmp_path):
    """demo walk B13: Home said "in 52 s", History "Took 1 min" for the same run (Reports printed nothing under a minute): all
    three now call model.tookWords."""
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    root = tmp_path / "ui"
    shutil.copytree(UI, root, ignore=shutil.ignore_patterns("*.css", "*.woff2", "*.png", "*.svg", "*.html", "fonts"))
    (root / "package.json").write_text('{"type":"module"}')
    (tmp_path / "t.mjs").write_text(TOOK)
    r = subprocess.run([path, str(tmp_path / "t.mjs"), root.as_uri()], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    nb = " "
    assert json.loads(r.stdout.strip().splitlines()[-1]) == {
        "0": f"0{nb}s", "52": f"52{nb}s", "59.4": f"59{nb}s", "59.6": f"1{nb}min", "90": f"2{nb}min", "3599": f"1{nb}h",
        "3600": f"1{nb}h", "3900": f"1{nb}h 5{nb}min", "back": "", "bad": "", "none": "", "none2": ""}   # review d14f9ce3 NIT-4/5
    pages = {p: (UI / "pages" / p).read_text() for p in ("home.js", "history.js", "reports.js")}
    assert "const took = ctx.model.tookWords;" in pages["home.js"]
    assert "ctx.model.tookWords(r.started, s.state.run?.finished)" in pages["history.js"] and "tookOf" not in pages["history.js"]
    assert "const dur = ctx.model.tookWords;" in pages["reports.js"]


def test_should2_a_held_cards_matches_read_not_checked_never_none_found():
    """critical-words SHOULD-2 (pen 29 Nov): Home's card takes its matches as checked only when no Stop hold is on its newest run,
    so a held, partly checked run shows "—" / "not checked in this scan" and the not-checked bar, never "0" or "None found"."""
    home = (UI / "pages" / "home.js").read_text()
    card = home[home.index("  function card(s) {"):home.index("\n  }\n", home.index("  function card(s) {"))]
    assert "const t = snap.t, by = t.byLevel || {}, ok = !held(s, latest) && matchesChecked(snap), run = snap.state.run || {};" in card
    # pen 30 Nov (render walk): a held card passes its short held words, which the worst cell says first
    assert "<div>${worst(snap, ok, kind ? short : '')}<small>worst level</small></div>" in card
    assert "function worst(snap, checked = matchesChecked(snap), heldWord = '') {" in home and "if (!checked) return w ?" in home


def test_spark_held_a_held_run_is_no_point_on_the_trend_and_not_called_finished():
    """critical-reviewer 65ced90f SHOULD-1 (pen 29 Nov): the trend line plotted the held newest run (a "0" beside the card's "—",
    and its label called a run whose tools may still run "finished"); a held run is left out of the points and the label."""
    home = (UI / "pages" / "home.js").read_text()
    spark = home[home.index("  function spark(site, runs) {"):home.index("\n  }\n", home.index("  function spark(site, runs) {"))]
    assert "const so = sites.find((x) => x.site === site);" in spark
    assert ".filter((r) => !held(so, r))" in spark and spark.index(".filter((r) => !held(so, r))") < spark.index(".map((r) => snapOf(site, r.id))")


def test_spark_held_the_shown_runs_numbers_are_dashes_under_a_hold():
    """pen 29 Nov (2): numbers() gated the matches on matchingRan only, so a stopped-but-not-confirmed (or stopping) run that had
    partly checked showed its match, KEV and not-confirmed figures as final while its tools may still run; a hold makes them dashes."""
    home = (UI / "pages" / "home.js").read_text()
    nums = home[home.index("  function numbers() {"):home.index("\n  }\n", home.index("  function numbers() {"))]
    assert "ran = !H() && ctx.model.matchingRan(feed.state) && t.matches != null;" in nums


def test_spark_held_before_the_first_slot_read_the_numbers_say_the_console_is_checking():
    """critical-reviewer add80d62 SHOULD-1: before the first slot read (H() on, no Stop words yet) "not checked in this scan" was
    false; the row says the console is still checking the scan's state (the shared CHECKING_WHY). NIT-1: a one-point trend no
    longer says "the one finished scan so far" (a held newer scan may be finished too)."""
    home = (UI / "pages" / "home.js").read_text()
    nums = home[home.index("  function numbers() {"):home.index("\n  }\n", home.index("  function numbers() {"))]
    assert "const nc = H() && !W() ? `not shown while ${CHECKING_WHY}` : live || W() ? 'not checked yet' : 'not checked in this scan';" in nums
    assert "import { CHECKING_WHY } from './unconfirmed.js';" in home
    assert "the one finished scan so far" not in home and "`Matches in one scan shown: ${pts[0]}`" in home


def test_next220_under_a_hold_the_shown_scans_columns_say_so_far():
    """NEXT 220 (critical-reviewer add80d62 NIT-2/3): while a Stop is out (W()) the Fix first and The numbers from-lines say
    "so far", as the lede does (the scan's tools may still run). N3 (pen 30 Nov) replaces review 07db4d2c MUST-1: before the
    first slot read (checking()) they say "so far" too: unknown never reads as final."""
    home = (UI / "pages" / "home.js").read_text()
    assert ("const fromShown = () => (feed.state.phase.live ? 'the running scan, so far' : W() || checking() ? 'the scan shown on the dashboard, so far' "
            ": 'the scan shown on the dashboard');") in home
    assert home.count("${fromShown()}</p>") == 2 and "'the running scan, so far' : 'the scan shown on the dashboard'}</p>" not in home
    assert "' so far' : ''}`" not in home          # review 07db4d2c NIT-1: the column's from-line says it once
    assert "${soFar ? 'Nothing to fix so far.' : SHORT.includes(feed.state.run.state) ? 'Nothing to fix was found in what was checked.' : 'Nothing to fix in this scan.'}" in home   # NEXT 238   # NIT-2; NEXT 225: live too
    assert "H() ? 'the scan shown" not in home     # the hold is W() || checking(), never H() (heldEnd also covers other holds)
